package cloudflaresecrets

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func TestParentTokenFor(t *testing.T) {
	cfg := &cloudflareConfig{AccountID: "acct", APIToken: "acct-tok", UserAPIToken: "user-tok"}

	if tok, err := cfg.parentTokenFor(tokenTypeAccount); err != nil || tok != "acct-tok" {
		t.Fatalf("account: got (%q, %v), want (acct-tok, nil)", tok, err)
	}
	if tok, err := cfg.parentTokenFor(""); err != nil || tok != "acct-tok" {
		t.Fatalf("default: got (%q, %v), want (acct-tok, nil)", tok, err)
	}
	if tok, err := cfg.parentTokenFor(tokenTypeUser); err != nil || tok != "user-tok" {
		t.Fatalf("user: got (%q, %v), want (user-tok, nil)", tok, err)
	}

	// Missing the matching credential must fail clearly.
	accountOnly := &cloudflareConfig{AccountID: "acct", APIToken: "acct-tok"}
	if _, err := accountOnly.parentTokenFor(tokenTypeUser); err == nil {
		t.Fatal("expected error requesting user token when only account creds configured")
	}
	userOnly := &cloudflareConfig{UserAPIToken: "user-tok"}
	if _, err := userOnly.parentTokenFor(tokenTypeAccount); err == nil {
		t.Fatal("expected error requesting account token when only user creds configured")
	}
}

func TestConfigWriteValidation(t *testing.T) {
	cases := []struct {
		name    string
		data    map[string]interface{}
		wantErr bool
	}{
		{"account only", map[string]interface{}{"cloudflare_account_id": testAccountID, "cloudflare_api_token": "t"}, false},
		{"user only", map[string]interface{}{"cloudflare_user_api_token": "u"}, false},
		{"both", map[string]interface{}{"cloudflare_account_id": testAccountID, "cloudflare_api_token": "t", "cloudflare_user_api_token": "u"}, false},
		{"account_id without token", map[string]interface{}{"cloudflare_account_id": testAccountID}, true},
		{"malformed account_id", map[string]interface{}{"cloudflare_account_id": "not-hex", "cloudflare_api_token": "t"}, true},
		{"token without account_id", map[string]interface{}{"cloudflare_api_token": "t"}, true},
		{"nothing", map[string]interface{}{}, true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			storage := &logical.InmemStorage{}
			conf := logical.TestBackendConfig()
			conf.StorageView = storage
			b, err := Factory(ctx, conf)
			if err != nil {
				t.Fatalf("factory: %v", err)
			}

			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.CreateOperation,
				Path:      "config",
				Storage:   storage,
				Data:      c.data,
			})
			if err != nil {
				t.Fatalf("unexpected hard error: %v", err)
			}
			gotErr := resp != nil && resp.IsError()
			if gotErr != c.wantErr {
				t.Fatalf("wantErr=%v gotErr=%v (resp=%v)", c.wantErr, gotErr, resp)
			}
		})
	}
}

func TestConfigReadMasksBothTokens(t *testing.T) {
	ctx := context.Background()
	storage := &logical.InmemStorage{}
	conf := logical.TestBackendConfig()
	conf.StorageView = storage
	b, _ := Factory(ctx, conf)

	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "config",
		Storage:   storage,
		Data: map[string]interface{}{
			"cloudflare_account_id":     testAccountID,
			"cloudflare_api_token":      "secret-account-token",
			"cloudflare_user_api_token": "secret-user-token",
		},
	}); err != nil {
		t.Fatalf("write: %v", err)
	}

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "config",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	for _, field := range []string{"cloudflare_api_token", "cloudflare_user_api_token"} {
		v, _ := resp.Data[field].(string)
		if strings.Contains(v, "secret-") {
			t.Fatalf("%s leaked unmasked: %q", field, v)
		}
		// The mask must reveal neither content nor length: a fixed marker.
		if v != redactedToken {
			t.Fatalf("%s not fully masked: %q", field, v)
		}
	}
}

func TestConfigRejectsRedactedSecretWrites(t *testing.T) {
	const refreshToken = "fixture-refresh-token"
	for _, field := range []string{"cloudflare_api_token", "cloudflare_user_api_token", "oauth_client_secret"} {
		t.Run(field, func(t *testing.T) {
			ctx := context.Background()
			b, storage := newTestBackend(t)
			initial := map[string]any{"cloudflare_account_id": testAccountID, "cloudflare_api_token": "fixture-account-token"}
			clearData := map[string]any{field: ""}
			switch field {
			case "cloudflare_api_token":
				clearData["cloudflare_account_id"] = ""
			case "oauth_client_secret":
				initial = oauthConfigData()
				clearData["oauth_client_id"] = ""
				clearData["cloudflare_account_id"] = ""
			}
			initial["cloudflare_user_api_token"] = "fixture-user-token"
			mustWrite(t, ctx, b, storage, "config", initial)
			if field == "oauth_client_secret" {
				if err := putOAuthGrant(ctx, storage, &oauthGrant{RefreshToken: refreshToken}); err != nil {
					t.Fatalf("seed OAuth grant: %v", err)
				}
			}

			read, err := b.HandleRequest(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "config", Storage: storage})
			if err != nil || read == nil || read.Data[field] != "***redacted***" {
				t.Fatalf("config read did not return the marker for %s: %v", field, err)
			}
			storedConfig := func() *logical.StorageEntry {
				t.Helper()
				entry, err := storage.Get(ctx, "config")
				if err != nil || entry == nil {
					t.Fatalf("read stored config: %v", err)
				}
				return entry
			}
			update := func(data map[string]any) *logical.Response {
				t.Helper()
				resp, err := b.HandleRequest(ctx, &logical.Request{Operation: logical.UpdateOperation, Path: "config", Storage: storage, Data: data})
				if err != nil {
					t.Fatalf("update config: %v", err)
				}
				return resp
			}
			before := storedConfig()
			rejected := map[string]any{field: read.Data[field], "ttl": 120}
			if field == "oauth_client_secret" {
				// A client ID change would invalidate the grant if accepted.
				rejected["oauth_client_id"] = "fixture-replacement-client"
			}
			if resp := update(rejected); resp == nil || !resp.IsError() {
				t.Fatal("config accepted the redacted placeholder")
			} else if !strings.Contains(resp.Error().Error(), field) {
				t.Fatalf("config error did not name the field: %v", resp.Error())
			}
			if !bytes.Equal(storedConfig().Value, before.Value) {
				t.Fatal("rejected config update changed the stored config")
			}
			if field == "oauth_client_secret" && storedRefreshToken(t, storage) != refreshToken {
				t.Fatal("rejected config update changed the stored OAuth grant")
			}

			assertStoredSecret := func(want string) {
				t.Helper()
				var data map[string]any
				if err := storedConfig().DecodeJSON(&data); err != nil {
					t.Fatalf("decode stored config: %v", err)
				}
				got, _ := data[field].(string)
				if got != want {
					t.Fatalf("unexpected stored value for %s", field)
				}
			}
			if resp := update(map[string]any{"ttl": 120}); resp != nil && resp.IsError() {
				t.Fatalf("update omitting %s: %v", field, resp.Error())
			}
			assertStoredSecret(initial[field].(string))
			if resp := update(clearData); resp != nil && resp.IsError() {
				t.Fatalf("update clearing %s: %v", field, resp.Error())
			}
			assertStoredSecret("")
		})
	}
}

func TestConfigDisablePeriodicTidy(t *testing.T) {
	ctx := context.Background()

	t.Run("default_false_and_toggle", func(t *testing.T) {
		b, storage := newTestBackend(t)

		mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
			"cloudflare_account_id": testAccountID,
			"cloudflare_api_token":  "parent-token",
		})
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "config",
			Storage:   storage,
		})
		if err != nil {
			t.Fatalf("read config: %v", err)
		}
		v, ok := resp.Data["disable_periodic_tidy"].(bool)
		if !ok || v {
			t.Fatalf("disable_periodic_tidy = %#v (ok=%v), want false", resp.Data["disable_periodic_tidy"], ok)
		}

		// Update to true.
		resp, err = b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "config",
			Storage:   storage,
			Data:      map[string]interface{}{"disable_periodic_tidy": true},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("update config: err=%v resp=%v", err, resp)
		}
		resp, err = b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "config",
			Storage:   storage,
		})
		if err != nil {
			t.Fatalf("read config after update: %v", err)
		}
		if v, _ := resp.Data["disable_periodic_tidy"].(bool); !v {
			t.Fatalf("disable_periodic_tidy = %#v, want true", resp.Data["disable_periodic_tidy"])
		}

		// Partial update of unrelated field preserves disable_periodic_tidy=true.
		resp, err = b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "config",
			Storage:   storage,
			Data:      map[string]interface{}{"ttl": 120},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("update ttl: err=%v resp=%v", err, resp)
		}
		resp, err = b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "config",
			Storage:   storage,
		})
		if err != nil {
			t.Fatalf("read config after ttl update: %v", err)
		}
		if v, _ := resp.Data["disable_periodic_tidy"].(bool); !v {
			t.Fatalf("disable_periodic_tidy was reset on unrelated update: %#v", resp.Data["disable_periodic_tidy"])
		}
	})

	t.Run("legacy_stored_config_without_field_reads_false", func(t *testing.T) {
		b, storage := newTestBackend(t)

		legacyJSON := `{"cloudflare_account_id":"` + testAccountID + `","cloudflare_api_token":"parent-token","ttl":3600000000000,"max_ttl":86400000000000}`
		if err := storage.Put(ctx, &logical.StorageEntry{
			Key:   configStoragePath,
			Value: []byte(legacyJSON),
		}); err != nil {
			t.Fatalf("put legacy config: %v", err)
		}

		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "config",
			Storage:   storage,
		})
		if err != nil {
			t.Fatalf("read legacy config: %v", err)
		}
		v, ok := resp.Data["disable_periodic_tidy"].(bool)
		if !ok || v {
			t.Fatalf("legacy config disable_periodic_tidy = %#v (ok=%v), want false", resp.Data["disable_periodic_tidy"], ok)
		}
	})
}

// TestConfigWriteValidationOAuth covers the account context's second
// credential form: the OAuth client fields, which exclude a parent API token.
func TestConfigWriteValidationOAuth(t *testing.T) {
	with := func(overrides map[string]interface{}) map[string]interface{} {
		data := oauthConfigData()
		for k, v := range overrides {
			if v == nil {
				delete(data, k)
			} else {
				data[k] = v
			}
		}
		return data
	}
	cases := []struct {
		name    string
		data    map[string]interface{}
		wantErr bool
	}{
		{"oauth only", with(nil), false},
		{"oauth with user token", with(map[string]interface{}{"cloudflare_user_api_token": "u"}), false},
		{"oauth and api token", with(map[string]interface{}{"cloudflare_api_token": "t"}), true},
		{"without account_id", with(map[string]interface{}{"cloudflare_account_id": nil}), true},
		{"without client secret", with(map[string]interface{}{"oauth_client_secret": nil}), true},
		{"without redirect uri", with(map[string]interface{}{"oauth_redirect_uri": nil}), true},
		{"http redirect uri", with(map[string]interface{}{"oauth_redirect_uri": "http://openbao.example.com/v1/cloudflare/config/oauth/callback"}), true},
		{"redirect uri without host", with(map[string]interface{}{"oauth_redirect_uri": "https:///callback"}), true},
		{"redirect uri with fragment", with(map[string]interface{}{"oauth_redirect_uri": testOAuthRedirectURI + "#x"}), true},
		{"without scopes", with(map[string]interface{}{"oauth_scopes": nil}), true},
		{"scope with a space", with(map[string]interface{}{"oauth_scopes": []string{"two words"}}), true},
		{"oauth fields without client id", with(map[string]interface{}{"oauth_client_id": nil}), true},
		{"static token with a stray oauth field", map[string]interface{}{"cloudflare_account_id": testAccountID, "cloudflare_api_token": "t", "oauth_scopes": "account-api-tokens.write"}, true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			b, storage := newTestBackend(t)
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.CreateOperation,
				Path:      "config",
				Storage:   storage,
				Data:      c.data,
			})
			if err != nil {
				t.Fatalf("unexpected hard error: %v", err)
			}
			gotErr := resp != nil && resp.IsError()
			if gotErr != c.wantErr {
				t.Fatalf("wantErr=%v gotErr=%v (resp=%v)", c.wantErr, gotErr, resp)
			}
		})
	}
}

// TestConfigReadOAuthFields verifies a read returns the OAuth settings with
// the client secret masked, and reports no grant before any consent.
func TestConfigReadOAuthFields(t *testing.T) {
	ctx := context.Background()
	b, storage := newTestBackend(t)
	mustWrite(t, ctx, b, storage, "config", oauthConfigData())

	resp, err := b.HandleRequest(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "config", Storage: storage})
	if err != nil || resp == nil {
		t.Fatalf("read: err=%v resp=%v", err, resp)
	}
	if resp.Data["oauth_client_secret"] != redactedToken {
		t.Fatalf("oauth_client_secret = %q, want the fixed mask", resp.Data["oauth_client_secret"])
	}
	if resp.Data["oauth_client_id"] != testOAuthClientID || resp.Data["oauth_redirect_uri"] != testOAuthRedirectURI {
		t.Fatalf("oauth client fields not returned: %#v", resp.Data)
	}
	scopes, _ := resp.Data["oauth_scopes"].([]string)
	if strings.Join(scopes, ",") != "account-api-tokens.write,workers-r2-bucket-item.write" {
		t.Fatalf("oauth_scopes = %#v", resp.Data["oauth_scopes"])
	}
	if authorized, ok := resp.Data["oauth_authorized"].(bool); !ok || authorized {
		t.Fatalf("oauth_authorized = %#v, want false", resp.Data["oauth_authorized"])
	}
	if resp.Data["cloudflare_api_token"] != "" {
		t.Fatalf("cloudflare_api_token = %q, want empty in oauth mode", resp.Data["cloudflare_api_token"])
	}
}

// TestConfigChangeClearsOAuthGrant verifies a grant is dropped exactly when it
// no longer matches the configuration it was approved for: a different account,
// a different client, different scopes, OAuth mode turned off, or the config
// deleted.
func TestConfigChangeClearsOAuthGrant(t *testing.T) {
	cases := []struct {
		name      string
		op        logical.Operation
		data      map[string]interface{}
		wantGrant bool
	}{
		{"unrelated field keeps the grant", logical.UpdateOperation, map[string]interface{}{"ttl": 120}, true},
		{"new client secret keeps the grant", logical.UpdateOperation, map[string]interface{}{"oauth_client_secret": "another-secret"}, true},
		{"same scopes rewritten keep the grant", logical.UpdateOperation, map[string]interface{}{"oauth_scopes": "account-api-tokens.write,workers-r2-bucket-item.write"}, true},
		{"same account id rewritten keeps the grant", logical.UpdateOperation, map[string]interface{}{"cloudflare_account_id": testAccountID}, true},
		{"different account id", logical.UpdateOperation, map[string]interface{}{"cloudflare_account_id": "fedcba9876543210fedcba9876543210"}, false},
		{"different client id", logical.UpdateOperation, map[string]interface{}{"oauth_client_id": "another-client"}, false},
		{"different scopes", logical.UpdateOperation, map[string]interface{}{"oauth_scopes": "account-api-tokens.write"}, false},
		{"oauth mode turned off", logical.UpdateOperation, map[string]interface{}{"oauth_client_id": "", "cloudflare_api_token": "parent"}, false},
		{"config deleted", logical.DeleteOperation, nil, false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			oauth := newFakeOAuthServer(t)
			b, storage, _ := newOAuthTestBackend(t, "http://127.0.0.1:0", oauth)
			authorizeOAuth(t, b, storage)

			resp, err := b.HandleRequest(ctx, &logical.Request{Operation: c.op, Path: "config", Storage: storage, Data: c.data})
			if err != nil || (resp != nil && resp.IsError()) {
				t.Fatalf("config %s: err=%v resp=%v", c.op, err, resp)
			}
			if got := storedRefreshToken(t, storage) != ""; got != c.wantGrant {
				t.Fatalf("grant stored = %v, want %v", got, c.wantGrant)
			}
		})
	}

	t.Run("turning oauth mode off drops the client secret", func(t *testing.T) {
		ctx := context.Background()
		b, storage := newTestBackend(t)
		mustWrite(t, ctx, b, storage, "config", oauthConfigData())
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation, Path: "config", Storage: storage,
			Data: map[string]interface{}{"oauth_client_id": "", "cloudflare_api_token": "parent"},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("config update: err=%v resp=%v", err, resp)
		}
		entry, err := storage.Get(ctx, "config")
		if err != nil || entry == nil {
			t.Fatalf("get config: err=%v entry=%v", err, entry)
		}
		if strings.Contains(string(entry.Value), testOAuthClientSecret) || strings.Contains(string(entry.Value), "oauth_") {
			t.Fatalf("stored config still holds oauth settings: %s", entry.Value)
		}
	})

	t.Run("a config change cancels a pending authorization", func(t *testing.T) {
		ctx := context.Background()
		oauth := newFakeOAuthServer(t)
		b, storage, _ := newOAuthTestBackend(t, "http://127.0.0.1:0", oauth)
		authorizeOAuth(t, b, storage)
		u, _ := oauthStart(t, b, storage)

		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation, Path: "config", Storage: storage,
			Data: map[string]interface{}{"oauth_scopes": "account-api-tokens.write"},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("config update: err=%v resp=%v", err, resp)
		}
		// The consent URL handed out before the change asked for the old scopes.
		if status, _ := oauthCallback(t, b, storage, map[string]interface{}{"state": u.Query().Get("state"), "code": testOAuthCode}); status != http.StatusBadRequest {
			t.Fatalf("callback for a cancelled authorization: status = %d, want 400", status)
		}
	})
}

func TestConfigVerifyConnection(t *testing.T) {
	const (
		otherAccountID = "fedcba9876543210fedcba9876543210"
		testPolicies   = `[{"permission_groups":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`
	)

	listOK := `{"success":true,"result":[],"result_info":{"page":1,"per_page":50,"count":0,"total_count":150,"total_pages":3}}`

	t.Run("default_false_and_explicit_false_make_no_cloudflare_call", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			data map[string]interface{}
		}{
			{
				name: "omitted",
				data: map[string]interface{}{
					"cloudflare_account_id":     testAccountID,
					"cloudflare_api_token":      "acct-token",
					"cloudflare_user_api_token": "user-token",
				},
			},
			{
				name: "explicit_false",
				data: map[string]interface{}{
					"cloudflare_account_id":     testAccountID,
					"cloudflare_api_token":      "acct-token",
					"cloudflare_user_api_token": "user-token",
					"verify_connection":         false,
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var calls atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					writeEnvelope(w, http.StatusOK, listOK)
				}))
				defer srv.Close()

				b, storage := newTestBackendWithAPI(t, srv.URL)
				resp, err := b.HandleRequest(context.Background(), &logical.Request{
					Operation: logical.CreateOperation,
					Path:      "config",
					Storage:   storage,
					Data:      tc.data,
				})
				if err != nil || (resp != nil && resp.IsError()) {
					t.Fatalf("config create: err=%v resp=%v", err, resp)
				}
				if got := calls.Load(); got != 0 {
					t.Fatalf("cloudflare calls = %d, want 0", got)
				}
			})
		}
	})

	t.Run("checks_page_1_per_static_token_and_never_stores_or_returns_flag", func(t *testing.T) {
		var mu sync.Mutex
		type reqRecord struct {
			method string
			path   string
			page   string
			auth   string
		}
		var reqs []reqRecord

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			reqs = append(reqs, reqRecord{
				method: r.Method,
				path:   r.URL.Path,
				page:   r.URL.Query().Get("page"),
				auth:   r.Header.Get("Authorization"),
			})
			mu.Unlock()
			writeEnvelope(w, http.StatusOK, listOK)
		}))
		defer srv.Close()

		ctx := context.Background()
		b, storage := newTestBackendWithAPI(t, srv.URL)

		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.CreateOperation,
			Path:      "config",
			Storage:   storage,
			Data: map[string]interface{}{
				"cloudflare_account_id":     testAccountID,
				"cloudflare_api_token":      "acct-good-token",
				"cloudflare_user_api_token": "user-good-token",
				"verify_connection":         true,
			},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("config create: err=%v resp=%v", err, resp)
		}
		if resp != nil && len(resp.Warnings) > 0 {
			t.Fatalf("unexpected warnings for static tokens: %v", resp.Warnings)
		}

		// Exactly one page-1 call per static token, even though total_pages is 3.
		mu.Lock()
		gotReqs := append([]reqRecord(nil), reqs...)
		mu.Unlock()
		if len(gotReqs) != 2 {
			t.Fatalf("got %d requests (%+v), want 2", len(gotReqs), gotReqs)
		}
		if gotReqs[0].method != http.MethodGet || gotReqs[0].path != "/accounts/"+testAccountID+"/tokens" || gotReqs[0].page != "1" || gotReqs[0].auth != "Bearer acct-good-token" {
			t.Fatalf("account request = %+v", gotReqs[0])
		}
		if gotReqs[1].method != http.MethodGet || gotReqs[1].path != "/user/tokens" || gotReqs[1].page != "1" || gotReqs[1].auth != "Bearer user-good-token" {
			t.Fatalf("user request = %+v", gotReqs[1])
		}

		// verify_connection must never appear on read or in storage.
		readResp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "config",
			Storage:   storage,
		})
		if err != nil || readResp == nil {
			t.Fatalf("config read: err=%v resp=%v", err, readResp)
		}
		if _, exists := readResp.Data["verify_connection"]; exists {
			t.Fatalf("verify_connection appeared in config read: %#v", readResp.Data)
		}
		entry, err := storage.Get(ctx, configStoragePath)
		if err != nil || entry == nil {
			t.Fatalf("storage get: err=%v entry=%v", err, entry)
		}
		if strings.Contains(string(entry.Value), "verify_connection") {
			t.Fatalf("verify_connection persisted in storage: %s", entry.Value)
		}

		// Partial update of non-credential field with verify_connection=true still
		// checks the merged static tokens from storage.
		mu.Lock()
		reqs = nil
		mu.Unlock()
		resp, err = b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "config",
			Storage:   storage,
			Data: map[string]interface{}{
				"ttl":               120,
				"verify_connection": true,
			},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("config update: err=%v resp=%v", err, resp)
		}
		mu.Lock()
		updateCount := len(reqs)
		mu.Unlock()
		if updateCount != 2 {
			t.Fatalf("update checked %d tokens, want 2", updateCount)
		}
	})

	t.Run("bad_token_names_context_sanitizes_errors_and_leaves_storage_unchanged", func(t *testing.T) {
		const (
			badAccountToken = "secret-bad-account-token-sentinel"
			badUserToken    = "secret-bad-user-token-sentinel"
			upstreamMsg     = "UPSTREAM-ERROR-TEXT-MUST-NOT-LEAK"
		)

		cases := []struct {
			name        string
			data        map[string]interface{}
			wantContext string
			wantCode    string
			badTokens   []string
			nonJSON     bool
		}{
			{
				name: "bad_account_token_json_error",
				data: map[string]interface{}{
					"cloudflare_account_id": testAccountID,
					"cloudflare_api_token":  badAccountToken,
					"verify_connection":     true,
				},
				wantContext: "account",
				wantCode:    "code 10000",
				badTokens:   []string{badAccountToken},
			},
			{
				name: "bad_user_token_when_account_succeeds",
				data: map[string]interface{}{
					"cloudflare_account_id":     testAccountID,
					"cloudflare_api_token":      "good-acct-token",
					"cloudflare_user_api_token": badUserToken,
					"verify_connection":         true,
				},
				wantContext: "user",
				wantCode:    "code 9109",
				badTokens:   []string{badUserToken, "good-acct-token"},
			},
			{
				name: "bad_account_token_non_json_body",
				data: map[string]interface{}{
					"cloudflare_account_id": testAccountID,
					"cloudflare_api_token":  badAccountToken,
					"verify_connection":     true,
				},
				wantContext: "account",
				badTokens:   []string{badAccountToken},
				nonJSON:     true,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.Header.Get("Authorization") {
					case "Bearer good-acct-token":
						writeEnvelope(w, http.StatusOK, listOK)
					case "Bearer " + badAccountToken:
						if tc.nonJSON {
							w.WriteHeader(http.StatusBadGateway)
							_, _ = w.Write([]byte(upstreamMsg + " " + badAccountToken + " " + testAccountID))
							return
						}
						writeEnvelope(w, http.StatusUnauthorized, `{"success":false,"errors":[{"code":10000,"message":"`+upstreamMsg+` `+badAccountToken+` `+testAccountID+`"}]}`)
					case "Bearer " + badUserToken:
						writeEnvelope(w, http.StatusForbidden, `{"success":false,"errors":[{"code":9109,"message":"`+upstreamMsg+` `+badUserToken+`"}]}`)
					default:
						writeEnvelope(w, http.StatusUnauthorized, `{"success":false,"errors":[{"code":10000,"message":"unexpected"}]}`)
					}
				}))
				defer srv.Close()

				ctx := context.Background()
				b, storage := newTestBackendWithAPI(t, srv.URL)

				resp, err := b.HandleRequest(ctx, &logical.Request{
					Operation: logical.CreateOperation,
					Path:      "config",
					Storage:   storage,
					Data:      tc.data,
				})
				if err == nil {
					t.Fatalf("expected error, got resp=%#v", resp)
				}
				msg := err.Error()
				if !strings.Contains(msg, tc.wantContext) {
					t.Fatalf("error %q does not name context %q", msg, tc.wantContext)
				}
				if tc.wantCode != "" && !strings.Contains(msg, tc.wantCode) {
					t.Fatalf("error %q missing %q", msg, tc.wantCode)
				}
				for _, forbidden := range append([]string{upstreamMsg, testAccountID, srv.URL}, tc.badTokens...) {
					if strings.Contains(msg, forbidden) {
						t.Fatalf("error %q leaked forbidden substring %q", msg, forbidden)
					}
				}

				// Storage must remain empty on failed create.
				entry, getErr := storage.Get(ctx, configStoragePath)
				if getErr != nil {
					t.Fatalf("storage get: %v", getErr)
				}
				if entry != nil {
					t.Fatalf("expected no stored config after failed verify, got %s", entry.Value)
				}
			})
		}
	})

	t.Run("bad_token_update_leaves_existing_config_and_oauth_grant_unchanged", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeEnvelope(w, http.StatusUnauthorized, `{"success":false,"errors":[{"code":10000,"message":"bad token"}]}`)
		}))
		defer srv.Close()

		t.Run("switching_off_oauth_to_bad_static_token", func(t *testing.T) {
			ctx := context.Background()
			oauth := newFakeOAuthServer(t)
			b, storage, _ := newOAuthTestBackend(t, srv.URL, oauth)
			authorizeOAuth(t, b, storage)

			origGrant := storedRefreshToken(t, storage)
			if origGrant == "" {
				t.Fatal("expected stored oauth grant before update")
			}

			_, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.UpdateOperation,
				Path:      "config",
				Storage:   storage,
				Data: map[string]interface{}{
					"oauth_client_id":      "",
					"cloudflare_api_token": "bad-static-token",
					"verify_connection":    true,
				},
			})
			if err == nil || !strings.Contains(err.Error(), "account") {
				t.Fatalf("expected account verification error, got %v", err)
			}

			cfg, err := getConfig(ctx, storage)
			if err != nil || cfg == nil {
				t.Fatalf("getConfig: err=%v cfg=%v", err, cfg)
			}
			if !cfg.oauthEnabled() || cfg.APIToken != "" {
				t.Fatalf("existing oauth config was mutated: %+v", cfg)
			}
			if got := storedRefreshToken(t, storage); got != origGrant {
				t.Fatalf("oauth grant changed: got %q, want %q", got, origGrant)
			}
		})

		t.Run("oauth_scope_change_with_bad_user_token", func(t *testing.T) {
			ctx := context.Background()
			oauth := newFakeOAuthServer(t)
			b, storage, _ := newOAuthTestBackend(t, srv.URL, oauth)
			authorizeOAuth(t, b, storage)

			origGrant := storedRefreshToken(t, storage)

			_, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.UpdateOperation,
				Path:      "config",
				Storage:   storage,
				Data: map[string]interface{}{
					"oauth_scopes":              "account-api-tokens.write",
					"cloudflare_user_api_token": "bad-user-token",
					"verify_connection":         true,
				},
			})
			if err == nil || !strings.Contains(err.Error(), "user") {
				t.Fatalf("expected user verification error, got %v", err)
			}

			cfg, err := getConfig(ctx, storage)
			if err != nil || cfg == nil {
				t.Fatalf("getConfig: err=%v cfg=%v", err, cfg)
			}
			if len(cfg.OAuthScopes) != 2 || cfg.UserAPIToken != "" {
				t.Fatalf("existing oauth config was mutated: %+v", cfg)
			}
			if got := storedRefreshToken(t, storage); got != origGrant {
				t.Fatalf("oauth grant changed: got %q, want %q", got, origGrant)
			}
		})
	})

	t.Run("oauth_mode_skips_account_with_warning_and_checks_user_token", func(t *testing.T) {
		t.Run("oauth_only", func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				writeEnvelope(w, http.StatusOK, listOK)
			}))
			defer srv.Close()

			ctx := context.Background()
			b, storage := newTestBackendWithAPI(t, srv.URL)
			data := oauthConfigData()
			data["verify_connection"] = true

			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.CreateOperation,
				Path:      "config",
				Storage:   storage,
				Data:      data,
			})
			if err != nil || resp == nil || resp.IsError() {
				t.Fatalf("config create: err=%v resp=%#v", err, resp)
			}
			if got := calls.Load(); got != 0 {
				t.Fatalf("cloudflare calls = %d, want 0 in oauth-only mode", got)
			}
			if len(resp.Warnings) != 1 || !strings.Contains(resp.Warnings[0], "account") || !strings.Contains(resp.Warnings[0], "oauth") {
				t.Fatalf("warnings = %#v, want account/oauth skip warning", resp.Warnings)
			}
			cfg, err := getConfig(ctx, storage)
			if err != nil || cfg == nil || !cfg.oauthEnabled() {
				t.Fatalf("oauth config not stored: err=%v cfg=%+v", err, cfg)
			}
		})

		t.Run("oauth_with_static_user_token", func(t *testing.T) {
			var mu sync.Mutex
			var paths []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				paths = append(paths, r.URL.Path)
				mu.Unlock()
				if r.Header.Get("Authorization") != "Bearer good-user-token" {
					writeEnvelope(w, http.StatusUnauthorized, `{"success":false,"errors":[{"code":10000}]}`)
					return
				}
				writeEnvelope(w, http.StatusOK, listOK)
			}))
			defer srv.Close()

			ctx := context.Background()
			b, storage := newTestBackendWithAPI(t, srv.URL)
			data := oauthConfigData()
			data["cloudflare_user_api_token"] = "good-user-token"
			data["verify_connection"] = true

			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.CreateOperation,
				Path:      "config",
				Storage:   storage,
				Data:      data,
			})
			if err != nil || resp == nil || resp.IsError() {
				t.Fatalf("config create: err=%v resp=%#v", err, resp)
			}
			mu.Lock()
			gotPaths := append([]string(nil), paths...)
			mu.Unlock()
			if len(gotPaths) != 1 || gotPaths[0] != "/user/tokens" {
				t.Fatalf("called paths = %v, want [/user/tokens]", gotPaths)
			}
			if len(resp.Warnings) != 1 || !strings.Contains(resp.Warnings[0], "account") {
				t.Fatalf("warnings = %#v, want account skip warning", resp.Warnings)
			}
			cfg, err := getConfig(ctx, storage)
			if err != nil || cfg == nil || cfg.UserAPIToken != "good-user-token" || !cfg.oauthEnabled() {
				t.Fatalf("config not stored properly: err=%v cfg=%+v", err, cfg)
			}
		})
	})

	t.Run("releases_lock_during_cloudflare_call_allowing_role_write", func(t *testing.T) {
		checkStarted := make(chan struct{})
		releaseCheck := make(chan struct{})

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(checkStarted)
			<-releaseCheck
			writeEnvelope(w, http.StatusOK, listOK)
		}))
		defer srv.Close()

		ctx := context.Background()
		b, storage := newTestBackendWithAPI(t, srv.URL)

		type result struct {
			resp *logical.Response
			err  error
		}
		done := make(chan result, 1)
		go func() {
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.CreateOperation,
				Path:      "config",
				Storage:   storage,
				Data: map[string]interface{}{
					"cloudflare_account_id": testAccountID,
					"cloudflare_api_token":  "acct-token",
					"verify_connection":     true,
				},
			})
			done <- result{resp, err}
		}()

		select {
		case <-checkStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for verify_connection Cloudflare call")
		}

		// Writing a role requires b.lock.Lock(); completing while verify_connection
		// is blocked proves b.lock was released before the Cloudflare call.
		roleDone := make(chan error, 1)
		go func() {
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.CreateOperation,
				Path:      "role/concurrent",
				Storage:   storage,
				Data: map[string]interface{}{
					"token_type": tokenTypeAccount,
					"policies":   testPolicies,
				},
			})
			if err == nil && resp != nil && resp.IsError() {
				err = resp.Error()
			}
			roleDone <- err
		}()

		select {
		case err := <-roleDone:
			if err != nil {
				close(releaseCheck)
				t.Fatalf("concurrent role write failed: %v", err)
			}
		case <-time.After(5 * time.Second):
			close(releaseCheck)
			t.Fatal("role write blocked while verify_connection was waiting on Cloudflare")
		}

		close(releaseCheck)
		res := <-done
		if res.err != nil || (res.resp != nil && res.resp.IsError()) {
			t.Fatalf("config create: err=%v resp=%v", res.err, res.resp)
		}
	})

	t.Run("concurrent_credential_or_account_id_change_returns_409", func(t *testing.T) {
		cases := []struct {
			name            string
			initialConfig   map[string]interface{}
			inFlightOp      logical.Operation
			inFlightData    map[string]interface{}
			concurrentOp    logical.Operation
			concurrentData  map[string]interface{}
			assertPersisted func(t *testing.T, cfg *cloudflareConfig)
		}{
			{
				name: "api_token_changed",
				initialConfig: map[string]interface{}{
					"cloudflare_account_id": testAccountID,
					"cloudflare_api_token":  "initial-token",
				},
				inFlightOp: logical.UpdateOperation,
				inFlightData: map[string]interface{}{
					"cloudflare_api_token": "verified-token",
					"verify_connection":    true,
				},
				concurrentOp: logical.UpdateOperation,
				concurrentData: map[string]interface{}{
					"cloudflare_api_token": "concurrent-token",
				},
				assertPersisted: func(t *testing.T, cfg *cloudflareConfig) {
					t.Helper()
					if cfg == nil || cfg.APIToken != "concurrent-token" {
						t.Fatalf("stored config = %+v, want APIToken=concurrent-token", cfg)
					}
				},
			},
			{
				name: "account_id_changed",
				initialConfig: map[string]interface{}{
					"cloudflare_account_id": testAccountID,
					"cloudflare_api_token":  "initial-token",
				},
				inFlightOp: logical.UpdateOperation,
				inFlightData: map[string]interface{}{
					"cloudflare_api_token": "verified-token",
					"verify_connection":    true,
				},
				concurrentOp: logical.UpdateOperation,
				concurrentData: map[string]interface{}{
					"cloudflare_account_id": otherAccountID,
				},
				assertPersisted: func(t *testing.T, cfg *cloudflareConfig) {
					t.Helper()
					if cfg == nil || cfg.AccountID != otherAccountID || cfg.APIToken != "initial-token" {
						t.Fatalf("stored config = %+v, want AccountID=%s APIToken=initial-token", cfg, otherAccountID)
					}
				},
			},
			{
				name: "user_token_changed",
				initialConfig: map[string]interface{}{
					"cloudflare_account_id":     testAccountID,
					"cloudflare_api_token":      "initial-token",
					"cloudflare_user_api_token": "initial-user",
				},
				inFlightOp: logical.UpdateOperation,
				inFlightData: map[string]interface{}{
					"cloudflare_api_token": "verified-token",
					"verify_connection":    true,
				},
				concurrentOp: logical.UpdateOperation,
				concurrentData: map[string]interface{}{
					"cloudflare_user_api_token": "concurrent-user",
				},
				assertPersisted: func(t *testing.T, cfg *cloudflareConfig) {
					t.Helper()
					if cfg == nil || cfg.UserAPIToken != "concurrent-user" || cfg.APIToken != "initial-token" {
						t.Fatalf("stored config = %+v, want UserAPIToken=concurrent-user APIToken=initial-token", cfg)
					}
				},
			},
			{
				name:          "concurrent_create_during_create",
				initialConfig: nil,
				inFlightOp:    logical.CreateOperation,
				inFlightData: map[string]interface{}{
					"cloudflare_account_id": testAccountID,
					"cloudflare_api_token":  "verified-token",
					"verify_connection":     true,
				},
				concurrentOp: logical.CreateOperation,
				concurrentData: map[string]interface{}{
					"cloudflare_account_id": testAccountID,
					"cloudflare_api_token":  "winner-token",
				},
				assertPersisted: func(t *testing.T, cfg *cloudflareConfig) {
					t.Helper()
					if cfg == nil || cfg.APIToken != "winner-token" {
						t.Fatalf("stored config = %+v, want APIToken=winner-token", cfg)
					}
				},
			},
			{
				name: "concurrent_delete_during_update",
				initialConfig: map[string]interface{}{
					"cloudflare_account_id": testAccountID,
					"cloudflare_api_token":  "initial-token",
				},
				inFlightOp: logical.UpdateOperation,
				inFlightData: map[string]interface{}{
					"cloudflare_api_token": "verified-token",
					"verify_connection":    true,
				},
				concurrentOp:   logical.DeleteOperation,
				concurrentData: nil,
				assertPersisted: func(t *testing.T, cfg *cloudflareConfig) {
					t.Helper()
					if cfg != nil {
						t.Fatalf("stored config = %+v, want nil after concurrent delete", cfg)
					}
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				checkStarted := make(chan struct{})
				releaseCheck := make(chan struct{})
				var startedOnce sync.Once

				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					startedOnce.Do(func() { close(checkStarted) })
					<-releaseCheck
					writeEnvelope(w, http.StatusOK, listOK)
				}))
				defer srv.Close()

				ctx := context.Background()
				b, storage := newTestBackendWithAPI(t, srv.URL)
				if tc.initialConfig != nil {
					mustWrite(t, ctx, b, storage, "config", tc.initialConfig)
				}

				type result struct {
					resp *logical.Response
					err  error
				}
				done := make(chan result, 1)
				go func() {
					resp, err := b.HandleRequest(ctx, &logical.Request{
						Operation: tc.inFlightOp,
						Path:      "config",
						Storage:   storage,
						Data:      tc.inFlightData,
					})
					done <- result{resp, err}
				}()

				select {
				case <-checkStarted:
				case <-time.After(5 * time.Second):
					t.Fatal("timed out waiting for verify_connection Cloudflare call")
				}

				resp, err := b.HandleRequest(ctx, &logical.Request{
					Operation: tc.concurrentOp,
					Path:      "config",
					Storage:   storage,
					Data:      tc.concurrentData,
				})
				if err != nil || (resp != nil && resp.IsError()) {
					close(releaseCheck)
					t.Fatalf("concurrent config %s failed: err=%v resp=%v", tc.concurrentOp, err, resp)
				}

				close(releaseCheck)
				res := <-done
				if res.resp != nil {
					t.Fatalf("expected nil response on 409 coded error, got %#v", res.resp)
				}
				var coded logical.HTTPCodedError
				if !errors.As(res.err, &coded) || coded.Code() != http.StatusConflict {
					t.Fatalf("expected HTTP 409 CodedError, got %T (%v)", res.err, res.err)
				}

				cfg, err := getConfig(ctx, storage)
				if err != nil {
					t.Fatalf("getConfig: %v", err)
				}
				tc.assertPersisted(t, cfg)
			})
		}
	})

	t.Run("concurrent_non_credential_change_remerges_without_409", func(t *testing.T) {
		checkStarted := make(chan struct{})
		releaseCheck := make(chan struct{})

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(checkStarted)
			<-releaseCheck
			writeEnvelope(w, http.StatusOK, listOK)
		}))
		defer srv.Close()

		ctx := context.Background()
		b, storage := newTestBackendWithAPI(t, srv.URL)
		mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
			"cloudflare_account_id": testAccountID,
			"cloudflare_api_token":  "initial-token",
		})

		type result struct {
			resp *logical.Response
			err  error
		}
		done := make(chan result, 1)
		go func() {
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.UpdateOperation,
				Path:      "config",
				Storage:   storage,
				Data: map[string]interface{}{
					"cloudflare_api_token": "verified-token",
					"verify_connection":    true,
				},
			})
			done <- result{resp, err}
		}()

		select {
		case <-checkStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for verify_connection Cloudflare call")
		}

		// Concurrent update to ttl and disable_periodic_tidy only (no credential or account ID change).
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "config",
			Storage:   storage,
			Data: map[string]interface{}{
				"ttl":                   300,
				"disable_periodic_tidy": true,
			},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			close(releaseCheck)
			t.Fatalf("concurrent non-credential update failed: err=%v resp=%v", err, resp)
		}

		close(releaseCheck)
		res := <-done
		if res.err != nil || (res.resp != nil && res.resp.IsError()) {
			t.Fatalf("in-flight config update failed: err=%v resp=%v", res.err, res.resp)
		}

		cfg, err := getConfig(ctx, storage)
		if err != nil || cfg == nil {
			t.Fatalf("getConfig: err=%v cfg=%v", err, cfg)
		}
		if cfg.APIToken != "verified-token" {
			t.Fatalf("APIToken = %q, want verified-token", cfg.APIToken)
		}
		if cfg.TTL != 300*time.Second || !cfg.DisablePeriodicTidy {
			t.Fatalf("concurrent non-credential update was lost on re-merge: TTL=%v DisablePeriodicTidy=%v", cfg.TTL, cfg.DisablePeriodicTidy)
		}
	})
}

func TestConfigAllowedPermissionGroups(t *testing.T) {
	const (
		pgA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		pgB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		pgC = "cccccccccccccccccccccccccccccccc"
	)

	readAllowList := func(t *testing.T, ctx context.Context, b logical.Backend, storage logical.Storage) []string {
		t.Helper()
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "config",
			Storage:   storage,
		})
		if err != nil || resp == nil {
			t.Fatalf("read config: err=%v resp=%v", err, resp)
		}
		got, ok := resp.Data["allowed_permission_groups"].([]string)
		if !ok {
			t.Fatalf("allowed_permission_groups = %#v (%T), want []string", resp.Data["allowed_permission_groups"], resp.Data["allowed_permission_groups"])
		}
		return got
	}

	t.Run("default_empty_normalize_dedup_preserve_and_clear", func(t *testing.T) {
		ctx := context.Background()
		b, storage := newTestBackend(t)

		mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
			"cloudflare_account_id": testAccountID,
			"cloudflare_api_token":  "parent-token",
		})
		if got := readAllowList(t, ctx, b, storage); len(got) != 0 {
			t.Fatalf("default allowed_permission_groups = %v, want empty", got)
		}

		// Comma-separated input with surrounding whitespace and duplicates is trimmed and deduplicated in order.
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "config",
			Storage:   storage,
			Data: map[string]interface{}{
				"allowed_permission_groups": " " + pgA + " , " + pgB + " , " + pgA + " ",
			},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("update comma list: err=%v resp=%v", err, resp)
		}
		if got, want := readAllowList(t, ctx, b, storage), []string{pgA, pgB}; !slices.Equal(got, want) {
			t.Fatalf("after comma update: got %v, want %v", got, want)
		}

		// Slice input with duplicates preserves first-seen order.
		resp, err = b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "config",
			Storage:   storage,
			Data: map[string]interface{}{
				"allowed_permission_groups": []string{pgC, pgA, pgC},
			},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("update slice list: err=%v resp=%v", err, resp)
		}
		if got, want := readAllowList(t, ctx, b, storage), []string{pgC, pgA}; !slices.Equal(got, want) {
			t.Fatalf("after slice update: got %v, want %v", got, want)
		}

		// Partial update of unrelated field preserves allowed_permission_groups.
		resp, err = b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "config",
			Storage:   storage,
			Data:      map[string]interface{}{"ttl": 120},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("partial ttl update: err=%v resp=%v", err, resp)
		}
		if got, want := readAllowList(t, ctx, b, storage), []string{pgC, pgA}; !slices.Equal(got, want) {
			t.Fatalf("after unrelated partial update: got %v, want %v", got, want)
		}

		// Explicit clear with empty slice ([]string{}), JSON empty array ([]interface{}{}), and empty string ("").
		for _, tc := range []struct {
			name  string
			value interface{}
		}{
			{name: "empty_string_slice", value: []string{}},
			{name: "empty_json_array", value: []interface{}{}},
			{name: "empty_string", value: ""},
		} {
			t.Run("clear_with_"+tc.name, func(t *testing.T) {
				resp, err := b.HandleRequest(ctx, &logical.Request{
					Operation: logical.UpdateOperation,
					Path:      "config",
					Storage:   storage,
					Data:      map[string]interface{}{"allowed_permission_groups": []string{pgA}},
				})
				if err != nil || (resp != nil && resp.IsError()) {
					t.Fatalf("set before clear: err=%v resp=%v", err, resp)
				}

				resp, err = b.HandleRequest(ctx, &logical.Request{
					Operation: logical.UpdateOperation,
					Path:      "config",
					Storage:   storage,
					Data:      map[string]interface{}{"allowed_permission_groups": tc.value},
				})
				if err != nil || (resp != nil && resp.IsError()) {
					t.Fatalf("clear with %s: err=%v resp=%v", tc.name, err, resp)
				}
				if got := readAllowList(t, ctx, b, storage); len(got) != 0 {
					t.Fatalf("after clear with %s: got %v, want empty", tc.name, got)
				}
				entry, err := storage.Get(ctx, configStoragePath)
				if err != nil || entry == nil {
					t.Fatalf("storage get: err=%v entry=%v", err, entry)
				}
				if strings.Contains(string(entry.Value), "allowed_permission_groups") {
					t.Fatalf("cleared allowed_permission_groups still present in stored JSON: %s", entry.Value)
				}
			})
		}
	})

	t.Run("rejects_blank_or_whitespace_only_ids", func(t *testing.T) {
		badInputs := []struct {
			name  string
			value interface{}
		}{
			{name: "single_empty_slice_elem", value: []string{""}},
			{name: "single_whitespace_slice_elem", value: []string{"   "}},
			{name: "tab_newline_slice_elem", value: []string{"\t\n"}},
			{name: "mixed_empty_slice_elem", value: []string{pgA, ""}},
			{name: "mixed_whitespace_slice_elem", value: []string{pgA, "   "}},
			{name: "mixed_empty_json_elem", value: []interface{}{pgA, ""}},
			{name: "whitespace_only_string", value: "   "},
			{name: "trailing_comma", value: pgA + ","},
			{name: "leading_comma", value: "," + pgA},
			{name: "double_comma", value: pgA + ",," + pgB},
			{name: "comma_only", value: ","},
		}

		for _, tc := range badInputs {
			t.Run("create_"+tc.name, func(t *testing.T) {
				ctx := context.Background()
				b, storage := newTestBackend(t)
				resp, err := b.HandleRequest(ctx, &logical.Request{
					Operation: logical.CreateOperation,
					Path:      "config",
					Storage:   storage,
					Data: map[string]interface{}{
						"cloudflare_account_id":     testAccountID,
						"cloudflare_api_token":      "parent-token",
						"allowed_permission_groups": tc.value,
					},
				})
				if err != nil {
					t.Fatalf("unexpected hard error: %v", err)
				}
				if resp == nil || !resp.IsError() {
					t.Fatalf("expected error response for %s, got %#v", tc.name, resp)
				}
			})

			t.Run("update_"+tc.name+"_preserves_existing", func(t *testing.T) {
				ctx := context.Background()
				b, storage := newTestBackend(t)
				mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
					"cloudflare_account_id":     testAccountID,
					"cloudflare_api_token":      "parent-token",
					"allowed_permission_groups": []string{pgA},
				})
				resp, err := b.HandleRequest(ctx, &logical.Request{
					Operation: logical.UpdateOperation,
					Path:      "config",
					Storage:   storage,
					Data: map[string]interface{}{
						"allowed_permission_groups": tc.value,
					},
				})
				if err != nil {
					t.Fatalf("unexpected hard error: %v", err)
				}
				if resp == nil || !resp.IsError() {
					t.Fatalf("expected error response for %s, got %#v", tc.name, resp)
				}
				if got, want := readAllowList(t, ctx, b, storage), []string{pgA}; !slices.Equal(got, want) {
					t.Fatalf("invalid update mutated stored list: got %v, want %v", got, want)
				}
			})
		}
	})

	t.Run("legacy_stored_config_without_field_reads_empty_slice", func(t *testing.T) {
		ctx := context.Background()
		b, storage := newTestBackend(t)

		legacyJSON := `{"cloudflare_account_id":"` + testAccountID + `","cloudflare_api_token":"parent-token","ttl":3600000000000,"max_ttl":86400000000000}`
		if err := storage.Put(ctx, &logical.StorageEntry{
			Key:   configStoragePath,
			Value: []byte(legacyJSON),
		}); err != nil {
			t.Fatalf("put legacy config: %v", err)
		}

		if got := readAllowList(t, ctx, b, storage); len(got) != 0 {
			t.Fatalf("legacy config allowed_permission_groups = %v, want empty", got)
		}
	})
}

func TestConfigTTLZeroNormalization(t *testing.T) {
	t.Run("rejects_max_ttl_zero_when_ttl_exceeds_default_max", func(t *testing.T) {
		ctx := context.Background()

		t.Run("create", func(t *testing.T) {
			b, storage := newTestBackend(t)
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.CreateOperation,
				Path:      "config",
				Storage:   storage,
				Data: map[string]interface{}{
					"cloudflare_account_id": testAccountID,
					"cloudflare_api_token":  "parent-token",
					"ttl":                   "36h",
					"max_ttl":               0,
				},
			})
			if err != nil {
				t.Fatalf("unexpected hard error: %v", err)
			}
			if resp == nil || !resp.IsError() || !strings.Contains(resp.Error().Error(), "ttl cannot exceed max_ttl") {
				t.Fatalf("expected ttl cannot exceed max_ttl error, got resp=%#v", resp)
			}
		})

		t.Run("update", func(t *testing.T) {
			b, storage := newTestBackend(t)
			mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
				"cloudflare_account_id": testAccountID,
				"cloudflare_api_token":  "parent-token",
				"ttl":                   "36h",
				"max_ttl":               "48h",
			})

			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.UpdateOperation,
				Path:      "config",
				Storage:   storage,
				Data:      map[string]interface{}{"max_ttl": 0},
			})
			if err != nil {
				t.Fatalf("unexpected hard error: %v", err)
			}
			if resp == nil || !resp.IsError() || !strings.Contains(resp.Error().Error(), "ttl cannot exceed max_ttl") {
				t.Fatalf("expected ttl cannot exceed max_ttl error, got resp=%#v", resp)
			}

			// Stored config must remain intact so subsequent partial updates still work.
			partialResp, partialErr := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.UpdateOperation,
				Path:      "config",
				Storage:   storage,
				Data:      map[string]interface{}{"disable_periodic_tidy": true},
			})
			if partialErr != nil || (partialResp != nil && partialResp.IsError()) {
				t.Fatalf("subsequent partial update failed: err=%v resp=%v", partialErr, partialResp)
			}
		})
	})

	t.Run("rejects_ttl_zero_when_max_ttl_below_default_ttl", func(t *testing.T) {
		ctx := context.Background()

		t.Run("create", func(t *testing.T) {
			b, storage := newTestBackend(t)
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.CreateOperation,
				Path:      "config",
				Storage:   storage,
				Data: map[string]interface{}{
					"cloudflare_account_id": testAccountID,
					"cloudflare_api_token":  "parent-token",
					"ttl":                   0,
					"max_ttl":               "30m",
				},
			})
			if err != nil {
				t.Fatalf("unexpected hard error: %v", err)
			}
			if resp == nil || !resp.IsError() || !strings.Contains(resp.Error().Error(), "ttl cannot exceed max_ttl") {
				t.Fatalf("expected ttl cannot exceed max_ttl error, got resp=%#v", resp)
			}
		})

		t.Run("update", func(t *testing.T) {
			b, storage := newTestBackend(t)
			mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
				"cloudflare_account_id": testAccountID,
				"cloudflare_api_token":  "parent-token",
				"ttl":                   "15m",
				"max_ttl":               "30m",
			})

			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.UpdateOperation,
				Path:      "config",
				Storage:   storage,
				Data:      map[string]interface{}{"ttl": 0},
			})
			if err != nil {
				t.Fatalf("unexpected hard error: %v", err)
			}
			if resp == nil || !resp.IsError() || !strings.Contains(resp.Error().Error(), "ttl cannot exceed max_ttl") {
				t.Fatalf("expected ttl cannot exceed max_ttl error, got resp=%#v", resp)
			}

			partialResp, partialErr := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.UpdateOperation,
				Path:      "config",
				Storage:   storage,
				Data:      map[string]interface{}{"disable_periodic_tidy": true},
			})
			if partialErr != nil || (partialResp != nil && partialResp.IsError()) {
				t.Fatalf("subsequent partial update failed: err=%v resp=%v", partialErr, partialResp)
			}
		})
	})

	t.Run("valid_zero_resets_persist_and_read_back_defaults", func(t *testing.T) {
		ctx := context.Background()
		b, storage := newTestBackend(t)

		mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
			"cloudflare_account_id": testAccountID,
			"cloudflare_api_token":  "parent-token",
			"ttl":                   0,
			"max_ttl":               0,
		})
		readResp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "config",
			Storage:   storage,
		})
		if err != nil || readResp == nil {
			t.Fatalf("read after zero create: err=%v resp=%v", err, readResp)
		}
		if readResp.Data["ttl"] != int64(defaultTTL.Seconds()) || readResp.Data["max_ttl"] != int64(defaultMax.Seconds()) {
			t.Fatalf("got ttl=%v max_ttl=%v, want (%d, %d)", readResp.Data["ttl"], readResp.Data["max_ttl"], int64(defaultTTL.Seconds()), int64(defaultMax.Seconds()))
		}
		rawEntry, err := storage.Get(ctx, configStoragePath)
		if err != nil || rawEntry == nil {
			t.Fatalf("raw storage.Get: err=%v entry=%v", err, rawEntry)
		}
		var stored cloudflareConfig
		if err := rawEntry.DecodeJSON(&stored); err != nil {
			t.Fatalf("DecodeJSON: %v", err)
		}
		if stored.TTL != defaultTTL || stored.MaxTTL != defaultMax {
			t.Fatalf("persisted zero values were not normalized: got (%s, %s), want (%s, %s)", stored.TTL, stored.MaxTTL, defaultTTL, defaultMax)
		}

		// Raise ttl to 12h and max_ttl to 36h, then reset max_ttl=0 -> 24h.
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "config",
			Storage:   storage,
			Data:      map[string]interface{}{"ttl": "12h", "max_ttl": "36h"},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("update ttl=12h max_ttl=36h: err=%v resp=%v", err, resp)
		}
		resp, err = b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "config",
			Storage:   storage,
			Data:      map[string]interface{}{"max_ttl": 0},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("reset max_ttl=0: err=%v resp=%v", err, resp)
		}
		cfg, err := getConfig(ctx, storage)
		if err != nil {
			t.Fatalf("getConfig: %v", err)
		}
		if cfg.TTL != 12*time.Hour || cfg.MaxTTL != defaultMax {
			t.Fatalf("after max_ttl=0 reset got (%s, %s), want (12h, 24h)", cfg.TTL, cfg.MaxTTL)
		}

		// Set ttl=30m and max_ttl=2h, then reset ttl=0 -> 1h.
		resp, err = b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "config",
			Storage:   storage,
			Data:      map[string]interface{}{"ttl": "30m", "max_ttl": "2h"},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("update ttl=30m max_ttl=2h: err=%v resp=%v", err, resp)
		}
		resp, err = b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "config",
			Storage:   storage,
			Data:      map[string]interface{}{"ttl": 0},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("reset ttl=0: err=%v resp=%v", err, resp)
		}
		cfg, err = getConfig(ctx, storage)
		if err != nil {
			t.Fatalf("getConfig: %v", err)
		}
		if cfg.TTL != defaultTTL || cfg.MaxTTL != 2*time.Hour {
			t.Fatalf("after ttl=0 reset got (%s, %s), want (1h, 2h)", cfg.TTL, cfg.MaxTTL)
		}
	})

	t.Run("already_affected_configs_can_be_repaired", func(t *testing.T) {
		cases := []struct {
			name       string
			storedJSON string
			repairData map[string]interface{}
			wantTTL    int64
			wantMaxTTL int64
		}{
			{
				name:       "ttl_36h_max_ttl_0_repaired_with_max_ttl_48h",
				storedJSON: `{"cloudflare_account_id":"` + testAccountID + `","cloudflare_api_token":"parent-token","ttl":129600000000000,"max_ttl":0}`,
				repairData: map[string]interface{}{"max_ttl": "48h"},
				wantTTL:    int64((36 * time.Hour).Seconds()),
				wantMaxTTL: int64((48 * time.Hour).Seconds()),
			},
			{
				name:       "ttl_36h_max_ttl_0_repaired_with_ttl_12h",
				storedJSON: `{"cloudflare_account_id":"` + testAccountID + `","cloudflare_api_token":"parent-token","ttl":129600000000000,"max_ttl":0}`,
				repairData: map[string]interface{}{"ttl": "12h"},
				wantTTL:    int64((12 * time.Hour).Seconds()),
				wantMaxTTL: int64(defaultMax.Seconds()),
			},
			{
				name:       "ttl_0_max_ttl_30m_repaired_with_ttl_15m",
				storedJSON: `{"cloudflare_account_id":"` + testAccountID + `","cloudflare_api_token":"parent-token","ttl":0,"max_ttl":1800000000000}`,
				repairData: map[string]interface{}{"ttl": "15m"},
				wantTTL:    int64((15 * time.Minute).Seconds()),
				wantMaxTTL: int64((30 * time.Minute).Seconds()),
			},
			{
				name:       "ttl_0_max_ttl_30m_repaired_with_max_ttl_2h",
				storedJSON: `{"cloudflare_account_id":"` + testAccountID + `","cloudflare_api_token":"parent-token","ttl":0,"max_ttl":1800000000000}`,
				repairData: map[string]interface{}{"max_ttl": "2h"},
				wantTTL:    int64(defaultTTL.Seconds()),
				wantMaxTTL: int64((2 * time.Hour).Seconds()),
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ctx := context.Background()
				b, storage := newTestBackend(t)
				if err := storage.Put(ctx, &logical.StorageEntry{
					Key:   configStoragePath,
					Value: []byte(tc.storedJSON),
				}); err != nil {
					t.Fatalf("put affected config: %v", err)
				}

				resp, err := b.HandleRequest(ctx, &logical.Request{
					Operation: logical.UpdateOperation,
					Path:      "config",
					Storage:   storage,
					Data:      tc.repairData,
				})
				if err != nil || (resp != nil && resp.IsError()) {
					t.Fatalf("repair update failed: err=%v resp=%v", err, resp)
				}

				readResp, err := b.HandleRequest(ctx, &logical.Request{
					Operation: logical.ReadOperation,
					Path:      "config",
					Storage:   storage,
				})
				if err != nil || readResp == nil {
					t.Fatalf("read after repair: err=%v resp=%v", err, readResp)
				}
				if readResp.Data["ttl"] != tc.wantTTL || readResp.Data["max_ttl"] != tc.wantMaxTTL {
					t.Fatalf("got (%v, %v), want (%d, %d)", readResp.Data["ttl"], readResp.Data["max_ttl"], tc.wantTTL, tc.wantMaxTTL)
				}

				partialResp, partialErr := b.HandleRequest(ctx, &logical.Request{
					Operation: logical.UpdateOperation,
					Path:      "config",
					Storage:   storage,
					Data:      map[string]interface{}{"disable_periodic_tidy": true},
				})
				if partialErr != nil || (partialResp != nil && partialResp.IsError()) {
					t.Fatalf("partial update after repair failed: err=%v resp=%v", partialErr, partialResp)
				}
			})
		}
	})
}
