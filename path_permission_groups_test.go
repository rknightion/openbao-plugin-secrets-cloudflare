package cloudflaresecrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/openbao/openbao/sdk/v2/helper/consts"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/prometheus/client_golang/prometheus"
)

func TestPermissionGroups_ContextsAndFiltering(t *testing.T) {
	const (
		accountParent = "account-parent-token"
		userParent    = "user-parent-token"
	)

	var (
		mu       sync.Mutex
		requests []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.RequestURI()+" bearer="+strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		mu.Unlock()

		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch r.URL.Path {
		case "/accounts/" + testAccountID + "/tokens/permission_groups":
			if bearer != accountParent {
				writeEnvelope(w, http.StatusUnauthorized, `{"success":false,"errors":[{"code":10000,"message":"bad token"}]}`)
				return
			}
			writeEnvelope(w, http.StatusOK, `{
				"success": true,
				"result": [
					{"id":"pg-1","name":"DNS Read","scopes":["com.cloudflare.api.account.zone"],"is_selectable":true},
					{"id":"pg-2","name":"Zone Read","scopes":["com.cloudflare.api.account.zone"],"is_selectable":true},
					{"id":"pg-3","name":"Legacy Internal","scopes":null,"is_selectable":false}
				]
			}`)
		case "/user/tokens/permission_groups":
			if bearer != userParent {
				writeEnvelope(w, http.StatusUnauthorized, `{"success":false,"errors":[{"code":10000,"message":"bad token"}]}`)
				return
			}
			writeEnvelope(w, http.StatusOK, `{
				"success": true,
				"result": [
					{"id":"upg-1","name":"User Details Read","scopes":["com.cloudflare.api.user"],"is_selectable":true}
				]
			}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"not found"}]}`)
		}
	}))
	defer srv.Close()

	b, storage := newTestBackendWithAPI(t, srv.URL)
	ctx := context.Background()
	mustWrite(t, ctx, b, storage, "config", map[string]any{
		"cloudflare_account_id":     testAccountID,
		"cloudflare_api_token":      accountParent,
		"cloudflare_user_api_token": userParent,
	})

	t.Run("account_default_returns_all_fields", func(t *testing.T) {
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "permission-groups",
			Storage:   storage,
		})
		if err != nil || resp == nil || resp.IsError() {
			t.Fatalf("read permission-groups: err=%v resp=%v", err, resp)
		}
		if resp.Data["token_type"] != tokenTypeAccount {
			t.Fatalf("token_type = %v, want %q", resp.Data["token_type"], tokenTypeAccount)
		}
		groups, ok := resp.Data["permission_groups"].([]map[string]any)
		if !ok {
			t.Fatalf("permission_groups type = %T, want []map[string]any", resp.Data["permission_groups"])
		}
		want := []map[string]any{
			{
				"id":            "pg-1",
				"name":          "DNS Read",
				"scopes":        []string{"com.cloudflare.api.account.zone"},
				"is_selectable": true,
			},
			{
				"id":            "pg-2",
				"name":          "Zone Read",
				"scopes":        []string{"com.cloudflare.api.account.zone"},
				"is_selectable": true,
			},
			{
				"id":            "pg-3",
				"name":          "Legacy Internal",
				"scopes":        []string{},
				"is_selectable": false,
			},
		}
		if !reflect.DeepEqual(groups, want) {
			t.Fatalf("groups = %#v, want %#v", groups, want)
		}
	})

	t.Run("name_filter_is_case_insensitive_substring_and_local", func(t *testing.T) {
		mu.Lock()
		before := len(requests)
		mu.Unlock()

		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "permission-groups",
			Storage:   storage,
			Data:      map[string]any{"name": "read"},
		})
		if err != nil || resp == nil || resp.IsError() {
			t.Fatalf("read permission-groups with filter: err=%v resp=%v", err, resp)
		}
		groups := resp.Data["permission_groups"].([]map[string]any)
		if len(groups) != 2 || groups[0]["id"] != "pg-1" || groups[1]["id"] != "pg-2" {
			t.Fatalf("filtered groups = %#v, want pg-1 and pg-2", groups)
		}

		// No query parameters should be forwarded to Cloudflare.
		mu.Lock()
		lastReq := requests[len(requests)-1]
		after := len(requests)
		mu.Unlock()
		if after != before+1 {
			t.Fatalf("expected 1 upstream request, got %d", after-before)
		}
		if strings.Contains(lastReq, "?") {
			t.Fatalf("upstream request unexpectedly included query string: %q", lastReq)
		}

		// Non-matching filter returns empty slice, not nil.
		resp, err = b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "permission-groups",
			Storage:   storage,
			Data:      map[string]any{"name": "nonexistent"},
		})
		if err != nil || resp == nil || resp.IsError() {
			t.Fatalf("read permission-groups with non-matching filter: err=%v resp=%v", err, resp)
		}
		empty := resp.Data["permission_groups"].([]map[string]any)
		if empty == nil || len(empty) != 0 {
			t.Fatalf("expected non-nil empty slice, got %#v", empty)
		}
	})

	//nolint:misspell // The misspelt parameter is the input under test.
	t.Run("misspelt_read_filter_rejected_without_cloudflare_calls", func(t *testing.T) {
		mu.Lock()
		before := len(requests)
		mu.Unlock()

		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "permission-groups",
			Storage:   storage,
			Data:      map[string]any{"nmae": "read"},
		})
		mu.Lock()
		calls := len(requests) - before
		mu.Unlock()
		if calls != 0 {
			t.Errorf("misspelt filter caused %d Cloudflare API calls, want 0", calls)
		}
		var coded logical.HTTPCodedError
		if resp != nil || !errors.As(err, &coded) || coded.Code() != http.StatusBadRequest || err.Error() != "unknown field: nmae" {
			t.Fatalf("read with nmae: err=%v response present=%t, want HTTP 400 unknown field: nmae", err, resp != nil)
		}
	})

	t.Run("user_context", func(t *testing.T) {
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "permission-groups",
			Storage:   storage,
			Data:      map[string]any{"token_type": tokenTypeUser},
		})
		if err != nil || resp == nil || resp.IsError() {
			t.Fatalf("read user permission-groups: err=%v resp=%v", err, resp)
		}
		if resp.Data["token_type"] != tokenTypeUser {
			t.Fatalf("token_type = %v, want %q", resp.Data["token_type"], tokenTypeUser)
		}
		groups := resp.Data["permission_groups"].([]map[string]any)
		if len(groups) != 1 || groups[0]["id"] != "upg-1" {
			t.Fatalf("user groups = %#v, want upg-1", groups)
		}
	})
}

func TestPermissionGroups_OAuthContext(t *testing.T) {
	ctx := context.Background()

	t.Run("authorized_oauth_sends_access_token", func(t *testing.T) {
		var seenBearers []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenBearers = append(seenBearers, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
			if r.Method == http.MethodGet && r.URL.Path == "/accounts/"+testAccountID+"/tokens/permission_groups" {
				writeEnvelope(w, http.StatusOK, `{
					"success": true,
					"result": [
						{"id":"pg-r2","name":"Workers R2 Storage Bucket Item Write","scopes":["com.cloudflare.edge.r2.bucket"],"is_selectable":true}
					]
				}`)
				return
			}
			writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
		}))
		defer srv.Close()

		oauth := newFakeOAuthServer(t)
		b, storage, _ := newOAuthTestBackend(t, srv.URL, oauth)
		authorizeOAuth(t, b, storage)

		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "permission-groups",
			Storage:   storage,
		})
		if err != nil || resp == nil || resp.IsError() {
			t.Fatalf("oauth permission-groups: err=%v resp=%v", err, resp)
		}
		groups := resp.Data["permission_groups"].([]map[string]any)
		if len(groups) != 1 || groups[0]["id"] != "pg-r2" {
			t.Fatalf("oauth groups = %#v, want pg-r2", groups)
		}
		if !slices.Equal(seenBearers, []string{"access-token-1"}) {
			t.Fatalf("seen bearers = %v, want [access-token-1]", seenBearers)
		}
	})

	t.Run("unauthorized_oauth_names_start_path", func(t *testing.T) {
		var apiCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			apiCalls.Add(1)
			writeEnvelope(w, http.StatusInternalServerError, `{"success":false}`)
		}))
		defer srv.Close()

		oauth := newFakeOAuthServer(t)
		b, storage, _ := newOAuthTestBackend(t, srv.URL, oauth)
		mustWrite(t, ctx, b, storage, "config", oauthConfigData())

		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "permission-groups",
			Storage:   storage,
		})
		if err != nil {
			t.Fatalf("unexpected hard error: %v", err)
		}
		if resp == nil || !resp.IsError() || !strings.Contains(resp.Error().Error(), "config/oauth/start") {
			t.Fatalf("expected error naming config/oauth/start, got %v", resp)
		}
		if apiCalls.Load() != 0 {
			t.Fatalf("expected 0 Cloudflare API calls without a grant, got %d", apiCalls.Load())
		}
	})
}

func TestPermissionGroups_ErrorsAndValidation(t *testing.T) {
	ctx := context.Background()

	t.Run("unauthenticated_paths_unchanged", func(t *testing.T) {
		b, _ := newTestBackend(t)
		unauth := b.(*cloudflareBackend).SpecialPaths().Unauthenticated
		want := []string{"info", "metrics", "config/oauth/callback"}
		if !slices.Equal(unauth, want) {
			t.Fatalf("PathsSpecial.Unauthenticated = %v, want %v", unauth, want)
		}
	})

	t.Run("unconfigured_returns_existing_error", func(t *testing.T) {
		b, storage := newTestBackend(t)
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "permission-groups",
			Storage:   storage,
		})
		if !errors.Is(err, errBackendNotConfigured) {
			t.Fatalf("unconfigured err=%v resp=%v, want %v", err, resp, errBackendNotConfigured)
		}
	})

	t.Run("invalid_token_type", func(t *testing.T) {
		b, storage := newTestBackend(t)
		mustWrite(t, ctx, b, storage, "config", map[string]any{
			"cloudflare_account_id": testAccountID,
			"cloudflare_api_token":  "account-parent",
		})
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "permission-groups",
			Storage:   storage,
			Data:      map[string]any{"token_type": "bogus"},
		})
		if err != nil {
			t.Fatalf("unexpected hard error: %v", err)
		}
		if resp == nil || !resp.IsError() || !strings.Contains(resp.Error().Error(), "token_type must be") {
			t.Fatalf("expected invalid token_type error response, got %v", resp)
		}
	})

	t.Run("missing_context_credential", func(t *testing.T) {
		b, storage := newTestBackend(t)
		mustWrite(t, ctx, b, storage, "config", map[string]any{
			"cloudflare_account_id": testAccountID,
			"cloudflare_api_token":  "account-parent",
		})
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "permission-groups",
			Storage:   storage,
			Data:      map[string]any{"token_type": tokenTypeUser},
		})
		if err != nil {
			t.Fatalf("unexpected hard error: %v", err)
		}
		if resp == nil || !resp.IsError() || !strings.Contains(resp.Error().Error(), "cloudflare_user_api_token") {
			t.Fatalf("expected missing user credential error, got %v", resp)
		}
	})

	t.Run("read_only_rejects_write_and_list", func(t *testing.T) {
		b, storage := newTestBackend(t)
		for _, op := range []logical.Operation{logical.UpdateOperation, logical.CreateOperation, logical.DeleteOperation, logical.ListOperation} {
			_, err := b.HandleRequest(ctx, &logical.Request{
				Operation: op,
				Path:      "permission-groups",
				Storage:   storage,
			})
			if !errors.Is(err, logical.ErrUnsupportedOperation) {
				t.Fatalf("operation %s: err=%v, want ErrUnsupportedOperation", op, err)
			}
		}
	})

	t.Run("upstream_error_does_not_leak", func(t *testing.T) {
		const (
			parentToken  = "secret-parent-token-value"
			privateHost  = "internal-proxy.example"
			upstreamText = "upstream diagnostic text that must never leak"
		)
		for _, tc := range []struct {
			name       string
			upstream   int
			wantStatus int
		}{
			{"bad_request", http.StatusBadRequest, http.StatusBadGateway},
			{"rate_limited", http.StatusTooManyRequests, http.StatusTooManyRequests},
			{"unavailable", http.StatusServiceUnavailable, http.StatusBadGateway},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if tc.upstream == http.StatusTooManyRequests {
						w.Header().Set("Retry-After", "300")
					}
					writeEnvelope(w, tc.upstream, fmt.Sprintf(
						`{"success":false,"errors":[{"code":7003,"message":"%s from https://%s/accounts/%s token %s"}]}`,
						upstreamText, privateHost, testAccountID, parentToken,
					))
				}))
				t.Cleanup(srv.Close)

				b, storage := newTestBackendWithAPI(t, srv.URL)
				mustWrite(t, ctx, b, storage, "config", map[string]any{
					"cloudflare_account_id": testAccountID,
					"cloudflare_api_token":  parentToken,
				})

				resp, err := b.HandleRequest(ctx, &logical.Request{
					Operation: logical.ReadOperation,
					Path:      "permission-groups",
					Storage:   storage,
				})
				if resp != nil || err == nil {
					t.Fatalf("expected only a listing error, got resp=%v err=%v", resp, err)
				}
				var coded logical.HTTPCodedError
				if !errors.As(err, &coded) || coded.Code() != tc.wantStatus {
					t.Errorf("expected coded HTTP %d listing error, got %v", tc.wantStatus, err)
				}
				got := err.Error()
				for _, forbidden := range []string{upstreamText, privateHost, testAccountID, parentToken} {
					if strings.Contains(strings.ToLower(got), strings.ToLower(forbidden)) {
						t.Fatalf("error leaked %q: %q", forbidden, got)
					}
				}
				want := fmt.Sprintf("error listing cloudflare permission groups: cloudflare API GET failed (status %d, code 7003)", tc.upstream)
				if got != want {
					t.Fatalf("listing error = %q, want %q", got, want)
				}
			})
		}
	})
}

func TestPermissionGroups_StandbyForwarding(t *testing.T) {
	var apiCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiCalls.Add(1)
		writeEnvelope(w, http.StatusOK, `{"success":true,"result":[{"id":"pg-1","name":"DNS Read","scopes":["com.cloudflare.api.account.zone"],"is_selectable":true}]}`)
	}))
	defer srv.Close()

	storage := &logical.InmemStorage{}
	setupBackend := func(sys logical.SystemView) *cloudflareBackend {
		conf := logical.TestBackendConfig()
		conf.StorageView = storage
		if sys != nil {
			conf.System = sys
		}
		b := newBackend(newPluginMetrics(prometheus.NewRegistry()))
		b.apiBaseURL = srv.URL
		if err := b.Setup(context.Background(), conf); err != nil {
			t.Fatalf("setup: %v", err)
		}
		return b
	}

	active := setupBackend(nil)
	standby := setupBackend(&logical.StaticSystemView{
		ReplicationStateVal: consts.ReplicationPerformanceStandby,
	})
	ctx := context.Background()

	mustWrite(t, ctx, active, storage, "config", map[string]any{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "parent",
	})

	resp, err := standby.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "permission-groups",
		Storage:   storage,
	})
	if !errors.Is(err, logical.ErrReadOnly) {
		t.Fatalf("standby read: err=%v resp=%v, want %v", err, resp, logical.ErrReadOnly)
	}
	if resp != nil {
		t.Fatalf("standby read: expected nil response, got %#v", resp)
	}
	if apiCalls.Load() != 0 {
		t.Fatalf("standby read made %d Cloudflare API calls, want 0", apiCalls.Load())
	}

	resp, err = active.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "permission-groups",
		Storage:   storage,
	})
	if err != nil || resp == nil || resp.IsError() {
		t.Fatalf("active read: err=%v resp=%v", err, resp)
	}
	if apiCalls.Load() != 1 {
		t.Fatalf("active read made %d Cloudflare API calls, want 1", apiCalls.Load())
	}
}

func TestPermissionGroups_CreatePayloadCarriesOnlyID(t *testing.T) {
	var rawCreateBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts/"+testAccountID+"/tokens/permission_groups":
			writeEnvelope(w, http.StatusOK, `{
				"success": true,
				"result": [
					{"id":"pg-dns-read","name":"DNS Read","scopes":["com.cloudflare.api.account.zone"],"is_selectable":true},
					{"id":"pg-zone-read","name":"Zone Read","scopes":["com.cloudflare.api.account.zone"],"is_selectable":false}
				]
			}`)
		case r.Method == http.MethodGet && r.URL.Path == "/accounts/"+testAccountID+"/tokens":
			writeTokenCountEnvelope(w, 0)
		case r.Method == http.MethodPost && r.URL.Path == "/accounts/"+testAccountID+"/tokens":
			rawCreateBody, _ = io.ReadAll(r.Body)
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok-1","value":"val-1","name":"obao-r-1"}}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			writeEnvelope(w, http.StatusNotFound, `{"success":false}`)
		}
	}))
	defer srv.Close()

	b, storage := newTestBackendWithAPI(t, srv.URL)
	ctx := context.Background()
	mustWrite(t, ctx, b, storage, "config", map[string]any{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "parent",
	})

	// Discovery still returns scopes and is_selectable.
	pgResp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "permission-groups",
		Storage:   storage,
	})
	if err != nil || pgResp == nil || pgResp.IsError() {
		t.Fatalf("permission-groups: err=%v resp=%v", err, pgResp)
	}
	if len(pgResp.Data["permission_groups"].([]map[string]any)) != 2 {
		t.Fatalf("unexpected discovery count: %#v", pgResp.Data)
	}

	mustWrite(t, ctx, b, storage, "role/r", map[string]any{
		"policies": `[{"permission_groups":[{"name":"DNS Read"},{"id":"pg-zone-read"}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`,
	})
	mustCreds(t, ctx, b, storage, "r")

	var payload struct {
		Policies []struct {
			PermissionGroups []map[string]any `json:"permission_groups"`
		} `json:"policies"`
	}
	if err := json.Unmarshal(rawCreateBody, &payload); err != nil {
		t.Fatalf("unmarshal create body %q: %v", rawCreateBody, err)
	}
	if len(payload.Policies) != 1 || len(payload.Policies[0].PermissionGroups) != 2 {
		t.Fatalf("unexpected create payload policies: %s", rawCreateBody)
	}
	wantIDs := []string{"pg-dns-read", "pg-zone-read"}
	for i, pg := range payload.Policies[0].PermissionGroups {
		if len(pg) != 1 || pg["id"] != wantIDs[i] {
			t.Fatalf("permission_groups[%d] = %#v, want ONLY {\"id\": %q} (raw: %s)", i, pg, wantIDs[i], rawCreateBody)
		}
	}
}
