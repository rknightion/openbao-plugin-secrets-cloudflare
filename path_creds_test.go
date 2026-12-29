package cloudflaresecrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/helper/consts"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/prometheus/client_golang/prometheus"
)

func newCredsTestBackend(t *testing.T, apiBaseURL string, storage logical.Storage, sys logical.SystemView) *cloudflareBackend {
	t.Helper()
	conf := logical.TestBackendConfig()
	conf.StorageView = storage
	if sys != nil {
		conf.System = sys
	}
	b := newBackend(newPluginMetrics(prometheus.NewRegistry()))
	b.apiBaseURL = apiBaseURL
	if err := b.Setup(context.Background(), conf); err != nil {
		t.Fatalf("setup: %v", err)
	}
	return b
}

// TestCredsStandbyForwarding verifies that credential minting on creds/<name>
// returns logical.ErrReadOnly on performance standbys without calling the
// Cloudflare API, while succeeding on active nodes for both Read and Update.
func TestCredsStandbyForwarding(t *testing.T) {
	var createCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens") {
			writeTokenCountEnvelope(w, 0)
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens") {
			n := createCalls.Add(1)
			writeEnvelope(w, http.StatusOK, fmt.Sprintf(`{"success":true,"result":{"id":"tok-%d","value":"val-%d","name":"obao-r-%d"}}`, n, n, n))
			return
		}
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
	}))
	defer srv.Close()

	storage := &logical.InmemStorage{}
	active := newCredsTestBackend(t, srv.URL, storage, nil)
	standby := newCredsTestBackend(t, srv.URL, storage, &logical.StaticSystemView{
		ReplicationStateVal: consts.ReplicationPerformanceStandby,
	})
	ctx := context.Background()

	mustWrite(t, ctx, active, storage, "config", map[string]interface{}{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "parent",
	})
	mustWrite(t, ctx, active, storage, "role/r", map[string]interface{}{
		"token_type": "account",
		"policies":   `[{"permission_groups":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`,
	})

	ops := []struct {
		name string
		op   logical.Operation
	}{
		{name: "read", op: logical.ReadOperation},
		{name: "update", op: logical.UpdateOperation},
	}

	for _, tc := range ops {
		t.Run("standby_"+tc.name, func(t *testing.T) {
			before := createCalls.Load()
			resp, err := standby.HandleRequest(ctx, &logical.Request{
				Operation: tc.op,
				Path:      "creds/r",
				Storage:   storage,
			})
			if !errors.Is(err, logical.ErrReadOnly) {
				t.Fatalf("standby %s: got err=%v resp=%v, want %v", tc.name, err, resp, logical.ErrReadOnly)
			}
			if resp != nil {
				t.Fatalf("standby %s: expected nil response with ErrReadOnly, got %v", tc.name, resp)
			}
			if got := createCalls.Load() - before; got != 0 {
				t.Fatalf("standby %s: expected 0 Cloudflare create calls, got %d", tc.name, got)
			}
		})
	}

	for _, tc := range ops {
		t.Run("active_"+tc.name, func(t *testing.T) {
			before := createCalls.Load()
			resp, err := active.HandleRequest(ctx, &logical.Request{
				Operation: tc.op,
				Path:      "creds/r",
				Storage:   storage,
			})
			if err != nil || (resp != nil && resp.IsError()) {
				t.Fatalf("active %s: err=%v resp=%v", tc.name, err, resp)
			}
			if resp == nil || resp.Secret == nil {
				t.Fatalf("active %s: expected leased response, got %v", tc.name, resp)
			}
			if got := createCalls.Load() - before; got != 1 {
				t.Fatalf("active %s: expected 1 Cloudflare create call, got %d", tc.name, got)
			}
		})
	}
}

// TestCredsErrorsHideCloudflareDetails verifies that credential callers see
// only safe Cloudflare failure metadata, not configured destinations, account
// identifiers, parent tokens, or upstream error messages. It also checks the
// status OpenBao serves for those upstream failures.
func TestCredsErrorsHideCloudflareDetails(t *testing.T) {
	const (
		parentToken    = "test-parent-token-sensitive-value"
		privateHost    = "private-api.example"
		upstreamText   = "private routing detail"
		permissionID   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		permissionName = "Synthetic Permission"
		namedPolicy    = `[{"permission_groups":[{"name":"` + permissionName + `"}],` +
			`"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`
	)

	assertSafeError := func(t *testing.T, err error, method string) {
		t.Helper()
		if err == nil {
			t.Fatal("expected credential request to return an error")
		}
		got := err.Error()
		for _, forbidden := range []string{privateHost, testAccountID, parentToken, upstreamText} {
			if strings.Contains(strings.ToLower(got), strings.ToLower(forbidden)) {
				t.Fatalf("credential error leaked %q: %q", forbidden, got)
			}
		}
		if !strings.Contains(got, method) {
			t.Fatalf("credential error %q does not identify %s operation", got, method)
		}
	}

	for _, tc := range []struct {
		name, method, policies, wantPrefix string
		upstream, wantStatus               int
	}{
		{"permission_group_lookup", http.MethodGet, namedPolicy, "error listing cloudflare permission groups: ", 400, 502},
		{"token_count", http.MethodGet, testPoliciesAccount, "error creating cloudflare token: checking cloudflare token safety budget: ", 403, 502},
		{"token_creation_rejected", http.MethodPost, testPoliciesAccount, "error creating cloudflare token: ", 400, 502},
		{"token_creation_rate_limited", http.MethodPost, testPoliciesAccount, "error creating cloudflare token: ", 429, 429},
		{"token_creation_forbidden", http.MethodPost, testPoliciesAccount, "error creating cloudflare token: ", 403, 502},
		{"token_creation_server_error", http.MethodPost, testPoliciesAccount, "error creating cloudflare token: ", 500, 502},
	} {
		t.Run(tc.name+"_upstream_error", func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.method == http.MethodPost && r.Method == http.MethodGet {
					writeEnvelope(w, http.StatusOK, `{"success":true,"result":[],"result_info":{"total_count":0}}`)
					return
				}
				if r.Method != tc.method {
					t.Errorf("request method = %s, want %s", r.Method, tc.method)
				}
				w.Header().Set("Retry-After", "60") // Do not wait on the synthetic rate limit.
				writeEnvelope(w, tc.upstream, fmt.Sprintf(
					`{"success":false,"errors":[{"code":7003,"message":"%s from https://%s/accounts/%s for token %s"}]}`,
					upstreamText, privateHost, testAccountID, parentToken,
				))
			}))
			t.Cleanup(srv.Close)

			b, storage := newTestBackendWithAPI(t, srv.URL)
			ctx := context.Background()
			mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
				"cloudflare_account_id": testAccountID,
				"cloudflare_api_token":  parentToken,
			})
			mustWrite(t, ctx, b, storage, "role/r", map[string]interface{}{
				"token_type": tokenTypeAccount,
				"policies":   tc.policies,
			})

			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "creds/r",
				Storage:   storage,
			})
			if resp != nil {
				t.Fatalf("credential failure returned response %#v", resp)
			}
			assertSafeError(t, err, tc.method)
			wantMessage := fmt.Sprintf("%scloudflare API %s failed (status %d, code 7003)", tc.wantPrefix, tc.method, tc.upstream)
			if err.Error() != wantMessage {
				t.Errorf("mint error = %q, want %q", err.Error(), wantMessage)
			}
			w := httptest.NewRecorder()
			logical.RespondError(w, http.StatusInternalServerError, err)
			if w.Code != tc.wantStatus {
				t.Errorf("mint HTTP status = %d, want %d", w.Code, tc.wantStatus)
			}
		})
	}

	t.Run("invalid_private_request_url", func(t *testing.T) {
		b, storage := newTestBackendWithAPI(t, "https://"+privateHost+"/%")
		ctx := context.Background()
		mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
			"cloudflare_account_id": testAccountID,
			"cloudflare_api_token":  parentToken,
		})
		mustWrite(t, ctx, b, storage, "role/r", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies": `[{"permission_groups":[{"id":"` + permissionID + `"}],` +
				`"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`,
		})

		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "creds/r",
			Storage:   storage,
		})
		if resp != nil {
			t.Fatalf("credential failure returned response %#v", resp)
		}
		assertSafeError(t, err, http.MethodGet)
	})
}

// TestCredsTokenNameFormatAndTruncation covers default and opt-in names at the
// Cloudflare API, including tidy's ability to delete an attributed token.
func TestCredsTokenNameFormatAndTruncation(t *testing.T) {
	var (
		mu      sync.Mutex
		created = []tokenSummary{}
		deleted []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens") {
			mu.Lock()
			respJSON, _ := json.Marshal(map[string]any{
				"success": true, "result": created,
				"result_info": resultInfo{TotalCount: len(created), TotalPages: 1},
			})
			mu.Unlock()
			writeEnvelope(w, http.StatusOK, string(respJSON))
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens") {
			var body createTokenRequest
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode create request: %v", err)
				writeEnvelope(w, http.StatusBadRequest, `{"success":false,"errors":[{"code":1,"message":"bad"}]}`)
				return
			}
			expires, err := time.Parse(time.RFC3339, body.ExpiresOn)
			if err != nil {
				t.Errorf("decode expiry: %v", err)
				writeEnvelope(w, http.StatusBadRequest, `{"success":false}`)
				return
			}
			mu.Lock()
			id := fmt.Sprintf("tok-%d", len(created)+1)
			created = append(created, tokenSummary{ID: id, Name: body.Name, ExpiresOn: &expires})
			mu.Unlock()
			respJSON, _ := json.Marshal(map[string]any{
				"success": true,
				"result":  tokenResult{ID: id, Value: "synthetic-value", Name: body.Name},
			})
			writeEnvelope(w, http.StatusOK, string(respJSON))
			return
		}
		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/accounts/"+testAccountID+"/tokens/") {
			mu.Lock()
			deleted = append(deleted, strings.TrimPrefix(r.URL.Path, "/accounts/"+testAccountID+"/tokens/"))
			mu.Unlock()
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":{}}`)
			return
		}
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
	}))
	t.Cleanup(srv.Close)

	clk := newFakeClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	b, storage := newTidyTestBackend(t, srv.URL, clk)
	ctx := context.Background()
	policies := `[{"permission_groups":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`

	mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "parent",
	})

	shortRole := "dns-editor"
	longRole := strings.Repeat("r", 64) + "abcdef" // 70 chars
	if len(longRole) != 70 {
		t.Fatalf("test bug: expected 70-char role, got %d", len(longRole))
	}

	for _, roleName := range []string{shortRole, longRole} {
		mustWrite(t, ctx, b, storage, "role/"+roleName, map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies":   policies,
		})
	}

	t.Run("short_role", func(t *testing.T) {
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation:   logical.ReadOperation,
			Path:        "creds/" + shortRole,
			Storage:     storage,
			DisplayName: "auth-synthetic-caller",
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("creds read: err=%v resp=%v", err, resp)
		}
		gotName, _ := resp.Data["token_name"].(string)
		pattern := regexp.MustCompile(`^obao-` + regexp.QuoteMeta(shortRole) + `-\d+-[0-9a-f]{8}$`)
		if !pattern.MatchString(gotName) {
			t.Fatalf("token name %q did not match %s", gotName, pattern)
		}
		if resp.Data["role"] != shortRole {
			t.Fatalf("response role = %v, want %q", resp.Data["role"], shortRole)
		}
	})

	t.Run("long_role_truncated_to_64_chars", func(t *testing.T) {
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "creds/" + longRole,
			Storage:   storage,
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("creds read: err=%v resp=%v", err, resp)
		}
		gotName, _ := resp.Data["token_name"].(string)
		wantPrefix := "obao-" + longRole[:64] + "-"
		pattern := regexp.MustCompile(`^` + regexp.QuoteMeta(wantPrefix) + `\d+-[0-9a-f]{8}$`)
		if !pattern.MatchString(gotName) {
			t.Fatalf("long role token name %q did not match %s", gotName, pattern)
		}
		if len(gotName) > 89 {
			t.Fatalf("token name length %d exceeds 89: %q", len(gotName), gotName)
		}
		// Full 70-character role name must stay intact in the response.
		if resp.Data["role"] != longRole {
			t.Fatalf("response role = %q (len %d), want full %q (len %d)", resp.Data["role"], len(resp.Data["role"].(string)), longRole, len(longRole))
		}
	})

	t.Run("caller_attribution", func(t *testing.T) {
		setOption := func(enabled bool) {
			t.Helper()
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.UpdateOperation,
				Path:      "config",
				Storage:   storage,
				Data:      map[string]any{"include_caller_in_token_name": enabled},
			})
			if err != nil || (resp != nil && resp.IsError()) {
				t.Fatalf("write caller attribution option: err=%v resp=%v", err, resp)
			}
			resp, err = b.HandleRequest(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "config", Storage: storage})
			if err != nil || resp == nil || resp.Data["include_caller_in_token_name"] != enabled {
				t.Fatalf("read caller attribution option = %v, err=%v, want %t", resp, err, enabled)
			}
		}
		mint := func(role, caller, wantPrefix string) string {
			t.Helper()
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation:   logical.ReadOperation,
				Path:        "creds/" + role,
				Storage:     storage,
				DisplayName: caller,
			})
			if err != nil || resp == nil || resp.Secret == nil {
				t.Fatalf("mint with caller attribution: err=%v, leased response not returned", err)
			}
			name, _ := resp.Data["token_name"].(string)
			pattern := `^` + regexp.QuoteMeta(wantPrefix) + `\d+-[0-9a-f]{8}$`
			if len(name) > 120 || !regexp.MustCompile(pattern).MatchString(name) {
				t.Fatalf("token name %q does not match %s within 120 characters", name, pattern)
			}
			id, _ := resp.Data["token_id"].(string)
			return id
		}

		setOption(true)
		id := mint(shortRole, " / Équipe//Runner_01.2 @ ", "obao-dns-editor-quipe-Runner_01.2-")
		mint(shortRole, " @/界 ", "obao-dns-editor-")
		mint(longRole, strings.Repeat("c", 100), "obao-"+longRole[:64]+"-"+strings.Repeat("c", 30)+"-")
		setOption(false)
		mint(shortRole, "auth-synthetic-caller", "obao-dns-editor-")

		clk.Advance(48 * time.Hour)
		resp, err := b.HandleRequest(ctx, &logical.Request{Operation: logical.UpdateOperation, Path: "tidy", Storage: storage})
		if err != nil {
			t.Fatalf("tidy: %v", err)
		}
		assertTidyAcceptedResponse(t, resp)
		waitForTidyDone(t, b)
		mu.Lock()
		defer mu.Unlock()
		if !slices.Contains(deleted, id) {
			t.Fatalf("tidy deleted %v, want it to include attributed token %q", deleted, id)
		}
	})
}

func writeTokenCountEnvelope(w http.ResponseWriter, total int) {
	count := total
	if count > listTokensPerPage {
		count = listTokensPerPage
	}
	tokens := make([]string, count)
	for i := range tokens {
		tokens[i] = fmt.Sprintf(`{"id":"existing-%d","name":"existing-%d","status":"active","expires_on":null}`, i, i)
	}
	totalPages := 1
	if total > 0 {
		totalPages = (total + listTokensPerPage - 1) / listTokensPerPage
	}
	writeEnvelope(w, http.StatusOK, fmt.Sprintf(
		`{"success":true,"result":[%s],"result_info":{"page":1,"per_page":%d,"count":%d,"total_count":%d,"total_pages":%d}}`,
		strings.Join(tokens, ","), listTokensPerPage, count, total, totalPages,
	))
}

func TestCredsTokenSafetyBudget(t *testing.T) {
	tests := []struct {
		name       string
		tokenType  string
		totalCount int
		wantCreate bool
	}{
		{name: "account below budget", tokenType: tokenTypeAccount, totalCount: accountTokenSafetyBudget - 1, wantCreate: true},
		{name: "account at budget", tokenType: tokenTypeAccount, totalCount: accountTokenSafetyBudget},
		{name: "user below budget", tokenType: tokenTypeUser, totalCount: userTokenSafetyBudget - 1, wantCreate: true},
		{name: "user at budget", tokenType: tokenTypeUser, totalCount: userTokenSafetyBudget},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var createCalls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens"):
					writeTokenCountEnvelope(w, tc.totalCount)
				case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens"):
					createCalls.Add(1)
					writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok-1","value":"val-1","name":"obao-r-1"}}`)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
				}
			}))
			defer srv.Close()

			b, storage := newTestBackendWithAPI(t, srv.URL)
			ctx := context.Background()
			mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
				"cloudflare_account_id":     testAccountID,
				"cloudflare_api_token":      "account-parent",
				"cloudflare_user_api_token": "user-parent",
			})
			policies := testPoliciesAccount
			if tc.tokenType == tokenTypeUser {
				policies = testPoliciesUser
			}
			mustWrite(t, ctx, b, storage, "role/r", map[string]interface{}{
				"token_type": tc.tokenType,
				"policies":   policies,
			})

			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "creds/r",
				Storage:   storage,
			})
			if tc.wantCreate {
				if err != nil || resp == nil || resp.Secret == nil || resp.IsError() {
					t.Fatalf("mint below budget: err=%v resp=%v", err, resp)
				}
				if got := createCalls.Load(); got != 1 {
					t.Fatalf("create calls = %d, want 1", got)
				}
				return
			}

			var coded logical.HTTPCodedError
			if !errors.As(err, &coded) || coded.Code() != http.StatusTooManyRequests {
				t.Fatalf("mint at budget: err=%T %v, want HTTP 429", err, err)
			}
			if resp != nil {
				t.Fatalf("mint at budget returned response: %v", resp)
			}
			if got := createCalls.Load(); got != 0 {
				t.Fatalf("create calls = %d, want 0", got)
			}
		})
	}
}

func TestCredsConcurrentMintsCannotRacePastSafetyBudget(t *testing.T) {
	var (
		totalCount  atomic.Int32
		createCalls atomic.Int32
		listCalls   atomic.Int32
		firstDone   = make(chan struct{})
		secondList  = make(chan struct{})
	)
	totalCount.Store(accountTokenSafetyBudget - 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens"):
			call := listCalls.Add(1)
			if call == 1 {
				select {
				case <-secondList:
					writeTokenCountEnvelope(w, accountTokenSafetyBudget-1)
				case <-time.After(50 * time.Millisecond):
					writeTokenCountEnvelope(w, int(totalCount.Load()))
				}
				close(firstDone)
				return
			}
			select {
			case <-firstDone:
				writeTokenCountEnvelope(w, int(totalCount.Load()))
			default:
				close(secondList)
				writeTokenCountEnvelope(w, accountTokenSafetyBudget-1)
			}
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens"):
			n := createCalls.Add(1)
			totalCount.Add(1)
			writeEnvelope(w, http.StatusOK, fmt.Sprintf(
				`{"success":true,"result":{"id":"tok-%d","value":"val-%d","name":"obao-r-%d"}}`, n, n, n,
			))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
		}
	}))
	defer srv.Close()

	b, storage := newTestBackendWithAPI(t, srv.URL)
	ctx := context.Background()
	mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "parent",
	})
	mustWrite(t, ctx, b, storage, "role/r", map[string]interface{}{
		"token_type": tokenTypeAccount,
		"policies":   testPoliciesAccount,
	})

	start := make(chan struct{})
	results := make(chan error, 2)
	for range 2 {
		go func() {
			<-start
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "creds/r",
				Storage:   storage,
			})
			if err == nil && (resp == nil || resp.Secret == nil || resp.IsError()) {
				err = fmt.Errorf("unexpected mint response: %v", resp)
			}
			results <- err
		}()
	}
	close(start)

	var successes, rejected int
	for range 2 {
		err := <-results
		if err == nil {
			successes++
			continue
		}
		var coded logical.HTTPCodedError
		if errors.As(err, &coded) && coded.Code() == http.StatusTooManyRequests {
			rejected++
			continue
		}
		t.Fatalf("unexpected concurrent mint error: %T %v", err, err)
	}
	if successes != 1 || rejected != 1 || createCalls.Load() != 1 {
		t.Fatalf("successes=%d rejected=%d create_calls=%d, want 1/1/1", successes, rejected, createCalls.Load())
	}
}

// TestCredsOAuthMode verifies that in OAuth mode a mint authenticates to
// Cloudflare with the grant's access token, and that without a grant the
// caller is told which path authorizes the mount.
func TestCredsOAuthMode(t *testing.T) {
	ctx := context.Background()

	t.Run("mint_sends_the_access_token", func(t *testing.T) {
		oauth := newFakeOAuthServer(t)
		api := newOAuthMintAPI(t)
		b, storage, _ := newOAuthTestBackend(t, api.srv.URL, oauth)
		authorizeOAuth(t, b, storage)
		writeOAuthTestRole(t, b, storage)

		resp := mustCreds(t, ctx, b, storage, "r")
		if resp.Data["token"] != "val-1" || resp.Secret == nil {
			t.Fatalf("unexpected mint response: %#v", resp.Data)
		}
		if got := api.seenBearers(); strings.Join(got, ",") != "access-token-1,access-token-1" {
			t.Fatalf("bearer tokens sent to cloudflare (budget check, create) = %v, want [access-token-1 access-token-1]", got)
		}
	})

	t.Run("no_grant_names_the_start_path", func(t *testing.T) {
		oauth := newFakeOAuthServer(t)
		api := newOAuthMintAPI(t)
		b, storage, _ := newOAuthTestBackend(t, api.srv.URL, oauth)
		mustWrite(t, ctx, b, storage, "config", oauthConfigData())
		writeOAuthTestRole(t, b, storage)

		resp, err := b.HandleRequest(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "creds/r", Storage: storage})
		if err != nil {
			t.Fatalf("unexpected hard error: %v", err)
		}
		if resp == nil || !resp.IsError() || !strings.Contains(resp.Error().Error(), "config/oauth/start") {
			t.Fatalf("expected an error response naming config/oauth/start, got %v", resp)
		}
		if n := len(api.seenBearers()); n != 0 {
			t.Fatalf("cloudflare API got %d requests without a grant, want 0", n)
		}
		if n := len(oauth.requests("")); n != 0 {
			t.Fatalf("token endpoint got %d requests without a grant, want 0", n)
		}
	})
}

// TestCredsLeaseBoundsFollowMountMaximum verifies that the mount's maximum
// lease TTL caps the lease bounds and the Cloudflare expiry, and that a shorter
// role maximum still applies.
func TestCredsLeaseBoundsFollowMountMaximum(t *testing.T) {
	const mountMax = 2 * time.Hour
	for _, tc := range []struct {
		name    string
		roleMax string
		want    time.Duration
	}{
		{name: "role_above_mount", roleMax: "48h", want: mountMax},
		{name: "role_unset", roleMax: "0", want: mountMax},
		{name: "role_below_mount", roleMax: "90m", want: 90 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var expiresOn atomic.Value
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					writeTokenCountEnvelope(w, 0)
					return
				}
				var body createTokenRequest
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Errorf("decoding create request: %v", err)
				}
				expiresOn.Store(body.ExpiresOn)
				writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok-1","value":"val-1","name":"n"}}`)
			}))
			t.Cleanup(srv.Close)

			sys := logical.TestSystemView()
			sys.MaxLeaseTTLVal = mountMax
			storage := &logical.InmemStorage{}
			b := newCredsTestBackend(t, srv.URL, storage, sys)
			now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
			b.now = func() time.Time { return now }
			ctx := context.Background()
			mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
				"cloudflare_account_id": testAccountID,
				"cloudflare_api_token":  "test-parent-token",
			})
			mustWrite(t, ctx, b, storage, "role/r", map[string]interface{}{
				"policies": oauthTestRolePolicies,
				"ttl":      "0",
				"max_ttl":  tc.roleMax,
			})

			resp := mustCreds(t, ctx, b, storage, "r")
			if resp.Secret.MaxTTL != tc.want {
				t.Errorf("lease max TTL = %s, want %s", resp.Secret.MaxTTL, tc.want)
			}
			if got := internalDuration(resp.Secret.InternalData["max_ttl_seconds"].(float64)); got != tc.want {
				t.Errorf("recorded max TTL = %s, want %s", got, tc.want)
			}
			if got, want := expiresOn.Load(), now.Add(tc.want+expiryBackstopBuffer).Format(time.RFC3339); got != want {
				t.Errorf("expires_on = %v, want %s", got, want)
			}
		})
	}
}

// TestCredsMintLock verifies that mint admission locking is scoped per
// Cloudflare token allocation (account ID or user context), honors context
// cancellation while queued without calling Cloudflare, and keeps same-scope
// mints serialized across distinct roles.
func TestCredsMintLock(t *testing.T) {
	const (
		accountA  = testAccountID
		accountB  = "fedcba9876543210fedcba9876543210"
		policiesA = `[{"permission_groups":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"resources":{"com.cloudflare.api.account.` + accountA + `":"*"}}]`
		policiesB = `[{"permission_groups":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"resources":{"com.cloudflare.api.account.` + accountB + `":"*"}}]`
	)

	type mintResult struct {
		resp *logical.Response
		err  error
	}

	t.Run("independent_account_completes_while_account_count_blocked", func(t *testing.T) {
		accountAInCount := make(chan struct{})
		releaseAccountA := make(chan struct{})
		var inCountOnce sync.Once
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(releaseAccountA) }) }

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/accounts/"+accountA+"/tokens":
				inCountOnce.Do(func() { close(accountAInCount) })
				select {
				case <-releaseAccountA:
				case <-r.Context().Done():
					return
				}
				writeTokenCountEnvelope(w, 0)
			case r.Method == http.MethodPost && r.URL.Path == "/accounts/"+accountA+"/tokens":
				writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok-a","value":"val-a","name":"obao-acct-a-1"}}`)
			case r.Method == http.MethodGet && r.URL.Path == "/accounts/"+accountB+"/tokens":
				writeTokenCountEnvelope(w, 0)
			case r.Method == http.MethodPost && r.URL.Path == "/accounts/"+accountB+"/tokens":
				writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok-b","value":"val-b","name":"obao-acct-b-1"}}`)
			default:
				writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
			}
		}))
		defer srv.Close()

		b, storage := newTestBackendWithAPI(t, srv.URL)
		ctx := context.Background()
		mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
			"cloudflare_account_id": accountA,
			"cloudflare_api_token":  "parent",
		})
		mustWrite(t, ctx, b, storage, "role/acct-a", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"account_id": accountA,
			"policies":   policiesA,
		})
		mustWrite(t, ctx, b, storage, "role/acct-b", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"account_id": accountB,
			"policies":   policiesB,
		})

		var wg sync.WaitGroup
		defer func() {
			release()
			wg.Wait()
		}()

		resA := make(chan mintResult, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "creds/acct-a",
				Storage:   storage,
			})
			resA <- mintResult{resp: resp, err: err}
		}()

		select {
		case <-accountAInCount:
		case <-time.After(2 * time.Second):
			t.Fatal("account A mint did not reach count request")
		}

		resB := make(chan mintResult, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "creds/acct-b",
				Storage:   storage,
			})
			resB <- mintResult{resp: resp, err: err}
		}()

		var gotB mintResult
		select {
		case gotB = <-resB:
		case <-time.After(1 * time.Second):
			t.Fatal("mint for account B did not complete while account A count was blocked")
		}
		if gotB.err != nil || gotB.resp == nil || gotB.resp.Secret == nil || gotB.resp.IsError() {
			t.Fatalf("account B mint failed: err=%v resp=%v", gotB.err, gotB.resp)
		}
		if gotB.resp.Data["token_id"] != "tok-b" {
			t.Fatalf("account B token_id = %v, want tok-b", gotB.resp.Data["token_id"])
		}

		release()
		gotA := <-resA
		if gotA.err != nil || gotA.resp == nil || gotA.resp.Secret == nil || gotA.resp.IsError() {
			t.Fatalf("account A mint failed: err=%v resp=%v", gotA.err, gotA.resp)
		}
		if gotA.resp.Data["token_id"] != "tok-a" {
			t.Fatalf("account A token_id = %v, want tok-a", gotA.resp.Data["token_id"])
		}
	})

	t.Run("user_scope_completes_while_account_count_blocked", func(t *testing.T) {
		accountAInCount := make(chan struct{})
		releaseAccountA := make(chan struct{})
		var inCountOnce sync.Once
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(releaseAccountA) }) }

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/accounts/"+accountA+"/tokens":
				inCountOnce.Do(func() { close(accountAInCount) })
				select {
				case <-releaseAccountA:
				case <-r.Context().Done():
					return
				}
				writeTokenCountEnvelope(w, 0)
			case r.Method == http.MethodPost && r.URL.Path == "/accounts/"+accountA+"/tokens":
				writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok-a","value":"val-a","name":"obao-acct-a-1"}}`)
			case r.Method == http.MethodGet && r.URL.Path == "/user/tokens":
				writeTokenCountEnvelope(w, 0)
			case r.Method == http.MethodPost && r.URL.Path == "/user/tokens":
				writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok-u","value":"val-u","name":"obao-user-r-1"}}`)
			default:
				writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
			}
		}))
		defer srv.Close()

		b, storage := newTestBackendWithAPI(t, srv.URL)
		ctx := context.Background()
		mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
			"cloudflare_account_id":     accountA,
			"cloudflare_api_token":      "account-parent",
			"cloudflare_user_api_token": "user-parent",
		})
		mustWrite(t, ctx, b, storage, "role/acct-a", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies":   policiesA,
		})
		mustWrite(t, ctx, b, storage, "role/user-r", map[string]interface{}{
			"token_type": tokenTypeUser,
			"policies":   testPoliciesUser,
		})

		var wg sync.WaitGroup
		defer func() {
			release()
			wg.Wait()
		}()

		resA := make(chan mintResult, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "creds/acct-a",
				Storage:   storage,
			})
			resA <- mintResult{resp: resp, err: err}
		}()

		select {
		case <-accountAInCount:
		case <-time.After(2 * time.Second):
			t.Fatal("account A mint did not reach count request")
		}

		resUser := make(chan mintResult, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "creds/user-r",
				Storage:   storage,
			})
			resUser <- mintResult{resp: resp, err: err}
		}()

		var gotUser mintResult
		select {
		case gotUser = <-resUser:
		case <-time.After(1 * time.Second):
			t.Fatal("mint for user scope did not complete while account A count was blocked")
		}
		if gotUser.err != nil || gotUser.resp == nil || gotUser.resp.Secret == nil || gotUser.resp.IsError() {
			t.Fatalf("user mint failed: err=%v resp=%v", gotUser.err, gotUser.resp)
		}
		if gotUser.resp.Data["token_id"] != "tok-u" {
			t.Fatalf("user token_id = %v, want tok-u", gotUser.resp.Data["token_id"])
		}

		release()
		gotA := <-resA
		if gotA.err != nil || gotA.resp == nil || gotA.resp.Secret == nil || gotA.resp.IsError() {
			t.Fatalf("account A mint failed: err=%v resp=%v", gotA.err, gotA.resp)
		}
	})

	t.Run("queued_mint_honors_context_cancellation", func(t *testing.T) {
		var (
			listCalls   atomic.Int32
			createCalls atomic.Int32
		)
		holderInCount := make(chan struct{})
		releaseHolder := make(chan struct{})
		var inCountOnce sync.Once
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(releaseHolder) }) }

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/accounts/"+accountA+"/tokens":
				n := listCalls.Add(1)
				if n == 1 {
					inCountOnce.Do(func() { close(holderInCount) })
					select {
					case <-releaseHolder:
					case <-r.Context().Done():
						return
					}
				}
				writeTokenCountEnvelope(w, 0)
			case r.Method == http.MethodPost && r.URL.Path == "/accounts/"+accountA+"/tokens":
				n := createCalls.Add(1)
				writeEnvelope(w, http.StatusOK, fmt.Sprintf(
					`{"success":true,"result":{"id":"tok-%d","value":"val-%d","name":"obao-r-%d"}}`, n, n, n,
				))
			default:
				writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
			}
		}))
		defer srv.Close()

		b, storage := newTestBackendWithAPI(t, srv.URL)
		ctx := context.Background()
		mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
			"cloudflare_account_id": accountA,
			"cloudflare_api_token":  "parent",
		})
		mustWrite(t, ctx, b, storage, "role/r", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies":   policiesA,
		})

		var wg sync.WaitGroup
		defer func() {
			release()
			wg.Wait()
		}()

		holderRes := make(chan mintResult, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "creds/r",
				Storage:   storage,
			})
			holderRes <- mintResult{resp: resp, err: err}
		}()

		select {
		case <-holderInCount:
		case <-time.After(2 * time.Second):
			t.Fatal("holder mint did not reach count request")
		}

		// Case 1: queued mint cancelled by deadline while holder is blocked.
		deadlineCtx, cancelDeadline := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancelDeadline()
		deadlineRes := make(chan mintResult, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := b.HandleRequest(deadlineCtx, &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "creds/r",
				Storage:   storage,
			})
			deadlineRes <- mintResult{resp: resp, err: err}
		}()

		var gotDeadline mintResult
		select {
		case gotDeadline = <-deadlineRes:
		case <-time.After(1 * time.Second):
			t.Fatal("queued mint did not return after context cancellation while holder remained blocked")
		}
		if !errors.Is(gotDeadline.err, context.DeadlineExceeded) {
			t.Fatalf("queued mint err = %v, want %v", gotDeadline.err, context.DeadlineExceeded)
		}
		if gotDeadline.resp != nil {
			t.Fatalf("queued mint returned response %#v, want nil", gotDeadline.resp)
		}

		// Case 2: queued mint explicitly cancelled while holder is blocked.
		cancelCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		cancelTimer := time.AfterFunc(50*time.Millisecond, cancel)
		defer cancelTimer.Stop()

		cancelRes := make(chan mintResult, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := b.HandleRequest(cancelCtx, &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "creds/r",
				Storage:   storage,
			})
			cancelRes <- mintResult{resp: resp, err: err}
		}()

		var gotCancel mintResult
		select {
		case gotCancel = <-cancelRes:
		case <-time.After(1 * time.Second):
			t.Fatal("queued mint did not return after explicit context cancel while holder remained blocked")
		}
		if !errors.Is(gotCancel.err, context.Canceled) {
			t.Fatalf("cancelled queued mint err = %v, want %v", gotCancel.err, context.Canceled)
		}
		if gotCancel.resp != nil {
			t.Fatalf("cancelled queued mint returned response %#v, want nil", gotCancel.resp)
		}

		// Neither cancelled waiter may have triggered a Cloudflare count or create.
		if got := listCalls.Load(); got != 1 {
			t.Fatalf("list calls while holder blocked = %d, want 1", got)
		}
		if got := createCalls.Load(); got != 0 {
			t.Fatalf("create calls while holder blocked = %d, want 0", got)
		}

		release()
		gotHolder := <-holderRes
		if gotHolder.err != nil || gotHolder.resp == nil || gotHolder.resp.Secret == nil || gotHolder.resp.IsError() {
			t.Fatalf("holder mint failed: err=%v resp=%v", gotHolder.err, gotHolder.resp)
		}
		if got := listCalls.Load(); got != 1 {
			t.Fatalf("list calls after holder completed = %d, want 1", got)
		}
		if got := createCalls.Load(); got != 1 {
			t.Fatalf("create calls after holder completed = %d, want 1", got)
		}

		// A subsequent mint on the same scope must succeed (lock was not wedged).
		nextResp, nextErr := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "creds/r",
			Storage:   storage,
		})
		if nextErr != nil || nextResp == nil || nextResp.Secret == nil || nextResp.IsError() {
			t.Fatalf("subsequent mint failed: err=%v resp=%v", nextErr, nextResp)
		}
		if listCalls.Load() != 2 || createCalls.Load() != 2 {
			t.Fatalf("after subsequent mint: list_calls=%d create_calls=%d, want 2/2", listCalls.Load(), createCalls.Load())
		}
	})

	t.Run("same_account_different_roles_stay_serial", func(t *testing.T) {
		var (
			totalCount  atomic.Int32
			createCalls atomic.Int32
			listCalls   atomic.Int32
			firstDone   = make(chan struct{})
			secondList  = make(chan struct{})
		)
		totalCount.Store(accountTokenSafetyBudget - 1)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/accounts/"+accountA+"/tokens":
				call := listCalls.Add(1)
				if call == 1 {
					select {
					case <-secondList:
						writeTokenCountEnvelope(w, accountTokenSafetyBudget-1)
					case <-time.After(50 * time.Millisecond):
						writeTokenCountEnvelope(w, int(totalCount.Load()))
					}
					close(firstDone)
					return
				}
				select {
				case <-firstDone:
					writeTokenCountEnvelope(w, int(totalCount.Load()))
				default:
					close(secondList)
					writeTokenCountEnvelope(w, accountTokenSafetyBudget-1)
				}
			case r.Method == http.MethodPost && r.URL.Path == "/accounts/"+accountA+"/tokens":
				n := createCalls.Add(1)
				totalCount.Add(1)
				writeEnvelope(w, http.StatusOK, fmt.Sprintf(
					`{"success":true,"result":{"id":"tok-%d","value":"val-%d","name":"obao-r-%d"}}`, n, n, n,
				))
			default:
				writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
			}
		}))
		defer srv.Close()

		b, storage := newTestBackendWithAPI(t, srv.URL)
		ctx := context.Background()
		mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
			"cloudflare_account_id": accountA,
			"cloudflare_api_token":  "parent",
		})
		// One role inherits config.AccountID; the other sets account_id explicitly
		// to the same account. Both share the same Cloudflare quota pool.
		mustWrite(t, ctx, b, storage, "role/default-acct", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies":   policiesA,
		})
		mustWrite(t, ctx, b, storage, "role/explicit-acct", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"account_id": accountA,
			"policies":   policiesA,
		})

		start := make(chan struct{})
		results := make(chan error, 2)
		for _, path := range []string{"creds/default-acct", "creds/explicit-acct"} {
			go func(p string) {
				<-start
				resp, err := b.HandleRequest(ctx, &logical.Request{
					Operation: logical.ReadOperation,
					Path:      p,
					Storage:   storage,
				})
				if err == nil && (resp == nil || resp.Secret == nil || resp.IsError()) {
					err = fmt.Errorf("unexpected mint response: %v", resp)
				}
				results <- err
			}(path)
		}
		close(start)

		var successes, rejected int
		for range 2 {
			err := <-results
			if err == nil {
				successes++
				continue
			}
			var coded logical.HTTPCodedError
			if errors.As(err, &coded) && coded.Code() == http.StatusTooManyRequests {
				rejected++
				continue
			}
			t.Fatalf("unexpected concurrent mint error: %T %v", err, err)
		}
		if successes != 1 || rejected != 1 || createCalls.Load() != 1 {
			t.Fatalf("successes=%d rejected=%d create_calls=%d, want 1/1/1", successes, rejected, createCalls.Load())
		}
	})
}

// TestCredsAcquireMintLock verifies zero-value backend lazy initialization and
// deterministic cancellation when a context is already done while the scope
// lock is free.
func TestCredsAcquireMintLock(t *testing.T) {
	t.Run("lazy_init_on_zero_backend", func(t *testing.T) {
		var b cloudflareBackend
		scope := tokenScope{Type: tokenTypeAccount, AccountID: testAccountID}
		release, err := b.acquireMintLock(context.Background(), scope)
		if err != nil {
			t.Fatalf("acquireMintLock on zero backend: %v", err)
		}
		release()
	})

	t.Run("precancelled_context_never_acquires_or_leaks_slot", func(t *testing.T) {
		var b cloudflareBackend
		scope := tokenScope{Type: tokenTypeAccount, AccountID: testAccountID}
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()

		for range 50 {
			release, err := b.acquireMintLock(cancelled, scope)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("acquireMintLock(cancelled) err = %v, want %v", err, context.Canceled)
			}
			if release != nil {
				t.Fatal("acquireMintLock(cancelled) returned non-nil release func")
			}
		}

		// The slot must still be free for a live caller.
		release, err := b.acquireMintLock(context.Background(), scope)
		if err != nil {
			t.Fatalf("acquireMintLock(live) after cancelled calls: %v", err)
		}
		release()
	})
}

func TestCredsTTLOverride(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	setupEnv := func(t *testing.T, mountMax, configMax, roleTTL, roleMax string, namedPolicy bool) (*cloudflareBackend, logical.Storage, *atomic.Int32, *atomic.Value) {
		t.Helper()
		var apiCalls atomic.Int32
		var lastExpiresOn atomic.Value

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			apiCalls.Add(1)
			switch {
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens/permission_groups"):
				writeEnvelope(w, http.StatusOK, `{"success":true,"result":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"DNS Read","scopes":["com.cloudflare.api.account.zone"],"is_selectable":true}]}`)
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens"):
				writeTokenCountEnvelope(w, 0)
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens"):
				var body createTokenRequest
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Errorf("decode create request: %v", err)
				}
				lastExpiresOn.Store(body.ExpiresOn)
				writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok-1","value":"val-1","name":"obao-r-1"}}`)
			default:
				writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
			}
		}))
		t.Cleanup(srv.Close)

		sys := logical.TestSystemView()
		if mountMax != "" {
			d, err := time.ParseDuration(mountMax)
			if err != nil {
				t.Fatalf("parse mountMax %q: %v", mountMax, err)
			}
			sys.MaxLeaseTTLVal = d
		}
		storage := &logical.InmemStorage{}
		b := newCredsTestBackend(t, srv.URL, storage, sys)
		b.now = func() time.Time { return now }
		ctx := context.Background()

		cfg := map[string]interface{}{
			"cloudflare_account_id": testAccountID,
			"cloudflare_api_token":  "parent",
			"ttl":                   "30m",
			"max_ttl":               "24h",
		}
		if configMax != "" {
			cfg["max_ttl"] = configMax
		}
		mustWrite(t, ctx, b, storage, "config", cfg)

		policies := testPoliciesAccount
		if namedPolicy {
			policies = `[{"permission_groups":[{"name":"DNS Read"}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`
		}
		roleData := map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies":   policies,
		}
		if roleTTL != "" {
			roleData["ttl"] = roleTTL
		}
		if roleMax != "" {
			roleData["max_ttl"] = roleMax
		}
		mustWrite(t, ctx, b, storage, "role/r", roleData)

		return b, storage, &apiCalls, &lastExpiresOn
	}

	t.Run("valid_ttl_on_read_and_update_sets_bounds_expires_on_and_renewal", func(t *testing.T) {
		ctx := context.Background()
		for _, op := range []struct {
			name string
			op   logical.Operation
		}{
			{name: "read", op: logical.ReadOperation},
			{name: "update", op: logical.UpdateOperation},
		} {
			t.Run(op.name, func(t *testing.T) {
				b, storage, apiCalls, lastExpiresOn := setupEnv(t, "4h", "3h", "30m", "2h", false)
				resp, err := b.HandleRequest(ctx, &logical.Request{
					Operation: op.op,
					Path:      "creds/r",
					Storage:   storage,
					Data:      map[string]interface{}{"ttl": "5m"},
				})
				if err != nil || resp == nil || resp.IsError() || resp.Secret == nil {
					t.Fatalf("creds %s with ttl=5m failed: err=%v resp=%v", op.name, err, resp)
				}
				if resp.Secret.TTL != 5*time.Minute {
					t.Errorf("Secret.TTL = %s, want 5m", resp.Secret.TTL)
				}
				if resp.Secret.MaxTTL != 5*time.Minute {
					t.Errorf("Secret.MaxTTL = %s, want 5m", resp.Secret.MaxTTL)
				}
				if got := resp.Secret.InternalData["ttl_seconds"]; got != float64(300) {
					t.Errorf("InternalData[ttl_seconds] = %v, want 300", got)
				}
				if got := resp.Secret.InternalData["max_ttl_seconds"]; got != float64(300) {
					t.Errorf("InternalData[max_ttl_seconds] = %v, want 300", got)
				}
				wantExpires := now.Add(5*time.Minute + expiryBackstopBuffer).Format(time.RFC3339)
				if got := lastExpiresOn.Load(); got != wantExpires {
					t.Errorf("expires_on = %v, want %s", got, wantExpires)
				}
				if apiCalls.Load() == 0 {
					t.Error("expected Cloudflare API calls for valid mint")
				}

				renewed, err := b.HandleRequest(ctx, &logical.Request{
					Operation: logical.RenewOperation,
					Path:      "creds/r",
					Storage:   storage,
					Secret:    resp.Secret,
				})
				if err != nil || renewed == nil || renewed.IsError() || renewed.Secret == nil {
					t.Fatalf("renew failed: err=%v resp=%v", err, renewed)
				}
				if renewed.Secret.TTL != 5*time.Minute || renewed.Secret.MaxTTL != 5*time.Minute {
					t.Errorf("renewed bounds = (%s, %s), want (5m, 5m)", renewed.Secret.TTL, renewed.Secret.MaxTTL)
				}
			})
		}
	})

	t.Run("boundary_values_1s_and_mount_capped_max", func(t *testing.T) {
		ctx := context.Background()
		b, storage, _, lastExpiresOn := setupEnv(t, "90m", "4h", "30m", "2h", false)

		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "creds/r",
			Storage:   storage,
			Data:      map[string]interface{}{"ttl": "1s"},
		})
		if err != nil || resp == nil || resp.IsError() || resp.Secret == nil {
			t.Fatalf("ttl=1s failed: err=%v resp=%v", err, resp)
		}
		if resp.Secret.TTL != time.Second || resp.Secret.MaxTTL != time.Second {
			t.Errorf("ttl=1s bounds = (%s, %s), want (1s, 1s)", resp.Secret.TTL, resp.Secret.MaxTTL)
		}

		resp, err = b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "creds/r",
			Storage:   storage,
			Data:      map[string]interface{}{"ttl": "90m"},
		})
		if err != nil || resp == nil || resp.IsError() || resp.Secret == nil {
			t.Fatalf("ttl=90m at mount cap failed: err=%v resp=%v", err, resp)
		}
		if resp.Secret.TTL != 90*time.Minute || resp.Secret.MaxTTL != 90*time.Minute {
			t.Errorf("ttl=90m bounds = (%s, %s), want (90m, 90m)", resp.Secret.TTL, resp.Secret.MaxTTL)
		}
		wantExpires := now.Add(90*time.Minute + expiryBackstopBuffer).Format(time.RFC3339)
		if got := lastExpiresOn.Load(); got != wantExpires {
			t.Errorf("expires_on = %v, want %s", got, wantExpires)
		}
	})

	t.Run("omitting_ttl_keeps_resolved_bounds", func(t *testing.T) {
		ctx := context.Background()
		b, storage, _, lastExpiresOn := setupEnv(t, "4h", "3h", "30m", "2h", false)

		for _, op := range []logical.Operation{logical.ReadOperation, logical.UpdateOperation} {
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: op,
				Path:      "creds/r",
				Storage:   storage,
			})
			if err != nil || resp == nil || resp.IsError() || resp.Secret == nil {
				t.Fatalf("op %v without ttl failed: err=%v resp=%v", op, err, resp)
			}
			if resp.Secret.TTL != 30*time.Minute || resp.Secret.MaxTTL != 2*time.Hour {
				t.Errorf("op %v bounds = (%s, %s), want (30m, 2h)", op, resp.Secret.TTL, resp.Secret.MaxTTL)
			}
			wantExpires := now.Add(2*time.Hour + expiryBackstopBuffer).Format(time.RFC3339)
			if got := lastExpiresOn.Load(); got != wantExpires {
				t.Errorf("op %v expires_on = %v, want %s", op, got, wantExpires)
			}
		}
	})

	t.Run("invalid_ttl_returns_400_naming_max_without_cloudflare_calls", func(t *testing.T) {
		ctx := context.Background()
		cases := []struct {
			name     string
			mountMax string
			roleMax  string
			ttl      any
			wantMax  string
		}{
			{name: "zero_int", mountMax: "4h", roleMax: "2h", ttl: 0, wantMax: "2h0m0s"},
			{name: "zero_string", mountMax: "4h", roleMax: "2h", ttl: "0s", wantMax: "2h0m0s"},
			{name: "subsecond", mountMax: "4h", roleMax: "2h", ttl: "500ms", wantMax: "2h0m0s"},
			{name: "negative_int", mountMax: "4h", roleMax: "2h", ttl: -5, wantMax: "2h0m0s"},
			{name: "negative_duration", mountMax: "4h", roleMax: "2h", ttl: "-10s", wantMax: "2h0m0s"},
			{name: "above_role_max", mountMax: "4h", roleMax: "2h", ttl: "2h1s", wantMax: "2h0m0s"},
			{name: "above_mount_cap", mountMax: "90m", roleMax: "2h", ttl: "91m", wantMax: "1h30m0s"},
			{name: "above_config_max", mountMax: "4h", roleMax: "", ttl: "4h", wantMax: "3h0m0s"},
		}

		for _, tc := range cases {
			for _, op := range []struct {
				name string
				op   logical.Operation
			}{
				{name: "read", op: logical.ReadOperation},
				{name: "update", op: logical.UpdateOperation},
			} {
				t.Run(tc.name+"_"+op.name, func(t *testing.T) {
					b, storage, apiCalls, _ := setupEnv(t, tc.mountMax, "3h", "30m", tc.roleMax, true)
					resp, err := b.HandleRequest(ctx, &logical.Request{
						Operation: op.op,
						Path:      "creds/r",
						Storage:   storage,
						Data:      map[string]interface{}{"ttl": tc.ttl},
					})
					if resp != nil {
						t.Fatalf("expected nil response on coded error, got %#v", resp)
					}
					var coded logical.HTTPCodedError
					if !errors.As(err, &coded) || coded.Code() != http.StatusBadRequest {
						t.Fatalf("err = %T %v, want HTTP 400", err, err)
					}
					if !strings.Contains(err.Error(), tc.wantMax) {
						t.Fatalf("err %q does not name effective max %q", err.Error(), tc.wantMax)
					}
					if got := apiCalls.Load(); got != 0 {
						t.Fatalf("expected 0 Cloudflare API calls on invalid ttl, got %d", got)
					}
				})
			}
		}
	})

	t.Run("misspelt_read_ttl_rejected_without_cloudflare_calls", func(t *testing.T) {
		b, storage, apiCalls, _ := setupEnv(t, "4h", "3h", "30m", "2h", false)
		resp, err := b.HandleRequest(context.Background(), &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "creds/r",
			Storage:   storage,
			Data:      map[string]any{"ttll": "5m"},
		})
		if got := apiCalls.Load(); got != 0 {
			t.Errorf("misspelt ttl caused %d Cloudflare API calls, want 0", got)
		}
		var coded logical.HTTPCodedError
		if resp != nil || !errors.As(err, &coded) || coded.Code() != http.StatusBadRequest || err.Error() != "unknown field: ttll" {
			t.Fatalf("read with ttll: err=%v response present=%t, want HTTP 400 unknown field: ttll", err, resp != nil)
		}
	})

	t.Run("unknown_write_field_alongside_ttl_rejected_with_400", func(t *testing.T) {
		ctx := context.Background()
		b, storage, apiCalls, _ := setupEnv(t, "4h", "3h", "30m", "2h", false)
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "creds/r",
			Storage:   storage,
			Data: map[string]interface{}{
				"ttl":   "5m",
				"bogus": "unexpected",
			},
		})
		if resp != nil {
			t.Fatalf("expected nil response, got %#v", resp)
		}
		var coded logical.HTTPCodedError
		if !errors.As(err, &coded) || coded.Code() != http.StatusBadRequest {
			t.Fatalf("err = %T %v, want HTTP 400", err, err)
		}
		if err.Error() != "unknown field: bogus" {
			t.Fatalf("err = %q, want %q", err.Error(), "unknown field: bogus")
		}
		if got := apiCalls.Load(); got != 0 {
			t.Fatalf("expected 0 Cloudflare API calls, got %d", got)
		}
	})
}

func TestCredsResources(t *testing.T) {
	const (
		one    = "com.cloudflare.api.account.zone.one"
		two    = "com.cloudflare.api.account.zone.two"
		denied = "com.cloudflare.api.account.zone.other"
		allow  = `{"effect":"allow","permission_groups":[{"id":"read"}],"resources":`
		both   = allow + `{"` + one + `":"*","` + two + `":"*"}}`
		first  = allow + `{"` + one + `":"*"}}`
		second = `{"effect":"allow","permission_groups":[{"id":"write"}],"resources":{"` + two + `":"*"}}`
		deny   = `{"effect":"deny","permission_groups":[{"id":"write"}],"resources":{"` + two + `":"*","` + denied + `":"*"}}`
		full   = `[` + both + `,` + second + `,` + deny + `]`
	)
	var creates atomic.Int32
	var posted atomic.Pointer[any]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeTokenCountEnvelope(w, 0)
		case http.MethodPost:
			creates.Add(1)
			var body struct{ Policies any }
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			posted.Store(&body.Policies)
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok","value":"val"}}`)
		default:
			t.Errorf("unexpected method %s", r.Method)
		}
	}))
	defer srv.Close()
	b, storage := newTestBackendWithAPI(t, srv.URL)
	ctx := context.Background()
	mustWrite(t, ctx, b, storage, "config", map[string]any{"cloudflare_account_id": testAccountID, "cloudflare_api_token": "parent"})
	mustWrite(t, ctx, b, storage, "role/zones", map[string]any{"policies": full})
	for _, tc := range []struct {
		name    string
		op      logical.Operation
		data    map[string]any
		want    string
		wantErr string
	}{
		{"one zone", logical.ReadOperation, map[string]any{"resources": one}, `[` + first + `,` + deny + `]`, ""},
		{"both zones", logical.UpdateOperation, map[string]any{"resources": []any{one, two}}, full, ""},
		{"omitted", logical.ReadOperation, nil, full, ""},
		{"unknown alongside known", logical.ReadOperation, map[string]any{"resources": one + ",unknown"}, "", ""},
		{"deny only key", logical.UpdateOperation, map[string]any{"resources": denied}, "", ""},
		{"empty", logical.UpdateOperation, map[string]any{"resources": []any{}}, "", ""},
		{"unmatched keys quoted and sorted", logical.UpdateOperation, map[string]any{"resources": []any{one, `z"missing`, " " + two}}, "",
			`resources do not match keys in a role allow policy: " ` + two + `", "z\"missing"`},
		{"unsupported input type", logical.UpdateOperation, map[string]any{"resources": true}, "", "resources must be a comma-separated string or an array of strings"},
		{"unsupported array entry type", logical.UpdateOperation, map[string]any{"resources": []any{one, false}}, "", "resources entries must be strings"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := creates.Load()
			resp, err := b.HandleRequest(ctx, &logical.Request{Operation: tc.op, Path: "creds/zones", Storage: storage, Data: tc.data})
			if tc.want == "" {
				var coded logical.HTTPCodedError
				if !errors.As(err, &coded) || coded.Code() != http.StatusBadRequest || creates.Load() != before {
					t.Fatalf("want 400 without create, got err=%v resp=%v creates=%d", err, resp, creates.Load()-before)
				}
				if tc.wantErr != "" && err.Error() != tc.wantErr {
					t.Fatalf("resource error = %q, want %q", err.Error(), tc.wantErr)
				}
				return
			}
			if err != nil || resp == nil || resp.Secret == nil || creates.Load() != before+1 {
				t.Fatalf("expected one mint: err=%v resp=%v", err, resp)
			}
			var want any
			if err := json.Unmarshal([]byte(tc.want), &want); err != nil {
				t.Fatal(err)
			}
			if got := *posted.Load(); !reflect.DeepEqual(got, want) {
				t.Fatalf("posted policies = %v, want %v", got, want)
			}
		})
	}
}

func TestCredsAllowedPermissionGroups(t *testing.T) {
	const (
		dnsReadID      = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		dnsWriteID     = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		workersWriteID = "cccccccccccccccccccccccccccccccc"
		userReadID     = "dddddddddddddddddddddddddddddddd"
	)

	type counters struct {
		pgCalls     atomic.Int32
		listCalls   atomic.Int32
		createCalls atomic.Int32
	}

	setup := func(t *testing.T) (*cloudflareBackend, logical.Storage, *counters) {
		t.Helper()
		c := &counters{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens/permission_groups"):
				c.pgCalls.Add(1)
				if strings.HasPrefix(r.URL.Path, "/user/") {
					writeEnvelope(w, http.StatusOK, `{"success":true,"result":[`+
						`{"id":"`+userReadID+`","name":"User Details Read","scopes":["com.cloudflare.api.user"],"is_selectable":true},`+
						`{"id":"`+dnsWriteID+`","name":"DNS Write","scopes":["com.cloudflare.api.account.zone"],"is_selectable":true}`+
						`]}`)
					return
				}
				writeEnvelope(w, http.StatusOK, `{"success":true,"result":[`+
					`{"id":"`+dnsReadID+`","name":"DNS Read","scopes":["com.cloudflare.api.account.zone"],"is_selectable":true},`+
					`{"id":"`+dnsWriteID+`","name":"DNS Write","scopes":["com.cloudflare.api.account.zone"],"is_selectable":true},`+
					`{"id":"`+workersWriteID+`","name":"Workers Scripts Write","scopes":["com.cloudflare.api.account"],"is_selectable":true}`+
					`]}`)
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens"):
				c.listCalls.Add(1)
				writeTokenCountEnvelope(w, 0)
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens"):
				n := c.createCalls.Add(1)
				writeEnvelope(w, http.StatusOK, fmt.Sprintf(
					`{"success":true,"result":{"id":"tok-%d","value":"val-%d","name":"obao-r-%d"}}`, n, n, n,
				))
			default:
				t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
			}
		}))
		t.Cleanup(srv.Close)

		b, storage := newTestBackendWithAPI(t, srv.URL)
		ctx := context.Background()
		mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
			"cloudflare_account_id":     testAccountID,
			"cloudflare_api_token":      "account-parent",
			"cloudflare_user_api_token": "user-parent",
		})
		return b, storage, c
	}

	acctPolicy := func(pgJSON string) string {
		return `[{"permission_groups":` + pgJSON + `,"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`
	}

	t.Run("empty_list_allows_id_and_name_roles", func(t *testing.T) {
		ctx := context.Background()
		b, storage, c := setup(t)

		mustWrite(t, ctx, b, storage, "role/by-id", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies":   acctPolicy(`[{"id":"` + dnsWriteID + `"}]`),
		})
		mustWrite(t, ctx, b, storage, "role/by-name", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies":   acctPolicy(`[{"name":"Workers Scripts Write"}]`),
		})

		for _, role := range []string{"by-id", "by-name"} {
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "creds/" + role,
				Storage:   storage,
			})
			if err != nil || resp == nil || resp.IsError() || resp.Secret == nil {
				t.Fatalf("mint %s with empty allow list: err=%v resp=%v", role, err, resp)
			}
		}
		if got := c.createCalls.Load(); got != 2 {
			t.Fatalf("createCalls = %d, want 2", got)
		}
	})

	t.Run("listed_ids_mint_and_unlisted_refused_with_no_create_call", func(t *testing.T) {
		ctx := context.Background()
		b, storage, c := setup(t)

		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "config",
			Storage:   storage,
			Data: map[string]interface{}{
				"allowed_permission_groups": []string{dnsReadID, userReadID},
			},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("config update: err=%v resp=%v", err, resp)
		}

		// Role writes themselves are not blocked by allowed_permission_groups.
		mustWrite(t, ctx, b, storage, "role/allowed-id", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies":   acctPolicy(`[{"id":"` + dnsReadID + `"}]`),
		})
		mustWrite(t, ctx, b, storage, "role/allowed-padded-id", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies":   acctPolicy(`[{"id":" ` + dnsReadID + `\t"}]`),
		})
		t.Run("padded_id_is_stored_trimmed_and_mints", func(t *testing.T) {
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "role/allowed-padded-id",
				Storage:   storage,
			})
			if err != nil || resp == nil || resp.IsError() {
				t.Fatalf("read padded role: err=%v resp=%v", err, resp)
			}
			var stored []policy
			if err := json.Unmarshal(resp.Data["policies"].(json.RawMessage), &stored); err != nil {
				t.Fatalf("decode stored policies: %v", err)
			}
			if got := stored[0].PermissionGroups[0].ID; got != dnsReadID {
				t.Errorf("stored permission group ID = %q, want %q", got, dnsReadID)
			}
			if creds := mustCreds(t, ctx, b, storage, "allowed-padded-id"); creds == nil || creds.Secret == nil {
				t.Fatal("padded role did not mint credentials")
			}
		})
		mustWrite(t, ctx, b, storage, "role/allowed-name", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies":   acctPolicy(`[{"name":"DNS Read"}]`),
		})
		mustWrite(t, ctx, b, storage, "role/allowed-user", map[string]interface{}{
			"token_type": tokenTypeUser,
			"policies":   `[{"permission_groups":[{"id":"` + userReadID + `"}],"resources":{"com.cloudflare.api.user.*":"*"}}]`,
		})
		mustWrite(t, ctx, b, storage, "role/denied-id", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies":   acctPolicy(`[{"id":"` + dnsWriteID + `"}]`),
		})
		mustWrite(t, ctx, b, storage, "role/denied-name", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies":   acctPolicy(`[{"name":"DNS Write"}]`),
		})
		mustWrite(t, ctx, b, storage, "role/denied-user", map[string]interface{}{
			"token_type": tokenTypeUser,
			"policies":   `[{"permission_groups":[{"name":"DNS Write"}],"resources":{"com.cloudflare.api.user.*":"*"}}]`,
		})
		mustWrite(t, ctx, b, storage, "role/mixed-policies", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies": `[` +
				`{"permission_groups":[{"id":"` + dnsReadID + `"}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}},` +
				`{"permission_groups":[{"name":"Workers Scripts Write"}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}` +
				`]`,
		})
		mustWrite(t, ctx, b, storage, "role/multiple-denied", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies":   acctPolicy(`[{"id":"` + dnsWriteID + `"},{"id":"` + workersWriteID + `"}]`),
		})
		mustWrite(t, ctx, b, storage, "role/deny-effect-unlisted", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies":   `[{"effect":"deny","permission_groups":[{"id":"` + dnsWriteID + `"}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`,
		})

		// Allowed roles mint through both Read and Update operations.
		for _, tc := range []struct {
			role string
			op   logical.Operation
		}{
			{role: "allowed-id", op: logical.ReadOperation},
			{role: "allowed-id", op: logical.UpdateOperation},
			{role: "allowed-name", op: logical.ReadOperation},
			{role: "allowed-user", op: logical.ReadOperation},
		} {
			before := c.createCalls.Load()
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: tc.op,
				Path:      "creds/" + tc.role,
				Storage:   storage,
			})
			if err != nil || resp == nil || resp.IsError() || resp.Secret == nil {
				t.Fatalf("allowed %s (%s): err=%v resp=%v", tc.role, tc.op, err, resp)
			}
			if got := c.createCalls.Load() - before; got != 1 {
				t.Fatalf("allowed %s (%s): createCalls delta = %d, want 1", tc.role, tc.op, got)
			}
		}

		// Unlisted roles are refused before token listing or creation, naming the group ID(s).
		for _, tc := range []struct {
			role        string
			op          logical.Operation
			wantIDs     []string
			forbidIDs   []string
			wantPGCalls int32
		}{
			{role: "denied-id", op: logical.ReadOperation, wantIDs: []string{dnsWriteID}, wantPGCalls: 0},
			{role: "denied-id", op: logical.UpdateOperation, wantIDs: []string{dnsWriteID}, wantPGCalls: 0},
			{role: "denied-name", op: logical.ReadOperation, wantIDs: []string{dnsWriteID}, wantPGCalls: 1},
			{role: "denied-user", op: logical.ReadOperation, wantIDs: []string{dnsWriteID}, wantPGCalls: 1},
			{role: "mixed-policies", op: logical.ReadOperation, wantIDs: []string{workersWriteID}, forbidIDs: []string{dnsReadID}, wantPGCalls: 1},
			{role: "multiple-denied", op: logical.ReadOperation, wantIDs: []string{dnsWriteID, workersWriteID}, wantPGCalls: 0},
			{role: "deny-effect-unlisted", op: logical.ReadOperation, wantIDs: []string{dnsWriteID}, wantPGCalls: 0},
		} {
			t.Run(tc.role+"_"+string(tc.op), func(t *testing.T) {
				beforePG := c.pgCalls.Load()
				beforeList := c.listCalls.Load()
				beforeCreate := c.createCalls.Load()

				resp, err := b.HandleRequest(ctx, &logical.Request{
					Operation: tc.op,
					Path:      "creds/" + tc.role,
					Storage:   storage,
				})
				if err != nil {
					t.Fatalf("unexpected hard error: %v", err)
				}
				if resp == nil || !resp.IsError() {
					t.Fatalf("expected error response for %s, got %#v", tc.role, resp)
				}
				msg := resp.Error().Error()
				for _, id := range tc.wantIDs {
					if !strings.Contains(msg, id) {
						t.Fatalf("refusal %q does not name disallowed group ID %q", msg, id)
					}
				}
				for _, id := range tc.forbidIDs {
					if strings.Contains(msg, id) {
						t.Fatalf("refusal %q unexpectedly named allowed group ID %q", msg, id)
					}
				}
				if got := c.pgCalls.Load() - beforePG; got != tc.wantPGCalls {
					t.Fatalf("permission_groups calls = %d, want %d", got, tc.wantPGCalls)
				}
				if got := c.listCalls.Load() - beforeList; got != 0 {
					t.Fatalf("listTokens calls = %d, want 0", got)
				}
				if got := c.createCalls.Load() - beforeCreate; got != 0 {
					t.Fatalf("createToken calls = %d, want 0", got)
				}
			})
		}
	})

	t.Run("tightening_affects_next_mint_of_existing_roles_and_clearing_reallows", func(t *testing.T) {
		ctx := context.Background()
		b, storage, c := setup(t)

		mustWrite(t, ctx, b, storage, "role/existing-id", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies":   acctPolicy(`[{"id":"` + dnsWriteID + `"}]`),
		})
		mustWrite(t, ctx, b, storage, "role/existing-name", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies":   acctPolicy(`[{"name":"DNS Write"}]`),
		})

		// Both mint initially with no allow list.
		for _, role := range []string{"existing-id", "existing-name"} {
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "creds/" + role,
				Storage:   storage,
			})
			if err != nil || resp == nil || resp.IsError() || resp.Secret == nil {
				t.Fatalf("initial mint %s: err=%v resp=%v", role, err, resp)
			}
		}
		if got := c.createCalls.Load(); got != 2 {
			t.Fatalf("initial createCalls = %d, want 2", got)
		}

		// Tighten allowed_permission_groups to exclude dnsWriteID without touching the roles.
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "config",
			Storage:   storage,
			Data: map[string]interface{}{
				"allowed_permission_groups": []string{dnsReadID},
			},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("tighten config: err=%v resp=%v", err, resp)
		}

		for _, role := range []string{"existing-id", "existing-name"} {
			beforeCreate := c.createCalls.Load()
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "creds/" + role,
				Storage:   storage,
			})
			if err != nil {
				t.Fatalf("mint %s after tighten hard error: %v", role, err)
			}
			if resp == nil || !resp.IsError() || !strings.Contains(resp.Error().Error(), dnsWriteID) {
				t.Fatalf("mint %s after tighten: got %#v, want refusal naming %s", role, resp, dnsWriteID)
			}
			if got := c.createCalls.Load() - beforeCreate; got != 0 {
				t.Fatalf("mint %s after tighten made %d create calls, want 0", role, got)
			}
		}

		// Clearing allowed_permission_groups restores unrestricted minting.
		resp, err = b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "config",
			Storage:   storage,
			Data: map[string]interface{}{
				"allowed_permission_groups": []string{},
			},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("clear allow list: err=%v resp=%v", err, resp)
		}

		resp, err = b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "creds/existing-id",
			Storage:   storage,
		})
		if err != nil || resp == nil || resp.IsError() || resp.Secret == nil {
			t.Fatalf("mint after clearing allow list: err=%v resp=%v", err, resp)
		}
		if got := c.createCalls.Load(); got != 3 {
			t.Fatalf("final createCalls = %d, want 3", got)
		}
	})
}
