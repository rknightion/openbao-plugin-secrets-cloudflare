package cloudflaresecrets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestR2SecretAccessKey is a known-answer test: the secret is the lowercase hex
// SHA-256 of the token value. SHA-256("abc") is a well-known digest.
func TestR2SecretAccessKey(t *testing.T) {
	const wantABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got := r2SecretAccessKey("abc"); got != wantABC {
		t.Fatalf("r2SecretAccessKey(abc) = %q, want %q", got, wantABC)
	}
	if got := r2Endpoint(testAccountID); got != "https://"+testAccountID+".r2.cloudflarestorage.com" {
		t.Fatalf("unexpected endpoint: %q", got)
	}
}

// TestCredsR2CredentialsOptIn verifies that a role with r2_s3_credentials=true
// gets the derived keypair and endpoint in its creds response, and a role
// without it does not. [M11]
func TestCredsR2CredentialsOptIn(t *testing.T) {
	const tokID = "cafebabecafebabecafebabecafebabe"
	const tokValue = "v1.0-the-minted-token-value"

	var userCreates atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens") {
			writeTokenCountEnvelope(w, 0)
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens") {
			if r.URL.Path == "/user/tokens" {
				userCreates.Add(1)
			}
			writeEnvelope(w, http.StatusOK,
				`{"success":true,"result":{"id":"`+tokID+`","value":"`+tokValue+`","name":"vault-r2-1"}}`)
			return
		}
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
	}))
	defer srv.Close()

	b, storage := newTestBackendWithAPI(t, srv.URL)
	ctx := context.Background()

	mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
		"cloudflare_account_id":     testAccountID,
		"cloudflare_api_token":      "parent",
		"cloudflare_user_api_token": "fixture-user-parent",
	})

	// Permission group referenced by ID so no live-catalog round-trip is needed.
	policies := `[{"permission_groups":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`

	mustWrite(t, ctx, b, storage, "role/r2", map[string]interface{}{
		"token_type":        "account",
		"policies":          policies,
		"r2_s3_credentials": true,
	})
	mustWrite(t, ctx, b, storage, "role/plain", map[string]interface{}{
		"token_type": "account",
		"policies":   policies,
	})

	// R2 role: keypair + endpoint present and correct.
	resp := mustCreds(t, ctx, b, storage, "r2")
	if resp.Data["r2_access_key_id"] != tokID {
		t.Fatalf("r2_access_key_id = %v, want token id %s", resp.Data["r2_access_key_id"], tokID)
	}
	sk, _ := resp.Data["r2_secret_access_key"].(string)
	if sk != r2SecretAccessKey(tokValue) {
		t.Fatalf("r2_secret_access_key mismatch")
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(sk) {
		t.Fatalf("r2_secret_access_key is not 64-char hex: %q", sk)
	}
	if resp.Data["r2_endpoint"] != r2Endpoint(testAccountID) {
		t.Fatalf("r2_endpoint = %v", resp.Data["r2_endpoint"])
	}

	// Non-R2 role: none of the R2 fields present.
	resp2 := mustCreds(t, ctx, b, storage, "plain")
	for _, k := range []string{"r2_access_key_id", "r2_secret_access_key", "r2_endpoint"} {
		if _, ok := resp2.Data[k]; ok {
			t.Fatalf("non-R2 role unexpectedly returned %q", k)
		}
	}

	t.Run("user_role_account_override", func(t *testing.T) {
		const roleAccountID = "fedcba9876543210fedcba9876543210"
		mustWrite(t, ctx, b, storage, "role/user-r2", map[string]any{
			"token_type":        tokenTypeUser,
			"account_id":        roleAccountID,
			"policies":          `[{"permission_groups":[{"id":"fixture-r2-group"}],"resources":{"com.cloudflare.api.account.` + roleAccountID + `":"*"}}]`,
			"r2_s3_credentials": true,
		})
		resp := mustCreds(t, ctx, b, storage, "user-r2")
		if got := userCreates.Load(); got != 1 {
			t.Fatalf("user-context token creates = %d, want 1", got)
		}
		if want := "https://" + roleAccountID + ".r2.cloudflarestorage.com"; resp.Data["r2_endpoint"] != want {
			t.Fatalf("user role r2_endpoint = %v, want %s", resp.Data["r2_endpoint"], want)
		}
	})
}

func mustCreds(t *testing.T, ctx context.Context, b logical.Backend, s logical.Storage, role string) *logical.Response {
	t.Helper()
	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "creds/" + role,
		Storage:   s,
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("creds/%s: err=%v resp=%v", role, err, resp)
	}
	return resp
}
