package cloudflaresecrets

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

var samplePermissionGroups = []permissionGroup{
	{ID: "pg-dns-read", Name: "DNS Read"},
	{ID: "pg-zone-read", Name: "Zone Read"},
	{ID: "pg-dns-write", Name: "DNS Write"},
}

func TestParsePolicies_Valid(t *testing.T) {
	raw := `[
		{
			"permission_groups": [{"name": "DNS Read"}, {"id": "pg-zone-read"}],
			"resources": {"com.cloudflare.api.account.zone.abc": "*"}
		}
	]`
	policies, err := parsePolicies(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(policies) != 1 {
		t.Fatalf("expected 1 policy, got %d", len(policies))
	}
	if policies[0].Effect != "allow" {
		t.Fatalf("expected default effect 'allow', got %q", policies[0].Effect)
	}
}

func TestParsePolicies_Invalid(t *testing.T) {
	cases := map[string]string{
		"empty":                   ``,
		"not an array":            `{"permission_groups": []}`,
		"no permissions":          `[{"resources": {"x": "*"}}]`,
		"no resources":            `[{"permission_groups": [{"id": "a"}]}]`,
		"pg without id/nm":        `[{"permission_groups": [{}], "resources": {"x": "*"}}]`,
		"blank id":                `[{"permission_groups": [{"id": ""}], "resources": {"x": "*"}}]`,
		"whitespace id":           `[{"permission_groups": [{"id": "   "}], "resources": {"x": "*"}}]`,
		"blank id with name":      `[{"permission_groups": [{"id": "", "name": "DNS Read"}], "resources": {"x": "*"}}]`,
		"whitespace id with name": `[{"permission_groups": [{"id": " \t ", "name": "DNS Read"}], "resources": {"x": "*"}}]`,
		"null id with name":       `[{"permission_groups": [{"id": null, "name": "DNS Read"}], "resources": {"x": "*"}}]`,
		"blank name only":         `[{"permission_groups": [{"name": ""}], "resources": {"x": "*"}}]`,
		"whitespace name only":    `[{"permission_groups": [{"name": "   "}], "resources": {"x": "*"}}]`,
		"null name only":          `[{"permission_groups": [{"name": null}], "resources": {"x": "*"}}]`,
		"unknown pg field":        `[{"permission_groups": [{"id": "a", "scopes": ["x"]}], "resources": {"x": "*"}}]`,
		"bad effect":              `[{"effect": "maybe", "permission_groups": [{"id": "a"}], "resources": {"x": "*"}}]`,
	}
	for name, raw := range cases {
		if _, err := parsePolicies(raw); err == nil {
			t.Errorf("%s: expected error, got nil", name)
		}
	}
}

func TestParsePolicies_BlankNameWithValidID(t *testing.T) {
	for _, raw := range []string{
		`[{"permission_groups": [{"id": "pg-dns-read", "name": ""}], "resources": {"x": "*"}}]`,
		`[{"permission_groups": [{"id": "pg-dns-read", "name": "   "}], "resources": {"x": "*"}}]`,
		`[{"permission_groups": [{"id": "pg-dns-read", "name": null}], "resources": {"x": "*"}}]`,
	} {
		policies, err := parsePolicies(raw)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", raw, err)
		}
		pg := policies[0].PermissionGroups[0]
		if pg.ID != "pg-dns-read" || pg.Name != "" {
			t.Fatalf("%s: got %+v, want {ID:pg-dns-read Name:\"\"}", raw, pg)
		}
	}
}

func TestRoleWrite_BlankIDRejectedAndMakesNoCloudflareCall(t *testing.T) {
	var cfCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfCalls.Add(1)
		t.Errorf("role write unexpectedly called Cloudflare: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	b, storage := newTestBackendWithAPI(t, srv.URL)
	ctx := context.Background()
	mustWrite(t, ctx, b, storage, "config", map[string]any{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "parent",
	})

	for name, policies := range map[string]string{
		"empty_id_with_name":      `[{"permission_groups":[{"id":"","name":"DNS Read"}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`,
		"whitespace_id_with_name": `[{"permission_groups":[{"id":"  ","name":"DNS Read"}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`,
		"whitespace_name_only":    `[{"permission_groups":[{"name":"  "}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`,
	} {
		t.Run(name, func(t *testing.T) {
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.CreateOperation,
				Path:      "role/" + name,
				Storage:   storage,
				Data:      map[string]any{"policies": policies},
			})
			if err != nil {
				t.Fatalf("unexpected hard error: %v", err)
			}
			if resp == nil || !resp.IsError() {
				t.Fatalf("expected error response for %s, got %v", name, resp)
			}
		})
	}

	mustWrite(t, ctx, b, storage, "role/good", map[string]any{
		"policies": `[{"permission_groups":[{"id":"pg-dns-read","name":"  "}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`,
	})
	readResp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "role/good",
		Storage:   storage,
	})
	if err != nil || readResp == nil || readResp.IsError() {
		t.Fatalf("read role/good: err=%v resp=%v", err, readResp)
	}
	storedPolicies := string(readResp.Data["policies"].(json.RawMessage))
	if storedPolicies != `[{"effect":"allow","resources":{"com.cloudflare.api.account.`+testAccountID+`":"*"},"permission_groups":[{"id":"pg-dns-read"}]}]` {
		t.Fatalf("unexpected canonical stored policies: %s", storedPolicies)
	}

	if got := cfCalls.Load(); got != 0 {
		t.Fatalf("role writes made %d Cloudflare calls, want 0", got)
	}
}

func TestParsePolicies_NestedResources(t *testing.T) {
	// All-zones-in-account nested resource form must be accepted verbatim.
	raw := `[
		{
			"permission_groups": [{"id": "pg-dns-read"}],
			"resources": {
				"com.cloudflare.api.account.acct123": {"com.cloudflare.api.account.zone.*": "*"}
			}
		}
	]`
	policies, err := parsePolicies(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(policies[0].Resources) == 0 {
		t.Fatal("resources were dropped")
	}
}

func TestResolvePermissionGroups_ByName(t *testing.T) {
	policies := []policy{
		{
			PermissionGroups: []permissionGroup{{Name: "DNS Read"}, {ID: "pg-dns-write"}},
			Resources:        json.RawMessage(`{"x":"*"}`),
		},
	}
	if err := resolvePermissionGroups(policies, samplePermissionGroups); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	pgs := policies[0].PermissionGroups
	if pgs[0].ID != "pg-dns-read" {
		t.Fatalf("expected name resolved to pg-dns-read, got %q", pgs[0].ID)
	}
	if pgs[0].Name != "" {
		t.Fatalf("expected Name cleared after resolution, got %q", pgs[0].Name)
	}
	if pgs[1].ID != "pg-dns-write" {
		t.Fatalf("expected passthrough id pg-dns-write, got %q", pgs[1].ID)
	}
}

func TestPoliciesNeedNameResolution(t *testing.T) {
	idOnly := []policy{{PermissionGroups: []permissionGroup{{ID: "a"}, {ID: "b"}}}}
	if policiesNeedNameResolution(idOnly) {
		t.Fatal("ID-only policies should not need name resolution (would trigger a needless API call)")
	}
	withName := []policy{{PermissionGroups: []permissionGroup{{ID: "a"}, {Name: "DNS Read"}}}}
	if !policiesNeedNameResolution(withName) {
		t.Fatal("a name-only permission group must require resolution")
	}
}

func TestResolvePermissionGroups_ClearsNameWithoutCatalog(t *testing.T) {
	// When no name resolution is needed, resolve is still called with a nil
	// catalog and must pass through IDs while clearing any stray names.
	policies := []policy{{PermissionGroups: []permissionGroup{{ID: "a", Name: "DNS Read"}}}}
	if err := resolvePermissionGroups(policies, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	pg := policies[0].PermissionGroups[0]
	if pg.ID != "a" || pg.Name != "" {
		t.Fatalf("expected {id:a name:\"\"}, got {id:%s name:%q}", pg.ID, pg.Name)
	}
}

func TestResolvePermissionGroups_UnknownName(t *testing.T) {
	policies := []policy{
		{
			PermissionGroups: []permissionGroup{{Name: "Nonexistent Group"}},
			Resources:        json.RawMessage(`{"x":"*"}`),
		},
	}
	if err := resolvePermissionGroups(policies, samplePermissionGroups); err == nil {
		t.Fatal("expected error for unknown permission group name")
	}
}

func TestTokenScopeBasePath(t *testing.T) {
	cases := []struct {
		scope   tokenScope
		want    string
		wantErr bool
	}{
		{tokenScope{Type: tokenTypeUser}, "/user", false},
		{tokenScope{Type: tokenTypeAccount, AccountID: "abc"}, "/accounts/abc", false},
		{tokenScope{Type: "", AccountID: "abc"}, "/accounts/abc", false},
		{tokenScope{Type: tokenTypeAccount}, "", true},
		{tokenScope{Type: "bogus"}, "", true},
	}
	for _, c := range cases {
		got, err := c.scope.basePath()
		if c.wantErr {
			if err == nil {
				t.Errorf("%+v: expected error", c.scope)
			}
			continue
		}
		if err != nil {
			t.Errorf("%+v: unexpected error: %v", c.scope, err)
		}
		if got != c.want {
			t.Errorf("%+v: expected %q, got %q", c.scope, c.want, got)
		}
	}
}

func TestMaskToken(t *testing.T) {
	// A configured token becomes a fixed marker that leaks neither its content
	// nor its length; an unset token stays empty.
	if got := maskToken("abcdef1234"); got != redactedToken {
		t.Fatalf("expected %q, got %q", redactedToken, got)
	}
	if got := maskToken("a-different-length-secret"); got != redactedToken {
		t.Fatalf("mask must not depend on length: got %q", got)
	}
	if got := maskToken(""); got != "" {
		t.Fatalf("expected empty for unset token, got %q", got)
	}
}
