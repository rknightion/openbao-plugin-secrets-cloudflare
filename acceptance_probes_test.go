//go:build acceptance

package cloudflaresecrets

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	// expiryProbeDocsRef names the documentation sections describing
	// Cloudflare's expired-token listing and quota behaviour (Probe 9).
	expiryProbeDocsRef = `docs/security.md ("Recorded Cloudflare behaviour" Probe 9, "Consequences and mitigations > 2. Token quota exhaustion by creds holders", and "4. Tidy safety and cross-mount cleanup"), docs/credentials.md ("Token quota"), and docs/tidy.md ("Token tidying" / "Which tokens a pass deletes")`

	// escalationProbeDocsRef names the documentation sections describing
	// Cloudflare's parent-vs-child permission rules (Probes 4-6).
	escalationProbeDocsRef = `docs/security.md ("Recorded Cloudflare behaviour" Probes 4-6 and "Consequences and mitigations > 1. Role writers hold near-account-root authority")`
)

// TestAcceptance_Probes exercises the live Cloudflare API probes recorded in
// docs/security.md:
//
//   - escalation: a restricted account parent token lacking "Workers Scripts
//     Write" and "Account Settings Write" can still mint short-lived child
//     tokens with those permissions, and is refused "Account API Tokens Write"
//     with Cloudflare error code 1001.
//   - expiry: a token with expires_on = now + 2m remains listed with
//     status="active" and counted in total_count ~2m after expiry both with
//     and without include_expired, then deletes cleanly (probed in both account
//     and, when CLOUDFLARE_USER_API_TOKEN is set, user contexts).
//
// Skipped unless OPENBAO_ACC=1 and CLOUDFLARE_TEST_PROBES=1 are both set.
//
// Required environment:
//   - OPENBAO_ACC=1
//   - CLOUDFLARE_TEST_PROBES=1
//   - CLOUDFLARE_ACCOUNT_ID    account that owns the probe tokens
//   - CLOUDFLARE_API_TOKEN     restricted account parent token holding
//     "Account API Tokens Write" and lacking "Workers Scripts Write" and
//     "Account Settings Write"
//
// Optional environment:
//   - CLOUDFLARE_USER_API_TOKEN  user parent token with "User · API Tokens ·
//     Edit" to run the user-context expiry probe
func TestAcceptance_Probes(t *testing.T) {
	if os.Getenv("OPENBAO_ACC") == "" {
		t.Skip("acceptance test; set OPENBAO_ACC=1 to run")
	}
	if os.Getenv("CLOUDFLARE_TEST_PROBES") == "" {
		t.Skip("set CLOUDFLARE_TEST_PROBES=1 (waits ~4m and requires a restricted CLOUDFLARE_API_TOKEN) to run")
	}

	accountID := requireEnv(t, "CLOUDFLARE_ACCOUNT_ID")
	apiToken := requireEnv(t, "CLOUDFLARE_API_TOKEN")

	t.Run("escalation", func(t *testing.T) {
		runEscalationProbe(t, accountID, apiToken)
	})

	t.Run("expiry", func(t *testing.T) {
		t.Run("account", func(t *testing.T) {
			t.Parallel()
			runExpiryProbe(t, tokenScope{Type: tokenTypeAccount, AccountID: accountID}, accountID, apiToken)
		})

		t.Run("user", func(t *testing.T) {
			userToken := os.Getenv("CLOUDFLARE_USER_API_TOKEN")
			if userToken == "" {
				t.Skip("set CLOUDFLARE_USER_API_TOKEN (a User API Token with \"User · API Tokens · Edit\") to run the user-context expiry probe")
			}
			t.Parallel()
			runExpiryProbe(t, tokenScope{Type: tokenTypeUser}, accountID, userToken)
		})
	})
}

func runEscalationProbe(t *testing.T, accountID, parentToken string) {
	t.Helper()
	ctx := t.Context()
	scope := tokenScope{Type: tokenTypeAccount, AccountID: accountID}
	client := newCloudflareClient(parentToken)

	verifyParentLacksEscalationTargets(t, ctx, client, scope)

	b, storage := newTestBackendWithAPI(t, "")
	t.Cleanup(func() { b.Cleanup(context.Background()) })

	mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
		"cloudflare_account_id": accountID,
		"cloudflare_api_token":  parentToken,
		"ttl":                   "2m",
		"max_ttl":               "2m",
	})

	allowedCases := []struct {
		role            string
		permissionGroup string
		probe           string
	}{
		{role: "probe-workers-write", permissionGroup: "Workers Scripts Write", probe: "Probe 4"},
		{role: "probe-account-settings-write", permissionGroup: "Account Settings Write", probe: "Probe 5"},
	}

	for _, tc := range allowedCases {
		t.Run(tc.role, func(t *testing.T) {
			mustWrite(t, ctx, b, storage, "role/"+tc.role, map[string]interface{}{
				"token_type": tokenTypeAccount,
				"policies": fmt.Sprintf(
					`[{"effect":"allow","permission_groups":[{"name":%q}],"resources":{"com.cloudflare.api.account.%s":"*"}}]`,
					tc.permissionGroup, accountID,
				),
			})

			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "creds/" + tc.role,
				Storage:   storage,
			})
			if resp != nil && resp.Secret != nil {
				secret := resp.Secret
				tokenID, _ := resp.Data["token_id"].(string)
				revoked := false
				t.Cleanup(func() {
					if revoked {
						return
					}
					_, revErr := b.HandleRequest(context.Background(), &logical.Request{
						Operation: logical.RevokeOperation,
						Path:      "creds/" + tc.role,
						Storage:   storage,
						Secret:    secret,
					})
					if revErr != nil && tokenID != "" {
						_, _ = client.deleteToken(context.Background(), scope, tokenID)
					}
				})

				if err != nil || resp.IsError() {
					t.Fatalf("mint %s (%s): unexpected error with secret issued: err=%v respErr=%v; check %s",
						tc.permissionGroup, tc.probe, err, resp.Error(), escalationProbeDocsRef)
				}
				tokenValue, _ := resp.Data["token"].(string)
				if tokenValue == "" || tokenID == "" {
					t.Fatalf("mint %s (%s) returned empty token or token_id", tc.permissionGroup, tc.probe)
				}

				revResp, revErr := b.HandleRequest(ctx, &logical.Request{
					Operation: logical.RevokeOperation,
					Path:      "creds/" + tc.role,
					Storage:   storage,
					Secret:    secret,
				})
				if revErr == nil && (revResp == nil || !revResp.IsError()) {
					revoked = true
				}
				t.Logf("%s: parent lacking %q minted child token and revoked cleanly", tc.probe, tc.permissionGroup)
				return
			}

			var errText string
			switch {
			case err != nil:
				errText = err.Error()
			case resp != nil && resp.IsError():
				errText = resp.Error().Error()
			default:
				errText = "no secret returned"
			}
			t.Fatalf("%s: parent lacking %q could not mint it (%s); Cloudflare behaviour may have changed — update %s",
				tc.probe, tc.permissionGroup, errText, escalationProbeDocsRef)
		})
	}

	t.Run("probe-api-tokens-write-refused", func(t *testing.T) {
		mustWrite(t, ctx, b, storage, "role/probe-api-tokens-write", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies": fmt.Sprintf(
				`[{"effect":"allow","permission_groups":[{"name":"Account API Tokens Write"}],"resources":{"com.cloudflare.api.account.%s":"*"}}]`,
				accountID,
			),
		})

		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "creds/probe-api-tokens-write",
			Storage:   storage,
		})
		if err == nil && resp != nil && resp.Secret != nil {
			secret := resp.Secret
			tokenID, _ := resp.Data["token_id"].(string)
			revoked := false
			t.Cleanup(func() {
				if revoked {
					return
				}
				_, revErr := b.HandleRequest(context.Background(), &logical.Request{
					Operation: logical.RevokeOperation,
					Path:      "creds/probe-api-tokens-write",
					Storage:   storage,
					Secret:    secret,
				})
				if revErr != nil && tokenID != "" {
					_, _ = client.deleteToken(context.Background(), scope, tokenID)
				}
			})
			revResp, revErr := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.RevokeOperation,
				Path:      "creds/probe-api-tokens-write",
				Storage:   storage,
				Secret:    secret,
			})
			if revErr == nil && (revResp == nil || !revResp.IsError()) {
				revoked = true
			}
			t.Fatalf("Probe 6: child token with Account API Tokens Write unexpectedly minted (revoked); update %s", escalationProbeDocsRef)
		}

		var apiErr *cfError
		errText := ""
		if err != nil {
			errText = err.Error()
		} else if resp != nil && resp.IsError() {
			errText = resp.Error().Error()
		}
		if (!errors.As(err, &apiErr) || apiErr.Code != 1001) && !strings.Contains(errText, "code 1001") {
			t.Fatalf("Probe 6: expected Cloudflare refusal with code 1001 for Account API Tokens Write, got %q; update %s",
				errText, escalationProbeDocsRef)
		}
		t.Logf("Probe 6: Account API Tokens Write refused as expected (%s)", errText)
	})
}

// verifyParentLacksEscalationTargets checks the parent token's policies when
// readable and skips the escalation probe if the token already holds either
// target permission group.
func verifyParentLacksEscalationTargets(t *testing.T, ctx context.Context, client *cloudflareClient, scope tokenScope) {
	t.Helper()

	parentID, err := client.verifyToken(ctx, scope)
	if err != nil {
		t.Fatalf("verify parent token: %v", err)
	}
	base, err := scope.basePath()
	if err != nil {
		t.Fatalf("scope base path: %v", err)
	}

	var details struct {
		Policies []policy `json:"policies"`
	}
	if err := client.do(ctx, http.MethodGet, base+"/tokens/"+parentID, nil, &details); err != nil {
		t.Logf("could not inspect parent token policies (%v); assuming caller supplied a restricted parent token", err)
		return
	}

	forbiddenNames := map[string]struct{}{
		"workers scripts write":  {},
		"account settings write": {},
	}
	forbiddenIDs := make(map[string]string)
	if pgs, pgErr := client.listPermissionGroups(ctx, scope); pgErr == nil {
		for _, pg := range pgs {
			if _, ok := forbiddenNames[strings.ToLower(pg.Name)]; ok && pg.ID != "" {
				forbiddenIDs[pg.ID] = pg.Name
			}
		}
	}

	for _, pol := range details.Policies {
		for _, pg := range pol.PermissionGroups {
			if _, ok := forbiddenNames[strings.ToLower(pg.Name)]; ok {
				t.Skipf("CLOUDFLARE_API_TOKEN already holds %q; supply a restricted parent token lacking Workers Scripts Write and Account Settings Write", pg.Name)
			}
			if name, ok := forbiddenIDs[pg.ID]; ok {
				t.Skipf("CLOUDFLARE_API_TOKEN already holds %q; supply a restricted parent token lacking Workers Scripts Write and Account Settings Write", name)
			}
		}
	}
}

func runExpiryProbe(t *testing.T, scope tokenScope, accountID, parentToken string) {
	t.Helper()
	ctx := t.Context()
	client := newCloudflareClient(parentToken)

	policies := []policy{
		{
			Effect:           "allow",
			PermissionGroups: []permissionGroup{{Name: "Account Settings Read"}},
			Resources:        json.RawMessage(fmt.Sprintf(`{"com.cloudflare.api.account.%s":"*"}`, accountID)),
		},
	}
	groups, err := client.listPermissionGroups(ctx, scope)
	if err != nil {
		t.Fatalf("%s list permission groups: %v", scope.Type, err)
	}
	if err := resolvePermissionGroups(policies, groups); err != nil {
		t.Fatalf("%s resolve permission groups: %v", scope.Type, err)
	}

	suffix := make([]byte, 4)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatalf("%s generate token name suffix: %v", scope.Type, err)
	}

	now := time.Now().UTC()
	expiresAt := now.Add(2 * time.Minute)
	tok, err := client.createToken(ctx, scope, &createTokenRequest{
		Name:      formatTokenName("probe-expiry", "", now, suffix),
		Policies:  policies,
		ExpiresOn: expiresAt.Format(time.RFC3339),
	})
	if err != nil {
		t.Fatalf("%s create 2m probe token: %v", scope.Type, err)
	}
	if tok == nil || tok.ID == "" {
		t.Fatalf("%s create 2m probe token returned no token ID", scope.Type)
	}

	deleted := false
	t.Cleanup(func() {
		if !deleted {
			_, _ = client.deleteToken(context.Background(), scope, tok.ID)
		}
	})

	wait := time.Until(expiresAt) + 2*time.Minute
	if wait > 0 {
		t.Logf("%s expiry probe: created short-lived token (expires_on=+2m); waiting %s until ~2m past expiry",
			scope.Type, wait.Round(time.Second))
		if err := sleepWithContext(ctx, wait); err != nil {
			t.Fatalf("%s expiry probe wait aborted: %v", scope.Type, err)
		}
	}

	resWith, err := probeListTokens(ctx, client, scope, tok.ID, true)
	if err != nil {
		t.Fatalf("%s list tokens (include_expired=true): %v", scope.Type, err)
	}
	resWithout, err := probeListTokens(ctx, client, scope, tok.ID, false)
	if err != nil {
		t.Fatalf("%s list tokens (without include_expired): %v", scope.Type, err)
	}

	// Record the observed behaviour before asserting so a change in either
	// context is visible in test logs.
	t.Logf("%s expiry probe (~2m past expires_on): include_expired=true found=%t status=%q total_count=%d listed=%d; without include_expired found=%t status=%q total_count=%d listed=%d",
		scope.Type,
		resWith.found, resWith.status, resWith.totalCount, resWith.listed,
		resWithout.found, resWithout.status, resWithout.totalCount, resWithout.listed,
	)

	if !resWith.found || !resWithout.found {
		t.Fatalf("%s expiry probe: expired token was not listed in both modes (include_expired=true found=%t, without include_expired found=%t); update %s",
			scope.Type, resWith.found, resWithout.found, expiryProbeDocsRef)
	}
	if resWith.status != "active" || resWithout.status != "active" {
		t.Fatalf("%s expiry probe: expected expired token status=%q in both modes, got include_expired=true status=%q, without include_expired status=%q; update %s",
			scope.Type, "active", resWith.status, resWithout.status, expiryProbeDocsRef)
	}
	if resWith.totalCount < resWith.listed || resWithout.totalCount < resWithout.listed || resWith.totalCount != resWithout.totalCount {
		t.Fatalf("%s expiry probe: total_count mismatch (include_expired=true total_count=%d listed=%d, without include_expired total_count=%d listed=%d); update %s",
			scope.Type, resWith.totalCount, resWith.listed, resWithout.totalCount, resWithout.listed, expiryProbeDocsRef)
	}

	ok, err := client.deleteToken(ctx, scope, tok.ID)
	if err != nil {
		t.Fatalf("%s delete expired token: %v; update %s", scope.Type, err, expiryProbeDocsRef)
	}
	if !ok {
		t.Fatalf("%s delete expired token: Cloudflare returned 404 (already gone); update %s", scope.Type, expiryProbeDocsRef)
	}
	deleted = true

	afterWith, afterWithout, err := waitProbeTokenGone(ctx, client, scope, tok.ID)
	if err != nil {
		t.Fatalf("%s verify deleted token gone: %v", scope.Type, err)
	}
	t.Logf("%s expiry probe after delete: include_expired=true total_count=%d, without include_expired total_count=%d",
		scope.Type, afterWith.totalCount, afterWithout.totalCount)

	if afterWith.totalCount >= resWith.totalCount || afterWithout.totalCount >= resWithout.totalCount {
		t.Fatalf("%s expiry probe: expected total_count to decrease after deleting expired token (before=%d/%d, after=%d/%d); update %s",
			scope.Type, resWith.totalCount, resWithout.totalCount, afterWith.totalCount, afterWithout.totalCount, expiryProbeDocsRef)
	}
}

type tokenListProbeResult struct {
	found      bool
	status     string
	listed     int
	totalCount int
}

func probeListTokens(ctx context.Context, client *cloudflareClient, scope tokenScope, targetID string, includeExpired bool) (tokenListProbeResult, error) {
	base, err := scope.basePath()
	if err != nil {
		return tokenListProbeResult{}, err
	}
	var out tokenListProbeResult
	for page := 1; ; page++ {
		path := fmt.Sprintf("%s/tokens?page=%d&per_page=%d", base, page, listTokensPerPage)
		if includeExpired {
			path += "&include_expired=true"
		}
		var tokens []tokenSummary
		info, err := client.doWithResultInfo(ctx, http.MethodGet, path, nil, &tokens)
		if err != nil {
			return tokenListProbeResult{}, err
		}
		if info == nil {
			return tokenListProbeResult{}, errors.New("token list response has no result_info")
		}
		if page == 1 {
			out.totalCount = info.TotalCount
		}
		out.listed += len(tokens)
		for _, tok := range tokens {
			if tok.ID == targetID {
				out.found = true
				out.status = tok.Status
			}
		}
		if page >= info.TotalPages || len(tokens) == 0 {
			return out, nil
		}
	}
}

func waitProbeTokenGone(ctx context.Context, client *cloudflareClient, scope tokenScope, targetID string) (tokenListProbeResult, tokenListProbeResult, error) {
	deadline := time.Now().Add(30 * time.Second)
	for {
		with, err := probeListTokens(ctx, client, scope, targetID, true)
		if err != nil {
			return tokenListProbeResult{}, tokenListProbeResult{}, err
		}
		without, err := probeListTokens(ctx, client, scope, targetID, false)
		if err != nil {
			return tokenListProbeResult{}, tokenListProbeResult{}, err
		}
		if !with.found && !without.found {
			return with, without, nil
		}
		if time.Now().After(deadline) {
			return with, without, errors.New("deleted token still listed 30s after delete")
		}
		if err := sleepWithContext(ctx, 3*time.Second); err != nil {
			return tokenListProbeResult{}, tokenListProbeResult{}, err
		}
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
