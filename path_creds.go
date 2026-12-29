package cloudflaresecrets

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	// tokenNamePrefix identifies Cloudflare API tokens minted by this plugin so
	// periodic and manual tidy passes only touch tokens owned by OpenBao.
	tokenNamePrefix = "obao-"

	// Keep the existing role cap. An optional caller segment uses only the
	// space left after the role, time and random suffix.
	maxTokenRoleNameLen   = 64
	maxTokenCallerNameLen = 32
	maxTokenNameLen       = 120

	// Cloudflare's documented shared token allocations. Admission stops at 90%
	// so callers of this plugin cannot consume the capacity reserved for
	// unrelated workloads in the same account or user context.
	cloudflareAccountTokenQuota = 500
	cloudflareUserTokenQuota    = 50
	accountTokenSafetyBudget    = cloudflareAccountTokenQuota * 9 / 10
	userTokenSafetyBudget       = cloudflareUserTokenQuota * 9 / 10
)

var errTokenSafetyBudgetExhausted = errors.New("cloudflare token safety budget exhausted")

func formatTokenName(roleName, caller string, now time.Time, suffix []byte) string {
	role := roleName
	if runes := []rune(role); len(runes) > maxTokenRoleNameLen {
		role = string(runes[:maxTokenRoleNameLen])
	}
	prefix := tokenNamePrefix + role
	tail := fmt.Sprintf("-%d-%s", now.Unix(), hex.EncodeToString(suffix))
	if limit := min(maxTokenCallerNameLen, maxTokenNameLen-len(prefix)-len(tail)-1); caller != "" && limit > 0 {
		if segment := tokenCallerSegment(caller, limit); segment != "" {
			prefix += "-" + segment
		}
	}
	return prefix + tail
}

func tokenCallerSegment(displayName string, limit int) string {
	var segment strings.Builder
	for _, r := range displayName {
		if segment.Len() == limit {
			break
		}
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_':
			segment.WriteRune(r)
		default:
			if s := segment.String(); s != "" && s[len(s)-1] != '-' {
				segment.WriteByte('-')
			}
		}
	}
	return strings.TrimSuffix(segment.String(), "-")
}

func pathCreds(b *cloudflareBackend) *framework.Path {
	return &framework.Path{
		Pattern: "creds/" + framework.GenericNameRegex("name"),
		Fields: map[string]*framework.FieldSchema{
			"name": {
				Type:        framework.TypeLowerCaseString,
				Description: "Name of the role to generate a token from.",
				Required:    true,
			},
			"resources": {
				Type:        framework.TypeCommaStringSlice,
				Description: "Optional list of exact resource keys from the role's allow policies. Deny policies always apply.",
			},
			"ttl": {
				Type:        framework.TypeSignedDurationSecond,
				Description: "Optional lease TTL for this token, between 1s and the effective maximum TTL (role, config, and mount). When set, both the lease TTL and max_ttl for this token are fixed to this value.",
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{
				Callback:                  withFieldValidator(b.pathCredsRead),
				ForwardPerformanceStandby: true,
			},
			logical.UpdateOperation: &framework.PathOperation{
				Callback:                  withFieldValidator(b.pathCredsRead),
				ForwardPerformanceStandby: true,
			},
		},
		HelpSynopsis:    "Generate a dynamic Cloudflare API token from a role.",
		HelpDescription: "Mints a short-lived Cloudflare API token using the named role's token context and policies. The token is leased and revoked (deleted from Cloudflare) on expiry.",
	}
}

func (b *cloudflareBackend) pathCredsRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	roleName := d.Get("name").(string)

	role, err := b.getRole(ctx, req.Storage, roleName)
	if err != nil {
		return nil, err
	}
	if role == nil {
		return logical.ErrorResponse("role %q does not exist", roleName), nil
	}

	tokenType := role.TokenType
	if tokenType == "" {
		tokenType = tokenTypeAccount
	}
	outcome := metricOutcomeError
	start := time.Now()
	defer func() {
		b.metrics.observeMint(tokenType, outcome, time.Since(start))
	}()

	config, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if config == nil {
		return nil, errBackendNotConfigured
	}

	// Resolve the token scope (account vs user) for this role.
	scope := tokenScope{Type: role.TokenType}
	if scope.Type == "" {
		scope.Type = tokenTypeAccount
	}
	if scope.Type == tokenTypeAccount {
		scope.AccountID = role.AccountID
		if scope.AccountID == "" {
			scope.AccountID = config.AccountID
		}
		if scope.AccountID == "" {
			return logical.ErrorResponse("role %q is an account token but no account_id is set on the role or config", roleName), nil
		}
	}

	// Resolve lease bounds: role overrides config; ttl capped by max_ttl.
	ttl := config.TTL
	if role.TTL > 0 {
		ttl = role.TTL
	}
	maxTTL := config.MaxTTL
	if role.MaxTTL > 0 {
		maxTTL = role.MaxTTL
	}
	// OpenBao ends the lease at the mount maximum, so the Cloudflare expiry
	// below must be computed from no more than that.
	if mountMax := b.System().MaxLeaseTTL(); mountMax > 0 && mountMax < maxTTL {
		maxTTL = mountMax
	}
	if maxTTL <= 0 {
		maxTTL = defaultMax
	}
	if ttl > maxTTL {
		ttl = maxTTL
	}

	if v, ok := d.GetOk("ttl"); ok {
		requestedTTL := time.Duration(v.(int)) * time.Second
		if requestedTTL < time.Second || requestedTTL > maxTTL {
			return nil, logical.CodedError(
				http.StatusBadRequest,
				"ttl must be between 1s and %s",
				maxTTL,
			)
		}
		ttl = requestedTTL
		maxTTL = requestedTTL
	}

	policies, err := parsePolicies(string(role.Policies))
	if err != nil {
		return nil, fmt.Errorf("role %q has invalid stored policies: %w", roleName, err)
	}
	if raw, present := d.Raw["resources"]; present {
		policies, err = selectResources(policies, raw)
		if err != nil {
			return nil, err
		}
	}

	// Select the parent credential for this role's token context; fail clearly
	// if that context is not configured.
	parentToken, err := b.parentCredential(ctx, req.Storage, config, scope.Type)
	if err != nil {
		if errors.Is(err, errOAuthUnavailable) {
			return nil, err
		}
		return logical.ErrorResponse(err.Error()), nil
	}
	client := b.newClient(parentToken)

	// Only fetch the catalog when a retained policy references a group by name.
	var groups []permissionGroup
	if policiesNeedNameResolution(policies) {
		groups, err = client.listPermissionGroups(ctx, scope)
		if err != nil {
			if isRateLimitedError(err) {
				outcome = metricOutcomeRateLimited
			}
			return nil, mintUpstreamError(ctx, fmt.Errorf("error listing cloudflare permission groups: %w", err))
		}
	}
	if err := resolvePermissionGroups(policies, groups); err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	if err := enforceAllowedPermissionGroups(policies, config.AllowedPermissionGroups); err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}

	// Cloudflare-side expiry backstop in case OpenBao never revokes. A buffer is
	// added on top of max_ttl so the Cloudflare token always outlives the OpenBao
	// lease's latest possible end (the lease is committed slightly after this
	// call, and clocks may skew); otherwise a lease renewed to its cap could
	// briefly wrap an already-expired token.
	backstop := maxTTL
	if backstop <= 0 {
		backstop = defaultMax
	}
	backstop += expiryBackstopBuffer

	// A random suffix keeps names unique for same-second mints; the timestamp
	// stays for operator forensics in the Cloudflare dashboard.
	suffix := make([]byte, 4)
	if _, err := rand.Read(suffix); err != nil {
		return nil, fmt.Errorf("generating token name suffix: %w", err)
	}

	caller := ""
	if config.IncludeCallerInTokenName {
		caller = req.DisplayName
	}
	now := b.currentTime()
	tokenReq := &createTokenRequest{
		Name:      formatTokenName(roleName, caller, now, suffix),
		Policies:  policies,
		ExpiresOn: now.Add(backstop).Format(time.RFC3339),
	}
	if len(role.RequestIPIn) > 0 || len(role.RequestIPNotIn) > 0 {
		tokenReq.Condition = &tokenCondition{RequestIP: &requestIP{
			In:    role.RequestIPIn,
			NotIn: role.RequestIPNotIn,
		}}
	}

	token, err := b.createTokenWithinSafetyBudget(ctx, client, scope, tokenReq)
	if err != nil {
		if errors.Is(err, errTokenSafetyBudgetExhausted) {
			outcome = metricOutcomeQuotaExhausted
			return nil, logical.CodedError(
				http.StatusTooManyRequests,
				"cloudflare %s token safety budget is exhausted; revoke tokens or run tidy before minting more",
				scope.Type,
			)
		}
		if isRateLimitedError(err) {
			outcome = metricOutcomeRateLimited
		}
		return nil, mintUpstreamError(ctx, fmt.Errorf("error creating cloudflare token: %w", err))
	}
	if token.ID == "" {
		return nil, fmt.Errorf("cloudflare returned a token with no ID; refusing to issue an unrevocable credential")
	}
	b.Logger().Info("minted cloudflare token", "role", roleName, "token_id", token.ID, "token_type", scope.Type)

	resp := b.Secret(cloudflareTokenType).Response(
		map[string]interface{}{
			"token":      token.Value,
			"token_id":   token.ID,
			"token_name": token.Name,
			"role":       roleName,
		},
		map[string]interface{}{
			// Internal data used at revoke and renew time.
			"token_id":   token.ID,
			"token_type": scope.Type,
			"account_id": scope.AccountID,
			// Effective lease bounds, persisted so renewal stays consistent
			// with the Cloudflare-side expires_on regardless of later config
			// or role changes.
			"ttl_seconds":     ttl.Seconds(),
			"max_ttl_seconds": maxTTL.Seconds(),
		},
	)
	resp.Secret.TTL = ttl
	resp.Secret.MaxTTL = maxTTL

	// Optionally surface a derived R2 S3 keypair. The Access Key ID is the
	// token ID and the Secret Access Key is the hex SHA-256 of the token value;
	// both are invalidated when the lease is revoked (the token is deleted).
	if role.R2S3Credentials {
		resp.Data["r2_access_key_id"] = token.ID
		resp.Data["r2_secret_access_key"] = r2SecretAccessKey(token.Value)
		r2AccountID := role.AccountID
		if r2AccountID == "" {
			r2AccountID = config.AccountID
		}
		if r2AccountID != "" {
			resp.Data["r2_endpoint"] = r2Endpoint(r2AccountID)
		}
	}

	outcome = metricOutcomeSuccess
	return resp, nil
}

// mintUpstreamError codes only Cloudflare failures, keeping the safe message
// and leaving caller cancellation and local failures alone.
func mintUpstreamError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
		return err
	}
	var apiErr *cfError
	if !errors.As(err, &apiErr) {
		return err
	}
	if apiErr.isRateLimited() {
		return logical.CodedError(http.StatusTooManyRequests, err.Error())
	}
	return logical.CodedError(http.StatusBadGateway, err.Error())
}

// mintLockKey normalizes scope to the Cloudflare token quota pool it shares:
// all user-context mints share one pool, while account-context mints are
// isolated per account ID.
func mintLockKey(scope tokenScope) tokenScope {
	switch scope.Type {
	case tokenTypeUser:
		return tokenScope{Type: tokenTypeUser}
	case "", tokenTypeAccount:
		return tokenScope{Type: tokenTypeAccount, AccountID: scope.AccountID}
	default:
		return scope
	}
}

func (b *cloudflareBackend) mintLockFor(scope tokenScope) chan struct{} {
	key := mintLockKey(scope)
	b.mintLocksMu.Lock()
	defer b.mintLocksMu.Unlock()
	if b.mintLocks == nil {
		b.mintLocks = make(map[tokenScope]chan struct{})
	}
	sem, ok := b.mintLocks[key]
	if !ok {
		sem = make(chan struct{}, 1)
		b.mintLocks[key] = sem
	}
	return sem
}

// acquireMintLock acquires the one-slot semaphore for scope, honoring context
// cancellation before and while waiting. Callers must invoke the returned
// release function when done.
func (b *cloudflareBackend) acquireMintLock(ctx context.Context, scope tokenScope) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sem := b.mintLockFor(scope)
	select {
	case sem <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-sem
			return nil, err
		}
		return func() { <-sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// createTokenWithinSafetyBudget checks the shared Cloudflare token count and
// creates at most one token while holding the per-scope mint admission lock.
// The count includes expired tokens because Cloudflare keeps them in the
// allocation until deletion; successful revocation and tidy therefore release
// capacity without a separate plugin-side reservation ledger.
func (b *cloudflareBackend) createTokenWithinSafetyBudget(ctx context.Context, client *cloudflareClient, scope tokenScope, req *createTokenRequest) (*tokenResult, error) {
	release, err := b.acquireMintLock(ctx, scope)
	if err != nil {
		return nil, fmt.Errorf("waiting for cloudflare mint lock: %w", err)
	}
	defer release()

	tokens, info, err := client.listTokens(ctx, scope, 1)
	if err != nil {
		return nil, fmt.Errorf("checking cloudflare token safety budget: %w", err)
	}
	if info == nil || info.TotalCount < len(tokens) {
		return nil, errors.New("checking cloudflare token safety budget: cloudflare response missing valid total_count")
	}

	budget := accountTokenSafetyBudget
	if scope.Type == tokenTypeUser {
		budget = userTokenSafetyBudget
	}
	if info.TotalCount >= budget {
		return nil, errTokenSafetyBudgetExhausted
	}

	return client.createToken(ctx, scope, req)
}

// selectResources uses the raw input so SDK trimming and type coercion cannot
// turn a different value into an exact match. Policies belong to this mint.
func selectResources(policies []policy, raw any) ([]policy, error) {
	var keys []string
	switch v := raw.(type) {
	case string:
		keys = strings.Split(v, ",")
	case []string:
		keys = v
	case []any:
		for _, item := range v {
			key, ok := item.(string)
			if !ok {
				return nil, logical.CodedError(http.StatusBadRequest, "resources entries must be strings")
			}
			keys = append(keys, key)
		}
	default:
		return nil, logical.CodedError(http.StatusBadRequest, "resources must be a comma-separated string or an array of strings")
	}
	if len(keys) == 0 {
		return nil, logical.CodedError(http.StatusBadRequest, "resources must contain at least one key")
	}
	matched := make(map[string]bool, len(keys))
	for _, key := range keys {
		if key == "" {
			return nil, logical.CodedError(http.StatusBadRequest, "resources must contain non-empty strings")
		}
		matched[key] = false
	}

	selected := make([]policy, 0, len(policies))
	for _, p := range policies {
		if p.Effect == "allow" {
			var resources map[string]json.RawMessage
			if err := json.Unmarshal(p.Resources, &resources); err != nil {
				return nil, err
			}
			for key := range resources {
				if _, requested := matched[key]; requested {
					matched[key] = true
				} else {
					delete(resources, key)
				}
			}
			if len(resources) == 0 {
				continue
			}
			filtered, err := json.Marshal(resources)
			if err != nil {
				return nil, err
			}
			p.Resources = filtered
		}
		selected = append(selected, p)
	}
	var unmatched []string
	for key, found := range matched {
		if !found {
			unmatched = append(unmatched, key)
		}
	}
	if len(unmatched) > 0 {
		slices.Sort(unmatched)
		for i, key := range unmatched {
			unmatched[i] = fmt.Sprintf("%q", key)
		}
		return nil, logical.CodedError(http.StatusBadRequest, "resources do not match keys in a role allow policy: %s", strings.Join(unmatched, ", "))
	}
	return selected, nil
}

// policiesNeedNameResolution reports whether any policy references a permission
// group by name (i.e. without an ID), which requires fetching the live catalog.
func policiesNeedNameResolution(policies []policy) bool {
	for i := range policies {
		for _, pg := range policies[i].PermissionGroups {
			if pg.ID == "" {
				return true
			}
		}
	}
	return false
}

// resolvePermissionGroups rewrites each policy's permission groups so they carry
// a concrete Cloudflare ID, resolving any name-only references against the live
// permission group list. The Name field is cleared so the request sends IDs.
//
// Cloudflare's catalog can contain multiple groups that share a display name
// (across scopes/products). A name that maps to more than one distinct ID is
// rejected as ambiguous rather than silently resolved to whichever entry
// happened to be last, which could grant a broader group than intended.
func resolvePermissionGroups(policies []policy, all []permissionGroup) error {
	byName := make(map[string]map[string]struct{}, len(all))
	for _, pg := range all {
		key := strings.ToLower(pg.Name)
		if byName[key] == nil {
			byName[key] = make(map[string]struct{})
		}
		byName[key][pg.ID] = struct{}{}
	}

	for i := range policies {
		p := &policies[i]
		for j := range p.PermissionGroups {
			pg := &p.PermissionGroups[j]
			if pg.ID == "" {
				ids := byName[strings.ToLower(pg.Name)]
				switch len(ids) {
				case 0:
					return fmt.Errorf("unknown cloudflare permission group name %q", pg.Name)
				case 1:
					for id := range ids {
						pg.ID = id
					}
				default:
					return fmt.Errorf("cloudflare permission group name %q is ambiguous: %d groups share it; reference it by id instead", pg.Name, len(ids))
				}
			}
			pg.Name = ""
		}
	}
	return nil
}

// enforceAllowedPermissionGroups verifies that every resolved permission group
// ID across all policies is present in the mount's allowed_permission_groups
// list. An empty list means no limit.
func enforceAllowedPermissionGroups(policies []policy, allowed []string) error {
	if len(allowed) == 0 {
		return nil
	}
	allowSet := make(map[string]struct{}, len(allowed))
	for _, id := range allowed {
		allowSet[id] = struct{}{}
	}
	var disallowed []string
	seen := make(map[string]struct{})
	for i := range policies {
		for _, pg := range policies[i].PermissionGroups {
			if _, ok := allowSet[pg.ID]; ok {
				continue
			}
			if _, dup := seen[pg.ID]; dup {
				continue
			}
			seen[pg.ID] = struct{}{}
			disallowed = append(disallowed, pg.ID)
		}
	}
	if len(disallowed) == 0 {
		return nil
	}
	if len(disallowed) == 1 {
		return fmt.Errorf("permission group %q is not in allowed_permission_groups", disallowed[0])
	}
	quoted := make([]string, len(disallowed))
	for i, id := range disallowed {
		quoted[i] = fmt.Sprintf("%q", id)
	}
	return fmt.Errorf("permission groups %s are not in allowed_permission_groups", strings.Join(quoted, ", "))
}
