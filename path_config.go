package cloudflaresecrets

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const configStoragePath = "config"

// errBackendNotConfigured is returned when an operation needs configuration
// that has not been written yet.
var errBackendNotConfigured = errors.New("cloudflare backend not configured; write to the config endpoint first")

// Default lease bounds for generated tokens.
const (
	defaultTTL = time.Hour
	defaultMax = 24 * time.Hour

	// expiryBackstopBuffer is added to a token's max_ttl when setting its
	// Cloudflare-side expires_on, so the token always outlives the OpenBao lease's
	// latest possible end despite lease-commit delay and clock skew.
	expiryBackstopBuffer = 5 * time.Minute
)

// cloudflareConfig is the persisted backend configuration. It can hold
// credentials for the account context, the user context, or both; a role's
// token_type selects which credential is used. The account context takes its
// credential either from a parent API token or from an OAuth grant (the
// oauth_* fields), never both.
type cloudflareConfig struct {
	AccountID           string        `json:"cloudflare_account_id"`
	APIToken            string        `json:"cloudflare_api_token"`
	UserAPIToken        string        `json:"cloudflare_user_api_token"`
	TTL                 time.Duration `json:"ttl"`
	MaxTTL              time.Duration `json:"max_ttl"`
	DisablePeriodicTidy bool          `json:"disable_periodic_tidy"`

	IncludeCallerInTokenName bool `json:"include_caller_in_token_name,omitempty"`

	// AllowedPermissionGroups, when non-empty, restricts minted tokens on this
	// mount to permission group IDs present in this list. Empty means no limit.
	AllowedPermissionGroups []string `json:"allowed_permission_groups,omitempty"`

	// The OAuth fields are omitted when empty, so a config that never used
	// OAuth mode is stored exactly as before.
	OAuthClientID     string   `json:"oauth_client_id,omitempty"`
	OAuthClientSecret string   `json:"oauth_client_secret,omitempty"`
	OAuthRedirectURI  string   `json:"oauth_redirect_uri,omitempty"`
	OAuthScopes       []string `json:"oauth_scopes,omitempty"`
}

// oauthEnabled reports whether the account context takes its credential from
// an OAuth grant instead of a parent API token.
func (c *cloudflareConfig) oauthEnabled() bool {
	return c.OAuthClientID != ""
}

func (c *cloudflareConfig) clone() *cloudflareConfig {
	if c == nil {
		return nil
	}
	cp := *c
	cp.OAuthScopes = slices.Clone(c.OAuthScopes)
	cp.AllowedPermissionGroups = slices.Clone(c.AllowedPermissionGroups)
	return &cp
}

// normalizeAllowedPermissionGroups trims, validates, and deduplicates the
// mount's permission group allow-list while preserving first-seen order. An
// empty input returns nil (no limit). Blank or whitespace-only entries are
// rejected so typos or trailing commas cannot silently weaken the list.
func normalizeAllowedPermissionGroups(ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			return nil, errors.New("allowed_permission_groups must not contain blank permission group IDs")
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out, nil
}

type verifyTarget struct {
	scope tokenScope
	token string
}

// parentTokenFor returns the configured parent API token for a token context,
// or an error explaining which credential is missing.
func (c *cloudflareConfig) parentTokenFor(tokenType string) (string, error) {
	switch tokenType {
	case tokenTypeUser:
		if c.UserAPIToken == "" {
			return "", fmt.Errorf("user credentials are not configured: set cloudflare_user_api_token on the config to use token_type=user roles")
		}
		return c.UserAPIToken, nil
	case tokenTypeAccount, "":
		if c.APIToken == "" {
			return "", fmt.Errorf("account credentials are not configured: set cloudflare_account_id and cloudflare_api_token on the config to use token_type=account roles")
		}
		return c.APIToken, nil
	default:
		return "", fmt.Errorf("invalid token_type %q", tokenType)
	}
}

func pathConfig(b *cloudflareBackend) *framework.Path {
	return &framework.Path{
		Pattern: "config",
		Fields: map[string]*framework.FieldSchema{
			"cloudflare_account_id": {
				Type:        framework.TypeString,
				Description: "Cloudflare account ID that owns account-context tokens. Required together with cloudflare_api_token or the OAuth mode settings.",
				DisplayAttrs: &framework.DisplayAttributes{
					Name: "Cloudflare Account ID",
				},
			},
			"cloudflare_api_token": {
				Type:        framework.TypeString,
				Description: "Parent token for the account context (token_type=account). Needs 'Account · API Tokens · Edit'.",
				DisplayAttrs: &framework.DisplayAttributes{
					Name:      "Cloudflare API Token",
					Sensitive: true,
				},
			},
			"cloudflare_user_api_token": {
				Type:        framework.TypeString,
				Description: "Parent token for the user context (token_type=user). Needs 'User · API Tokens · Edit'.",
				DisplayAttrs: &framework.DisplayAttributes{
					Name:      "Cloudflare User API Token",
					Sensitive: true,
				},
			},
			"oauth_client_id": {
				Type:        framework.TypeString,
				Description: "Client ID of a Cloudflare OAuth client. Setting it puts the account context in OAuth mode, in place of cloudflare_api_token. Writing it empty turns OAuth mode off and clears the other oauth_* fields.",
				DisplayAttrs: &framework.DisplayAttributes{
					Name: "OAuth Client ID",
				},
			},
			"oauth_client_secret": {
				Type:        framework.TypeString,
				Description: "Client secret of the Cloudflare OAuth client. Required in OAuth mode.",
				DisplayAttrs: &framework.DisplayAttributes{
					Name:      "OAuth Client Secret",
					Sensitive: true,
				},
			},
			"oauth_redirect_uri": {
				Type:        framework.TypeString,
				Description: "Redirect URI registered on the OAuth client: the https URL of this mount's config/oauth/callback path. Required in OAuth mode.",
				DisplayAttrs: &framework.DisplayAttributes{
					Name: "OAuth Redirect URI",
				},
			},
			"oauth_scopes": {
				Type:        framework.TypeCommaStringSlice,
				Description: "Scopes to request for the grant, comma separated. They bound what minted tokens can do. Required in OAuth mode; offline_access is added automatically.",
				DisplayAttrs: &framework.DisplayAttributes{
					Name: "OAuth Scopes",
				},
			},
			"ttl": {
				Type:        framework.TypeDurationSecond,
				Description: "Default lease TTL for generated tokens. Defaults to 1h.",
			},
			"max_ttl": {
				Type:        framework.TypeDurationSecond,
				Description: "Maximum lease TTL for generated tokens. Also used as the Cloudflare-side expiry backstop. Defaults to 24h.",
			},
			"disable_periodic_tidy": {
				Type:        framework.TypeBool,
				Description: "Disable the periodic hourly tidy pass that deletes expired obao- tokens. Manual writes to tidy still run. Defaults to false.",
			},
			"include_caller_in_token_name": {
				Type:        framework.TypeBool,
				Description: "Include a sanitised OpenBao caller display name in Cloudflare token names. Defaults to false.",
			},
			"allowed_permission_groups": {
				Type:        framework.TypeCommaStringSlice,
				Description: "Optional allow list of Cloudflare permission group IDs that roles on this mount may mint. Enforced at mint time after permission group names resolve to IDs. Empty or unset means no limit. Limits permissions only, not which zones or resources a role targets.",
				DisplayAttrs: &framework.DisplayAttributes{
					Name: "Allowed Permission Groups",
				},
			},
			"verify_connection": {
				Type:        framework.TypeBool,
				Description: "When true, verify each configured static parent token with a page-1 token listing call to Cloudflare before storing. Never stored; proves the token can list tokens, not that it can mint. Defaults to false.",
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation:   &framework.PathOperation{Callback: b.pathConfigRead},
			logical.CreateOperation: &framework.PathOperation{Callback: withFieldValidator(b.pathConfigWrite)},
			logical.UpdateOperation: &framework.PathOperation{Callback: withFieldValidator(b.pathConfigWrite)},
			logical.DeleteOperation: &framework.PathOperation{Callback: b.pathConfigDelete},
		},
		ExistenceCheck:  b.pathConfigExistenceCheck,
		HelpSynopsis:    "Configure the Cloudflare secrets engine.",
		HelpDescription: "Configure the parent credentials and lease defaults used to generate Cloudflare API tokens.",
	}
}

func (b *cloudflareBackend) pathConfigExistenceCheck(ctx context.Context, req *logical.Request, d *framework.FieldData) (bool, error) {
	out, err := req.Storage.Get(ctx, req.Path)
	if err != nil {
		return false, fmt.Errorf("existence check failed: %w", err)
	}
	return out != nil, nil
}

func (b *cloudflareBackend) pathConfigRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	config, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if config == nil {
		return nil, nil
	}

	grant, err := getOAuthGrant(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	scopes := config.OAuthScopes
	if scopes == nil {
		scopes = []string{}
	}
	allowedPermissionGroups := config.AllowedPermissionGroups
	if allowedPermissionGroups == nil {
		allowedPermissionGroups = []string{}
	}

	return &logical.Response{
		Data: map[string]interface{}{
			"cloudflare_account_id":        config.AccountID,
			"cloudflare_api_token":         maskToken(config.APIToken),
			"cloudflare_user_api_token":    maskToken(config.UserAPIToken),
			"ttl":                          int64(config.TTL.Seconds()),
			"max_ttl":                      int64(config.MaxTTL.Seconds()),
			"disable_periodic_tidy":        config.DisablePeriodicTidy,
			"include_caller_in_token_name": config.IncludeCallerInTokenName,
			"allowed_permission_groups":    allowedPermissionGroups,
			"oauth_client_id":              config.OAuthClientID,
			"oauth_client_secret":          maskToken(config.OAuthClientSecret),
			"oauth_redirect_uri":           config.OAuthRedirectURI,
			"oauth_scopes":                 scopes,
			// True when a refresh token is stored, which is when the account
			// context can mint in OAuth mode.
			"oauth_authorized": grant != nil,
		},
	}, nil
}

func normalizeConfigDuration(seconds int, fallback time.Duration) time.Duration {
	if seconds == 0 {
		return fallback
	}
	return time.Duration(seconds) * time.Second
}

func mergeAndValidateConfig(existing *cloudflareConfig, createOperation bool, d *framework.FieldData) (*cloudflareConfig, *logical.Response, error) {
	for _, field := range []string{"cloudflare_api_token", "cloudflare_user_api_token", "oauth_client_secret"} {
		if value, ok := d.GetOk(field); ok && value == redactedToken {
			return nil, logical.ErrorResponse("%s cannot be the redacted placeholder; omit the field to keep the stored value", field), nil
		}
	}

	var config *cloudflareConfig
	if existing == nil {
		if !createOperation {
			return nil, nil, errors.New("config not found during update operation")
		}
		config = &cloudflareConfig{}
	} else {
		config = existing.clone()
	}

	if v, ok := d.GetOk("cloudflare_account_id"); ok {
		config.AccountID = v.(string)
	}
	if v, ok := d.GetOk("cloudflare_api_token"); ok {
		config.APIToken = v.(string)
	}
	if v, ok := d.GetOk("cloudflare_user_api_token"); ok {
		config.UserAPIToken = v.(string)
	}
	if v, ok := d.GetOk("oauth_client_id"); ok {
		config.OAuthClientID = v.(string)
	}
	// oauthDetailWritten records that this request set one of the fields that
	// only mean something together with oauth_client_id.
	oauthDetailWritten := false
	if v, ok := d.GetOk("oauth_client_secret"); ok {
		config.OAuthClientSecret = v.(string)
		oauthDetailWritten = oauthDetailWritten || config.OAuthClientSecret != ""
	}
	if v, ok := d.GetOk("oauth_redirect_uri"); ok {
		config.OAuthRedirectURI = v.(string)
		oauthDetailWritten = oauthDetailWritten || config.OAuthRedirectURI != ""
	}
	if v, ok := d.GetOk("oauth_scopes"); ok {
		config.OAuthScopes = v.([]string)
		oauthDetailWritten = oauthDetailWritten || len(config.OAuthScopes) > 0
	}

	if v, ok := d.GetOk("ttl"); ok {
		config.TTL = normalizeConfigDuration(v.(int), defaultTTL)
	} else if createOperation {
		config.TTL = defaultTTL
	}
	if v, ok := d.GetOk("max_ttl"); ok {
		config.MaxTTL = normalizeConfigDuration(v.(int), defaultMax)
	} else if createOperation {
		config.MaxTTL = defaultMax
	}
	if v, ok := d.GetOk("disable_periodic_tidy"); ok {
		config.DisablePeriodicTidy = v.(bool)
	}
	if v, ok := d.GetOk("include_caller_in_token_name"); ok {
		config.IncludeCallerInTokenName = v.(bool)
	}
	if v, ok := d.GetOk("allowed_permission_groups"); ok {
		normalized, err := normalizeAllowedPermissionGroups(v.([]string))
		if err != nil {
			return nil, logical.ErrorResponse(err.Error()), nil
		}
		config.AllowedPermissionGroups = normalized
	}
	if config.TTL > config.MaxTTL {
		return nil, logical.ErrorResponse("ttl cannot exceed max_ttl"), nil
	}

	// The account context needs the account ID and exactly one credential: a
	// parent API token, or the OAuth client an OAuth grant is obtained with.
	if config.oauthEnabled() {
		if config.APIToken != "" {
			return nil, logical.ErrorResponse("set either cloudflare_api_token or the oauth_* fields for the account context, not both"), nil
		}
		if config.AccountID == "" {
			return nil, logical.ErrorResponse("oauth mode requires cloudflare_account_id"), nil
		}
		if config.OAuthClientSecret == "" {
			return nil, logical.ErrorResponse("oauth mode requires oauth_client_secret"), nil
		}
		if err := validateOAuthRedirectURI(config.OAuthRedirectURI); err != nil {
			return nil, logical.ErrorResponse(err.Error()), nil
		}
		if err := validateOAuthScopes(config.OAuthScopes); err != nil {
			return nil, logical.ErrorResponse(err.Error()), nil
		}
	} else {
		// oauth_client_id is the mode switch: without it the other OAuth
		// fields mean nothing. Setting one is a mistake worth reporting;
		// values left over from OAuth mode being turned off are not kept.
		if oauthDetailWritten {
			return nil, logical.ErrorResponse("oauth_client_secret, oauth_redirect_uri and oauth_scopes require oauth_client_id"), nil
		}
		config.OAuthClientSecret, config.OAuthRedirectURI, config.OAuthScopes = "", "", nil
		if (config.AccountID == "") != (config.APIToken == "") {
			return nil, logical.ErrorResponse("account credentials require both cloudflare_account_id and cloudflare_api_token"), nil
		}
	}
	if config.AccountID != "" {
		if err := validateAccountID(config.AccountID); err != nil {
			return nil, logical.ErrorResponse(err.Error()), nil
		}
	}
	// At least one usable context (account and/or user) must be configured.
	hasAccount := config.AccountID != "" && (config.APIToken != "" || config.oauthEnabled())
	hasUser := config.UserAPIToken != ""
	if !hasAccount && !hasUser {
		return nil, logical.ErrorResponse("configure account credentials (cloudflare_account_id + cloudflare_api_token) and/or a user credential (cloudflare_user_api_token)"), nil
	}

	return config, nil, nil
}

// configCredentialsChanged reports whether the stored config's existence,
// account ID or credentials changed while b.lock was released for a
// verify_connection check.
func configCredentialsChanged(before, after *cloudflareConfig) bool {
	if (before == nil) != (after == nil) {
		return true
	}
	if before == nil {
		return false
	}
	return before.AccountID != after.AccountID ||
		before.APIToken != after.APIToken ||
		before.UserAPIToken != after.UserAPIToken ||
		before.OAuthClientID != after.OAuthClientID ||
		before.OAuthClientSecret != after.OAuthClientSecret ||
		before.OAuthRedirectURI != after.OAuthRedirectURI ||
		!slices.Equal(before.OAuthScopes, after.OAuthScopes)
}

// shouldClearOAuthGrant reports whether a config change invalidates an
// existing OAuth grant because the account, client or scopes changed or OAuth
// mode was turned off.
func shouldClearOAuthGrant(before, after *cloudflareConfig) bool {
	if before == nil || !before.oauthEnabled() {
		return false
	}
	return !after.oauthEnabled() ||
		after.AccountID != before.AccountID ||
		after.OAuthClientID != before.OAuthClientID ||
		!slices.Equal(after.OAuthScopes, before.OAuthScopes)
}

func (b *cloudflareBackend) pathConfigWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	verifyConnection := d.Get("verify_connection").(bool)
	createOperation := req.Operation == logical.CreateOperation

	b.lock.Lock()
	locked := true
	defer func() {
		if locked {
			b.lock.Unlock()
		}
	}()

	base, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	merged, errResp, err := mergeAndValidateConfig(base, createOperation, d)
	if err != nil || errResp != nil {
		return errResp, err
	}

	var warnings []string
	var targets []verifyTarget
	if verifyConnection {
		if merged.oauthEnabled() {
			warnings = append(warnings, "verify_connection skipped the account context because oauth mode is enabled")
		} else if merged.APIToken != "" {
			targets = append(targets, verifyTarget{
				scope: tokenScope{Type: tokenTypeAccount, AccountID: merged.AccountID},
				token: merged.APIToken,
			})
		}
		if merged.UserAPIToken != "" {
			targets = append(targets, verifyTarget{
				scope: tokenScope{Type: tokenTypeUser},
				token: merged.UserAPIToken,
			})
		}
	}

	if len(targets) > 0 {
		// Release b.lock before calling Cloudflare so concurrent reads and
		// role writes are not blocked on network I/O.
		locked = false
		b.lock.Unlock()

		for _, target := range targets {
			if _, _, err := b.newClient(target.token).listTokens(ctx, target.scope, 1); err != nil {
				return nil, fmt.Errorf("verifying %s parent token: %w", target.scope.Type, err)
			}
		}

		b.lock.Lock()
		locked = true

		current, err := getConfig(ctx, req.Storage)
		if err != nil {
			return nil, err
		}
		if configCredentialsChanged(base, current) {
			return nil, logical.CodedError(http.StatusConflict, "config credentials or account ID changed while verifying the connection; retry the write")
		}
		base = current
		merged, errResp, err = mergeAndValidateConfig(base, createOperation, d)
		if err != nil || errResp != nil {
			return errResp, err
		}
	}

	// Remove the grant before the new settings are stored: if this write then
	// fails, the context needs a new consent, but a grant is never left paired
	// with an account, a client or scopes it was not approved for.
	if shouldClearOAuthGrant(base, merged) {
		if err := b.clearOAuthGrant(ctx, req.Storage); err != nil {
			return nil, err
		}
	}

	entry, err := logical.StorageEntryJSON(configStoragePath, merged)
	if err != nil {
		return nil, err
	}
	if err := req.Storage.Put(ctx, entry); err != nil {
		return nil, err
	}

	if len(warnings) > 0 {
		resp := &logical.Response{}
		for _, w := range warnings {
			resp.AddWarning(w)
		}
		return resp, nil
	}
	return nil, nil
}

func (b *cloudflareBackend) pathConfigDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	b.lock.Lock()
	defer b.lock.Unlock()

	// The grant is removed here but not revoked at Cloudflare: that is done in
	// the Cloudflare dashboard.
	if err := b.clearOAuthGrant(ctx, req.Storage); err != nil {
		return nil, err
	}
	return nil, req.Storage.Delete(ctx, configStoragePath)
}

// walKindRotateRoot is the WAL kind written around a parent-token roll.
const walKindRotateRoot = "rotate-root"

// Detached timeouts for the non-idempotent phase of rotate-root. Once
// Cloudflare commits the roll, the old secret is invalidated and the new one
// is returned only once, so the roll and the subsequent storage writes must
// outlive caller cancellation and carry separate timeout budgets.
const (
	rotateRootRollTimeout    = 60 * time.Second
	rotateRootPersistTimeout = 30 * time.Second
)

// walRotateRoot records an in-flight parent token roll. The entry is written
// BEFORE the roll - doubling as a proof that storage is writable, so a broken
// storage backend aborts the rotation before anything is invalidated - and
// deleted after the new value is persisted. An entry that survives marks a
// rotation that may have died between the Cloudflare-side roll and the
// persist, which walRollback then diagnoses.
type walRotateRoot struct {
	TokenType string `json:"token_type"`
	AccountID string `json:"account_id,omitempty"`
	TokenID   string `json:"token_id"`
}

// walRollback is invoked by OpenBao's rollback manager for WAL entries older
// than WALRollbackMinAge. For a rotate-root entry it checks whether the stored
// parent credential still authenticates:
//   - it does: the rotation either completed (new value persisted) or never
//     rolled at Cloudflare - either way the state is consistent, drop the WAL.
//   - it does not: the roll happened but the new value was lost. That cannot
//     be self-healed (Cloudflare only returns the value once), so keep the WAL
//     and log loudly with the recovery procedure on every rollback pass.
func (b *cloudflareBackend) walRollback(ctx context.Context, req *logical.Request, kind string, data interface{}) error {
	if kind != walKindRotateRoot {
		return nil
	}

	entry, ok := data.(map[string]interface{})
	if !ok {
		return fmt.Errorf("rotate-root WAL has unexpected data type %T", data)
	}
	tokenType, _ := entry["token_type"].(string)
	accountID, _ := entry["account_id"].(string)
	tokenID, _ := entry["token_id"].(string)

	b.lock.RLock()
	config, err := getConfig(ctx, req.Storage)
	b.lock.RUnlock()
	if err != nil {
		return err
	}
	if config == nil {
		// Nothing left to diagnose against.
		return nil
	}
	token, err := config.parentTokenFor(tokenType)
	if err != nil {
		return nil // context deconfigured since; nothing to check
	}

	scope := tokenScope{Type: tokenType, AccountID: accountID}
	if tokenType == tokenTypeAccount || tokenType == "" {
		if accountID != "" && config.AccountID != accountID {
			// Config switched to a different account; this WAL entry belongs
			// to the old account and can be reaped.
			return nil
		}
		if scope.AccountID == "" {
			scope.AccountID = config.AccountID
		}
	}

	if _, err := b.newClient(token).verifyToken(ctx, scope); err != nil {
		var apiErr *cfError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized {
			b.Logger().Error(
				"CRITICAL: an interrupted rotate-root left the stored parent credential invalid. "+
					"Cloudflare rolled the token but the new value was lost before it could be persisted. "+
					"Recover by minting a fresh top-level parent token in the Cloudflare dashboard and writing it to the config endpoint; "+
					"this message repeats until the credential authenticates again",
				"token_type", tokenType, "token_id", tokenID)
			return fmt.Errorf("stored %s parent credential (token id %s) no longer authenticates after an interrupted rotation", tokenType, tokenID)
		}
		// Transient (network, 5xx): try again on the next rollback pass.
		return err
	}

	// Stored credential works: state is consistent, let the WAL be reaped.
	return nil
}

func pathConfigRotateRoot(b *cloudflareBackend) *framework.Path {
	return &framework.Path{
		Pattern: "config/rotate-root",
		Fields: map[string]*framework.FieldSchema{
			"token_type": {
				Type:        framework.TypeString,
				Description: `Which parent credential to rotate: "account" (default) or "user".`,
				Default:     tokenTypeAccount,
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: withFieldValidator(b.pathConfigRotateRoot)},
		},
		HelpSynopsis: "Rotate a parent Cloudflare API token in place.",
		HelpDescription: `Rolls the configured parent token's value via the Cloudflare API and
stores the new value, so the bootstrap credential is owned and rotatable by
OpenBao. The token's ID and permissions are preserved; only the secret changes.
The plaintext value is never returned.`,
	}
}

// pathConfigRotateRoot rolls a configured parent token's value and persists it.
// It discovers the token's own ID via the verify endpoint, rolls the value, and
// writes the new value back to config. The old value is invalidated by
// Cloudflare, so the bootstrap credential becomes OpenBao-owned.
func (b *cloudflareBackend) pathConfigRotateRoot(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	b.lock.Lock()
	defer b.lock.Unlock()

	tokenType := d.Get("token_type").(string)
	if tokenType != tokenTypeAccount && tokenType != tokenTypeUser {
		return logical.ErrorResponse("token_type must be %q or %q", tokenTypeAccount, tokenTypeUser), nil
	}

	outcome := metricOutcomeError
	defer func() {
		b.metrics.incRotateRoot(tokenType, outcome)
	}()

	config, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if config == nil {
		return nil, errBackendNotConfigured
	}

	if tokenType == tokenTypeAccount && config.oauthEnabled() {
		return logical.ErrorResponse("rotate-root is not supported with an oauth grant; write to config/oauth/start to replace the grant"), nil
	}

	token, err := config.parentTokenFor(tokenType)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}

	scope := tokenScope{Type: tokenType, AccountID: config.AccountID}
	client := b.newClient(token)

	tokenID, err := client.verifyToken(ctx, scope)
	if err != nil {
		if isRateLimitedError(err) {
			outcome = metricOutcomeRateLimited
		}
		return nil, fmt.Errorf("verifying parent token before rotation: %w", err)
	}

	// Stop if the caller gave up before anything is written or invalidated.
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("aborting rotation before writing WAL (nothing was invalidated): %w", err)
	}

	// Write the WAL before rolling: it both marks the in-flight rotation for
	// walRollback and proves storage is writable - if this fails, abort now,
	// before the old value is invalidated.
	walID, err := framework.PutWAL(ctx, req.Storage, walKindRotateRoot, &walRotateRoot{
		TokenType: tokenType,
		AccountID: scope.AccountID,
		TokenID:   tokenID,
	})
	if err != nil {
		return nil, fmt.Errorf("aborting rotation, storage is not writable (nothing was invalidated): %w", err)
	}

	// If the caller cancelled while the WAL write was in flight, clean up the
	// WAL and abort before rolling so nothing is invalidated at Cloudflare.
	if err := ctx.Err(); err != nil {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.WithoutCancel(ctx), rotateRootPersistTimeout)
		defer cleanupCancel()
		if delErr := framework.DeleteWAL(cleanupCtx, req.Storage, walID); delErr != nil {
			b.Logger().Warn("rotation aborted before roll but the WAL entry could not be removed; the rollback manager will reap it", "error", delErr)
		}
		return nil, fmt.Errorf("aborting rotation before rolling parent token (nothing was invalidated): %w", err)
	}

	// Detach from caller cancellation and deadline before rolling: once
	// Cloudflare commits the PUT, the old value is invalidated and the new one
	// is returned only once, so abandoning the response would strand the mount.
	rollCtx, rollCancel := context.WithTimeout(context.WithoutCancel(ctx), rotateRootRollTimeout)
	defer rollCancel()

	newValue, err := client.rollToken(rollCtx, scope, tokenID)
	if err != nil {
		if isRateLimitedError(err) {
			outcome = metricOutcomeRateLimited
		}
		// Let walRollback verify whether the stored credential still works before reaping the WAL.
		var apiErr *cfError
		if errors.As(err, &apiErr) && apiErr.isRollRefusal() {
			return nil, mintUpstreamError(rollCtx, fmt.Errorf("rolling parent token: Cloudflare refused the roll: %w", err))
		}
		// The non-idempotent PUT may have committed before the response failed.
		return nil, fmt.Errorf("rolling parent token: outcome is unknown; recovery WAL retained for verification: %w", err)
	}

	switch tokenType {
	case tokenTypeUser:
		config.UserAPIToken = newValue
	default:
		config.APIToken = newValue
	}

	// Persist the new value and delete the WAL on a separate detached context
	// with its own timeout so a slow roll cannot starve storage writes and a
	// cancelled caller cannot lose the already-rolled secret.
	persistCtx, persistCancel := context.WithTimeout(context.WithoutCancel(ctx), rotateRootPersistTimeout)
	defer persistCancel()

	entry, err := logical.StorageEntryJSON(configStoragePath, config)
	if err == nil {
		err = req.Storage.Put(persistCtx, entry)
	}
	if err != nil {
		// The Cloudflare-side roll already happened: the old value is dead and
		// the new one exists only in this process. Without a successful write,
		// the stored parent credential is now invalid. Be explicit about
		// recovery instead of failing opaquely.
		b.Logger().Error("parent token was rolled at Cloudflare but the new value could not be persisted",
			"token_type", tokenType, "token_id", tokenID, "error", err)
		return nil, fmt.Errorf(
			"parent token (id %s) was rolled at Cloudflare but persisting the new value failed: %w. "+
				"The stored %s credential is now invalid and cannot be rotated again; "+
				"create a new top-level parent token in the Cloudflare dashboard and write it to the config endpoint",
			tokenID, err, tokenType)
	}
	if err := framework.DeleteWAL(persistCtx, req.Storage, walID); err != nil {
		// Harmless: walRollback will verify the (healthy) state and reap it.
		b.Logger().Warn("rotation succeeded but the WAL entry could not be removed; the rollback manager will reap it", "error", err)
	}
	b.Logger().Info("rotated parent cloudflare token", "token_type", tokenType, "token_id", tokenID)

	outcome = metricOutcomeSuccess
	return &logical.Response{
		Data: map[string]interface{}{
			"token_type": tokenType,
			"token_id":   tokenID,
			"rotated":    true,
		},
	}, nil
}

func getConfig(ctx context.Context, s logical.Storage) (*cloudflareConfig, error) {
	entry, err := s.Get(ctx, configStoragePath)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, nil
	}

	config := &cloudflareConfig{}
	if err := entry.DecodeJSON(config); err != nil {
		return nil, fmt.Errorf("error reading cloudflare configuration: %w", err)
	}

	// Backfill defaults for configs written before these fields existed.
	if config.TTL == 0 {
		config.TTL = defaultTTL
	}
	if config.MaxTTL == 0 {
		config.MaxTTL = defaultMax
	}
	return config, nil
}

// redactedToken is the fixed placeholder returned for a configured token. It
// reveals neither the token's length nor any of its characters.
const redactedToken = "***redacted***"

// maskToken reports whether a token is configured without disclosing any of its
// bytes or its length: empty stays empty, anything else becomes a fixed marker.
func maskToken(token string) string {
	if token == "" {
		return ""
	}
	return redactedToken
}
