---
description: Threat model for the Cloudflare secrets engine - protected assets, actors, recorded Cloudflare behaviour, ACL examples, quota defence and the OAuth callback.
kind: explanation
reader: operator
---

# Security model and threat analysis

Read this before deploying `openbao-plugin-secrets-cloudflare` against a production Cloudflare account.

## Assets and actors

### Protected assets

1. **Parent Cloudflare API tokens (`cloudflare_api_token`, `cloudflare_user_api_token`)**:
   - Written to `config` and stored in OpenBao's seal-wrapped storage.
   - Masked as `***redacted***` on `config` reads (never disclosing token bytes or length).
   - Never returned in plaintext on `config/rotate-root` or any other endpoint.
   - Scrubbed from `tidy/status` error strings and tidy logs (`[redacted]`).
2. **Minted Cloudflare API tokens and derived R2 S3 keypairs**:
   - `token`, `token_id`, and (when opted in) `r2_access_key_id` / `r2_secret_access_key` are returned once on `creds/<role>`.
   - Bound to an OpenBao lease and carrying a Cloudflare-side `expires_on` backstop (`max_ttl + 5m`).
3. **OAuth client secret and grant (OAuth mode, `oauth_client_secret` and the refresh token)**:
   - The client secret is stored with `config` and masked as `***redacted***` on read.
   - The refresh token is stored under `oauth/`, which is seal-wrapped as a prefix. It is never held in memory beyond the request that uses it.
   - The access token exists in memory only. As the parent credential of a tidy target it is scrubbed from `tidy/status` and tidy logs like a parent token.
   - No path returns the refresh token, the access token, the authorization code or the PKCE verifier. Logs carry the event and an error class, never these values or a token endpoint response body.

### Actors

| Actor | Paths / Surface | Capability |
| --- | --- | --- |
| (a) Credential consumers | `creds/<role>` (read / update) | Mint leased tokens from pre-defined roles |
| (b) Role authors | `role/*` (create / update / read / list / delete), `permission-groups` (read) | Define `policies`, `account_id`, `request_ip_*`, `r2_s3_credentials`, TTLs, and discover Cloudflare permission group IDs |
| (c) Mount administrators | `config`, `config/rotate-root`, `config/oauth/start`, `tidy`, `tidy/status` | Manage parent credentials and `allowed_permission_groups`, rotate root token, start an OAuth authorization, trigger/inspect tidy |
| (d) Unauthenticated listener reachers | `info`, `metrics`, `config/oauth/callback` | Read build metadata and Prometheus counters without an OpenBao token; reach the OAuth callback, which acts only on the `state` of an authorization a mount administrator started |
| (e) Catalog administrators | `sys/plugins/catalog` / server environment | Control the plugin binary, `CLOUDFLARE_API_BASE_URL` and `CLOUDFLARE_OAUTH_BASE_URL` |

## Recorded Cloudflare behaviour

The following behaviour was observed directly against the Cloudflare v4 API on 2026-12-06, in the account context only. No account or token IDs are recorded here. It describes Cloudflare, not this plugin, and Cloudflare may change it.

| # | Probe | Observed result |
| --- | --- | --- |
| 1 | Create token holding `Account API Tokens Write` via an API token | Refused: `code 1001, "sub-token is not allowed to have permissions to manage other tokens"` |
| 2 | Create the same parent token with the global API key | Succeeded; value prefix `cfat_`, length 53 |
| 3 | Parent (`Account API Tokens Write` + `Account Settings Read`) mints child with `Account Settings Read` | Succeeded |
| 4 | Parent mints child with `Workers Scripts Write` (parent lacks it) | **Succeeded** |
| 5 | Parent mints child with `Account Settings Write` (parent lacks it) | **Succeeded** |
| 6 | Parent mints child with `Account API Tokens Write` | Refused, code 1001 |
| 7 | Parent lists account tokens | Sees every token in the account, not only its own |
| 8 | Parent rolls its own value | Succeeded |
| 9 | Token with `expires_on` = now + 2 min, checked 2 min after expiry | `status` still `active`; still counted in `total_count` with and without `include_expired`; deleted cleanly |
| 10 | OAuth grant with the scopes `account-api-tokens.write` and `workers-r2-bucket-item.write` mints child with `Workers R2 Storage Bucket Item Write` | Succeeded; value prefix `cfat_` |
| 11 | The same grant mints child with `DNS Write` (no granted scope covers it) | Refused: HTTP 400, code 1001, `The OAuth session does not include the scopes required for the requested permission groups: "DNS Write"` |

Probes 10 and 11 were made on 2026-12-11 in OAuth mode, through a role of this plugin, not with a direct API call.

## Consequences and mitigations

### 1. Role writers hold near-account-root authority

Cloudflare does **not** cap a child token's permissions to the permissions held by the parent token (Probes 4 and 5). Any parent token holding `Account API Tokens Write` can mint child tokens with arbitrary non-token-management permissions (only `API Tokens Write` itself is blocked by code 1001, Probe 6), and `openbao-plugin-secrets-cloudflare` uses the role's policies to set those permissions. Additionally, a role author can set `account_id` on an `account`-context role if the parent token spans multiple accounts.

**Mitigations:**

- **Restrict the parent token's scope at creation time**: create the parent token in the Cloudflare dashboard (or via global API key, per Probe 2) scoped strictly to the target account(s) and holding only `Account API Tokens Write` (or `User API Tokens Write`). Do not share a single parent token across unrelated security boundaries; use separate OpenBao mounts per tenant or account.
- **Set `allowed_permission_groups` per mount**: because parent token scope does not cap child permissions, separate mounts are not a permission boundary on their own. Setting `allowed_permission_groups` on `config` to a list of Cloudflare permission group IDs makes the mount a permission boundary: every mint checks every resolved permission group ID against the list before calling Cloudflare to create a token, covering both existing roles and name-based roles. It limits permissions only, not which zones, accounts or resources a role targets (and does not restrict `account_id` on roles). Keep `config` in a different OpenBao ACL policy from `role/*`, granted to separate identities, so a role author cannot widen `allowed_permission_groups`. See [Configuration](configuration.md#restrict-mintable-permission-groups).
- **Separate OpenBao ACL policies** for mount administrators, role authors, and credential consumers. Grant `role/*` write access only to identities trusted with near-account-root authority (or within the mount's `allowed_permission_groups` and OAuth scopes).
- **Use OAuth mode for the account context** (`oauth_*` fields on `config`, then `config/oauth/start`). There is then no parent token: tokens are created with the access token of an OAuth grant, and Cloudflare [documents](https://developers.cloudflare.com/changelog/post/2026-10-01-account-api-token-provisioning/) that their permissions are limited to the scopes granted at consent. A role author's reach becomes those scopes instead of everything Probes 4 and 5 allow. Probes 10 and 11 observed this limit for one permission group inside the granted scopes and one outside them; beyond that it rests on Cloudflare's documentation. Scopes name permissions, not resources, so a role can still target any resource of the account that a granted scope applies to.

Keep `config` and `role/*` in separate OpenBao ACL policies assigned to different identities so role authors cannot modify `allowed_permission_groups` or parent credentials.

Example OpenBao ACL policy for **mount administrators** (`config` without `role/*`):

```hcl
path "cloudflare/config" {
  capabilities = ["create", "read", "update", "delete"]
}

path "cloudflare/config/rotate-root" {
  capabilities = ["update"]
}

# OAuth mode only. config/oauth/callback is unauthenticated: no policy applies to it.
path "cloudflare/config/oauth/start" {
  capabilities = ["update"]
}

path "cloudflare/permission-groups" {
  capabilities = ["read"]
}

path "cloudflare/tidy" {
  capabilities = ["update"]
}

path "cloudflare/tidy/status" {
  capabilities = ["read"]
}
```

Example OpenBao ACL policy for **role authors** (`role/*` without `config`; restrict tightly):

```hcl
path "cloudflare/role/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}

path "cloudflare/permission-groups" {
  capabilities = ["read"]
}

path "cloudflare/tidy/status" {
  capabilities = ["read"]
}
```

Example least-privilege OpenBao ACL policy for **credential consumers** (only mints a single named role; no access to `config`, `role/*`, or wildcard `creds/*`):

```hcl
path "cloudflare/creds/dns-editor" {
  capabilities = ["read", "update"]
}
```

#### Resource selection

A caller can limit one token by passing `resources` to `creds/<role>`. Each key must match a top-level key in the `resources` object of at least one of the role's allow policies exactly, including whitespace. Nested keys cannot be selected separately, and the plugin does not expand wildcards. It keeps only the selected keys in each allow policy, drops empty allow policies and leaves every deny policy intact. An empty selection or any unmatched key returns HTTP 400 without creating a token.

Omitting `resources` keeps the full role policies. Use separate roles and OpenBao ACLs if a caller must never receive the full set of resources.

### 2. Token quota exhaustion by `creds` holders

Cloudflare enforces a **500-token** quota per account (and a **50-token** quota per user). Probe 9 demonstrates that expired tokens remain in Cloudflare's token list with `status` still reported as `active` and continue counting toward `total_count` (both with and without `include_expired`) until explicitly deleted.

Before every token creation, the plugin reads that shared `total_count` with expired tokens included. It serialises the count and create operations per Cloudflare token scope (each account ID and the user context separately) within the mount and refuses the mint once 90% of the account or user allocation is occupied. A queued request that is cancelled or times out stops waiting without a count or create call. A credential consumer therefore cannot consume the reserved 10% headroom through repeated or concurrent requests to its role, while slow or blocked calls in one scope do not stall unrelated scopes. Successful lease revocation and tidy delete tokens from Cloudflare, so the next admission check observes the released capacity.

**Defense in depth:**

- **Enforce an OpenBao rate-limit quota** on the `creds/` prefix:

  ```sh
  bao write sys/quotas/rate-limit/cloudflare-creds \
      path="cloudflare/creds/*" \
      rate=5 \
      interval="1m"
  ```

- **Keep `max_ttl` short** on roles and backend config so the Cloudflare `expires_on` backstop (`max_ttl + 5m`) passes quickly even if a lease is orphaned.
- **Keep periodic tidy enabled** (`disable_periodic_tidy=false`, the default) so expired `obao-` tokens are reaped hourly and removed from Cloudflare's quota count.

### 3. Client IP restrictions on parent and minted tokens

- **Parent token IP filter**: restrict the parent token's Cloudflare `condition.request_ip.in` filter to OpenBao's egress IP addresses (for example `203.0.113.0/24` using RFC 5737 documentation space) so a leaked parent credential cannot be used outside OpenBao's network.
- **Minted token IP filter**: set `request_ip_in` and/or `request_ip_not_in` on roles (`role/<name>`) when consumers call Cloudflare from predictable egress ranges (for example `192.0.2.0/24`, `198.51.100.0/24`, or `2001:db8::/32`). Write-time validation rejects malformed IPs or CIDRs upfront.

### 4. Tidy safety and cross-mount cleanup

- **Strict selection rules**: Tidy deletes a Cloudflare token **only** when all three conditions hold:
  1. It has a non-empty `id`.
  2. Its `name` starts with `obao-`.
  3. It has a non-nil, non-zero `expires_on` timestamp strictly earlier than the tidy pass start time.
  Tidy never relies on Cloudflare's `status` field (which Probe 9 showed remains `active` past expiry) and **never** deletes tokens that lack `expires_on` or lack the `obao-` prefix.
- **Cross-mount cleanup**: Probe 7 showed that a parent token lists **every** token in the account. If multiple OpenBao mounts manage the same Cloudflare account, a tidy pass on one mount will delete expired `obao-` tokens originally minted by another mount. Because `expires_on` is set to `max_ttl + 5m` at mint time, any token eligible for tidy has already outlived its OpenBao lease and its buffer.
- **No account ID or token disclosure in `tidy/status`**: the per-target results omit the account ID by design, and error text has request URLs removed, target account IDs scrubbed (case-insensitively, including URL-escaped forms) and parent token values redacted.

### 5. R2 S3 credentials are not an extra boundary

When a role sets `r2_s3_credentials=true`, `r2_access_key_id` equals `token_id` and `r2_secret_access_key` equals the lowercase hex `SHA-256` of `token`. This is Cloudflare's documented scheme for using an API token with R2's S3 API:

- Anyone holding a minted `token` can compute `r2_secret_access_key` regardless of `r2_s3_credentials`.
- Revoking the OpenBao lease deletes the Cloudflare token and immediately invalidates the derived R2 S3 keypair. Renewing the lease preserves the same token and keypair.

### 6. Rotation recovery and configuration deletion

- **WAL-backed root rotation**: `config/rotate-root` requires a top-level parent token (Probes 1, 2, 8: sub-tokens cannot hold `API Tokens Write`, while top-level parent tokens can roll their own value). Before calling Cloudflare, the plugin writes a `rotate-root` WAL entry so a non-writable storage backend aborts cleanly before invalidating the old secret. If OpenBao crashes after Cloudflare rolls the value and before storage persists it, the plugin verifies the stored token against Cloudflare once the entry is at least five minutes old, and logs a `CRITICAL` error on every rollback pass until an administrator creates a fresh top-level parent token in the Cloudflare dashboard and writes it to `cloudflare/config`.
- **OAuth mode has no `rotate-root` and no WAL**: with an OAuth grant there is no parent token to roll, so `config/rotate-root` rejects `token_type=account`. The grant is replaced by a new consent through `config/oauth/start`. A refresh may rotate the refresh token; the plugin persists the new one before it uses the access token and fails the operation if it cannot. A write-ahead log would not help here: a rotated refresh token that was never received cannot be recovered by any later step, and the recovery is the same either way.
- **Losing the OAuth grant**: the grant ends when it is revoked at Cloudflare, when the OAuth client is removed, or when a refresh succeeded at Cloudflare and its response was lost. The plugin then removes the stored refresh token (`oauth_authorized` reads `false`), `creds` fails with an error that names `config/oauth/start`, and each tidy pass (including hourly periodic passes on a mount that has never been authorised) records one failed `account` target with a scrubbed error while still running any `user` target. See [Token tidying](tidy.md) for the pass outcome. Only a person can restore the grant, by consenting again; set `disable_periodic_tidy=true` if an unauthorised mount should not run hourly passes. Lease revocation in that state behaves as it does without a parent credential (next point): the lease is cleared and the token ends at `expires_on`. A token endpoint that is unreachable, answers with a server error or refuses the client itself (a changed client secret, say) is different: mints and lease revocations fail and are retried, the stored grant is kept, and a failed tidy refresh records the account error once for that hour.
- **Deleting `config` before disabling the mount**: if `config` is deleted (or a token context's parent credential is removed) while leases remain active, subsequent lease revocation logs a warning, skips the Cloudflare API delete call (recording `skipped_no_config` on `openbao_cloudflare_revoke_total`), and clears the OpenBao lease instead of wedging mount disable. The Cloudflare token still expires at `expires_on` and is deleted if tidy runs later on a reconfigured mount.

### 7. Environment variables that redirect the plugin

The plugin reads `CLOUDFLARE_API_BASE_URL` from the plugin process environment to allow integration tests to point the compiled binary at a local mock server. No API path on the engine can read or set this URL. Only `sys/plugins/catalog` administrators (who already control the plugin binary and `env` configuration) or the OpenBao host operator can set it, giving it the same trust level as the plugin binary itself. The plugin does not follow HTTP redirects from the API, so the URL has to answer requests directly.

`CLOUDFLARE_OAUTH_BASE_URL` is read the same way and sits behind the same boundary. It replaces the root of Cloudflare's authorization and token endpoints, to which the plugin sends the OAuth client secret, authorization codes and refresh tokens.

### 8. Unauthenticated paths

`info` and `metrics` need no OpenBao token, so that monitoring scrapers and health checks can read them:

- `info` returns only static project metadata (`project_name`, `project_docs`) and build metadata (`build_version`, `build_revision`).
- `metrics` emits Prometheus text format with only fixed, low-cardinality labels (`token_type`, `outcome`, `version`, `revision`, `goversion`) plus Go runtime and process collectors. It never emits account IDs, role names, token IDs, or error text.
- Because the plugin uses `plugin.ServeMultiplex` with a process-wide Prometheus registry, metrics are **aggregated per plugin OS process across all mounts and namespaces on a node**. In multi-tenant deployments where cross-mount aggregate counts should not be exposed unauthenticated, restrict access to `info` and `metrics` at the reverse proxy or listener firewall.

`config/oauth/callback` is the third unauthenticated path and the only one that can change state. It exists because the browser that Cloudflare redirects after the consent page carries no OpenBao token. What it guarantees:

- **Nothing happens without the right `state`.** `config/oauth/start` hands a random `state` to its authenticated caller and keeps only its SHA-256 in memory. The callback compares in constant time. On a missing, expired or wrong `state` it changes nothing and sends nothing, so an anonymous caller can neither cancel a pending authorization nor make the plugin issue a request.
- **One authorization, one use, ten minutes.** Only the latest `start` is pending. A matching callback spends it before anything else, whatever the outcome.
- **The code is bound to the plugin.** The authorization request uses PKCE (`S256`); the verifier never leaves the plugin process. A code that leaks from a browser history, an ingress access log or the audit log (where it is HMAC'd) cannot be redeemed by anyone else and is single use at Cloudflare.
- **A foreign grant gains nothing.** A grant approved for another Cloudflare account cannot act on the configured `cloudflare_account_id`.
- **Fixed plain-text replies.** The response is one of two constant strings as `text/plain`. Request parameters (including `error_description`) and token endpoint responses are never reflected.
- **No cross-site trigger.** `config/oauth/start` needs an OpenBao token, which a browser sends as a header and never on its own, so another site cannot start an authorization.

The callback only needs to be reachable from the browser that approves the consent. Where it is exposed more widely, it can be restricted at the reverse proxy like `info` and `metrics`.

`permission-groups` is not in the unauthenticated list: callers need an OpenBao token with `read` access. It calls Cloudflare with the configured parent credential (API token or OAuth grant) and scrubs upstream Cloudflare error text just like `creds`.
