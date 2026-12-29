---
description: Configure the Cloudflare secrets engine mount - parent API tokens, lease defaults, tidy switch, config reads and in-place parent token rotation.
kind: guide
reader: operator
---

# Configuration

This page covers the `config` path, which holds the parent credentials and lease defaults for a mount, and `config/rotate-root`, which rolls a parent token in place. To use an OAuth grant instead of a parent API token for the `account` context, see [OAuth mode](oauth-mode.md).

A mount can hold credentials for the `account` context, the `user` context, or both. A role's `token_type` selects which one it uses.

## Write the configuration

```sh
bao write cloudflare/config \
    cloudflare_account_id="<account-id>" \
    cloudflare_api_token="<account-parent-token>" \
    cloudflare_user_api_token="<user-parent-token>" \
    ttl="1h" \
    max_ttl="24h"
```

| Setting | Type | Default | Description |
| --- | --- | --- | --- |
| `cloudflare_account_id` | string | `""` | 32-character lowercase hex Cloudflare account ID. Required together with `cloudflare_api_token`, or with the `oauth_*` fields in [OAuth mode](oauth-mode.md). |
| `cloudflare_api_token` | string | `""` | Parent API token for `token_type=account` roles. It needs `Account · API Tokens · Edit`. |
| `cloudflare_user_api_token` | string | `""` | Parent API token for `token_type=user` roles. It needs `User · API Tokens · Edit`. |
| `ttl` | duration | `1h` | Default lease TTL for minted tokens. It must not exceed `max_ttl`. |
| `max_ttl` | duration | `24h` | Maximum lease TTL for minted tokens. It also sets the Cloudflare `expires_on` backstop (`max_ttl` plus 5 minutes). |
| `disable_periodic_tidy` | bool | `false` | Turns off the hourly background tidy pass. Writes to `tidy` still run. See [Token tidying](tidy.md). |
| `include_caller_in_token_name` | bool | `false` | Includes the sanitised OpenBao caller display name in newly minted Cloudflare token names. See [Token names](credentials.md#token-names) before enabling it. |
| `allowed_permission_groups` | comma-separated list | `[]` | Optional allow list of Cloudflare permission group IDs that roles on this mount may mint. Enforced at mint time after permission group names resolve to IDs. Empty or unset means no limit. |
| `verify_connection` | bool | `false` | When `true`, sends one page-1 token listing request to Cloudflare for each static parent token in the merged configuration before saving. Never stored and never returned on read. |

Durations accept a number of seconds or a string such as `30m`. The `oauth_*` fields are described in [OAuth mode](oauth-mode.md).

The write is rejected unless the mount ends up with at least one usable context:

- Account context: `cloudflare_account_id` together with `cloudflare_api_token`, or with the OAuth fields. Setting only one of the account ID and the API token fails with `account credentials require both cloudflare_account_id and cloudflare_api_token`.
- User context: `cloudflare_user_api_token`.

Other rules:

- `cloudflare_account_id` must be 32 lowercase hex characters, or the write fails with `account_id must be a 32-character hex Cloudflare account ID`.
- Omitted `ttl` and `max_ttl` take their defaults on creation. Setting either to `0` resets it to its default (`1h` or `24h`) before validation. A later write changes only the fields you send.
- If the resulting `ttl` exceeds `max_ttl`, the write fails with `ttl cannot exceed max_ttl` and the stored configuration is unchanged.

After an upgrade, a configuration saved with a zero duration may read back with `ttl` greater than `max_ttl` because zero reads as the default. An unrelated config update then fails with `ttl cannot exceed max_ttl`. Read `cloudflare/config` and lower `ttl` or raise `max_ttl` in the update so that `ttl` does not exceed `max_ttl`.

### Restrict mintable permission groups

Set `allowed_permission_groups` to a list of Cloudflare permission group IDs to cap what roles on this mount can mint:

```sh
bao write cloudflare/config \
    allowed_permission_groups="<permission-group-id-1>,<permission-group-id-2>"
```

- Entries must be Cloudflare permission group IDs (not names). Blank or whitespace-only entries are rejected on write, and duplicates are removed while preserving order.
- Enforcement runs at mint time (`creds/<name>`) after permission group names resolve to IDs and before any Cloudflare token creation call, so both existing roles and name-based roles are covered. Tightening the list takes effect on the next mint; a refused mint names the disallowed group ID.
- A partial config write preserves `allowed_permission_groups`. To remove the limit, clear it explicitly with an empty list (`allowed_permission_groups=[]` over JSON or `allowed_permission_groups=""` from the CLI).
- This setting limits permissions only, not which zones, accounts or other resources a role targets. For it to act as a permission boundary, keep `config` under a different OpenBao ACL policy from `role/*` so role authors cannot widen the list. See [Security](security.md#1-role-writers-hold-near-account-root-authority).

### Verify credentials on write

Set `verify_connection=true` on a write to check each static parent token in the merged configuration before saving:

```sh
bao write cloudflare/config \
    cloudflare_account_id="<account-id>" \
    cloudflare_api_token="<account-parent-token>" \
    verify_connection=true
```

The check makes one page-1 token listing call per static parent token (`GET /accounts/<id>/tokens` for the `account` context and `GET /user/tokens` for the `user` context). It proves that each token authenticates and can list tokens, not that it can mint tokens.

- If a check fails, the error names the failing context (`account` or `user`), nothing is stored and any existing OAuth grant stays unchanged.
- In [OAuth mode](oauth-mode.md), `verify_connection` skips the `account` context with a warning because there is no static account parent token; a configured `cloudflare_user_api_token` is still checked.
- If another write or root rotation changes stored credentials or `cloudflare_account_id` while the check is in flight, the write fails with HTTP 409 and stores nothing.
- `verify_connection` is never stored and never appears in `bao read cloudflare/config`.

### Unknown fields

Every write endpoint rejects request parameters that are not in its schema with HTTP 400 and the message `unknown field: <name>` (`unknown fields: <a>, <b>` for several). This also applies to reads of `creds/<name>` and `permission-groups`. If your existing reads include extra parameters, remove them or correct their spelling; otherwise they now fail before calling Cloudflare. If you move from the upstream project, writes that carry parameters it ignored also fail.

## Read the configuration

```sh
bao read cloudflare/config
```

```json
{
  "cloudflare_account_id": "<account-id>",
  "cloudflare_api_token": "***redacted***",
  "cloudflare_user_api_token": "",
  "ttl": 3600,
  "max_ttl": 86400,
  "disable_periodic_tidy": false,
  "include_caller_in_token_name": false,
  "allowed_permission_groups": [],
  "oauth_client_id": "",
  "oauth_client_secret": "",
  "oauth_redirect_uri": "",
  "oauth_scopes": [],
  "oauth_authorized": false
}
```

A configured token or client secret reads back as `***redacted***`, with no hint of its length or content. An unset one reads back as an empty string. `ttl` and `max_ttl` read back as seconds. The configuration is stored in seal-wrapped storage.

Omit `cloudflare_api_token`, `cloudflare_user_api_token` or `oauth_client_secret` from an update to keep its stored value. Writing back `***redacted***` in any of these fields is rejected without changing the configuration or OAuth grant. To clear a secret, send an empty string and adjust the other fields as needed to leave at least one usable context. For example, clearing `oauth_client_secret` also requires turning off OAuth mode by setting `oauth_client_id` to `""`.

## Delete the configuration

```sh
bao delete cloudflare/config
```

This removes the configuration and any stored OAuth grant. The plugin does not revoke the grant at Cloudflare. Revoke it in the Cloudflare dashboard.

!!! warning "Leases outstanding"
    If you delete the configuration, or remove a context's credential, while leases are active, revoking those leases cannot delete their tokens at Cloudflare. OpenBao clears each lease, and the token stays until its `expires_on` backstop passes. A later tidy pass on a reconfigured mount deletes it. See [Credentials and leases](credentials.md#revocation).

## Rotate a parent token

`config/rotate-root` replaces the value of the configured parent token at Cloudflare and stores the new value, so OpenBao owns the live secret:

```sh
bao write -f cloudflare/config/rotate-root token_type=account
```

`token_type` is `account` (the default) or `user`. `user` rotates `cloudflare_user_api_token`. The response carries `rotated`, `token_id` and `token_type`. It never carries the new value.

Before it rotates, the plugin looks up the token's own ID, then writes a recovery entry to storage. If storage is not writable, the rotation stops before the old value is invalidated.

If the plugin observes caller cancellation before the roll starts, it aborts without invalidating the token. Once the roll starts, it continues independently of caller cancellation, with up to `60s` for the roll and a separate `30s` to store the new value and remove the recovery entry. If the caller loses the response, check the logs and recovery guidance below.

Only a top-level parent token that holds `API Tokens · Write` can roll its own value. Cloudflare does not let a token created through the API hold token-management permissions, so a parent token created that way cannot be rotated this way. See [Security](security.md).

In OAuth mode the `account` context has no parent token, so `token_type=account` fails with `rotate-root is not supported with an oauth grant; write to config/oauth/start to replace the grant`. The `user` context can still be rotated.

### Recovering from an interrupted rotation

If OpenBao stops after Cloudflare has rolled the value and before storage holds the new one, the stored token no longer works and Cloudflare does not show the new value again. The recovery entry lets the plugin detect this. Once the entry is at least five minutes old, the plugin processes it on each rollback pass:

- If the stored token authenticates, the rotation either completed or never reached Cloudflare, and the entry is removed.
- If Cloudflare answers HTTP 401, the plugin keeps the entry and logs a `CRITICAL` error on every pass until you fix it.
- If you switch `cloudflare_account_id`, an account-scoped entry that records the old account is removed without checking Cloudflare. An older entry without an account ID is checked against the current account instead. A user-scoped entry is still checked against the user token after an account switch.
- If you remove the configuration or the context's credentials, its entry is removed on the next pass.

To fix it, create a new top-level parent token in the Cloudflare dashboard and write it to `cloudflare/config`. If the roll call itself fails with an unknown outcome, the error says so and the entry is kept for the same check.
