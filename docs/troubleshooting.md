---
description: Errors you can see when configuring, minting, rotating, tidying or using OAuth mode with the Cloudflare secrets engine, with their causes and fixes.
kind: guide
reader: operator
---

# Troubleshooting

This page lists the errors the plugin returns, what they mean and how to fix them. Messages are quoted as the plugin writes them. Cloudflare errors carry only the operation, the HTTP status and Cloudflare's numeric error code, because the plugin does not repeat Cloudflare's own text.

## Configuration

| You see | Cause and fix |
| --- | --- |
| `unknown field: <name>`, HTTP 400 | The path does not accept that parameter. Check the spelling against the [API paths](reference/api.md). |
| `account_id must be a 32-character hex Cloudflare account ID` | The account ID is not 32 lowercase hex characters. Copy it again from the Cloudflare dashboard. |
| `account credentials require both cloudflare_account_id and cloudflare_api_token` | You set one without the other. Send both in the same write. |
| `configure account credentials (cloudflare_account_id + cloudflare_api_token) and/or a user credential (cloudflare_user_api_token)` | The write would leave the mount with no usable context. |
| `ttl cannot exceed max_ttl` | Raise `max_ttl` or lower `ttl`. |
| `cloudflare backend not configured; write to the config endpoint first` | The mount has no configuration. See [Configuration](configuration.md). |
| `verifying account parent token: cloudflare API GET failed (...)` (or `user`) | `verify_connection=true` failed to list tokens with that parent token. Nothing was stored and any OAuth grant was kept. Check the token, account ID and token-read permissions; note that `verify_connection` proves a token can list tokens, not that it can mint. |
| HTTP 409, `config credentials or account ID changed while verifying the connection; retry the write` | Another write or root rotation changed stored credentials or `cloudflare_account_id` while `verify_connection=true` was talking to Cloudflare. Nothing was stored. Read `cloudflare/config` and retry. |

## Minting

| You see | Cause and fix |
| --- | --- |
| `role "<name>" does not exist` | Check `bao list cloudflare/role`. |
| `account credentials are not configured: ...` | The role is `account` and the config has no account credential. Set `cloudflare_api_token`, or set up [OAuth mode](oauth-mode.md). |
| `user credentials are not configured: ...` | The role is `user` and the config has no `cloudflare_user_api_token`. |
| `role "<name>" is an account token but no account_id is set on the role or config` | Set `account_id` on the role or `cloudflare_account_id` on the config. |
| `unknown cloudflare permission group name "<name>"` | No permission group has that name. Use the `id` instead. See [Roles](roles.md#policies). |
| `cloudflare permission group name "<name>" is ambiguous` | More than one group shares the name. Use the `id`. |
| HTTP 429, `cloudflare account token safety budget is exhausted` (or `user`) | The token count reached 90% of Cloudflare's cap. Revoke leases you do not need and run `bao write -f cloudflare/tidy`. See [Token quota](credentials.md#token-quota). |
| `error creating cloudflare token: cloudflare API POST failed (status <n>, code <m>)` | Cloudflare refused the request. Look up the code in Cloudflare's documentation. |
| `error listing cloudflare permission groups: ...` | A mint using group names or a `permission-groups` read could not retrieve the group list. Check the selected context's parent credential and Cloudflare response. Use group IDs in the role to avoid the lookup during minting. |

If a Cloudflare permission group lookup, token count or token creation call fails during minting, `creds/<role>` returns HTTP 429 for an upstream rate limit or HTTP 502 for another Cloudflare API failure. A `permission-groups` read uses the same status mapping for Cloudflare API failures. The error still shows Cloudflare's status and numeric code when available. Caller cancellation and OAuth token endpoint failures follow their own error paths.

Cloudflare's rate limit answers with status 429. Except during tidy, the plugin retries a rate-limited request up to three more times, unless `Retry-After` is invalid or asks it to wait more than `10s`. A parent token roll is retried on HTTP 429 only if the response can be decoded. It also retries reads and deletes after server errors and network failures. It does not retry a token creation or a parent token roll after a server error or network failure, so a lost response cannot cause a second creation or roll. Mints that fail for a rate limit count under `rate_limited` in `openbao_cloudflare_mint_total`.

## Rotation

| You see | Cause and fix |
| --- | --- |
| `token_type must be "account" or "user"` | Pass one of the two values. |
| `rotate-root is not supported with an oauth grant; write to config/oauth/start to replace the grant` | The account context is in OAuth mode. Start a new authorisation. |
| `verifying parent token before rotation: ...` | Cloudflare did not accept the stored token. Nothing was rolled. |
| `aborting rotation, storage is not writable (nothing was invalidated)` | Fix storage and retry. The old token is still valid. |
| `rolling parent token: Cloudflare refused the roll: ...`, HTTP 429 or 502 | Cloudflare rejected the roll without changing the token. For HTTP 429, wait for the rate limit to clear. For HTTP 502, use the Cloudflare status and code in the message to fix the refusal before retrying. The rollback pass checks the stored token before removing the recovery entry. |
| `rolling parent token: outcome is unknown; recovery WAL retained for verification` | The roll may have happened. A timeout, server error, connection failure, unreadable response or successful response without a token value can hide a successful roll. The plugin checks the stored token later. See [Recovering from an interrupted rotation](configuration.md#recovering-from-an-interrupted-rotation). |
| `parent token (id <id>) was rolled at Cloudflare but persisting the new value failed` | The stored token is now invalid. Do not retry the rotation because the stored token no longer authenticates. Create a new top-level parent token in the Cloudflare dashboard and write it to `config`. |

A parent token that was created through the API cannot hold token-management permissions, and so cannot be rotated. Create the parent token in the Cloudflare dashboard. See [Security](security.md).

## OAuth mode

| You see | Cause and fix |
| --- | --- |
| `set either cloudflare_api_token or the oauth_* fields for the account context, not both` | Clear the parent token in the same write with `cloudflare_api_token=""`. |
| `oauth mode requires cloudflare_account_id` or `oauth mode requires oauth_client_secret` | Send the missing field. |
| `oauth_redirect_uri must be an https URL without a fragment` | Use the `https` callback URL registered on the OAuth client. |
| `oauth_scopes requires at least one scope` | Set `oauth_scopes`. |
| `oauth_client_secret, oauth_redirect_uri and oauth_scopes require oauth_client_id` | Set `oauth_client_id` in the same write, or leave the other fields out. |
| `oauth mode is not configured: set the oauth_* fields on the config endpoint first` | You wrote to `config/oauth/start` before configuring the client. |
| The browser shows `Authorization failed. Start again from config/oauth/start.` with HTTP 400 | The `state` was missing, wrong or older than ten minutes, you denied the consent, or no code came back. Write to `config/oauth/start` again and use the new `auth_url`. |
| The same text with HTTP 502 | The code exchange failed, or Cloudflare returned no refresh token. Check the OpenBao log. The OAuth client needs the refresh token grant type. |
| `oauth_authorized` stays `false` after consent | The callback did not complete. The reply in the browser and the OpenBao log say why. |
| `the oauth grant is missing or was refused by cloudflare: check the oauth client settings on the config endpoint, then write to config/oauth/start and approve the consent` | The grant was never stored, Cloudflare revoked it, or the token endpoint refused the client. Check the client ID, secret and redirect URI, then consent again. |
| `the oauth access token could not be obtained` | The token endpoint was unreachable or answered with a server error, or storage failed. The grant is kept. Retry. |
| Minting fails with a Cloudflare 400 and error code 1001 | The role may ask for a permission outside the granted scopes, which is how Cloudflare answered that case in the probes on the [Security](security.md) page. Add the scope to the OAuth client and consent again, or change the role. |

If `creds` fails because the grant lacks the scope that creates tokens, check that you turned on **Account API Tokens Write** on the consent page. See [OAuth mode](oauth-mode.md#set-up-oauth-mode).

## Tidy

| You see | Cause and fix |
| --- | --- |
| HTTP 409, `a tidy pass is already running` | Wait for `bao read cloudflare/tidy/status` to show `running: false`. |
| A target in `tidy/status` with a non-empty `error` | Read the error. A rate limit ends that target's work for the pass, and the next pass retries. In OAuth mode, a missing grant or a failed token refresh records one failed `account` target without listing or deleting account tokens and waits a full hour before the next periodic attempt. |
| `openbao_cloudflare_tidy_runs_total{outcome="error"}` rises once an hour on an OAuth mount | The mount has OAuth mode configured without a usable grant (including a mount that has never been authorised), or token refreshes are failing. Check `bao read cloudflare/tidy/status` and `oauth_authorized` on `config`, then authorise through `config/oauth/start` or set `disable_periodic_tidy=true` if the mount is intentionally idle. |
| Expired tokens remain at Cloudflare | Tidy deletes only tokens named `obao-` that have an `expires_on` in the past. Tokens made another way are never touched. See [Token tidying](tidy.md). |
| `last_pass` is `null` | No pass has finished since the plugin loaded. |

## Leases

| You see | Cause and fix |
| --- | --- |
| A revoked lease whose token is still at Cloudflare | The mount was unconfigured or its credential was gone at revoke time. The token ends at its `expires_on`. A later tidy pass deletes it. See [Revocation](credentials.md#revocation). |
| Lease revocation keeps failing | Cloudflare or the OAuth token endpoint refused the call. OpenBao retries. Fix the cause shown in the OpenBao log. |

## Information and metrics

| You see | Cause and fix |
| --- | --- |
| `build_version` and `build_revision` are empty (or shown as `n/a` by `bao`) | The binary was built without release metadata. Release binaries and images set both. |
| Counters look low | Metrics are per OpenBao node. Scrape every node. See [Observability](observability.md). |
