---
description: Mint leased Cloudflare API tokens and derived R2 S3 credentials from a role, understand lease times, renewal, revocation, naming and the token quota check.
kind: guide
reader: user
---

# Credentials and leases

This page covers reading `creds/<role>`, which mints a Cloudflare API token for a role, and what happens to that token for the rest of its lease.

## Mint a token

```sh
bao read cloudflare/creds/dns-editor
```

You can also write to the path with `bao write -f cloudflare/creds/dns-editor`. Both operations do the same thing.

```text
Key                Value
---                -----
lease_id           cloudflare/creds/dns-editor/<lease-suffix>
lease_duration     30m
lease_renewable    true
role               dns-editor
token              <api-token>
token_id           <token-id>
token_name         obao-dns-editor-<unix-time>-<8-hex>
```

| Key | Meaning |
| --- | --- |
| `token` | The Cloudflare API token value. |
| `token_id` | The Cloudflare token ID. |
| `token_name` | The name of the token at Cloudflare. |
| `role` | The role that minted the token. |
| `r2_access_key_id`, `r2_secret_access_key`, `r2_endpoint` | Present only for roles with `r2_s3_credentials=true`. See [R2 S3 credentials](#r2-s3-credentials). |

You can limit the lease time and select resources on either a read or a write. Replace `<zone-id>` with a zone listed in the role:

```sh
bao read cloudflare/creds/dns-editor ttl=5m
bao write cloudflare/creds/dns-editor ttl=5m resources='com.cloudflare.api.account.zone.<zone-id>'
```

| Setting | Type | Default | Description |
| --- | --- | --- | --- |
| `resources` | comma-separated string or JSON array | all role resources | Select exact keys from allow policies for this token. See [Resource selection](security.md#resource-selection). |
| `ttl` | duration | role or config `ttl` | Optional lease TTL for this token, between `1s` and the effective maximum TTL. |

Any other parameter on a read or a write is rejected as an unknown field with HTTP 400 before the plugin calls Cloudflare.

### Token names

By default the plugin names a token `obao-<role>-<unix-time>-<8 hex>`. The role is cut to 64 characters, the time is a Unix timestamp, and the suffix is four random bytes in hex. The `obao-` prefix marks a token as one this plugin owns, and tidy uses it to decide what it may delete. See [Token tidying](tidy.md).

On a mount with `include_caller_in_token_name=true`, the plugin inserts the OpenBao caller's display name after the role. It keeps ASCII letters, digits, dots and underscores, and turns other characters into single hyphen separators. The caller segment uses at most 32 characters and is cut further if needed to keep the full name within 120 characters. If no usable caller name is available, the default format still applies. Enable this only if it is acceptable for caller names to appear in Cloudflare, including in its audit logs. Changing the setting does not rename existing tokens.

### Trace a token to its caller

You can trace a token without including the display name in the token name. With [OpenBao auditing](https://openbao.org/docs/audit/) enabled at mint time, take the `token_id` from Cloudflare or the mint response and find the matching `response.data.token_id` in the OpenBao audit log for `creds/<role>`. If your audit device hashes the field, compute the value to search for with `bao write -field=hash sys/audit-hash/<audit-device> input="<token-id>"`. Use the response entry's `auth` fields and, if needed, match its `request.id` to the request entry to identify the caller.

## Lease times

The lease TTL and maximum TTL come from the role when it sets them, and from the config otherwise. The maximum TTL is then cut to the mount's maximum lease TTL, and if the TTL is longer than the maximum, it is cut to the maximum.

If you pass `ttl` on the request, it must be between `1s` and that effective maximum TTL. Values below `1s` or above the maximum fail with HTTP 400 naming the maximum, without calling Cloudflare. When `ttl` is accepted, both the lease TTL and the lease maximum TTL are set to it, so `expires_on` and renewal bounds follow it.

The token is created at Cloudflare with an `expires_on` of the mint time plus the maximum TTL plus 5 minutes. It is a backstop: if OpenBao never revokes the token, Cloudflare still stops accepting it.

The bounds are stored with the lease when it is created. Later changes to the config or the role do not affect leases that already exist.

## Renew a lease

```sh
bao lease renew <lease_id>
```

Renewal stays within the TTL and maximum TTL recorded at mint time. It keeps the same token. A renewed lease never outlives the token's `expires_on`.

## Revocation

When a lease expires, or you revoke it with `bao lease revoke <lease_id>`, OpenBao asks the plugin to delete the token at Cloudflare. A token Cloudflare no longer has (HTTP 404) counts as revoked, so a lease is never stuck on a token that is already gone.

Revocation skips the Cloudflare call, clears the lease and leaves the token to expire at `expires_on` in these cases:

- The mount has no configuration.
- The parent credential for the lease's context was removed, or an OAuth grant is gone. See [OAuth mode](oauth-mode.md).
- The lease has no token ID.

In each case the plugin logs a warning and counts the revocation as `skipped_no_config` in `openbao_cloudflare_revoke_total`. If a failure may clear on retry, OpenBao keeps the lease and retries. That covers a Cloudflare error, a rate limit, and a token endpoint that is unreachable or refused the OAuth client.

## R2 S3 credentials

Set `r2_s3_credentials=true` on a role whose policies grant R2 permissions, and `creds/<role>` returns an S3-compatible keypair as well as the API token:

```sh
bao read cloudflare/creds/r2-objects
```

| Key | Value |
| --- | --- |
| `r2_access_key_id` | The same as `token_id`. |
| `r2_secret_access_key` | The lowercase hex SHA-256 of the `token` value. |
| `r2_endpoint` | `https://<account-id>.r2.cloudflarestorage.com`. The account ID comes from the role's `account_id`, then from the config's `cloudflare_account_id`. The key is left out if neither is set, as for a `user` role on a config with no account ID. |

The keypair is derived from the API token by the scheme Cloudflare documents for R2. Revoking the lease deletes the token and so invalidates the keypair at once. Renewing the lease keeps the same keypair valid. Anyone who holds the `token` can compute the secret key, so the derivation adds no separate boundary. See [Security](security.md).

## Token quota

Cloudflare caps the number of tokens at 500 per account and 50 per user. Expired tokens keep counting until they are deleted.

Before it creates a token, the plugin reads Cloudflare's token count for the context, expired tokens included, and refuses to mint once the count reaches 90% of the cap: 450 for an account, 45 for a user. The check and the create happen under one lock per Cloudflare token scope (each account ID and the user context separately), so concurrent requests to the same scope cannot pass it together while unrelated scopes proceed concurrently. A request cancelled or timed out while waiting for this lock makes no count or create call; an OAuth refresh or permission group lookup may already have taken place. A refused request fails with HTTP 429 and `cloudflare <account|user> token safety budget is exhausted; revoke tokens or run tidy before minting more`. Revoking leases and [tidying](tidy.md) delete tokens from Cloudflare and free the capacity.

The check counts every token in the context, not only those this mount minted.

## Requests that fail

| You see | Likely cause |
| --- | --- |
| `ttl must be between 1s and <max>` | Requested `ttl` is zero, negative or above the effective maximum TTL. |
| `role "<name>" does not exist` | No role of that name. |
| `cloudflare backend not configured; write to the config endpoint first` | The mount has no configuration. |
| `account credentials are not configured: ...` or `user credentials are not configured: ...` | The role's context has no parent credential in the config. |
| `role "<name>" is an account token but no account_id is set on the role or config` | Set `account_id` on the role or `cloudflare_account_id` on the config. |
| HTTP 429 with `token safety budget is exhausted` | See [Token quota](#token-quota). |
| `error creating cloudflare token: cloudflare API POST failed (status <n>, code <m>)` | Cloudflare refused the request. Look up the code in Cloudflare's documentation. |

More cases are on the [Troubleshooting](troubleshooting.md) page.
