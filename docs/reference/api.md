---
description: Every path the Cloudflare secrets engine serves, with its operations, parameters and response keys, and which paths need no OpenBao token.
kind: reference
reader: operator
---

# API paths

This page lists every path under the mount, the operations each supports and where its fields are documented. Paths are relative to the mount, `cloudflare/` in the examples. Over HTTP they sit under `/v1/<mount>/`.

## Paths

| Path | Operations | Needs a token | Details |
| --- | --- | --- | --- |
| `config` | read, create, update, delete | yes | [Configuration](../configuration.md) |
| `config/rotate-root` | update | yes | [Configuration](../configuration.md#rotate-a-parent-token) |
| `config/oauth/start` | update | yes | [OAuth mode](../oauth-mode.md) |
| `config/oauth/callback` | read | no | [OAuth mode](../oauth-mode.md) |
| `role/<name>` | read, create, update, delete | yes | [Roles](../roles.md) |
| `role/` | list | yes | [Roles](../roles.md) |
| `permission-groups` | read | yes | [Roles](../roles.md#discover-permission-groups) |
| `creds/<name>` | read, update | yes | [Credentials and leases](../credentials.md) |
| `tidy` | update | yes | [Token tidying](../tidy.md) |
| `tidy/status` | read | yes | [Token tidying](../tidy.md#read-the-status) |
| `info` | read | no | [Observability](../observability.md) |
| `metrics` | read | no | [Observability](../observability.md) |

Three paths need no OpenBao token: `info`, `metrics` and `config/oauth/callback`. The callback changes state only for the `state` of an authorisation that an authenticated caller started. See [Security](../security.md).

Every write operation and reads of `creds/<name>` and `permission-groups` reject parameters outside the path's schema with HTTP 400. The read-only callback ignores extra query parameters. See [Unknown fields](../configuration.md#unknown-fields).

## Parameters

### `config`

| Field | Type | Default |
| --- | --- | --- |
| `cloudflare_account_id` | string | `""` |
| `cloudflare_api_token` | string | `""` |
| `cloudflare_user_api_token` | string | `""` |
| `oauth_client_id` | string | `""` |
| `oauth_client_secret` | string | `""` |
| `oauth_redirect_uri` | string | `""` |
| `oauth_scopes` | comma-separated list | `[]` |
| `ttl` | duration | `1h` |
| `max_ttl` | duration | `24h` |
| `disable_periodic_tidy` | bool | `false` |
| `include_caller_in_token_name` | bool | `false` |
| `allowed_permission_groups` | comma-separated list | `[]` |
| `verify_connection` | bool | `false` |

`allowed_permission_groups` is an optional list of Cloudflare permission group IDs enforced at mint time after name resolution. Empty or unset means no limit. It limits permissions only, not which zones or resources a role targets, and relies on `config` being held by a different OpenBao policy from `role/*`. See [Restrict mintable permission groups](../configuration.md#restrict-mintable-permission-groups) and [Security](../security.md#1-role-writers-hold-near-account-root-authority).

`verify_connection` is a write-only preflight check: it is never stored and never appears on read. It proves each static parent token can list tokens, not that it can mint. See [Verify credentials on write](../configuration.md#verify-credentials-on-write).

### `config/rotate-root`

| Field | Type | Default |
| --- | --- | --- |
| `token_type` | string | `account` |

Response: `rotated`, `token_id`, `token_type`.

### `config/oauth/start`

No parameters. Response: `auth_url`, `expires_in`.

### `config/oauth/callback`

Reads the query parameters `state`, `code` and `error`. The response is plain text with HTTP 200 on success, 400 when the request is not accepted, or 502 when the code exchange with Cloudflare fails.

### `role/<name>`

| Field | Type | Default |
| --- | --- | --- |
| `token_type` | string | `account` |
| `account_id` | string | `""` |
| `policies` | JSON string | required |
| `request_ip_in` | comma-separated list | `[]` |
| `request_ip_not_in` | comma-separated list | `[]` |
| `r2_s3_credentials` | bool | `false` |
| `ttl` | duration | config `ttl` |
| `max_ttl` | duration | config `max_ttl` |

### `permission-groups`

| Field | Type | Default |
| --- | --- | --- |
| `token_type` | string | `account` |
| `name` | string | `""` |

Response: `token_type` and `permission_groups` (each entry carrying `id`, `name`, `scopes` and `is_selectable`).

### `creds/<name>`

| Field | Type | Default |
| --- | --- | --- |
| `resources` | comma-separated string or JSON array | all role resources |
| `ttl` | duration | role or config `ttl` |

See [Resource selection](../security.md#resource-selection) for matching rules.

Response: `token`, `token_id`, `token_name`, `role`, and for roles with `r2_s3_credentials=true`, `r2_access_key_id`, `r2_secret_access_key` and `r2_endpoint`. The response carries a lease.

### `tidy`

No parameters. Response: HTTP 202 with `started`.

### `tidy/status`

Response: `running` and `last_pass`.

### `info`

Response: `project_name`, `project_docs`, `build_version`, `build_revision`.

### `metrics`

Response: Prometheus text exposition format.
