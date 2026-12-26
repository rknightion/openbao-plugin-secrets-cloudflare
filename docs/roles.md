---
description: Define roles that fix the Cloudflare token context, policies, client IP restrictions, R2 credential derivation and lease bounds for every token a role mints.
kind: guide
reader: operator
---

# Roles

A role describes the token the plugin mints: its context, its Cloudflare policies, optional client IP restrictions, whether to derive R2 S3 credentials, and its lease bounds. This page covers the `role/<name>` path. To mint from a role, see [Credentials and leases](credentials.md).

!!! warning "Role writers hold close to account-root authority"
    A parent API token that can create tokens can create them with permissions it does not hold itself, so anyone who can write roles can grant a token almost any permission in the account. To cap which permission groups a mount can mint, set `allowed_permission_groups` on `config` and keep `config` under a different OpenBao policy from `role/*`. `allowed_permission_groups` limits permissions only, not which zones or resources a role targets. See [Configuration](configuration.md#restrict-mintable-permission-groups) and [Security](security.md#1-role-writers-hold-near-account-root-authority).

## Write a role

```sh
bao write cloudflare/role/dns-editor \
    token_type="account" \
    ttl="30m" \
    max_ttl="2h" \
    policies='[
      {
        "effect": "allow",
        "permission_groups": [
          {"id": "<permission-group-id>"}
        ],
        "resources": {
          "com.cloudflare.api.account.zone.<zone-id>": "*"
        }
      }
    ]'
```

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `token_type` | string | `account` | Token context: `account` (service-tied) or `user` (tied to the person who owns the parent token). Any other value is rejected. |
| `account_id` | string | `""` | Account ID for an `account` role. It overrides the `cloudflare_account_id` of the config. It must be 32 lowercase hex characters. |
| `policies` | JSON string | required | JSON array of Cloudflare policy objects. See [Policies](#policies). |
| `request_ip_in` | comma-separated list | `[]` | Client IP allow list. The token is valid only from these addresses. |
| `request_ip_not_in` | comma-separated list | `[]` | Client IP deny list. The token is rejected from these addresses. |
| `r2_s3_credentials` | bool | `false` | When `true`, `creds/<name>` also returns a derived R2 S3 keypair. See [Credentials and leases](credentials.md#r2-s3-credentials). |
| `ttl` | duration | config `ttl` | Default lease TTL for tokens from this role. |
| `max_ttl` | duration | config `max_ttl` | Maximum lease TTL for tokens from this role. |

The role name is part of the path and is converted to lower case. `policies` is required when you create a role. When you update a role, only the fields you send change. `ttl` greater than `max_ttl` fails with `ttl cannot exceed max_ttl`. An account role needs an account ID from the role or from the config at mint time. See [Credentials and leases](credentials.md#lease-times).

Read, list and delete roles:

```sh
bao list cloudflare/role
bao read cloudflare/role/dns-editor
bao delete cloudflare/role/dns-editor
```

A role read returns `token_type`, `account_id`, `policies`, `request_ip_in`, `request_ip_not_in`, `r2_s3_credentials`, `ttl` and `max_ttl`. The two TTLs are in seconds, and `0` means the role defers to the config.

## Policies

`policies` is a JSON array. The plugin checks it when you write the role, and rejects anything it cannot read, including keys it does not know.

| Key | Required | Meaning |
| --- | --- | --- |
| `effect` | no | `allow` (the default) or `deny`. Any other value is rejected. |
| `permission_groups` | yes | One or more entries, each `{"id": "..."}` or `{"name": "..."}`. A present-but-blank `id` is rejected, a blank `name` is treated as missing, and an entry with neither is rejected. |
| `resources` | yes | A non-empty JSON object that names the Cloudflare resources the policy applies to. A mint request can select a subset of allow policy keys. See [Resource selection](security.md#resource-selection). |

The array must hold at least one policy.

Reference permission groups by `id`. A `name` in a retained policy costs one extra call to Cloudflare's permission group list on mint, and fails if more than one group shares the name (`cloudflare permission group name "<name>" is ambiguous`). A name that no group has fails with `unknown cloudflare permission group name "<name>"`. Names match without regard to case. If an entry has both, the `id` is used. Role writes validate `policies` locally without calling Cloudflare and without checking `allowed_permission_groups`; the mount allow list is enforced at mint time after names resolve to IDs.

## Discover permission groups

Read `permission-groups` to list the groups available to your configured parent credential without calling Cloudflare directly:

```sh
bao read cloudflare/permission-groups
bao read cloudflare/permission-groups token_type="account" name="dns"
bao read cloudflare/permission-groups token_type="user"
```

The endpoint requires an OpenBao token with read access and a configured credential for the selected context. The `account` context uses the account ID in the config. The endpoint accepts `token_type` (`account`, the default, or `user`) and an optional `name` substring filter applied locally without regard to case. Each entry in `permission_groups` returns `id`, `name`, `scopes` and `is_selectable`, including groups that are not selectable. Copy the `id` values into your role `policies`. See [API paths](reference/api.md#permission-groups).

These `resources` objects cover common scopes:

| Scope | `resources` object |
| --- | --- |
| A specific zone | `{"com.cloudflare.api.account.zone.<zone-id>": "*"}` |
| A specific account | `{"com.cloudflare.api.account.<account-id>": "*"}` |
| All zones in an account | `{"com.cloudflare.api.account.<account-id>": {"com.cloudflare.api.account.zone.*": "*"}}` |
| A user | `{"com.cloudflare.api.user.<user-id>": "*"}` |

## Client IP restrictions

`request_ip_in` and `request_ip_not_in` take IPv4 or IPv6 addresses or CIDR ranges. The plugin checks every entry when you write the role. A typo or an empty element, such as one left by a trailing comma, is rejected with `<field>: "<value>" is not a valid IP address or CIDR`. It is not silently dropped.

```sh
bao write cloudflare/role/dns-editor \
    token_type="account" \
    policies='[ ... ]' \
    request_ip_in="192.0.2.0/24,2001:db8::/32" \
    request_ip_not_in="198.51.100.7/32"
```

The plugin sends them to Cloudflare as the token's `condition.request_ip` allow (`in`) and deny (`not_in`) lists.

## User roles

A role with `token_type=user` mints tokens owned by the person who owns `cloudflare_user_api_token`. It needs that token in the config. Cloudflare allows fewer tokens per user than per account, and the plugin's mint limit follows. See [Credentials and leases](credentials.md#token-quota).
