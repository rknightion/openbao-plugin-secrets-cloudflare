---
description: OpenBao secrets engine that mints short-lived, permission-scoped Cloudflare API tokens and optional R2 S3 credentials, and revokes them when the lease ends.
---

# openbao-plugin-secrets-cloudflare

`openbao-plugin-secrets-cloudflare` is a secrets engine plugin for [OpenBao](https://openbao.org). It mints dynamic, short-lived Cloudflare API tokens on demand, scoped to the permissions and resources you define in a role. Each token is bound to an OpenBao lease, and the plugin deletes it from Cloudflare when the lease expires or is revoked.

The plugin is built on the OpenBao SDK (`github.com/openbao/openbao/sdk/v2`) and runs under OpenBao 2.7 and later. It is not a HashiCorp Vault plugin.

## What the plugin does

- Issues Cloudflare API tokens for the `account` context (service-tied) or the `user` context (owned by the person who owns the parent token). See [Roles](roles.md).
- Uses each role's policies to set permission groups and resource scopes, with optional client IP allow and deny lists. See [Roles](roles.md#policies).
- Derives S3-compatible R2 credentials from a minted token when a role asks for them. See [Credentials and leases](credentials.md).
- Deletes every minted token when its lease ends, and sets a Cloudflare-side `expires_on` so a token the plugin could not delete still expires.
- Refuses to mint once 90% of the Cloudflare token quota is occupied, and deletes expired tokens it owns on a schedule. See [Token tidying](tidy.md).
- Rotates the parent API token in place without returning the new value. See [Configuration](configuration.md).
- Can replace the parent API token of the `account` context with an OAuth grant, so that minted tokens are limited to the scopes approved at consent. See [OAuth mode](oauth-mode.md).
- Exposes unauthenticated `info` and Prometheus `metrics` endpoints. See [Observability](observability.md).

## How it works

```mermaid
flowchart LR
    Client["Workload or operator"] -->|"read cloudflare/creds/role"| OpenBao["OpenBao server"]
    OpenBao <-->|"plugin.ServeMultiplex"| Plugin["openbao-plugin-secrets-cloudflare"]
    Plugin -->|"Mint, revoke and tidy (parent token or OAuth)"| CF["Cloudflare v4 API"]
    Plugin -.->|"Optional derivation"| R2["R2 S3 credentials"]
    OpenBao -->|"Leased token"| Client
```

A client reads `creds/<role>`. OpenBao calls the plugin, which uses the configured parent credential to create a token at Cloudflare. The client receives the token and a lease. When the lease ends, OpenBao calls the plugin again and the plugin deletes the token.

## Where to start

1. [Install and register the plugin](installation.md), then enable the mount.
2. [Configure the mount](configuration.md) with a parent API token, or set up [OAuth mode](oauth-mode.md).
3. [Define a role](roles.md) that describes the token you want.
4. [Mint a token](credentials.md) by reading `creds/<role>`.
5. Read the [Security](security.md) page before you use the plugin against a production Cloudflare account. Anyone who can write roles holds close to account-root authority.

The [API reference](reference/api.md) lists every path. If something fails, see [Troubleshooting](troubleshooting.md).

## Upstream and licence

The plugin is a fork of [Believe-SA/vault-cloudflare-secret-engine](https://github.com/Believe-SA/vault-cloudflare-secret-engine), imported at `v1.3.1`. It is licensed under the BSD 3-Clause licence ([LICENCE.md](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/blob/main/LICENCE.md)). The [NOTICE](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/blob/main/NOTICE) file summarises the modifications. This project is not affiliated with or endorsed by Believe-SA or the upstream author.
