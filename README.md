# openbao-plugin-secrets-cloudflare - OpenBao secrets engine for Cloudflare API tokens and R2

[![CI](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/actions/workflows/ci.yml/badge.svg)](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/rknightion/openbao-plugin-secrets-cloudflare)](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/releases)
[![GHCR](https://img.shields.io/badge/ghcr.io-OCI%20plugin-003f40?logo=docker&logoColor=white)](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/pkgs/container/openbao-plugin-secrets-cloudflare)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/rknightion/openbao-plugin-secrets-cloudflare/badge)](https://scorecard.dev/viewer/?uri=github.com/rknightion/openbao-plugin-secrets-cloudflare)
[![Licence](https://img.shields.io/badge/licence-BSD--3--Clause-blue)](LICENCE.md)
[![Documentation](https://img.shields.io/badge/docs-m7kni.io-003f40)](https://m7kni.io/openbao-plugin-secrets-cloudflare/)

An [OpenBao](https://openbao.org) secrets engine that mints dynamic, short-lived, permission-scoped Cloudflare API tokens and optional derived Cloudflare R2 S3 credentials on demand. Built directly on the OpenBao SDK (`github.com/openbao/openbao/sdk/v2`) for OpenBao 2.7.x and later - not HashiCorp Vault - with OAuth scope ceilings, automatic lease revocation, expired-token tidying, and multi-architecture OCI plugin packaging.

> **Upstream attribution**: This project is a fork of [Believe-SA/vault-cloudflare-secret-engine](https://github.com/Believe-SA/vault-cloudflare-secret-engine), Copyright (c) 2026 Regis Despres, licensed under the [BSD 3-Clause License](LICENCE.md) and imported at `v1.3.1` (`42cf5ec`). See [NOTICE](NOTICE) for a summary of modifications in this fork. This fork is **not affiliated with or endorsed by** Believe-SA or Regis Despres.

Full documentation is published at [m7kni.io/openbao-plugin-secrets-cloudflare](https://m7kni.io/openbao-plugin-secrets-cloudflare/).

Key capabilities:

- Issues short-lived Cloudflare API tokens bound to OpenBao leases and revokes them automatically on expiry or explicit revocation
- Supports both `account` and `user` token contexts
- Supports the full Cloudflare token policy model (permission groups, resource scopes, client IP restrictions)
- Optional S3-compatible Cloudflare R2 credentials derived from the minted token
- Periodic and manual token tidying (`tidy`, `tidy/status`) to reclaim expired `obao-` tokens against Cloudflare's 500-token account quota
- Standby forwarding (`ForwardPerformanceStandby`), WAL-backed parent token rotation (`config/rotate-root`), and unauthenticated `info` / Prometheus `metrics` endpoints
- Optional OAuth credential mode for the `account` context, where an OAuth grant replaces the parent API token

## How it works

```mermaid
flowchart LR
    Client["Workload or operator"] -->|"read cloudflare/creds/role"| OpenBao["OpenBao server (2.7.x+)"]
    OpenBao <-->|"plugin.ServeMultiplex"| Plugin["openbao-plugin-secrets-cloudflare"]
    Plugin -->|"Mint, revoke and tidy (parent token or OAuth)"| CF["Cloudflare v4 API"]
    Plugin -.->|"Optional derivation"| R2["Cloudflare R2 S3 credentials"]
    OpenBao -->|"Leased token + expires_on backstop"| Client
```

## Install

**Supported OpenBao versions:** OpenBao **2.7.x and later** (2.5 and 2.6 are untested).

The plugin is built against `github.com/openbao/openbao/sdk/v2` and serves over `plugin.ServeMultiplex`. Releases publish multi-architecture (`linux/amd64`, `linux/arm64`) scratch OCI images at `ghcr.io/rknightion/openbao-plugin-secrets-cloudflare` as well as standalone binaries and `checksums.txt` on GitHub Releases.

### Declarative OCI install (recommended)

For OpenBao 2.7.x and later, configure declarative plugin download and registration in your OpenBao server configuration (`openbao.hcl`):

```hcl
plugin_directory     = "/openbao/plugins"
plugin_auto_download = true
plugin_auto_register = true

plugin "secret" "openbao-plugin-secrets-cloudflare" {
  image       = "ghcr.io/rknightion/openbao-plugin-secrets-cloudflare:v0.1.4@sha256:<image-digest>" # x-release-please-version
  version     = "v0.1.4" # x-release-please-version
  binary_name = "openbao-plugin-secrets-cloudflare"
  sha256sum   = "<binary sha256 from release checksums.txt>"
}
```

Pin both the immutable OCI image digest (`@sha256:<image-digest>`) and `sha256sum` (the SHA-256 checksum of the extracted binary for your OS/architecture from `checksums.txt`), alongside `version` and `binary_name`. Ensure `plugin_directory` is writable by the OpenBao process.

On ARM64 hosts, OpenBao 2.7.x cannot resolve the `v0.1.0` image index (`no child with platform linux/arm64/v8 in index`), because that index lists `linux/arm64` without the `v8` variant. For `v0.1.0`, pin the digest of the `linux/arm64` platform manifest, which `docker buildx imagetools inspect <image>` lists, instead of the index digest. Releases after `v0.1.0` publish the variant, so the index digest works on ARM64; `docker buildx imagetools inspect <image>` shows it as `linux/arm64/v8`.

Once OpenBao starts, enable the secrets engine:

```sh
bao secrets enable -path=cloudflare openbao-plugin-secrets-cloudflare
```

### Manual binary install

1. Download the release binary matching your host (for example `openbao-plugin-secrets-cloudflare_linux_amd64`) and `checksums.txt` from the GitHub release.
2. Verify the checksum and install the binary into OpenBao's `plugin_directory`:

   ```sh
   sha256sum --ignore-missing -c checksums.txt
   install -m 0755 openbao-plugin-secrets-cloudflare_linux_amd64 \
       /openbao/plugins/openbao-plugin-secrets-cloudflare
   ```

3. Register the plugin and enable the mount:

   ```sh
   SHASUM=$(sha256sum /openbao/plugins/openbao-plugin-secrets-cloudflare | cut -d ' ' -f1)
   bao plugin register \
       -sha256="$SHASUM" \
       -command="openbao-plugin-secrets-cloudflare" \
       secret openbao-plugin-secrets-cloudflare
   bao secrets enable -path=cloudflare openbao-plugin-secrets-cloudflare
   ```

Check a binary's embedded version and commit at any time with `openbao-plugin-secrets-cloudflare --version`.

## Quick start

Once the plugin is [installed](#install) and the mount is enabled, configure it, define a role and mint a token. Every field, default and error is documented on the [documentation site](https://m7kni.io/openbao-plugin-secrets-cloudflare/).

```sh
bao write cloudflare/config \
    cloudflare_account_id="<32-hex-account-id>" \
    cloudflare_api_token="<account-parent-token>" \
    ttl="1h" \
    max_ttl="24h"

bao write cloudflare/role/dns-editor \
    token_type="account" \
    ttl="30m" \
    max_ttl="2h" \
    policies='[
      {
        "effect": "allow",
        "permission_groups": [
          {"id": "c8fed203ed3043cba015a93ad1616f1f"},
          {"id": "4755a26eedb94da69e1066d98aa820be"}
        ],
        "resources": {
          "com.cloudflare.api.account.zone.<zone-id>": "*"
        }
      }
    ]'

bao read cloudflare/creds/dns-editor
```

The last command returns `token`, `token_id` and `token_name` under a lease. Revoking or expiring the lease deletes the token from Cloudflare.

## Documentation

The reference lives on [m7kni.io](https://m7kni.io/openbao-plugin-secrets-cloudflare/), built from [`docs/`](docs/):

- [Installation](https://m7kni.io/openbao-plugin-secrets-cloudflare/installation/): OCI and binary install, registration and enabling the mount.
- [Configuration](https://m7kni.io/openbao-plugin-secrets-cloudflare/configuration/): parent API tokens, lease defaults, `config` reads and `config/rotate-root`.
- [OAuth mode](https://m7kni.io/openbao-plugin-secrets-cloudflare/oauth-mode/): replace the account parent token with an OAuth grant limited to the scopes approved at consent.
- [Roles](https://m7kni.io/openbao-plugin-secrets-cloudflare/roles/): token context, policies, client IP restrictions and R2 derivation.
- [Credentials and leases](https://m7kni.io/openbao-plugin-secrets-cloudflare/credentials/): minting, token names, lease times, revocation, R2 S3 credentials and the token quota check.
- [Token tidying](https://m7kni.io/openbao-plugin-secrets-cloudflare/tidy/): periodic and manual deletion of expired `obao-` tokens.
- [API paths](https://m7kni.io/openbao-plugin-secrets-cloudflare/reference/api/): every path, operation and parameter.
- [Observability](https://m7kni.io/openbao-plugin-secrets-cloudflare/observability/): `info`, Prometheus `metrics` and logs.
- [Security](https://m7kni.io/openbao-plugin-secrets-cloudflare/security/): threat model, ACL examples and quota defence.
- [Troubleshooting](https://m7kni.io/openbao-plugin-secrets-cloudflare/troubleshooting/): errors, causes and fixes.

## Security summary

Cloudflare allows a parent token with `Account API Tokens Write` to mint child tokens with permissions the parent itself does not hold, and expired tokens continue counting toward the 500-token account quota until deleted. Consequently, `role/*` writers hold near-account-root authority and should be isolated with OpenBao ACLs and rate-limit quotas. [OAuth mode](https://m7kni.io/openbao-plugin-secrets-cloudflare/oauth-mode/) narrows that authority to the scopes of an OAuth grant, at the cost of a third unauthenticated path (`config/oauth/callback`) and a credential that only a person can restore. See [Security](https://m7kni.io/openbao-plugin-secrets-cloudflare/security/) ([docs/security.md](docs/security.md)) for the full threat model, live Cloudflare API probe results, example ACL policies, and quota configuration.

## Development

This repository uses [`just`](https://github.com/casey/just) as its task runner:

```sh
just setup              # install module dependencies, golangci-lint, deadcode, and govulncheck
just check              # fmt-check, lint (incl. integration & acceptance build tags), verify-no-vault-sdk, audit, race-enabled unit tests
just image              # cross-compile linux/amd64 binary and build scratch OCI Containerfile
just test-integration   # run the OpenBao integration suite
```

Live Cloudflare acceptance tests are gated behind `-tags acceptance` and `OPENBAO_ACC=1`:

```sh
export OPENBAO_ACC=1
export CLOUDFLARE_ACCOUNT_ID="<32-hex-account-id>"
export CLOUDFLARE_API_TOKEN="<account-parent-token>"
# Optional:
# export CLOUDFLARE_USER_API_TOKEN="<user-parent-token>"
# export CLOUDFLARE_TEST_R2=1
# export CLOUDFLARE_ROTATE_ROOT_DESTRUCTIVE=1   # rolls CLOUDFLARE_API_TOKEN in place; use a throwaway token only!

go test -tags acceptance -run TestAcceptance -v ./...
```

The OAuth mode case, `TestAcceptance_OAuth`, runs only when `CLOUDFLARE_OAUTH_CLIENT_ID` is set. It mints a role inside the granted scopes, checks that a `DNS Write` role is refused, revokes the lease and checks the token is gone from Cloudflare's token list, runs a tidy pass, and forces a refresh that logs the access token lifetime and whether the refresh token rotated. It uses a grant of its own, so give it its own consent, never the refresh token of a mount in use:

```sh
export OPENBAO_ACC=1
export CLOUDFLARE_ACCOUNT_ID="<32-hex-account-id>"
export CLOUDFLARE_OAUTH_CLIENT_ID="<client-id>"
export CLOUDFLARE_OAUTH_CLIENT_SECRET="<client-secret>"
export CLOUDFLARE_OAUTH_REDIRECT_URI="<a redirect URI registered on the client>"
export CLOUDFLARE_OAUTH_TEST_BUCKET="<r2-bucket>"   # the role inside the scopes targets this bucket
# Optional:
# export CLOUDFLARE_OAUTH_SCOPES="account-api-tokens.write,workers-r2-bucket-item.write"
# export CLOUDFLARE_TEST_R2=1                      # also check the derived R2 S3 fields

# First run: logs a consent URL and a code verifier, then skips.
go test -count=1 -tags acceptance -run TestAcceptance_OAuth -v .
# Approve the consent, then within ten minutes pass the URL the browser was redirected to
# (the page there may show an error; only the URL matters):
CLOUDFLARE_OAUTH_CODE_VERIFIER="<from the log>" CLOUDFLARE_OAUTH_CALLBACK_URL="<redirected URL>" \
  go test -count=1 -tags acceptance -run TestAcceptance_OAuth -v .
# Later runs: the test logs the refresh token to use next whenever it changed.
CLOUDFLARE_OAUTH_REFRESH_TOKEN="<from the log>" go test -count=1 -tags acceptance -run TestAcceptance_OAuth -v .
```

The log holds the refresh token in clear text, so run this case on your own machine, not in a shared CI log.
