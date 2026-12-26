---
description: Unauthenticated info and Prometheus metrics endpoints of the Cloudflare secrets engine, the metric families they expose and how to scrape them across OpenBao nodes.
kind: reference
reader: operator
---

# Observability

The plugin serves two paths that need no OpenBao token, `info` and `metrics`, so that health checks and Prometheus scrapers can reach them. This page covers both, the metrics they expose and the log lines the plugin writes.

## Plugin information

```sh
bao read cloudflare/info
```

Over HTTP the path is `GET /v1/<mount>/info`. The response holds:

| Key | Value |
| --- | --- |
| `project_name` | `openbao-plugin-secrets-cloudflare` |
| `project_docs` | `https://github.com/rknightion/openbao-plugin-secrets-cloudflare` |
| `build_version` | The release tag with its `v` prefix, or an empty string for a build without release metadata. |
| `build_revision` | The commit SHA, or an empty string for a build without release metadata. |

The `bao` command line prints an empty value as `n/a`. The API returns an empty string.

## Metrics

`GET /v1/<mount>/metrics` returns the Prometheus text exposition format with HTTP 200 and the content type `text/plain; version=0.0.4; charset=utf-8`. It holds the Go runtime collectors (`go_*`), the process collectors (`process_*`) and the plugin's own families below. The listed label combinations are present from the first scrape; counters start at zero and build info is `1`.

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `openbao_cloudflare_mint_total` | counter | `token_type`, `outcome` | Mint attempts. `outcome` is `success`, `rate_limited`, `quota_exhausted` or `error`. |
| `openbao_cloudflare_mint_duration_seconds` | summary | `token_type` | Duration of successful mints, with the 0.5, 0.9 and 0.99 quantiles. |
| `openbao_cloudflare_revoke_total` | counter | `token_type`, `outcome` | Revocations. `outcome` is `success`, `not_found`, `skipped_no_config`, `rate_limited` or `error`. |
| `openbao_cloudflare_rotate_root_total` | counter | `token_type`, `outcome` | Parent token rotations. `outcome` is `success`, `rate_limited` or `error`. |
| `openbao_cloudflare_tidy_runs_total` | counter | `outcome` | Finished tidy passes. `outcome` is `success`, `rate_limited` or `error`. |
| `openbao_cloudflare_tidy_deleted_total` | counter | `token_type` | Expired `obao-` tokens deleted, or found already gone, by tidy. |
| `openbao_cloudflare_oauth_refresh_total` | counter | `outcome` | OAuth access token refresh attempts. `outcome` is `success`, `invalid_grant`, `client_refused` or `unavailable`. |
| `openbao_cloudflare_build_info` | gauge | `version`, `revision`, `goversion` | Always `1`. It carries the build metadata as labels. |

`token_type` is `account` or `user`. A mint refused because the token safety budget is full counts as `quota_exhausted`. See [Credentials and leases](credentials.md#token-quota).

`openbao_cloudflare_oauth_refresh_total` counts each refresh attempt sent to the Cloudflare token endpoint: `invalid_grant` when Cloudflare reports an invalid grant, `client_refused` when Cloudflare refuses the OAuth client, `unavailable` when the token endpoint cannot be reached, answers with a server error or a rotated refresh token cannot be stored, and `success` when the refresh completes. Cached access tokens, missing grants, callers cancelled before a refresh starts and the first authorisation code exchange do not increment it. A refresh already started continues and is counted even if its caller cancels. See [OAuth mode](oauth-mode.md).

The metrics hold only these fixed labels. They never carry account IDs, role names, token IDs or error text.

### Scrape every node

The plugin is served multiplexed, so one plugin process holds one registry for all mounts and namespaces on a node. The counters add up across every mount on that node. In a high-availability cluster, scrape each OpenBao node directly. Scraping through a load balancer reaches one node at a time.

Because `info` and `metrics` need no token, anyone who can reach the OpenBao listener can read them. Where aggregate counts across mounts should not be public, restrict the two paths at a reverse proxy or the listener firewall. See [Security](security.md).

The third unauthenticated path, `config/oauth/callback`, is not an observability endpoint and returns no data.

## Logs

The plugin logs through OpenBao. It does not log token values, OAuth tokens or authorisation codes. These lines matter most:

| Level | Message starts with | Meaning |
| --- | --- | --- |
| Info | `minted cloudflare token` | A token was minted. The line has the role, `token_id` and `token_type`. |
| Info | `revoked cloudflare token` | A token was deleted at Cloudflare. |
| Info | `rotated parent cloudflare token` | A rotation finished. |
| Info | `tidy target finished` | A tidy target finished. |
| Warn | `tidy target finished with error` | A tidy target stopped early. The line has the scrubbed error. |
| Info | `refreshed the oauth access token` | An OAuth refresh worked. The line has `expires_in_seconds` and `refresh_token_rotated`. |
| Error | `the oauth grant is no longer valid` | Cloudflare no longer accepts the grant. See [OAuth mode](oauth-mode.md). |
| Error | `CRITICAL: an interrupted rotate-root left the stored parent credential invalid` | See [Configuration](configuration.md#recovering-from-an-interrupted-rotation). |

## Alerts to consider

- `openbao_cloudflare_mint_total{outcome="quota_exhausted"}` rising: the token safety budget is full. Revoke unneeded leases or run tidy.
- `openbao_cloudflare_mint_total{outcome="error"}` and `{outcome="rate_limited"}` rising: Cloudflare is refusing or throttling mints.
- `openbao_cloudflare_oauth_refresh_total{outcome=~"invalid_grant|client_refused"}` rising: OAuth refreshes are failing. Check the client configuration or complete consent again.
- `openbao_cloudflare_oauth_refresh_total{outcome="unavailable"}` rising: the plugin cannot reach the Cloudflare OAuth token endpoint or persist a rotated refresh token.
- `openbao_cloudflare_revoke_total{outcome="error"}` or `{outcome="skipped_no_config"}` rising: tokens are outliving their leases. They end at their `expires_on` backstop.
- `openbao_cloudflare_tidy_runs_total{outcome="error"}` rising: expired tokens may be filling the quota.
