---
description: How the plugin deletes expired obao- tokens from Cloudflare, the periodic and manual tidy passes, which tokens are eligible, and how to read tidy status.
kind: explanation
reader: operator
---

# Token tidying

Expired Cloudflare tokens stay in the token list, and count towards the quota of 500 tokens per account and 50 per user, until something deletes them. This page covers the tidy pass that deletes the ones this plugin minted, and the `tidy` and `tidy/status` paths.

A token can outlive its lease if OpenBao shuts down badly, or if the configuration is deleted before the mount is disabled. The token's `expires_on` then passes at Cloudflare, but the token stays listed until a tidy pass removes it.

## Which tokens a pass deletes

A pass lists the tokens in each target, expired ones included, and deletes a token only when all of these hold:

1. It has a non-empty `id`.
2. Its `name` starts with `obao-`.
3. It has an `expires_on` that is set and is earlier than the moment the pass started.

A token with no `expires_on`, or with any other name prefix, is never deleted. The pass does not use the `status` field that Cloudflare reports.

The pass lists every page for a target before deleting any of its tokens. If listing fails or reaches 1000 pages without finding the end, it deletes none for that target and records an error.

The targets, in order, are:

1. The config account, when it has an account ID and a usable account credential.
2. Each other distinct `account_id` set on an `account` role, in sorted order.
3. The `user` context, when `cloudflare_user_api_token` is set.

In [OAuth mode](oauth-mode.md) the account targets use the grant. When no access token can be obtained (an unauthorised mount, a lost grant, or a failing token endpoint), the pass records one failed `account` target with a scrubbed error, makes no Cloudflare API call for the account context, and still runs the `user` target if configured. That pass counts as the hourly attempt and increments `openbao_cloudflare_tidy_runs_total` with `outcome="error"` (unless the `user` target was rate limited). An OAuth mount that has never been authorised therefore counts an error each hour until you authorise it or set `disable_periodic_tidy=true`.

!!! note "Mounts that share an account"
    A parent token lists every token in its account. If several mounts manage the same Cloudflare account, a pass on one mount can delete expired `obao-` tokens that another mount minted. See [Security](security.md#4-tidy-safety-and-cross-mount-cleanup).

## Periodic tidy

OpenBao calls the plugin about once a minute on the active node. The plugin starts a pass at most once an hour. The hour counts from when the plugin loaded, or when the last pass started, so the first pass comes an hour after the plugin starts. A pass stops after 10 minutes.

To turn the schedule off, set `disable_periodic_tidy=true` on the config:

```sh
bao write cloudflare/config disable_periodic_tidy=true
```

Keep periodic tidy on unless you have another way to delete expired tokens. Writes to `tidy` still run when it is off.

## Run a pass now

```sh
bao write -f cloudflare/tidy
```

The pass runs in the background. The request returns HTTP 202 with `{"started": true}`. If a pass is already running, it fails with HTTP 409 and `a tidy pass is already running`. Without a configuration it fails with `cloudflare backend not configured; write to the config endpoint first`.

## Read the status

```sh
bao read cloudflare/tidy/status
```

```json
{
  "running": false,
  "last_pass": {
    "started_at": "2026-12-06T15:00:00Z",
    "finished_at": "2026-12-06T15:00:01Z",
    "targets": [
      {
        "token_type": "account",
        "listed": 12,
        "matched": 3,
        "deleted": 3,
        "already_gone": 0,
        "total_count": 12,
        "error": ""
      }
    ]
  }
}
```

| Key | Meaning |
| --- | --- |
| `running` | Whether a pass is running now. |
| `last_pass` | The most recent finished pass, or `null` until the first one finishes. It lives in memory, so a restart clears it. |
| `listed` | Tokens listed for the target. |
| `matched` | Tokens that met the three rules above. |
| `deleted` | Matched tokens Cloudflare deleted. |
| `already_gone` | Matched tokens Cloudflare no longer had (HTTP 404). |
| `total_count` | Cloudflare's most recent positive token count for the target, or `listed` if none was returned. |
| `error` | Empty on success, otherwise the reason the target stopped. |

Targets carry `token_type` and no account ID. Error text has request URLs, account IDs and parent tokens removed.

A pass records one outcome in `openbao_cloudflare_tidy_runs_total`: `success`, `rate_limited` if any target hit a rate limit, or `error`. Tidy does not retry a rate-limited request. `openbao_cloudflare_tidy_deleted_total` counts tokens deleted or found already gone. See [Observability](observability.md).
