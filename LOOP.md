# Loop: openbao-plugin-secrets-cloudflare
tier: guarded
gate: just check
ci-required: ci-success
ci-budget: 8m
grafana-stack: none
tracker: github
landing: pr
guarded-paths: backend.go, client.go, fields.go, oauth.go, path_config.go, path_config_oauth.go, path_creds.go, path_permission_groups.go, path_roles.go, path_tidy.go, r2.go, secret_token.go, validate.go, Containerfile, .github/privacy/**, .github/workflows/arm-automerge.yml, .github/workflows/auto-rc.yml, .github/workflows/ghcr-cleanup.yml, .github/workflows/publish.yml, .github/workflows/release-please.yml, LOOP.md

Public repository and credential broker: never include real Cloudflare account IDs, zone IDs, token
IDs, API tokens, email addresses, private hostnames, or non-RFC-5737/3849 IP addresses in any
issue, pull request, or document. Run `just` with stdin from `/dev/null`.

## Focused red proof

Dispatch the pushed comparator and fix SHAs in parallel with the same selector. Check that the
selected test fails as expected on the comparator and passes on the fix. Required PR checks still apply.

```sh
gh workflow run red-proof.yml --repo rknightion/openbao-plugin-secrets-cloudflare -f ref="$sha" -f package=./cmd/openbao-plugin-secrets-cloudflare -f run_pattern='^TestBuildMetadataAndVersion$'
```

## Queue

- The queue is open issues labelled `ready`. List it with:
  `gh issue list --repo rknightion/openbao-plugin-secrets-cloudflare --state open --label ready`
- Keep exactly one status label on each open issue (`needs-triage`, `ready`, `queued`,
  `in-progress`, `blocked`, `blocked-upstream`, `needs-owner`), except Renovate's dependency
  dashboard.
- Never queue `needs-owner`, `needs-triage`, or Renovate's dependency dashboard.

## Credentials

- Live Cloudflare acceptance tests (`-tags acceptance` with `OPENBAO_ACC=1`) are **root-only**.
- Implementation lanes never hold live Cloudflare credentials and never run `-tags acceptance`;
  lanes only compile acceptance and integration files via `just lint`
  (`go vet -tags "integration acceptance" ./...`).

## Traps

- **Release rule**: never label a `release-please` pull request `release: ready` without explicit
  owner approval.
- **`NOTICE` coordination**: keep upstream copyright and BSD-3-Clause attribution intact in `NOTICE`
  and coordinate modification-list updates across lanes rather than rewriting unrelated entries.
- **`path_creds.go` landing order**: multiple features touch `path_creds.go` (standby forwarding,
  field validation, `obao-` token naming, Prometheus metrics); land or rebase changes touching it
  sequentially to avoid subtle merge regressions.
- **`CGO_ENABLED=1` for `-race`**: `go test -race` fails without CGO; use `just test` or set
  `CGO_ENABLED=1`.
- **BSD-3-Clause licence boundary**: never copy Go code from Apache-2.0 repositories (such as
  `openbao-plugin-secrets-github`); leave `LICENCE.md` untouched.
- **`gh` `--repo` flag**: with an `upstream` remote pointing to
  `Believe-SA/vault-cloudflare-secret-engine`, always pass
  `--repo rknightion/openbao-plugin-secrets-cloudflare` to `gh` commands.
- **`-ldflags -X` silent misses**: `go build -ldflags -X` silently ignores unresolved symbol paths;
  verify `info` reports non-empty `build_version` and `build_revision` on a real release artifact.
- **Hash-pinned releases**: never re-run `publish.yml` for an already-released version; cut a new
  release version instead.

## Mutexes

- Single owner (root-only): `go.mod` and `go.sum`, `.github/workflows/ci.yml`, `AGENTS.md` (and
  `CLAUDE.md` as a one-line `@AGENTS.md` import).
- Owned by `release-please`: `CHANGELOG.md` and `.release-please-manifest.json` (no lane edits them).
- One lane per `path_<name>.go` + its `_test.go`; `backend.go` `Paths` wiring is single-owner when
  registering new paths.
