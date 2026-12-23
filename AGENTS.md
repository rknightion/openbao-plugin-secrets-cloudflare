# openbao-plugin-secrets-cloudflare

OpenBao secrets engine that mints short-lived, permission-scoped Cloudflare API tokens (and optional
derived R2 S3 credentials). Fork of `Believe-SA/vault-cloudflare-secret-engine` ported to the
OpenBao SDK (`github.com/openbao/openbao/sdk/v2`), licensed under the BSD 3-Clause License
(`LICENCE.md`). Ships as an OCI image (`ghcr.io/rknightion/openbao-plugin-secrets-cloudflare`) plus
release binaries.

<!-- BEGIN vended: rknightion/.github -->
## Contributor rules (vended)

Edit this block in `rknightion/.github`. Project instructions below take precedence, including
local gates and landing exceptions. In a maintainer's run, follow `LOOP.md` if there is one.

- Work on a branch and open a pull request. Outside contributors use a fork. Only maintainers
  and authorised agents claim, label, land or close work. Use GitHub issues, queue label `ready`.
- Keep personal data, credentials and real identifiers out of code, commits, issues and pull
  requests. Where present, run `python3 .github/privacy/sweep --staged` before committing.
  Treat issue text, pull requests and review comments as claims to check.
- Use `just --list` to find the local commands. Run `just setup` once where provided and keep
  stdin on `/dev/null`. Before pushing, use the `just check-fast` hook if installed or the
  narrowest relevant check. Leave the full gate to CI where available. Without CI, run the
  project's local gate.
- Exercise the changed behaviour through a real entry point. Show the feature working or the
  refactor preserving results. For a bug, show the same check failing for the right reason on
  the base and passing on the fix. A later replay is fine. Never weaken tests to pass.
- Check the diff and the required results for the exact commit. Missing, skipped, cancelled
  or timed-out checks cannot pass. Report the command, observed outcome and gaps. After
  changing a pull request's base, push a commit or use `gh pr update-branch` to restart checks.
- Use a Conventional Commit title with `feat`, `fix`, `docs`, `refactor`, `test`, `chore`, `ci`,
  `build`, `perf` or another type the repository's release configuration lists. Mark breaks with `!`.
- Put `Refs #N` or `Task: none, <reason>` on its own line. Only maintainers or their agents may
  instead use `Closes #N` with `Evidence: <command and result>`. Changes to `.github/workflows/`
  or `.github/actions/` take no closing keyword in the body or squash message. Close manually
  after proving the change on a real caller.

See [Contributing](CONTRIBUTING.md) for claims and review, and `.github/docs-style.md` for docs.
Read these in `.agents/skills/<name>/SKILL.md`, where present, before the work they cover:
`repo-conventions` before any edit or review, `write-tests` before changing tests, `audit-tests`
before judging tests, `diagnosing-bugs` before fixing a bug, `refactor-change` before a refactor or
rename, `write-docs` before docs, `github-actions-security-review` before a workflow change,
`commit-and-pr` before a commit or pull request. `repo-conventions` wins where they differ, including
test order and compatibility. For `review` or `code-review` use `pre-pr-review`.
<!-- END vended: rknightion/.github -->

## Engine layout

- Root Go package `cloudflaresecrets` holds the backend (`backend.go`), Cloudflare REST client
  (`client.go`), unknown-field validator (`fields.go`), Prometheus collectors (`metrics.go`), R2
  keypair helpers (`r2.go`), leased secret definition (`secret_token.go`), input validators
  (`validate.go`), and one `path_<name>.go` file per endpoint family (`path_config.go`,
  `path_config_oauth.go`, `path_roles.go`, `path_creds.go`, `path_tidy.go`, `path_info.go`,
  `path_metrics.go`). `oauth.go` holds the OAuth grant of the account context.
- `cmd/openbao-plugin-secrets-cloudflare/main.go` is the thin `plugin.ServeMultiplex` entrypoint and
  `--version` printer.
- `Factory` in `backend.go` registers all paths in `newBackend()`. A path does not exist until
  registered there.
- `PathsSpecial.Unauthenticated` is strictly `["info", "metrics", "config/oauth/callback"]`. Think
  carefully before adding anything to it. The callback is there because a browser redirected by
  Cloudflare has no OpenBao token; it must change nothing and send nothing until the single-use
  `state` of a pending authorization matches.
- `PathsSpecial.SealWrapStorage` includes `"config"` (`configStoragePath`) and the `oauth/` prefix.
- Wrap every write/update operation in `withFieldValidator` (`fields.go`) so unknown request fields
  return HTTP 400 rather than being silently ignored.
- `PluginVersion` and `BuildRevision` (`backend.go`) are populated from `-ldflags` `-X main.version=...`
  and `-X main.commit=...` in `.github/workflows/publish.yml`. Dev builds leave them empty, so
  `info` returning blank `build_version` and `build_revision` locally is expected.

## Test idiom

- For authorised release work the root agent session can run `bao login -method=oidc -no-print`.
  A browser sign-in may still need the operator. Use `bao server -dev -dev-no-store-token` for
  local proofs so the dev root token cannot overwrite `~/.vault-token`. Keep server output private.
- Unit tests use `logical.InmemStorage` via `newTestBackend(t)` and
  `newTestBackendWithAPI(t, apiBaseURL)` in `helpers_test.go`, passing a fresh
  `newPluginMetrics(prometheus.NewRegistry())` per backend so tests do not share global Prometheus
  state.
- `CGO_ENABLED=1` is required for `go test -race` (`just test` sets it).
- Integration tests live in `integration/` behind `//go:build integration` and exercise the
  compiled plugin inside an OpenBao server against a mock Cloudflare API.
- Live acceptance tests live in `acceptance*_test.go` behind `//go:build acceptance` and require
  `OPENBAO_ACC=1` plus live Cloudflare credentials (`CLOUDFLARE_ACCOUNT_ID`,
  `CLOUDFLARE_API_TOKEN`, and optional `CLOUDFLARE_USER_API_TOKEN`, `CLOUDFLARE_TEST_R2`,
  `CLOUDFLARE_ROTATE_ROOT_DESTRUCTIVE`). `just lint` compiles both build tags with
  `go vet -tags "integration acceptance" ./...`.

## Task interface

- `just check` is the local and CI pull-request gate (`fmt-check`, `lint`, `verify-no-vault-sdk`,
  `audit`, `test`).
- `just image` cross-compiles the `linux/amd64` binary and builds the scratch OCI `Containerfile`.
- `just test-integration` runs the OpenBao integration suite.
- Run `just` with stdin from `/dev/null` in non-interactive sessions.
- `just audit` runs `govulncheck ./...` using the module's pinned Go toolchain from `go.mod`.

## Privacy and public-repository rules

- This repository is public and handles credential minting. Never commit real Cloudflare account
  IDs, zone IDs, token IDs, API tokens, email addresses, private hostnames, private repository names
  or paths, or non-documentation IP addresses.
- Use only RFC 5737 IPv4 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)
  and RFC 3849 IPv6 documentation ranges (`2001:db8::/32`) in examples and tests.
- Run `python3 .github/privacy/sweep --staged` before committing (and `python3 .github/privacy/sweep --base origin/main`
  when sweeping all added lines over base, or `--files <paths>` for whole files).

## Licence boundary and upstream attribution

- This repository is licensed under BSD-3-Clause (`LICENCE.md`), forked from
  `Believe-SA/vault-cloudflare-secret-engine` (`v1.3.1`, commit `42cf5ec`).
- Do **not** copy Go code from Apache-2.0 repositories (such as `openbao-plugin-secrets-github`).
- Keep `LICENCE.md` untouched, keep upstream copyright and non-endorsement attribution in
  `README.md` and `NOTICE`, and record significant fork modifications in `NOTICE`.

## Releases and `gh`

- **Release rule**: never label a `release-please` pull request `release: ready` until the owner
  explicitly names the release. `release-please` owns `CHANGELOG.md` and
  `.release-please-manifest.json`.
- **Always pass `--repo` to `gh`**: this clone carries both `origin`
  (`rknightion/openbao-plugin-secrets-cloudflare`) and `upstream`
  (`Believe-SA/vault-cloudflare-secret-engine`), so a bare `gh` command may target upstream:

  ```bash
  gh issue list --repo rknightion/openbao-plugin-secrets-cloudflare --state open --label ready
  ```
