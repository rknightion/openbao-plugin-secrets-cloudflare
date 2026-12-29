---
description: Install openbao-plugin-secrets-cloudflare from its OCI image or a release binary, register it in the OpenBao plugin catalogue and enable the secrets engine.
kind: guide
reader: operator
---

# Installation

This page covers getting the plugin onto an OpenBao server, registering it and enabling the secrets engine. Examples mount the engine at `cloudflare`. Use any path you like, and replace `cloudflare/` in later commands to match.

## Requirements

- OpenBao 2.7 or later. The plugin is built against the OpenBao SDK v2.7.1, and its integration suite runs against OpenBao 2.7.3. Earlier releases are untested.
- A `linux/amd64` or `linux/arm64` host. Releases publish no other platforms.
- A Cloudflare credential for the plugin: a parent API token, or an OAuth client. See [Configuration](configuration.md) and [OAuth mode](oauth-mode.md).

## Release artefacts

Each release publishes:

- A multi-architecture (`linux/amd64`, `linux/arm64`) scratch OCI image at `ghcr.io/rknightion/openbao-plugin-secrets-cloudflare`.
- Standalone binaries named `openbao-plugin-secrets-cloudflare_linux_amd64` and `openbao-plugin-secrets-cloudflare_linux_arm64`.
- A `checksums.txt` file with the SHA-256 of both binaries, `LICENCE.md` and `NOTICE`.

The release workflow also publishes build provenance attestations for the image and the binaries.

## Declarative OCI install

OpenBao 2.7 and later can download and register a plugin from its server configuration. Add the following to your OpenBao configuration file:

```hcl
plugin_directory     = "/openbao/plugins"
plugin_auto_download = true
plugin_auto_register = true

plugin "secret" "openbao-plugin-secrets-cloudflare" {
  image       = "ghcr.io/rknightion/openbao-plugin-secrets-cloudflare:<release-tag>@sha256:<image-digest>"
  version     = "<release-tag>"
  binary_name = "openbao-plugin-secrets-cloudflare"
  sha256sum   = "<binary sha256 from release checksums.txt>"
}
```

Replace `<release-tag>` with a release tag such as the one shown on the [releases page](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/releases). Pin the immutable image digest and `sha256sum` as well as `version` and `binary_name`. `sha256sum` is the checksum of the extracted binary for your operating system and architecture, taken from `checksums.txt`. The `plugin_directory` must be writable by the OpenBao process.

When OpenBao has started, enable the engine:

```sh
bao secrets enable -path=cloudflare openbao-plugin-secrets-cloudflare
```

## Manual binary install

1. Download the binary for your host and `checksums.txt` from the GitHub release.
2. Verify the checksum and install the binary into the OpenBao `plugin_directory`:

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
        -version="<release-tag>" \
        secret openbao-plugin-secrets-cloudflare
    bao secrets enable -path=cloudflare openbao-plugin-secrets-cloudflare
    ```

A release binary reports its version and commit when you run it with `--version`, `-version` or `version`:

```sh
/openbao/plugins/openbao-plugin-secrets-cloudflare --version
```

If you register a plugin with `-version`, the version must match the one the binary reports. OpenBao rejects a mismatch with a `version mismatch` error. A binary built without release metadata, such as one from `just build`, reports no version, so omit `-version` when registering a local development build.

## Check the mount

Read the `info` path. It needs no OpenBao token:

```sh
bao read cloudflare/info
```

The response carries `project_name`, `project_docs`, `build_version` and `build_revision`. See [Observability](observability.md) for what each holds.

## Several mounts

You can enable the engine at more than one path, in more than one namespace. OpenBao runs a single plugin process for all of them, because the plugin is served multiplexed. Metrics are therefore shared by every mount on a node. See [Observability](observability.md).

## Upgrade and rollback

### Versioned binary upgrade

Register each release under a version-specific binary name while leaving the existing binary in `plugin_directory`, so you can switch mounts cleanly and keep the earlier binary available for rollback:

1. Verify the new binary checksum and install it alongside the existing binary:

    ```sh
    sha256sum --ignore-missing -c checksums.txt
    install -m 0755 openbao-plugin-secrets-cloudflare_linux_amd64 \
        /openbao/plugins/openbao-plugin-secrets-cloudflare-<release-tag>
    ```

2. Register the versioned binary in the plugin catalogue:

    ```sh
    SHASUM=$(sha256sum /openbao/plugins/openbao-plugin-secrets-cloudflare-<release-tag> | cut -d ' ' -f1)
    bao plugin register \
        -sha256="$SHASUM" \
        -command="openbao-plugin-secrets-cloudflare-<release-tag>" \
        -version="<release-tag>" \
        secret openbao-plugin-secrets-cloudflare
    ```

3. Tune the mount to the new version and reload it:

    ```sh
    bao secrets tune -plugin-version="<release-tag>" cloudflare
    bao plugin reload -mounts=cloudflare/
    ```

4. Check `bao read cloudflare/info` and `bao secrets list -detailed` to confirm the running version.

### Declarative OCI upgrade

1. Update `image`, `version`, and `sha256sum` in the `plugin "secret" "openbao-plugin-secrets-cloudflare"` block of your OpenBao configuration.
2. Download the new release and register it in the plugin catalogue:
    - When `plugin_auto_download = true`, send `SIGHUP` to OpenBao to download the OCI plugin binary. If `plugin_auto_register = true`, `SIGHUP` also registers the new version in the plugin catalogue; if `plugin_auto_register = false`, register it manually as shown below.
    - When `plugin_auto_download = false`, run `bao plugin init -config=/path/to/openbao.hcl` to download the OCI plugin binary into `plugin_directory`. Because `bao plugin init` does not register the plugin in OpenBao's plugin catalogue, follow it with `SIGHUP` (when `plugin_auto_register = true`) to reload the configuration and register the new version automatically, or register it explicitly with `bao plugin register` (when `plugin_auto_register = false`):

        ```sh
        SHASUM=$(sha256sum /openbao/plugins/secret-openbao-plugin-secrets-cloudflare-<release-tag> | cut -d ' ' -f1)
        bao plugin register \
            -sha256="$SHASUM" \
            -command="secret-openbao-plugin-secrets-cloudflare-<release-tag>" \
            -version="<release-tag>" \
            secret openbao-plugin-secrets-cloudflare
        ```

3. Active mounts stay on their previous version until tuned and reloaded:

    ```sh
    bao secrets tune -plugin-version="<release-tag>" cloudflare
    bao plugin reload -mounts=cloudflare/
    ```

### Multi-node clusters

In a cluster, follow this order so no node drops the mount:

1. Put the new binary (or updated declarative configuration and downloaded plugin) on **every** node before running `bao secrets tune`. Any node lacking the tuned version loses the mount and answers `404` until the binary is present and reloaded on that node.
2. Reload every node in the cluster with `-scope=global`:

    ```sh
    bao plugin reload -mounts=cloudflare/ -scope=global
    ```

    Without `-scope=global`, only the node handling the request reloads and the remaining nodes stay on the previous binary.
3. Read `cloudflare/info` on each node directly, because `info` reports the build running on the node that answers the request.

### Rollback

Configuration, roles, OAuth grants, and active leases stay in OpenBao storage across version switches. When the previous binary remains in `plugin_directory` and registered under its release tag, tune the mount back and reload (adding `-scope=global` in a cluster):

```sh
bao secrets tune -plugin-version="<previous-release-tag>" cloudflare
bao plugin reload -mounts=cloudflare/
```

Verify the active version with `bao read cloudflare/info`.

!!! warning "Rolling back from `v0.1.7` to `v0.1.6` stops narrowing token scope per request"
    - A read of `creds/<role>` with `resources` succeeds with an ignored-parameter warning and still mints a token with the role's full resource scope.
    - A write to `creds/<role>` with `resources` fails with HTTP 400 (`unknown field: resources`).
    - `v0.1.6` does not honour `include_caller_in_token_name`. A successful write to `config` drops the stored setting, and a write that sets it explicitly fails with HTTP 400.

Before rolling back to `v0.1.6`, pause callers that depend on `resources` to narrow token scope and review automation that writes to `config`.

!!! warning "Rolling back to `v0.1.5` stops enforcing `allowed_permission_groups`"
    `v0.1.5` does not implement or enforce `allowed_permission_groups`. If a mount uses
    `allowed_permission_groups` in `v0.1.6` or later and you roll back to `v0.1.5`, token mints
    on `creds/<role>` stop enforcing that allow list (and any write to `config` while running
    `v0.1.5` drops the field from stored configuration). Review `role/*` permissions and OpenBao
    ACL policies before rolling back to `v0.1.5` if the mount relies on
    `allowed_permission_groups` as a permission boundary.

## Next steps

[Configure the mount](configuration.md) before you define roles. A mount with no configuration cannot mint tokens.
