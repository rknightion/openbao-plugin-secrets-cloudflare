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
        secret openbao-plugin-secrets-cloudflare
    bao secrets enable -path=cloudflare openbao-plugin-secrets-cloudflare
    ```

A release binary reports its version and commit when you run it with `--version`, `-version` or `version`:

```sh
/openbao/plugins/openbao-plugin-secrets-cloudflare --version
```

If you register a plugin with a version, the version must match the one the binary reports. OpenBao rejects a mismatch with a `version mismatch` error. A binary built without release metadata, such as one from `just build`, reports no version.

## Check the mount

Read the `info` path. It needs no OpenBao token:

```sh
bao read cloudflare/info
```

The response carries `project_name`, `project_docs`, `build_version` and `build_revision`. See [Observability](observability.md) for what each holds.

## Several mounts

You can enable the engine at more than one path, in more than one namespace. OpenBao runs a single plugin process for all of them, because the plugin is served multiplexed. Metrics are therefore shared by every mount on a node. See [Observability](observability.md).

## Next steps

[Configure the mount](configuration.md) before you define roles. A mount with no configuration cannot mint tokens.
