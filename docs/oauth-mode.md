---
description: Replace the parent API token of the account context with a Cloudflare OAuth grant so minted tokens cannot exceed the scopes approved at consent.
kind: guide
reader: operator
---

# OAuth mode

This page explains how to give the `account` context an OAuth grant in place of a parent API token, and how the grant behaves afterwards.

A parent API token that can create tokens can create them with permissions it does not hold itself. See [Security](security.md). In OAuth mode the plugin instead creates tokens with a short-lived access token from an OAuth grant. Cloudflare [documents](https://developers.cloudflare.com/changelog/post/2026-10-01-account-api-token-provisioning/) that tokens created this way are limited to the scopes approved at consent. The `user` context is unchanged, and you can configure it next to OAuth mode.

OAuth mode changes the account context only. It adds one unauthenticated path, `config/oauth/callback`, and it adds a credential that only a person can restore. See [Security](security.md).

## Set up OAuth mode

1. Create an OAuth client in the Cloudflare dashboard (**Manage Account**, then **OAuth clients**) with:

    - response type `code`
    - grant types authorization code and refresh token
    - token endpoint authentication method `client_secret_post`
    - the redirect URI of this mount's callback, for example `https://openbao.example.com/v1/cloudflare/config/oauth/callback`
    - the scope that allows creating account API tokens, plus one scope for each permission the mount may hand out

    The scopes are the ceiling of every token the mount can mint.

    You can also create the client through the Cloudflare API with a token that holds `OAuth Clients Write`. `GET /client/v4/oauth/scopes` lists the scope IDs. The client secret is returned once, in the create response:

    ```sh
    curl -X POST "https://api.cloudflare.com/client/v4/accounts/<account-id>/oauth_clients" \
        -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
        -d '{
          "client_name": "OpenBao token broker",
          "grant_types": ["authorization_code", "refresh_token"],
          "response_types": ["code"],
          "token_endpoint_auth_method": "client_secret_post",
          "redirect_uris": ["https://openbao.example.com/v1/cloudflare/config/oauth/callback"],
          "scopes": ["account-api-tokens.write", "workers-r2-bucket-item.write"]
        }'
    ```

2. Write the client to the config, in place of `cloudflare_api_token`. A mount that already has a parent token must clear it in the same write with `cloudflare_api_token=""`:

    ```sh
    bao write cloudflare/config \
        cloudflare_account_id="<account-id>" \
        oauth_client_id="<client-id>" \
        oauth_client_secret="<client-secret>" \
        oauth_redirect_uri="https://openbao.example.com/v1/cloudflare/config/oauth/callback" \
        oauth_scopes="account-api-tokens.write,workers-r2-bucket-item.write"
    ```

3. Start the authorisation and approve it in a browser:

    ```sh
    bao write -f cloudflare/config/oauth/start
    ```

    The response carries `auth_url` and `expires_in`. Open `auth_url` in a browser within `expires_in` seconds (600). It works once.

!!! warning "Turn on the sensitive scope"
    The consent page lists `Account API Tokens Write` under **Sensitive scopes** with its switch turned off. Turn it on before you select **Authorize**. If you leave it off, the grant lacks the one scope the plugin needs to create tokens.

Treat `auth_url` as a secret until it is used. Whoever opens it first can complete or spoil the authorisation. After the consent page, Cloudflare redirects the browser to `config/oauth/callback`, which answers `Authorization complete. You can close this tab.` in plain text. `bao read cloudflare/config` then reports `oauth_authorized` as `true`.

The plugin starts the flow with PKCE (`S256`) and a random `state`. Only the latest `config/oauth/start` is pending, and a pending authorisation lives in memory only. If the plugin restarts between the two steps, start again.

## Fields

These fields are written to `config`, next to the ones on the [Configuration](configuration.md) page.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `oauth_client_id` | string | `""` | Client ID of the OAuth client. Setting it selects OAuth mode. It cannot be combined with `cloudflare_api_token`. Writing it empty turns OAuth mode off and clears the other `oauth_*` fields. |
| `oauth_client_secret` | string | `""` | Client secret. Required in OAuth mode. It reads back as `***redacted***`. |
| `oauth_redirect_uri` | string | `""` | The `https` URL of this mount's `config/oauth/callback`, without a fragment, exactly as registered on the OAuth client. Required in OAuth mode. |
| `oauth_scopes` | comma-separated list | `[]` | Scopes to request. Required in OAuth mode, with at least one scope. The plugin adds `offline_access` so that Cloudflare issues a refresh token. |
| `oauth_authorized` | bool, read only | `false` | Whether a grant is stored. `token_type=account` roles can mint only when it is `true`. |

OAuth mode also needs `cloudflare_account_id`. A write that sets any of `oauth_client_secret`, `oauth_redirect_uri` or `oauth_scopes` without `oauth_client_id` is rejected.

## How the grant behaves

- **Only your browser calls the callback.** Cloudflare redirects the browser. Its servers never connect to OpenBao. The redirect URI has to be reachable from where you approve the consent, not from the internet.
- **The callback is unauthenticated, and acts only on the right state.** It changes nothing and sends nothing until the single-use `state` of a pending authorisation matches. A request with a missing, expired or wrong `state` gets the plain-text reply `Authorization failed. Start again from config/oauth/start.` with HTTP 400.
- **The grant is the credential.** The refresh token is kept in seal-wrapped storage under `oauth/`. The access token is held in memory and refreshed when it is within two minutes of expiry. No path returns either token. Each successful refresh writes an info log line with the new access token's lifetime and whether Cloudflare rotated the refresh token. The log never holds the tokens.
- **A grant belongs to its account, client and scopes.** Changing `cloudflare_account_id`, `oauth_client_id` or `oauth_scopes`, turning OAuth mode off, or deleting the config discards the stored grant. The mount then needs a new consent. The plugin does not revoke the grant at Cloudflare. Revoke it in the dashboard.
- **A lost grant stops minting until a person consents again.** If Cloudflare reports the grant as invalid (`invalid_grant`), the plugin removes the stored refresh token and `oauth_authorized` turns `false`. `creds` then fails with an error that names `config/oauth/start`. Leases that end in the meantime are cleared without deleting their tokens. Those tokens end at their `expires_on` backstop, and a later tidy pass removes them.
- **A refused client is not a lost grant.** If the token endpoint refuses the client itself (a changed client secret, say), the plugin keeps the grant. Mints fail, and lease revocations fail and are retried until you fix the settings.
- **Token endpoint trouble is retried.** If the token endpoint cannot be reached or answers with a server error, the operation fails with `the oauth access token could not be obtained` and the grant is kept.
- **Rotation is not available.** `config/rotate-root` rejects `token_type=account` in OAuth mode. Replace the grant with `config/oauth/start`. See [Configuration](configuration.md#rotate-a-parent-token).
- **Tidy keeps the grant in use, and flags a missing one.** The hourly tidy pass needs an access token for its account targets, so it uses the grant and refreshes it when the cached access token would not last the pass. If no access token can be obtained (including on a mount that has never been authorised, or when a refresh fails), tidy records one failed `account` target and an hourly `error` outcome in `openbao_cloudflare_tidy_runs_total` without retrying until the next hour; any `user` target still runs. With `disable_periodic_tidy=true`, an idle mount does not touch the grant or record periodic tidy errors between mints, revocations and manual tidy passes. See [Token tidying](tidy.md).

For failures you may see while setting this up, see [Troubleshooting](troubleshooting.md#oauth-mode).
