# Administer a tunnl relay

The optional admin panel and CLI let you manage client tokens, reserved names, DNS, and relay status. For server installation and TLS setup, see the deployment guide. [Deploy and operate tunnl](production.md)

## Enable admin access

Set `TUNNL_ADMIN_PUBLIC=true` and a dedicated `TUNNL_ADMIN_TOKEN` to open the embedded panel at `https://admin.<base-domain>`. The existing wildcard DNS record and certificate cover the admin hostname.

You can also configure a private listener for local or SSH-forwarded access.

```bash
export TUNNL_ADMIN_TOKEN="$(tunnld generate-admin-token)"
tunnld --admin-addr 127.0.0.1:9090
```

Open `http://127.0.0.1:9090` and sign in with the admin token. The panel shows 30 minutes of live graphs for requests, failures, bandwidth, tunnels, and process CPU. It also shows Go runtime and storage usage, SQLite metrics, and certificate expiry and renewal status. From the panel you can manage reserved names, client tokens, and DNS settings, and view active connections. Telemetry resets when the server restarts.

On **Overview** or **Tunnels**, use the copy button beside a connected tunnel to get the same public HTTPS URL the client received, including any custom port. If clipboard access is unavailable, select and copy the displayed URL. The URL is also available as `tunnels[].url` in `tunnld admin --json status`.

Proxy failures count errors opening a stream to an active tunnel or receiving its response. Unknown or offline tunnel requests and unsupported upgrades are ordinary relay responses. A visitor canceling an in-flight request ends the request without adding a proxy failure.

Use Docker Engine 28.0 or later for loopback-only admin access through Docker Compose. Enable the listener inside the container as follows. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/#publishing-ports)

```bash
export TUNNL_ADMIN_ADDR=:9090
export TUNNL_ADMIN_ALLOW_REMOTE=true
export TUNNL_ADMIN_TOKEN="$(docker compose run --rm --no-deps tunnld generate-admin-token)"
docker compose up -d
```

## Connect a client

In the v0.3.0 panel, choose **Set up a client** on an empty overview, or open **Access** at any time.

Run `tunnl --version` on the client first. Diagnostics require v0.3.0 or newer. On v0.1.0, unknown commands can start the saved tunnel and expose your app. [Reinstall the client](releases.md#upgrading-from-v010) before continuing on that version.

1. Confirm the relay hostname, public UDP port and local app port. The panel suggests `relay.<base-domain>` and the public HTTPS port because Compose publishes QUIC on the same number. Edit the address if your UDP mapping differs.
2. Select **Copy command** and run it on the client. This saves the relay and app port as defaults. The copied command contains no token.
3. Use an existing client token or enter a device label and select **Create token**. Paste the secret at the CLI prompt. Save it securely before closing the dialog.
4. Start the app. Run [`tunnl doctor --domain=`](client.md#check-a-connection), then `tunnl http --domain=` to share a public temporary link even if a named domain was previously saved. Open the URL to confirm it works and check **Tunnels** for the active session. Disconnect to expire the link.

## Admin CLI

Use the server CLI to run the same operations available in the panel.

```bash
export TUNNL_ADMIN_URL=http://127.0.0.1:9090

tunnld admin status
tunnld admin metrics
tunnld admin --json metrics
tunnld admin tokens list
tunnld admin tokens create --label andy-laptop
tunnld admin tokens revoke --id TOKEN_ID
tunnld admin reservations list --prefix demo
tunnld admin reservations release demo
tunnld admin dns show
tunnld admin dns set --provider manual
```

Generated client secrets are displayed once and stored only as hashes. Revoking one immediately closes its active tunnels. Both admin tools can find reservations by prefix and release an offline name so another client can claim it. Manage bootstrap credentials supplied through `TUNNL_AUTH_TOKENS` in the server configuration.

The admin listener rejects non-loopback binds by default. For remote operation, put it behind an SSH tunnel or a TLS-authenticated reverse proxy. Send admin credentials through HTTPS or an SSH tunnel when connecting remotely. `--admin-allow-remote` is available for explicitly protected networks and container port mappings.

## Sign-in and API rate limits

Failed sign-ins and rejected admin API bearer tokens share a limit per source IPv4 address or IPv6 `/64`. The fifth failure triggers a two-second cooldown. Each subsequent failure after a cooldown doubles the wait, up to 60 seconds. Token attempts during cooldown receive HTTP `429` with `Retry-After`. A successful token check or 15 minutes without a new counted failure clears the history. Active browser sessions continue working during cooldown. The server keeps up to 4,096 failure histories in memory, evicts the least recent at capacity, and clears them on restart.

The limit uses the connecting peer address by default. To separate clients behind a reverse proxy, set `TUNNL_ADMIN_TRUSTED_PROXIES` to a comma-separated list of proxy IP addresses or CIDRs. Each listed proxy must overwrite `X-Forwarded-For` with the verified client address or append its actual connecting peer to the end of the chain. For requests from a listed proxy, the server walks the chain from the right and uses the first address outside the list. Direct requests ignore forwarding headers.

## Cloudflare DNS reconciliation

Manual wildcard DNS remains the default and has no provider API dependency. To let tunnl manage the baseline Cloudflare records, give the server a scoped API token with **Zone Read** and **DNS Write** access, then save and reconcile the provider configuration.

```bash
export TUNNL_CLOUDFLARE_API_TOKEN='scoped-cloudflare-token'

tunnld admin dns set \
  --provider cloudflare \
  --zone example.com \
  --target 203.0.113.10
tunnld admin dns plan
tunnld admin dns reconcile --revision REVISION_FROM_PLAN
```

The preview shows the desired wildcard and DNS-only relay records and detects conflicts before applying changes. Reconciliation checks both names again and requires a fresh preview if the settings or Cloudflare records change. It only updates records marked as managed by tunnl. The Cloudflare token stays in the server configuration.
