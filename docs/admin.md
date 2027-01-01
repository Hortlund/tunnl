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

1. Confirm the relay hostname, public UDP port and local app port. The panel suggests the public QUIC endpoint configured on the relay. It defaults to `relay.<base-domain>` on the public HTTPS port. You can edit the suggestion before copying the command.
2. Select **Copy command** and run it on the client. This saves the relay and app port as defaults. The copied command contains no token.
3. Use an existing client token or enter a device label and select **Create token**. Paste the secret at the CLI prompt. Save it securely before closing the dialog.
4. Start the app. Run [`tunnl doctor --domain=`](client.md#check-a-connection), then `tunnl http --domain=` to share a public temporary link even if a named domain was previously saved. Open the URL to confirm it works and check **Tunnels** for the active session. Disconnect to expire the link.

## Diagnose and manage access

See [Access controls](management.md) for roles, quotas, visitor protection, audit export and account deletion.

Open **Tunnels → Requests** or run `tunnld admin requests my-demo`. The current connection shows its latest 50 completed requests from a global ring of 2,048. Restarts clear the ring. Results include completion time, method, status, duration, outbound body bytes and outcome. WebSockets appear after closing. Only the masked path shape and a fixed media category are shown. Raw paths, queries, bodies, headers and credentials are excluded.

- `upstream` means the app returned a response, including a possible HTTP 502.
- `client` means the client could not get a response from its local app.
- `relay` means the relay rejected the request or the stream failed.
- `canceled` indicates a visitor disconnect or a timed-out write to the visitor. If the visitor left before the relay attempted a response, the dashboard and CLI show a dash and JSON omits `status`. Otherwise the recorded status is the one the relay attempted to send. For example, a failed WebSocket handshake can show `101` with `canceled` if the visitor disconnected, or `relay` if the tunnel closed during the write.
- `denied` indicates a failed visitor check.
- `limited` indicates a request, concurrency or usage limit. A stream interrupted during metering can show `interrupted`. Older clients without response metadata show `unknown`.

In **Access**, review affected active tunnels and names before rotating or revoking a managed token. Rotation preserves the ID and transfers reservations atomically. Save the replacement immediately. Revocation keeps reservations offline until an operator releases them. Bootstrap tokens stay in configuration and have no managed ID. If rotation reports a duplicate bootstrap credential, remove the managed secret from the relay's bootstrap configuration, restart the relay and retry rotation.

The token list and impact preview include a credential revision. If another operator rotates the selected token before the preview opens, the panel refreshes the list and asks you to review it again. If the revision changes after the preview opens, the relay rejects the action with HTTP 409. A missing or already revoked token returns HTTP 404 for preview, rotation and revocation. The panel refreshes the list in either case.

For a scripted review, pass the returned value as `--revision REVISION` to the CLI. Omitting the flag makes the CLI fetch the current revision immediately before the operation. An explicitly blank revision stops the command before it contacts the relay. Before revoking a token, the CLI always checks the impact preview against any supplied revision. It stops if the revision changed or an older relay lacks preview support. Direct API callers must include the preview's `revision` query parameter on both operations.

For [portal accounts](hosting.md), match the account ID under Requests with the account list. Suspending an account disconnects its tunnels. **Access history** shows the newest 100 of up to 10,000 persisted events across account logins, credential changes, releases and suspensions. Limit access to the panel and backups.

## Prometheus

The authenticated admin listener serves `GET /metrics` in Prometheus text format. Missing or invalid credentials return HTTP 401. Repeated failures can trigger HTTP 429. It includes active tunnels, connections, requests, relay failures, rate or concurrency rejections, response bytes and failed billing refreshes. Counters reset on restart. There are no tenant labels. Restrict scraping to a trusted collector because the admin bearer credential grants full control.

If your build integrates a billing provider, alert on rising `tunnl_billing_refresh_failures_total` and check provider credentials and delivery logs. The counter includes failures during scheduled checks, webhook processing and customer requests through **Check status**.

## Admin CLI

Use the server CLI to run the same operations available in the panel.

```bash
export TUNNL_ADMIN_URL=http://127.0.0.1:9090

tunnld admin status
tunnld admin metrics
tunnld admin --json metrics
tunnld admin tokens list
tunnld admin tokens create --label andy-laptop
tunnld admin tokens impact --id TOKEN_ID
tunnld admin tokens rotate --id TOKEN_ID --revision REVISION
tunnld admin tokens revoke --id TOKEN_ID --revision REVISION
tunnld admin requests my-demo
tunnld admin accounts list
tunnld admin accounts suspend ACCOUNT_ID
tunnld admin accounts resume ACCOUNT_ID
tunnld admin audit
tunnld admin reservations list --prefix demo
tunnld admin reservations release --revision REVISION demo
tunnld admin dns show
tunnld admin dns set --provider manual
```

Generated client secrets are displayed once and stored only as hashes. Revoking one immediately closes its active tunnels. Both admin tools can find reservations by prefix and release an offline name so another client can claim it. Manage bootstrap credentials supplied through `TUNNL_AUTH_TOKENS` in the server configuration.

Use the revision from `reservations list` to release the specific reservation you reviewed. Without `--revision`, the CLI looks up the current claim immediately before release. The dashboard uses the revision shown in its loaded data. Reconnecting keeps that revision. Releasing and reclaiming a name creates a new one, even for the same owner. Direct API callers must include `?revision=REVISION` on `DELETE /api/v1/reservations/{domain}`. A missing or stale revision returns HTTP 409. Refresh the list and review the current claim before retrying.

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

The preview shows a proxied wildcard, a DNS-only record for the configured QUIC host and, when accounts are enabled, a DNS-only record for `www.<base-domain>`. If the QUIC host is outside the selected zone, the preview marks it for manual setup. Create that record with its own DNS provider.

Reconciliation rechecks every in-zone name for conflicts before writing. Changes to the hostnames, settings or Cloudflare records require a fresh preview. Only records marked as managed by tunnl can be updated. The Cloudflare token stays in the server configuration.
