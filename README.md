# tunnl

Fast, reliable, self-hosted tunnels for exposing local HTTP services to the internet.

`tunnl` is the client your users install. `tunnld` is the server daemon you host. They are separate binaries built from one Go codebase and communicate over encrypted, multiplexed QUIC streams.

> [!IMPORTANT]
> This repository is an early working foundation. HTTP forwarding is implemented. Raw TCP forwarding and a WebSocket fallback transport are on the roadmap and are not yet available.

## Why tunnl

- Stable custom subdomains remain reserved across disconnects and server restarts.
- Random subdomains combine a playful name with a unique session suffix and expire on disconnect.
- Independent QUIC streams prevent one slow request from blocking other requests.
- Automatic reconnect uses exponential backoff and jitter.
- HTTP bodies and responses are streamed with backpressure.
- SQLite keeps deployment to one server container and one persistent volume.
- One server supports multiple clients with separate authentication tokens.
- The base domain, listeners, certificates, and public port are configurable.

## Install and use the client

On macOS or Linux, install the client into `/usr/local/bin` and save your relay and local port. The installer prompts for a client token.

```bash
curl -fsSL https://raw.githubusercontent.com/Hortlund/tunnl/main/scripts/install.sh |
  sh -s -- client --server relay.tunnl.at:443 --port 3001
```

Pass `--version vX.Y.Z-rc.N` to install a published release candidate that includes `tunnl configure`. On Windows, extract the client ZIP from [GitHub Releases](https://github.com/Hortlund/tunnl/releases) into a directory on your PATH and run `tunnl configure --server relay.tunnl.at:443 --port 3001`.

```bash
# Use the saved target and get a random subdomain.
tunnl

# Suggest names without connecting or reserving them.
tunnl names --count 10

# Reserve and use geph.tunnl.at.
tunnl --domain geph

# Forward to another host or service on the client's network.
tunnl --to http://192.168.1.50:8080 --domain dashboard

# Override the Host header received by the local service.
tunnl --domain app --host-header localhost:3001
```

Run `tunnl configure` again to update your defaults. The client stores settings and the token in `tunnl/config.json` under your OS user configuration directory. Flags override saved settings for a run. If you connect to another relay using `--server` or `TUNNL_SERVER`, supply its token with `--token` or `TUNNL_TOKEN`. To switch your saved relay, run `tunnl configure --server HOST:PORT` and enter the token for that relay.

### Save tunnels for a project

Save one or more tunnels in a named profile. Each entry has its own local port or URL and optional subdomain. Profiles reuse your configured relay and client token.

```bash
tunnl profile set checkout web --port 3001 --domain checkout-web
tunnl profile set checkout api --port 8080 --domain checkout-api
tunnl profile set branch-test web --port 3002 --domain branch-test
tunnl profile list
tunnl profile show checkout
tunnl profile run checkout
```

To start just the API, run `tunnl profile run checkout api`. Press `Ctrl+C` to stop the tunnels started by that command. Use distinct subdomains for tunnels you run at the same time. Omit `--domain` to get an automatic URL, or use `--to` with a URL in place of `--port`.

Run `profile set` again with the same profile and tunnel names to replace that entry. Run `tunnl profile remove checkout api` to delete one entry, or `tunnl profile remove checkout` to delete the whole profile. Removing a profile only deletes the saved client settings. An admin can release its server reservations once the tunnels are offline.

A name selected with `--domain` stays reserved for your token until an admin releases it. Automatic URLs such as `tmp-diabolic-ramen-7ac84e51bc0f36d920a7a61e` belong to a single session. They use a separate namespace and cannot be claimed with `--domain`. Offline names return the same HTTP 404 as unassigned names.

On older relays, the client remembers the assigned name and reuses it on reconnect to avoid accumulating reservations. Use `--no-state` to skip this legacy behavior.

The relay sets `X-Robots-Tag: noindex, nofollow` on public responses. Search engines that honor it need to be able to read the response, so a `robots.txt` rule that blocks crawling can hide the directive. Use application authentication to restrict who can open a tunnel URL.

## Run locally

Build both programs:

```bash
make build
```

Start a local service on port 3001, then start the server with a development certificate:

```bash
TUNNL_AUTH_TOKENS=local-development-token \
  ./bin/tunnld \
  --base-domain tunnl.test \
  --database .data/tunnl.db \
  --http-addr 127.0.0.1:18080 \
  --https-addr 127.0.0.1:18443 \
  --quic-addr 127.0.0.1:18443 \
  --public-port 18443
```

Connect the client. `--insecure` is required only because the development certificate is self-signed:

```bash
TUNNL_TOKEN=local-development-token \
  ./bin/tunnl \
  --server localhost:18443 \
  --insecure \
  --port 3001 \
  --domain demo
```

Send a request through the plain HTTP ingress:

```bash
curl -H 'Host: demo.tunnl.test' http://127.0.0.1:18080
```

TCP and UDP can share the same numeric port, so production maps both HTTPS/TCP and QUIC/UDP to port 443.

## Production deployment

Deploy `tunnld` with Docker Compose on a single host. The Compose service stores SQLite and ACME state in a persistent volume and requires a configured TLS source by default. GitHub Releases provide both client and server binaries for Linux, macOS, and Windows on AMD64 and ARM64. Server images for Linux AMD64 and ARM64 are published to `ghcr.io/hortlund/tunnl-server`.

For a fresh Linux server using Cloudflare DNS, run the guided installer as root. It installs Docker on Debian 12 or 13 when needed and stores the pinned deployment, generated tokens, and certificate settings in `/opt/tunnl`.

```bash
curl -fsSL https://raw.githubusercontent.com/Hortlund/tunnl/main/scripts/install.sh |
  sh -s -- server
```

Follow the [production runbook](docs/production.md) for DNS, certificates, first boot, smoke testing, updates, rollback, and volume backups.

## Optional admin panel

Set `TUNNL_ADMIN_PUBLIC=true` and a dedicated `TUNNL_ADMIN_TOKEN` to open the embedded panel at `https://admin.<base-domain>`. The existing wildcard DNS record and certificate cover the admin hostname.

You can also configure a private listener for local or SSH-forwarded access.

```bash
export TUNNL_ADMIN_TOKEN="$(tunnld generate-admin-token)"
tunnld --admin-addr 127.0.0.1:9090 --admin-token "$TUNNL_ADMIN_TOKEN"
```

Open `http://127.0.0.1:9090` and sign in with the admin token. The panel shows 30 minutes of live request, failure, bandwidth, tunnel, and process CPU graphs; Go runtime, storage, and SQLite usage; certificate expiry and renewal state; active connections; durable reservations; managed client tokens; and DNS settings. Telemetry is held in a bounded in-memory buffer and resets when the server restarts.

Every panel operation is also available through the server CLI:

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

The admin listener rejects non-loopback binds by default. For remote operation, put it behind an SSH tunnel or a TLS-authenticated reverse proxy. Do not send the admin token over unencrypted public HTTP. `--admin-allow-remote` is available for explicitly protected networks and container port mappings.

Failed sign-ins and rejected admin API bearer tokens share a limit per source IPv4 address or IPv6 `/64`. The fifth failure triggers a two-second cooldown. Each subsequent failure after a cooldown doubles the wait, up to 60 seconds. Token attempts during cooldown receive HTTP `429` with `Retry-After`. A successful token check or 15 minutes without a new counted failure clears the history. Active browser sessions continue working during cooldown. The server keeps up to 4,096 failure histories in memory, evicts the least recent at capacity, and clears them on restart.

The limit uses the connecting peer address by default. To separate clients behind a reverse proxy, set `TUNNL_ADMIN_TRUSTED_PROXIES` to a comma-separated list of proxy IP addresses or CIDRs. Each listed proxy must overwrite `X-Forwarded-For` with the verified client address or append its actual connecting peer to the end of the chain. For requests from a listed proxy, the server walks the chain from the right and uses the first address outside the list. Direct requests ignore forwarding headers.

Use Docker Engine 28.0 or later for loopback-only admin access through Docker Compose. Enable the listener inside the container as follows. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/#publishing-ports)

```bash
export TUNNL_ADMIN_ADDR=:9090
export TUNNL_ADMIN_ALLOW_REMOTE=true
export TUNNL_ADMIN_TOKEN="$(tunnld generate-admin-token)"
docker compose up -d
```

### Cloudflare DNS reconciliation

Manual wildcard DNS remains the default and has no provider API dependency. To let tunnl manage the baseline Cloudflare records, give the server a scoped API token with **Zone Read** and **DNS Write** access, then save and reconcile the provider configuration:

```bash
export TUNNL_CLOUDFLARE_API_TOKEN='scoped-cloudflare-token'

tunnld admin dns set \
  --provider cloudflare \
  --zone tunnl.at \
  --target 203.0.113.10
tunnld admin dns plan
tunnld admin dns reconcile --revision REVISION_FROM_PLAN
```

The preview shows the desired wildcard and DNS-only relay records and detects conflicts before applying changes. Reconciliation checks both names again and requires a fresh preview if the settings or Cloudflare records change. It only updates records marked as managed by tunnl. The Cloudflare token stays in the server configuration.

## Configuration

| Environment variable | Default | Purpose |
| --- | --- | --- |
| `TUNNL_AUTH_TOKENS` | empty | Comma-separated bootstrap client tokens accepted by `tunnld` |
| `TUNNL_BASE_DOMAIN` | `tunnl.at` | Public wildcard domain |
| `TUNNL_DATABASE` | `.data/tunnl.db` | SQLite database path |
| `TUNNL_HTTP_ADDR` | `:8080` | Public HTTP listener |
| `TUNNL_HTTPS_ADDR` | `:8443` | Public HTTPS listener |
| `TUNNL_QUIC_ADDR` | `:8443` | QUIC/UDP relay listener |
| `TUNNL_PUBLIC_PORT` | `8443` | Port included in generated URLs |
| `TUNNL_TLS_CERT` | empty | TLS certificate; ephemeral development certificate when omitted |
| `TUNNL_TLS_KEY` | empty | TLS private key |
| `TUNNL_REQUIRE_TLS` | `false` natively, `true` in Compose | Require ACME or a supplied TLS certificate and key |
| `TUNNL_ACME` | `false` | Automatically obtain and renew a Let's Encrypt wildcard certificate through Cloudflare DNS-01 |
| `TUNNL_ACME_EMAIL` | empty | Let's Encrypt ACME account email; required when ACME is enabled |
| `TUNNL_ACME_STORAGE` | `.data/acme` | Persistent ACME account, key, and certificate storage |
| `TUNNL_ACME_STAGING` | `false` | Use Let's Encrypt staging for a dry run; its certificates are not publicly trusted |
| `TUNNL_SERVER` | `relay.tunnl.at:443` | Client relay address |
| `TUNNL_TOKEN` | required | Client authentication token |
| `TUNNL_CA_CERT` | empty | Relay CA bundle for staging or a private CA |
| `TUNNL_RESPONSE_HEADER_TIMEOUT` | `0` | Maximum wait for local response headers; zero disables it |
| `TUNNL_TRUST_PROXY_HEADERS` | `false` | Preserve forwarding headers from a trusted ingress proxy |
| `TUNNL_HEARTBEAT_TIMEOUT` | `40s` | Maximum delay between client heartbeats before disconnecting |
| `TUNNL_ADMIN_ADDR` | empty | Optional private admin UI/API listener |
| `TUNNL_ADMIN_PUBLIC` | `false` | Serve the admin UI/API over HTTPS at `admin.<base-domain>` |
| `TUNNL_ADMIN_TOKEN` | required with admin | Admin UI/API authentication token of at least 32 characters |
| `TUNNL_ADMIN_ALLOW_REMOTE` | `false` | Permit an explicitly protected non-loopback admin bind |
| `TUNNL_ADMIN_TRUSTED_PROXIES` | empty | Proxy IP addresses or CIDRs trusted to forward the admin client IP |
| `TUNNL_ADMIN_URL` | `http://127.0.0.1:9090` | Admin API URL used by `tunnld admin` commands |
| `TUNNL_CLOUDFLARE_API_TOKEN` | empty | Scoped credential used for automatic ACME and optional DNS reconciliation |

Generate separate high-entropy tokens for each person. A domain reservation belongs to the SHA-256 hash of the token that created it, so another client token cannot claim it.

Leave `TUNNL_TRUST_PROXY_HEADERS` disabled unless direct access to the origin is restricted to a trusted proxy. Enabling it on a publicly reachable origin allows callers to spoof forwarding metadata.

## Reliability model

- QUIC keepalives and application heartbeats detect dead sessions.
- The server expires clients that stop sending heartbeats.
- A reconnect with the same token atomically replaces an older connection.
- Reservations survive disconnects and process restarts.
- The proxy does not buffer whole request or response bodies.
- Shutdown drains HTTP listeners before the server exits.
- Release builds embed protocol and application versions.

## Roadmap

1. WebSocket-over-TLS fallback for networks that block UDP.
2. Raw TCP forwarding using allocated public ports.
3. WebSocket upgrade tunneling and expanded HTTP integration tests.
4. Rate limiting, Prometheus export, and abuse controls.
5. User-owned custom domains and automated validation.
6. PostgreSQL and multi-node routing if horizontal scaling becomes necessary.

See [the architecture decision record](docs/architecture/0001-foundation.md) for the protocol and deployment rationale.

## Development

```bash
make test
make test-race
make lint
make smoke  # Requires Docker and Compose 2.17.0 or later
```

Run the **Release** workflow to build a prerelease, publish a stable release, or promote a tested candidate. CLI versions and image tags omit the Git tag's `v` prefix. See the [release runbook](docs/releases.md) for dry runs, candidate fixes, promotion, and recovery.

## License

MIT
