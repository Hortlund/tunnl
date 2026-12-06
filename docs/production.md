# Deploy and operate tunnl

Run the relay on a single server with Docker Compose. GitHub Releases provides client and relay binaries for Linux, macOS, and Windows on AMD64 and ARM64. The server container image is available for Linux AMD64 and ARM64 at `ghcr.io/hortlund/tunnl-server`. [GitHub Releases](https://github.com/Hortlund/tunnl/releases)

Use Docker Engine 28.0 or later and the Docker Compose plugin packaged for your Engine. The commands require Compose 2.17.0 or later for `--wait-timeout`. Engine 28.0 keeps the loopback-published admin port private from other hosts on the local network. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/#publishing-ports) · [Compose 2.17.0 CLI](https://github.com/docker/compose/blob/v2.17.0/cmd/compose/up.go#L116-L117)

Keep the Compose project and its `tunnl-data` volume together. The volume holds the SQLite database, including reservations and managed tokens, and the ACME account and certificate files.

## Guided install on a fresh server

Add the DNS records and open the firewall ports in the next section, then run the installer as root. It prompts for the base domain, Let’s Encrypt email, and scoped Cloudflare API token.

```bash
curl -fsSL https://raw.githubusercontent.com/Hortlund/tunnl/main/scripts/install.sh |
  sh -s -- server
```

The installer selects a stable release and pins it in `/opt/tunnl/.env`. Pass `--version vX.Y.Z-rc.N` to select a published release candidate that supports HTTPS admin access. It installs Docker on Debian 12 or 13 if Docker is missing, starts Compose, and writes the generated admin and client tokens to the private configuration file. If startup fails, rerun with the same version to reuse that configuration. The installer uses the Compose file and settings in the installation directory. Use `https://admin.<base-domain>` with the admin token after the container is ready.

For an existing deployment, update the Compose file in its current project directory and keep its existing `.env` and data volume. Set `TUNNL_ADMIN_PUBLIC=true` to opt in to the HTTPS admin hostname.

## 1. Set up DNS and firewall rules

Choose a domain you control for public tunnels. The examples use `example.com` and the relay address `relay.example.com:443`.

| Name | Record | Value | Cloudflare proxy status |
| --- | --- | --- | --- |
| `*.example.com` | `A` or `AAAA` | Server IP | Proxied or DNS only |
| `relay.example.com` | `A` or `AAAA` | Server IP | DNS only |

Publish an address family only after confirming the server is reachable on it. Keep the relay DNS-only so clients can connect directly over QUIC. Open TCP 443 and UDP 443. TCP 80 provides optional plain HTTP and can be blocked at the external firewall. Keep the admin port off the public firewall. [Cloudflare proxy status](https://developers.cloudflare.com/dns/proxy-status/)

For a proxied wildcard, use Full (strict) encryption to the origin and verify Cloudflare serves a certificate for the wildcard's depth. A nested wildcard such as `*.tunnel.example.com` may need additional edge certificate coverage. This is separate from the origin wildcard certificate that `tunnld` presents. [Cloudflare wildcard DNS](https://developers.cloudflare.com/dns/manage-dns-records/reference/wildcard-dns-records/) · [Full (strict)](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/full-strict/)

## 2. Configure certificates and access

From the checkout, copy the example to a private environment file.

```bash
cd deploy
umask 077
cp .env.example .env
chmod 600 .env
```

Set `TUNNL_BASE_DOMAIN` to the chosen domain. Set `TUNNL_IMAGE` to a versioned published image, for example `ghcr.io/hortlund/tunnl-server:0.1.0` once that version exists. To use the current source checkout before publishing a release, build it with `docker build -t tunnl-server:local ..` and set `TUNNL_IMAGE=tunnl-server:local`.

**Automatic TLS.** Set `TUNNL_ACME=true`, `TUNNL_ACME_EMAIL`, and a Cloudflare API token with **Zone Read** and **DNS Write** restricted to your zone. `tunnld` obtains and renews the wildcard certificate with DNS-01. It writes temporary ACME TXT records independently of the wildcard and relay address records. [Let's Encrypt DNS-01](https://letsencrypt.org/docs/challenge-types/#dns-01-challenge)

Use the staging smoke test below to verify issuance before starting the production project. [Let's Encrypt staging environment](https://letsencrypt.org/docs/staging-environment/)

**Manual TLS.** Set `TUNNL_ACME=false`, `TUNNL_TLS_CERT=/certs/fullchain.pem`, and `TUNNL_TLS_KEY=/certs/privkey.pem`. Put the files in `deploy/certs` or point `TUNNL_CERTS_DIR` at the directory that holds them. The container runs as UID/GID `65532` and needs read access to both files. For public access, use a publicly trusted certificate that covers the relay and all served tunnel names. Use a wildcard certificate if clients can choose or allocate new tunnel names. For a private CA, give clients its PEM bundle with `--ca-cert`. Recreate the server after replacing manual certificate files.

Generate a dedicated admin token with `docker compose run --rm --no-deps tunnld generate-admin-token` and set `TUNNL_ADMIN_TOKEN` in `.env`. Set `TUNNL_ADMIN_PUBLIC=true` to serve the panel over HTTPS at `admin.<base-domain>` using the wildcard DNS record and certificate.

If the admin hostname is proxied, set `TUNNL_ADMIN_TRUSTED_PROXIES` in `.env` to the comma-separated IP addresses or CIDRs of the proxies that forward admin traffic. List only proxies that overwrite `X-Forwarded-For` with a verified client address or append their actual connecting peer to the end of the chain. For Cloudflare connecting directly to the origin, use its published IPv4 and IPv6 ranges. Leave the setting empty for a DNS-only admin hostname. [Cloudflare IP ranges](https://www.cloudflare.com/ips/) · [Cloudflare forwarding headers](https://developers.cloudflare.com/fundamentals/reference/http-headers/#x-forwarded-for)

For a private admin listener, set `TUNNL_ADMIN_ADDR=:9090` and `TUNNL_ADMIN_ALLOW_REMOTE=true`. Compose publishes the port on host loopback. Use an SSH port forward to reach it from another machine.

```bash
ssh -N -L 9090:127.0.0.1:9090 operator@server
```

Open `http://127.0.0.1:9090` and sign in with the admin token. With admin enabled, the server can start with an empty client token list. With admin disabled on a fresh volume, set a high-entropy `TUNNL_AUTH_TOKENS` entry. Store `.env` separately from your volume backup.

## 3. Start and test

For a published image, run `docker compose pull` first. Validate the settings and local storage, then wait for the service to pass its readiness check.

```bash
docker compose run --rm --no-deps tunnld --check-config
docker compose up -d --wait --wait-timeout 240
docker compose ps
docker compose logs --tail=80 tunnld
```

`--check-config` checks listener syntax, database access, and either the manual certificate files or write access to the ACME storage directory. Startup verifies port availability and reaches Cloudflare and Let's Encrypt if automatic TLS is enabled. The container health check uses `/_tunnl/ready` on loopback. It allows four minutes for first-time certificate issuance and checks every two seconds during startup. The server serves the same readiness check on `status.<base-domain>` when you configure a record for that name.

With the private listener enabled, use the UI or run the CLI inside the container. With the HTTPS admin hostname, set `TUNNL_ADMIN_URL=https://admin.example.com` when using the CLI.

```bash
docker compose exec tunnld /usr/local/bin/tunnld admin status
docker compose exec tunnld /usr/local/bin/tunnld admin tokens create --label smoke-test
```

To provision address records through Cloudflare, save the zone and server IP using the UI or `tunnld admin dns set --provider cloudflare --zone example.com --target 203.0.113.10`. Preview the changes with `tunnld admin dns plan`, then pass the printed revision to `tunnld admin dns reconcile --revision REVISION_FROM_PLAN`. Get a new preview if the saved settings or Cloudflare records change. Each run manages the selected address family and checks that every relay address record will remain DNS-only.

On a client machine, start a local HTTP service and connect using the managed token. Use a fresh domain label if an older test reserved the name for another token.

```bash
# Terminal 1
python3 -m http.server 3001 --bind 127.0.0.1

# Terminal 2, after setting TUNNL_TOKEN to the token shown at creation
tunnl --server relay.example.com:443 --port 3001 --domain smoke-test

# Terminal 3
curl -fsS https://smoke-test.example.com/
```

The user-facing smoke test covers certificate trust, DNS, UDP reachability, and an HTTPS request through the tunnel. Revoke the test token afterward. If the name should be reusable, release its offline reservation in the UI or with `tunnld admin reservations release smoke-test`. To test a random name, omit `--domain`. The temporary URL expires when the client disconnects.

See the client guide for installing the CLI and saving project tunnels, and the admin guide for managing access and reserved names. [Client guide](client.md) · [Admin guide](admin.md)

### Staging TLS smoke test

Use a staging credential and a staging base domain such as `stage.example.com`. Put the settings in a private `.env.staging` with `TUNNL_ACME_STAGING=true`. Run Compose commands as `docker compose --env-file .env.staging -p tunnl-staging` to give staging its own project and volume. Add DNS-only records for `*.stage.example.com` and `relay.stage.example.com` so both clients connect directly to the origin and can use the staging CA bundle. [Let's Encrypt staging roots](https://letsencrypt.org/docs/staging-environment/#root-cas) · [Cloudflare origin trust requirements](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/full-strict/)

Run the same readiness and token setup steps in the staging project. With the local service running and `TUNNL_TOKEN` set to the staging token, run the client and HTTPS check in separate terminals.

```bash
tunnl --server relay.stage.example.com:443 --port 3001 --domain smoke-test \
  --ca-cert /path/to/staging-roots.pem

curl --cacert /path/to/staging-roots.pem -fsS https://smoke-test.stage.example.com/
```

If staging and production share a host, assign staging different `TUNNL_HTTP_PORT`, `TUNNL_PUBLIC_PORT`, and `TUNNL_ADMIN_PORT` values. Use the staging public port in both commands. Set `TUNNL_ACME_STAGING=false` in the production project. For a manual certificate from a private CA, use that CA bundle for both checks against your DNS-only deployment.

### Local release checks

Run the local checks below from the repository root before a release. The Compose smoke test uses an isolated project and verifies readiness, admin access, and data surviving container recreation.

```bash
make test-race lint build
make smoke
```

With GoReleaser installed, `goreleaser check` validates the release configuration and `goreleaser release --snapshot --clean` builds both binaries, their archives, and checksums locally.

## 4. Update and roll back

When upgrading just the client, the older relay can confirm the previously cached name and the client will save it for the current token. Updated relays assign session-only names for automatic tunnels. Existing reservation rows carry no information about how their names were chosen, so the upgrade preserves them. Release any old random names you no longer want in the admin panel.

Record the current `TUNNL_IMAGE`, back up the data, and select the new versioned tag in `.env`. Run `docker compose pull` and `docker compose up -d --wait --wait-timeout 240`. Check `docker compose ps` and repeat the external smoke test. Roll back by restoring the prior image tag and recreating the service. If a release changes the database schema incompatibly, restore the pre-update backup to a fresh volume as part of rollback.

Use the [release runbook](releases.md) to publish a tested version. Wait for the workflow to finish and use the exact image tag or digest from `release.json` before updating a host. On first publication, verify GHCR package visibility. Hosts need registry credentials for private packages. [GitHub package access settings](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility)

## 5. Back up and restore

Stop the service before copying the volume so SQLite and its WAL files are consistent. The archive also contains TLS private keys. Restrict its permissions and store an encrypted copy off the host.

```bash
umask 077
mkdir -p "$HOME/tunnl-backups"
backup="$HOME/tunnl-backups/tunnl-data-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
container=$(docker compose ps --all -q tunnld)
docker compose stop tunnld
docker run --rm --volumes-from "$container":ro alpine:3.24 tar -C /data -czf - . > "$backup"
gzip -t "$backup"
docker compose up -d --wait --wait-timeout 240
```

To restore, use a fresh Compose project or fresh volume. Run `docker compose create tunnld` in that project, get its stopped container ID with `docker compose ps --all -q tunnld`, and extract the archive with `docker run --rm -i --volumes-from "$container" alpine:3.24 tar -C /data -xzpf - < "$backup"`. Restore the matching protected `.env` separately. Start the server and verify the managed tokens, reservations, and certificate status before directing traffic to it.

## Operating limits

- Run one server per tunnel domain and database volume. SQLite and the in-memory connection registry are designed for a single instance.
- Clients require outbound UDP to the relay. The current transport forwards HTTP and supports streamed responses including server-sent events.
- Use a separate domain for public tunnels when they are operated by untrusted users. Keep the admin panel private.
