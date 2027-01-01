# Deploy and operate tunnl

Run the relay on a single server with Docker Compose. GitHub Releases provides client and relay binaries for Linux, macOS, and Windows on AMD64 and ARM64. The server container image is available for Linux AMD64 and ARM64 at `ghcr.io/hortlund/tunnl-server`. [GitHub Releases](https://github.com/Hortlund/tunnl/releases)

Use Docker Engine 28.0 or later and the Docker Compose plugin. Basic startup requires Compose 2.17.0 or later for `--wait-timeout`. **Automatic updates require Compose 2.35.0 or later** for `config --no-env-resolution` and `--no-path-resolution`. Check with `docker compose version`. Engine 28.0 keeps the loopback-published admin port private from other hosts on the local network. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/#publishing-ports) · [Compose startup flags](https://github.com/docker/compose/blob/v2.17.0/cmd/compose/up.go#L116-L117) · [Compose configuration flags](https://github.com/docker/compose/blob/v2.35.0/cmd/compose/config.go#L128-L130)

Keep the Compose project and its `tunnl-data` volume together. The volume holds the SQLite database, including reservations and managed tokens, and the ACME account and certificate files.

For guided setup, encrypted backups and monitoring, see [Relay operations](operations.md). For an optional customer portal, see [Host an account portal](hosting.md). The same volume holds account identities, token hashes and audit events. When upgrading an older Compose installation, [update the environment and UDP port mappings](hosting.md#upgrade-an-existing-compose-installation) before enabling accounts or a custom QUIC endpoint.

## Guided install on a fresh server

Add the DNS records and open the firewall ports in the next section, then run the installer as root. It prompts for the base domain, Let’s Encrypt email, and scoped Cloudflare API token.

```bash
curl -fsSL https://raw.githubusercontent.com/Hortlund/tunnl/main/scripts/install.sh |
  sh -s -- server
```

The installer selects a stable release and pins it in `/opt/tunnl/.env`. Pass `--version vX.Y.Z-rc.N` to select a published release candidate that supports HTTPS admin access. It installs Docker on Debian 12 or 13 if Docker is missing, starts Compose, and writes the generated admin and client tokens to the private configuration file. If startup fails, rerun with the same version to reuse that configuration. The installer uses the Compose file and settings in the installation directory. Use `https://admin.<base-domain>` with the admin token after the container is ready.

For an existing deployment, use the [update command](#4-update-and-roll-back) to keep its Compose file, settings, and data. To enable the HTTPS admin hostname afterward, follow the [admin setup instructions](#2-configure-certificates-and-access).

## 1. Set up DNS and firewall rules

Choose a domain you control for public tunnels. The examples use `example.com` and the relay address `relay.example.com:443`.

| Name | Record | Value | Cloudflare proxy status |
| --- | --- | --- | --- |
| `*.example.com` | `A` or `AAAA` | Server IP | Proxied or DNS only |
| `relay.example.com` | `A` or `AAAA` | Server IP | DNS only |

Publish an address family only after confirming the server is reachable on it. Keep the relay DNS-only so clients can connect directly over QUIC. Open TCP 443 and UDP 443 for the default configuration. If the public QUIC port differs, open that UDP port and set `TUNNL_PUBLIC_QUIC_PORT` in Compose. For native installations, advertise the external endpoint with `--public-quic-host` and `--public-quic-port` and bind the local listener with `--quic-addr`. TCP 80 provides optional plain HTTP and can be blocked at the external firewall. Keep the admin port off the public firewall. [Cloudflare proxy status](https://developers.cloudflare.com/dns/proxy-status/)

For a proxied wildcard, use Full (strict) encryption to the origin and verify Cloudflare serves a certificate for the wildcard's depth. A nested wildcard such as `*.tunnel.example.com` may need additional edge certificate coverage. This is separate from the origin wildcard certificate that `tunnld` presents. [Cloudflare wildcard DNS](https://developers.cloudflare.com/dns/manage-dns-records/reference/wildcard-dns-records/) · [Full (strict)](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/full-strict/)

## 2. Configure certificates and access

From the checkout, copy the example to a private environment file.

```bash
cd deploy
umask 077
cp .env.example .env
chmod 600 .env
```

Set `TUNNL_BASE_DOMAIN` to the chosen domain. Set `TUNNL_IMAGE` to a versioned published image, using the Docker tag from the selected [release](https://github.com/Hortlund/tunnl/releases). To use the current source checkout before publishing a release, build it with `docker build -t tunnl-server:local ..` and set `TUNNL_IMAGE=tunnl-server:local`.

**Automatic TLS.** Set `TUNNL_ACME=true`, `TUNNL_ACME_EMAIL`, and a Cloudflare API token with **Zone Read** and **DNS Write** restricted to your zone. `tunnld` obtains and renews the wildcard certificate with DNS-01. It writes temporary ACME TXT records independently of the wildcard and relay address records. [Let's Encrypt DNS-01](https://letsencrypt.org/docs/challenge-types/#dns-01-challenge)

Use the staging smoke test below to verify issuance before starting the production project. [Let's Encrypt staging environment](https://letsencrypt.org/docs/staging-environment/)

**Manual TLS.** Set `TUNNL_ACME=false`, `TUNNL_TLS_CERT=/certs/fullchain.pem`, and `TUNNL_TLS_KEY=/certs/privkey.pem`. Put the files in `deploy/certs` or point `TUNNL_CERTS_DIR` at the directory that holds them. The container runs as UID/GID `65532` and needs read access to both files. For public access, use a publicly trusted certificate that covers the relay and all served tunnel names. Use a wildcard certificate if clients can choose or allocate new tunnel names. For a private CA, give clients its PEM bundle with `--ca-cert`. Recreate the server after replacing manual certificate files.

Generate a dedicated admin token with `docker compose run --rm --no-deps tunnld generate-admin-token` and set `TUNNL_ADMIN_TOKEN` in `.env`. Set `TUNNL_ADMIN_PUBLIC=true` to serve the panel over HTTPS at `admin.<base-domain>` using the wildcard DNS record and certificate.

**Older Compose files.** The updater keeps your existing template. Upgrade the relay image first, then check the `environment` mapping under `services.tunnld`. Add any missing entries below to pass the admin settings through to the container.

```yaml
      TUNNL_ADMIN_PUBLIC: "${TUNNL_ADMIN_PUBLIC:-false}"
      TUNNL_ADMIN_TOKEN: "${TUNNL_ADMIN_TOKEN:-}"
      TUNNL_ADMIN_TRUSTED_PROXIES: "${TUNNL_ADMIN_TRUSTED_PROXIES:-}"
```

Run the [startup checks](#3-start-and-test) after editing the template or `.env`, then confirm you can sign in at `https://admin.<base-domain>`.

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

`--check-config` checks listener syntax, database access and pending migrations, and either the manual certificate files or write access to the ACME storage directory. It enables SQLite WAL mode just as startup does. WAL mode persists, while pending migrations are tested in a transaction and rolled back. Startup verifies port availability and reaches Cloudflare and Let's Encrypt if automatic TLS is enabled. The container health check uses `/_tunnl/ready` on loopback. It allows four minutes for first-time certificate issuance and checks every two seconds during startup. The server serves the same readiness check on `status.<base-domain>` when you configure a record for that name.

With the private listener enabled, use the UI or run the CLI inside the container. With the HTTPS admin hostname, set `TUNNL_ADMIN_URL=https://admin.example.com` when using the CLI.

```bash
docker compose exec tunnld /usr/local/bin/tunnld admin status
docker compose exec tunnld /usr/local/bin/tunnld admin tokens create --label smoke-test
```

To provision address records through Cloudflare, save the zone and server IP using the UI or `tunnld admin dns set --provider cloudflare --zone example.com --target 203.0.113.10`. Preview the changes with `tunnld admin dns plan`, then pass the printed revision to `tunnld admin dns reconcile --revision REVISION_FROM_PLAN`. Get a new preview if the saved settings or Cloudflare records change. Each run manages the selected address family. The configured QUIC host and the account portal (when enabled) need DNS-only records in both address families you publish. Set up any host marked `manual` in its own zone.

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

If staging and production share a host, assign staging different `TUNNL_HTTP_PORT`, `TUNNL_PUBLIC_PORT`, and `TUNNL_ADMIN_PORT` values. Use the staging HTTPS port for browser URLs and its public QUIC endpoint for client commands. If `TUNNL_PUBLIC_QUIC_PORT` is set, give staging its own UDP port too. Set `TUNNL_ACME_STAGING=false` in the production project. For a manual certificate from a private CA, use that CA bundle for both checks against your DNS-only deployment.

### Local release checks

Run the local checks below from the repository root before a release. The Compose smoke test uses an isolated project and verifies readiness, admin access, and data surviving container recreation.

```bash
make test-race lint build
make smoke
```

With GoReleaser installed, `goreleaser check` validates the release configuration and `goreleaser release --snapshot --clean` builds both binaries, their archives, and checksums locally.

## 4. Update and roll back

On a Linux host with an existing `docker-compose.yml` and `.env`, update the relay with the installer. Run it as root and pass the directory that holds your current Compose project. The default directory is `/opt/tunnl`.

```bash
curl -fsSL https://raw.githubusercontent.com/Hortlund/tunnl/main/scripts/install.sh |
  sudo sh -s -- server --update --install-dir /opt/tunnl
```

The command selects the latest stable release. Add `--version vX.Y.Z-rc.N` to select a published candidate or `--version vX.Y.Z` to pin a specific stable release. An explicit `--version` is required if the running image is newer or its version cannot be determined.

Automatic updates require exactly one `tunnld` container and an enabled health check. Leave `scale` and `deploy.replicas` unset or set them to `1`. If public admin access is enabled, the updater checks that the candidate keeps it enabled and that the selected binary supports `--admin-public`. These checks run before the relay stops.

Before stopping the relay, the updater verifies that both containers use the same SQLite path inside the same writable `/data` volume. It requires a non-empty, regular database file on the live volume and in the extracted backup. If the file is missing or empty, check the volume and recover the existing database before retrying. When automatic TLS is enabled, the active ACME account and certificate files must also be inside that volume. If automatic TLS is enabled in both containers, the update keeps the existing ACME storage path. Use a manual update for startup overrides, separate SQLite or ACME storage, symlinks in either data path, or subdirectory and nested mounts at `/data`.

The updater compares the rollback service settings with the running container's Compose configuration. An image-only pin change is allowed. If the check reports a mismatch, restore the settings used by the running relay or use the manual update procedure.

The updater saves the original deployment files, resolved rollback and candidate settings, image reference and ID, and data archive under `backups/` in the deployment directory. The resolved Compose files include settings from `env_file` and `label_file` and may contain credentials. Keep the backup private. If a service's `env_file` points to the deployment `.env` directly or through a symlink, the candidate is checked with the settings that will be written to that file.

Keep Compose labels in a separate file containing only public values. The updater rejects a `label_file` pointing to the deployment `.env`, including through a symlink. This layout can expose credentials as container labels and retain the previous image pin. Move the labels to a dedicated file and apply the revised Compose configuration before updating.

Expect a short interruption while the updater backs up the volume and validates a temporary copy. It uses the same resolved settings for validation and startup. If validation fails or the updater detects changes to the configuration or the owner, group, or permissions of `.env` before the image switch, it aborts and restarts the previous relay if it was running. Otherwise it updates the image pin, preserves the file's ownership and permissions, waits for Compose to report a healthy container, and runs `tunnld healthcheck` inside it before reporting success.

The relay applies pending SQLite migrations automatically and atomically at startup. Existing reservations, managed client tokens, and DNS settings are retained. The relay rejects a database schema newer than it supports. Back up the database before replacing a standalone `tunnld` binary or updating a custom Compose layout manually.

If the new container fails after the image switch, the updater prints the backup directory. Stop the new container and use the [restore procedure](#5-back-up-and-restore) with that directory. The procedure pins the restore deployment to the previous container's recorded image ID and verifies it before restoring the data to a fresh volume.

For a manual Compose update, stop the relay and back up the data before changing the image. Include any SQLite files, sidecars, and ACME storage outside the `/data` volume. Set `TUNNL_IMAGE` in `.env` to the exact release image, keeping a single assignment, and check the selected image with `docker compose config --images tunnld`. Then run `docker compose pull tunnld` followed by `docker compose up -d --wait --wait-timeout 240 tunnld`. After either update path, repeat the external smoke test.

Use the [release runbook](releases.md) to publish a tested version. Wait for the workflow to finish and use the exact image tag or digest from `release.json` before updating a host. On first publication, verify GHCR package visibility. Hosts need registry credentials for private packages. [GitHub package access settings](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility)

## 5. Back up and restore

Stop the service before copying the volume so SQLite and its WAL files are consistent. If ACME storage is inside `/data`, the archive also contains its TLS private keys. Restrict permissions on the archive and any separate ACME backup, and store an encrypted copy off the host.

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

To restore from an automatic update backup, create a fresh project directory and copy `rollback-compose.yml` as `docker-compose.yml` and `rollback.env` as `.env`. Keep both files owner-readable only. The snapshot contains literal environment settings and labels. The image pin still comes from `.env`. For older or manual backups, use the saved Compose file, protected `.env` or `rollback.env`, and any files used by `env_file`, `label_file`, `include`, or `extends`.

**Give the restored deployment its own persistent project name.** Check `docker compose ls --all` and pick an unused name such as `tunnl-restore`. Remove the original top-level `name:` from the copied Compose file and set a single `COMPOSE_PROJECT_NAME=tunnl-restore` in the copied `.env`. If you choose a different name, change `restore_project` in the commands below to match. Clear shell overrides with `unset COMPOSE_PROJECT_NAME COMPOSE_FILE TUNNL_IMAGE`. Keep the project name in `.env` for future maintenance and updates.

Provide any required files mounted from the host, including manual TLS files and file-backed Compose secrets or configs. Restore separately backed up ACME data to the configured path. Create a new Docker volume and keep its name in the current shell.

```bash
restore_volume=$(docker volume create)
printf '%s\n' "$restore_volume"
```

In the copied Compose file, replace the top-level definition for the volume mounted at `/data`. Keep its existing key (`tunnl-data` in the bundled file) and set `name` to the volume name printed above. If the copied mount uses `volume.subpath`, remove that option so the archive is extracted into the new volume root.

```yaml
volumes:
  tunnl-data:
    external: true
    name: paste-the-volume-name-here
```

For rollback after an automatic update, set `update_backup` to the directory printed by the updater. For an older update backup with only `.env`, use that file and replace its `TUNNL_IMAGE` settings with one assignment to `tunnl-rollback:<image-id>`, using the contents of `image-id` without the `sha256:` prefix. If the old image was removed locally, recover it using the saved `image` reference or an archived image, and verify that its local ID matches `image-id`. For a manual backup, leave `update_backup` unset, set `backup` to the archive path, and make sure the image pinned in the copied `.env` is available locally. Run the following in the restore directory with an unused project name. Stop the old project before starting the restored relay on the same ports.

```bash
(
  set -eu
  unset COMPOSE_PROJECT_NAME COMPOSE_FILE TUNNL_IMAGE
  restore_project=tunnl-restore
  if [ "$(docker compose config | sed -n 's/^name: //p')" != "$restore_project" ]; then
    printf 'Check COMPOSE_PROJECT_NAME in the restore directory before continuing.\n' >&2
    exit 1
  fi
  expected_image_id=
  if [ -n "${update_backup:-}" ]; then
    backup="$update_backup/tunnl-data.tar.gz"
    expected_image_id=$(cat "$update_backup/image-id")
    rollback_image="tunnl-rollback:${expected_image_id#sha256:}"
    docker image tag "$expected_image_id" "$rollback_image"
  fi
  docker compose create --pull never tunnld
  container=$(docker compose ps --all -q tunnld)
  if [ -n "$expected_image_id" ] && [ "$(docker inspect --type container --format '{{.Image}}' "$container")" != "$expected_image_id" ]; then
    printf 'The restore container must use the recorded pre-update image.\n' >&2
    exit 1
  fi
  mounted_volume=$(docker inspect --type container --format '{{range .Mounts}}{{if and (eq .Destination "/data") (eq .Type "volume") .RW}}{{.Name}}{{end}}{{end}}' "$container")
  if [ -z "$restore_volume" ] || [ "$mounted_volume" != "$restore_volume" ]; then
    printf 'The restore container must mount the new writable volume at /data.\n' >&2
    exit 1
  fi
  docker run --rm -i --network none --volumes-from "$container" alpine:3.24 sh -eu -c '
    contents=$(ls -A /data)
    if [ -n "$contents" ]; then
      printf "The restore volume must be empty.\n" >&2
      exit 1
    fi
    tar -C /data -xzpf -
  ' < "$backup"
  docker compose up -d --no-recreate --pull never --wait --wait-timeout 240 tunnld
)
```

Verify the managed tokens, reservations, and certificate status before directing traffic to the restored relay.

### Return to an editable Compose template

The rollback snapshot freezes credentials, including the admin and Cloudflare tokens. Editing those values in `.env` alone leaves the restored service using the old credentials. After verifying the restore, switch back to the original template before rotating credentials.

1. Copy the backup's original `docker-compose.yml` to `template.yml` in the restore directory. Restore any referenced files, including `env_file`, `label_file`, `include`, and `extends` inputs.
2. Remove any original top-level `name:` and apply the same external `/data` volume definition used for recovery. Keep the restored `.env` with its new project name and rollback image pin.
3. Run `docker compose -f template.yml config --hash tunnld` and compare it with `docker compose config --hash tunnld`. Investigate differences privately before switching. Check the project name, volume, image, and credential sources. Full `config` output can expose secrets.
4. Once verified, replace the recovery snapshot with `mv template.yml docker-compose.yml`. Apply credential changes in their source files and run `docker compose up -d --no-deps --pull never --force-recreate --wait --wait-timeout 240 tunnld`. Verify the new credentials before revoking any old provider tokens.

## Operating limits

- Run one server per tunnel domain and database volume. SQLite and the in-memory connection registry are designed for a single instance.
- Clients prefer UDP. [TCP fallback](client.md) requires direct TLS with ALPN on the HTTPS port. Pass `--tcp-port` when the external TCP and UDP ports differ. The current transport forwards HTTP and supports streamed responses including server-sent events.
- Use a separate domain for public tunnels when they are operated by untrusted users. Keep the admin panel private.
