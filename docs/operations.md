# Relay operations

This runbook targets one Linux host with Python 3.10+, Docker Engine 28+ and Docker Compose v2.30+ or v5. It assumes the [stock Compose deployment](../deploy/docker-compose.yml), its named volume at `/data`, a private `.env` and the default SQLite and ACME paths. Use separate hosts, domains, credentials, repositories and storage for staging and production.

## Routine maintenance

On a fresh Ubuntu 24.04 VPS, install [Docker Engine and Compose](https://docs.docker.com/engine/install/ubuntu/), Git, Make and Python 3. Use a standard Docker-capable VPS with a dedicated public address. This works on OVHcloud and other Linux hosts. Follow [DNS and firewall setup](production.md#1-set-up-dns-and-firewall-rules) for the wildcard and relay records. Allow TCP and UDP 443 through both provider and host firewalls. Restrict SSH to operators. The stock public file also maps HTTP on port 80. Keep the admin listener private.

Use one stable checkout path on the host. Run these commands from its root with Docker access. For the first install run `make deploy` and follow the prompts. With an existing settings file, run `make validate` first. Use a reviewed release, retain the environment file and install the backup timer below. If running from a checkout, point the timer service's WorkingDirectory and ExecStart at its absolute deploy directory.

| Task | Command |
| --- | --- |
| Show health, active version, storage and last backup | `make status` |
| Create an encrypted off-host snapshot | `make backup` |
| List snapshots or check the repository | `make snapshots` or `make backup-check` |
| Install a tested digest during maintenance | `make update IMAGE=ghcr.io/hortlund/tunnl-server@sha256:…` |
| Discard writes after cutover and restore the retained volume | `make rollback CONFIRM=your.actual.domain` |

For dashboard access run `ssh -N -L 127.0.0.1:9090:127.0.0.1:9090 operator@your-vps` from your workstation, then open http://127.0.0.1:9090. See [admin roles and credentials](admin.md). Check recent errors privately on the host with `cd deploy && docker compose logs --tail 100 tunnld`.

For an update, verify the [signed release](releases.md#verify-a-signed-release), drain ingress and substitute the complete digest above. The helper validates the candidate in isolation and skips an identical healthy image. It requires a successful fresh backup before stopping the old service, copies the closed database to a new volume and reverts on failed startup. Verify a fresh tunnel and the status page before reopening ingress. Keep settings and Compose unchanged during software upgrades. A managed override selects the current image and volume, even if the original image remains in .env. Do not mix this path with installer updates, volume pruning or a bare Compose pull.

Rollback reverts only the application and data. Close ingress first and reconcile writes, deleted accounts and revoked credentials before serving traffic. See [recovery](#deploy-restore-and-rollback) for power loss, stopped containers and restoring a specific snapshot. Retain only verified recovery points after successful maintenance and monitor disk usage.

## First run

Complete [DNS and firewall setup](production.md#1-set-up-dns-and-firewall-rules). From a reviewed checkout, run `make deploy` for a fresh host. With only the `deploy/` directory copied to `/opt/tunnl`, use the equivalent command below.

```sh
cd /opt/tunnl
python3 ops/launch.py deploy
```

If `.env` is missing, the interactive wizard asks for a versioned image, TLS setup and optional OIDC. It generates separate admin and metrics tokens. For manual TLS, prepare `certs/fullchain.pem` and `certs/privkey.pem` first. Keep a restricted recovery copy of the environment. The wizard never replaces an existing file.

To prepare without starting listeners, run `python3 ops/setup.py` separately and then `python3 ops/launch.py validate` in the deployment directory. From the repository root, `make validate` uses `deploy/.env`. Use a file with mode 0600, one assignment per line, and an explicit `TUNNL_IMAGE`. Prefer the [verified release digest](releases.md#verify-a-signed-release). The helper rejects `latest` and placeholder domains. It uses cached images when available and can pull a missing image from an explicit registry. Build or pull local tags first.

Validation resolves Compose settings, checks port exposure and runs the image's configuration check on temporary storage with external networking disabled. It mounts manual certificates read-only and leaves live SQLite storage untouched. Validate DNS, provider credentials and the actual database separately. An initial deploy also waits up to four minutes for container health. Repeating the command against the same healthy configuration leaves the container intact. Configuration drift, an unhealthy container or a retained data volume requires investigation. Preserve existing volumes and use [the upgrade and recovery procedure](#deploy-restore-and-rollback) for existing installations.

Open an SSH tunnel to host loopback port 9090. Retrieve the admin token from your secrets manager. Keep port 9090 and the Compose network private. The wizard binds the published port to loopback, while the listener inside the container accepts other clients on its network. Restrict Docker access to trusted administrators.

## Encrypted, scheduled snapshots

`ops/relay.py backup` opens the live SQLite database on a read-only mount, takes a consistent online backup including committed WAL pages, copies ACME state without locks and checks SQLite integrity. A short-lived Docker volume holds the snapshot while [restic](https://restic.readthedocs.io/en/stable/030_preparing_a_new_repo.html) sends it to the configured encrypted repository. Keep enough disk space for the copy. Encrypt host storage. A hard interruption can leave staging volumes on disk.

Use a dedicated **off-host** repository for each environment. Have the secrets manager provision the following files with mode 0600 under `/etc/tunnl/backup` with directory mode 0700.

| File | Contents |
| --- | --- |
| `repository` | One restic location such as `s3:s3.us-east-1.amazonaws.com/private-bucket/relay` |
| `password` | A long random restic password. Escrow a recovery copy separately. |
| `credentials` | Docker env file with storage credentials only. For S3 supply `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_DEFAULT_REGION`. |

Configure restricted storage access, versioning and independent retention against accidental deletion. Keep a separate backup of `.env`, the pinned release digest and Compose files, manual certificates and the restic credential set. These are deliberately excluded from data snapshots. Never commit them. Verify DNS and manual TLS paths before restoring.

```sh
cd /opt/tunnl
python3 ops/relay.py init     # once, in a new repository
python3 ops/relay.py backup
python3 ops/relay.py snapshots
python3 ops/relay.py check
install -m 0644 ops/tunnl-backup.service ops/tunnl-backup.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now tunnl-backup.timer
systemctl list-timers tunnl-backup.timer
```

The timer runs every six hours with up to five minutes of jitter. Page an operator on a failed service or a missing snapshot after seven hours. Use a separate maintenance identity to review `restic forget --dry-run --keep-daily 14 --keep-weekly 8 --keep-monthly 6`. Apply your retention policy after reviewing the selection. Prune outside the backup window. Run `check` weekly and a full [restore drill](https://restic.readthedocs.io/en/stable/050_restore.html) monthly. A successful upload alone does not establish recovery time.

## Deploy, restore and rollback

Use the helper in the project directory without shell overrides. It expects automatic Compose file discovery, takes a project lock and manages `docker-compose.override.yml`. It rejects unmanaged overrides. Do not mix it with the installer updater or use `docker compose -f docker-compose.yml` by itself afterward. That skips the active volume selection. For custom layouts follow the [manual backup and restore runbook](production.md#5-back-up-and-restore).

1. Schedule a maintenance window, drain traffic and block new writes at ingress. Allow required certificate validation. Back up first. Check out-of-band access, free disk space, storage permissions and availability of both image digests.
2. Use a verified registry digest, including the `sha256:` prefix. Save the original volume name in the change record.
3. Upgrade with `deploy`, or restore an explicitly selected snapshot with `restore`. Use a matching binary and credentials. Drill on a fresh isolated VM first. Keep external effects such as billing and email disabled during drills.

```sh
cd /opt/tunnl
python3 ops/relay.py backup
python3 ops/relay.py deploy "$IMAGE_BY_DIGEST"

# Recovery alternative, deliberately replaces the selected live dataset
python3 ops/relay.py snapshots
python3 ops/relay.py restore "$SNAPSHOT_ID" "$IMAGE_BY_DIGEST" --confirm "$BASE_DOMAIN"
```

Deploy stops the relay, copies the closed database and ACME directory to a fresh volume, checks the candidate configuration, then starts it and waits for health. Restore verifies restic data and SQLite on the new volume before cutover. A failed switch with a previous healthy service automatically reinstates its local image and untouched volume. A fresh-host restore has no previous service. If a switch is interrupted after the relay stops, inspect the saved `.relay-rollback.json` and run the following command only when you intend to revert writes made since the switch.

```sh
python3 ops/relay.py recover --confirm "$BASE_DOMAIN"
```

Reconcile compromised or revoked credentials, user deletions, token rotations and external account changes before reopening ingress. Verify public readiness, admin access, a named tunnel, WebSocket upgrade and certificate renewal state. The rollback point covers one previous service. Retain the prior image, the original volume and a verified off-host backup until the change is accepted. Review `docker volume ls --filter label=tunnl.project` and remove obsolete volumes individually after verifying they are unused. Never prune blindly.

## Observability

The [monitoring directory](../deploy/ops/monitoring) contains importable configurations.

- Run Prometheus on a separate local port such as `127.0.0.1:9091`. Copy `relay.yml` and `alerts.yml` into its config directory. Set `/etc/prometheus/tunnl.token` to the raw token of the `metrics` role from `TUNNL_ADMIN_USERS`. Allow only Prometheus to read it. Install node_exporter on loopback port 9100.
- On a separate machine, run blackbox_exporter on loopback 9115 and Prometheus with `external.yml` and `alerts.yml`. Configure DNS for `status.<base-domain>`, replace the example target and verify the HTTPS readiness endpoint from outside the network. Test alert delivery by disabling a staging canary.
- Run Alertmanager on loopback 9093 with `alertmanager.yml` and put your incident receiver's private webhook URL in `/etc/alertmanager/oncall.url`. Import `grafana.json` in Grafana and select the relay Prometheus source.
- For central error logs, add `logging: {driver: journald, options: {tag: tunnl}}` to the relay service. Set the static HTTPS URL of your newline-delimited JSON collector in `vector.toml`. Run Vector on the host with a [secret file](https://vector.dev/docs/reference/configuration/secrets/) at `/etc/vector/secrets/tunnl-token` readable only by the agent. It ships message, level, host and timestamp only. Restrict local journal access and retention too.

The example rules alert on scrape loss, public readiness failure, TLS expiry within 14 days, persistent relay errors, more than 50 limited requests per five minutes, billing refresh errors, sustained egress over 10 MiB/s, disk below 15%, available RAM below 10%, and CPU over 90%. Adjust thresholds after observing your actual baseline. Configure a separate provider budget alert for network transfer and storage. Validate the example configs and alert fixtures with `sh deploy/ops/monitoring/check.sh`.

## Release evidence and incident handling

For a candidate, record commit, digest, host size, affected platforms, UTC interval, latency, throughput, error count, peak CPU, memory, bandwidth, disk and observed time to recover. CI exercises encrypted backup, restore and a failed deployment with disposable local data. Rehearse on real staging storage and TLS using the [release checklist](releases.md#before-publishing-stable). Test HTTP uploads, browser WebSocket hot reload, client network loss, UDP restrictions, old clients, quota enforcement and revocation during active sessions.

Use a dedicated staging tenant with approved limits, a small fixed response (under 1 MiB) and known traffic budget. The canary sampler sends GETs, requires HTTP 200 and never follows redirects. Start at two requests/s, then increase gradually. Stop on errors, resource pressure, unexpected charges or elevated latency. It exits unsuccessfully on non-200s, fewer than 95% of requested samples or excessive p95 latency.

```sh
python3 ops/soak.py https://canary.example.org/health --confirm-host canary.example.org --seconds 60
python3 ops/soak.py https://canary.example.org/health --confirm-host canary.example.org --seconds 3600 --rate 5 --workers 8
```

| Incident | First response | Before recovery |
| --- | --- | --- |
| Readiness or TLS outage | Check external DNS, certificate expiry, host status and local admin health. Freeze deploys. | Verify readiness from two networks and a fresh client connection. |
| Storage pressure | Pause nonessential writes. Check snapshot age, WAL growth and retained volumes. | Recover space without removing active state. Verify database integrity on a copy. |
| Suspected compromise or abuse | Suspend the account, preserve restricted audit evidence, isolate the affected service and rotate exposed credentials. | Review access and old snapshots. Confirm revoked credentials remain unusable. |
| Failed migration | Block ingress and retain logs. Verify rollback selected the previous image and volume. | Reconcile changed data, rehearse a corrected migration on a copy and record interruption time. |

Record the incident timeline, affected users, actions, owner and follow-up checks. Keep credentials, raw request content and customer data out of public issue trackers.
