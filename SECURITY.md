# Security policy

## Supported versions

tunnl is pre-1.0. Security fixes are applied to the latest release.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's security advisory interface rather than opening a public issue.

## Operator guidance

- Generate a distinct high-entropy client token for each person.
- Persist and back up the ACME storage directory, or provide manual certificates and private keys through read-only mounts or a secret manager.
- Never use `--insecure` outside local development.
- Restrict the server firewall to required ingress ports.
- Keep the optional private admin listener on loopback. For remote access, use the HTTPS admin hostname or an SSH tunnel.
- Keep `TUNNL_ADMIN_TOKEN` separate from client tokens and generate it with `tunnld generate-admin-token`.
- Scope `TUNNL_CLOUDFLARE_API_TOKEN` to Zone Read and DNS Write for only the managed zone. Never use a global API key.
- Back up the SQLite database and its associated WAL state using a SQLite-aware snapshot procedure.
- Apply request limits and upstream abuse protection before operating a public anonymous service.

Bootstrap credentials bypass customer limits. Managed credentials have their own optional limits. Keep them restricted to trusted users. The [optional account portal](docs/hosting.md) adds verified identities, quotas, operator suspension and a bounded audit log. Tunnels are publicly reachable by default. [Configure visitor access](docs/management.md) before publishing a sensitive app. Review the [launch checklist](docs/hosting.md#before-opening-registration) and test isolation and abuse response before opening registration to untrusted users.
