# tunnl

tunnl gives a local web app or API a public HTTPS URL through a relay you host. Use it to share a preview, receive webhooks, or test a feature branch from another device.

Run the relay, `tunnld`, on a server with a domain you control. Run the `tunnl` client on the machine that can reach your app. The client prints the public URL.

- **Share a temporary link** for a quick test. It expires when the tunnel disconnects.
- **Keep a named subdomain** for a demo or service you return to.
- **Save a project profile** to start its frontend, API, or other tunnels together.
- **Protect named previews** with a password, IP filters or an expiry, and connect your own hostname.
- **Connect over QUIC** with automatic TLS over TCP fallback when UDP is blocked.
- **Give each developer a client token** and manage tokens and reserved names in the optional admin panel.

[Enable the account portal](docs/hosting.md) for team access or open registration with verified email. Self-hosting includes the full relay, WebSocket support, name reservations, token management, quotas and operator dashboard. You choose the limits. The default installation works without a sign-in provider.

## Get started

Run `tunnl --version` first. Diagnostics require v0.3.0 or newer. On v0.1.0, unknown commands can make your saved app public. [Reinstall the client](docs/releases.md#upgrading-from-v010) before continuing on that version.

With a build that lists `setup` in its help, run `tunnl setup` for interactive configuration, connectivity checks and an optional first share. The [account portal](docs/hosting.md#first-share) tracks your progress.

Start your local app on port 3001. In the relay admin panel, open **Access** to create a client token. Replace `relay.example.com:443` with your relay address and enter the token at the prompt.

```bash
tunnl configure --server relay.example.com:443 --port 3001
```

With v0.3.0 or later, run [`tunnl doctor`](docs/client.md#check-a-connection) to check your setup before sharing. Run `tunnl http --domain=` when you're ready to make the app public. Open the printed HTTPS URL to verify it. The temporary link expires when you disconnect.

[Install and configure the client](docs/client.md) · [Host your own relay](docs/production.md) · [Try it locally](docs/development.md#run-locally)

## Run a relay on a VPS

Use a regular Linux VPS with Docker Compose, a domain, and direct TCP and UDP access. On OVHcloud, use a standard VPS with a public IPv4 address. Follow the [installation and maintenance guide](docs/operations.md#routine-maintenance) for the firewall, private admin connection, backups and one-command updates.

To rehearse v1.0.0-rc.1 from a clean checkout, run `make rc-check`. This builds and checks the local client and server, runs container, backup and rollback tests and scans the image. Nothing is published. See [candidate verification](docs/releases.md#local-candidate-rehearsal) before distributing builds.

## Guides

Build the [searchable documentation](docs/development.md#searchable-documentation) with `make docs` or download the documentation artifact from CI. Open `dist/docs/index.html` locally.

| Guide | What it covers |
| --- | --- |
| [Client guide](docs/client.md) | Install the CLI, save project profiles, and choose temporary or reserved URLs |
| [Server deployment](docs/production.md) | Docker Compose, DNS, TLS, updates, rollback, and backups |
| [Account portal](docs/hosting.md) | Cloud VM setup, signup, account limits and launch checks |
| [Admin panel and CLI](docs/admin.md) | Client tokens, reserved names, relay status, and Cloudflare DNS |
| [Access controls](docs/management.md) | Visitor rules, custom domains, devices, quotas and operator roles |
| [Operations](docs/operations.md) | Setup wizard, encrypted backups, restore drills, monitoring and load testing |
| [Configuration reference](docs/configuration.md) | Environment variables and defaults |
| [Troubleshooting](docs/troubleshooting.md) | Diagnose connection, HTTP, certificate and hot reload failures |
| [Compatibility](docs/compatibility.md) | Supported behavior and safe upgrades |
| [Performance](docs/performance.md) | Regression budgets, reconnect and load testing |
| [Contributing](CONTRIBUTING.md) | Development workflow and reporting issues |
| [Development](docs/development.md) | Local setup and tests |
| [Product roadmap](docs/roadmap.md) | Launch checks, operator tooling and team access |
| [Architecture](docs/architecture/0001-foundation.md) | Protocol and deployment decisions |
| [Release guide](docs/releases.md) | Build and publish versioned binaries and server images |
| [Security](SECURITY.md) | Protect a deployment and report vulnerabilities |

[Download binaries and checksums from GitHub Releases](https://github.com/Hortlund/tunnl/releases).

## License

[MIT](LICENSE)
