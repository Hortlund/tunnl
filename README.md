# tunnl

tunnl gives a local web app or API a public HTTPS URL through a relay you host. Use it to share a preview, receive webhooks, or test a feature branch from another device.

Run the relay, `tunnld`, on a server with a domain you control. Run the `tunnl` client on the machine that can reach your app. The client prints the public URL.

- **Share a temporary link** for a quick test. It expires when the tunnel disconnects.
- **Keep a named subdomain** for a demo or service you return to.
- **Save a project profile** to start its frontend, API, or other tunnels together.
- **Give each developer a client token** and manage tokens and reserved names in the optional admin panel.

## Get started

Start your local app on port 3001. Replace `relay.example.com:443` with your relay address and use the client token saved for that relay or set `TUNNL_TOKEN` in your shell. This example shares the app at the `demo` subdomain of your relay.

```bash
tunnl --server relay.example.com:443 --port 3001 --domain demo
```

[Install and configure the client](docs/client.md) · [Host your own relay](docs/production.md) · [Try it locally](docs/development.md#run-locally)

## Guides

| Guide | What it covers |
| --- | --- |
| [Client guide](docs/client.md) | Install the CLI, save project profiles, and choose temporary or reserved URLs |
| [Server deployment](docs/production.md) | Docker Compose, DNS, TLS, updates, rollback, and backups |
| [Admin panel and CLI](docs/admin.md) | Client tokens, reserved names, relay status, and Cloudflare DNS |
| [Configuration reference](docs/configuration.md) | Environment variables and defaults |
| [Development](docs/development.md) | Local setup and tests |
| [Product roadmap](docs/roadmap.md) | v0.2.0 release checklist and priorities for the next three months |
| [Architecture](docs/architecture/0001-foundation.md) | Protocol and deployment decisions |
| [Release guide](docs/releases.md) | Build and publish versioned binaries and server images |
| [Security](SECURITY.md) | Protect a deployment and report vulnerabilities |

[Download binaries and checksums from GitHub Releases](https://github.com/Hortlund/tunnl/releases).

## License

[MIT](LICENSE)
