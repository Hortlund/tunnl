# Configuration reference

The table covers environment variables for the client and relay. For the settings passed to the Docker container, see the Compose file and example environment. [Compose service](../deploy/docker-compose.yml) · [Example environment](../deploy/.env.example)

| Environment variable | Default | Purpose |
| --- | --- | --- |
| `TUNNL_AUTH_TOKENS` | empty | Comma-separated bootstrap client tokens accepted by `tunnld` |
| `TUNNL_BASE_DOMAIN` | `tunnl.at` | Public wildcard domain |
| `TUNNL_DATABASE` | `.data/tunnl.db` | SQLite database path |
| `TUNNL_HTTP_ADDR` | `:8080` | Public HTTP listener |
| `TUNNL_HTTPS_ADDR` | `:8443` | Public HTTPS listener |
| `TUNNL_QUIC_ADDR` | `:8443` | QUIC/UDP relay listener |
| `TUNNL_PUBLIC_PORT` | `8443` | Port included in generated URLs |
| `TUNNL_TLS_CERT` | empty | TLS certificate path. Defaults to an ephemeral certificate in development. |
| `TUNNL_TLS_KEY` | empty | TLS private key |
| `TUNNL_REQUIRE_TLS` | `false` natively, `true` in Compose | Require ACME or a supplied TLS certificate and key |
| `TUNNL_ACME` | `false` | Automatically obtain and renew a Let's Encrypt wildcard certificate through Cloudflare DNS-01 |
| `TUNNL_ACME_EMAIL` | empty | Let's Encrypt ACME account email; required when ACME is enabled |
| `TUNNL_ACME_STORAGE` | `.data/acme` | Persistent ACME account, key, and certificate storage |
| `TUNNL_ACME_STAGING` | `false` | Use Let's Encrypt staging for a dry run; its certificates are not publicly trusted |
| `TUNNL_SERVER` | `relay.tunnl.at:443` | Client relay address |
| `TUNNL_TOKEN` | required | Client authentication token |
| `TUNNL_CA_CERT` | empty | Relay CA bundle for staging or a private CA |
| `TUNNL_RESPONSE_HEADER_TIMEOUT` | `0` | Maximum wait for local response headers. Zero disables the timeout. |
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

Enable `TUNNL_TRUST_PROXY_HEADERS` only when direct access to the origin is restricted to a trusted proxy. Enabling it on a publicly reachable origin allows callers to spoof forwarding metadata.
