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
| `TUNNL_PUBLIC_PORT` | `8443` natively, `443` in Compose | Public HTTPS port included in generated URLs |
| `TUNNL_PUBLIC_QUIC_HOST` | `relay.<base-domain>` | DNS hostname advertised for QUIC. The label immediately below the base domain is reserved from tunnel use, including for nested hosts. Automatic ACME requires one label under the base domain. A manual certificate must cover any explicit hostname. With accounts enabled, the relay also checks the default hostname when no override is set and always checks `www.<base-domain>`. |
| `TUNNL_PUBLIC_QUIC_PORT` | Same as `TUNNL_PUBLIC_PORT` | Public UDP port advertised to clients. Leave empty to inherit the HTTPS port or set 1–65535. Compose forwards this port to UDP 8443 in the container. |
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
| `TUNNL_ADMIN_USERS` | empty | Additional [operator roles](management.md#operator-roles-and-offboarding) and credentials |
| `TUNNL_AUDIT_DAYS` | 90 | Audit event retention in days, 1–3650, capped at 10,000 events |
| `TUNNL_ABUSE_MODE` | `observe` | [Visitor protection](management.md#automatic-visitor-protection) mode, one of off, observe or block |
| `TUNNL_ABUSE_FAILURES` | 20 | Access and rate denials per minute per visitor and connection, 1–1000000 |
| `TUNNL_ABUSE_REQUESTS` | 0 | All requests per minute per visitor and connection, 0 disables the volume threshold, maximum 1000000 |
| `TUNNL_ABUSE_COOLDOWN` | `5m` | Temporary visitor block duration, 1s–1h |
| `TUNNL_CHECK_UPDATES` | `false` | Check GitHub for a newer relay release at startup and hourly on versioned builds. Updates remain manual. |
| `TUNNL_TRANSPORT` | `auto` | Client transport, one of auto, quic or tcp |
| `TUNNL_ADMIN_ALLOW_REMOTE` | `false` | Permit an explicitly protected non-loopback admin bind |
| `TUNNL_ADMIN_TRUSTED_PROXIES` | empty | Proxy IP addresses or CIDRs trusted to forward the admin client IP |
| `TUNNL_ADMIN_URL` | `http://127.0.0.1:9090` | Admin API URL used by `tunnld admin` commands |
| `TUNNL_CLOUDFLARE_API_TOKEN` | empty | Scoped credential used for automatic ACME and optional DNS reconciliation |

## Optional account portal

See the [hosting guide](hosting.md) for provider setup and operational limits.

| Environment variable | Default | Purpose |
| --- | --- | --- |
| `TUNNL_ACCOUNTS` | empty | Disable the portal, or set `private` or `open` |
| `TUNNL_OIDC_ISSUER` | empty | HTTPS OpenID Connect issuer |
| `TUNNL_OIDC_CLIENT_ID` | empty | Confidential client ID |
| `TUNNL_OIDC_CLIENT_SECRET` | empty | Confidential client secret |
| `TUNNL_ALLOWED_EMAILS` | empty | Required comma-separated verified addresses for private mode only |
| `TUNNL_ACCOUNT_LIMIT` | 5 | Per-account maximum for each of simultaneous tunnels and reserved names, 1–100 |
| `TUNNL_ACCOUNT_RPS` | 25 | Requests/s per account with one second of burst, 1–10000. At most 64 concurrent requests including WebSockets. |
| `TUNNL_CUSTOM_DOMAINS` | `false` | Enable [verified external hostnames](management.md#bring-a-hostname) with ACME and public TCP 443 |
| `TUNNL_ACCOUNT_MONTHLY_BYTES` | 0 | Outbound bytes per UTC calendar month, 0 for unlimited, maximum 10¹⁵ |
| `TUNNL_ACCOUNT_EGRESS_MIB` | 8 | Response payload MiB/s per account across HTTP and WebSockets with one second of burst, 1–1024. Zero selects the default. |

These limits apply to portal credentials. Egress pacing excludes headers, uploads and protocol overhead. It is not a monthly spending cap. Generate separate high-entropy credentials for trusted operators. Classic reservations use token hashes. Portal reservations use stable account IDs.

## Forwarding headers

Enable `TUNNL_TRUST_PROXY_HEADERS` only when direct access to the origin is restricted to a trusted proxy. Enabling it on a publicly reachable origin allows callers to spoof forwarding metadata.
