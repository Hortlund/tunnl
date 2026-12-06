# Develop tunnl

The client and relay are separate binaries built from the same Go codebase. Clients connect to the relay over encrypted, multiplexed QUIC streams. The relay uses SQLite to persist client tokens and name reservations.

## Run locally

Build both programs from the repository root.

```bash
make build
```

Start a local service on port 3001, then start the relay with a development certificate.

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

Connect the client. The self-signed development certificate requires `--insecure`.

```bash
TUNNL_TOKEN=local-development-token \
  ./bin/tunnl \
  --server localhost:18443 \
  --insecure \
  --port 3001 \
  --domain demo
```

Send a request through the plain HTTP ingress.

```bash
curl -H 'Host: demo.tunnl.test' http://127.0.0.1:18080
```

TCP and UDP can share the same numeric port, so production maps both HTTPS/TCP and QUIC/UDP to port 443.

## Checks and releases

```bash
make test
make test-race
make lint
make smoke  # Requires Docker and Compose 2.17.0 or later
```

Run the **Release** workflow to build a prerelease, publish a stable release, or promote a tested candidate. CLI versions and image tags omit the Git tag's `v` prefix. See the [release runbook](releases.md) for dry runs, candidate fixes, promotion, and recovery.

## Reliability model

- Independent QUIC streams carry separate requests.
- The client retries dropped connections with exponential backoff and jitter.
- QUIC keepalives and application heartbeats detect dead sessions.
- The server expires clients that stop sending heartbeats.
- A connection to an active reserved name with the same token replaces the older connection.
- Reservations survive disconnects and process restarts.
- The proxy does not buffer whole request or response bodies.
- Shutdown drains HTTP listeners before the server exits.
- Release builds embed protocol and application versions.

## Roadmap

1. WebSocket-over-TLS fallback for networks that block UDP.
2. Raw TCP forwarding using allocated public ports.
3. WebSocket upgrade tunneling and expanded HTTP integration tests.
4. Public tunnel rate limiting, Prometheus export, and abuse controls.
5. User-owned custom domains and automated validation.
6. PostgreSQL and multi-node routing if horizontal scaling becomes necessary.

The architecture records describe the design decisions behind the relay. [Protocol and deployment](architecture/0001-foundation.md) · [Admin control plane](architecture/0002-admin-control-plane.md) · [Wildcard TLS](architecture/0003-automatic-wildcard-tls.md)
