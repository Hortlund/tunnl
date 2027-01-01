# Develop tunnl

The client and relay are separate binaries built from the same Go codebase. Clients connect to the relay over encrypted, multiplexed QUIC streams or TLS over TCP with yamux. The relay uses SQLite to persist client tokens and name reservations.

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

The Linux AMD64 [CI job](../.github/workflows/ci.yml) also runs `python3 deploy/upgrade_smoke.py IMAGE OLD_CLIENT NEW_CLIENT`. Supply a locally built image, the verified v0.1.0 client and a client built from the checkout. Use Compose 2.35 or later. Set `NODE_PATH` to a directory containing Playwright and `TUNNL_SMOKE_CHROMIUM` to your Chrome or Chromium executable. The rehearsal uses temporary Compose projects, loopback ports and disposable credentials. It adapts the installer's host checks and image source in memory so it can test an unpublished build. The published release still needs a staging upgrade with the original installer.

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

The [product roadmap](roadmap.md) tracks preview testing, request history, team access and the onboarding trial.

The architecture records describe the design decisions behind the relay. [Protocol and deployment](architecture/0001-foundation.md) · [Admin control plane](architecture/0002-admin-control-plane.md) · [Wildcard TLS](architecture/0003-automatic-wildcard-tls.md)

## Searchable documentation

Run `make docs` with Python 3 and venv support. Open `dist/docs/index.html` directly or serve the output from a static web server. The site uses local assets, a client-side search index and no analytics. Press `/` to focus search. Pages come from the project Markdown files. The CI documentation artifact contains the tested site. Run `node site/test.cjs` after building with Playwright available on NODE_PATH and TUNNL_SMOKE_CHROMIUM pointing to Chrome.

### Publish the guides

The [documentation workflow](../.github/workflows/docs.yml) is manual. Set the repository's Pages source to GitHub Actions and restrict the `github-pages` environment to `main` before using it. See [GitHub's Pages workflow guide](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages). Run **Publish documentation** on the reviewed main commit. The job builds the same static files as `make docs`, tests search and navigation in Chromium and uploads only `dist/docs`. Check the published URL and mobile navigation after a deployment. Ordinary CI builds a downloadable copy without publishing.

### Exercise first share in Chromium

With Playwright installed in a separate directory, set `NODE_PATH` to its node_modules directory and `TUNNL_SMOKE_CHROMIUM` to the Chrome executable. Run `TUNNL_PORTAL_BROWSER=1 go test -count=1 -run '^TestPortalBrowser$' ./internal/server`. The browser uses disposable HTTPS accounts on loopback. The account lifecycle integration test also checks progress with a real tunnel and a simulated identity provider.
