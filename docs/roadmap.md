# tunnl product roadmap

**December 2026 · v0.2.0 and the next three months**

Build for a small team that runs its own relay. A developer should be able to share a working preview, see why it failed, and share it again tomorrow at the same address. An operator should be able to upgrade the relay and rotate a credential without losing the team's names.

## v0.2.0 · Reliable upgrades

**Status — implemented locally, pending release checks.** Keep client and relay upgrades independent. The admin panel ships inside `tunnld`. See the [upgrade instructions](releases.md#upgrading-from-v010) before updating a v0.1.0 client.

| Area | Included in v0.2.0 | Evidence |
| --- | --- | --- |
| Relay | Compose updates with a backup and staged validation, transactional SQLite migrations, readiness checks and more reliable stream handling | [Installer failure cases](../scripts/test_install.py), [integration tests](../integration/tunnel_test.go) and [upgrade rehearsal](../deploy/upgrade_smoke.py) |
| Client | Verified self-update, clearer connection and retry logs, rejection of mistyped commands and conflicting targets, query redaction in target displays | [Running executable replacement](../cmd/tunnl/update_test.go) and old and new clients forwarding through both relay versions |
| Admin | Copy the exact HTTPS URL, preserve keyboard focus across polls, use tables on small screens, clear domain filters and see copy feedback. CLI help keeps environment tokens private and malformed admin commands fail before changes. | [Browser rehearsal](../deploy/admin_smoke.cjs) covers login, URL copy, revocation, offline release and logout |

### Before publishing stable

- [x] Rehearse locally with the published v0.1.0 relay and client. Check all four client and relay combinations, a repeated update, a restart, and recovery of the original token, reservation and DNS settings in a fresh volume.
- [x] Reinstall the macOS client from a local candidate archive and compare saved settings and profiles byte for byte.
- [ ] Pass the [CI matrix](../.github/workflows/ci.yml) and [release dry run](releases.md#create-and-test-a-release-candidate) on the reviewed source. Publish a candidate and verify its archives, checksums and image digest.
- [ ] Repeat the upgrade with published artifacts on a disposable Linux host with TLS. Exercise both failed preflight and failed startup. Time the interruption and [restore](production.md#5-back-up-and-restore) and record results in the runbook. Recovery after an image switch is manual.
- [ ] Verify first upgrade and subsequent self-update on Linux, macOS and Windows with published binaries, including a running Windows process. Confirm credentials and profiles survive. Promote the tested source only when all checks pass.

## After v0.2.0

The order below is a proposal. Week numbers start after the stable release. The targets describe how to evaluate the work.

### 1. Make the first tunnel diagnosable · Weeks 1–2

**First feature — `tunnl doctor`.** Reuse the client's effective configuration and profile validation. Check the local target, relay DNS, certificate trust and QUIC reachability with short deadlines. Report a suspected UDP problem as inconclusive when the cause is ambiguous. Avoid claiming a name or replacing an active tunnel. Support machine-readable output with stable result codes and omit secrets.

Show the next useful action in the CLI and the admin empty state. A new operator should be able to create a token, copy a configuration command that contains no token, and verify the first connection. Explain that a temporary URL is public and expires on disconnect.

**Validate with five first-time users** on a provisioned relay. Aim for four to get a successful HTTPS response within two minutes. Test a stopped app, incorrect relay hostname, untrusted certificate and blocked UDP. Each case should give a useful next step. Collect timings in opt-in trials without adding phone-home telemetry.

### 2. Explain individual requests · Weeks 3–5

**Give each active tunnel a details view** in the [admin panel and CLI](admin.md). Show recent requests, last activity, latency and the difference between an upstream HTTP error, a client that cannot reach its app, and a relay stream failure. Start with the existing [response-source signal](../internal/protocol/protocol.go). Label unknown outcomes for older clients.

Keep a bounded in-memory history with a global memory cap. Store method, status, duration, byte counts and outcome only. Exclude bodies, paths, query strings, headers and credentials. Show how long the history lasts. Add optional, low-cardinality Prometheus counters for operators who already run monitoring.

**Ship when** two simultaneous previews can be diagnosed independently. In a scripted test, one app returns 502, another is stopped, and a visitor cancels an upload. The operator can distinguish the three outcomes without inspecting payloads. Test memory use during rapid tunnel churn.

### 3. Support live web previews · Weeks 6–8

**Forward browser WebSocket upgrades to the local app.** The [HTTP proxy](../internal/server/server.go) currently rejects upgrades. Negotiate support between peers, preserve normal HTTP handling for rejected handshakes, and test full-duplex forwarding, cancellation and shutdown. Keep older peers working with an explicit unsupported result.

**Ship when** a developer can edit a Vite project and see a remote browser hot-reload, an echo test carries text and binary messages in both directions, and closing either end releases the stream. Repeat the existing upload, streaming response and reconnect tests.

### 4. Make team access manageable · Weeks 9–11

**Start with token rotation.** Show the affected active tunnels and reservations before revocation. Give managed credentials a stable owner identifier and rotate secrets without releasing names. Plan a reversible migration for existing token hashes and an explicit policy for bootstrap tokens. Keep a minimal operator audit trail without storing secrets.

Next, pilot opt-in visitor access controls for previews, token expiry, per-token tunnel limits and request limits. Treat webhook endpoints separately so a browser sign-in page cannot silently break deliveries. Keep deployments limited to trusted operators and clients until the [security requirements](../SECURITY.md) for broader use are met.

**Ship when** a rotated token can reclaim its original names, the old token cannot reconnect, and another owner cannot claim those names during the change. Verify existing deployments retain their behavior after upgrading.

## What would change the order?

| Signal | Decision |
| --- | --- |
| Two or more independent pilot teams cannot connect because UDP is blocked | Move a TLS transport fallback ahead of WebSocket forwarding. This is the client-to-relay connection. Browser WebSockets solve a separate problem. Test both transports against the same streaming and reconnect suite. |
| Teams cannot share a preview without access restrictions | Pull visitor access controls forward. Keep unauthenticated sharing an explicit choice for protected projects. |
| Operators repeatedly need branded URLs | Prototype custom domains with ownership verification, certificate renewal and safe removal before adding another DNS provider. |
| A measured single-node limit or availability requirement blocks adoption | Benchmark the [current relay](architecture/0001-foundation.md) before introducing PostgreSQL or multi-node routing. A shared database alone cannot route a request to a live QUIC session on another node. |

Defer raw TCP forwarding until a concrete non-HTTP workflow justifies public port allocation and additional abuse controls. Defer request replay until there is a consent, retention and redaction design for sensitive webhook payloads.
