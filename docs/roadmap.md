# tunnl product roadmap

**December 2026 · v0.3.0 and the next three months**

Build for a small team that runs its own relay. A developer should be able to share a working preview, see why it failed, and share it again tomorrow at the same address. An operator should be able to upgrade the relay and rotate a credential without losing the team's names.

## v0.2.0 · Reliable upgrades

**Released.** v0.2.1 also lets users check for client updates without write access to the installation directory. The admin panel ships inside `tunnld`. See the [upgrade instructions](releases.md#upgrading-from-v010) before updating a v0.1.0 client.

| Area | Included in v0.2.0 | Evidence |
| --- | --- | --- |
| Relay | Compose updates with a backup and staged validation, transactional SQLite migrations, readiness checks and more reliable stream handling | [Installer failure cases](../scripts/test_install.py), [integration tests](../integration/tunnel_test.go) and [upgrade rehearsal](../deploy/upgrade_smoke.py) |
| Client | Verified self-update, clearer connection and retry logs, rejection of mistyped commands and conflicting targets, query redaction in target displays | [Running executable replacement](../cmd/tunnl/update_test.go) and old and new clients forwarding through both relay versions |
| Admin | Copy the exact HTTPS URL, preserve keyboard focus across polls, use tables on small screens, clear domain filters and see copy feedback. CLI help keeps environment tokens private and malformed admin commands fail before changes. | [Browser rehearsal](../deploy/admin_smoke.cjs) covers login, URL copy, revocation, offline release and logout |

### Before publishing stable

The v0.2.0 checklist below records the original verification plan. Unchecked items lack recorded evidence here.

- [x] Rehearse locally with the published v0.1.0 relay and client. Check all four client and relay combinations, a repeated update, a restart, and recovery of the original token, reservation and DNS settings in a fresh volume.
- [x] Reinstall the macOS client from a local candidate archive and compare saved settings and profiles byte for byte.
- [ ] Pass the [CI matrix](../.github/workflows/ci.yml) and [release dry run](releases.md#create-and-test-a-release-candidate) on the reviewed source. Publish a candidate and verify its archives, checksums and image digest.
- [ ] Repeat the upgrade with published artifacts on a disposable Linux host with TLS. Exercise both failed preflight and failed startup. Time the interruption and [restore](production.md#5-back-up-and-restore) and record results in the runbook. Recovery after an image switch is manual.
- [ ] Verify first upgrade and subsequent self-update on Linux, macOS and Windows with published binaries, including a running Windows process. Confirm credentials and profiles survive. Promote the tested source only when all checks pass.

## After v0.2.1

Live request logs are [merged into main](https://github.com/Hortlund/tunnl/pull/49) and awaiting release. Use `--verbose` for local request rows. The remaining milestone order and timing are proposals.

### v0.3.0 · Diagnostics and onboarding

**Implementation complete.** The client, relay and admin changes are ready for release testing.

- [x] [`tunnl doctor`](client.md#check-a-connection) checks local HTTP, profile settings, DNS, QUIC and certificate trust with a shared deadline. Ambiguous UDP failures are inconclusive.
- [x] Provide redacted JSON, stable result codes and suggested fixes. Close the probe before sending a token or requesting a name.
- [x] Guide operators from the [empty dashboard to a first connection](admin.md#connect-a-client) with editable ports, a token-free configuration command and a temporary URL notice.
- [x] Test stopped apps, invalid hostnames, untrusted certificates, silent UDP and explicit protocol rejection. Verify an HTTPS response and ensure running diagnostics leaves a live session intact.

#### Onboarding follow-up

- [ ] **Validate with five first-time users** on a provisioned relay. Start timing when each participant opens the empty dashboard. Stop at their first successful public HTTPS response. Aim for four successes within two minutes. Record opt-in timings and where people needed help, without collecting credentials, URLs or automatic telemetry.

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
