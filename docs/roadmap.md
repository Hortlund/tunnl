# tunnl product roadmap

## 1. Verify WebSocket previews on a deployed relay

Test [WebSocket forwarding](client.md#websocket-previews) from a second device through the public HTTPS endpoint. Edit a Vite module and confirm the browser applies the update over the public `wss://` URL without falling back to the local dev server. Repeat through any reverse proxy used in production.

The [integration suite](../integration/websocket_test.go) covers local forwarding. Use the [release checklist](releases.md#before-publishing-stable) for published builds and upgrade testing.

## 2. Explain individual requests

**Give each active tunnel a details view** in the [admin panel and CLI](admin.md). Show recent requests, last activity, latency and the difference between an upstream HTTP error, a client that cannot reach its app, and a relay stream failure. Start with the existing [response-source signal](../internal/protocol/protocol.go). Label unknown outcomes for older clients.

Keep a bounded in-memory history with a global memory cap. Store method, status, duration, byte counts and outcome only. Exclude bodies, paths, query strings, headers and credentials. Show how long the history lasts. Add optional, low-cardinality Prometheus counters for operators who already run monitoring.

**Ship when** two simultaneous previews can be diagnosed independently. In a scripted test, one app returns 502, another is stopped, and a visitor cancels an upload. The operator can distinguish the three outcomes without inspecting payloads. Test memory use during rapid tunnel churn.

## 3. Make team access manageable

**Start with token rotation.** Show the affected active tunnels and reservations before revocation. Give managed credentials a stable owner identifier and rotate secrets without releasing names. Plan a reversible migration for existing token hashes and an explicit policy for bootstrap tokens. Keep a minimal operator audit trail without storing secrets.

Next, pilot opt-in visitor access controls for previews, token expiry, per-token tunnel limits and request limits. Treat webhook endpoints separately so a browser sign-in page cannot silently break deliveries. Keep deployments limited to trusted operators and clients until the [security requirements](../SECURITY.md) for broader use are met.

**Ship when** a rotated token can reclaim its original names, the old token cannot reconnect, and another owner cannot claim those names during the change. Verify existing deployments retain their behavior after upgrading.

## Onboarding follow-up

- [ ] **Validate with five first-time users** on a provisioned relay. Start timing when each participant opens the empty dashboard. Stop at their first successful public HTTPS response. Aim for four successes within two minutes. Record opt-in timings and where people needed help, without collecting credentials, URLs or automatic telemetry.

## What would change the order?

| Signal | Decision |
| --- | --- |
| Two or more independent pilot teams cannot connect because UDP is blocked | Prioritize a TLS fallback for the client-to-relay connection. Browser WebSockets still depend on QUIC between the client and relay. Test both transports against the same streaming and reconnect suite. |
| Teams cannot share a preview without access restrictions | Pull visitor access controls forward. Keep unauthenticated sharing an explicit choice for protected projects. |
| Operators repeatedly need branded URLs | Prototype custom domains with ownership verification, certificate renewal and safe removal before adding another DNS provider. |
| A measured single-node limit or availability requirement blocks adoption | Benchmark the [current relay](architecture/0001-foundation.md) before introducing PostgreSQL or multi-node routing. A shared database alone cannot route a request to a live QUIC session on another node. |

Defer raw TCP forwarding until a concrete non-HTTP workflow justifies public port allocation and additional abuse controls. Defer request replay until there is a consent, retention and redaction design for sensitive webhook payloads.
