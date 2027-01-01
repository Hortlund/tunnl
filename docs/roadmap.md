# tunnl product roadmap

## 1. Verify WebSocket previews on a deployed relay

Test [WebSocket forwarding](client.md#websocket-previews) from a second device through the public HTTPS endpoint. Edit a Vite module and confirm the browser applies the update over the public `wss://` URL without falling back to the local dev server. Repeat through any reverse proxy used in production.

The [integration suite](../integration/websocket_test.go) covers local forwarding. Use the [release checklist](releases.md#before-publishing-stable) for published builds and upgrade testing.

## 2. Verify account signup on staging

Use the [hosting checklist](hosting.md#before-opening-registration) with the actual OIDC provider. Verify account isolation, quotas, suspension, credential rotation and an isolated restore. Measure single-node capacity and bandwidth use. Rehearse abuse reports, takedowns, data removal and support.

Keep tunnel and management features in this public project. Separate hosting integrations can set operator-defined limits through the same account interfaces.

## 3. Extend operator controls

The [panel and CLI](admin.md#diagnose-and-manage-access) now expose bounded request history, managed token rotation, account suspension, recent access events and authenticated Prometheus metrics.

- Publish example alert rules for quota rejections and resource pressure.
- Add expiry and individual limits to classic managed credentials. Support multiple independently revocable devices per portal account.
- Pilot opt-in visitor authentication on named previews. Keep webhook behavior explicit. Test HTTP, uploads, browser WebSockets and non-browser callers.
- Automate customer offboarding, audit export and retention policies. Protect abandoned names from accidental reassignment.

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
