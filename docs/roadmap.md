# Road to 1.0

The shared [client](client.md), [access controls](management.md) and [operating tools](operations.md) are available in source. Keep tunnel and management features in this public project. Hosting integrations can set operator-defined limits through the same account interfaces.

## Automated verification

CI exercises the account lifecycle with a local identity provider. The [performance workflow](performance.md) exercises browser hot reload, fallback, resource growth and HTTP and WebSocket budgets. The [release workflow](releases.md) prepares provenance and a software inventory. Test the exact final commit before publishing.

## Remaining release checks

Record the build SHA, environment, date, results and any failure follow-up for each check in the candidate release notes.

- [ ] On staging, verify a browser preview from a second device. Edit a Vite module and confirm hot reload uses the public WebSocket URL. Repeat with UDP blocked and after reconnecting. Include uploads, webhooks, long streams and visitor denials.
- [ ] Exercise the [portal launch checks](hosting.md#before-opening-registration) with a real OIDC provider. Confirm account isolation, lost-device revocation, suspension, offboarding and abuse response. Verify custom hostname issuance, renewal and removal with staging ACME.
- [ ] Run a representative sustained load test on the target VM. Record throughput, latency, disk growth, cost and error rates. Confirm an external probe detects failure and an operator receives alerts.
- [ ] Restore an encrypted off-site backup in isolation and rehearse a failed upgrade. Record recovery time and potential data loss. Confirm no revoked credentials work when ingress reopens.
- [ ] Complete an independent security review and resolve outstanding release findings. Follow the [candidate and stable release checklist](releases.md#before-publishing-stable) with signed-off build evidence for supported platforms.
- [ ] Validate onboarding with five first-time users on a provisioned relay. Time from an empty dashboard to a successful public HTTPS response. Aim for four successes within two minutes. Record opt-in timings locally using `python3 scripts/pilot.py /private/path/pilot.json`. Use a new file outside the checkout. The tool records times, completion and a fixed obstacle category. Keep URLs, names and credentials out of the results.

## Later

Revisit multi-node routing when measured single-node capacity or availability warrants it. A shared database alone cannot route requests to a live session on another node. Defer raw TCP forwarding until a concrete workflow warrants public port allocation and abuse controls. Request replay needs a separate consent, retention and redaction design.
