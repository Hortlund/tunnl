# Version compatibility

## Policy for 1.x

Within major version 1, keep basic authenticated HTTP forwarding, named URLs and saved client configuration compatible across released 1.x clients and relays. Negotiate optional features before using them. A new required wire format or incompatible configuration change needs a major release, migration instructions and an explicit error on unsupported peers.

Test each candidate against the latest stable client and the oldest supported 1.x client once available. Include both connection directions, a reconnect and a streaming request. Record the exact versions and results with the candidate. Keep pre-1.0 upgrade fixtures as regression checks. Passing a fixture does not establish support for all pre-1.0 combinations.

| Scenario | Expected behavior |
| --- | --- |
| Older QUIC client with new relay | Keep QUIC available during migration. A TCP fallback needs an updated client. |
| New client with QUIC-only relay | Use auto or quic transport. An unavailable UDP route needs a relay upgrade. |
| WebSocket previews | Use client and relay builds supporting WebSocket negotiation. Check public WSS before relying on hot reload. |
| New management settings | Upgrade the relay first. Its embedded admin UI ships with the matching API. |
| Database downgrade | Restore the previous binary, configuration and matching pre-upgrade data together. |

## Upgrading safely

Run `tunnl --version` before using unfamiliar commands on old binaries. Follow the [upgrade instructions](releases.md#upgrading-from-v010) for 0.1.0. Back up profiles privately. Test the relay in isolation, migrate the relay first, validate an old client and then update clients. Keep the rollback snapshot offline until credential changes are reconciled. The current schema is 10.
