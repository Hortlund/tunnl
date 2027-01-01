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

## Automated upgrade rehearsals

The [fixture inventory](../deploy/upgrade_fixtures.json) pins archive SHA-256 values and multi-platform image digests from published releases. CI verifies the client archive before running it and uses throwaway home directories, credentials, Docker projects and volumes.

| Rehearsal | Checks |
| --- | --- |
| v0.1.0 and v0.3.0 to the candidate | Old and new clients each connect to the previous relay and the upgraded relay. Each session verifies a GET and a streamed 256 KiB POST echo. The installer preserves saved settings and profiles. |
| Restart and recovery | The relay keeps reservations, token and DNS state, a second update is a no-op, the browser exercises admin revocation, then an isolated restore runs the previous image with matching data. |
| Shipped v0.2.1 to shipped v0.3.0 | The running CLI updates itself from GitHub. Its replacement must match the pinned archive before it runs again. The test verifies a repeat update, saved profile, credentials and Windows backup. |
| Current candidate | The Go suite exercises replacement of a running test executable with local release fixtures, including on Windows. The published upgrade pair is a separate regression test. |

Run `python3 scripts/compatibility.py self-update` with Python 3.11+ and curl on Linux, macOS or Windows. This downloads actual release assets. For the full installer, relay and browser rehearsal on Linux or macOS, use Docker, Go, Node and Chrome. Adjust the browser path if needed.

```sh
fixture=$(mktemp -d)
npm install --prefix "$fixture" --ignore-scripts --no-save playwright@1.66.1
NODE_PATH="$fixture/node_modules" TUNNL_SMOKE_CHROMIUM="$(command -v google-chrome)" make compatibility
```

When 1.x clients ship, add the oldest supported and latest stable pins to the fixture inventory from independent release verification, then include those versions in the relay matrix. Keep the pre-1.0 fixtures. Run candidate-specific checks from the [release runbook](releases.md#before-publishing-stable) before promoting.

## Upgrading safely

Run `tunnl --version` before using unfamiliar commands on old binaries. Follow the [upgrade instructions](releases.md#upgrading-from-v010) for 0.1.0. Back up profiles privately. Test the relay in isolation, migrate the relay first, validate an old client and then update clients. Keep the rollback snapshot offline until credential changes are reconciled. The current schema is 10.
