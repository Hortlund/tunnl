# Troubleshooting

## Setup stops before sharing

Check `tunnl --help` for `setup` before using it. [Upgrade from v0.1.0](releases.md#upgrading-from-v010) first because unknown commands can start a saved tunnel on that release.

- **No interactive terminal.** Run `tunnl setup` with terminal input and error output. In CI, pipe a secret to `tunnl configure --server HOST:PORT --port PORT --token-stdin` and replace the placeholders.
- **Environment conflict.** Clear `TUNNL_SERVER` or `TUNNL_TOKEN` in the current shell before saving different settings. The wizard does not copy an old token to a new relay.
- **Local app unreachable.** Check the app is running on the selected port and accepts HTTP on 127.0.0.1. For a different host or HTTPS app, use `tunnl configure --to https://localhost:8443`. Run `tunnl doctor` again.
- **Settings saved but no URL.** Passing diagnostics checks connectivity only. Run `tunnl` to start sharing when ready. Check the saved target before publishing a private service.

## The relay rejects a tunnel

| Message | Recovery |
| --- | --- |
| Authentication failed | Check the relay address, device scope, expiry and account status. Replace a revoked token at the hidden `tunnl configure --server HOST:PORT` prompt. |
| Access has expired | Check the tunnel’s access deadline and the expiry on the device token. Both must permit a new connection. |
| Name reserved | Pick a different name using `tunnl names`, or use `--domain=` for a temporary URL if your token permits it. |
| Reservation limit reached | Reuse an existing reservation or release an unused one. Disconnecting leaves a named reservation in place. |
| Tunnel limit reached | Stop another active tunnel. During reconnects the client retries while the previous connection expires. |
| Tunnel replaced | Check other devices and background services for another client using this name. Stop the duplicate or give it another name. |

## The relay never connects

Run `tunnl --version`, then `tunnl doctor` on a supported build. Check the advertised relay hostname and certificate chain. Try `tunnl http --transport tcp --port 3001` with a disposable app. When the UDP port differs from the HTTPS port, set `--tcp-port` to the external HTTPS port. The relay hostname must accept direct TLS with the tunnl ALPN. Check proxies and port forwarding.

## A public request fails

| Result | Check |
| --- | --- |
| 401 or 403 | Visitor credentials, direct peer IP, HTTPS and the deny list |
| 404 | Correct domain, live connection, alias proof, account suspension and expiry |
| 429 | Request rate, concurrent streams, password attempts and remaining monthly quota |
| 502 | Reachability of the local target from the client process and the target's TLS configuration |
| 503 | Relay logs, writable database, disk space and maintenance notice |

Inspect the connection in **Tunnels → Requests**. Check upstream health from the client machine. Do not copy raw URLs, tokens or local request logs into issues.

## WebSocket hot reload fails

Open the browser's network panel and filter by WS. Confirm the handshake uses the public hostname and WSS port. Check that the dev server accepts that specific hostname. Verify the initial 101 response, edit a module and look for the updated content without a full reload. Compare direct TLS with the production proxy. Check the [client examples](client.md#websocket-previews).

## A name or certificate stops working

Check the reservation and visitor expiry, then resolve the hostname and its TXT proof from outside the relay network. A customer hostname must reach TCP 443 directly. Inspect the certificate served with the requested hostname as SNI. Rehearse issuance in staging with isolated storage. See [custom domains](management.md#bring-a-hostname).

## After an unsuccessful update

Keep ingress closed. Identify the running digest and mounted volume. Use the [rollback instructions](operations.md#deploy-restore-and-rollback), then verify accounts, current tokens and a canary request before routing customers back.
