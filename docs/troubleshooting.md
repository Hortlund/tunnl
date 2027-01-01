# Troubleshooting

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
