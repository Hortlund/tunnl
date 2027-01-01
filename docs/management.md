# Protect and manage tunnels

These instructions apply to builds from this checkout. See the [portal setup](hosting.md) for identity and DNS requirements and the [admin guide](admin.md) for connecting to the management listener.

## Before you share

Publishing is public by default, including on private relays. For a sensitive app, reserve a name in the portal first, open **Visitor access**, save the rules and only then connect. For an admin-managed token, reserve the name by connecting a harmless test service first. Edit **Access** on its reservation before switching to your app. Temporary names have no reservation settings.

- Set a distinct password of 12–72 bytes. Visitors use HTTPS Basic authentication with username `tunnl`. Test with `curl --user tunnl https://preview.example.com/` and enter the password at the prompt. Leave the password field empty to preserve an existing password. Confirm removal explicitly.
- The relay consumes the Authorization header for password authentication. Test webhook clients and WebSocket handshakes before sharing. Apps needing their own bearer or Basic credentials should use app authentication and optional IP restrictions. Keep webhook signature verification enabled.
- Enter up to 32 comma-separated IPv4 or IPv6 addresses or networks per list. Deny takes priority. A nonempty allow list rejects all other peers. Only the socket peer counts, regardless of forwarding headers. Use direct DNS for these hosts. A proxy can make unrelated visitors appear to have the same IP.
- Set an optional UTC expiry for the reservation's access. Changing rules disconnects live sessions. Expiry stops publishing and keeps the reservation. Use the client's `--lifetime` to end just one run.
- Use a fresh name for sensitive material. Clear previously cached content and disable intermediary caching. Protected responses request private, no-store caching. An earlier public copy can remain available.

Test denied and accepted requests from different networks. Check **Recent requests** for the current connection. Paths are reduced to a count of segments capped at six, with an overflow marker. The relay retains only a fixed media category, never the raw Content-Type.

## Bring a hostname

Enable `TUNNL_CUSTOM_DOMAINS=true` on an account relay using ACME on public TCP 443. Preserve the ACME storage volume. The relay must receive TLS handshakes directly, including the ACME TLS-ALPN challenge. Use a staging deployment and separate storage to rehearse first.

1. Reserve and protect a name. Choose a dedicated external hostname, such as `demo.example.org`, outside the relay domain. Point its DNS directly at the relay.
2. Publish the exact TXT value shown in the portal at `_tunnl.demo.example.org`. Keep the record in place. Enter the hostname in the reservation form and verify.
3. Connect the original name. Visit the custom URL over HTTPS. Certificate issuance on first use can take time. Verify both URLs enforce the same access settings.
4. The relay rechecks DNS hourly for proofs with less than 12 hours remaining. Each successful check extends verification by 24 hours. An expired proof blocks new traffic. Remove the alias in the portal before DNS cutover to stop routing immediately. Retire active sessions separately.

One external hostname can be linked per reservation. A new reservation requires a new proof. A DNS change alone does not immediately invalidate an existing proof.

## Credentials and quotas

Portal accounts have a primary credential and up to 20 named device credentials. Give each machine its own token. Use an optional UTC expiry and restrict a device to one tunnel name for automation. A scoped token cannot create a temporary tunnel. Revoke lost credentials individually. The account shares its limits across all devices.

In the admin panel use **Limits** on an account or managed token to set concurrent tunnels and reserved names, requests per second, outbound MiB/s and monthly outbound bytes. A zero override inherits the account plan or leaves that dimension unrestricted for a classic managed token. Only managed tokens accept a name scope or expiry here. Changes disconnect affected tunnels. Managed token rotation preserves the limits and traffic counters. Bootstrap credentials have no managed limits.

The monthly counter resets at midnight UTC on the first day of each month. The relay books HTTP response body bytes and outbound WebSocket stream bytes before forwarding them. Interrupted writes may count. Headers, incoming uploads and transport overhead are excluded. A stream can stop at the cap and new requests receive HTTP 429. Meter failures block traffic. Set infrastructure spending alerts separately. Daily totals expire after 400 days.

## Operator roles and offboarding

Keep the primary admin token for recovery. Add up to 64 distinct credentials with `TUNNL_ADMIN_USERS`. Use a comma-separated list of `name:role:token` entries without whitespace. Generate a fresh token with `tunnld generate-admin-token` for each entry. Names accept letters, digits, dot, underscore and hyphen, up to 48 characters. The name `admin` is reserved. Redeploy after changes.

| Role | Access |
| --- | --- |
| metrics | Read /metrics only |
| viewer | Read relay and account data, including audit exports |
| operator | Viewer access plus suspension, resumption, reservation release and visitor rule changes |
| admin | All controls including credentials, limits, DNS and permanent deletion |

Export the newest 10,000 audit events as JSON from the admin panel or authenticated GET `/api/v1/audit/export`. The time limit defaults to 90 days. Restrict access to exports and snapshot copies.

Suspend an account to disconnect clients and preserve reservations. Remove external DNS, webhook targets and links, resolve any connected subscription, then delete the suspended account as an admin. Active users can delete their own account by confirming their email. Deletion removes credentials, rules, aliases, usage and sessions. The relay holds the abandoned labels for seven days before allowing reuse. Explicitly releasing a single offline name frees it immediately. Deletion does not erase existing audit events, exports, backups or external provider records. Reconcile deletions and revocations before restoring traffic from a snapshot.

## Service controls

In **Access → Service controls**, an admin can post a plain-text maintenance announcement, pause registration and pause new connections. The tunnel pause covers all credentials, including bootstrap connections and reconnects. Live sessions continue. Suspend the relevant account or revoke credentials for immediate containment. A registration pause leaves established identities able to sign in. Reopen controls after a conflict to avoid overwriting another operator's changes.

Search portal accounts by email, account ID, reserved name or custom hostname. A query returns up to 100 matches. Admins can add private operational notes. Avoid secrets and delete notes when they are no longer relevant. Updates record the operator and account ID in audit history. Customer exports exclude private notes.

Customers can choose **Account settings → Download my data**. This returns JSON with their email, plan, reservations, access settings, device metadata, daily UTC traffic and latest feedback. Keep the download private. Passwords, credential hashes, provider IDs, request contents and other customers' records are excluded.

## Automatic visitor protection

The relay observes repeated visitor denials by default. It counts access rule denials, failed password challenges and account request rate or concurrency rejections. An expired link, a monthly quota exhaustion or a response from your app does not count as a denial. You can also set a request volume threshold for high traffic on unprotected tunnels.

The key is the socket peer IP plus the current tunnel connection. HTTP and WebSocket handshakes share the counter. Aliases for the same tunnel share it too. Existing connections stay open. Relays behind another proxy see that proxy as the visitor, even with trusted forwarding headers. Keep observe mode on shared ingress and assess the impact on users behind NAT before enabling blocks.

1. Check **System** in the admin dashboard and the counters below. Set thresholds above normal workload peaks, including asset downloads and reconnects.
2. To enforce a temporary block, set `TUNNL_ABUSE_MODE=block` and recreate the relay. The default 20th denial starts the cooldown. The next request receives HTTP 429 with `Retry-After`. An optional volume limit blocks the first request above the configured count. Repeated retries never extend the block. The visitor can try again after the cooldown. Account ownership and other visitors are unaffected.
3. Switch back to `observe` to count without blocking, or `off` to disable these checks. Existing password, network and quota rules remain effective in every mode.

The fixed one-minute window begins with the first counted event. Windows and blocks reset on tunnel replacement or relay restart. The relay holds at most 16,384 entries in memory, removes expired entries once a minute and skips new keys at capacity. No addresses appear in these aggregate counters. Keep upstream traffic protection in place.

| Prometheus counter | Interpretation |
| --- | --- |
| `tunnl_abuse_signals_total` | First threshold crossing per observed window or block |
| `tunnl_abuse_blocked_total` | Requests rejected during enforcement |
| `tunnl_abuse_overflow_total` | Observations skipped at the tracking limit |
