# Use the tunnl client

To share a local HTTP service, you need a running relay, its address, and a client token. See the server setup guide if you need to host a relay. [Deploy and operate tunnl](production.md)

## Install and configure

On macOS or Linux, the installer puts the client in `/usr/local/bin`. Replace `relay.example.com:443` with your relay address. The installer prompts for a client token and saves your relay and local port.

```bash
curl -fsSL https://raw.githubusercontent.com/Hortlund/tunnl/main/scripts/install.sh |
  sh -s -- client --server relay.example.com:443 --port 3001
```

The installer selects the latest stable release by default. Pass `--version vX.Y.Z-rc.N` to select a published release candidate that includes `tunnl configure`.

On Windows, extract the client ZIP into a directory on your PATH. With a release that supports saved settings, run `tunnl configure --server relay.example.com:443 --port 3001`. [GitHub Releases](https://github.com/Hortlund/tunnl/releases)

For a release without saved settings, download the client for your platform and set `TUNNL_TOKEN` in your shell. Pass your relay address each time you connect, as in `tunnl --server relay.example.com:443 --port 3001`. [GitHub Releases](https://github.com/Hortlund/tunnl/releases)

## Guided setup

First confirm `tunnl --help` lists `setup`. On v0.1.0, unknown commands can start a saved tunnel. [Replace the older client](releases.md#upgrading-from-v010) before trying new commands.

Start a local HTTP app, then run the following command with your relay address.

```bash
tunnl setup --server relay.example.com:443
```

With no saved settings or environment token, running `tunnl` alone in an interactive terminal opens the same wizard. Use `--port 5173` or `--domain preview` to skip those questions. Enter the port your app listens on and leave the name blank for a temporary URL. A named tunnel may reserve the name on the first successful connection.

Paste the client token from your account or relay operator at the hidden prompt. You can keep a saved token only for the same relay. Confirm the settings to save them in your user configuration. The wizard runs `tunnl doctor` without sending the token or claiming a name. If a check fails, the settings remain saved. [Troubleshoot the connection](troubleshooting.md) and run `tunnl doctor` again.

**Sharing requires a second confirmation.** Press Enter to leave the app offline, or type `y` to start the tunnel. Anyone with the URL can reach an unprotected tunnel. Open the printed HTTPS URL to verify it and press Ctrl+C in the terminal to stop sharing.

Guided setup saves a local HTTP port on 127.0.0.1. To preserve a custom target URL, edit your settings with `tunnl configure` instead. For scripts, pipe a token on standard input to `tunnl configure --server relay.example.com:443 --port 5173 --token-stdin`. Neither `tunnl http` nor the other tunnel commands start the wizard.

## Update the CLI

**Check `tunnl --version` first.** On v0.1.0, running `tunnl update` can start your saved tunnel because that version ignores unknown commands. [Reinstall once](releases.md#upgrading-from-v010) to keep your settings.

From v0.2.0 onward, run the following command to update.

```bash
tunnl update
```

The command checks the latest stable release for your platform. If an upgrade is available, it verifies the download against the published checksum and replaces the binary in its current location. Saved settings, profiles, and tokens are kept. Use `tunnl update --version vX.Y.Z` to select a published version, including a release candidate such as `vX.Y.Z-rc.N`.

**Upgrading from v0.2.0 on macOS or Linux.** If the client is installed in a root-owned `/usr/local/bin`, use `sudo /usr/local/bin/tunnl update` once after v0.2.1 is published. The v0.2.0 updater needs write access even to check the latest release.

**From v0.2.1 onward**, run `tunnl update` as your normal user. Checking the version requires no write access. For the standard root-owned installation at `/usr/local/bin/tunnl`, the updater runs `sudo` only when a replacement needs administrator access and standard input, output, and error are all connected to terminals. If any stream is redirected, the updater prints the command to run and exits with an error when administrator access is required.

For custom locations, run the updater with permission to write to the installation directory. On Windows, use an elevated terminal if required. The Windows updater keeps the previous executable as `tunnl.exe.previous`.

## Use the client

These examples use the relay and client token saved by `tunnl configure`.

```bash
# Use the saved target and get a random subdomain.
tunnl

# Suggest names without connecting or reserving them.
tunnl names --count 10

# Reserve and use geph.example.com if your relay uses example.com.
tunnl --domain geph

# Forward to another host or service on the client's network.
tunnl --to http://192.168.1.50:8080 --domain dashboard

# Override the Host header received by the local service.
tunnl --domain app --host-header localhost:3001
```

Run `tunnl configure` again to update your defaults. The client stores settings and the token in `tunnl/config.json` under your OS user configuration directory. Flags override saved settings for a run. If you connect to another relay using `--server` or `TUNNL_SERVER`, supply its token with `--token` or `TUNNL_TOKEN`. To switch your saved relay, run `tunnl configure --server HOST:PORT` and enter the token for that relay.

Use either `--port` or `--to` for one tunnel. The client hides target query strings in connection logs and `profile show`. It still forwards the full query and stores it in saved configurations and profiles.

### Choose the relay transport

By default the client attempts QUIC over UDP and switches to TLS 1.3 over TCP if QUIC cannot connect within 2.5 seconds. Both transports support HTTP, uploads, streaming responses and WebSockets. A certificate failure or rejected registration stops fallback. Reconnects try QUIC again.

```bash
tunnl doctor --transport tcp
tunnl http --port 3001 --transport tcp
tunnl http --port 3001 --server relay.example.com:8443 --tcp-port 443
tunnl http --port 3001 --transport quic --lifetime 30m
```

Select `auto`, `quic` or `tcp` with `--transport` or `TUNNL_TRANSPORT`. Only use `--tcp-port` when the trusted relay uses a different HTTPS port from its UDP port. The hostname stays the same. The TCP connection negotiates `tunnl-yamux/1` via ALPN on the HTTPS listener. Use direct DNS or a TCP pass-through load balancer for this hostname. An HTTP-only reverse proxy cannot forward this protocol. Older relays support QUIC only.

The optional `--lifetime` duration starts with the connection attempt and includes time spent reconnecting. It also works for `profile run` and `project run`. The client stops at the deadline and retains named reservations. This is a local timer. Set server-side access expiration when a deadline needs to survive a client restart.

### WebSocket previews

With development builds of both `tunnl` and `tunnld`, WebSockets use the same tunnel as HTTP. For a Vite app running on port 5173, run `tunnl http --port 5173 --verbose` and open the printed HTTPS URL. Edit a module and look for a `101` handshake in the terminal and a hot update in the browser.

Use the public hostname and port for the browser’s `wss://` connection. If the app checks origins, allow the specific public HTTPS origin. A reverse proxy in front of the relay must forward HTTP/1.1 WebSocket upgrades. The client negotiates its relay transport independently of the browser.

An older peer can return `501` for an upgrade while regular HTTP continues to work. If the local app rejects the handshake, the browser receives its HTTP response. Restarting the tunnel closes open sockets, so the app must reconnect.

### Check a connection

**Run `tunnl --version` first.** Diagnostics require v0.3.0 or newer. On v0.1.0, unknown commands can make your saved app public. [Reinstall the client](releases.md#upgrading-from-v010) before continuing on that version.

`tunnl doctor` reads the same saved settings, environment variables and explicit overrides as the tunnel commands. A saved token only applies to its own relay. The check never sends the token, opens a tunnel, reserves a name or writes client state. A passing result confirms connectivity. Authentication and name availability are checked when you start the tunnel.

```bash
tunnl doctor
tunnl doctor --server relay.example.com:443 --port 3001
tunnl doctor --profile checkout
tunnl doctor --profile checkout --tunnel api --json
```

Use `--to` instead of `--port` for a URL. Use `--host-header` for a virtual host and `--domain` to validate a requested name. A profile supplies all three settings itself. The default network budget is five seconds across the entire run. Up to four local probes run at once. Use `--timeout 10s` for a slow network or a large profile.

Each local probe also honors `TUNNL_RESPONSE_HEADER_TIMEOUT`. If you start your tunnel with `--response-header-timeout`, pass the same flag to doctor. Setting it to `0` disables the per-app limit. The overall `--timeout` still applies.

| Result | What to check |
| --- | --- |
| Missing token | Create one in **Access** and enter it at the `tunnl configure` prompt. Check whether `TUNNL_SERVER` or `TUNNL_TOKEN` overrides your saved settings. |
| Local app unreachable | Start the app and confirm its port, URL scheme and Host header. The probe sends HTTP HEAD to the configured path without the query. Any HTTP response, including 404 or 405, confirms reachability. Redirects are never followed. |
| DNS failed | Verify the relay hostname resolves on this machine. A literal IP address skips the need for a DNS record. |
| Untrusted certificate | Check the hostname, system clock and certificate chain. Use `--ca-cert file.pem` or `TUNNL_CA_CERT` for a private relay CA. Doctor always verifies trust. Local HTTPS apps use the system trust store. |
| QUIC inconclusive | Check that the relay is running and its UDP port is published. Try another network. A timeout alone cannot establish that UDP is blocked. |
| TCP unavailable | Check that the HTTPS listener is reachable, supports tunnel ALPN and uses the selected TCP port. |
| QUIC rejected | A peer answered. Check that the UDP port serves a compatible tunnld relay. |

Once the checks pass, use the suggested command in the same environment. Replace uppercase placeholders with the values you checked, quoting them for your shell. If you passed `--token`, supply that token through `TUNNL_TOKEN`.

For example, after checking `tunnl doctor --to http://127.0.0.1:8080 --domain=`, run `tunnl http --to http://127.0.0.1:8080 --domain=`. Dropping `--to` can expose a different saved app. Open the printed HTTPS link to verify the app. Anyone with the URL can visit until you disconnect.

#### Script output

`--json` writes one object to stdout with `version` (currently `1`), `ok`, `checks` and `next`. Each check includes a stable `code`, a `status` of `pass`, `fail`, `inconclusive` or `skipped`, a human-readable `message`, and an optional `action` or profile `tunnel` label. Use codes for automation. Checks that cannot start because configuration is invalid may be absent. Exit status is 0 for a passing report and 1 otherwise. The report omits tokens, target URLs, raw errors, paths and response contents. Review profile and tunnel names before sharing.

| Area | Result codes |
| --- | --- |
| Configuration | `options_invalid`, `settings_invalid`, `token_present`, `token_missing`, `target_valid`, `target_invalid`, `domain_invalid`, `profile_valid`, `profile_invalid`, `domain_conflict` |
| Local app | `app_reachable`, `app_unreachable`, `app_timeout`, `app_tls_invalid`, `app_skipped` |
| Relay | `relay_invalid`, `ca_invalid`, `dns_ok`, `dns_failed`, `quic_ok`, `quic_response`, `quic_rejected`, `quic_inconclusive`, `tcp_ok`, `tcp_unavailable`, `tls_ok`, `tls_untrusted`, `tls_unchecked` |

### Watch HTTP requests

Add `--verbose` to see live requests in your terminal. For a profile, use `tunnl profile run checkout --verbose`. Each row includes the tunnel name when available.

```bash
tunnl http --port 3001 --verbose
```

```text
13:04:39  GET     /                           200    813µs
13:04:40  GET     /missing-demo               404      2ms
13:04:41  POST    /demo                       501      3ms
13:04:42  GET     /api/users                  502     10ms  local service unavailable
```

The timer starts when the client begins forwarding the request to the local app. It stops when the client receives response headers or the request fails. A slow upload can increase the displayed duration if the app waits for the request body before responding. The duration excludes response body transfer.

A plain 502 came from the app. A 502 marked `local service unavailable` means the client couldn't get a response. `CANCELED` means the request was interrupted before a response arrived.

In verbose mode, the client queues public URL announcements on stdout separately from request logs and errors on stderr. Forwarding and reconnects continue even when both streams share a slow pipe (`2>&1`). If a pipe closes, the client stops writing to it.

If a queue fills up, the client drops excess messages. The `Log output fell behind` warning reports how many messages that stream skipped across all tunnels. Each tunnel's final error takes priority over pending request rows. At shutdown the client waits up to 250 ms for both streams to drain. A blocked stream can leave messages unwritten, including the final error.

The client shows the escaped public path before adding any local target prefix. It shortens long paths and omits query strings, headers and bodies from request rows. Paths themselves can contain sensitive data. Check verbose output before sharing it.

## Save tunnels for a project

Save one or more tunnels in a named profile. Each entry has its own local port or URL and optional subdomain. Profiles reuse your configured relay and client token.

```bash
tunnl profile set checkout web --port 3001 --domain checkout-web
tunnl profile set checkout api --port 8080 --domain checkout-api
tunnl profile set branch-test web --port 3002 --domain branch-test
tunnl profile list
tunnl profile show checkout
tunnl profile run checkout
```

To start just the API, run `tunnl profile run checkout api`. Press `Ctrl+C` to stop the tunnels started by that command. Use distinct subdomains for tunnels you run at the same time. Omit `--domain` to get an automatic URL, or use `--to` with a URL in place of `--port`.

If a new tunnel reaches the account limit, stop another tunnel before starting it again. A previously connected client retries with backoff while the relay waits for its previous connection to expire.

Tunnl reconnects automatically after a network interruption. Brief retries are quiet. Longer interruptions show a reconnecting event followed by a recovery event. Local service request failures warn at most once per minute per tunnel. Add `--verbose` to see individual retries and request diagnostics.

Events show the time and, for profiles and named tunnels, the tunnel name. Redirected output also includes the date and UTC offset. Output uses color on supported terminals and plain text when redirected or when `NO_COLOR=1` is set.

Run `tunnl profile set` again with the same profile and tunnel names to replace that entry. Run `tunnl profile remove checkout api` to delete one saved entry, or `tunnl profile remove checkout` to delete the whole saved profile. An admin can release its server reservations once the tunnels are offline. [Admin guide](admin.md#admin-cli)

### Run a project from one file

A project file lets a team share a set of tunnel definitions without sharing credentials. Review each target before running a file supplied by someone else. A project can expose any HTTP service reachable from your machine. Keep confidential query values out of source control.

Save the following example as `tunnl.json`.

```json
{
  "version": 1,
  "tunnels": [
    {"name": "web", "port": 3001, "domain": "checkout-web"},
    {"name": "api", "target": "http://127.0.0.1:8080/v1", "host_header": "api.local"}
  ]
}
```

```bash
tunnl project check tunnl.json
tunnl project run tunnl.json --lifetime 30m
```

The check validates the entire file locally and displays targets with query strings redacted. Run uses your configured relay and token, with the same relay flags as `profile run`. Give each tunnel a unique name, one port or target, and optionally a subdomain and Host header. A project can define up to 64 tunnels in 1 MiB. Account limits still apply. The file cannot configure credentials, trust settings or the relay.

### Run a profile in the background

Use an installed client binary at a stable path. First save a relay and token with `tunnl configure`, review the profile with `tunnl profile show checkout`, then run `tunnl service render checkout`. This prints a service definition for your OS without starting a tunnel. It references the profile by name. The service reads the saved relay and token at startup and ignores inherited relay and token overrides.

**Registering the service shares all tunnels in this profile automatically at login.** Use named tunnels to keep the URLs predictable. Stop any foreground clients using those names first. Review changes to the profile before restarting the service. When using a custom configuration directory, ensure the user service sees that same directory.

#### Linux with systemd

```bash
mkdir -p "$HOME/.config/systemd/user"
tunnl service render checkout > "$HOME/.config/systemd/user/tunnl-checkout.service"
systemctl --user daemon-reload
systemctl --user enable --now tunnl-checkout.service
systemctl --user status tunnl-checkout.service
```

Stop and disable with `systemctl --user disable --now tunnl-checkout.service`. Remove the unit file and reload the user manager when uninstalling.

#### macOS

```bash
mkdir -p "$HOME/Library/LaunchAgents"
unit="$HOME/Library/LaunchAgents/com.tunnl.checkout.plist"
tunnl service render checkout > "$unit"
plutil -lint "$unit"
launchctl bootstrap "gui/$(id -u)" "$unit"
launchctl print "gui/$(id -u)/com.tunnl.checkout"
```

To stop the service, run `launchctl bootout "gui/$(id -u)" "$unit"`. Remove the plist to prevent future starts at login.

#### Windows PowerShell

```powershell
$definition = tunnl service render checkout | Out-String
Register-ScheduledTask -TaskName tunnl-checkout -Xml $definition
Start-ScheduledTask -TaskName tunnl-checkout
Get-ScheduledTaskInfo -TaskName tunnl-checkout
```

Use `Stop-ScheduledTask -TaskName tunnl-checkout` and `Unregister-ScheduledTask -TaskName tunnl-checkout` to stop and remove the current user's task.

## Public URLs and indexing

A name selected with `--domain` stays reserved for your token until an admin releases it. Automatic URLs such as `tmp-diabolic-ramen-7ac84e51bc0f36d920a7a61e` belong to a single session. They use a separate namespace and cannot be claimed with `--domain`. Offline names return the same HTTP 404 as unassigned names.

On older relays, the client remembers the assigned name and reuses it on reconnect to avoid accumulating reservations. Use `--no-state` to skip this legacy behavior.

The relay sets `X-Robots-Tag: noindex, nofollow` on public responses. Search engines that honor it need to be able to read the response, so a `robots.txt` rule that blocks crawling can hide the directive. Use application authentication to restrict who can open a tunnel URL.
