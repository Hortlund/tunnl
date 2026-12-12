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

Tunnl reconnects automatically after a network interruption. Brief retries are quiet. Longer interruptions show a reconnecting event followed by a recovery event. Local service request failures warn at most once per minute per tunnel. Add `--verbose` to see individual retries and request diagnostics.

Events show the time and, for profiles and named tunnels, the tunnel name. Redirected output also includes the date and UTC offset. Output uses color on supported terminals and plain text when redirected or when `NO_COLOR=1` is set.

Run `tunnl profile set` again with the same profile and tunnel names to replace that entry. Run `tunnl profile remove checkout api` to delete one saved entry, or `tunnl profile remove checkout` to delete the whole saved profile. An admin can release its server reservations once the tunnels are offline. [Admin guide](admin.md#admin-cli)

## Public URLs and indexing

A name selected with `--domain` stays reserved for your token until an admin releases it. Automatic URLs such as `tmp-diabolic-ramen-7ac84e51bc0f36d920a7a61e` belong to a single session. They use a separate namespace and cannot be claimed with `--domain`. Offline names return the same HTTP 404 as unassigned names.

On older relays, the client remembers the assigned name and reuses it on reconnect to avoid accumulating reservations. Use `--no-state` to skip this legacy behavior.

The relay sets `X-Robots-Tag: noindex, nofollow` on public responses. Search engines that honor it need to be able to read the response, so a `robots.txt` rule that blocks crawling can hide the directive. Use application authentication to restrict who can open a tunnel URL.
