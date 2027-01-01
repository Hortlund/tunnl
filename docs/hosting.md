# Host an account portal

One image runs the relay, portal and operator dashboard. The default installation remains a self-hosted relay with no identity dependency.

| Setting | Who can connect with a portal token |
| --- | --- |
| Leave `TUNNL_ACCOUNTS` empty | Portal disabled. Use [operator-issued credentials](admin.md). |
| `private` | Users with an approved, verified email at your OpenID Connect provider |
| `open` | Any verified user from the configured provider |

Classic managed and bootstrap tokens work in every mode and bypass account quotas. Keep those credentials for trusted operators. Never copy a customer token into the bootstrap list. Changing account mode or issuer can disable existing access. Use separate deployments and databases for test and production.

## 1. Prepare one cloud VM

Use a Linux VM with Docker Compose, a static address and durable local storage. Allow **443/TCP and 443/UDP** for the default configuration. Clients prefer QUIC and can fall back to multiplexed TLS on the HTTPS port. Use direct DNS or TCP pass-through for the relay hostname. Keep 9090 and 80 closed externally. Use a single replica with a persistent Docker volume at `/data`. An HTTP-only platform cannot run the relay. Replicas cannot share its live tunnel registry.

Use a dedicated registrable domain for tunnels. Point `*.example.com` at this VM. Create explicit DNS-only records for `relay.example.com` and `www.example.com` at the same address. The [admin DNS preview](admin.md) includes both when accounts are enabled. Browser cookies and redirects use the exact portal host. The portal limits by direct peer IP, so a shared proxy would pool customers under one limit. See [DNS, certificates and firewall setup](production.md#1-set-up-dns-and-firewall-rules).

Build this checkout before the first release containing accounts. For an existing installation, [update the existing Compose file](#upgrade-an-existing-compose-installation) and keep using its project directory and volume. For a fresh installation, run the following commands from the repository root.

```sh
docker build -t tunnl-server:accounts .
cd deploy
umask 077
test -e .env || cp .env.example .env
chmod 600 .env
docker run --rm tunnl-server:accounts generate-admin-token
```

Store the output as `TUNNL_ADMIN_TOKEN`. Use a secrets manager or a private environment file. Set these values in `.env` and configure [ACME or manual TLS](production.md#2-configure-certificates-and-access). Leave bootstrap tokens empty on a dedicated hosted relay.

```dotenv
TUNNL_IMAGE=tunnl-server:accounts
TUNNL_BASE_DOMAIN=example.com
TUNNL_ADMIN_ADDR=:9090
TUNNL_ADMIN_ALLOW_REMOTE=true
TUNNL_ADMIN_PUBLIC=false
TUNNL_ACCOUNT_LIMIT=5
TUNNL_ACCOUNT_RPS=25
TUNNL_ACCOUNT_EGRESS_MIB=8
```

To serve HTTPS on TCP 443 and QUIC on UDP 8443, set `TUNNL_PUBLIC_QUIC_PORT=8443` and open that UDP port instead of UDP 443. Compose publishes the new port and both setup screens advertise it. Add `--tcp-port 443` to tunnel commands when the TCP and UDP ports differ. Portal URLs and OIDC callbacks continue to use the HTTPS port.

To change the relay hostname, set `TUNNL_PUBLIC_QUIC_HOST` and point that DNS-only record at the VM. Automatic ACME covers a single label such as `edge.example.com`. For a deeper name or a different domain, supply a manual certificate covering both the tunnel wildcard and the relay hostname. Startup checks that the certificate covers the portal at `www.example.com` when accounts are enabled.

Check existing reservations before switching. For example, both `preview.example.com` and `edge.preview.example.com` reserve the tunnel name `preview`. A nested DNS record can prevent the wildcard from resolving its parent. Existing reservations stay on file and their owners can release them, but the relay rejects tunnel connections for that name.

Compose publishes the admin port on host loopback. Restrict direct access to the Docker network too. Use the private [SSH tunnel](production.md#2-configure-certificates-and-access) for administration. Pin a versioned image or digest for repeatable deployments.

### Upgrade an existing Compose installation

The installer updater preserves your Compose file. [Back up the deployment](production.md#5-back-up-and-restore) before changing it. Keep the existing project name, volume, credentials and local overrides. Use a relay image that supports accounts and make these edits in the installed `docker-compose.yml`, using the [current template](../deploy/docker-compose.yml) as a reference.

1. Under `services.tunnld.environment`, copy the account mappings from `TUNNL_ACCOUNTS` through `TUNNL_ACCOUNT_EGRESS_MIB`, including the OIDC and allowlist settings. Copy the optional settings in [the current Compose file](../deploy/docker-compose.yml) for monthly quotas, custom hostnames, roles, audit retention and update checks.
2. Add both public QUIC mappings to the same environment block.

   ```yaml
   TUNNL_PUBLIC_QUIC_HOST: "${TUNNL_PUBLIC_QUIC_HOST:-}"
   TUNNL_PUBLIC_QUIC_PORT: "${TUNNL_PUBLIC_QUIC_PORT:-}"
   ```

3. Under `services.tunnld.ports`, replace the existing `8443/udp` entry with the following line. Keep the HTTPS TCP entry unchanged.

   ```yaml
   - "${TUNNL_BIND_IP:+${TUNNL_BIND_IP}:}${TUNNL_PUBLIC_QUIC_PORT:-${TUNNL_PUBLIC_PORT:-443}}:8443/udp"
   ```

4. Configure the installed `.env` and run `docker compose config --quiet` from that directory. Follow [Start and verify](#3-start-and-verify) there. After startup, run `docker compose port --protocol udp tunnld 8443` and check that the published UDP port matches the one shown in the portal and allowed through the firewall.

## 2. Configure signup

Register a confidential web application with an OpenID Connect provider supporting discovery, authorization code flow with S256 PKCE, and an ID token containing `sub`, `email` and boolean `email_verified`. Enable registration in that provider for public signup. Register the exact redirect URI `https://www.example.com/callback`. For nonstandard ports include the public port on all portal URLs. Use the issuer shown in the provider's discovery document.

```dotenv
TUNNL_ACCOUNTS=private
TUNNL_OIDC_ISSUER=https://accounts.google.com
TUNNL_OIDC_CLIENT_ID=
TUNNL_OIDC_CLIENT_SECRET=
TUNNL_ALLOWED_EMAILS=alice@example.org,bob@example.org
```

Fill in the client ID and secret. Use the provider's account recovery and MFA settings. The relay identifies a user by issuer and subject. The verified email gates private access at login and on subsequent connections using the stored email. If the provider returns a new sign-in for that subject without a verified email, or an unapproved address in private mode, the relay revokes the account’s token, sessions and connections. An approved sign-in can restore access with a new token. **Suspend the account when offboarding**. Disabling an identity at the provider alone leaves existing client credentials usable. Browser sessions last up to 12 hours and end on restart. Signing in again replaces that browser’s previous session. Each account can have eight sessions. Signing in on a ninth device signs out the oldest session.

For a relay open to verified signups, set `TUNNL_ACCOUNTS=open`. This admits any verified identity from the configured issuer and ignores the private email list. Each user gets the configured account limits. Leave the portal disabled if you only need operator-issued tokens.

## 3. Start and verify

```sh
docker compose run --rm --no-deps tunnld --check-config
docker compose up -d --wait --wait-timeout 240
docker compose exec -T tunnld /usr/local/bin/tunnld admin status
docker compose exec -T tunnld /usr/local/bin/tunnld admin accounts list
```

The configuration check validates local settings and storage. It does not contact the providers. Open `https://www.example.com`, sign in, and create a token. Save it at the CLI prompt. Each account has a primary token and up to 20 [device tokens](management.md#credentials-and-quotas). Rotation disconnects clients using that credential and preserves names. Reserve a name in the portal or on first connection.

```sh
tunnl configure --server relay.example.com:443 --port 3001
tunnl http --server relay.example.com:443 --port 3001 --domain=my-demo
```

Visit the printed URL from another network. Anyone with the URL can reach the app by default. [Set visitor rules](management.md) before publishing sensitive content. **Private mode controls who can publish a tunnel.** Protect sensitive apps at the origin.

Disconnect a tunnel before releasing its name. If you release and reclaim a name in another tab, the portal rejects a release from the old page with HTTP 409. Refresh the portal to review the current reservation.

## Before opening registration

- Test signup with your provider, unverified identities, isolation between two accounts, reservation conflicts, suspension and logout.
- Confirm HTTP, uploads, webhooks and WebSocket previews through the production network. Load test with representative traffic. Monitor bandwidth, disk usage and certificate expiry.
- Establish abuse reporting, support, retention and account deletion procedures. Use a dedicated tunnel domain.
- Rehearse [backup and recovery](production.md) on an isolated volume. Protect snapshots and reconcile revoked credentials before restoring ingress. Keep a pre-upgrade snapshot for rollback.

## First share

The signed-in checklist uses the account's credentials, active tunnels and first successful response from a client that reports origin status. A usable device token also satisfies the credential step. Generate a token, run the displayed `tunnl setup` command with a client supporting the wizard and choose to share. Return to the portal and check progress. Open the public URL and load a working page. A completed 2xx or 3xx origin response or a successful WebSocket upgrade marks the checklist complete. Failed origin connections, visitor denials and relay errors do not. Use **Refresh** to update the view.

The completion marker stores a flag and timestamp, without the visitor address, URL or request body. It survives disconnects and is removed when the account is deleted. The checklist collapses on completion. You can expand it again to set up a new machine.
