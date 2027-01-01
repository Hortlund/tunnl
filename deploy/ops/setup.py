"""Create a private Compose environment for a new relay."""
import getpass
import os
from pathlib import Path
import re
import secrets
import sys


def field(question, default="", sensitive=False):
    while True:
        prompt = question + (" [" + default + "]" if default else "") + " > "
        value = (getpass.getpass if sensitive else input)(prompt).strip() or default
        if value and not any(c in value for c in "'\\\r\n\x00"):
            return value
        print("Enter a nonempty value without single quotes or backslashes.")


def configure():
    domain = field("Tunnel base domain").lower()
    if len(domain) > 253 or "." not in domain or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in domain.split(".")
    ):
        raise ValueError("use a fully qualified DNS name")
    values = {
        "TUNNL_BASE_DOMAIN": domain,
        "TUNNL_IMAGE": field("Versioned relay image or digest"),
        "TUNNL_ADMIN_ADDR": ":9090",
        "TUNNL_ADMIN_ALLOW_REMOTE": "true",
        "TUNNL_ADMIN_PUBLIC": "false",
        "TUNNL_ADMIN_TOKEN": secrets.token_hex(32),
        "TUNNL_ADMIN_USERS": "prometheus:metrics:" + secrets.token_hex(32),
        "TUNNL_AUTH_TOKENS": "",
        "TUNNL_REQUIRE_TLS": "true",
    }
    certificates = field("Certificate source (cloudflare/manual)", "cloudflare")
    if certificates not in ("manual", "cloudflare"):
        raise ValueError("unsupported certificate source")
    if certificates == "manual":
        print("Place wildcard fullchain.pem and privkey.pem in certs/.")
        values.update(TUNNL_ACME="false", TUNNL_TLS_CERT="/certs/fullchain.pem",
                      TUNNL_TLS_KEY="/certs/privkey.pem")
    else:
        values.update(TUNNL_ACME="true", TUNNL_ACME_EMAIL=field("ACME email"),
                      TUNNL_CLOUDFLARE_API_TOKEN=field("Scoped DNS API token", sensitive=True))
    mode = field("Account portal (off/private/open)", "off")
    if mode not in ("private", "open", "off"):
        raise ValueError("unsupported portal mode")
    values["TUNNL_ACCOUNTS"] = "" if mode == "off" else mode
    if mode != "off":
        print(f"Register https://www.{domain}/callback with your OIDC provider.")
        values.update(TUNNL_OIDC_ISSUER=field("HTTPS issuer"), TUNNL_OIDC_CLIENT_ID=field("Client ID"),
                      TUNNL_OIDC_CLIENT_SECRET=field("Client secret", sensitive=True))
        if not values["TUNNL_OIDC_ISSUER"].startswith("https://"):
            raise ValueError("HTTPS issuer required")
        if mode == "private":
            values["TUNNL_ALLOWED_EMAILS"] = field("Approved email addresses separated by commas")
    return values


def main():
    if not Path("docker-compose.yml").is_file() or Path(".env").exists():
        sys.exit("Run from a fresh relay deployment directory containing docker-compose.yml and no .env.")
    if not sys.stdin.isatty():
        sys.exit("This wizard needs an interactive terminal.")
    os.umask(0o077)
    try:
        values = configure()
    except ValueError as exc:
        sys.exit(str(exc))
    Path("certs").mkdir(exist_ok=True)
    with Path(".env").open("x") as f:
        for key, value in values.items():
            f.write(f"{key}='{value}'\n")
    print("Saved .env with a new admin token. Keep it private and store a recovery copy.")
    print("Review your DNS and firewall, then run")
    print("  docker compose run --rm --no-deps tunnld --check-config")
    print("  docker compose up -d --wait --wait-timeout 240")
    print("Admin access uses SSH forwarding to 127.0.0.1:9090.")


if __name__ == "__main__":
    main()
