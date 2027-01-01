#!/bin/sh
set -eu

image=${1:?provide an already built server image}
project="tunnl-smoke-$(date +%s)-$$"
deploy_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

export TUNNL_IMAGE="$image" TUNNL_BASE_DOMAIN=tunnl.test TUNNL_BIND_IP=127.0.0.1
export TUNNL_HTTP_PORT=0 TUNNL_PUBLIC_PORT=0 TUNNL_ADMIN_PORT=0
export TUNNL_PUBLIC_QUIC_HOST= TUNNL_PUBLIC_QUIC_PORT=
export TUNNL_ACME=false TUNNL_ACME_STAGING=false TUNNL_REQUIRE_TLS=false
export TUNNL_TLS_CERT= TUNNL_TLS_KEY= TUNNL_CLOUDFLARE_API_TOKEN= TUNNL_AUTH_TOKENS=
export TUNNL_ACCOUNTS= TUNNL_ALLOWED_EMAILS=
export TUNNL_ADMIN_ADDR=:9090 TUNNL_ADMIN_ALLOW_REMOTE=true TUNNL_ADMIN_PUBLIC=true
TUNNL_ADMIN_TOKEN=$(docker run --rm "$image" generate-admin-token)
export TUNNL_ADMIN_TOKEN
fixture=$(mktemp -d)
export TUNNL_CERTS_DIR="$fixture"

compose() {
    docker compose --env-file /dev/null -p "$project" -f "$deploy_dir/docker-compose.yml" "$@"
}

cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        compose logs tunnld >&2 || true
    fi
    compose down --volumes >&2 || true
    rm -f "$fixture/smoke.pem" "$fixture/smoke.key"
    rmdir "$fixture" || true
}
trap cleanup EXIT

if tls_error=$(compose run --rm --no-deps -e TUNNL_REQUIRE_TLS=true tunnld --check-config 2>&1); then
    printf '%s\n' 'Expected production config validation to require TLS' >&2
    exit 1
fi
printf '%s\n' "$tls_error" | grep -F 'configure automatic ACME or supply a TLS certificate and key'
if port_error=$(compose run --rm --no-deps -e TUNNL_PUBLIC_QUIC_PORT=0 tunnld --check-config 2>&1); then
    echo "Expected an explicit zero public QUIC port to fail validation" >&2
    exit 1
fi
printf '%s\n' "$port_error" | grep -F 'public QUIC port must be between 1 and 65535'
compose run --rm --no-deps -e TUNNL_PUBLIC_QUIC_PORT=18443 tunnld --check-config
compose run --rm --no-deps tunnld --check-config
compose up -d --wait --wait-timeout 60
compose exec -T tunnld /usr/local/bin/tunnld healthcheck
https_address=$(compose port tunnld 8443)
https_port=${https_address##*:}
curl --silent --show-error --fail --insecure --noproxy '*' \
    --resolve "admin.tunnl.test:$https_port:127.0.0.1" \
    "https://admin.tunnl.test:$https_port/login" >/dev/null
compose exec -T tunnld /usr/local/bin/tunnld admin tokens create --label smoke-persisted >/dev/null
compose up -d --force-recreate --wait --wait-timeout 60
compose exec -T tunnld /usr/local/bin/tunnld admin tokens list | grep -F smoke-persisted
compose exec -T tunnld /usr/local/bin/tunnld admin reservations list
printf '%s\n' 'Compose readiness and persistence passed'

# Exercise the account portal without contacting an identity provider.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=*.tunnl.test' \
    -addext 'subjectAltName=DNS:*.tunnl.test' \
    -keyout "$fixture/smoke.key" -out "$fixture/smoke.pem" 2>/dev/null
chmod 755 "$fixture"
chmod 644 "$fixture/smoke.key" "$fixture/smoke.pem"
export TUNNL_ACCOUNTS=private TUNNL_OIDC_ISSUER=https://identity.invalid
export TUNNL_OIDC_CLIENT_ID=smoke TUNNL_OIDC_CLIENT_SECRET=smoke-test-only
export TUNNL_TLS_CERT=/certs/smoke.pem TUNNL_TLS_KEY=/certs/smoke.key
if compose run --rm --no-deps tunnld --check-config >/dev/null 2>&1; then
    echo "Expected private mode to reject an empty allowlist" >&2
    exit 1
fi
export TUNNL_ALLOWED_EMAILS=smoke@example.org
if compose run --rm --no-deps -e TUNNL_PUBLIC_QUIC_HOST=edge.other.test tunnld --check-config >/dev/null 2>&1; then
    echo "Expected manual TLS to reject an uncovered relay hostname" >&2
    exit 1
fi
export TUNNL_PUBLIC_QUIC_HOST=edge.tunnl.test
compose run --rm --no-deps tunnld --check-config
compose up -d --force-recreate --wait --wait-timeout 60
https_address=$(compose port tunnld 8443)
curl -fsSk --noproxy '*' -H 'Host: www.tunnl.test' "https://127.0.0.1:${https_address##*:}/" | grep -q 'Sign in or create account'
compose exec -T tunnld /usr/local/bin/tunnld admin accounts list | grep -Fx '[]'
echo 'Portal startup and account isolation passed'
