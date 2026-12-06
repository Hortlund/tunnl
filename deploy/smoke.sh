#!/bin/sh
set -eu

image=${1:?provide an already built server image}
project="tunnl-smoke-$(date +%s)-$$"
deploy_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

export TUNNL_IMAGE="$image" TUNNL_BASE_DOMAIN=tunnl.test TUNNL_BIND_IP=127.0.0.1
export TUNNL_HTTP_PORT=0 TUNNL_PUBLIC_PORT=0 TUNNL_ADMIN_PORT=0
export TUNNL_ACME=false TUNNL_ACME_STAGING=false TUNNL_REQUIRE_TLS=false
export TUNNL_TLS_CERT= TUNNL_TLS_KEY= TUNNL_CLOUDFLARE_API_TOKEN= TUNNL_AUTH_TOKENS=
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
    rmdir "$fixture" || true
}
trap cleanup EXIT

if tls_error=$(compose run --rm --no-deps -e TUNNL_REQUIRE_TLS=true tunnld --check-config 2>&1); then
    printf '%s\n' 'Expected production config validation to require TLS' >&2
    exit 1
fi
printf '%s\n' "$tls_error" | grep -F 'configure automatic ACME or supply a TLS certificate and key'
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
