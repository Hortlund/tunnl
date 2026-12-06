#!/bin/sh
set -eu

repo=https://github.com/Hortlund/tunnl
raw_repo=https://raw.githubusercontent.com/Hortlund/tunnl

fail() {
    printf 'tunnl install: %s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<'EOF'
Usage:
  sh install.sh client [--version vX.Y.Z] [--bin-dir DIR] [--server HOST:PORT] [--port PORT]
  sh install.sh server [--version vX.Y.Z] [--install-dir DIR]

Client defaults to /usr/local/bin. Pass --server to configure the client during installation.
Server defaults to /opt/tunnl and prompts for Cloudflare DNS-01 setup.
Use --version for prereleases. Otherwise, a new installation uses the latest stable release.
EOF
}

release_tag() {
    if [ -z "$tag" ]; then
        url=$(curl -fsSL -o /dev/null -w '%{url_effective}' "$repo/releases/latest") ||
            fail 'could not look up the latest stable release. Specify a published version with --version.'
        case "$url" in
            "$repo/releases/tag/"*) tag=${url##*/} ;;
            *) fail 'no stable release found. Specify a published version with --version.' ;;
        esac
    fi
    printf '%s\n' "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*)?$' ||
        fail 'version must be a v-prefixed release tag such as v0.2.0 or v0.2.0-rc.1'
}

install_client() {
    case "$(uname -s)" in
        Darwin) os=darwin ;;
        Linux) os=linux ;;
        *) fail 'this client installer supports macOS and Linux. Use the GitHub release ZIP on Windows.' ;;
    esac
    case "$(uname -m)" in
        arm64|aarch64) arch=arm64 ;;
        x86_64|amd64) arch=amd64 ;;
        *) fail 'no client archive is available for this CPU architecture' ;;
    esac
    command -v curl >/dev/null || fail 'install curl first'
    release_tag

    archive="tunnl_${tag#v}_${os}_${arch}.tar.gz"
    assets="$repo/releases/download/$tag"
    workspace=$(mktemp -d)
    trap 'rm -f "$workspace/$archive" "$workspace/checksums.txt" "$workspace/tunnl"; rmdir "$workspace"' EXIT
    curl -fsSL "$assets/$archive" -o "$workspace/$archive"
    curl -fsSL "$assets/checksums.txt" -o "$workspace/checksums.txt"
    expected=$(awk -v name="$archive" '$2 == name { print $1; exit }' "$workspace/checksums.txt")
    [ "${#expected}" -eq 64 ] || fail "checksum for $archive is missing"
    if command -v sha256sum >/dev/null; then
        digest=$(sha256sum "$workspace/$archive")
    else
        digest=$(shasum -a 256 "$workspace/$archive")
    fi
    [ "${digest%% *}" = "$expected" ] || fail "checksum mismatch for $archive"
    tar -xzf "$workspace/$archive" -C "$workspace" tunnl
    if ! configure_help=$("$workspace/tunnl" configure --help 2>&1) ||
        ! printf '%s\n' "$configure_help" | grep -Fq -- '-token-stdin'; then
        fail "$tag does not support guided client setup. Select a newer release."
    fi

    if [ -d "$bin_dir" ] && [ -w "$bin_dir" ]; then
        install -m 0755 "$workspace/tunnl" "$bin_dir/tunnl"
    elif [ "$bin_dir" = /usr/local/bin ] && [ "$(id -u)" -ne 0 ]; then
        sudo install -d "$bin_dir"
        sudo install -m 0755 "$workspace/tunnl" "$bin_dir/tunnl"
    else
        install -d "$bin_dir"
        install -m 0755 "$workspace/tunnl" "$bin_dir/tunnl"
    fi
    printf 'Installed %s in %s.\n' "$tag" "$bin_dir"
    case ":$PATH:" in
        *":$bin_dir:"*) ;;
        *) printf 'Add %s to PATH to run tunnl by name.\n' "$bin_dir" ;;
    esac
    if [ -n "$relay" ]; then
        if [ -n "$port" ]; then
            "$bin_dir/tunnl" configure --server "$relay" --port "$port" </dev/tty
        else
            "$bin_dir/tunnl" configure --server "$relay" </dev/tty
        fi
    else
        printf 'Run tunnl configure --server HOST:PORT to save your relay and client token.\n'
    fi
}

install_docker() {
    . /etc/os-release
    case "${ID:-}/${VERSION_CODENAME:-}" in
        debian/bookworm|debian/trixie) ;;
        *) fail 'install Docker Engine and its Compose plugin first. Automatic Docker setup supports Debian 12 and 13.' ;;
    esac
    apt-get update
    apt-get install -y ca-certificates curl openssl
    if [ ! -e /etc/apt/sources.list.d/docker.sources ] && [ ! -e /etc/apt/sources.list.d/docker.list ]; then
        install -d -m 0755 /etc/apt/keyrings
        curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
        chmod 0644 /etc/apt/keyrings/docker.asc
        cat > /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/debian
Suites: $VERSION_CODENAME
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
        apt-get update
    fi
    apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    systemctl enable --now docker
}

read_server_settings() {
    if [ -z "${TUNNL_BASE_DOMAIN:-}" ]; then
        printf 'Tunnel base domain (e.g. tunnl.example.com): ' >&2
        IFS= read -r TUNNL_BASE_DOMAIN </dev/tty
    fi
    if [ -z "${TUNNL_ACME_EMAIL:-}" ]; then
        printf 'Let’s Encrypt account email: ' >&2
        IFS= read -r TUNNL_ACME_EMAIL </dev/tty
    fi
    if [ -z "${TUNNL_CLOUDFLARE_API_TOKEN:-}" ]; then
        printf 'Cloudflare API token: ' >&2
        terminal=$(stty -g </dev/tty)
        trap 'stty "$terminal" </dev/tty' EXIT
        trap 'exit 1' HUP INT TERM
        stty -echo </dev/tty
        IFS= read -r TUNNL_CLOUDFLARE_API_TOKEN </dev/tty
        stty "$terminal" </dev/tty
        trap - EXIT HUP INT TERM
        printf '\n' >&2
    fi
    case "$TUNNL_BASE_DOMAIN" in
        *[!a-zA-Z0-9.-]*|.*|*.) fail 'enter a base domain such as tunnl.example.com' ;;
        *.*) ;;
        *) fail 'enter a base domain such as tunnl.example.com' ;;
    esac
    [ -n "$TUNNL_ACME_EMAIL" ] && [ -n "$TUNNL_CLOUDFLARE_API_TOKEN" ] ||
        fail 'the ACME email and Cloudflare token are required'
}

setting() {
    case "$2" in
        *"'"*|*'
'*) fail "$1 contains an invalid configuration character" ;;
    esac
    printf "%s='%s'\n" "$1" "$2"
}

server_compose() (
    # Compose gives exported settings precedence over its env file.
    for key in $(env | LC_ALL=C sed -En 's/^((TUNNL|COMPOSE)_[A-Za-z0-9_]*)=.*/\1/p'); do
        unset "$key"
    done
    exec docker compose -f "$install_dir/docker-compose.yml" --env-file "$install_dir/.env" "$@"
)

install_server() {
    [ "$(uname -s)" = Linux ] || fail 'the Compose server installer requires Linux'
    [ "$(id -u)" -eq 0 ] || fail 'run the server installer as root'
    umask 077
    mkdir -p "$install_dir"
    cd "$install_dir"
    install_dir=$(pwd -P)
    fresh=false
    if [ -f .env ]; then
        [ -f docker-compose.yml ] || fail "docker-compose.yml is missing from $install_dir"
        compose_file=docker-compose.yml
    else
        fresh=true
        command -v curl >/dev/null || fail 'install curl first'
        release_tag
        workspace=$(mktemp -d .install.XXXXXX)
        trap 'rm -f "$workspace/docker-compose.yml" "$workspace/.env"; rmdir "$workspace"' EXIT
        compose_file="$workspace/docker-compose.yml"
        curl -fsSL "$raw_repo/$tag/deploy/docker-compose.yml" -o "$compose_file"
    fi
    grep -Eq '^[[:space:]]+TUNNL_ADMIN_PUBLIC[[:space:]]*:' "$compose_file" ||
        fail 'the selected Compose release does not support guided server setup. Select a newer release.'

    if ! docker compose version >/dev/null 2>&1; then
        if command -v docker >/dev/null; then
            fail 'install the Compose plugin for your existing Docker Engine, then rerun this installer'
        fi
        install_docker
    fi

    if [ "$fresh" = true ]; then
        command -v openssl >/dev/null || fail 'install openssl first'
        read_server_settings
        admin_token=$(openssl rand -hex 32)
        client_token=$(openssl rand -hex 32)
        {
            setting TUNNL_IMAGE "ghcr.io/hortlund/tunnl-server:${tag#v}"
            setting TUNNL_BASE_DOMAIN "$TUNNL_BASE_DOMAIN"
            setting TUNNL_ACME true
            setting TUNNL_ACME_EMAIL "$TUNNL_ACME_EMAIL"
            setting TUNNL_CLOUDFLARE_API_TOKEN "$TUNNL_CLOUDFLARE_API_TOKEN"
            setting TUNNL_ADMIN_PUBLIC true
            setting TUNNL_ADMIN_TOKEN "$admin_token"
            setting TUNNL_AUTH_TOKENS "$client_token"
        } > "$workspace/.env"
        if ! ln -T -- "$compose_file" docker-compose.yml 2>/dev/null; then
            cmp -s "$compose_file" docker-compose.yml ||
                fail "a different Compose file already exists in $install_dir"
        fi
        ln -T -- "$workspace/.env" .env ||
            fail "could not create .env in $install_dir. Rerun to use an existing configuration."
    elif [ -n "$tag" ]; then
        release_tag
    fi

    pinned_image=$(server_compose config --images tunnld)
    if [ -n "$tag" ] && [ "$pinned_image" != "ghcr.io/hortlund/tunnl-server:${tag#v}" ]; then
        fail 'this deployment is pinned to a different image. Change TUNNL_IMAGE in its .env to upgrade.'
    fi
    if [ "$fresh" = false ]; then
        printf 'Using the existing deployment in %s.\n' "$install_dir"
    fi
    server_compose pull
    docker run --rm "$pinned_image" --admin-public --version >/dev/null 2>&1 ||
        fail "image $pinned_image does not support HTTPS admin access. Select a newer release."
    server_compose run --rm --no-deps tunnld --check-config
    server_compose up -d --wait --wait-timeout 240
    printf 'tunnld is ready. Configuration and credentials are in %s/.env.\n' "$install_dir"
    if [ "$fresh" = true ]; then
        printf 'Admin: https://admin.%s\nRelay: relay.%s:443\n' "$TUNNL_BASE_DOMAIN" "$TUNNL_BASE_DOMAIN"
    fi
}

mode=${1:-}
case "$mode" in
    -h|--help|'') usage; exit 0 ;;
    client|server) shift ;;
    *) fail "unknown install mode: $mode" ;;
esac
tag= relay= port= bin_dir=/usr/local/bin install_dir=/opt/tunnl
while [ "$#" -gt 0 ]; do
    case "$1" in -h|--help) usage; exit 0 ;; esac
    [ "$#" -ge 2 ] || fail "missing value for $1"
    case "$mode:$1" in
        *:--version) tag=$2 ;;
        client:--bin-dir) bin_dir=$2 ;;
        client:--server) relay=$2 ;;
        client:--port) port=$2 ;;
        server:--install-dir) install_dir=$2 ;;
        *) fail "unknown option for $mode: $1" ;;
    esac
    shift 2
done
case "$mode" in
    client)
        [ -z "$port" ] || [ -n "$relay" ] || fail '--port requires --server'
        install_client
        ;;
    server) install_server ;;
esac
