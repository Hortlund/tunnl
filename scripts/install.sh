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
  sh install.sh server [--version vX.Y.Z] [--install-dir DIR] [--update]

Client defaults to /usr/local/bin. Pass --server to configure the client during installation.
Server defaults to /opt/tunnl and prompts for Cloudflare DNS-01 setup.
Use server --update to back up and update an existing Compose deployment.
Use --version for prereleases. Otherwise, a new installation uses the latest stable release.
EOF
}

is_release_tag() {
    printf '%s\n' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*)?$'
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
    is_release_tag "$tag" ||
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

    installed=false
    [ ! -f "$bin_dir/tunnl" ] || installed=true
    set -- sh -eu -c '
        [ ! -d "$1/tunnl" ] || exit 1
        [ -d "$1" ] || install -d "$1"
        staged=$(mktemp "$1/.tunnl-install.XXXXXX")
        trap '\''rm -f "$staged"'\'' EXIT
        install -m 0755 "$2" "$staged"
        mv -f "$staged" "$1/tunnl"
    ' sh "$bin_dir" "$workspace/tunnl"
    if [ "$bin_dir" = /usr/local/bin ] && [ "$(id -u)" -ne 0 ] && [ ! -w "$bin_dir" ]; then
        set -- sudo "$@"
    fi
    "$@"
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
    elif [ "$installed" = false ]; then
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

write_image_pin() {
    LC_ALL=C awk -v image="$2" '
        function print_pin() { print "TUNNL_IMAGE=" single_quote image single_quote line_ending }
        BEGIN {
            single_quote = sprintf("%c", 39)
            utf8_bom = sprintf("%c%c%c", 239, 187, 191)
        }
        NR == 1 && /\r$/ { line_ending = "\r" }
        NR == 1 && index($0, utf8_bom) == 1 {
            printf "%s", utf8_bom
            $0 = substr($0, 4)
        }
        {
            value = $0
            if (quote == "") {
                if ($0 ~ /^# Image pin managed by tunnl update\r?$/) next
                image_setting = $0 ~ /^[[:space:]]*(export[[:space:]]+)?TUNNL_IMAGE([[:space:]]*[:=]|[[:space:]]*$)/
                if (image_setting && !wrote_pin) {
                    print_pin()
                    wrote_pin = 1
                }
                # Track quoted values so lines inside them stay part of the original setting.
                if (sub(/^[[:space:]]*(export[[:space:]]+)?[^#[:space:]:=][^[:space:]:=]*[[:space:]]*[:=][[:space:]]*/, "", value)) {
                    first = substr(value, 1, 1)
                    if (first == single_quote || first == "\"") {
                        quote = first
                        value = substr(value, 2)
                    }
                }
            }
            if (!image_setting) print
            if (quote != "") {
                gsub(/\\./, "", value)
                if (index(value, quote)) quote = ""
            }
        }
        END { if (!wrote_pin) print_pin() }
    ' "$1"
}

server_compose() (
    # Compose gives exported settings precedence over its env file.
    for key in $(env | LC_ALL=C sed -En 's/^((TUNNL|COMPOSE)_[A-Za-z0-9_]*)=.*/\1/p'); do
        unset "$key"
    done
    exec docker compose --project-directory "$install_dir" -f "${update_compose_file:-$install_dir/docker-compose.yml}" \
        --env-file "${update_env_file:-$install_dir/.env}" "$@"
)

render_update_config() (
    services=$(server_compose config --no-env-resolution --services) || exit 1
    # Selecting tunnld enables its profiles. Keep the project's other active services in the snapshot.
    set -- "$@" tunnld
    set -f
    for service in $services; do
        [ "$service" = tunnld ] || set -- "$@" "$service"
    done
    server_compose "$@"
)

normalize_compose_label_keys() {
    # Compose escapes dollars in mapping keys when it renders YAML, but interpolates only values on reload.
    LC_ALL=C awk '
        /^[^[:space:]]/ { services = /^services:/ }
        /^    [^[:space:]]/ { labels = services && /^    labels:$/ }
        labels && /^      [^[:space:]]/ {
            # Canonical YAML uses an explicit key for multiline strings.
            multiline_key = /^      \? /
            if (multiline_key) gsub(/\$\$/, "$")
            else {
                key = substr($0, 7)
                if (match(key, /^(\047([^\047]|\047\047)*\047|"([^"\\]|\\.)*"):/)) end = RLENGTH - 1
                else if (match(key, /:([[:blank:]]|$)/)) end = RSTART - 1
                else end = 0
                prefix = substr(key, 1, end)
                gsub(/\$\$/, "$", prefix)
                $0 = "      " prefix substr(key, end + 1)
            }
        }
        labels && multiline_key && /^        / { gsub(/\$\$/, "$") }
        { print }
    ' "$1"
}

freeze_compose() {
    # Compose inlines label_file values but retains the file references in its YAML output.
    LC_ALL=C awk -v mode="${2:-}" '
        /^[^[:space:]]/ { services = /^services:/ }
        services && (/^    label_file:/ || (mode == "probe" && /^    (post_start|pre_stop):/)) {
            dropping = 1
            next
        }
        dropping && (/^     / || /^[[:space:]]*$/) { next }
        { dropping = 0 }
        services && mode == "rollback" && $0 == "    image: tunnl-rollback-snapshot-placeholder" {
            print "    image: \"${TUNNL_IMAGE:?set TUNNL_IMAGE}\""
            pins++
            next
        }
        { print }
        END { if (mode == "rollback" && pins != 1) exit 1 }
    ' "$1"
}

relay_lifecycle_config() {
    # Compose start traverses dependencies. A relay-only model keeps recovery scoped to the existing relay.
    LC_ALL=C awk '
        /^[^[:space:]]/ { services = /^services:$/ }
        /^name:|^services:$/ { print; next }
        services && /^  [^[:space:]]/ {
            relay = /^  tunnld:$/
            if (relay) print
            next
        }
        services && relay && /^    [^[:space:]]/ {
            keep = /^    (image|environment|user|working_dir|stop_grace_period|pre_stop|post_start):/
        }
        services && relay && keep { print }
    ' "$1"
}

resolve_candidate() (
    unresolved="$2/candidate-input.json"
    with_candidate_env="$2/candidate-env-input.json"
    resolved="$2/candidate-resolved.yml"
    update_env_file="$1" render_update_config config --no-normalize --no-env-resolution --format json > "$unresolved" || exit 1

    # Compose resolves env_file paths in this JSON, without loading their contents yet.
    # Redirect the deployment .env in those lists before resolving the service environment.
    TUNNL_LIVE_ENV_PATH="$install_dir/.env" TUNNL_CANDIDATE_ENV_PATH="$1" LC_ALL=C awk '
        function compose_path(value,    result, i, byte) {
            result = "\""
            for (i = 1; i <= length(value); i++) {
                byte = substr(value, i, 1)
                if (byte in escaped) byte = escaped[byte]
                result = result byte
            }
            return result "\""
        }
        function path_argument(value,    result, i, j, byte, escape, size) {
            for (i = 2; i < length(value); i++) {
                byte = substr(value, i, 1)
                if (byte == "\\") {
                    size = substr(value, i + 1, 1) == "u" ? 6 : 2
                    escape = substr(value, i, size)
                    if (!(escape in decoded)) return ""
                    byte = decoded[escape]
                    i += size - 1
                } else if (byte == "$" && substr(value, i + 1, 1) == "$") {
                    i++
                }
                for (j = 1; j <= length(byte); j++) result = result octal[substr(byte, j, 1)]
            }
            return result
        }
        function points_to_live_env(value,    argument, command, path, line, count, status) {
            if (value in matches) return matches[value]
            argument = path_argument(value)
            if (argument == "") return 0
            # Only octal escapes are inserted into the command. Path characters stay in one quoted argument.
            command = "path=$(printf %b " single_quote argument single_quote "; printf .); readlink -f -- \"${path%.}\" 2>/dev/null"
            while ((command | getline line) > 0) {
                if (count++) path = path "\n"
                path = path line
            }
            status = close(command)
            return matches[value] = (status == 0 && path == ENVIRON["TUNNL_LIVE_ENV_PATH"])
        }
        BEGIN {
            for (i = 1; i < 32; i++) escaped[sprintf("%c", i)] = sprintf("\\u%04x", i)
            escaped["\b"] = "\\b"; escaped["\t"] = "\\t"; escaped["\n"] = "\\n"
            escaped["\f"] = "\\f"; escaped["\r"] = "\\r"
            escaped["\\"] = "\\\\"; escaped["\""] = "\\\""; escaped["$"] = "$$"
            escaped["&"] = "\\u0026"; escaped["<"] = "\\u003c"; escaped[">"] = "\\u003e"
            for (byte in escaped) decoded[escaped[byte]] = byte
            decoded["\\/"] = "/"
            decoded["\\u2028"] = sprintf("%c%c%c", 226, 128, 168)
            decoded["\\u2029"] = sprintf("%c%c%c", 226, 128, 169)
            for (i = 1; i < 256; i++) octal[sprintf("%c", i)] = sprintf("\\0%03o", i)
            single_quote = sprintf("%c", 39)
            field = "          \"path\": "
            live = compose_path(ENVIRON["TUNNL_LIVE_ENV_PATH"])
            candidate = compose_path(ENVIRON["TUNNL_CANDIDATE_ENV_PATH"])
        }
        /^      "env_file": \[/ { reading_env_files = 1 }
        /^      "label_file": \[/ { reading_label_files = 1 }
        /^      \]/ { reading_env_files = reading_label_files = 0 }
        # Compose has already merged label_file into labels, including explicit
        # overrides. Redirecting the path now would keep the old image label.
        reading_label_files && /^        "/ {
            value = substr($0, 9)
            sub(/,$/, "", value)
            if (value == live || points_to_live_env(value)) {
                print "Use a separate label_file for Compose labels. The deployment .env cannot be used as a label_file during automatic updates." > "/dev/stderr"
                exit 1
            }
        }
        reading_env_files && index($0, field) == 1 {
            value = substr($0, length(field) + 1)
            comma = sub(/,$/, "", value) ? "," : ""
            if (value == live || points_to_live_env(value)) $0 = field candidate comma
        }
        /^      "labels": \{$/ { reading_labels = 1 }
        /^      \},?$/ { reading_labels = 0 }
        reading_labels && match($0, /^        "([^"\\]|\\.)*":/) {
            key = substr($0, 1, RLENGTH)
            value = substr($0, RLENGTH + 1)
            gsub(/\$\$/, "$", key)
            $0 = key value
        }
        { print }
    ' "$unresolved" > "$with_candidate_env" || exit 1

    update_compose_file="$with_candidate_env" update_env_file="$1" \
        render_update_config config --no-normalize --no-path-resolution > "$2/rendered.yml" || exit 1
    normalize_compose_label_keys "$2/rendered.yml" > "$resolved" || exit 1
    freeze_compose "$resolved"
)

service_hash_with_image() {
    update_env_file="$1" server_compose --profile '*' -f - config --hash tunnld <<COMPOSE
services:
  tunnld:
    image: '$2'
COMPOSE
}

verify_saved_labels() (
    image_id=$(docker inspect --format '{{.Image}}' "$1") || exit 1
    labels_template='{{range $key,$value := .Config.Labels}}{{printf "%s: %s\n" (json $key) (json $value)}}{{end}}'
    image_labels=$(docker image inspect --format "$labels_template" "$image_id") || exit 1
    running_labels=$(docker inspect --type container --format "$labels_template" "$1") || exit 1
    snapshot=$(update_env_file="$2" server_compose config --format json tunnld) || exit 1
    # Overlay saved service labels on the image defaults and compare with the running container.
    # Both commands encode keys and values as JSON strings, including any embedded newlines.
    printf '%s\n' "$image_labels" --- "$snapshot" --- "$running_labels" | LC_ALL=C awk '
        $0 == "---" { source++; next }
        source == 1 {
            if (/^    "tunnld": \{$/) found_service = service = 1
            if (/^    \},?$/) service = 0
            if (service && /^      "labels": \{$/) labels = 1
            if (/^      \},?$/) labels = 0
            if (!labels || !/^        "/) next
            sub(/^        /, "")
            sub(/,$/, "")
            gsub(/\$\$/, "$")
        }
        source != 1 {
            # Docker inspect leaves these characters unescaped in its JSON template output.
            gsub(/</, "\\u003c")
            gsub(/>/, "\\u003e")
            gsub(/&/, "\\u0026")
        }
        /^"com\.docker\.compose\./ { next }
        match($0, /^"([^"\\]|\\.)*": /) {
            key = substr($0, 1, RLENGTH - 2)
            value = substr($0, RLENGTH + 1)
            if (source < 2) expected[key] = value
            else if ((key in expected) && expected[key] == value) delete expected[key]
            else mismatch = 1
        }
        END {
            for (key in expected) mismatch = 1
            exit (!found_service || mismatch)
        }
    '
)

verify_running_service() (
    running_hash=$(docker inspect --type container --format '{{with index .Config "Labels"}}{{index . "com.docker.compose.config-hash"}}{{end}}' "$1") || exit 1
    [ -n "$running_hash" ] ||
        fail 'could not verify the running relay configuration. Use the manual update procedure.'
    resolved_hash=$(service_hash_with_image "$2" "$3") ||
        fail 'could not resolve the rollback configuration. Use the manual update procedure.'
    # Containers created from the original Compose file may still hash the label_file entries.
    if [ "$resolved_hash" != "tunnld $running_hash" ] && [ -n "${4:-}" ]; then
        resolved_hash=$(update_compose_file="$4" service_hash_with_image "${5:-$2}" "$3") ||
            fail 'could not resolve the rollback configuration. Use the manual update procedure.'
        # A live label_file can fill in a key missing from the frozen snapshot during the legacy hash check.
        if [ "$resolved_hash" = "tunnld $running_hash" ]; then
            verify_saved_labels "$1" "$2" ||
                fail 'the saved Compose labels do not match the running relay. Restore the running settings or use the manual update procedure.'
        fi
    fi
    [ "$resolved_hash" = "tunnld $running_hash" ] ||
        fail 'the deployment settings do not match the running relay. Restore the running settings or use the manual update procedure.'
)

single_relay_image() (
    # --images includes dependencies, and --hash ignores scale and deploy.replicas.
    config=$(server_compose config --no-env-resolution --format json tunnld) || exit 1
    printf '%s\n' "$config" | LC_ALL=C awk '
        /^  "services": \{$/ { services = 1 }
        /^  \},?$/ { services = 0 }
        services && /^    "tunnld": \{$/ { relay = 1 }
        /^    \},?$/ { relay = deploy = 0 }
        relay && /^      "deploy": \{$/ { deploy = 1 }
        /^      \},?$/ { deploy = 0 }
        (relay && /^      "scale":/) || (deploy && /^        "replicas":/) {
            if ($2 !~ /^1,?$/) exit 1
        }
        relay && /^      "image": "[^"]+",?$/ {
            sub(/^      "image": "/, "")
            sub(/",?$/, "")
            image = $0
        }
        END { print image }
    ' || fail 'automatic updates require exactly one tunnld replica. Check scale and deploy.replicas.'
)

relay_service_container() (
    ids=$(server_compose ps --all -q tunnld) || exit 1
    set -f
    set -- $ids
    container=
    if [ "$#" -gt 0 ]; then
        inspected=$(docker inspect --type container --format '{{if ne (lower (index .Config.Labels "com.docker.compose.oneoff")) "true"}}{{.Id}}{{end}}' "$@") || exit 1
        container=$(printf '%s\n' "$inspected" | sed '/^$/d')
    fi
    case "$container" in
        ''|*[!0-9a-f]*) fail 'expected exactly one tunnld service container in this Compose project' ;;
    esac
    printf '%s\n' "$container"
)

relay_volume() (
    has_subpath=$(docker inspect --type container --format '{{range index .HostConfig "Mounts"}}{{if and (eq .Target "/data") (eq .Type "volume")}}{{with index . "VolumeOptions"}}{{if index . "Subpath"}}yes{{end}}{{end}}{{end}}{{end}}' "$1") || exit 1
    [ -z "$has_subpath" ] || fail 'automatic updates require /data to mount the volume root. Use the manual update procedure for a volume subpath.'
    docker inspect --type container --format '{{range .Mounts}}{{if and (eq .Destination "/data") (eq .Type "volume") .RW}}{{.Name}}{{end}}{{end}}' "$1"
)

relay_env() (
    entry=$(docker inspect --type container --format '{{range .Config.Env}}{{if eq (index (split . "=") 0) "'"$2"'"}}{{printf "%s;\n" .}}{{end}}{{end}}' "$1") || exit 1
    value=${entry#"$2="}
    value=${value%;}
    case "$value" in
        *'
'*) fail "could not determine $2. Use the manual update procedure for multiple values or multiline settings." ;;
    esac
    printf '%s\n' "$value"
)

relay_data_path() (
    path=$2
    case "$path" in
        /*) ;;
        *) workdir=$(docker inspect --type container --format '{{.Config.WorkingDir}}' "$1") || exit 1
            path="${workdir%/}/$path" ;;
    esac
    case "$path/" in
        /data/*) ;;
        *) fail "automatic updates require $3 to be inside /data. Use the manual update procedure for separate storage." ;;
    esac
    case "$path/" in
        */../*) fail "use the manual update procedure for $3 paths with parent directory components" ;;
    esac
    printf '%s\n' "$path"
)

relay_database_path() (
    database=$(relay_env "$1" TUNNL_DATABASE) || exit 1
    database=${database:-.data/tunnl.db}
    case "$database" in
        file:*|:memory:|*\?*) fail 'automatic updates require a filesystem SQLite path. Use the manual update procedure for a SQLite URI or special path.' ;;
    esac
    database=$(relay_data_path "$1" "$database" 'the SQLite database') || exit 1
    case "$database" in
        /data/?*) ;;
        *) fail 'automatic updates require a SQLite file inside /data. Use the manual update procedure for a different database layout.' ;;
    esac

    mounts=$(docker inspect --type container --format '{{range .Mounts}}{{println .Destination}}{{end}}{{range $path, $options := index .HostConfig "Tmpfs"}}{{printf "%s/\n" $path}}{{end}}' "$1") || exit 1
    if printf '%s\n' "$mounts" | grep -q '^/data/'; then
        fail 'automatic updates require /data to be backed by one volume. Use the manual update procedure for mounts inside /data.'
    fi
    printf '%s\n' "$database"
)

relay_boolean() (
    enabled=$(relay_env "$1" "$2") || exit 1
    # Match the boolean values accepted by tunnld's flags.
    case "$enabled" in
        ''|0|f|F|false|False|FALSE) echo false ;;
        1|t|T|true|True|TRUE) echo true ;;
        *) fail "invalid $2 setting. Set it to true or false before updating." ;;
    esac
)

relay_acme_storage() (
    enabled=$(relay_boolean "$1" TUNNL_ACME) || exit 1
    [ "$enabled" = true ] || exit 0
    storage=$(relay_env "$1" TUNNL_ACME_STORAGE) || exit 1
    relay_data_path "$1" "${storage:-.data/acme}" 'ACME storage'
)

verify_relay_features() (
    healthcheck=$(docker inspect --type container --format '{{with index .Config "Healthcheck"}}{{json (index . "Test")}}{{end}}' "$2") || exit 1
    case "$healthcheck" in
        '["CMD",'*|'["CMD-SHELL",'*) ;;
        *) fail 'automatic updates require an enabled tunnld health check. Restore the image health check before updating.' ;;
    esac

    current_admin=$(relay_boolean "$1" TUNNL_ADMIN_PUBLIC) || exit 1
    candidate_admin=$(relay_boolean "$2" TUNNL_ADMIN_PUBLIC) || exit 1
    if [ "$candidate_admin" = true ]; then
        # Older binaries silently ignore unknown environment settings. Probe the flag instead.
        image_id=$(docker inspect --format '{{.Image}}' "$2") || exit 1
        docker run --rm --network none --pull never --entrypoint /usr/local/bin/tunnld "$image_id" --admin-public --version >/dev/null ||
            fail 'could not verify HTTPS admin support in the selected image. Select a release that supports --admin-public.'
    elif [ "$current_admin" = true ]; then
        fail 'the new relay would disable HTTPS admin access. Restore TUNNL_ADMIN_PUBLIC before updating.'
    fi
)

env_metadata() {
    # GNU and BSD stat use different format options.
    stat -c '%u:%g:%a' "$1" 2>/dev/null || stat -f '%u:%g:%Lp' "$1"
}

running_release_tag() (
    label=$(docker image inspect --format '{{with index .Config "Labels"}}{{index . "org.opencontainers.image.version"}}{{end}}' "$1" 2>/dev/null) || label=
    current="v${label#v}"
    if ! is_release_tag "$current"; then
        # A digest selects the image independently of any tag in the reference.
        case "$2" in
            *@*) exit 1 ;;
            ghcr.io/hortlund/tunnl-server:*) current="v${2##*:}" ;;
            *) exit 1 ;;
        esac
        is_release_tag "$current" || exit 1
    fi
    printf '%s\n' "$current"
)

verify_relay_data() {
    # An absolute filename can still point outside the volume through a symlink.
    docker run --rm --network none --mount "type=volume,source=$1,target=/data,readonly" alpine:3.24 sh -eu -c '
        check_path() (
            path=$1
            while [ "$path" != /data ]; do
                test ! -L "$path"
                path=${path%/*}
            done
        )
        check_path "$1"
        # SQLite can create a new database during validation, masking a missing backup.
        if [ ! -f "$1" ] || [ ! -s "$1" ]; then
            printf "Expected an existing, non-empty SQLite file at %s.\n" "$1" >&2
            exit 1
        fi
        for suffix in -wal -shm -journal; do
            test ! -L "$1$suffix"
        done
        if [ -n "$2" ]; then
            check_path "$2"
            if [ -e "$2" ]; then
                test -d "$2"
                link=$(find "$2" -type l -print -quit)
                test -z "$link"
            fi
        fi
    ' sh "$2" "$3" ||
        fail 'could not verify the relay data. Use the manual update procedure for symlinked SQLite files or ACME storage.'
}

update_server() (
    [ -f .env ] && [ -f docker-compose.yml ] || fail "no existing Compose deployment in $install_dir"
    [ ! -L .env ] || fail 'the updater requires a regular .env file in the deployment directory'
    command -v curl >/dev/null || fail 'install curl first'
    docker compose version >/dev/null 2>&1 || fail 'install Docker Engine and its Compose plugin first'

    server_compose config --no-env-resolution --no-path-resolution --no-normalize --help >/dev/null 2>&1 ||
        fail 'automatic updates require Docker Compose 2.35.0 or later with --no-env-resolution and --no-path-resolution. Upgrade the Compose plugin or use the manual update procedure.'

    workspace= probe_container= staging_volume= restart_previous=false
    verify_update_inputs() {
        resolve_candidate "$new_env" "$install_dir/$workspace" > "$current_compose" &&
            cmp -s "$current_compose" "$candidate_compose" &&
            cmp -s docker-compose.yml "$workspace/original-compose.yml" &&
            [ -f .env ] && [ ! -L .env ] && cmp -s .env "$original_env" &&
            [ "$(env_metadata .env)" = "$original_metadata" ] ||
            fail 'the deployment settings changed during the update. Rerun with the current settings.'
    }
    capture_rollback() {
        # Preserve portable paths and project-local resource names in the backup.
        if ! update_env_file="$original_env" render_update_config -f - config --no-normalize --no-path-resolution > "$workspace/rendered.yml" <<'COMPOSE'
services:
  tunnld:
    image: tunnl-rollback-snapshot-placeholder
COMPOSE
        then
            fail 'could not save the resolved rollback configuration. Use the manual update procedure.'
        fi
        normalize_compose_label_keys "$workspace/rendered.yml" > "$rollback_resolved" &&
            freeze_compose "$rollback_resolved" rollback > "$rollback_compose" ||
            fail 'could not save the rollback image setting. Use the manual update procedure.'
        saved_image=$(update_compose_file="$rollback_compose" update_env_file="$rollback_env" single_relay_image)
        [ "$saved_image" = "$rollback_image" ] ||
            fail 'the saved Compose configuration does not select the recorded rollback image. Use the manual update procedure.'
        update_compose_file="$rollback_compose" verify_running_service "$container" "$rollback_env" "$old_image" \
            "$rollback_resolved" "$original_env"
    }
    relay_lifecycle() (
        update_compose_file=$lifecycle_compose
        update_env_file=$rollback_env
        [ "$(relay_service_container)" = "$container" ] ||
            fail 'the tunnld service container changed during the update'
        server_compose "$1" tunnld
    )
    cleanup_update() {
        status=$?
        trap - EXIT HUP INT TERM
        if [ "$restart_previous" = true ]; then
            relay_lifecycle start >/dev/null || printf 'Could not restart the previous relay in %s.\n' "$install_dir" >&2
        fi
        if [ -n "$probe_container" ]; then
            docker rm -f "$probe_container" >/dev/null || true
        fi
        if [ -n "$staging_volume" ]; then
            docker volume rm "$staging_volume" >/dev/null || true
        fi
        if [ -n "$workspace" ]; then
            rm -f "$workspace/.env" "$workspace/original.env" "$workspace/original-compose.yml" \
                "$workspace/rollback.env" "$workspace/rollback-resolved.yml" "$workspace/rollback-compose.yml" \
                "$workspace/candidate-compose.yml" "$workspace/current-compose.yml" "$workspace/candidate-resolved.yml" \
                "$workspace/candidate-input.json" "$workspace/candidate-env-input.json" "$workspace/rendered.yml" \
                "$workspace/probe-compose.yml" "$workspace/lifecycle-compose.yml"
            rmdir "$workspace" || true
        fi
        exit "$status"
    }
    trap cleanup_update EXIT
    trap 'exit 1' HUP INT TERM

    workspace=$(mktemp -d .update.XXXXXX)
    original_env="$install_dir/$workspace/original.env"
    cp -p .env "$original_env"
    original_metadata=$(env_metadata "$original_env")
    cp docker-compose.yml "$workspace/original-compose.yml"
    container=$(update_env_file="$original_env" relay_service_container)
    volume=$(relay_volume "$container")
    [ -n "$volume" ] || fail 'could not identify the existing writable named volume mounted at /data'
    old_image=$(docker inspect --format '{{.Config.Image}}' "$container")
    health=$(docker inspect --format '{{if .State.Running}}{{with index .State "Health"}}{{.Status}}{{end}}{{end}}' "$container")
    pinned_image=$(update_env_file="$original_env" single_relay_image)
    requested_tag=$tag
    release_tag
    image="ghcr.io/hortlund/tunnl-server:${tag#v}"
    new_env="$install_dir/$workspace/.env"
    cp -p "$original_env" "$new_env"
    write_image_pin "$original_env" "$image" > "$new_env"
    candidate_compose="$install_dir/$workspace/candidate-compose.yml"
    current_compose="$install_dir/$workspace/current-compose.yml"
    resolve_candidate "$new_env" "$install_dir/$workspace" > "$candidate_compose" ||
        fail 'could not resolve the candidate Compose configuration. Use the manual update procedure.'
    candidate_image=$(update_compose_file="$candidate_compose" update_env_file="$new_env" single_relay_image)
    [ "$candidate_image" = "$image" ] ||
        fail 'the Compose service does not use TUNNL_IMAGE for its image'

    if [ "$old_image" = "$image" ] && [ "$pinned_image" = "$image" ] && [ "$health" = healthy ]; then
        verify_relay_features "$container" "$container"
        docker exec "$container" /usr/local/bin/tunnld healthcheck ||
            fail 'the installed relay failed its readiness check.'
        if ! cmp -s "$new_env" "$original_env"; then
            update_compose_file="$candidate_compose" verify_running_service "$container" "$new_env" "$old_image" \
                "$install_dir/$workspace/candidate-resolved.yml"
            verify_update_inputs
            mv -f "$new_env" .env
        fi
        printf 'tunnld %s is already running and healthy.\n' "$tag"
        return
    fi
    old_image_id=$(docker inspect --format '{{.Image}}' "$container")
    if [ -z "$requested_tag" ]; then
        current_tag=$(running_release_tag "$old_image_id" "$old_image") ||
            fail 'could not determine the running image version. Specify --version to select a release.'
        if awk -v current="${current_tag#v}" -v candidate="${tag#v}" 'BEGIN {
            sub(/-.*/, "", current)
            split(current, a, "."); split(candidate, b, ".")
            for (i = 1; i <= 3; i++) {
                if (a[i]+0 != b[i]+0) exit !(a[i]+0 > b[i]+0)
            }
            exit 1
        }'; then
            fail "the running image ($current_tag) is newer than $tag. Specify --version to change release channels."
        fi
    fi

    # The check replaces the command, so reject service overrides that it would skip.
    configured_service=$(update_compose_file="$candidate_compose" update_env_file="$new_env" server_compose --profile '*' config --hash tunnld)
    default_startup_service=$(update_compose_file="$candidate_compose" update_env_file="$new_env" server_compose --profile '*' -f - config --hash tunnld <<'COMPOSE'
services:
  tunnld:
    entrypoint: !reset null
    command: !reset null
COMPOSE
    ) || fail 'could not verify the Compose startup configuration. Update Docker Compose or use the manual update procedure.'
    [ -n "$configured_service" ] && [ "$configured_service" = "$default_startup_service" ] ||
        fail 'automatic updates require the image command and entrypoint. Use the manual update procedure for Compose startup overrides.'
    running_startup=$(docker inspect --type container --format '{{if and (eq .Path "/usr/local/bin/tunnld") (not .Args)}}default{{end}}' "$container")
    [ "$running_startup" = default ] ||
        fail 'automatic updates require the existing relay to use the image command and entrypoint. Use the manual update procedure for startup overrides.'
    database=$(relay_database_path "$container")
    acme_storage=$(relay_acme_storage "$container")

    rollback_env="$install_dir/$workspace/rollback.env"
    rollback_resolved="$install_dir/$workspace/rollback-resolved.yml"
    rollback_compose="$install_dir/$workspace/rollback-compose.yml"
    rollback_image="tunnl-rollback:${old_image_id#sha256:}"
    write_image_pin "$original_env" "$rollback_image" > "$rollback_env"
    capture_rollback

    update_compose_file="$candidate_compose" update_env_file="$new_env" server_compose pull tunnld

    # Inspect the candidate's real mount before overriding /data for the schema check.
    # The helper containers must not run the deployment's lifecycle hooks.
    probe_compose="$install_dir/$workspace/probe-compose.yml"
    freeze_compose "$candidate_compose" probe > "$probe_compose"
    probe_status=0
    probe=$(update_compose_file="$probe_compose" update_env_file="$new_env" \
        server_compose run -d --no-deps --pull never --entrypoint /usr/local/bin/tunnld tunnld --version) || probe_status=$?
    case "$probe" in
        ''|*[!0-9a-f]*) fail 'Docker did not return a container ID for the volume check' ;;
    esac
    probe_container=$probe
    [ "$probe_status" -eq 0 ] && [ "$(docker wait "$probe_container")" = 0 ] || fail 'could not check the new relay container'
    verify_relay_features "$container" "$probe_container"
    candidate_volume=$(relay_volume "$probe_container")
    candidate_database=$(relay_database_path "$probe_container")
    candidate_acme_storage=$(relay_acme_storage "$probe_container")
    docker rm "$probe_container" >/dev/null
    probe_container=
    [ "$candidate_volume" = "$volume" ] ||
        fail "the new relay would not use the existing writable data volume $volume. Restore that /data mount before updating."
    [ "$candidate_database" = "$database" ] ||
        fail 'the new relay must use the existing SQLite database path. Restore that setting or use the manual update procedure.'
    if [ -n "$acme_storage" ] && [ -n "$candidate_acme_storage" ] && [ "$acme_storage" != "$candidate_acme_storage" ]; then
        fail 'the new relay must use the existing ACME storage directory. Restore that setting or use the manual update procedure.'
    fi
    docker pull alpine:3.24
    verify_relay_data "$volume" "$database" "${acme_storage:-$candidate_acme_storage}"

    verify_update_inputs
    capture_rollback
    lifecycle_compose="$install_dir/$workspace/lifecycle-compose.yml"
    relay_lifecycle_config "$rollback_compose" > "$lifecycle_compose"

    mkdir -p backups
    backup=$(mktemp -d "$install_dir/backups/update-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
    cp "$original_env" "$backup/.env"
    cp "$rollback_env" "$backup/rollback.env"
    cp "$workspace/original-compose.yml" "$backup/docker-compose.yml"
    cp "$rollback_compose" "$backup/rollback-compose.yml"
    cp "$candidate_compose" "$backup/candidate-compose.yml"
    cp "$new_env" "$backup/candidate.env"
    candidate_compose="$backup/candidate-compose.yml"
    candidate_env="$backup/candidate.env"
    printf '%s\n' "$old_image" > "$backup/image"
    printf '%s\n' "$old_image_id" > "$backup/image-id"
    restart_previous=$(docker inspect --format '{{.State.Running}}' "$container")
    printf 'Stopping the relay to back up its data.\n'
    relay_lifecycle stop >/dev/null
    docker run --rm --network none --mount "type=volume,source=$volume,target=/data,readonly" alpine:3.24 \
        tar -C /data -czf - . > "$backup/tunnl-data.tar.gz.partial"
    gzip -t "$backup/tunnl-data.tar.gz.partial"
    mv "$backup/tunnl-data.tar.gz.partial" "$backup/tunnl-data.tar.gz"
    printf 'Pre-update backup: %s\n' "$backup"

    staging_volume=$(docker volume create)
    [ -n "$staging_volume" ] || fail 'Docker did not return a staging volume'
    docker run --rm -i --network none --mount "type=volume,source=$staging_volume,target=/data" alpine:3.24 \
        tar -C /data -xzpf - < "$backup/tunnl-data.tar.gz"
    verify_relay_data "$staging_volume" "$database" "${acme_storage:-$candidate_acme_storage}"
    update_compose_file="$probe_compose" update_env_file="$candidate_env" \
        server_compose run --rm --no-deps -T --interactive=false --pull never --volume "$staging_volume:/data" tunnld --check-config ||
        fail "the new relay failed validation against the backup copy in $backup"
    verify_update_inputs
    mv -f "$new_env" .env
    restart_previous=false
    update_compose_file="$candidate_compose" update_env_file="$candidate_env" \
        server_compose up -d --no-deps --pull never --wait --wait-timeout 240 tunnld &&
        updated_container=$(update_compose_file="$candidate_compose" update_env_file="$candidate_env" relay_service_container) &&
        docker exec "$updated_container" /usr/local/bin/tunnld healthcheck ||
        fail "the updated relay did not become ready. The original settings and data are saved in $backup. See the production rollback guide."
    printf 'Updated tunnld to %s.\n' "$tag"
)

install_server() (
    [ "$(uname -s)" = Linux ] || fail 'the Compose server installer requires Linux'
    [ "$(id -u)" -eq 0 ] || fail 'run the server installer as root'
    umask 077
    if [ "$update" = true ]; then
        [ -d "$install_dir" ] || fail "deployment directory does not exist: $install_dir"
    else
        mkdir -p "$install_dir"
    fi
    cd "$install_dir"
    install_dir=$(pwd -P)
    mkdir .tunnl-deployment-lock 2>/dev/null || fail "could not acquire the deployment lock in $install_dir; another install or update may be running"
    trap 'rmdir .tunnl-deployment-lock || true' EXIT
    trap 'exit 1' HUP INT TERM
    if [ "$update" = true ]; then
        update_server
    else
        install_server_release
    fi
)

install_server_release() (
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
)

mode=${1:-}
case "$mode" in
    -h|--help|'') usage; exit 0 ;;
    client|server) shift ;;
    *) fail "unknown install mode: $mode" ;;
esac
tag= relay= port= bin_dir=/usr/local/bin install_dir=/opt/tunnl update=false update_env_file= update_compose_file=
while [ "$#" -gt 0 ]; do
    case "$1" in -h|--help) usage; exit 0 ;; esac
    if [ "$mode:$1" = server:--update ]; then
        update=true
        shift
        continue
    fi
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
