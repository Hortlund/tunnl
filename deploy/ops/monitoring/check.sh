#!/bin/sh
set -eu
cd "$(dirname "$0")"
promtool() {
    docker run --rm --entrypoint /bin/promtool --network none \
        -w /rules -v "$PWD:/rules:ro" prom/prometheus@sha256:a6f2ddb4d32d78318cb4b13444db5bc15121785be19b74599ae1067a9a20761c "$@"
}
promtool check config --syntax-only relay.yml external.yml
promtool test rules alerts.test.yml
