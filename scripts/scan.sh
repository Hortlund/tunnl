#!/bin/sh
# Scan only a local image archive. No access to the Docker socket or repository.
set -eu
image=${1:?pass a local image name}
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
docker save "$image" > "$tmpdir/image.tar"
chmod 644 "$tmpdir/image.tar"
docker run --rm --volume "$tmpdir/image.tar:/scan.tar:ro" \
    -e GRYPE_CHECK_FOR_APP_UPDATE=false \
    anchore/grype:v0.124.0@sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77 \
    docker-archive:/scan.tar --only-fixed --fail-on critical
