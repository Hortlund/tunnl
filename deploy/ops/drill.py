"""Disposable Compose backup, restore and rollback drill on loopback."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

import relay


def admin(*args):
    return relay.compose("exec", "-T", "tunnld", "/usr/local/bin/tunnld",
                         "admin", "--json", *args)


def exercise(root, image):
    os.chdir(root)
    os.umask(0o077)
    Path("docker-compose.yml").write_bytes(
        Path(__file__).resolve().parents[1].joinpath("docker-compose.yml").read_bytes()
    )
    Path("certs").mkdir()
    Path(".env").write_text(f"""TUNNL_BASE_DOMAIN=tunnl.test
TUNNL_IMAGE={image}
TUNNL_BIND_IP=127.0.0.1
TUNNL_PUBLIC_PORT=0
TUNNL_ADMIN_PORT=0
TUNNL_HTTP_PORT=0
TUNNL_ACME=false
TUNNL_REQUIRE_TLS=false
TUNNL_ADMIN_ADDR=:9090
TUNNL_ADMIN_ALLOW_REMOTE=true
TUNNL_ADMIN_TOKEN={secrets.token_hex(32)}
""")
    # Use a unique temporary Compose project, vault and local encrypted repository.
    Path("repository").mkdir()
    vault = Path("vault")
    vault.mkdir()
    (vault / "password").write_text(secrets.token_hex(32))
    (vault / "repository").write_text("/repo")
    (vault / "credentials").touch()
    relay.restic(vault, "init")
    project = relay.inspect_project()[0]
    volumes = []
    try:
        relay.start()
        _, domain, _, original = relay.active()
        admin("tokens", "create", "--label", "preserved")
        relay.backup(vault)
        relay.restic(vault, "check")
        snapshots = json.loads(relay.restic(vault, "snapshots", "--json"))
        snapshot = relay.snapshot_id(vault, domain, snapshots[0]["id"][:8])
        admin("tokens", "create", "--label", "after-backup")
        destination = relay.new_volume(project)
        volumes.append(destination)
        relay.restic(vault, "restore", snapshot + ":/data", "--target", "/data",
                     "--verify", data=destination, writable=True)
        relay.helper(destination)
        previous = relay.override(image, original)
        relay.compose("stop", "tunnld")
        relay.activate(image, destination, previous)
        tokens = admin("tokens", "list")
        assert "preserved" in tokens and "after-backup" not in tokens, "unexpected restore contents"
        # A missing candidate image must restore both original image and volume.
        relay.compose("stop", "tunnld")
        isolated = relay.new_volume(project)
        volumes.append(isolated)
        relay.helper(isolated, destination, cold=True)
        try:
            relay.activate("tunnl-missing:" + secrets.token_hex(12), isolated, previous)
        except subprocess.CalledProcessError:
            pass
        else:
            raise AssertionError("an invalid deployment succeeded")
        assert "after-backup" in admin("tokens", "list"), "rollback lost changes"
        assert relay.active()[-1] == original, "rollback used wrong volume"
    finally:
        try:
            relay.compose("down")
        finally:
            relay.OVERRIDE.unlink(missing_ok=True)
            relay.compose("down", "--volumes")
            for volume in volumes:
                relay.docker("volume", "rm", volume)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="tunnl-drill-") as directory:
        exercise(directory, sys.argv[1])
    print("Encrypted backup, restore and failed deployment rollback passed")
