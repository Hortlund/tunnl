"""Disposable Compose backup, restore and rollback drill on loopback."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

import launch
import manage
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
    vault = Path("vault")
    vault.mkdir()
    (vault / "password").write_text(secrets.token_hex(32))
    (vault / "repository").write_text("/repo")
    (vault / "credentials").touch()
    with Path(".env").open("a") as out:
        out.write("COMPOSE_PROJECT_NAME=drill-" + secrets.token_hex(8) + "\n")
    project = relay.inspect_project()[0]
    # Restic creates root-only files on native Linux. Keep these out of the
    # runner's temporary directory and let Docker remove the whole volume.
    volumes = []
    try:
        launcher = Path(__file__).with_name("launch.py")
        for action in ("validate", "deploy", "deploy"):
            subprocess.run([sys.executable, launcher, action], check=True)
            if action == "validate":
                assert not relay.compose("ps", "--all", "-q"), "validation started a service"
        manage.status()
        config = launch.preflight(None)
        manage.update(config, image, vault, loaded_id=relay.active()[2])
        repository = relay.new_volume(project)
        volumes.append(repository)
        relay.restic(vault, "init", drill_volume=repository)
        _, domain, _, original = relay.active()
        admin("tokens", "create", "--label", "preserved")
        relay.backup(vault, drill_volume=repository)
        relay.restic(vault, "check", drill_volume=repository)
        snapshots = json.loads(relay.restic(vault, "snapshots", "--json", drill_volume=repository))
        snapshot = relay.snapshot_id(vault, domain, snapshots[0]["id"][:8], drill_volume=repository)
        admin("tokens", "create", "--label", "after-backup")
        destination = relay.new_volume(project)
        volumes.append(destination)
        relay.restic(vault, "restore", snapshot + ":/data", "--target", "/data",
                     "--verify", data=destination, writable=True, drill_volume=repository)
        relay.helper(destination)
        previous = relay.override(image, original)
        relay.compose("stop", "tunnld")
        relay.activate(image, destination, previous)
        manage.status()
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
