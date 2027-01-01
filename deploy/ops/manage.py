"""Routine maintenance of a single Compose relay. Run from the deployment directory."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import launch
import relay
from relay import compose, docker, require


def status():
    project, domain, image, volume = relay.inspect_project()
    print(f"{project}  {domain}\nImage   {image}\nVolume  {volume}")
    if relay.ROLLBACK.exists():
        prior = json.loads(relay.ROLLBACK.read_text())
        print("Rollback volume ", prior["volumes"]["tunnl-data"]["name"])
    marker = Path(".relay-last-backup")
    if marker.is_file():
        age = int(time.time() - marker.stat().st_mtime)
        print(f"Last backup  {age // 60} min ago" + (" (overdue)" if age >= 7 * 3600 else ""))
    else:
        print("No recorded backup on this host")
    cid = compose("ps", "--all", "-q", "tunnld")
    require(cid and len(cid.splitlines()) == 1, "expected one installed relay")
    state = json.loads(docker("inspect", cid))[0]
    health = state["State"].get("Health", {}).get("Status", "none")
    print(f"Container  {state['State']['Status']}  health {health}  restarts {state['RestartCount']}")
    require(launch.check_running(relay.project_config(), state["Image"]), "relay not running")
    print(compose("exec", "-T", "tunnld", "/usr/local/bin/tunnld", "--version"))


def update(config, image, vault, *, loaded_id=None):
    """Verify before stopping. Only an authenticated local importer passes loaded_id."""
    if loaded_id is None:
        require(re.fullmatch(relay.DIGEST, image), "provide a verified registry image@sha256:digest")
    project, _, running, volume = relay.active()
    require(volume and launch.check_running(config, running), "use deploy for a fresh host")
    candidate = dict(config["services"]["tunnld"], image=image)
    verified = launch.verify_service(candidate)
    if loaded_id is not None:
        require(verified == loaded_id, "loaded image identity changed")
    if running == verified:
        print("This image is already healthy. No changes made.")
        return
    relay.backup(vault)
    require(config == relay.project_config() and launch.check_running(config, running),
            "service changed during backup")
    require(docker("image", "inspect", "--format", "{{.Id}}", image) == verified,
            "image changed during backup")
    relay.switch_loaded(image, project, running, volume)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vault", type=Path, default=Path("/etc/tunnl/backup"))
    parser.add_argument("--require-accounts")
    cmd = parser.add_subparsers(dest="action", required=True)
    cmd.add_parser("status", help="show health, version, storage and last backup")
    cmd.add_parser("update", help="validate, back up, upgrade and check health").add_argument("image")
    cmd.add_parser("rollback", help="restore the previous image and volume, losing newer writes").add_argument("domain")
    args = parser.parse_args()
    os.umask(0o077)
    with relay.locked():
        if args.action == "status":
            status()
        elif args.action == "update":
            update(launch.preflight(args.require_accounts), args.image, args.vault)
        else:
            config = launch.preflight(args.require_accounts)
            require(config["services"]["tunnld"]["environment"]["TUNNL_BASE_DOMAIN"] == args.domain,
                    "confirm the exact base domain to discard writes since cutover")
            relay.recover(args.domain)
            status()


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        sys.exit(f"Maintenance stopped. {error}")
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError):
        sys.exit("Maintenance failed. Check Docker, backup access, lock and deployment state. Keep all volumes.")
