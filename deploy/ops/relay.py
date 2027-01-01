"""One-host operations for the stock tunnl Docker Compose deployment."""
import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile

PYTHON = "python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f"
RESTIC = "restic/restic:0.20.0@sha256:93999df80d4ac6cb148e82d2ef1fe6a81996f17ff535e772723538211b31555a"
VOLUME_HELPER = Path(__file__).with_name("volume.py")
OVERRIDE = Path("docker-compose.override.yml")
ROLLBACK = Path(".relay-rollback.json")
DIGEST = r"[a-z0-9][a-z0-9.:_/-]*@sha256:[a-f0-9]{64}"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def docker(*args, stdin=None, settings=None):
    # Capture stdout, especially Compose config and inspect which include secrets.
    env = {k: v for k, v in os.environ.items() if not k.startswith(("TUNNL_", "COMPOSE_"))}
    if settings:
        env.update(settings)
    return subprocess.run(["docker", *args], env=env, input=stdin, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE if settings else None, text=True, check=True).stdout.strip()


def compose(*args):
    return docker("compose", *args)


def atomic_write(path, data):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as temp:
        temp.write(data)
        temp.flush()
        os.fsync(temp.fileno())
    os.replace(temp.name, path)


def project_config():
    require(Path("docker-compose.yml").is_file() and Path(".env").is_file(),
            "run in the deployment directory with docker-compose.yml and .env")
    require(Path(".env").stat().st_mode & 0o077 == 0, "chmod 600 .env before continuing")
    require("COMPOSE_FILE=" not in Path(".env").read_text(),
            "COMPOSE_FILE in .env is incompatible with managed overrides")
    for path in ["compose.yaml", "compose.yml", "docker-compose.yaml",
                 "compose.override.yml", "compose.override.yaml", "docker-compose.override.yaml"]:
        require(not Path(path).exists(), "unexpected Compose file " + path)
    if OVERRIDE.exists():
        require(json.loads(OVERRIDE.read_text()).get("x-tunnl-ops") == 1,
                "refusing to replace an unmanaged override")
    config = json.loads(compose("config", "--format", "json"))
    service = config["services"]["tunnld"]
    env = service["environment"]
    require(env["TUNNL_DATABASE"] == "/data/tunnl.db" and
            env.get("TUNNL_ACME_STORAGE", "/data/acme") == "/data/acme",
            "expected the default /data layout")
    require(any(m.get("source") == "tunnl-data" and m["target"] == "/data"
                for m in service["volumes"]), "expected a named tunnl-data volume")
    return config


def inspect_project():
    config = project_config()
    service = config["services"]["tunnld"]
    return (config["name"], service["environment"]["TUNNL_BASE_DOMAIN"], service["image"],
            config["volumes"]["tunnl-data"]["name"])


def active():
    project, domain, image, volume = inspect_project()
    cid = compose("ps", "--all", "-q", "tunnld")
    if not cid:
        return project, domain, None, None
    require(len(cid.splitlines()) == 1, "expected exactly one relay instance")
    state = json.loads(docker("inspect", cid))[0]
    require(state["State"]["Running"] and state["State"]["Health"]["Status"] == "healthy",
            "expected a healthy relay before switching or backing up")
    require(any(m.get("Name") == volume and m["Destination"] == "/data" for m in state["Mounts"]),
            "live volume differs from Compose configuration")
    require(state["Config"]["Image"] == image, "running image differs from Compose configuration")
    return project, domain, state["Image"], volume


def new_volume(project):
    return docker("volume", "create", "--label", "tunnl.project=" + project,
                  project + "-data-" + secrets.token_hex(8))


def helper(target, source=None, cold=False):
    args = ["run", "--rm", "-i", "--network", "none", "--read-only", "--tmpfs", "/tmp",
            "--volume", target + ":/target"]
    if source:
        args += ["--volume", source + ":/source:ro"]
    docker(*args, PYTHON, "python", "-", ("cold" if cold else "copy") if source else "verify",
           stdin=VOLUME_HELPER.read_text())


def restic(vault, *args, data=None, writable=False, drill_volume=None):
    vault = vault.resolve(strict=True)
    require(vault.stat().st_mode & 0o077 == 0, "backup credential directory must be private")
    for path in [vault / "repository", vault / "password", vault / "credentials"]:
        require(path.is_file() and not path.is_symlink() and path.stat().st_mode & 0o077 == 0,
                "supply repository, password and credentials files with mode 0600")
    flags = ["run", "--rm", "--read-only", "--tmpfs", "/tmp",
             "--env-file", str(vault / "credentials"),
             "--volume", f"{vault}:/run/vault:ro",
             "-e", "RESTIC_REPOSITORY_FILE=/run/vault/repository",
             "-e", "RESTIC_PASSWORD_FILE=/run/vault/password"]
    if data:
        flags.extend(["--volume", data + ":/data" + ("" if writable else ":ro")])
    if drill_volume is not None:
        require((vault / "repository").read_text().strip() == "/repo", "expected a drill repository")
        flags.extend(["--volume", f"{drill_volume}:/repo"])
    else:
        require((vault / "repository").read_text().strip() != "/repo", "use an off-host repository")
    return docker(*flags, RESTIC, "--no-cache", *args)


def backup(vault, *, drill_volume=None):
    project, domain, _, source = active()
    require(source, "no running service to back up")
    stage = new_volume(project)
    try:
        helper(stage, source)
        print(restic(vault, "backup", "--host", domain, "--tag", "tunnl", "/data", data=stage,
                     drill_volume=drill_volume))
        if drill_volume is None:
            Path(".relay-last-backup").touch()
    finally:
        docker("volume", "rm", stage)


def override(image, volume):
    return json.dumps({
        "x-tunnl-ops": 1,
        "services": {"tunnld": {"image": image}},
        "volumes": {"tunnl-data": {"external": True, "name": volume}},
    }, indent=2) + "\n"


def install(config):
    if config is None:
        OVERRIDE.unlink(missing_ok=True)
        return
    require(json.loads(config).get("x-tunnl-ops") == 1, "invalid deployment state")
    atomic_write(OVERRIDE, config)


def start():
    compose("up", "--pull", "never", "-d", "--force-recreate", "--wait",
            "--wait-timeout", "240", "tunnld")
    compose("exec", "-T", "tunnld", "/usr/local/bin/tunnld", "healthcheck")


def activate(image, target, previous):
    """The old volume remains untouched. Restore it on check or startup failure."""
    try:
        install(override(image, target))
        _, _, resolved, selected = inspect_project()
        require((resolved, selected) == (image, target), "Compose did not select the new volume and image")
        compose("run", "--pull", "never", "--rm", "--no-deps", "tunnld", "--check-config")
        start()
    except (Exception, KeyboardInterrupt):
        print("Startup failed. Reverting the service and volume.", file=sys.stderr)
        try:
            compose("stop", "tunnld")
        except subprocess.CalledProcessError:
            print("Stop failed. Checking whether the previous service can start.", file=sys.stderr)
        install(previous)
        if previous is not None:
            start()
        raise


def snapshot_id(vault, domain, requested, *, drill_volume=None):
    require(re.fullmatch("[a-f0-9]{8,64}", requested), "supply a unique snapshot ID")
    snapshots = json.loads(restic(vault, "snapshots", "--json", "--host", domain, "--tag", "tunnl",
                                  drill_volume=drill_volume))
    ids = [row["id"] for row in snapshots if row["id"].startswith(requested)]
    require(len(ids) == 1, "snapshot missing, ambiguous or from another domain")
    return ids[0]


def switch(image, vault=None, snapshot=None, confirm=None):
    project, domain, old_image, old_data = active()
    require(re.fullmatch(DIGEST, image), "pin the deployment image by registry digest")
    if snapshot:
        require(domain == confirm, "pass --confirm with the exact relay domain to replace its data")
        selected = snapshot_id(vault, domain, snapshot)
    else:
        require(old_data, "use Compose for the initial installation")
    docker("pull", image)
    switch_loaded(image, project, old_image, old_data, vault, selected if snapshot else None)


def switch_loaded(image, project, old_image, old_data, vault=None, selected=None):
    """Caller holds the lock and has verified the image and active deployment."""
    docker("run", "--rm", "--network", "none", PYTHON, "python", "--version")
    target = new_volume(project)
    previous = None
    if old_data:
        # Keep the exact running image available locally even if its tag moves.
        pinned = "tunnl-rollback:" + old_image.split(":")[1]
        docker("tag", old_image, pinned)
        previous = override(pinned, old_data)
    print("New volume", target, "previous volume", old_data or "none", flush=True)
    if selected:
        try:
            restic(vault, "restore", selected + ":/data", "--target", "/data", "--verify",
                   data=target, writable=True)
            helper(target)
        except (Exception, KeyboardInterrupt):
            docker("volume", "rm", target)
            raise
    if old_data:
        atomic_write(ROLLBACK, previous)
        try:
            compose("stop", "tunnld")
            if not selected:
                helper(target, old_data, cold=True)
        except (Exception, KeyboardInterrupt):
            compose("start", "tunnld")
            raise
    activate(image, target, previous)
    print("Relay is ready. Keep the previous volume until verification is complete.")


def recover(confirm):
    _, domain, _, _ = inspect_project()
    require(domain == confirm, "pass --confirm with the exact relay domain to revert")
    prior = ROLLBACK.read_text()
    state = json.loads(prior)
    docker("volume", "inspect", state["volumes"]["tunnl-data"]["name"])
    docker("image", "inspect", state["services"]["tunnld"]["image"])
    install(prior)
    start()


@contextmanager
def locked():
    with Path(".relay-ops.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vault", type=Path, default=Path("/etc/tunnl/backup"))
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ["init", "backup", "snapshots", "check"]:
        commands.add_parser(name)
    commands.add_parser("deploy").add_argument("image")
    restore = commands.add_parser("restore")
    restore.add_argument("snapshot")
    restore.add_argument("image")
    restore.add_argument("--confirm", required=True)
    commands.add_parser("recover").add_argument("--confirm", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    with locked():
        if args.action == "backup":
            backup(args.vault)
        elif args.action == "restore":
            switch(args.image, args.vault, args.snapshot, args.confirm)
        elif args.action == "deploy":
            switch(args.image)
        elif args.action == "recover":
            recover(args.confirm)
        else:
            print(restic(args.vault, args.action))


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.CalledProcessError, ValueError, KeyError) as exc:
        sys.exit(f"Operations failed: {exc}")
