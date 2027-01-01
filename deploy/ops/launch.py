"""Validate the stock Compose deployment and start a fresh host safely."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import relay
from relay import compose, docker, require


def preflight(required_mode):
    path = Path(".env")
    require(path.is_file() and not path.is_symlink() and path.stat().st_mode & 0o077 == 0,
            "supply an owner-only .env (chmod 600)")
    allowed = set(re.findall(r"\$\{(TUNNL_[A-Z0-9_]+)", Path("docker-compose.yml").read_text()))
    allowed.add("COMPOSE_PROJECT_NAME")
    seen = set()
    for number, line in enumerate(path.read_text().splitlines(), 1):
        if line.strip() and not line.lstrip().startswith("#"):
            key, equals, _ = line.partition("=")
            require(equals and key in allowed and key not in seen,
                    f"unexpected or duplicate setting on line {number}")
            seen.add(key)
    config = relay.project_config()
    require(config["services"].keys() == {"tunnld"}, "expected the stock single-service Compose file")
    service = config["services"]["tunnld"]
    env = service["environment"]
    require(all(re.fullmatch(r"TUNNL_[A-Z0-9_]+", k) and isinstance(v, str) for k, v in env.items()),
            "unexpected service environment")
    require(env["TUNNL_BASE_DOMAIN"].lower().rstrip(".") != "example.com", "replace the example domain")
    ports = service["ports"]
    for port in ports:
        if port["target"] == 9090 or env["TUNNL_REQUIRE_TLS"] != "true":
            require(port.get("host_ip") in ("127.0.0.1", "::1"),
                    "only publish admin or development ports on loopback")
    if required_mode:
        require(env["TUNNL_ACCOUNTS"] == required_mode and not env["TUNNL_AUTH_TOKENS"]
                and env["TUNNL_ADMIN_PUBLIC"] == "false", "expected managed accounts and private admin without bootstrap tokens")
    image = service["image"]
    require("TUNNL_IMAGE" in seen or relay.OVERRIDE.exists(), "set TUNNL_IMAGE explicitly")
    require(re.fullmatch(relay.DIGEST, image) or (
        re.fullmatch(r"[a-z0-9][a-z0-9.:_/-]*:[A-Za-z0-9_][A-Za-z0-9_.-]*", image)
        and not image.endswith(":latest")), "set a specific image version or registry digest")
    return config


def verify_service(service):
    image = service["image"]
    # A local test tag must never silently select a public registry image.
    if not docker("image", "ls", "--quiet", image):
        require("/" in image and "." in image.split("/", 1)[0] and not image.endswith(":local"),
                "build or pull the selected local image first")
        docker("pull", image)
    image_id = docker("image", "inspect", "--format", "{{.Id}}", image)
    args = ["run", "--rm", "--pull", "never", "--network", "none", "--read-only",
            "--security-opt", "no-new-privileges", "--tmpfs", "/tmp",
            "--tmpfs", "/data:mode=0700,uid=65532,gid=65532"]
    env = service["environment"]
    if env.get("TUNNL_TLS_CERT") or env.get("TUNNL_TLS_KEY"):
        mounts = [m for m in service["volumes"] if m["target"] == "/certs"]
        require(len(mounts) == 1 and mounts[0]["type"] == "bind" and mounts[0].get("read_only"),
                "manual certificates require a read-only /certs mount")
        source = mounts[0]["source"]
        require(Path(source).is_dir() and "," not in source, "check the certificate directory")
        args += ["--mount", f"type=bind,src={source},dst=/certs,readonly"]
    for key in env:
        args += ["--env", key]
    # Pass only names on the command line. The validation process has no
    # published ports, external network or access to the live SQLite volume.
    try:
        docker(*args, image_id, "--check-config", settings=env)
    except subprocess.CalledProcessError:
        raise RuntimeError("relay validation failed, check account, TLS, token and limit settings") from None
    return image_id


def check_running(config, image_id):
    cid = compose("ps", "--all", "-q", "tunnld")
    if not cid:
        return False
    require(len(cid.splitlines()) == 1, "expected exactly one relay instance")
    state = json.loads(docker("inspect", cid))[0]
    labels = state["Config"]["Labels"]
    require(Path(labels["com.docker.compose.project.working_dir"]).resolve() == Path.cwd(),
            "a different deployment uses this Compose project name")
    require(state["Image"] == image_id and
            labels["com.docker.compose.config-hash"] == compose("config", "--hash", "tunnld").split()[-1],
            "existing deployment differs, use the upgrade or maintenance procedure")
    require(relay.active()[-1] == config["volumes"]["tunnl-data"]["name"], "unexpected running volume")
    return True


def launch(config, image_id):
    if check_running(config, image_id):
        print("Relay already healthy. No changes made.")
        return
    volume = config["volumes"]["tunnl-data"]["name"]
    require(not relay.OVERRIDE.exists() and not relay.ROLLBACK.exists() and
            volume not in docker("volume", "ls", "-q").splitlines(),
            "existing deployment data found, follow the recovery procedure")
    require(not docker("volume", "ls", "-q", "--filter", "label=tunnl.project=" + config["name"]),
            "managed volumes already exist, inspect them before installing")
    require(config == relay.project_config(), "Compose configuration changed during checks")
    compose("up", "--pull", "never", "--no-recreate", "-d", "--wait", "--wait-timeout", "240", "tunnld")
    require(check_running(config, image_id), "relay failed to start, preserve the volume for diagnosis")
    print("Relay healthy. Save a recovery copy of .env and verify public DNS and TLS.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["validate", "deploy"])
    parser.add_argument("--require-accounts")
    args = parser.parse_args()
    os.umask(0o077)
    with relay.locked():
        if args.action == "deploy" and not args.require_accounts and not Path(".env").exists():
            subprocess.run([sys.executable, Path(__file__).with_name("setup.py"), "--launch"], check=True)
        config = preflight(args.require_accounts)
        image_id = verify_service(config["services"]["tunnld"])
        print("Compose and isolated relay configuration passed.")
        if args.action == "deploy":
            launch(config, image_id)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        sys.exit(f"Launch failed. {exc}")
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError):
        sys.exit("Launch failed. Check the deployment directory, Docker access, image, Compose config and service health.")
