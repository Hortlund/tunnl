"""Rehearse release upgrades in disposable homes using pinned client archives."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import subprocess
import sys
import tempfile

from release_evidence import binary_bytes

DEPLOY = Path(__file__).resolve().parents[1] / "deploy"
FIXTURES = json.loads((DEPLOY / "upgrade_fixtures.json").read_text())
EXE = "tunnl.exe" if os.name == "nt" else "tunnl"


def download(root, version):
    arch = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}[platform.machine().lower()]
    system = platform.system().lower()
    extension = "zip" if system == "windows" else "tar.gz"
    name = f"tunnl_{version}_{system}_{arch}.{extension}"
    expected = FIXTURES[version]["clients"][name]
    archive = root / name
    url = f"https://github.com/Hortlund/tunnl/releases/download/v{version}/{name}"
    subprocess.run(["curl", "-q", "--retry", "3", "--max-time", "120", "--proto", "=https",
                    "-fsSL", url, "--output", archive], check=True)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != expected:
        raise RuntimeError(f"release archive checksum mismatch for {name}")
    client = root / version / EXE
    client.parent.mkdir()
    client.write_bytes(binary_bytes(archive, EXE))
    client.chmod(0o700)
    return client


def self_update(home):
    # The shipped updater talks to the real release endpoint. Compare the
    # replacement against our independent fixture pin before executing it.
    client = download(home, "0.2.1")
    expected = download(home, "0.3.0").read_bytes()
    original = client.read_bytes()
    env = {k: v for k, v in os.environ.items() if not k.startswith("TUNNL_")}
    env.update({k: str(home) for k in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME")})

    def run(*args, stdin=None):
        return subprocess.check_output([client, *args], input=stdin, env=env, cwd=home, timeout=150, text=True)

    run("configure", "--token-stdin", "--server", "localhost:8443", "--port", "3001",
        stdin=secrets.token_hex(32) + "\n")
    run("profile", "set", "demo", "api", "--to", "http://localhost:3001/?key=fixture")
    before = {path: path.read_bytes() for path in home.rglob("*.json")}
    if len(before) < 2:
        raise RuntimeError("expected settings and a profile in the isolated home")
    run("update", "--version", "v0.3.0")
    if client.read_bytes() != expected:
        raise RuntimeError("updated client differs from pinned v0.3.0")
    if sys.platform == "win32" and client.with_suffix(".exe.previous").read_bytes() != original:
        raise RuntimeError("Windows update did not retain the original executable")
    if "already installed" not in run("update", "--version", "v0.3.0"):
        raise RuntimeError("repeat update must be a no-op")
    if not all(path.read_bytes() == contents for path, contents in before.items()):
        raise RuntimeError("saved credentials or profile changed during self-update")
    if "fixture" in run("profile", "show", "demo"):
        raise RuntimeError("profile output leaked a private parameter")
    print("Released CLI self-update passed from v0.2.1 to v0.3.0")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("self-update")
    relay = commands.add_parser("relay")
    relay.add_argument("image")
    relay.add_argument("client", type=Path)
    relay.add_argument("--previous", choices=sorted(FIXTURES), action="append")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        root = Path(work).resolve()
        if args.action == "self-update":
            self_update(root)
        else:
            for version in args.previous or ["0.1.0", "0.3.0"]:
                old = download(root, version)
                print(f"Testing released v{version} against {args.image}", flush=True)
                subprocess.run([sys.executable, DEPLOY / "upgrade_smoke.py", args.image, old, args.client, version],
                               check=True, timeout=450)


if __name__ == "__main__":
    main()
