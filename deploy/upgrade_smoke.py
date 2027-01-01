"""Rehearse a Compose update and restore using disposable projects on loopback."""

import hashlib
import http.client
import json
import os
import platform
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

DEPLOY = Path(__file__).resolve().parent
INSTALLER = DEPLOY.parent / "scripts/install.sh"
FIXTURES = json.loads((DEPLOY / "upgrade_fixtures.json").read_text())
PAYLOAD = bytes(range(256)) * 1024
ENV = {k: v for k, v in os.environ.items() if not k.startswith(("TUNNL_", "COMPOSE_"))}


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"upgrade OK")

    def do_POST(self):
        self.connection.settimeout(8)
        if int(self.headers.get("Content-Length", "0")) != len(PAYLOAD):
            self.send_error(400)
            return
        body = self.rfile.read(len(PAYLOAD))
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        for start in range(0, len(body), 8192):
            self.wfile.write(body[start:start + 8192])

    def log_message(self, *args):
        pass


def docker(*args, cwd=None, **kwargs):
    return subprocess.check_output(["docker", *args], cwd=cwd, env=ENV, **kwargs).decode().strip()


def compose(root, *args):
    return docker("compose", "-p", root.name, *args, cwd=root)


def admin(root, *args):
    return json.loads(compose(root, "exec", "-T", "tunnld", "/usr/local/bin/tunnld",
                              "admin", "--json", *args))


def upgrade_client(home, old, new):
    """Reinstall over an existing CLI using a local release archive."""
    home.mkdir()
    client = home / "tunnl"
    shutil.copy(old, client)
    env = dict(ENV, HOME=str(home), XDG_CONFIG_HOME=str(home / "config"))
    subprocess.run([client, "configure", "--token-stdin", "--server", "localhost:8443", "--port", "3001"],
                   env=env, input=secrets.token_hex(32) + "\n", text=True, check=True)
    subprocess.run([client, "profile", "set", "demo", "api", "--to", "http://localhost:3001/?key=fixture"],
                   env=env, check=True)
    saved = {path: path.read_bytes() for path in home.rglob("*.json")}
    assert len(saved) >= 2

    assets = home / "releases/download/v1.0.0-rc.1"
    assets.mkdir(parents=True)
    arch = {"x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}[platform.machine()]
    archive = assets / f"tunnl_1.0.0-rc.1_{sys.platform}_{arch}.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(new, arcname="tunnl")
    checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
    (assets / "checksums.txt").write_text(f"{checksum}  {archive.name}\n")
    repo = "repo=https://github.com/Hortlund/tunnl"
    script = INSTALLER.read_text()
    assert script.count(repo) == 1
    subprocess.run(["sh", "-s", "--", "client", "--version", "v1.0.0-rc.1", "--bin-dir", home],
                   env=env, cwd=home, input=script.replace(repo, "repo=" + home.as_uri()), text=True, check=True)
    assert client.read_bytes() == new.read_bytes()
    assert all(path.read_bytes() == contents for path, contents in saved.items())
    shown = subprocess.check_output([client, "profile", "show", "demo"], env=env, text=True)
    assert "[redacted]" in shown and "fixture" not in shown
    return client


def forward(root, client, token, port, admin_token=None):
    relay = compose(root, "port", "--protocol", "udp", "tunnld", "8443")
    http_port = int(compose(root, "port", "tunnld", "8080").split(":")[-1])
    env = dict(ENV, TUNNL_TOKEN=token, HOME=str(root), XDG_CONFIG_HOME=str(root))
    with subprocess.Popen([client, "--server", relay, "--insecure", "--no-state",
                           "--port", str(port), "--domain", "upgrade"], cwd=root, env=env) as proc:
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and proc.poll() is None:
                conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=3)
                try:
                    conn.request("GET", "/", headers={"Host": "upgrade.tunnl.test"})
                    response = conn.getresponse()
                    if response.read() == b"upgrade OK":
                        if response.status != 200:
                            raise RuntimeError(f"expected HTTP 200 from {client}, got {response.status}")
                        break
                finally:
                    conn.close()
                time.sleep(0.25)
            else:
                raise RuntimeError(f"failed to forward a request using {client}")
            # Stream a request larger than the forwarding buffer in both directions.
            conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=10)
            try:
                chunks = (PAYLOAD[i:i + 8192] for i in range(0, len(PAYLOAD), 8192))
                conn.request("POST", "/echo", body=chunks,
                             headers={"Host": "upgrade.tunnl.test", "Content-Length": str(len(PAYLOAD))})
                response = conn.getresponse()
                assert response.status == 200 and response.read() == PAYLOAD, "streaming echo failed"
            finally:
                conn.close()
            if admin_token:
                addr = compose(root, "port", "tunnld", "9090")
                print("Checking admin and revoking the connected client's token. Expect a rejected reconnect.")
                subprocess.run(["node", DEPLOY / "admin_smoke.cjs", addr], check=True,
                               env=dict(ENV, TUNNL_SMOKE_CHROMIUM=os.getenv("TUNNL_SMOKE_CHROMIUM", "")),
                               input=admin_token, text=True, timeout=90)
                assert not admin(root, "tokens", "list")
                assert not admin(root, "reservations", "list")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def update(root):
    # The candidate is local. Adapt only host requirements and the image source
    # in a private copy, without adding overrides to the production installer.
    script = INSTALLER.read_text()
    for before, after in [
        ('[ "$(uname -s)" = Linux ]', "true"),
        ('[ "$(id -u)" -eq 0 ]', "true"),
        ('image="ghcr.io/hortlund/tunnl-server:${tag#v}"', f'image="{root.name}:${{tag#v}}"'),
        ('update_compose_file="$candidate_compose" update_env_file="$new_env" server_compose pull tunnld',
         'docker image inspect "$image" >/dev/null'),
    ]:
        if script.count(before) != 1:
            raise RuntimeError(f"installer fixture needs updating for {before}")
        script = script.replace(before, after)
    subprocess.run(["sh", "-s", "--", "server", "--update", "--install-dir", str(root),
                    "--version", "v1.0.0-rc.1"], input=script, text=True, cwd=root, env=ENV, check=True)


def verify_state(root, dns):
    assert admin(root, "dns", "show") == dns
    assert [r["domain"] for r in admin(root, "reservations", "list")] == ["upgrade"]
    assert [t["label"] for t in admin(root, "tokens", "list")] == ["smoke"]


def restore(root, backup, previous_id, dns, client, token, port):
    assert (backup / "image-id").read_text().strip() == previous_id
    target = root.with_name(root.name + "-restore")
    target.mkdir()
    # Substitute a new project name throughout the resolved snapshot, including
    # the Compose-managed volume name. Reuse the digest instead of retagging it.
    snapshot = (backup / "rollback-compose.yml").read_text().replace(root.name, target.name)
    (target / "certs").mkdir()
    (target / "docker-compose.yml").write_text(snapshot)
    pin = "tunnl-rollback:" + previous_id.split(":")[1]
    settings = (backup / "rollback.env").read_text().replace(root.name, target.name)
    (target / ".env").write_text(settings.replace(pin, PREVIOUS))
    try:
        compose(target, "create", "--pull", "never", "tunnld")
        container = compose(target, "ps", "--all", "-q", "tunnld")
        assert docker("inspect", "-f", "{{.Image}}", container) == previous_id
        volume = docker("inspect", "-f", '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}}', container)
        if volume != target.name + "_tunnl-data":
            raise RuntimeError("restore requires a new volume for the isolated project")
        with (backup / "tunnl-data.tar.gz").open("rb") as archive:
            docker("run", "--rm", "-i", "--network", "none", "-v", volume + ":/data",
                   "alpine:3.24", "tar", "-C", "/data", "-xzpf", "-", stdin=archive)
        compose(target, "up", "-d", "--no-recreate", "--wait", "--wait-timeout", "60")
        verify_state(target, dns)
        forward(target, client, token, port)
    finally:
        compose(target, "down", "-v")


def rehearse(root, image, old, new, port):
    root.mkdir()
    (root / "certs").mkdir()
    shutil.copy(DEPLOY / "docker-compose.yml", root)
    admin_token = secrets.token_hex(32)
    settings = f"""COMPOSE_PROJECT_NAME={root.name}
TUNNL_IMAGE={PREVIOUS}
TUNNL_BASE_DOMAIN=tunnl.test
TUNNL_BIND_IP=127.0.0.1
TUNNL_HTTP_PORT=0
TUNNL_PUBLIC_PORT=0
TUNNL_ADMIN_PORT=0
TUNNL_ACME=false
TUNNL_REQUIRE_TLS=false
TUNNL_ADMIN_ADDR=:9090
TUNNL_ADMIN_ALLOW_REMOTE=true
TUNNL_ADMIN_PUBLIC=true
TUNNL_ADMIN_TOKEN={admin_token}
"""
    (root / ".env").write_text(settings)
    candidate = root.name + ":1.0.0-rc.1"
    docker("image", "tag", image, candidate)
    try:
        compose(root, "up", "-d", "--wait", "--wait-timeout", "60")
        previous_id = docker("image", "inspect", "-f", "{{.Id}}", PREVIOUS)
        token = admin(root, "tokens", "create", "--label", "smoke")["secret"]
        admin(root, "dns", "set", "--provider", "cloudflare", "--zone", "tunnl.test", "--target", "203.0.113.10")
        dns = admin(root, "dns", "show")
        for client in (old, new):
            forward(root, client, token, port)
        update(root)
        container = compose(root, "ps", "-q", "tunnld")
        assert docker("inspect", "-f", "{{.Image}}", container) == docker("image", "inspect", "-f", "{{.Id}}", image)
        update(root)
        assert compose(root, "ps", "-q", "tunnld") == container
        backup, = (root / "backups").glob("update-*")
        assert (backup / ".env").read_text() == settings
        compose(root, "restart", "tunnld")
        compose(root, "up", "-d", "--no-recreate", "--wait", "--wait-timeout", "60")
        verify_state(root, dns)
        forward(root, old, token, port)
        forward(root, new, token, port, admin_token)
        restore(root, backup, previous_id, dns, old, token, port)
        print("Passed client compatibility, relay upgrade, restart, admin and backup restore")
    finally:
        compose(root, "down", "-v")
        docker("image", "rm", candidate)


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Run the rehearsal with Python assertions enabled")
    image, old, new, *versions = sys.argv[1:]
    PREVIOUS = FIXTURES[versions[0] if versions else "0.1.0"]["image"]
    with tempfile.TemporaryDirectory() as tmp, HTTPServer(("127.0.0.1", 0), Origin) as origin:
        base = Path(tmp).resolve()
        upgraded = upgrade_client(base / "client", Path(old).resolve(), Path(new).resolve())
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        rehearse(base / ("upgrade-" + secrets.token_hex(6)), image, Path(old).resolve(), upgraded, origin.server_port)
