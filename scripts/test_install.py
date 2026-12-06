import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
PIN = "v0.2.0-rc.1"
IMAGE = f"ghcr.io/hortlund/tunnl-server:{PIN[1:]}"


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.mocks = self.root / "mocks"
        self.mocks.mkdir()
        self.downloads = self.root / "downloads"
        self.downloads.mkdir()
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("TUNNL_")}
        self.env.update(
            PATH=f"{self.mocks}:{self.env['PATH']}",
            MOCK_DOWNLOADS=str(self.downloads),
            DOCKER_CALLS=str(self.root / "docker-calls"),
            TUNNL_BASE_DOMAIN="tunnl.example.test",
            TUNNL_ACME_EMAIL="operator@example.test",
            TUNNL_CLOUDFLARE_API_TOKEN="test-cloudflare-token",
        )
        self.mock("uname", 'case "$1" in -s) echo Linux ;; -m) echo x86_64 ;; esac')
        self.mock("id", 'test "$1" = -u && echo 0')
        self.mock("curl", 'cp "$MOCK_DOWNLOADS/${2##*/}" "$4"')
        self.mock(
            "docker",
            r"""
printf '%s\n' "$*" >> "$DOCKER_CALLS"
if [ "$1" = compose ] && [ "$2" != version ]; then
    test "$2" = -f && test "$3" = "$PWD/docker-compose.yml"
    test "$4" = --env-file && test "$5" = "$PWD/.env"
    test -z "${TUNNL_ADMIN_PUBLIC+x}${TUNNL_ADMIN_TOKEN+x}${TUNNL_CLOUDFLARE_API_TOKEN+x}"
    test -z "${TUNNL_IMAGE+x}${TUNNL_BASE_DOMAIN+x}${COMPOSE_FILE+x}${COMPOSE_PROJECT_NAME+x}"
    shift 5
    set -- compose "$@"
fi
case "$*" in
    'compose config --images tunnld') sed -n "s/^TUNNL_IMAGE='\(.*\)'$/\1/p" .env ;;
    'compose up '*) test "${FAIL_STARTUP:-0}" = 0 ;;
    *) exit 0 ;;
esac
""",
        )

    def mock(self, name, script):
        path = self.mocks / name
        path.write_text("#!/bin/sh\nset -eu\n" + script + "\n")
        path.chmod(0o755)

    def install(self, *args, **env):
        return subprocess.run(
            ["sh", str(ROOT / "scripts" / "install.sh"), *args],
            env=self.env | env,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def client_archive(self, program):
        archive = self.downloads / f"tunnl_{PIN[1:]}_linux_amd64.tar.gz"
        data = program.encode()
        with tarfile.open(archive, "w:gz") as tar:
            entry = tarfile.TarInfo("tunnl")
            entry.size = len(data)
            entry.mode = 0o755
            tar.addfile(entry, io.BytesIO(data))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        (self.downloads / "checksums.txt").write_text(f"{digest}  {archive.name}\n")

    def test_incompatible_client_does_not_replace_installed_binary(self):
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        existing = bin_dir / "tunnl"
        existing.write_text("existing installation")
        self.client_archive("#!/bin/sh\nprintf 'Usage: tunnl [flags]\\n'\n")

        result = self.install("client", "--version", PIN, "--bin-dir", str(bin_dir))

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not support guided client setup", result.stderr)
        self.assertEqual(existing.read_text(), "existing installation")

    def test_compatible_client_can_be_installed(self):
        bin_dir = self.root / "bin"
        program = "#!/bin/sh\ntest \"$*\" = 'configure --help' && printf '%s\\n' '-token-stdin'\n"
        self.client_archive(program)

        result = self.install("client", "--version", PIN, "--bin-dir", str(bin_dir))

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((bin_dir / "tunnl").read_text(), program)

    @unittest.skipUnless(sys.platform.startswith("linux"), "server installer targets Linux")
    def test_incompatible_compose_is_rejected_before_credentials_or_docker(self):
        deployment = self.root / "deployment"
        (self.downloads / "docker-compose.yml").write_text("services: {}\n")

        result = self.install("server", "--version", PIN, "--install-dir", str(deployment))

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not support guided server setup", result.stderr)
        self.assertFalse((deployment / ".env").exists())
        self.assertFalse(Path(self.env["DOCKER_CALLS"]).exists())

    @unittest.skipUnless(sys.platform.startswith("linux"), "server installer targets Linux")
    def test_server_retries_same_pin_with_original_credentials(self):
        deployment = self.root / "deployment"
        (self.downloads / "docker-compose.yml").write_bytes(
            (ROOT / "deploy" / "docker-compose.yml").read_bytes()
        )
        self.mock("openssl", 'head -c 32 /dev/urandom | od -An -v -tx1 | tr -d " \\n"')
        args = ("server", "--version", PIN, "--install-dir", str(deployment))

        first = self.install(*args, FAIL_STARTUP="1")
        self.assertNotEqual(first.returncode, 0)
        config = deployment / ".env"
        original = config.read_text()
        self.assertIn(f"TUNNL_IMAGE='{IMAGE}'", original)
        self.assertRegex(original, r"TUNNL_ADMIN_TOKEN='[a-f0-9]{64}'")
        self.assertRegex(original, r"TUNNL_AUTH_TOKENS='[a-f0-9]{64}'")

        (deployment / "compose.yaml").write_text("services: {}\n")
        second = self.install(
            *args,
            FAIL_STARTUP="0",
            TUNNL_IMAGE="unrelated:override",
            TUNNL_ADMIN_PUBLIC="false",
            TUNNL_ADMIN_TOKEN="unrelated-token",
            COMPOSE_FILE=str(deployment / "compose.yaml"),
            COMPOSE_PROJECT_NAME="unrelated-project",
        )
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(config.read_text(), original)
        self.assertIn(f"run --rm {IMAGE} --admin-public --version", Path(self.env["DOCKER_CALLS"]).read_text())

        different = self.install("server", "--version", "v0.2.0-rc.2", "--install-dir", str(deployment))
        self.assertNotEqual(different.returncode, 0)
        self.assertIn("pinned to a different image", different.stderr)
        self.assertEqual(config.read_text(), original)


if __name__ == "__main__":
    unittest.main()
