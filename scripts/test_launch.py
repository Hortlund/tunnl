"""Offline regression checks for first installation, compatibility and soak evidence."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import compatibility
import stability
from test_ops import load


@unittest.skipUnless(os.name == "posix", "Linux and macOS support")
class LaunchTest(unittest.TestCase):
    def setUp(self):
        relay = load("relay")
        with patch.dict("sys.modules", relay=relay):
            self.launch = load("launch")
        work = self.enterContext(tempfile.TemporaryDirectory())
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(work)
        Path("docker-compose.yml").write_bytes((compatibility.DEPLOY / "docker-compose.yml").read_bytes())
        Path(".env").write_text("TUNNL_IMAGE=relay:1\nTUNNL_BASE_DOMAIN=site.test\n")
        Path(".env").chmod(0o600)
        self.service = {
            "image": "relay:1",
            "environment": {"TUNNL_BASE_DOMAIN": "site.test", "TUNNL_REQUIRE_TLS": "true",
                            "TUNNL_ADMIN_TOKEN": "private-fixture", "TUNNL_ACCOUNTS": ""},
            "ports": [{"target": 9090, "host_ip": "127.0.0.1"}, {"target": 8443}],
        }
        self.config = {"services": {"tunnld": self.service}, "volumes": {"tunnl-data": {"name": "prior"}}}
        self.enterContext(patch.object(relay, "project_config", return_value=self.config))

    def test_isolated_config_check(self):
        self.launch.preflight(None)
        with patch.object(self.launch, "docker", side_effect=["id", "id", "ok"]) as call:
            self.launch.verify_service(self.service)
        args = call.call_args.args
        self.assertIn("none", args)
        self.assertIn("--check-config", args)
        self.assertNotIn("private-fixture", str(args))
        self.assertNotIn("prior", str(args))
        self.assertIn("--tmpfs", args)

    def test_refuse_drift_and_unsafe_defaults(self):
        with self.assertRaises(RuntimeError):
            self.launch.preflight("open")
        self.service["image"] = "relay:latest"
        with self.assertRaisesRegex(RuntimeError, "version"):
            self.launch.preflight(None)
        self.service["image"] = "relay:1"
        self.service["environment"]["TUNNL_REQUIRE_TLS"] = "false"
        with self.assertRaisesRegex(RuntimeError, "loopback"):
            self.launch.preflight(None)
        for setting in ("TUNNL_MISSPELLED=1", "TUNNL_IMAGE=1", "COMPOSE_FILE=other"):
            Path(".env").write_text("TUNNL_IMAGE=relay:1\n" + setting)
            with self.assertRaisesRegex(RuntimeError, "unexpected or duplicate"):
                self.launch.preflight(None)

    def test_existing_volume_blocks_first_install(self):
        with patch.object(self.launch, "check_running", return_value=False), \
                patch.object(self.launch, "docker", return_value="prior"), \
                patch.object(self.launch, "compose") as command:
            with self.assertRaisesRegex(RuntimeError, "recovery"):
                self.launch.launch(self.config, "image")
            command.assert_not_called()


class FixtureTest(unittest.TestCase):
    def test_release_pins(self):
        for version, fixture in compatibility.FIXTURES.items():
            self.assertRegex(fixture["image"], r"^ghcr.io/hortlund/tunnl-server@sha256:[0-9a-f]{64}$")
            for system in ("darwin", "linux", "windows"):
                for arch in ("amd64", "arm64"):
                    extension = "zip" if system == "windows" else "tar.gz"
                    self.assertRegex(fixture["clients"][f"tunnl_{version}_{system}_{arch}.{extension}"], r"^[0-9a-f]{64}$")

    def test_stability_needs_a_full_run(self):
        lines = [f"cycle={n+1} mode={mode} requests=20 live_heap=800 goroutines=18 db_bytes={10+n}"
                 for n, mode in enumerate(["quic", "tcp", "quic", "tcp"])]
        log = "\n".join(lines + ["requests=80 errors=0 elapsed_ms=20001", "--- PASS: TestRelaySoak (20.1s)"])
        self.assertEqual(stability.summarize(log, 20)["disk_growth_bytes"], 3)
        for failure in ("errors=0", "PASS", "cycle=1", "mode=quic", "requests=80"):
            with self.assertRaises((ValueError, KeyError)):
                stability.summarize(log.replace(failure, "invalid"), 20)
        with self.assertRaises(ValueError):
            stability.summarize(log, 86400)
