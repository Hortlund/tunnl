"""Unit checks for the Linux deployment helpers. No Docker or remote access."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import urlsplit

OPS = Path(__file__).resolve().parents[1] / "deploy/ops"


def load(name):
    spec = importlib.util.spec_from_file_location(name, OPS / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@unittest.skipUnless(os.name == "posix", "Linux and macOS support")
class OpsTest(unittest.TestCase):
    def setUp(self):
        self.relay = load("relay")
        self.setup = load("setup")
        original = Path.cwd()
        self.addCleanup(os.umask, os.umask(0o077))
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.addCleanup(os.chdir, original)
        os.chdir(temp.name)

    def test_setup_writes_private_config_once(self):
        Path("docker-compose.yml").touch()
        with patch("sys.stdin.isatty", return_value=True), patch.object(
            self.setup, "field", side_effect=["example.org", "relay:1", "manual", "private",
                                             "https://accounts.example.org", "service", "secret", "a@example.org"]
        ):
            self.setup.main()
            with self.assertRaises(SystemExit):
                self.setup.main()
        config = Path(".env")
        self.assertEqual(config.stat().st_mode & 0o077, 0)
        self.assertIn("TUNNL_ADMIN_PUBLIC='false'", config.read_text())
        self.assertIn("TUNNL_ACCOUNTS='private'", config.read_text())

    def test_setup_invalid_input(self):
        with patch.object(self.setup, "field", return_value="foo\nINJECT=x.test"):
            with self.assertRaises(ValueError):
                self.setup.configure()

    def test_snapshot_selection_is_bound_to_domain(self):
        with patch.object(self.relay, "restic", return_value='[{"id":"abcdef1234"}]') as restic:
            self.assertEqual(self.relay.snapshot_id("vault", "example.org", "abcdef12"), "abcdef1234")
            self.assertIn("example.org", restic.call_args.args)
            for value in ["latest", "deadbeef", "abcdef1234:/tmp"]:
                with self.assertRaises(RuntimeError):
                    self.relay.snapshot_id("vault", "example.org", value)

    def test_switch_refuses_tag_or_unconfirmed_replacement(self):
        with patch.object(self.relay, "active", return_value=("project", "a.test", "old", "data")), \
                patch.object(self.relay, "docker") as command:
            with self.assertRaises(RuntimeError):
                self.relay.switch("relay:latest")
            with self.assertRaises(RuntimeError):
                self.relay.switch("registry/relay@sha256:" + "a" * 64, "vault", "deadbeef", "b.test")
            command.assert_not_called()

    def test_failed_start_rolls_back_both_image_and_data(self):
        previous = self.relay.override("relay:old", "original")
        failure = subprocess.CalledProcessError(1, ["failed"])
        with patch.object(self.relay, "inspect_project", return_value=("p", "host", "candidate", "new")), \
                patch.object(self.relay, "start", side_effect=[failure, None]) as start, \
                patch.object(self.relay, "compose") as command:
            with self.assertRaises(subprocess.CalledProcessError):
                self.relay.activate("candidate", "new", previous)
            self.assertEqual(self.relay.OVERRIDE.read_text(), previous)
            self.assertEqual(start.call_count, 2)
            command.assert_called_with("stop", "tunnld")

    def test_soak_accounts_for_redirects_without_following_them(self):
        class Origin(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(301)
                self.send_header("Location", "/other")
                self.end_headers()

            def log_message(self, *_):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Origin) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                url = urlsplit(f"http://127.0.0.1:{server.server_port}")
                report = load("soak").run(url, 1, 1, 2)
                self.assertEqual(report["outcomes"], {"301": 2})
            finally:
                server.shutdown()

    def test_dashboard_contains_relay_metrics(self):
        dashboard = json.loads((OPS / "monitoring/grafana.json").read_text())
        self.assertIn("tunnl_active_tunnels", {p["targets"][0]["expr"] for p in dashboard["panels"]})
