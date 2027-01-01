import os
import subprocess
import unittest
from unittest.mock import patch

from test_ops import load


@unittest.skipUnless(os.name == "posix", "Compose operators use Linux or macOS")
class MaintenanceTest(unittest.TestCase):
    def setUp(self):
        self.relay = load("relay")
        self.enterContext(patch.dict("sys.modules", relay=self.relay))
        self.launch = load("launch")
        self.enterContext(patch.dict("sys.modules", launch=self.launch))
        self.manage = load("manage")
        self.config = {"services": {"tunnld": {"image": "old:1"}}}
        self.image = "registry.test/relay@sha256:" + "a"*64
        self.enterContext(patch.object(self.relay, "active", return_value=("p", "host", "id", "old")))
        self.enterContext(patch.object(self.launch, "check_running", return_value=True))
        self.verify = self.enterContext(patch.object(self.launch, "verify_service", return_value="new"))
        self.switch = self.enterContext(patch.object(self.relay, "switch_loaded"))
        self.backup = self.enterContext(patch.object(self.relay, "backup"))
        self.project = self.enterContext(patch.object(self.relay, "project_config", return_value=self.config))
        self.inspect = self.enterContext(patch.object(self.manage, "docker", return_value="new"))

    def test_backup_before_switch(self):
        self.manage.update(self.config, self.image, "vault")
        self.backup.assert_called_once_with("vault")
        self.switch.assert_called_once_with(self.image, "p", "id", "old")
        self.assertEqual(self.config["services"]["tunnld"]["image"], "old:1")

    def test_failed_backup_and_drift_do_not_stop_service(self):
        self.backup.side_effect = subprocess.CalledProcessError(1, ["backup"])
        with self.assertRaises(subprocess.CalledProcessError):
            self.manage.update(self.config, self.image, "vault")
        self.backup.side_effect = None
        self.project.return_value = {"drift": True}
        with self.assertRaises(RuntimeError):
            self.manage.update(self.config, self.image, "vault")
        self.project.return_value = self.config
        self.inspect.return_value = "replaced"
        with self.assertRaises(RuntimeError):
            self.manage.update(self.config, self.image, "vault")
        self.switch.assert_not_called()

    def test_reject_mutable_tag_or_wrong_local_id_and_skip_repeats(self):
        with self.assertRaises(RuntimeError):
            self.manage.update(self.config, "relay:latest", "vault")
        with self.assertRaises(RuntimeError):
            self.manage.update(self.config, "relay:local", "vault", loaded_id="other")
        self.verify.return_value = "id"
        self.manage.update(self.config, self.image, "vault")
        self.backup.assert_not_called()
        self.switch.assert_not_called()
