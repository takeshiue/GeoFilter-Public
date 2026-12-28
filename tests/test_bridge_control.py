import json
import runpy
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))
import geofilter_control as control

CONFIG = '''config_version = 5
rules = [
    { from = "crawler:google-common", protocol = "tcp", ports = [80, 443], action = "bypass" },
    { from = "ALL", protocol = "tcp", ports = [80], action = "block" },
]
'''


class BridgeControlTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        path = Path(work.name)
        cfg = path / "config.toml"
        cfg.write_text(CONFIG)
        self.args = SimpleNamespace(config=cfg, state_dir=path, node_id="node-a")
        self.app = runpy.run_path(str(TOOLS / "geoip-web.py"))
        snapshot = {"policy": self.app["read_config"](cfg), "audit": True, "generation": "prev",
                    "release": {"datasets": {}}}
        self.state = {"active": snapshot, "previous": None, "pending": None}
        self.app["owned_table"] = lambda: {"table": "yes"}
        self.app["management_warning"] = lambda _: False
        self.app["history"] = SimpleNamespace(prepare=self.prepare, sync_directory=Mock())
        self.app["install"] = self.install

    def prepare(self, folder, snapshot, version):
        snapshot["generation"] = "new"

    def install(self, folder, state, snapshot):
        state.update(previous=state["active"], active=snapshot)

    def request(self, action, **overrides):
        data = dict(action=action, node_id="node-a", subject="operator", client_id="ai-client", bridge_peer="1" * 64)
        data.update(overrides)
        return control.change(self.args, data, self.state, self.app)

    def approve(self, action, preview):
        control.approve(self.args.state_dir, action, preview["digest"], self.app["atomic_write"])

    def test_save_apply_and_rollback_are_separately_approved(self):
        save = self.request("save")
        self.assertEqual(save["before_ports"], [80, 443])
        self.assertEqual(save["after_ports"], [443])
        with self.assertRaisesRegex(control.Rejected, "approval_required"):
            self.request("save", digest=save["digest"])
        self.assertEqual(control.review(self.args.state_dir, save["digest"])["after_ports"], [443])
        with self.assertRaisesRegex(control.Rejected, "invalid_approval"):
            self.approve("apply", save)
        with self.assertRaisesRegex(control.Rejected, "preview_missing"):
            control.review(self.args.state_dir, "f" * 64)
        self.approve("save", save)
        with self.assertRaisesRegex(control.Rejected, "stale_preview"):
            self.request("save", digest=save["digest"], subject="someone-else")
        with self.assertRaisesRegex(control.Rejected, "stale_preview"):
            self.request("save", digest=save["digest"], bridge_peer="2" * 64)
        self.assertEqual(self.request("save", digest=save["digest"])["status"], "saved")
        self.assertEqual(self.state["active"]["generation"], "prev")
        self.assertFalse((self.args.state_dir / "bridge-approval.json").exists())

        apply = self.request("apply")
        with self.assertRaisesRegex(control.Rejected, "approval_required"):
            self.request("apply", digest=apply["digest"])
        self.approve("apply", apply)
        self.assertEqual(self.request("apply", digest=apply["digest"])["status"], "applied")
        self.assertEqual(self.state["active"]["generation"], "new")

        rollback = self.request("rollback")
        self.approve("rollback", rollback)
        self.assertEqual(self.request("rollback", digest=rollback["digest"])["status"], "rolled_back")
        self.assertEqual(self.state["active"]["policy"]["source"], CONFIG)
        self.assertNotEqual(self.args.config.read_text(), CONFIG)

    def test_rejects_shared_google_rule_and_stale_saved_bytes(self):
        shared = CONFIG.replace('"crawler:google-common"', '{any_of = ["crawler:google-common", "crawler:bingbot"]}')
        with self.assertRaisesRegex(control.Rejected, "requires_dedicated"):
            control.restrict(shared, self.app)
        save = self.request("save")
        self.approve("save", save)
        self.args.config.write_text(CONFIG + "# Local edit\n")
        with self.assertRaisesRegex(control.Rejected, "saved_config_out_of_sync"):
            self.request("save", digest=save["digest"])
        self.assertTrue(self.args.config.read_text().endswith("# Local edit\n"))

    def test_rejects_expired_approval(self):
        preview = self.request("save")
        with patch.object(control.time, "monotonic", return_value=1000):
            self.approve("save", preview)
        with patch.object(control.time, "monotonic", return_value=1301):
            with self.assertRaisesRegex(control.Rejected, "approval_required"):
                self.request("save", digest=preview["digest"])

    def test_recovery_restores_only_when_no_newer_state_exists(self):
        journal = self.args.state_dir / "bridge-transaction.json"
        journal.write_text(json.dumps({"before": "prev", "after": "new"}))
        self.app["replace_rules"] = Mock()
        control.recover(self.args.state_dir, self.state, self.app)
        self.app["replace_rules"].assert_called_once_with(
            self.state["active"], folder=self.args.state_dir, previous=None,
        )
        self.assertFalse(journal.exists())
        journal.write_text(json.dumps({"before": "old", "after": "new"}))
        with self.assertRaisesRegex(control.Rejected, "recovery_requires_administrator"):
            control.recover(self.args.state_dir, self.state, self.app)
        self.assertTrue(journal.exists())
        self.assertEqual(self.app["replace_rules"].call_count, 1)

    def test_bad_peer_cannot_run_callback(self):
        client, server = socket.socketpair(socket.AF_UNIX)
        with client, server:
            callback = Mock()
            respond = threading.Thread(target=control.respond, args=(server, 999_999, callback))
            respond.start()
            client.sendall(json.dumps({"test": True}).encode() + b"\n")
            respond.join(timeout=2)
            self.assertFalse(respond.is_alive())
            callback.assert_not_called()
