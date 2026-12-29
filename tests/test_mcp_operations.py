import base64
import json
import runpy
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))
import geofilter_control as control
import geofilter_operations as ops


class OperationsTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        config = root / "config.toml"
        config.write_text(
            'config_version = 5\nrules = [{ from = "ALL", protocol = "tcp", ports = [443], action = "block" }]\n'
            '[debug]\nenabled = true\n',
            encoding="utf-8",
        )
        self.args = SimpleNamespace(state_dir=root, config=config, node_id="node-a")
        self.app = runpy.run_path(str(TOOLS / "geoip-web.py"))
        self.active = {"generation": "old", "audit": True, "policy": self.app["read_config"](config),
                       "release": {"datasets": {}, "matches": {}, "month": "2026-12"}}
        self.state = dict(active=self.active, pending=None, previous=None)
        self.app.update(owned_table=lambda: [], load_state=lambda _: self.state,
                        save_state=lambda _, state: self.state.update(state))
        self.app["history"] = SimpleNamespace(
            prepare=lambda folder, snapshot, version: snapshot.update(generation="new"),
            sync_directory=Mock(),
        )

    def call(self, action, _subject="operator", **parameters):
        return ops.dispatch(self.args, dict(node_id="node-a", action=action, subject=_subject,
                                           client_id="test", bridge_peer="a" * 64, parameters=parameters), self.app)

    def test_save_edit_requires_approval_and_preserves_other_settings(self):
        rules = [{"from": {"any_of": ["ALL"]}, "protocol": "udp", "ports": [5353], "action": "block"}]
        preview = self.call("save_rules", digest=None, rules=rules, debug_enabled=False)["result"]
        digest = preview["digest"]
        with self.assertRaisesRegex(control.Rejected, "approval_required"):
            self.call("save_rules", digest=digest, rules=rules, debug_enabled=False)
        control.approve(self.args.state_dir, "save_rules", digest, self.app["atomic_write"])
        with self.assertRaisesRegex(control.Rejected, "stale_preview"):
            self.call("save_rules", _subject="different", digest=digest, rules=rules, debug_enabled=False)
        self.assertEqual(self.call("save_rules", digest=digest, rules=rules, debug_enabled=False)["result"]["outcome"], "saved")
        saved = self.app["read_config"](self.args.config)
        self.assertFalse(saved["debug"])
        self.assertEqual(saved["ports"]["udp"], [5353])
        self.assertEqual(self.state["active"]["policy"]["ports"]["tcp"], [443])
        self.assertEqual(self.call("history")["result"]["actions"][0]["action"], "save_rules")

    def test_preview_reply_masks_addresses_but_the_node_review_file_keeps_them(self):
        rules = [{"from": "192.0.2.4/32", "protocol": "tcp", "ports": [443], "action": "block"}]
        preview = self.call("save_rules", digest=None, rules=rules, debug_enabled=None)["result"]
        self.assertEqual(preview["after_rules"][0]["from"], {"any_of": ["<address>"]})
        self.assertNotIn("192.0.2.4", json.dumps(preview))
        self.assertIn("192.0.2.4", (self.args.state_dir / "bridge-preview.json").read_text())
        self.assertEqual(control.review(self.args.state_dir, preview["digest"])["after_rules"][0]["from"],
                         {"any_of": ["192.0.2.4/32"]})

    def test_preview_shows_the_saved_rules_in_the_same_form_as_the_candidate_rules(self):
        self.args.config.write_text(self.args.config.read_text().replace(
            'from = "ALL"', 'from = "all_of:not:JP,not:US"'), encoding="utf-8")
        preview = self.call("save_rules", digest=None, rules=None, debug_enabled=False)["result"]
        self.assertEqual(preview["before_rules"][0]["from"], {"all_of": ["!JP", "!US"]})
        self.assertEqual(preview["before_rules"][0]["from"], preview["after_rules"][0]["from"])

    def test_confirming_rechecks_the_signer_that_the_saved_policy_requires(self):
        key = self.args.state_dir / "signer.pub"
        key.write_bytes(b"signer")
        signer = __import__("hashlib").sha256(b"signer").hexdigest()
        policy = dict(self.active["policy"], rules=[{"from": {"any_of": ["JP"]}, "protocol": "tcp", "ports": [22], "action": "block"}],
                      geoip={"signed_updates_dir": str(self.args.state_dir / "signed"), "signature_public_key": str(key)})
        release = {"matches": {"JP": {}}, "month": "2026-12",
                   "datasets": {"country": {"sha256": "a" * 64, "signer_sha256": signer}}}
        self.app["confirm_state"] = Mock()
        self.app["stop_expiry"] = Mock()
        self.state["pending"] = {
            "snapshot": dict(self.active, generation="new", policy=policy, release=release),
            "deadline": time.monotonic() + 60, "changes": {}, "token": "timer",
            "bridge_confirmation": {"actor": ["operator", "test", "a" * 64], "action": "confirm_data"}}
        # The key file was replaced while the change was provisional.
        key.write_bytes(b"replaced signer")
        with self.assertRaisesRegex(control.Rejected, "stale_staged_dataset"):
            self.call("confirm_data", generation="new")
        self.app["confirm_state"].assert_not_called()
        key.write_bytes(b"signer")
        self.assertEqual(self.call("confirm_data", generation="new")["result"]["outcome"], "confirmed")

    def test_save_accepts_compound_source_strings_like_the_configuration_file(self):
        for text, expected in (("any_of:JP,US", {"any_of": ["JP", "US"]}),
                               ("all_of:not:JP,not:US", {"all_of": ["!JP", "!US"]}),
                               ("ALL", {"any_of": ["ALL"]})):
            with self.subTest(source=text):
                rules = [{"from": text, "protocol": "tcp", "ports": [443], "action": "block"}]
                preview = self.call("save_rules", digest=None, rules=rules, debug_enabled=None)["result"]
                self.assertEqual(preview["after_rules"][0]["from"], expected)
        for bad in ("any_of:", 5, {"any_of": []}):
            with self.subTest(source=bad):
                rules = [{"from": bad, "protocol": "tcp", "ports": [443], "action": "block"}]
                with self.assertRaises((control.Rejected, ValueError)):
                    self.call("save_rules", digest=None, rules=rules, debug_enabled=None)

    def test_applied_country_data_must_satisfy_the_saved_signature_requirement(self):
        key = self.args.state_dir / "signer.pub"
        key.write_bytes(b"signer")
        signer = __import__("hashlib").sha256(b"signer").hexdigest()
        policy = {"config_version": 5, "cdn": {}, "tor": {"enabled": False},
                  "rules": [{"from": {"any_of": ["JP"]}, "protocol": "tcp", "ports": [22], "action": "block"}],
                  "geoip": {"signed_updates_dir": str(self.args.state_dir / "signed"), "signature_public_key": str(key)}}
        release = {"matches": {"JP": {}}, "datasets": {"country": {"sha256": "a" * 64}}}
        active = {"release": release}
        folder = self.args.state_dir
        # Unsigned data must not satisfy a policy that now demands a signature.
        with self.assertRaisesRegex(control.Rejected, "dataset_apply_permission_required"):
            ops.release_for_policy(folder, active, policy, allow_staged=False)
        with self.assertRaisesRegex(control.Rejected, "no_staged_dataset"):
            ops.release_for_policy(folder, active, policy)
        release["datasets"]["country"]["signer_sha256"] = "f" * 64
        with self.assertRaisesRegex(control.Rejected, "dataset_apply_permission_required"):
            ops.release_for_policy(folder, active, policy, allow_staged=False)
        release["datasets"]["country"]["signer_sha256"] = signer
        self.assertIs(ops.release_for_policy(folder, active, policy, allow_staged=False), release)
        # No signature requirement: existing data is used as before.
        unsigned = dict(policy, geoip={})
        release["datasets"]["country"].pop("signer_sha256")
        self.assertIs(ops.release_for_policy(folder, active, unsigned, allow_staged=False), release)
        key.unlink()
        with self.assertRaisesRegex(control.Rejected, "signature_key_unavailable"):
            ops.release_for_policy(folder, active, policy, allow_staged=False)

    def test_a_missing_signature_key_does_not_block_a_policy_that_uses_no_country_data(self):
        policy = {"config_version": 5, "cdn": {}, "tor": {"enabled": False},
                  "rules": [{"from": {"any_of": ["192.0.2.4/32"]}, "protocol": "tcp", "ports": [22], "action": "block"}],
                  "geoip": {"signed_updates_dir": str(self.args.state_dir / "signed"),
                            "signature_public_key": str(self.args.state_dir / "absent.pub")}}
        release = {"matches": {}, "datasets": {}}
        self.assertIs(ops.release_for_policy(self.args.state_dir, {"release": release}, policy, allow_staged=False), release)

    def test_staged_country_data_is_rechecked_against_the_current_signer(self):
        key = self.args.state_dir / "signer.pub"
        key.write_bytes(b"signer")
        signer = __import__("hashlib").sha256(b"signer").hexdigest()
        policy = {"config_version": 5, "cdn": {}, "tor": {"enabled": False}, "source": "saved config",
                  "rules": [{"from": {"any_of": ["JP"]}, "protocol": "tcp", "ports": [22], "action": "block"}],
                  "geoip": {"signed_updates_dir": str(self.args.state_dir / "signed"), "signature_public_key": str(key)}}
        active = {"generation": "g1"}
        staged = {"matches": {"JP": {}}, "datasets": {"country": {"sha256": "a" * 64, "signer_sha256": signer}}}
        path = self.args.state_dir / "bridge-datasets-saved.json"
        path.write_text(json.dumps({"generation": "g1", "policy_sha256": control.sha("saved config"), "release": staged}))
        self.assertEqual(ops.staged_release(self.args.state_dir, "saved", active, policy), staged)
        # The key file was replaced after staging, so the staged signer no longer matches.
        key.write_bytes(b"replaced signer")
        with self.assertRaisesRegex(control.Rejected, "stale_staged_dataset"):
            ops.staged_release(self.args.state_dir, "saved", active, policy)

    def test_live_distinguishes_audit_and_changed_generation(self):
        metrics = {"rule": ["audit", "blocked", "tcp/443"]}
        ports = {"tcp": [443], "udp": []}
        start = ("start", ("old", True), {"rule": [5, 60]}, metrics, ports, False)
        end = ("end", ("old", True), {"rule": [8, 240]}, metrics, ports, False)
        with patch.object(ops, "sample", side_effect=[start, end]), patch.object(ops.time, "sleep"):
            result = self.call("live", seconds=1, block_threshold=3)["result"]
        row = result["metrics"][0]
        self.assertTrue(result["block_threshold_exceeded"])
        self.assertEqual((row["metric"], row["packets"], row["bytes"]), ("would_block", "3", "180"))
        with patch.object(ops, "sample", side_effect=[start, (end[0], ("new", True), *end[2:])]), \
                patch.object(ops.time, "sleep"):
            self.assertFalse(self.call("live", seconds=1, block_threshold=None)["result"]["complete"])

    def test_dataset_fetch_apply_and_confirmation_are_distinct(self):
        dataset = {"sha256": "c" * 64, "version": "2026-12", "last_result": "downloaded"}
        release = {"datasets": {"country": dataset}, "matches": {}, "month": "2026-12"}
        self.app["collect_current"] = Mock(return_value=release)
        self.app["geofilter_data"] = SimpleNamespace(delta=Mock(return_value={}))

        def provision(args, state, snapshot, provisional, delta, *, bridge_confirmation):
            state["pending"] = {"snapshot": snapshot, "deadline": time.monotonic() + 60, "changes": delta,
                                "token": "timer", "bridge_confirmation": bridge_confirmation}
            return state["pending"]

        self.app["apply_candidate"] = Mock(side_effect=provision)
        self.app["confirm_state"] = Mock()
        self.app["stop_expiry"] = Mock()
        self.active["policy"]["auto_update"] = {"enabled": True, "time": "04:00"}
        fetched = self.call("fetch_data", view="active")["result"]
        self.assertEqual(fetched["fetched"]["country"]["version"], "2026-12")
        self.app["apply_candidate"].assert_not_called()
        preview = self.call("apply_data", digest=None)["result"]
        digest = preview["digest"]
        control.approve(self.args.state_dir, "apply_data", digest, self.app["atomic_write"])
        outcome = self.call("apply_data", digest=digest)["result"]
        self.assertEqual(outcome["outcome"], "provisional")
        self.assertTrue(self.app["apply_candidate"].call_args.args[3])
        for action, subject in (("confirm_change", "operator"), ("confirm_data", "different")):
            with self.assertRaisesRegex(control.Rejected, "confirmation_unavailable"):
                self.call(action, _subject=subject, generation="new")
        self.state["pending"]["deadline"] = time.monotonic() - 1
        with self.assertRaisesRegex(control.Rejected, "confirmation_unavailable"):
            self.call("confirm_data", generation="new")
        self.state["pending"]["deadline"] = time.monotonic() + 10
        self.assertEqual(self.call("confirm_data", generation="new")["result"]["outcome"], "confirmed")
        self.assertFalse(self.app["confirm_state"].call_args.kwargs["sync_timer"])

    def test_saved_config_cannot_change_timers_or_apply_data_without_combined_action(self):
        original = self.args.config.read_text()
        self.args.config.write_text(original + '[auto_update]\nenabled = true\ntime = "04:00"\n')
        with self.assertRaisesRegex(control.Rejected, "local_timer_configuration_required"):
            self.call("try_config", digest=None)
        self.args.config.write_text(original.replace('from = "ALL"', 'from = "JP"'))
        policy = self.app["read_config"](self.args.config)
        release = {"datasets": {"country": {"sha256": "c" * 64}}, "matches": {"JP": {}}, "month": "2026-12"}
        Path(self.args.state_dir, "bridge-datasets-saved.json").write_text(json.dumps({
            "generation": self.active["generation"], "policy_sha256": control.sha(policy["source"]), "release": release,
        }))
        with self.assertRaisesRegex(control.Rejected, "dataset_apply_permission_required"):
            self.call("try_config", digest=None)
        preview = self.call("try_config_with_data", digest=None)["result"]
        self.assertEqual(preview["candidate"], {"country": "c" * 64})
        self.state["pending"] = {
            "snapshot": dict(self.active, generation="new", release=release),
            "deadline": time.monotonic() + 60, "changes": {}, "token": "timer",
            "bridge_confirmation": {"actor": ["operator", "test", "a" * 64], "action": "confirm_change"},
        }
        with self.assertRaisesRegex(control.Rejected, "dataset_apply_permission_required"):
            self.call("confirm_change", generation="new")

    def test_fetch_timeout_and_fallback_leave_previous_candidate(self):
        staged = self.args.state_dir / "bridge-datasets-active.json"
        staged.write_text("previous candidate")
        self.app["collect_current"] = Mock(side_effect=lambda *args, **kwargs: time.sleep(1))
        with patch.object(ops, "FETCH_MAX_SECONDS", 0.05), \
                self.assertRaisesRegex(control.Rejected, "dataset_fetch_timeout"):
            self.call("fetch_data", view="active")
        self.assertEqual(staged.read_text(), "previous candidate")
        self.app["collect_current"] = Mock(return_value={
            "datasets": {"country": {"last_result": "fallback: connection failed"}},
        })
        self.assertEqual(self.call("fetch_data", view="active")["result"]["outcome"], "degraded")
        self.assertEqual(staged.read_text(), "previous candidate")

    def test_expiry_restores_confirmed_snapshot_through_cli_dispatch(self):
        entry = self.app["apply_candidate"]
        candidate = dict(self.active, generation="new")
        replace = Mock()
        persisted = []
        overrides = dict(STATE=self.args.state_dir, owned_table=lambda: [], replace_rules=replace,
                         save_state=lambda _, state: persisted.append(state))
        with patch.dict(entry.__globals__, overrides), patch.object(ops.subprocess, "run") as scheduler:
            pending = entry(self.args, self.state, candidate, True, {},
                            bridge_confirmation={"action": "confirm_change", "actor": ["operator", "test", "a" * 64]})
            self.assertEqual(scheduler.call_args.args[0][-2:], ["--expire", pending["token"]])
            self.assertIs(persisted[-1]["pending"]["snapshot"], candidate)
            args = SimpleNamespace(state_dir=self.args.state_dir, expire=pending["token"])
            self.app["dispatch"](args, persisted[-1])
        self.assertIsNone(persisted[-1]["pending"])
        self.assertIs(persisted[-1]["active"], self.active)
        self.assertIs(replace.call_args.args[0], self.active)

    def test_ip_explanation_and_ip_filtered_journal_file(self):
        self.active["policy"]["rules"][0]["from"] = {"any_of": ["192.0.2.0/24", "198.51.100.1"]}
        answer = self.call("decision", source_ip="192.0.2.4", protocol="tcp", port=443, view="active")["result"]
        self.assertIn("would block", answer["explanation"])
        self.assertIn("<address>", answer["explanation"])
        self.assertNotIn("192.0.2.0", answer["explanation"])
        self.assertNotIn("198.51.100.1", answer["explanation"])
        self.assertEqual(answer["source_ip"], "192.0.2.4")
        rows = [
            {"__REALTIME_TIMESTAMP": "1796515200000000",
             "MESSAGE": "gf " + "a" * 20 + " #1 " + decision +
             " IN=eth0 SRC=" + address + " DST=192.0.2.3 LEN=60 PROTO=TCP SPT=12345 DPT=443 "}
            for decision, address in (("block", "2001:0db8:0000::4"), ("audit", "192.0.2.4"))
        ]
        journal = subprocess.CompletedProcess("journalctl", 0, "\n".join(map(json.dumps, rows)), "")
        with patch.object(ops.subprocess, "run", return_value=journal):
            response = self.call("log_file", minutes=10, limit=10, source_ip="2001:db8::4")["result"]
        record = json.loads(base64.b64decode(response["content_base64"]))
        self.assertEqual(response["records"], 1)
        self.assertEqual((record["source_ip"], record["verdict"], record["destination_port"]),
                         ("2001:db8::4", "blocked", 443))

    def test_capture_uses_an_explicit_interface_and_returns_headers_only(self):
        data = dict(node_id="node-a", action="capture", subject="operator", client_id="test", bridge_peer="a" * 64,
                    parameters={"interface": "eth0", "seconds": 3, "limit": 10})
        output = (b"1796515200.123 IP 192.0.2.4.12345 > 192.0.2.3.443: tcp 60\n"
                  b"1796515200.124 IP6 2001:db8::4.12345 > 2001:db8::3.443: UDP, length 12\n"
                  b"arbitrary output must not be returned\n")
        with patch.dict(ops.os.environ, {"GEOFILTER_CAPTURE_INTERFACES": "eth0"}), \
                patch.object(ops.socket, "if_nameindex", return_value=[(2, "eth0"), (3, "eth1")]), \
                patch.object(ops.os, "access", return_value=True), \
                patch.object(ops.subprocess, "run", side_effect=subprocess.TimeoutExpired("tcpdump", 3, output=output)) as run:
            response = ops.capture_request(self.args, data)["result"]
            self.assertEqual(response["stopped_by"], "time_limit")
            self.assertEqual([row["protocol"] for row in response["packets"]], ["tcp", "udp"])
            self.assertEqual(response["unparsed"], 1)
            self.assertIn("-Q", run.call_args.args[0])
            with self.assertRaisesRegex(control.Rejected, "invalid_capture_parameters"):
                ops.capture_request(self.args, dict(data, parameters=dict(data["parameters"], interface="eth1")))
