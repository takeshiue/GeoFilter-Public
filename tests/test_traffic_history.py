import contextlib
import io
import runpy
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))
import geofilter_traffic as traffic


class TrafficHistoryTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)
        self.snapshot = {
            "audit": False,
            "generation": "previous-data",
            "policy": {"config_version": 5, "ports": {"tcp": [443]},
                       "rules": [{"from": {"any_of": ["JP", "192.0.2.4"]},
                                  "protocol": "tcp", "ports": [443], "action": "bypass"}]},
        }
        self.now = datetime(2026, 12, 5, 17, 0, tzinfo=UTC)

    def test_damaged_history_never_blocks_the_firewall_update(self):
        app = runpy.run_path(str(TOOLS / "geoip-web.py"))["main"].__globals__
        applied = Mock()
        broken = Mock(side_effect=AttributeError("days must be an object"))
        with patch.dict(app, owned_table=lambda *args, **kwargs: [], rules=lambda *args: "batch", apply_nft=applied), \
                patch.object(traffic, "observe", broken), contextlib.redirect_stderr(io.StringIO()) as log:
            app["replace_rules"]({"policy": {}}, folder=self.folder, previous=self.snapshot)
        applied.assert_called_once_with("batch")
        self.assertEqual(broken.call_count, 2)
        self.assertIn("traffic history checkpoint failed", log.getvalue())

    def objects(self, packets, handle):
        return [{"table": {"handle": handle}},
                *({"rule": {"comment": label, "expr": [{"counter": {"packets": count, "bytes": 10 * count}}]}}
                  for label, count in (("received:tcp/443", packets),
                                       ("blocked:tcp/443", packets // 10), ("rule:1", packets // 2)))]

    def observe(self, packets, *, elapsed=0, handle=1, boot="original", fresh=False):
        traffic.observe(self.folder, self.snapshot, self.objects(packets, handle), boot=boot, fresh=fresh,
                        now=self.now + timedelta(minutes=elapsed))

    def test_changed_dataset_generation_uses_same_counter_and_masks_configured_address(self):
        self.observe(500)
        self.snapshot["generation"] = "updated-data"
        self.observe(750, elapsed=5)
        state = traffic.read(self.folder)
        recorded = state["days"]["2026-12-05"]
        self.assertEqual(recorded["counts"]["enforce:received:tcp/443"], [250, 2500])
        self.assertEqual(recorded["counts"]["enforce:blocked:tcp/443"], [25, 250])
        self.assertEqual(recorded["gaps"], 0)
        rule = next(key for key in recorded["counts"] if ":rule:" in key)
        self.assertEqual(recorded["counts"][rule], [125, 1250])
        self.assertIn("<address>", state["labels"][rule][2])
        self.assertNotIn("192.0.2.4", (self.folder / traffic.FILE_NAME).read_text())

    def test_preserves_sum_across_known_table_rebuild(self):
        self.observe(0, fresh=True)
        self.observe(100, elapsed=5)
        self.observe(130, elapsed=6)
        self.observe(3, elapsed=6, handle=2, fresh=True)
        self.observe(40, elapsed=10, handle=2)
        day = traffic.read(self.folder)["days"]["2026-12-05"]
        self.assertEqual(day["counts"]["enforce:received:tcp/443"], [170, 1700])
        self.assertEqual(day["gaps"], 0)
        self.assertEqual(day["rebuilds"], 2)

    def test_unknown_reset_has_gap_instead_of_negative_or_guessed_delta(self):
        self.observe(100)
        self.observe(115, elapsed=5)
        self.observe(20, elapsed=10, boot="reboot")
        self.observe(10, elapsed=15, boot="reboot")
        self.observe(30, elapsed=20, boot="reboot")
        day = traffic.read(self.folder)["days"]["2026-12-05"]
        self.assertEqual(day["counts"]["enforce:received:tcp/443"], [35, 350])
        self.assertEqual(day["gaps"], 2)

    def test_midnight_interval_saved_separately_and_retention_is_365_days(self):
        self.now = self.now.replace(hour=23, minute=55)
        self.observe(100)
        self.observe(120, elapsed=5)
        self.observe(145, elapsed=10)
        state = traffic.read(self.folder)
        later = state["days"]["2026-12-06"]
        key = "enforce:received:tcp/443"
        self.assertEqual(later["across_midnight"][key], [20, 200])
        self.assertEqual(later["counts"][key], [25, 250])
        self.now += timedelta(days=365)
        self.observe(150)
        self.assertNotIn("2026-12-05", traffic.read(self.folder)["days"])
        self.assertIn("2026-12-06", traffic.read(self.folder)["days"])

    def test_separates_audit_enforcement_and_rule_replacement(self):
        self.snapshot["audit"] = True
        self.observe(0, fresh=True)
        self.observe(100, elapsed=5)
        self.snapshot["audit"] = False
        self.snapshot["policy"]["rules"][0]["from"]["any_of"] = ["crawler:google-common"]
        self.observe(0, elapsed=5, handle=2, fresh=True)
        self.observe(50, elapsed=10, handle=2)
        day = traffic.read(self.folder)["days"]["2026-12-05"]
        self.assertEqual(day["counts"]["audit:blocked:tcp/443"], [10, 100])
        self.assertEqual(day["counts"]["enforce:blocked:tcp/443"], [5, 50])
        self.assertEqual(len([key for key in day["counts"] if ":rule:" in key]), 2)

    def test_shows_both_locales_through_cli(self):
        self.now = self.now.astimezone()
        with patch.object(traffic, "datetime", wraps=datetime) as clock:
            clock.now.return_value = self.now
            self.observe(100, fresh=True)
            app = runpy.run_path(str(TOOLS / "geoip-web.py"))["main"].__globals__
            args = ["geofilter", "--traffic-history", "--days", "1", "--state-dir", str(self.folder)]
            for locale, label in (("C", "received"), ("ja_JP.UTF-8", "受信")):
                with patch.dict("os.environ", {"LC_ALL": locale}), patch.object(sys, "argv", args):
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        app["main"]()
                self.assertIn(f"{label} tcp/443", output.getvalue())

    def test_cli_collection_uses_pending_policy_and_current_counters(self):
        app = runpy.run_path(str(TOOLS / "geoip-web.py"))["dispatch"].__globals__
        args = SimpleNamespace(state_dir=self.folder, collect_traffic=True)
        table = self.objects(100, 1)
        with patch.object(traffic, "observe") as observe, patch.dict(app, owned_table=lambda: table):
            app["dispatch"](args, {"active": None, "pending": {"snapshot": self.snapshot}})
        observe.assert_called_once_with(self.folder, self.snapshot, table)

    def test_rebuild_reads_old_before_apply_and_new_after(self):
        app = runpy.run_path(str(TOOLS / "geoip-web.py"))["replace_rules"].__globals__
        old, new = self.objects(100, 1), self.objects(3, 2)
        calls = Mock()
        calls.owned.side_effect = [old, new]
        with patch.dict(app, owned_table=calls.owned, rules=lambda *_: "table", apply_nft=calls.apply,
                        record_traffic=calls.record):
            app["replace_rules"](self.snapshot, folder=self.folder, previous=self.snapshot)
        names = [entry[0] for entry in calls.mock_calls]
        self.assertEqual(names, ["owned", "record", "apply", "owned", "record"])
        self.assertEqual(calls.record.call_args_list[0].args, (self.folder, self.snapshot, old))
        self.assertEqual(calls.record.call_args_list[1].args, (self.folder, self.snapshot, new))
        self.assertTrue(calls.record.call_args_list[1].kwargs["fresh"])
