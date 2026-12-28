import json
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import geofilter_bridge_export as export
import geofilter_traffic as traffic


class BridgeExportTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.now = datetime(2026, 12, 6, 0, 1, tzinfo=UTC)
        self.snapshot = {
            "generation": "test-1", "audit": False,
            "policy": {"config_version": 5, "ports": {"tcp": [443, "ALL"]},
                       "rules": [{"from": {"any_of": ["JP", "192.0.2.4/32"]}, "protocol": "tcp",
                                  "ports": "ALL", "action": "block"}]},
        }

    def test_latest_attempt_identity_is_reported_without_mixing_applied_metadata(self):
        self.snapshot["release"] = {"datasets": {"country": {
            "sha256": "a" * 64, "version": "2026-11", "fetched_at": "2026-11-30T00:00:00+00:00",
            "last_result": "downloaded",
        }}}
        timestamp = "2026-12-06T00:00:00+00:00"
        attempt = {"last_result": "downloaded", "last_attempt": timestamp,
                   "fetched_at": timestamp, "sha256": "b" * 64, "version": "2026-12"}
        args = ("v0.7.0", {}, self.snapshot, {"status": "active"}, {"status": "saved"}, True)
        row = export.operations(*args, fetch_attempts={"country": attempt})["datasets"]["country"]
        self.assertEqual((row["observed_sha256"], row["observed_version"], row["last_success"]),
                         ("b" * 64, "2026-12", timestamp))
        self.assertEqual((row["applied_sha256"], row["applied_version"]), ("a" * 64, "2026-11"))
        failed = {"last_result": "not applied: test", "last_attempt": timestamp}
        row = export.operations(*args, fetch_attempts={"country": failed})["datasets"]["country"]
        self.assertEqual(row["fetch_status"], "not applied")
        self.assertIsNone(row["last_success"])
        self.assertIsNone(row["observed_sha256"])

    def sample(self, packets, elapsed=0, handle=1, fresh=False, started=None):
        counts = {"received:tcp/443": packets, "blocked:tcp/443": packets // 2,
                  "received:tcp/ALL": packets, "blocked:tcp/ALL": packets // 2, "rule:1": packets}
        objects = [{"table": {"handle": handle}}]
        objects.extend({"rule": {"comment": label, "expr": [{"counter": {"packets": count, "bytes": count}}]}}
                       for label, count in counts.items())
        traffic.observe(self.directory, self.snapshot, objects, now=self.now + timedelta(minutes=elapsed),
                        boot="test", fresh=fresh, started=started)

    def day(self):
        state = traffic.read(self.directory)
        return export.daily(state["days"]["2026-12-06"], state["labels"])

    def test_dataset_change_leaves_transition_unattributed(self):
        self.sample(0, fresh=True)
        self.sample(5, elapsed=1)
        self.snapshot["generation"] = "test-2"
        self.sample(6, elapsed=2)
        self.sample(9, elapsed=3)
        day = self.day()
        self.assertTrue(day["conditions_unknown"])
        self.assertEqual([segment["generation"] for segment in day["segments"]], ["test-1", "test-2"])
        self.assertEqual(len(day["unattributed"]["counts"]), 5)
        row = next(row for row in day["segments"][-1]["metrics"]
                   if row["metric"] == "received" and row["port"] is None)
        self.assertEqual(row["excluded_ports"], [443])
        self.assertEqual(row["packets"], "3")
        self.assertNotIn("192.0.2.4", json.dumps(day))

    def test_known_fresh_same_day_not_labeled_crossing_midnight(self):
        self.sample(0, elapsed=-2, fresh=True)
        self.sample(2, handle=2, fresh=True, started=self.now - timedelta(seconds=1))
        segment, = self.day()["segments"]
        self.assertFalse(segment["across_midnight"])
        self.assertEqual(segment["start"], (self.now - timedelta(seconds=1)).isoformat(timespec="microseconds"))

    def test_old_history_retains_counts_without_inventing_configuration(self):
        self.sample(0, fresh=True)
        self.sample(3, elapsed=3)
        state = traffic.read(self.directory)
        day = state["days"]["2026-12-06"]
        day.pop("segments")
        report = export.daily(day, state["labels"])
        self.assertEqual(report["status"], "conditions_unknown")
        self.assertEqual(report["segments"], [])
        self.assertTrue(any(row["packets"] == "3" for row in report["unattributed"]["counts"]))
