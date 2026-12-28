import gzip
import hashlib
import ipaddress
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import geofilter_data as feeds


class DataTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.policy = {"rules": [{"from": {"any_of": ["tor"]}}], "tor": {"enabled": True}}

    def fetch(self, raw):
        with patch.object(feeds, "download", return_value=raw):
            return feeds.collect(self.policy, self.folder, refresh=True)

    def test_order_and_last_good(self):
        first = self.fetch(b"8.8.8.8\n1.1.1.1\n8.8.8.8\n")
        second = self.fetch(b"1.1.1.1\n8.8.8.8\n")
        self.assertEqual(first["datasets"]["tor"]["sha256"], second["datasets"]["tor"]["sha256"])
        self.assertEqual(feeds.delta(first, second, self.folder), {})
        third = self.fetch(b"1.1.1.1\n9.9.9.9\n")
        self.assertEqual(feeds.delta(second, third, self.folder), {"tor": [1, 1]})
        for invalid in (b"", b"bad", b"127.0.0.1"):
            recovered = self.fetch(invalid)
            self.assertEqual(recovered["matches"], third["matches"])
            self.assertTrue(recovered["datasets"]["tor"]["last_result"].startswith("fallback"))

    def test_readonly_download(self):
        with patch.object(feeds, "download", return_value=b"1.1.1.1\n"):
            release = feeds.collect(self.policy, self.folder, readonly=True)
        self.assertEqual(release["datasets"]["tor"]["counts"]["4"], 1)
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_unrelated_file_preserved(self):
        self.fetch(b"8.8.8.8\n")
        target = self.folder / "important"
        target.write_bytes(b"unrelated")
        self.policy["tor"]["data_file"] = str(target)
        with self.assertRaises(ValueError):
            self.fetch(b"1.1.1.1\n")
        self.assertEqual(target.read_bytes(), b"unrelated")

    def test_corrupt_object_and_invalid_digest(self):
        result = self.fetch(b"8.8.8.8\n")
        digest = result["datasets"]["tor"]["sha256"]
        (self.folder / "objects" / digest).write_bytes(b"bad")
        with self.assertRaises(ValueError):
            self.fetch(b"")
        with self.assertRaises(ValueError):
            feeds.load_object(self.folder, "../bad")

    def test_country_owner_change_and_repacking(self):
        obj = self.folder / "objects"
        obj.mkdir()
        def make(cc, mtime):
            data = f"1.1.1.1,1.1.1.2,{cc}\n2001:db8::,2001:db8::1,US\n".encode()
            raw = gzip.compress(data, mtime=mtime)
            sha = hashlib.sha256(raw).hexdigest()
            (obj / sha).write_bytes(raw)
            return {"datasets": {"country": {"sha256": sha}}}
        with patch.object(feeds, "MIN_ROWS", 2):
            first = make("JP", 1)
            self.assertEqual(feeds.delta(first, make("JP", 2), self.folder), {})
            self.assertEqual(feeds.delta(first, make("US", 1), self.folder), {"country":[1,1]})
            self.assertEqual(feeds.delta(first, make("US", 1), self.folder, detail=True), {"country":[1,1,1]})

    def test_explicit_month_will_not_silently_use_another_release(self):
        policy = {"rules": [{"from": {"any_of": ["JP"]}}]}
        raw = gzip.compress(b"1.1.1.1,1.1.1.2,JP\n2001:db8::,2001:db8::1,US\n")
        with patch.object(feeds, "MIN_ROWS", 2), patch.object(feeds, "download", return_value=raw):
            old = feeds.collect(policy, self.folder, month="2026-10")
            self.assertEqual(old["month"], "2026-10")
            with patch.object(feeds, "download", side_effect=OSError("offline")):
                with self.assertRaisesRegex(ValueError, "offline"):
                    feeds.collect(policy, self.folder, month="2026-11")
            new = feeds.collect(policy, self.folder, month="2026-11")
            self.assertEqual(new["month"], "2026-11")


class RangeGuardTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.key = "ai:openai-search"
        self.policy = {"config_version": 5, "rules": [{"from": {"any_of": [self.key]}}]}

    @staticmethod
    def feed(*cidrs):
        return json.dumps({"prefixes": [{"ipv%dPrefix" % ipaddress.ip_network(n).version: n}
                                        for n in cidrs]}).encode()

    def fetch(self, *cidrs, previous=None):
        with patch.object(feeds, "download", return_value=self.feed(*cidrs)):
            return feeds.collect(self.policy, self.folder, refresh=True, active_release=previous)

    def test_all_official_keys_and_reference_only(self):
        self.policy.update(asn={"data_file": str(self.folder / "asn")}, tor={"enabled": True},
                           cdn={"fastly": {"data_file": str(self.folder / "fastly")}})
        for key in feeds.AI_FEEDS:
            self.policy["rules"][0]["from"]["any_of"] = [key]
            with patch.object(feeds, "download", return_value=self.feed("2606:4700::/32")) as get:
                r = feeds.collect(self.policy, self.folder)
            get.assert_called_once_with(feeds.AI_FEEDS[key])
            self.assertEqual(r["datasets"][key]["counts"], {"4": 0, "6": 1})
            self.assertEqual(set(r["datasets"]), {key})

    def test_initial_hold_reconfirmation_and_rollback(self):
        with self.assertRaisesRegex(ValueError, "held: 4.0.0.0/6"):
            self.fetch("4.0.0.0/7", "6.0.0.0/7")
        c = feeds.candidates(self.folder)[self.key]
        digest = hashlib.sha256(b"4.0.0.0/6\n").hexdigest()
        self.assertEqual(c["sha256"], digest)
        self.assertEqual(c["largest_added"], {"4": "4.0.0.0/6"})
        self.assertFalse(c["approved"])
        self.assertFalse(feeds.attempts(self.folder)[self.key]["fetched_at"])
        self.assertEqual(feeds.attempts(self.folder)[self.key]["last_result"].split(":")[0], "not applied")
        feeds.mark_notified(self.folder, self.key, digest)
        with patch.object(feeds, "download", side_effect=OSError("offline")), self.assertRaisesRegex(ValueError, "offline"):
            feeds.collect(self.policy, self.folder, refresh=True, active_release={})
        self.assertTrue(feeds.candidates(self.folder)[self.key]["notified"])
        feeds.approve_candidate(self.folder, self.key, digest)
        with patch.object(feeds, "download", side_effect=AssertionError("use approved captured object")):
            r = feeds.collect(self.policy, self.folder, active_release={})
        self.assertEqual(r["datasets"][self.key]["canonical_sha256"], digest)
        feeds.commit_candidates(self.folder, r)
        self.assertFalse(feeds.candidates(self.folder))
        same = self.fetch("4.0.0.0/6", previous=r)
        self.assertEqual(same["datasets"][self.key]["last_result"], "downloaded")
        feeds.reset_candidates(self.folder)
        with self.assertRaisesRegex(ValueError, "held"):
            self.fetch("4.0.0.0/6", previous={})
        self.assertFalse(feeds.candidates(self.folder)[self.key]["notified"])

    def test_exact_boundaries_and_unapprovable_universe(self):
        valid = self.fetch("2.0.0.0/7", "4.0.0.0/7", "4000::/2")
        for blocks in [("0.0.0.0/0",), ("0.0.0.0/1", "128.0.0.0/1"),
                       ("::/0",), ("::/1", "8000::/1")]:
            with self.subTest(blocks=blocks):
                result = self.fetch(*blocks, previous=valid)
                rejected = feeds.candidates(self.folder)[self.key]
                self.assertEqual(rejected["status"], "rejected")
                self.assertEqual(result["matches"], valid["matches"])
                with self.assertRaisesRegex(ValueError, "current held"):
                    feeds.approve_candidate(self.folder, self.key, rejected["sha256"])
        self.fetch("8000::/1", previous=valid)
        old = feeds.candidates(self.folder)[self.key]["sha256"]
        feeds.approve_candidate(self.folder, self.key, old)
        self.fetch("4.0.0.0/6", previous=valid)
        self.assertFalse(feeds.candidates(self.folder)[self.key]["approved"])
        with self.assertRaisesRegex(ValueError, "current held"):
            feeds.approve_candidate(self.folder, self.key, old)

    def test_immutable_baseline_and_diffs_after_rollback(self):
        first = self.fetch("1.1.1.0/24")
        second = self.fetch("1.1.1.0/26", "1.1.1.64/26", "1.1.1.128/26", "8.8.8.0/26", previous=first)
        self.assertEqual(feeds.attempts(self.folder)[self.key]["added"], ["8.8.8.0/26"])
        self.assertEqual(feeds.attempts(self.folder)[self.key]["removed"], ["1.1.1.192/26"])
        self.fetch("1.1.1.0/24", previous=second)
        with patch.object(feeds, "download", side_effect=OSError("unavailable")):
            restored = feeds.collect(self.policy, self.folder, refresh=True, active_release=first)
        self.assertEqual(restored["matches"], first["matches"])
        same = self.fetch("1.1.1.0/25", "1.1.1.128/25", previous=first)
        self.assertEqual(feeds.delta(first, same, self.folder), {})

    def test_initial_multiple_failures_collected_and_readonly_no_files(self):
        another = "crawler:bingbot"
        self.policy["rules"][0]["from"]["any_of"].append(another)
        with patch.object(feeds, "download", return_value=self.feed("::/0")):
            with self.assertRaisesRegex(ValueError, "rejected"):
                feeds.collect(self.policy, self.folder, readonly=True, active_release={})
            self.assertFalse(list(self.folder.iterdir()))
            with self.assertRaisesRegex(ValueError, "rejected"):
                feeds.collect(self.policy, self.folder, active_release={})
        self.assertEqual(set(feeds.candidates(self.folder)), {self.key, another})
        self.assertEqual(set(feeds.attempts(self.folder)), {self.key, another})

    def test_new_source_cannot_use_unapplied_cache_after_partial_failure(self):
        other = "crawler:bingbot"
        self.policy["rules"][0]["from"]["any_of"].append(other)
        with patch.object(feeds, "download", side_effect=[self.feed("8.8.8.0/24"), OSError("offline")]):
            with self.assertRaisesRegex(ValueError, "offline"):
                feeds.collect(self.policy, self.folder, active_release={})
        for prior in ({}, {"datasets": {"unrelated": {}}, "matches": {}}):
            with patch.object(feeds, "download", side_effect=[OSError("unavailable"), self.feed("1.1.1.0/24")]):
                with self.assertRaisesRegex(ValueError, self.key + ".*unavailable"):
                    feeds.collect(self.policy, self.folder, active_release=prior)
        self.assertIsNone(feeds.attempts(self.folder)[self.key]["fetched_at"])

    def test_alerts_persist_through_recovery_and_candidate_changes_until_smtp_accepts(self):
        current = self.fetch("1.1.1.0/24")

        def observe(*cidrs, enabled=True):
            with patch.object(feeds, "download", return_value=self.feed(*cidrs)):
                return feeds.collect(self.policy, self.folder, refresh=True, active_release=current, queue_alerts=enabled)

        observe("4.0.0.0/6")
        first, = feeds.pending_alerts(self.folder)
        self.assertEqual(first["added"], ["4.0.0.0/6"])
        self.assertTrue(first["had_applied_data"])
        observe("::/0")
        observe("::/0")
        first_again, second = feeds.pending_alerts(self.folder)
        self.assertEqual(first_again, first)
        self.assertEqual(second["status"], "rejected")
        feeds.acknowledge_alerts(self.folder, [first])
        self.assertEqual(feeds.pending_alerts(self.folder), [second])
        self.assertFalse(feeds.candidates(self.folder)[self.key]["notified"])
        recovered = observe("1.1.1.0/24")
        feeds.commit_candidates(self.folder, recovered)
        self.assertFalse(feeds.candidates(self.folder))
        self.assertEqual(feeds.pending_alerts(self.folder), [second])
        feeds.acknowledge_alerts(self.folder, [second])
        self.assertFalse(feeds.pending_alerts(self.folder))
        observe("4.0.0.0/6", enabled=False)
        observe("::/0", enabled=False)
        self.assertFalse(feeds.pending_alerts(self.folder))
        observe("::/0")
        feeds.reset_candidates(self.folder)
        self.assertFalse(feeds.pending_alerts(self.folder))

    def test_initial_unapplied_alerts_keep_original_status_after_first_success(self):
        with patch.object(feeds, "download", return_value=self.feed("::/0")), self.assertRaisesRegex(ValueError, "rejected"):
            feeds.collect(self.policy, self.folder, active_release={}, queue_alerts=True)
        queued = feeds.pending_alerts(self.folder)
        self.assertFalse(queued[0]["had_applied_data"])
        recovered = self.fetch("1.1.1.0/24")
        feeds.commit_candidates(self.folder, recovered)
        self.assertEqual(feeds.pending_alerts(self.folder), queued)

    def test_notification_digest_and_reason_must_match(self):
        with self.assertRaisesRegex(ValueError, "held"):
            self.fetch("4.0.0.0/6")
        record = feeds.candidates(self.folder)[self.key]
        feeds.mark_notified(self.folder, self.key, record["sha256"], "other reason")
        self.assertFalse(feeds.candidates(self.folder)[self.key]["notified"])
        feeds.mark_notified(self.folder, self.key, record["sha256"], record["reason"])
        self.assertTrue(feeds.candidates(self.folder)[self.key]["notified"])

    def test_upgrade_from_legacy_active_rechecks_ranges_even_for_fallback(self):
        key = "cdn:fastly"
        policy = {"config_version": 4, "rules": [{"from": {"any_of": [key]}}],
                  "cdn": {"fastly": {"data_file": str(self.folder / "fastly.json")}}}
        for cidrs, disposition in ((["4.0.0.0/6"], "held"), (["0.0.0.0/1", "128.0.0.0/1"], "rejected")):
            with self.subTest(cidrs=cidrs):
                raw = json.dumps({"addresses": cidrs, "ipv6_addresses": ["2606:4700::/32"]}).encode()
                with patch.object(feeds, "download", return_value=raw):
                    legacy = feeds.collect(policy, self.folder, refresh=True)
                self.assertNotIn("canonical_sha256", legacy["datasets"][key])
                with patch.object(feeds, "download", side_effect=OSError("offline")):
                    with self.assertRaisesRegex(ValueError, disposition):
                        feeds.collect(dict(policy, config_version=5), self.folder, refresh=True, active_release=legacy)
                with self.assertRaisesRegex(ValueError, disposition):
                    feeds.collect(dict(policy, config_version=5), self.folder, active_release=legacy)
                feeds.reset_candidates(self.folder)

    def test_invalid_private_or_multicast_list_keeps_previous_candidate_and_notification(self):
        current = self.fetch("1.1.1.0/24")
        self.fetch("4.0.0.0/6", previous=current)
        held = feeds.candidates(self.folder)[self.key]
        feeds.mark_notified(self.folder, self.key, held["sha256"], held["reason"])
        for invalid in [("127.0.0.0/8",), ("4.0.0.0/6", "224.0.0.0/4"), ("10.0.0.0/8", "8.8.8.0/24")]:
            r = self.fetch(*invalid, previous=current)
            self.assertEqual(r["matches"], current["matches"])
            self.assertIn("non-public", r["datasets"][self.key]["last_result"])
            state = feeds.candidates(self.folder)[self.key]
            self.assertTrue(state["notified"])
            self.assertEqual(state["sha256"], held["sha256"])

    def test_ipv6_both_halves_in_isolation_can_be_approved(self):
        for prefix in ("::/1", "8000::/1"):
            with self.assertRaisesRegex(ValueError, "held"):
                self.fetch(prefix)
            held = feeds.candidates(self.folder)[self.key]
            feeds.approve_candidate(self.folder, self.key, held["sha256"])
            r = feeds.collect(self.policy, self.folder, active_release={})
            self.assertEqual(r["datasets"][self.key]["canonical_sha256"], held["sha256"])
            feeds.reset_candidates(self.folder)

    def test_groups_validate_rows_and_family(self):
        for bad in [[], {"prefixes": []}, {"prefixes": {"ipv4Prefix": "8.8.8.0/24"}},
                    {"prefixes": [{"ipv4Prefix": "1.2.3.0/24"}, {}]},
                    {"prefixes": [{"ipv4Prefix": "2606:4700::/32"}]}]:
            with self.subTest(bad=bad), self.assertRaises((ValueError, KeyError, TypeError)):
                feeds.decode(self.key, json.dumps(bad).encode(), {self.key})
