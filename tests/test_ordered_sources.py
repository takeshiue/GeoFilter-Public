"""Ordered-source decisions, activity retention and committed-only notification accounting."""

from contextlib import redirect_stderr, redirect_stdout
import csv
from io import StringIO
from types import SimpleNamespace
from datetime import UTC, datetime, timedelta
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.name == "posix", "GeoFilter uses Linux fcntl")
class OrderedRulesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = runpy.run_path(str(ROOT / "tools/geoip-web.py"))["main"].__globals__
        cls.policy = cls.app["ordered_policy"]
        cls.history = cls.app["history"]

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def config(self, rule_text, sections=""):
        path = self.root / "config.toml"
        path.write_text(f"config_version=4\nrules=[{rule_text}]\n{sections}", encoding="utf-8")
        return self.app["read_config"](path, require_current=True)

    def test_sources_conjunction_negation_and_real_order(self):
        p = self.config("""
{from={all_of=[US, cdn:fastly]}, protocol=ALL, ports=[443], action=bypass},
{from={any_of=[!JP, 2001:db8::1]}, protocol=tcp, ports=ALL, action=block},
""", "[cdn.fastly]\n")
        spans = {"US": {"4": [[1, 3]], "6": []}, "JP": {"4": [[4, 6]], "6": []},
                 "cdn:fastly": {"4": [[2, 5]], "6": []}}
        s = dict(policy=p, release=dict(matches=spans), audit=False)
        for source, protocol, port, action, match in (
            ("0.0.0.2", "tcp", 443, "bypass", "matched US, cdn:fastly"), ("0.0.0.1", "tcp", 443, "block", "#2"),
            ("0.0.0.4", "tcp", 443, "pass", "no matching rule"), ("0.0.0.1", "udp", 443, "pass", "no matching rule"),
            ("2001:db8::1", "tcp", 80, "block", "matched !JP, 2001:db8::1"),
        ):
            with self.subTest(source=source, protocol=protocol):
                result = self.policy.decision(s, ipaddress.ip_network(source), protocol, port)
                self.assertEqual(result[0][0], action)
                self.assertIn(match, result[0][1])
        mixed = self.policy.decision(s, ipaddress.ip_network("0.0.0.0/29"), "tcp", 443)
        self.assertEqual([a for a, _ in mixed], ["bypass", "block", "pass"])

    def test_invalid_sources_and_history_limits_rejected_before_apply(self):
        for value in ("[]", "{or=[JP, US]}", "{any_of=[]}", "{any_of=[JP],all_of=[US]}", "tor", "cdn:fastly"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "rule #1.*from"):
                self.config("{protocol=tcp, ports=ALL, action=block, from=" + value + "}")
        for section in ("keep_days=29", "keep_generations=4", "keep_days=true"):
            with self.assertRaisesRegex(ValueError, "history"):
                self.config("", "[history]\n" + section)
        self.assertEqual(self.config("", "[history]\nkeep_days=43\nkeep_generations=22")["history"],
                         dict(keep_days=43, keep_generations=22))
        path = self.root / "config.toml"
        path.write_text("config_version=3\nblock=[]\n")
        with self.assertRaisesRegex(ValueError, "upgrade required"):
            self.app["read_config"](path, require_current=True)

    def test_cache_objects_shared_and_missing_history_disables_replay(self):
        p = self.config("{from=ALL,protocol=tcp,ports=ALL,action=block}")
        raw = b"dataset contents"
        sha = hashlib.sha256(raw).hexdigest()
        objects = self.root / "objects"
        objects.mkdir()
        (objects / sha).write_bytes(raw)
        release = dict(month="2026-11", datasets={"test": {"sha256": sha}}, matches={})
        s = dict(policy=p, release=release, audit=True)
        self.history.prepare(self.root, s, "v0.5.0")
        gen = s["generation"]
        replayed = self.history.replay(self.root, gen, self.app["read_config"])
        self.assertEqual(replayed["policy"]["source"], p["source"])
        self.assertEqual(replayed["release"], release)
        path = self.root / "generations" / gen
        self.assertEqual(json.loads((path / "manifest.json").read_text())["rules"][0]["number"], 1)
        (objects / sha).unlink()
        with self.assertRaisesRegex(ValueError, "cannot be reproduced"):
            self.history.replay(self.root, gen, self.app["read_config"])

    def test_retention_uses_activity_end_and_union(self):
        now = datetime(2026, 11, 30, tzinfo=UTC)
        state = {"previous": {"generation": "ancient-restorable"}}
        for days, name in ((120, "discard"), (110, "ancient-restorable"), (90, "cutoff"),
                           (30, "new-1"), (15, "new-2"), (11, "new-3"), (7, "new-4"), (1, "new-5")):
            self.history.transition(state, {"generation": name}, "confirmed", (now - timedelta(days=days)).isoformat())
        limits = dict(keep_generations=5, keep_days=30)
        expected = {"ancient-restorable", "cutoff", "new-1", "new-2", "new-3", "new-4", "new-5"}
        self.assertEqual(self.history.retained(state, limits, now), expected)
        self.history.transition(state, {"generation": "discard"}, "restored", now.isoformat())
        self.assertIn("discard", self.history.retained(state, limits, now))

    def test_cleanup_after_confirmation_respects_pending_and_current_cache(self):
        p = self.config("")
        objects = self.root / "objects"
        objects.mkdir()
        cache_hash = hashlib.sha256(b"current cache").hexdigest()
        (objects / cache_hash).write_bytes(b"current cache")
        (self.root / "data-cache.json").write_text(json.dumps({"asn": {"sha256": cache_hash}}))
        state = {"previous": None}
        generations = []
        day = datetime.now(UTC) - timedelta(days=200)
        for i in range(8):
            raw = str(i).encode()
            sha = hashlib.sha256(raw).hexdigest()
            (objects / sha).write_bytes(raw)
            s = dict(policy=p, audit=False, release=dict(month="test", matches={}, datasets={"d": {"sha256": sha}}))
            self.history.prepare(self.root, s, "test")
            generations.append((s["generation"], sha))
            self.history.transition(state, s, "confirmed", (day + timedelta(days=i)).isoformat())
            state["active"] = s
        state["previous"] = {"generation": generations[0][0]}
        state["pending"] = {"snapshot": s}
        self.history.cleanup(self.root, state, self.app["save_state"])
        self.assertTrue(all((objects / sha).exists() for _, sha in generations))
        state["pending"] = None
        self.history.cleanup(self.root, state, self.app["save_state"])
        for i, (gen, sha) in enumerate(generations):
            self.assertEqual((self.root / "generations" / gen).exists(), i == 0 or i >= 3)
            self.assertEqual((objects / sha).exists(), i == 0 or i >= 3)
        self.assertTrue((objects / cache_hash).is_file())
        compact = self.app["load_state"](self.root)
        self.assertEqual([e["generation"] for e in compact["activity"]], [generations[i][0] for i in (0, 3, 4, 5, 6, 7)])
        self.assertEqual(compact["activity"][0]["ended_at"], (day + timedelta(days=1)).isoformat())
        reference = day + timedelta(days=200)
        narrower = dict(compact, previous=None)
        self.assertNotIn(generations[0][0], self.history.retained(narrower, {"keep_days": 198, "keep_generations": 5}, reference))
        compact["active"]["policy"]["history"] = {"keep_generations": 20, "keep_days": 400}
        self.history.cleanup(self.root, compact, self.app["save_state"])
        self.assertFalse((self.root / "generations" / generations[1][0]).exists())
        (objects / generations[3][1]).unlink()
        with self.assertRaisesRegex(ValueError, "referenced object is missing"):
            self.history.cleanup(self.root, compact, self.app["save_state"])

    def test_directory_sync_failure_restores_previous_visible_state(self):
        path = self.root / "state.json"
        for original in (None, b'{"original":true}'):
            if original:
                path.write_bytes(original)
            with patch.object(self.history, "sync_directory", side_effect=[OSError("directory sync failed"), None]) as sync:
                with self.assertRaisesRegex(OSError, "directory sync failed"):
                    self.app["save_state"](self.root, {"new": True})
                self.assertEqual([c.args for c in sync.call_args_list], [(self.root,), (self.root,)])
            self.assertEqual(path.read_bytes() if path.exists() else None, original)

    def test_failure_to_commit_compacted_index_does_not_remove_any_generation(self):
        state = {"previous": None, "pending": None}
        day = datetime.now(UTC) - timedelta(days=100)
        for i in range(8):
            s = dict(policy=self.config(""), audit=False, release=dict(month="test", datasets={}, matches={}))
            self.history.prepare(self.root, s, "test")
            self.history.transition(state, s, "confirmed", (day + timedelta(days=i)).isoformat())
            state["active"] = s
        with self.assertRaisesRegex(OSError, "disk full"):
            self.history.cleanup(self.root, state, Mock(side_effect=OSError("disk full")))
        self.assertEqual(len(list((self.root / "generations").iterdir())), 8)
        self.assertEqual(len(state["activity"]), 8)

    def test_daily_accounting_aggregates_then_delivers_once_per_closed_day(self):
        state = {"active": {"policy": {"mail": {"from": "a@x", "to": "b@x"}}}}
        self.history.enqueue(state, {"country": (2, 0), "tor": (0, 0)}, "2026-11-28")
        self.history.enqueue(state, {"country": (0, 1, 0), "asn": (3, 4, 2)}, "2026-11-28")
        self.history.enqueue(state, {"tor": (0, 0)}, "2026-11-29")
        send, save = Mock(), Mock()
        self.history.deliver(self.root, state, send, save, "2026-11-28")
        send.assert_not_called()
        self.history.deliver(self.root, state, send, save, "2026-11-29")
        self.history.deliver(self.root, state, send, save, "2026-11-29")
        send.assert_called_once()
        self.assertIn("country: +2 -1", send.call_args.args[2])
        self.assertIn("asn: +3 -4 (reassigned: 2)", send.call_args.args[2])
        self.assertNotIn("tor", send.call_args.args[2])
        save.assert_called_once()


    def test_backwards_clock_keeps_real_activation_order(self):
        now = datetime(2026, 11, 30, tzinfo=UTC)
        state = {}
        for i, age in enumerate([140, 88, 119, 118, 117, 116, 115]):
            self.history.transition(state, {"generation": str(i)}, "confirmed",
                                    (now - timedelta(days=age)).isoformat())
        self.history.transition(state, None, "stopped", (now - timedelta(days=110)).isoformat())
        self.assertEqual(self.history.retained(state, {"keep_generations": 5, "keep_days": 30}, now),
                         {"2", "3", "4", "5", "6"})

    def test_confirmation_times_out_and_pending_error_includes_recovery(self):
        args = SimpleNamespace(state_dir=self.root, config=self.root / "config.toml", expire=None,
                               restore=False, shutdown=False, apply=True, audit=False, commit=False)
        policy = self.config("{from=ALL,protocol=tcp,ports=[22],action=block}")
        release = {"datasets": {}, "matches": {}, "month": "2026-11"}
        state = {"active": dict(policy=policy, release=release, audit=False, generation="active"), "pending": None}
        confirmation = Mock(return_value=False)
        install = Mock()
        with patch.dict(self.app, candidate_release=lambda *_: release, management_warning=lambda _: True,
                        diagnose_priority=lambda: None, confirm=confirmation, apply_candidate=install):
            with self.assertRaisesRegex(ValueError, "apply cancelled"):
                self.app["dispatch"](args, state)
        self.assertEqual(confirmation.call_args.kwargs["timeout"], self.app["CONFIRM_SECONDS"])
        install.assert_not_called()
        state["pending"] = {"token": "stale"}
        with self.assertRaisesRegex(ValueError, "geofilter --restore.*geofilter --shutdown"):
            self.app["dispatch"](args, state)

    def test_datasets_fallback_reports_partial_success_and_preserves_active_state(self):
        import geofilter_data
        source = self.config("{from=tor,protocol=tcp,ports=ALL,action=block}",
                             f'[tor]\nenabled=true\n[cdn.fastly]\ndata_file="{self.root}/fastly.json"\n')
        def fetch(first, tor):
            def response(url):
                if "torproject" in url:
                    if isinstance(tor, Exception):
                        raise tor
                    return tor
                return json.dumps({"addresses": [first], "ipv6_addresses":["2606:4700::/32"]}).encode()
            return response
        with patch.object(geofilter_data, "download", side_effect=fetch("1.1.1.0/24", b"8.8.8.8\n")):
            release = geofilter_data.collect(source, self.root, refresh=True)
        baseline = dict(policy=source, release=release, audit=False)
        self.history.prepare(self.root, baseline, "test")
        self.app["save_state"](self.root, dict(active=baseline, previous=None, pending=None, update=None))
        def refresh(network, scheduled):
            args = SimpleNamespace(state_dir=self.root, month=None, archive=None, scheduled=scheduled)
            with patch.object(geofilter_data, "download", side_effect=fetch(network, OSError("provider offline"))), patch.dict(
                self.app, owned_table=lambda: [], replace_country_sets=lambda _: None
            ):
                self.app["refresh_current"](args, self.app["load_state"](self.root))
        err = StringIO()
        with redirect_stderr(err), redirect_stdout(StringIO()):
            refresh("1.1.1.0/24", False)
        self.assertIn("provider offline", err.getvalue())
        saved = self.app["load_state"](self.root)
        self.assertEqual(saved["active"]["generation"], baseline["generation"])
        self.assertIn("refresh failed", saved["update"])
        with redirect_stdout(StringIO()), self.assertRaisesRegex(ValueError, "provider offline"):
            refresh("8.8.8.0/24", True)
        saved = self.app["load_state"](self.root)
        self.assertNotEqual(saved["active"]["generation"], baseline["generation"])
        self.assertEqual(saved["active"]["release"]["datasets"]["tor"]["sha256"],
                         release["datasets"]["tor"]["sha256"])
        self.assertIn("installed; refresh failed", saved["update"])

    def test_delta_validation_precedes_all_kernel_changes(self):
        import geofilter_data
        old = dict(policy={"config_version": 5, "rules": [], "mail": {"from":"a@x", "to":"b@x"}},
                   generation="old", release={"datasets": {}})
        state = dict(active=old, previous=None, pending=None)
        install = Mock()
        args = SimpleNamespace(state_dir=self.root, month=None, archive=None, scheduled=False)
        for error in (EOFError("gzip"), csv.Error("CSV"), TypeError("type")):
            with self.subTest(error=error), patch.object(geofilter_data, "delta", side_effect=error), patch.dict(
                self.app, install=install
            ), patch.object(geofilter_data, "collect", return_value={"datasets": {}}), self.assertRaises(type(error)):
                self.app["refresh_current"](args, state)
        install.assert_not_called()
        self.assertIs(state["active"], old)
        new = dict(old, generation="new")
        switch = Mock()
        with patch.dict(self.app, owned_table=lambda: [], replace_country_sets=switch,
                        confirm_state=Mock(side_effect=RuntimeError("commit interrupted"))), self.assertRaises(RuntimeError):
            self.app["install"](self.root, state, new, "updated", sets_only=True, changes={"country": [2, 1]})
        self.assertEqual([call.args[0] for call in switch.call_args_list], [new, old])

    def test_configuration_file_refuses_fifo_and_symlink(self):
        for ext in ("json", "toml"):
            fifo = self.root / ("pipe." + ext)
            os.mkfifo(fifo)
            with self.assertRaisesRegex(ValueError, "regular file|騾壼ｸｸ繝輔ぃ繧､繝ｫ"):
                self.app["read_config"](fifo)
            link = self.root / ("link." + ext)
            link.symlink_to(fifo)
            with self.assertRaises(OSError):
                self.app["read_config"](link)


    def test_repacked_dataset_retains_exact_installed_generation_and_objects(self):
        import geofilter_data
        import gzip
        p = self.config("{from=JP,protocol=tcp,ports=[443],action=block}",
                        f'[geoip]\ndata_file="{self.root}/country.gz"\n')
        raw = b"1.1.1.1,1.1.1.1,JP\n2001:db8::1,2001:db8::1,JP\n"
        arch = self.root / "feed.gz"
        args = SimpleNamespace(state_dir=self.root, month="2026-11", archive=arch, scheduled=False)
        with patch.object(geofilter_data, "MIN_ROWS", 2):
            arch.write_bytes(gzip.compress(raw, mtime=1))
            release = geofilter_data.collect(p, self.root, args.month, arch, refresh=True)
            old = dict(policy=p, release=release, audit=False)
            self.history.prepare(self.root, old, "test")
            old_hash = release["datasets"]["country"]["sha256"]
            state = dict(active=old, previous=None, pending=None, update=None)
            arch.write_bytes(gzip.compress(raw, mtime=2))
            install = Mock()
            with patch.dict(self.app, install=install), redirect_stdout(StringIO()):
                self.app["refresh_current"](args, state)
            install.assert_not_called()
            saved = self.app["load_state"](self.root)
            self.assertEqual(saved["active"]["generation"], old["generation"])
            self.assertEqual(saved["active"]["release"]["datasets"]["country"]["sha256"], old_hash)
            self.assertNotEqual(saved["last_fetch"]["datasets"]["country"]["sha256"], old_hash)
            self.assertNotIn("daily_changes", saved)
            self.assertTrue((self.root / "objects" / old_hash).is_file())

    def test_shutdown_corrupt_state_only_clears_owned_table_and_preserves_file(self):
        path = self.root / "state.json"
        args = SimpleNamespace(state_dir=self.root, shutdown=True)
        for raw in (b'{"active":', b'{}', b'[]', b'{"active":null,"previous":null,"update":null,"pending":42}'):
            path.write_bytes(raw)
            for marker in (self.app["OWNER"], "foreign"):
                warning, apply = StringIO(), Mock()
                def nft(*_):
                    return json.dumps({"nftables": [{"chain": {"name": marker}}]})
                with self.subTest(raw=raw, marker=marker), redirect_stderr(warning), patch.dict(
                    self.app, table_exists=lambda: True, nft=nft, apply_nft=apply
                ):
                    self.app["run_operation"](args)
                if marker == "foreign":
                    apply.assert_not_called()
                else:
                    apply.assert_called_once_with("delete table inet geoip_web\n")
                self.assertIn("for inspection", warning.getvalue())
                self.assertEqual(path.read_bytes(), raw)
        path.write_bytes(b"broken")
        args.shutdown = False
        with self.assertRaises(ValueError):
            self.app["run_operation"](args)
