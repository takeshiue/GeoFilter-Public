import json
import runpy
import socket
import ssl
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import geofilter_data as feeds


class ProviderFeedTrustTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def fetch(self, key, raw, previous=None):
        policy = {"config_version": 5, "rules": [{"from": {"any_of": [key]}}]}
        if key == "cdn:cloudfront":
            policy["cdn"] = {"cloudfront": {"data_file": str(self.folder / "cloudfront.json")}}
        with patch.object(feeds, "download", return_value=raw) as download:
            result = feeds.collect(policy, self.folder, refresh=True, active_release=previous, queue_alerts=True)
        download.assert_called_once_with(feeds.URLS[key])
        return result

    @staticmethod
    def openai(v4, v6=None):
        rows = [{"ipv4Prefix": prefix} for prefix in v4]
        if v6:
            rows.append({"ipv6Prefix": v6})
        return json.dumps({"prefixes": rows}).encode()

    @staticmethod
    def aws(token, origin_prefix):
        return json.dumps({"syncToken": token,
                           "prefixes": [{"ip_prefix": "4.0.0.0/6", "service": "EC2"},
                                        {"ip_prefix": origin_prefix, "service": "CLOUDFRONT_ORIGIN_FACING"}],
                           "ipv6_prefixes": []}).encode()

    def test_https_tls_validation_and_no_redirect(self):
        for bad_url in ("http://openai.com/searchbot.json", "https://user@openai.com/", "https://openai.com/#fragment"):
            with self.assertRaisesRegex(ValueError, "HTTPS"):
                feeds.download(bad_url)
        with self.assertRaisesRegex(ValueError, "redirect"):
            feeds.NoRedirect().redirect_request(None, None, None, None, "https://example.org/")
        opener = MagicMock()
        opener.open.return_value.__enter__.return_value.read1.side_effect = [b"test", b""]
        with patch.object(feeds.urllib.request, "build_opener", return_value=opener) as build:
            self.assertEqual(feeds.download(feeds.AI_FEEDS["ai:openai-search"]), b"test")
        handler = build.call_args.args[1]
        self.assertTrue(handler._context.check_hostname)
        self.assertEqual(handler._context.verify_mode, ssl.CERT_REQUIRED)

    def test_service_and_json_field_validation(self):
        with self.assertRaisesRegex(ValueError, "duplicate field"):
            feeds.prefixes("ai:openai-search", b'{"prefixes":[],"prefixes":[{"ipv4Prefix":"1.1.1.0/24"}]}')
        key = "cdn:cloudfront"
        raw = self.aws("100", "1.1.1.0/24")
        result = self.fetch(key, raw)
        self.assertEqual(list(map(str, feeds.cidrs(result["matches"][key]))), ["1.1.1.0/24"])
        with self.assertRaisesRegex(ValueError, "syncToken"):
            self.fetch(key, self.aws("not-number", "1.1.1.0/24"))

    def test_reject_aws_rollback_and_reused_publication_version(self):
        key = "cdn:cloudfront"
        baseline = self.fetch(key, self.aws("100", "1.1.1.0/24"))
        for token, prefix in (("99", "1.1.1.0/24"), ("100", "1.1.1.0/25")):
            retained = self.fetch(key, self.aws(token, prefix), baseline)
            self.assertEqual(retained["matches"], baseline["matches"])
            self.assertIn("reuses a publication token", retained["datasets"][key]["last_result"])
            self.assertEqual(retained["datasets"][key]["publisher_version"], 100)
        new = self.fetch(key, self.aws("101", "1.1.1.0/24"), baseline)
        self.assertEqual(new["datasets"][key]["publisher_version"], 101)
        del baseline["datasets"][key]["publisher_version"]
        migrated = self.fetch(key, self.aws("99", "1.1.1.0/24"), baseline)
        self.assertEqual(migrated["datasets"][key]["publisher_version"], 100)
        self.assertIn("reuses a publication token", migrated["datasets"][key]["last_result"])

    def test_aws_checks_latest_unchanged_fetch_for_active_generation(self):
        key = "cdn:cloudfront"
        baseline = self.fetch(key, self.aws("100", "1.1.1.0/24"))
        current = self.fetch(key, self.aws("102", "1.1.1.0/24"), baseline)
        state = {"active": {"generation": "active", "release": baseline},
                 "last_fetch": {"generation": "active", "datasets": current["datasets"]}}
        policy = {"config_version": 5, "rules": [{"from": {"any_of": [key]}}],
                  "cdn": {"cloudfront": {"data_file": str(self.folder / "cloudfront.json")}}}
        app = runpy.run_path(str(Path(feeds.__file__).with_name("geoip-web.py")))
        with patch.object(feeds, "download", return_value=self.aws("101", "1.1.1.0/24")):
            retained = app["collect_current"](SimpleNamespace(state_dir=self.folder, month=None, archive=None),
                                               state, policy, refresh=True)
        self.assertEqual(retained["datasets"][key]["publisher_version"], 102)
        self.assertIn("reuses a publication token", retained["datasets"][key]["last_result"])

    def test_aws_latest_fetch_survives_a_config_only_generation_change(self):
        key = "cdn:cloudfront"
        baseline = self.fetch(key, self.aws("100", "1.1.1.0/24"))
        current = self.fetch(key, self.aws("102", "1.1.1.0/24"), baseline)
        # Same data, new generation, as when only the rules change.
        state = {"active": {"generation": "after-rule-change", "release": baseline},
                 "last_fetch": {"generation": "active", "datasets": current["datasets"],
                                "applied": {key: baseline["datasets"][key]["sha256"]}}}
        policy = {"config_version": 5, "rules": [{"from": {"any_of": [key]}}],
                  "cdn": {"cloudfront": {"data_file": str(self.folder / "cloudfront.json")}}}
        app = runpy.run_path(str(Path(feeds.__file__).with_name("geoip-web.py")))
        with patch.object(feeds, "download", return_value=self.aws("101", "1.1.1.0/24")):
            retained = app["collect_current"](SimpleNamespace(state_dir=self.folder, month=None, archive=None),
                                               state, policy, refresh=True)
        self.assertEqual(retained["datasets"][key]["publisher_version"], 102)
        self.assertIn("reuses a publication token", retained["datasets"][key]["last_result"])

    def test_refresh_records_which_data_the_latest_fetch_was_checked_against(self):
        app = runpy.run_path(str(Path(feeds.__file__).with_name("geoip-web.py")))
        refresh = app["refresh_current"]
        old = {"generation": "g1", "policy": {"config_version": 5},
               "release": {"datasets": {"cdn:cloudfront": {"sha256": "a" * 64}}}}
        saved = []
        overrides = dict(collect_current=lambda *a, **k: {"datasets": {"cdn:cloudfront": {"last_result": "unchanged"}}},
                         geofilter_data=SimpleNamespace(delta=lambda *a, **k: {}), prune=lambda folder: None,
                         save_state=lambda folder, state: saved.append(state))
        with patch.dict(refresh.__globals__, overrides):
            refresh(SimpleNamespace(state_dir=self.folder, scheduled=False), {"active": old})
        self.assertEqual(saved[-1]["last_fetch"]["applied"], {"cdn:cloudfront": "a" * 64})

    def test_a_state_from_before_applied_existed_is_upgraded_when_the_generation_moves(self):
        app = runpy.run_path(str(Path(feeds.__file__).with_name("geoip-web.py")))
        confirm = app["confirm_state"]
        old = {"generation": "g1", "release": {"datasets": {"cdn:cloudfront": {"sha256": "a" * 64}}}}
        snapshot = dict(old, generation="g2", policy={"mail": None, "config_version": 4})
        saved = []
        state = {"active": old, "previous": None, "update": "x", "last_fetch": {"generation": "g1", "datasets": {}}}
        overrides = dict(history=SimpleNamespace(transition=lambda *a: None), save_state=lambda folder, s: saved.append(s))
        with patch.dict(confirm.__globals__, overrides):
            confirm(self.folder, state, snapshot)
        self.assertEqual(saved[-1]["last_fetch"]["applied"], {"cdn:cloudfront": "a" * 64})

    def test_hold_same_size_replacement_and_require_exact_approval(self):
        key = "ai:openai-search"
        baseline = self.fetch(key, self.openai(["1.1.1.0/24"], "2606:4700::/32"))
        replace = self.openai(["8.8.8.0/24"], "2607:f8b0::/32")
        fallback = self.fetch(key, replace, baseline)
        self.assertEqual(fallback["matches"], baseline["matches"])
        held = feeds.candidates(self.folder)[key]
        self.assertEqual(held["status"], "held")
        self.assertIn("IPv4 added, IPv6 added, IPv4 removed, IPv6 removed", held["reason"])
        self.assertEqual(feeds.pending_alerts(self.folder)[0]["sha256"], held["sha256"])
        feeds.approve_candidate(self.folder, key, held["sha256"])
        other = self.fetch(key, self.openai(["8.8.4.0/24"], "2607:f8b0::/32"), baseline)
        self.assertEqual(other["matches"], baseline["matches"])
        self.assertFalse(feeds.candidates(self.folder)[key]["approved"])
        self.fetch(key, replace, baseline)
        feeds.approve_candidate(self.folder, key, held["sha256"])
        accepted = self.fetch(key, replace, baseline)
        self.assertNotEqual(accepted["matches"], baseline["matches"])

    def test_new_address_family_requires_approval(self):
        key = "ai:openai-user"
        baseline = self.fetch(key, self.openai(["1.1.1.0/24"]))
        same = self.fetch(key, self.openai(["1.1.1.0/24", "8.8.8.0/26"]), baseline)
        self.assertIn("8.8.8.0/26", list(map(str, feeds.cidrs(same["matches"][key]))))
        current = self.fetch(key, self.openai(["1.1.1.0/24"], "2606:4700::/32"), baseline)
        self.assertEqual(current["matches"], baseline["matches"])
        self.assertIn("IPv6 added", feeds.candidates(self.folder)[key]["reason"])

    def test_googlebot_requires_official_ptr_and_forward_match(self):
        original = "66.249.66.1"
        name = "crawl-66-249-66-1.googlebot.com"
        answer = (socket.AF_INET, socket.SOCK_STREAM, 6, "", (original, 0))
        with patch.object(feeds.socket, "gethostbyaddr", return_value=(name, [], [original])), patch.object(
            feeds.socket, "getaddrinfo", return_value=[answer]
        ) as lookup:
            self.assertEqual(feeds.googlebot_hostname(original), name)
            lookup.assert_called_once_with(name + ".", None, socket.AF_INET, socket.SOCK_STREAM)
            lookup.return_value = []
            with self.assertRaisesRegex(ValueError, "forward lookup"):
                feeds.googlebot_hostname(original)
        with patch.object(feeds.socket, "gethostbyaddr", return_value=(name + ".example.org", [], [original])), patch.object(
            feeds.socket, "getaddrinfo"
        ) as lookup:
            with self.assertRaisesRegex(ValueError, "common Google crawler"):
                feeds.googlebot_hostname(original)
            lookup.assert_not_called()


if __name__ == "__main__":
    unittest.main()
