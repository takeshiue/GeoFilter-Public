"""Offline Globalping tests. The real resolver and API are never contacted."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import Mock, patch

CLI = Path(__file__).resolve().parents[1] / "tools/geoip-web.py"


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux CLI")
class Globalping(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = runpy.run_path(str(CLI))["main"].__globals__
        import geofilter_globalping
        cls.g = geofilter_globalping

    def setUp(self):
        self.enterContext(patch.dict(os.environ, LC_ALL="C"))
        self.out = self.enterContext(redirect_stdout(StringIO()))
        self.enterContext(redirect_stderr(self.out))
        self.tty = self.enterContext(patch.object(sys.stdin, "isatty", return_value=True))
        self.enterContext(patch.object(self.out, "isatty", return_value=True))
        self.enterContext(patch.object(sys, "argv", ["geofilter", "--globalping"]))
        self.http = self.enterContext(patch.object(self.g.http.client, "HTTPSConnection"))
        self.dns = self.enterContext(patch.object(self.g.socket, "getaddrinfo"))
        self.dns.return_value = [(None, None, None, None, ("93.184.216.34", 443))]
        self.get = self.http.return_value.getresponse
        self.inputs = ["Example.com", "jp", "US", "4"]
        with patch("builtins.input", side_effect=self.inputs):
            self.data = self.g.plan()
        self.receipt = {"id": "ex-1", "probesCount": 2}
        self.ok = {"status": "finished", "resolvedAddress": "93.184.216.34",
                   "statusCode": 200, "tls": {"authorized": True}}
        self.failed = {"status": "failed", "failureSource": "target", "rawOutput": "fake-secret"}
        self.report = {**self.receipt, "type": "http", "target": "example.com", "status": "finished",
                       "measurementOptions": {"request": {"path": "/globalping-health.txt"}},
                       "results": [{"probe": {"country": "US"}, "result": self.failed},
                                   {"probe": {"country": "JP"}, "result": self.ok}]}

    def response(self, status, data, **headers):
        response = Mock(status=status)
        response.getheader.side_effect = headers.get
        response.read.return_value = data if isinstance(data, bytes) else json.dumps(data).encode()
        return response

    def test_no_implicit_check(self):
        with patch.object(self.g, "external") as external:
            for args in (["--apply"], ["--config", "x"], ["--answers", "x"], ["--json"], ["--simulate"]):
                with patch.object(sys, "argv", sys.argv + args), self.assertRaises(SystemExit) as rc:
                    self.app["main"]()
                self.assertEqual(rc.exception.code, 2)
            self.tty.return_value = False
            with self.assertRaises(SystemExit) as rc:
                self.app["main"]()
            self.assertEqual(rc.exception.code, 2)
            external.assert_not_called()
        self.dns.assert_not_called()

    def test_decline_and_invalid_inputs_never_sample_or_send(self):
        sample = Mock()
        with patch.object(self.g, "external") as external:
            for answers in ([""], [EOFError], [KeyboardInterrupt], self.inputs + ["no"],
                            self.inputs + [""], self.inputs + ["yes"], ["192.0.2.1"], ["127.1"],
                            ["box.LOCAL"], ["a\x1b.example.com"], ["https://example.com"],
                            ["who@example.com"], ["site.localhost"], ["example.com?key=x"],
                            ["example.com", "jp", "JP"], ["example.com", "XXX"],
                            ["example.com", "JP", "US", "5"]):
                with self.subTest(answers=answers), patch("builtins.input", side_effect=answers):
                    self.assertEqual(self.g.run("v1", sample), 2)
            external.assert_not_called()
        self.dns.assert_not_called()
        self.http.assert_not_called()
        sample.assert_not_called()

    def test_consent_in_both_languages(self):
        for locale, words in (("C", ["PUBLIC", "authorized", "two free tests", "IP", "Ctrl+C"]),
                              ("ja_JP.UTF-8", ["公開", "権限", "無料枠", "接続元 IP", "Ctrl+C"])):
            with (patch.dict(os.environ, LC_ALL=locale), patch.object(self.g, "sample", return_value=None),
                  patch("builtins.input", side_effect=self.inputs + ["YES"]),
                  patch.object(self.g, "external", return_value=0) as external):
                self.assertEqual(self.g.run("v1", Mock()), 0)
                external.assert_called_once_with(self.data, "v1")
                for word in words + ["JP", "US", "/globalping-health.txt", "privacy-policy"]:
                    self.assertIn(word, self.out.getvalue())

    def test_no_post_on_dns_failure_or_private_or_wrong_family(self):
        for addr in ("127.0.0.1", "fc00::1", "fec0::1", "10.0.0.1", "::ffff:127.0.0.1", "224.0.0.1"):
            with self.subTest(addr=addr), self.assertRaises(self.g.CheckError):
                self.dns.return_value = [(None, ("93.184.216.34",)), (None, (addr,))]
                self.g.measure(self.data, "v1")
        self.dns.return_value = [(None, ("2606:4700:4700::1111",))]
        with self.assertRaises(self.g.CheckError):
            self.g.measure(self.data, "v1")
        self.dns.side_effect = OSError("private")
        with self.assertRaises(self.g.CheckError):
            self.g.measure(self.data, "v1")
        self.http.assert_not_called()

    def test_fixed_request_polling_and_result_privacy(self):
        self.get.side_effect = [
            self.response(202, self.receipt, Location="https://elsewhere.invalid/"),
            self.response(200, {**self.report, "status": "in-progress"}, ETag='"v1"'),
            self.response(304, {}), self.response(200, self.report)]
        with patch.object(self.g.time, "sleep") as wait:
            self.g.display(self.data, self.g.measure(self.data, "v1"))
        self.assertEqual(wait.call_count, 2)
        self.assertGreaterEqual(wait.call_args.args[0], 0.5)
        calls = self.http.return_value.request.call_args_list
        self.assertEqual([c.args[0] for c in calls], ["POST", "GET", "GET", "GET"])
        self.assertEqual(calls[0].args[1], "/v1/measurements")
        self.assertEqual(json.loads(calls[0].args[2]), {
            "type": "http", "target": "example.com", "timeout": 10,
            "locations": [{"country": "JP", "limit": 1}, {"country": "US", "limit": 1}],
            "measurementOptions": {"ipVersion": 4, "port": 443, "protocol": "HTTPS",
                                   "request": {"method": "HEAD", "path": "/globalping-health.txt"}}})
        self.assertNotIn("Authorization", calls[0].args[3])
        self.assertEqual(calls[-1].args[1], "/v1/measurements/ex-1")
        self.assertEqual(calls[-1].args[3]["If-None-Match"], '"v1"')
        self.assertTrue(all(c.args[0] == "api.globalping.io" for c in self.http.call_args_list))
        text = self.out.getvalue()
        self.assertIn("JP  HTTP response", text)
        self.assertIn("US  Measurement failed", text)
        self.assertIn("comparison is inconclusive", text)
        self.assertNotIn("fake-secret", text)
        self.assertNotIn("ex-1", text)

    def test_no_replay_or_leaked_body_on_api_errors(self):
        for code in (302, 400, 401, 403, 422, 429, 500):
            self.get.side_effect = [self.response(code, {"error": "fake-secret"})]
            with self.subTest(code=code), self.assertRaises(self.g.CheckError) as raised:
                self.g.measure(self.data, "v1")
            self.assertNotIn("fake-secret", str(raised.exception))
        self.assertEqual(self.get.call_count, 7)

    def test_lost_submission_and_lost_result_differ(self):
        for first, word in ((TimeoutError(), "unknown"), (self.response(202, b"bad"), "Accepted"),
                            (self.response(202, b" " * self.g.MAX_RESPONSE + b"{}"), "Accepted")):
            self.get.side_effect = [first]
            with self.assertRaisesRegex(self.g.CheckError, word):
                self.g.measure(self.data, "v1")
        for second in (TimeoutError(), self.response(500, {}), self.response(404, {}),
                       self.response(200, {**self.report, "target": "elsewhere.invalid"}),
                       self.response(200, {**self.report, "status": "unexpected"})):
            self.get.side_effect = [self.response(202, self.receipt), second]
            with self.assertRaisesRegex(self.g.CheckError, "Accepted"):
                self.g.measure(self.data, "v1")
        self.get.side_effect = [self.response(202, {"id": "../elsewhere", "probesCount": 1})]
        with self.assertRaises(self.g.CheckError):
            self.g.measure(self.data, "v1")

    def test_missing_country_and_ipv6_http_error_are_not_drops(self):
        self.data["measurementOptions"]["ipVersion"] = 6
        self.ok.update(resolvedAddress="2606:4700:4700::1111", statusCode=403, tls=None)
        self.report["results"].pop(0)
        self.report["probesCount"] = 1
        self.g.display(self.data, self.report)
        self.assertIn("US  Not measured", self.out.getvalue())
        self.assertIn("HTTP 403", self.out.getvalue())
        self.assertIn("TLS trust unconfirmed", self.out.getvalue())

    def test_both_respond_and_missing_baseline(self):
        self.report["results"][0]["result"] = dict(self.ok, statusCode=403)
        self.report["results"][0]["probe"]["asn"] = 64496
        self.g.display(self.data, self.report)
        self.assertIn("Both locations received responses", self.out.getvalue())
        self.assertIn("AS64496", self.out.getvalue())
        self.report["results"][1]["result"] = self.failed
        self.g.display(self.data, self.report)
        self.assertIn("Baseline not confirmed", self.out.getvalue())

    def test_invalid_or_duplicate_result(self):
        self.report["results"][0]["probe"]["country"] = "JP"
        with self.assertRaises(self.g.CheckError):
            self.g.display(self.data, self.report)
        self.report["results"][0]["probe"]["country"] = "US"
        self.ok["resolvedAddress"] = "2606:4700:4700::1111%fake-secret"
        self.g.display(self.data, self.report)
        self.assertIn("Inconclusive", self.out.getvalue())
        self.assertNotIn("fake-secret", self.out.getvalue())

    def test_mismatched_measurement_options(self):
        for change in ({"port": 80}, {"protocol": "HTTP"}, {"ipVersion": 6},
                       {"request": {"method": "GET", "path": self.g.PATH}},
                       {"request": {"path": "/"}}, {"request": None}):
            options = {**self.report["measurementOptions"], **change}
            self.get.side_effect = [self.response(202, self.receipt),
                                    self.response(200, {**self.report, "measurementOptions": options})]
            with self.subTest(change=change), self.assertRaises(self.g.CheckError):
                self.g.measure(self.data, "v1")

    def test_optional_counter_timeout(self):
        import subprocess
        with patch.object(os, "geteuid", return_value=0):
            self.assertIsNone(self.g.sample(Mock(side_effect=subprocess.TimeoutExpired("nft", 1))))

    def test_counter_continuity_and_audit(self):
        policy = {"config_version": 5, "ports": {"tcp": [443]}, "rules": []}
        state = {"pending": {"snapshot": {"generation": "v2", "audit": True, "policy": policy}}}
        objects = [{"table": {"handle": 10}}] + [
            {"rule": {"comment": name + ":tcp/443", "expr": [{"counter": {"packets": value}}]}}
            for name, value in (("received", 20), ("blocked", 5))]
        from contextlib import nullcontext
        with patch.dict(self.app, shared_state_lock=lambda *a, **k: nullcontext(),
                        load_state=lambda d: state, owned_table=lambda **kw: objects):
            before = self.app["globalping_sample"]()
            self.g.show_change(before, (before[0], 24, 8))
            self.assertIn("would drop +3", self.out.getvalue())
            self.assertIn("provisional", self.out.getvalue())
            objects[0]["table"]["handle"] = 11
            self.g.show_change(before, self.app["globalping_sample"]())
            self.g.show_change(before, (before[0], 24, 2))
            self.g.show_change(None, before)
            self.assertEqual(self.out.getvalue().count("unavailable"), 3)
            objects.pop()
            self.assertIsNone(self.app["globalping_sample"]())
