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
        self.ip = "93.184.216.34"
        self.probes = [{"location": {"country": country}} for country in ("US", "JP", "US")]
        self.quota = {"rateLimit": {"measurements": {"create": {
            "type": "ip", "limit": 250, "remaining": 222, "reset": 41}}}}
        self.data = self.g.payload(self.ip, 443, ["JP", "US"])
        self.receipt = {"id": "ex-1", "probesCount": 2}
        self.ok = {"status": "finished", "resolvedAddress": self.ip,
                   "stats": {"total": 1, "rcv": 1, "drop": 0, "loss": 0.0, "min": 9.25, "avg": 9.25, "max": 9.25},
                   "timings": [{"rtt": 9.25}]}
        self.failed = {"status": "failed", "failureSource": "target", "rawOutput": "fake-secret"}
        self.report = {**self.receipt, **self.data, "status": "finished",
                       "results": [{"probe": {"country": "US", "asn": 64496}, "result": self.failed},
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

    def test_target_and_port(self):
        for addr in ("127.0.0.1", "127.1", "fc00::1", "fec0::1", "10.0.0.1", "::ffff:127.0.0.1",
                     "224.0.0.1", "192.0.2.1", "2001:db8::1", "3fff::1", "100.64.0.3", "169.254.1.2",
                     "2606:4700:4700::1111%eth0", "192.0.2.1/32", "example.com:443", "a\x1b.example.com",
                     "localhost", "https://example.com", "who@example.com", "box.LOCAL", "example.com?key=x"):
            with self.subTest(addr=addr), self.assertRaises(self.g.CheckError):
                self.g.target(addr)
        for value, expected in (("Example.COM", "example.com"), (self.ip, self.ip),
                                ("2606:4700:4700:0::1111", "2606:4700:4700::1111")):
            with patch("builtins.input", side_effect=["  "+value+" ", ""]):
                self.assertEqual(self.g.plan(), (expected, 443))
        with patch("builtins.input", side_effect=["box.local", self.ip, "0", "-1", "65536", "22,80", "65535"]):
            self.assertEqual(self.g.plan(), (self.ip, 65535))
        self.dns.assert_not_called()
        self.http.assert_not_called()

    def test_help_detail_and_cancel_before_lookup(self):
        with patch.object(self.g, "external", return_value=0) as external:
            for first in ("", EOFError, KeyboardInterrupt):
                with patch("builtins.input", side_effect=[first]):
                    self.assertEqual(self.g.run("v1", Mock()), 2)
            external.assert_not_called()
            with patch.object(sys, "argv", sys.argv + ["--detail"]), patch("builtins.input", side_effect=[self.ip, "22"]):
                self.assertEqual(self.g.run("v1", None), 0)
            external.assert_called_once_with(self.ip, 22, True, "v1", None)
        self.http.assert_not_called()
        self.dns.assert_not_called()

    def test_resolve_one_pinned_address_and_reject_mixed_dns(self):
        ipv6 = "2606:4700:4700::1111"
        self.assertEqual(self.g.resolve(ipv6), [ipv6])
        self.dns.assert_not_called()
        self.dns.return_value = [(None, (ip,)) for ip in (ipv6, self.ip, self.ip)]
        self.assertEqual(self.g.resolve("example.com"), [self.ip, ipv6])
        for addr in ("127.0.0.1", "fc00::1", "::ffff:93.184.216.34", "224.0.0.1"):
            self.dns.return_value = [(None, (self.ip,)), (None, (addr,))]
            with self.subTest(addr=addr), self.assertRaises(self.g.CheckError):
                self.g.resolve("example.com")
        self.dns.side_effect = OSError("private")
        with self.assertRaisesRegex(self.g.CheckError, "DNS"):
            self.g.resolve("example.com")
        self.http.assert_not_called()

    def test_discover_and_bound_quota(self):
        responses = [self.response(200, d) for d in (self.probes, self.quota)]
        self.get.side_effect = responses
        self.assertEqual(self.g.coverage("v1"), (["JP", "US"], 250, 222, 41))
        calls = self.http.return_value.request.call_args_list
        self.assertEqual([c.args[:3] for c in calls], [("GET", "/v1/probes", None), ("GET", "/v1/limits", None)])
        self.assertNotIn(self.ip, str(calls))
        with patch("builtins.input") as consent, self.assertRaisesRegex(self.g.CheckError, "41 s"):
            self.g.confirm(self.ip, 443, ["JP", "US"], 250, 1, 41)
        consent.assert_not_called()

    def test_bad_metadata_never_posts(self):
        for probes, quota in (([], {}), ({"error": "private"}, {}), ([None], {}),
                              ([{"location": {"country": "JP\n"}}], {}),
                              (self.probes, {}), (self.probes, {"rateLimit": "error"})):
            with self.subTest(probes=probes), self.assertRaises(self.g.CheckError):
                self.get.side_effect = [self.response(200, d) for d in (probes, quota)]
                self.g.coverage("v1")
        for key, bad in (("type", "user"), ("limit", 0), ("reset", -1), ("remaining", True), ("remaining", 251)):
            with patch.dict(self.quota["rateLimit"]["measurements"]["create"], {key: bad}):
                self.get.side_effect = [self.response(200, d) for d in (self.probes, self.quota)]
                with self.assertRaises(self.g.CheckError):
                    self.g.coverage("v1")
        self.assertTrue(all(c.args[0] == "GET" for c in self.http.return_value.request.call_args_list))

    def test_consent_in_both_languages(self):
        for locale, words in (("C", ["PUBLIC", "permission", "250", "IP", "Ctrl+C"]),
                              ("ja_JP.UTF-8", ["公開", "権限", "無料枠", "接続元 IP", "Ctrl+C"])):
            with patch.dict(os.environ, LC_ALL=locale):
                self.out.truncate(0)
                self.out.seek(0)
                def check_notice(prompt):
                    for word in words + ["privacy-policy"]:
                        self.assertIn(word, self.out.getvalue())
                    return self.ip if "443" not in prompt else ""
                with patch("builtins.input", side_effect=check_notice):
                    self.g.plan()
                for answer in ("y", "Y", "yes", " YeS ", "YES", "n", "NO", " No ", "", EOFError, KeyboardInterrupt):
                    with patch("builtins.input", side_effect=["?", answer]) as ask:
                        self.assertEqual(self.g.confirm(self.ip, 443, ["JP", "US"], 250, 222, 41),
                                         isinstance(answer, str) and answer.strip().lower() in ("y", "yes"))
                        self.assertIn("[y/N]", ask.call_args.args[0])
                        self.assertEqual(ask.call_count, 2)
                for phrase in (self.ip, "443", "220", "222"):
                    self.assertIn(phrase, self.out.getvalue())

    def test_worker_checks_permission_before_notifying_parent_or_posting(self):
        channel = Mock()
        channel.fileno.return_value = 4
        channel.recv.return_value = b"+"
        with (patch.object(self.g, "os") as worker_os, patch.object(self.g, "signal"),
              patch("builtins.open", side_effect=lambda *a, **kw: StringIO("CapEff:\t0\n"))):
            worker_os.getuid.return_value = worker_os.geteuid.return_value = 1000
            for answer in ("n", "", KeyboardInterrupt, EOFError, "y"):
                responses = [self.response(200, d) for d in (self.probes, self.quota)]
                self.get.side_effect = responses + [self.response(202, self.receipt), self.response(200, self.report)]
                self.http.return_value.request.reset_mock()
                with patch("builtins.input", side_effect=[answer]):
                    rc = self.g.child("example.com", 443, False, "v1", channel)
                calls = self.http.return_value.request.call_args_list
                if answer == "y":
                    self.assertEqual(rc, 0)
                    channel.sendall.assert_called_once_with(b"?")
                    self.assertEqual([c.args[0] for c in calls], ["GET", "GET", "POST", "GET"])
                    self.assertEqual(json.loads(calls[2].args[2]), self.data)
                else:
                    self.assertEqual(rc, 2)
                    self.assertEqual([c.args[0] for c in calls], ["GET", "GET"])
                    channel.sendall.assert_not_called()

    def test_worker_never_resolves_or_submits_with_residual_privileges(self):
        channel = Mock()
        channel.fileno.return_value = 4
        with (patch.object(self.g, "os") as worker_os, patch.object(self.g, "signal"),
              patch("builtins.open", return_value=StringIO("CapEff:\t1\n"))):
            worker_os.getuid.return_value = worker_os.geteuid.return_value = 1000
            self.assertEqual(self.g.child("example.com", 443, False, "v1", channel), 1)
        self.dns.assert_not_called()
        self.http.assert_not_called()

    def test_fixed_request_polling_and_result_privacy(self):
        self.get.side_effect = [
            self.response(202, self.receipt, Location="https://elsewhere.invalid/"),
            self.response(200, {**self.report, "status": "in-progress"}, ETag='"v1"'),
            self.response(304, {}), self.response(200, self.report)]
        with patch.object(self.g.time, "sleep") as wait:
            self.g.rows_for(self.data, self.g.measure(self.data, "v1"), False)
        self.assertEqual(wait.call_count, 2)
        self.assertGreaterEqual(wait.call_args.args[0], 0.5)
        calls = self.http.return_value.request.call_args_list
        self.assertEqual([c.args[0] for c in calls], ["POST", "GET", "GET", "GET"])
        self.assertEqual(calls[0].args[1], "/v1/measurements")
        self.assertEqual(json.loads(calls[0].args[2]), {
            "type": "ping", "target": self.ip, "timeout": 10,
            "locations": [{"country": "JP", "limit": 1}, {"country": "US", "limit": 1}],
            "measurementOptions": {"port": 443, "protocol": "TCP", "packets": 1}})
        self.assertEqual(calls[2].args[3]["If-None-Match"], '"v1"')
        self.assertTrue(all(c.args[0] == "api.globalping.io" for c in self.http.call_args_list))
        self.assertIn("ex-1", self.out.getvalue())
        self.assertNotIn("fake-secret", self.out.getvalue())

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

    def test_interpretation_and_result_privacy(self):
        lost = dict(self.ok, stats={"total": 1, "rcv": 0, "drop": 1, "loss": 100.0,
                                    "min": None, "avg": None, "max": None}, timings=[])
        self.assertEqual(self.g.outcome(lost, self.ip), "No TCP connection")
        self.assertIn("Connected", self.g.outcome(self.ok, self.ip))
        self.assertIn("offline", self.g.outcome({"status": "offline"}, self.ip))
        for bad in ({"resolvedAddress": "127.0.0.1"}, {"resolvedAddress": "1.1.1.1"},
                    {"resolvedAddress": self.ip+"%secret"}, {"stats": {**self.ok["stats"], "loss": False}},
                    {"stats": {**self.ok["stats"], "max": 1}},
                    {"timings": []}, {"timings": [{"rtt": -1}]}, {"timings": [{"rtt": float("nan")}]}):
            self.assertEqual(self.g.outcome(dict(self.ok, **bad), self.ip), "Inconclusive")
        rows = self.g.rows_for(self.data, self.report, False)
        self.g.display(self.ip, 443, ["JP", "US", "SG"], rows, False)
        text = self.out.getvalue()
        for label in ("JP  Japan", "Connected", "9.25 ms", "US  United States", "Measurement failed",
                      "Not measured", "TCP 443", self.ip):
            self.assertIn(label, text)
        self.assertNotIn("AS64496", text)
        self.assertNotIn("fake-secret", text)
        with patch.dict(os.environ, LC_ALL="ja_JP.UTF-8"):
            rows = self.g.rows_for(self.data, self.report, True)
            self.g.display(self.ip, 443, ["JP", "US"], rows, True)
            self.assertIn("測定元ネットワーク: AS64496", self.out.getvalue())
            self.assertIn("JP  日本", self.out.getvalue())

    def test_country_table(self):
        self.assertEqual(len(self.g.COUNTRIES), 250)
        for country, names in self.g.COUNTRIES.items():
            self.assertRegex(country, "^[A-Z]{2}$")
            self.assertTrue(len(names) == 2 and all(name.isprintable() for name in names))

    def test_invalid_or_duplicate_result(self):
        for bad in ("JP", "CA", "fake-secret", []):
            self.report["results"][0]["probe"]["country"] = bad
            with self.assertRaises(self.g.CheckError):
                self.g.rows_for(self.data, self.report, False)
        self.report["results"].clear()
        with self.assertRaises(self.g.CheckError):
            self.g.rows_for(self.data, self.report, False)

    def test_ipv6_and_api_defaults(self):
        addr = "2606:4700:4700::1111"
        data = self.g.payload(addr, 80, ["JP", "US"])
        self.assertNotIn("ipVersion", data["measurementOptions"])
        report = {**data, "measurementOptions": {"protocol": "TCP", "packets": 1}}
        self.assertTrue(self.g.matches(report, data))
        self.assertIn("Connected", self.g.outcome(dict(self.ok, resolvedAddress=addr), addr))
        self.assertFalse(self.g.matches({**report, "type": "http"}, data))

    def test_mismatched_measurement_options(self):
        for change in ({"port": 80}, {"protocol": "ICMP"}, {"ipVersion": 6}, {"packets": True}, {"packets": 3}):
            options = {**self.report["measurementOptions"], **change}
            self.get.side_effect = [self.response(202, self.receipt),
                                    self.response(200, {**self.report, "measurementOptions": options})]
            with self.subTest(change=change), self.assertRaisesRegex(self.g.CheckError, "Accepted"):
                self.g.measure(self.data, "v1")

    def test_batch_boundaries_and_unreported_countries(self):
        countries = list(self.g.COUNTRIES)[:101]
        def measure(data, version):
            country = data["locations"][0]["country"]
            return {"probesCount": 1, "results": [{"probe": {"country": country}, "result": self.ok}]}
        with patch.object(self.g, "measure", side_effect=measure) as send:
            self.assertEqual(self.g.worldwide("v1", self.ip, 8080, countries, False), 0)
        batches = [call.args[0] for call in send.call_args_list]
        self.assertEqual([len(d["locations"]) for d in batches], [50, 50, 1])
        self.assertEqual([l["country"] for d in batches for l in d["locations"]], countries)
        self.assertTrue(all(d["measurementOptions"]["port"] == 8080 for d in batches))
        self.assertEqual(self.out.getvalue().count("Not measured"), 98)

    def test_stop_on_429_and_keep_previous_results(self):
        countries = ["JP", "US"] + [k for k in self.g.COUNTRIES if k not in ("JP", "US")][:99]
        self.get.side_effect = [self.response(202, self.receipt), self.response(200, self.report),
                                self.response(429, {}, **{"X-RateLimit-Reset": "120"})]
        self.assertEqual(self.g.worldwide("v1", self.ip, 443, countries, False), 1)
        self.assertEqual(self.get.call_count, 3)
        for value in ("Connected", "120 s", "429", "Not measured", "Result unavailable"):
            self.assertIn(value, self.out.getvalue())

    def test_no_eligible_probes_does_not_skip_other_countries(self):
        countries = [k for k in self.g.COUNTRIES if k not in ("JP", "US")][:50] + ["JP", "US"]
        self.get.side_effect = [self.response(422, {"error": {"type": "no_probes_found"}}),
                                self.response(202, self.receipt), self.response(200, self.report)]
        self.assertEqual(self.g.worldwide("v1", self.ip, 443, countries, False), 0)
        self.assertEqual(self.out.getvalue().count("No eligible probes"), 50)
        self.assertIn("Connected", self.out.getvalue())
        self.assertEqual(self.get.call_count, 3)

    def test_batch_with_missing_receipt_is_not_retried(self):
        countries = list(self.g.COUNTRIES)[:51]
        self.get.side_effect = TimeoutError()
        self.assertEqual(self.g.worldwide("v1", self.ip, 443, countries, False), 1)
        self.assertEqual(self.out.getvalue().count("Result unavailable"), 50)
        self.assertEqual(self.out.getvalue().count("Not measured"), 1)
        self.assertEqual(self.get.call_count, 1)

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
