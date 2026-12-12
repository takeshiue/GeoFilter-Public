"""Exercise the administrative entry points against an offline policy snapshot."""

from contextlib import redirect_stdout
from io import StringIO
import ipaddress
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch


@unittest.skipUnless(os.name == "posix", "GeoFilter uses Linux fcntl")
class PolicyDisplayTest(unittest.TestCase):
    def setUp(self):
        self.app = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/geoip-web.py"))["main"].__globals__
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.config = Path(temp.name) / "config.toml"
        self.config.write_text('''config_version = 4
rules = [
    { protocol = "tcp", ports = [443], from = {any_of=[JP, US]}, action=bypass },
    { protocol = "ALL", ports = "ALL", from = "!JP", action=block },
]
''', encoding="utf-8")
        us = int(ipaddress.ip_address("192.0.2.1"))
        self.snapshot = dict(policy=self.app["read_config"](self.config), audit=False, generation="test",
                             release=dict(month="test", datasets={},
                                          matches={"JP": {"4": [], "6": []},
                                                     "US": {"4": [[us, us]], "6": []}}))

    def execute(self, *arguments, **overrides):
        state = dict(active=self.snapshot, pending=None, update=None)
        output = StringIO()
        argv = ["geofilter", "--state-dir", str(self.config.parent), "--config", str(self.config), *arguments]
        overrides.setdefault("owned_table", lambda: [])
        with patch.object(sys, "argv", argv), patch.dict(self.app, load_state=lambda _: state, **overrides):
            with redirect_stdout(output):
                self.app["main"]()
        return output.getvalue()

    def test_ip_without_port_and_effective_rule_for_udp(self):
        result = self.execute("--check-network", "192.0.2.1")
        self.assertRegex(result, r"tcp/443: bypass .*#1 .*matched US")
        self.assertRegex(result, r"tcp/other ports: block .*#2")
        self.assertRegex(result, r"udp/other ports: block .*#2")
        self.assertNotIn("Candidate:", result)
        udp = self.execute("--check-network", "192.0.2.1", "--protocol", "udp", "--port", "443")
        self.assertRegex(udp, r"Active policy: block .*#2")
        self.assertNotIn("tcp/", udp)

    def test_status_counters_explain_enforcement_and_audit(self):
        rule = {"rule": {"chain": self.app["DENY_CHAIN"], "comment": "blocked:tcp/443",
                         "expr": [{"counter": {"packets": 2, "bytes": 120}}]}}
        for audit, label in ((False, "blocked"), (True, "would block")):
            self.snapshot["audit"] = audit
            result = self.execute("--status", owned_table=lambda: [rule], diagnose_priority=lambda: None)
            self.assertLess(result.index("#1 from"), result.index("#2 from"))
            self.assertIn(f"tcp/443: received=None; {label}=2 packets", result)
            self.assertIn(f"udp/ALL: received=None; {label}=None packets", result)

    def test_status_separates_rules_counters_and_fetch_details(self):
        self.snapshot["release"]["datasets"] = {
            "country": dict(fetched_at="today", counts={"4": 4, "6": 0}, last_result="cached")}
        folder = self.config.parent
        attempt = dict(last_attempt="today", last_result="downloaded", fetched_at="today", added=["192.0.2.0/24"])
        (folder / "feed-attempts.json").write_text(json.dumps({
            "ai:openai-search": attempt, "country": dict(attempt, last_result="fallback: unavailable")}))
        candidate = dict(status="held", reason="wide range", sha256="abcd", approved=False,
                         added=["198.51.100.0/24"], removed=[], largest_added={})
        (folder / "feed-candidates.json").write_text(json.dumps({"ai:openai-search": candidate}))
        with patch.dict(os.environ, LC_ALL="C"):
            summary = self.execute("--status", diagnose_priority=lambda: None)
            full = self.execute("--status", "--detail", diagnose_priority=lambda: None)
        for text in (summary, full):
            self.assertIn("\n\n[Rules in evaluation order]\n#1", text)
            self.assertIn("\n\n[Port counters]\ntcp/443", text)
            self.assertIn("\n\n[Filter data]\ncountry", text)
            self.assertIn("fallback: unavailable", text)
            self.assertIn("held wide range", text)
        for field in ("192.0.2.0/24", "198.51.100.0/24", "records=", "last attempt {"):
            self.assertNotIn(field, summary)
            self.assertIn(field, full)
