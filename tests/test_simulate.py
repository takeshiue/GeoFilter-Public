"""Offline CLI, ordered matches and generation boundaries."""
from contextlib import redirect_stderr, redirect_stdout
import gzip
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch

CLI = Path(__file__).resolve().parents[1] / "tools/geoip-web.py"
ADMIN = '{from="192.0.2.10",protocol=tcp,ports=[22],action=bypass}'
ASN = '{from="asn:10010",protocol=tcp,ports=[22],action=block}'
WEB = '{from=ALL,protocol=tcp,ports=[443],action=bypass}'


@unittest.skipUnless(os.name == "posix", "Linux CLI")
class Simulation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = runpy.run_path(str(CLI))["main"].__globals__

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.cfg = self.root / "config.toml"
        self.cache = self.root / "data-cache.json"
        self.db = self.root / "asn.gz"
        self.store = self.root / "objects"
        self.store.mkdir()
        data = self.app["geofilter_data"]
        self.enterContext(patch.object(data, "MIN_ROWS", 2))
        self.enterContext(patch.object(data, "download", side_effect=AssertionError("network")))
        self.enterContext(patch.dict(self.app, owned_table=lambda: []))
        self.config(ADMIN, ASN, WEB)

    def config(self, *rows, version=5):
        self.cfg.write_text(f'config_version={version}\nrules=[{",".join(rows)}]\n'
                            f'[asn]\ndata_file="{self.db}"\n[geoip]\ndata_file="{self.root}/country.gz"\n')

    def dataset(self, last=255):
        raw = gzip.compress(f"192.0.2.0,192.0.2.{last},10010,A\n2001:db8::,2001:db8::f,65535,B\n".encode())
        digest = hashlib.sha256(raw).hexdigest()
        self.db.write_bytes(raw)
        (self.store / digest).write_bytes(raw)
        records = {"asn": {"path": str(self.db), "sha256": digest}}
        self.cache.write_text(json.dumps(records))
        return records

    def save(self, audit=False, pending=False, last=255):
        snapshot = dict(policy=self.app["read_config"](self.cfg), audit=audit,
                        release=dict(month="2026-12", matches={}, datasets=self.dataset(last)))
        self.app["history"].prepare(self.root, snapshot, "v0.7.0")
        state = dict(active=None if pending else snapshot, previous=None,
                     pending=dict(snapshot=snapshot) if pending else None)
        (self.root / "state.json").write_text(json.dumps(state))
        return snapshot

    def query(self, *args, code=0, lang="C", operation="--simulate"):
        command = [str(CLI), "--state-dir", str(self.root)]
        if not any(s.startswith("--generation") for s in args):
            command.extend(["--config", str(self.cfg)])
        command.extend([operation, *args])
        output = StringIO()
        with patch.object(sys, "argv", command), patch.dict(os.environ, LC_ALL=lang), \
                redirect_stdout(output), redirect_stderr(output):
            try:
                self.app["main"]()
            except SystemExit as e:
                self.assertEqual(e.code, code, output.getvalue())
            else:
                self.assertEqual(code, 0, output.getvalue())
        return output.getvalue()

    def test_forms_and_limits(self):
        policy = self.app["ordered_policy"]
        for new, old in [("asn:10010", "AS10010"), ("not:JP", "!JP"),
                         ("all_of:JP,asn:10010", {"all_of": ["JP", "AS10010"]}),
                         ("any_of:JP,US", {"any_of": ["JP", "US"]}),
                         ("all_of:not:JP,not:US", {"all_of": ["!JP", "!US"]})]:
            self.config(ASN.replace("asn:10010", new))
            self.assertEqual(self.app["read_config"](self.cfg)["rules"][0]["from"],
                             policy.parse_source(old, {}, False))
        self.config(ASN, version=4)
        with self.assertRaises(ValueError):
            self.app["read_config"](self.cfg)
        self.config(ASN.replace("asn:10010", "AS10010"), version=4)
        self.dataset()
        self.assertIn("block", self.query("--from=asn:10010", "--port=22"))
        self.assertIn("Empty source set", self.query("--from=asn:4294967295"))

    def test_invalid(self):
        for source in ["", "asn:0", "asn:01", "asn:4294967296", "not:ALL", "not:asn:1", "JP,US",
                       "any_of:", "all_of:US,", "any_of:all_of:JP,US", "or:JP,US", "cdn:unknown",
                       "{any_of=[JP,US]} # ignored", "fe80::1%eth0"]:
            self.query("--from=" + source, code=2)
        self.assertIn("192.0.2.0/24", self.query("--from=192.0.2.1/24", code=2))
        for args in [[], ["--from=JP", "--from=US"], ["--from=JP", "--port=65536"],
                     ["--from=JP", "--protocol=all"], ["--from=JP", "--apply"],
                     ["--from=JP", "--generation=bad"], ["--from=JP", "--config=x", "--generation=" + "a"*20]]:
            self.query(*args, code=2)
        for source in ("cdn:fastly", "tor"):
            self.assertIn("Cannot evaluate", self.query("--from=" + source, code=1))

    def test_example_and_no_side_effects(self):
        def files():
            return {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.root.rglob("*") if p.is_file()}
        self.dataset()
        before = files()
        for ip, proto, port, result in [("10", "tcp", 22, "bypass  #1"),
                                        ("20", "tcp", 22, "block  #2"),
                                        ("20", "tcp", 443, "bypass  #3"),
                                        ("20", "udp", 443, "pass  no matching rule")]:
            text = self.query("--from=192.0.2." + ip, "--protocol=" + proto, "--port=" + str(port))
            self.assertIn(result, text)
        text = self.query("--from=AS10010", "--port=22")
        for value in ("TCP 22", "Mixed", "[1]", "[255]", "IPv6  Empty source set"):
            self.assertIn(value, text)
        self.assertEqual(before, files())
        self.config(ASN, ADMIN)
        self.assertIn("[256]", self.query("--from=asn:10010", "--port=22"))
        self.config(ADMIN.replace("bypass", "block"), ASN.replace("block", "bypass"))
        self.assertIn("block  #1", self.query("--from=192.0.2.10", "--port=22"))
        self.assertIn("bypass  #2", self.query("--from=192.0.2.20", "--port=22"))

    def test_active_pin_and_partial_failure(self):
        snap = self.save(audit=True)
        original = snap["release"]["datasets"]["asn"]["sha256"]
        new = self.dataset(127)["asn"]["sha256"]
        self.config(ASN)
        text = self.query("--from=asn:10010", "--port=22")
        self.assertIn("would block", text)
        self.assertEqual(text.count(original), 2)
        self.assertNotIn(new, text)
        self.assertIn("block  #1", text)
        (self.store / original).write_bytes(b"corrupt")
        text = self.query("--from=asn:10010", "--port=22", code=1)
        self.assertEqual(text.count("Cannot evaluate"), 2)
        self.assertNotIn(new, text)
        self.config(WEB)
        text = self.query("--from=192.0.2.20", code=1)
        self.assertIn("bypass  #1", text)

    def test_replay_unreferenced_asn_and_generations(self):
        earlier = self.save()["generation"]
        latest = self.save(last=127)["generation"]
        self.cfg.unlink()
        for generation, size in [(earlier, 256), (latest, 128)]:
            text = self.query("--from=asn:10010", "--port=22", "--generation=" + generation)
            self.assertIn(f"TCP 22  {size} ", text)
            self.assertNotIn("Candidate", text)
        text = self.query("--from=asn:65535", "--port=22", "--generation=" + earlier)
        self.assertIn("2001:db8::-2001:db8::f", text)
        self.assertIn("IPv4  Empty source set", text)
        self.query("--from=ALL", "--generation=" + "0"*20, code=1)

    def test_broken_candidate_leaves_active_decision(self):
        self.save()
        self.cfg.write_text("config_version=5\nrules=" + "[" * 2000 + "]" * 2000)
        text = self.query("--from=192.0.2.10", "--port=22", code=1)
        self.assertIn("bypass  #1", text)
        self.assertIn("Cannot evaluate", text)

    def test_unreachable_rule_needs_no_data(self):
        self.config(WEB, ASN.replace("22", "443"))
        for options in ([], ["--protocol=tcp"], ["--port=443"]):
            self.assertIn("bypass  #1", self.query("--from=::1", *options))
        self.config(WEB, ASN.replace("22", "443").replace("tcp", "ALL"))
        self.query("--from=::1", code=1)
        self.assertIn("bypass  #1", self.query("--from=::1", "--protocol=tcp"))

    def test_pending_stopped_and_port_union(self):
        self.save(pending=True)
        self.config(WEB.replace("443", "8443"))
        text = self.query("--from=192.0.2.20")
        self.assertIn("Provisional", text)
        for label in ("TCP 22 ", "TCP 443 ", "TCP 8443 ", "TCP other ports", "UDP other ports"):
            self.assertEqual(text.count(label), 2)
        self.save()
        self.config(ASN)
        self.cache.unlink()
        with patch.dict(self.app, owned_table=lambda: None):
            self.assertIn("currently stopped", self.query("--from=192.0.2.1"))

    def test_legacy_state_does_not_hide_candidate_or_require_unused_feeds(self):
        self.config(WEB, version=4)
        self.assertIn("pass (lo)", self.query("--from=::1", "--interface=lo"))
        old = dict(policy=dict(config_version=3), audit=False, release={})
        (self.root / "state.json").write_text(json.dumps(dict(active=old)))
        text = self.query("--from=192.0.2.1", "--port=443", code=1)
        self.assertIn("config_version 4 or 5", text)
        self.assertIn("bypass  #1", text)

    def test_country_set_algebra(self):
        self.config(WEB)
        path = self.root/"country.gz"
        raw = gzip.compress(b"192.0.2.0,192.0.2.255,JP\n2001:db8::,2001:db8::f,US\n")
        path.write_bytes(raw)
        self.cache.write_text(json.dumps({"country":dict(path=str(path),sha256=hashlib.sha256(raw).hexdigest())}))
        for source in ["any_of:JP,US", "{ any_of = [JP, US] }"]:
            text = self.query("--from=" + source, "--port=443")
            self.assertIn("IPv4  TCP 443  256", text)
            self.assertIn("IPv6  TCP 443  16", text)
        text = self.query("--from=all_of:not:JP,not:US", "--port=443")
        self.assertIn(str(2**32-256), text)
        self.assertIn(str(2**128-16), text)
        self.assertEqual(self.query("--from=all_of:JP,US").count("Empty source set"), 2)
        path.write_bytes(b"broken")
        self.query("--from=JP", code=1)

    def test_loopback_and_help(self):
        self.config(WEB.replace("bypass","block"))
        for ip in ("127.0.0.1","::1"):
            args = ("--from=" + ip, "--port=443")
            self.assertIn("pass (lo)", self.query(*args, "--interface=lo"))
            self.assertIn("block  #1", self.query(*args))
            text = self.query(ip, "--port=443", operation="--check-network")
            self.assertIn("non-lo", text)
            self.assertIn("block", text)
        for lang, phrase in (("C","Simulate"), ("ja_JP.UTF-8","新規受信")):
            self.assertIn(phrase, self.query("--help", lang=lang))
            self.assertIn("--simulate", self.query(lang=lang, operation="--help"))
