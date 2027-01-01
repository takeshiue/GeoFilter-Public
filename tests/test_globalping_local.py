"""Check local Globalping samples with an in-memory nftables dump."""
from contextlib import nullcontext
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import patch


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux CLI")
class LocalSamples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cli = Path(__file__).resolve().parents[1] / "tools/geoip-web.py"
        cls.app = runpy.run_path(str(cli))["main"].__globals__

    def setUp(self):
        self.ports = {"tcp": [443, 8443, "ALL"], "udp": [8443]}
        self.active = {"generation": "v1", "audit": False,
                       "policy": {"config_version": 5, "ports": self.ports, "rules": []}}
        self.objects = [{"table": {"handle": 10}}]
        for key, count in (("tcp/443", 10), ("tcp/ALL", 90), ("udp/8443", 45), ("tcp/8443", 20)):
            for kind, packets in (("received", count), ("blocked", count // 2)):
                self.objects.append({"rule": {"comment": f"{kind}:{key}",
                                               "expr": [{"counter": {"packets": packets}}]}})
        self.enterContext(patch.dict(self.app, shared_state_lock=lambda *a, **kw: nullcontext(),
                                     load_state=lambda folder: {"active": self.active},
                                     owned_table=lambda **kw: self.objects))
        boot = self.enterContext(patch.object(self.app["geofilter_traffic"], "BOOT_ID"))
        boot.read_text.return_value = "boot"
        self.sample = self.app["globalping_sample"]

    def test_only_same_tcp_port_and_generation_are_comparable(self):
        default = self.sample()
        alternate = self.sample(8443)
        self.assertEqual(default, self.sample(443))
        self.assertEqual(default[1:], (10, 5))
        self.assertEqual(alternate[1:], (20, 10))
        self.assertNotEqual(default[0], alternate[0])
        self.active["generation"] = "v2"
        self.assertNotEqual(alternate[0], self.sample(8443)[0])

    def test_no_substitution_for_missing_tcp_counter(self):
        self.objects.pop()  # Only the blocked counter for TCP 8443 is missing.
        self.assertIsNone(self.sample(8443))
        self.assertIsNotNone(self.sample(443))
        self.ports["tcp"] = ["ALL"]
        for port in (443, 8443, "ALL", 0, 65536, True):
            with self.subTest(port=port):
                self.assertIsNone(self.sample(port))
