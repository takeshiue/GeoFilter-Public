"""Check the shared implementation with representative offline release data."""

import copy
import gzip
import ipaddress
import json
import os
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.name == "posix", "GeoFilter uses Linux fcntl")
class GeoFilterTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = runpy.run_path(str(ROOT / "tools/geoip-web.py"))["read_config"].__globals__
        cls.example = ROOT / "tools/geofilter.example.toml"

    def policy(self, suffix="", version=1):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.toml"
            path.write_text(f"config_version = {version}\n" + suffix, encoding="utf-8")
            return self.app["read_config"](path)

    def release(self, month, policy=None):
        archive = ROOT / f"benchmarks/2026-11-28/inputs/dbip-country-lite-{month}.csv.gz"
        return self.app["parse_release"](archive.read_bytes(), month, policy or self.policy())

    def test_candidate_snapshot_and_mixed_network(self):
        policy = self.policy()
        policy["ports"]["udp"] = [443]
        policy["exceptions"]["4"] = [(int(ipaddress.ip_address("192.0.2.7")),) * 2]
        snapshot = dict(policy=policy, release=self.release("2026-11"), audit=False)
        snapshot = json.loads(json.dumps(snapshot))
        explain = self.app["network_result"]
        self.assertIn("mixed (allow / block) (exception", explain(
            snapshot, ipaddress.ip_network("192.0.2.0/24"), "udp", 443,
        ))
        self.assertIn("block", explain(snapshot, ipaddress.ip_network("8.8.8.8"), "udp", 443))
        self.assertIn("out of scope", explain(snapshot, ipaddress.ip_network("8.8.8.8"), "udp", 80))
        self.assertIn("allow (JP)", explain(snapshot, ipaddress.ip_network("2001:200::a"), "tcp", 443))

    def test_optional_quotes_in_rule_values(self):
        bare = 'block=[{protocol=tcp, ports=ALL, from=!(JP, US)}]'
        quoted = 'block=[{protocol="tcp", ports="ALL", from="!(JP, US)"}]'
        self.assertEqual(self.policy(bare, version=3), self.policy(quoted, version=3))
        settings = self.app["load_settings"](
            'rules=[{providers=[cloudflare, "fastly"], action=bypass}]\n'
            'note="protocol=tcp # literal"'
        )
        self.assertEqual(settings["rules"], [{"providers": ["cloudflare", "fastly"], "action": "bypass"}])
        self.assertEqual(settings["note"], "protocol=tcp # literal")
        with self.assertRaises(ValueError):
            self.policy(bare.replace("tcp", "tpc"), version=3)

    def test_asn_delta_uses_address_ownership(self):
        def archive(v4):
            return gzip.compress((v4 + "2001:db8::,2001:db8::1,64500,IPv6\n").encode())
        old = archive("192.0.2.1,192.0.2.4,64496,Old\n")
        split = archive("192.0.2.1,192.0.2.2,64496,New\n192.0.2.3,192.0.2.4,64496,New\n")
        changed = archive("192.0.2.2,192.0.2.3,64496,New\n192.0.2.4,192.0.2.5,64497,Other\n")
        delta = self.app["asn_delta"]
        self.assertFalse(any(delta(old, split, 1)[4].values()))
        self.assertEqual(delta(old, changed, 1)[4], dict(added=1, removed=1, reassigned=1))
        with self.assertRaisesRegex(ValueError, "incomplete"):
            delta(None, split)

    def test_realistic_config_accepts_single_addresses_and_networks(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.toml"
            path.write_text('config_version=1\nexceptions=["192.0.2.7","2001:db8::/64"]\n')
            policy = self.app["read_config"](path)
            self.assertTrue(all(policy["exceptions"].values()))
            for entries in ('192.0.2.7, 2001:db8::/64', '"192.0.2.7", # management\n2001:db8::/64'):
                self.assertEqual(self.policy(f"exceptions=[{entries}]"), policy)
            with self.assertRaises(ValueError):
                self.policy("exceptions=[999.0.2.7]")
            path.write_text('config_version=1\nexceptions=["::/0"]\n')
            with self.assertRaisesRegex(ValueError, "cannot allow all sources"):
                self.app["read_config"](path)

    def test_version_two_block_rules_and_legacy_defaults(self):
        with self.assertRaisesRegex(ValueError, "select allowed Web countries|SELECT_COUNTRY"):
            self.app["read_config"](self.example)
        with tempfile.TemporaryDirectory() as folder:
            selected = Path(folder) / "config.toml"
            selected.write_text(self.example.read_text().replace("!SELECT_COUNTRY", "!JP"))
            policy = self.app["read_config"](selected)
            self.assertEqual(policy["config_version"], 5)
            self.assertIn({"any_of": ["!JP"]}, [row["from"] for row in policy["rules"]])
        policy = self.policy('block = [{protocol="tcp", ports=[80,443], from="!JP"}]', version=2)
        self.assertEqual(policy["ports"], {"tcp": [80, 443], "udp": []})
        self.assertEqual(self.app["block_condition"](policy, "tcp", 443), ("except", ("JP",)))
        self.assertEqual(self.policy()["ports"], policy["ports"])
        self.assertEqual(self.policy("block = []\n", version=2)["ports"], {"tcp": [], "udp": []})
        for version, fragment, message in (
            (6, "", "unsupported config_version"),
            (2, "", "requires block"),
            (1, "block = []", "require config_version 2"),
            (2, 'block = []\ntcp_ports = [80]', "cannot be combined"),
            (2, 'block = [{ protocol = "tcp", ports = [80, 80], from = "CN" }]', "duplicate tcp/80"),
            (2, 'block = [{ protocol = "tcp", ports = [80], from = "!ALL" }]', "from must be"),
        ):
            with self.subTest(version=version, fragment=fragment):
                with self.assertRaisesRegex(ValueError, message):
                    self.policy(fragment, version=version)

    def test_distinct_ports_explain_negation_country_all_and_exceptions(self):
        policy = self.policy("""
block = [
    { protocol = "tcp", ports = [80], from = "CN" },
    { protocol = "tcp", ports = [443], from = "!(JP, US)" },
    { protocol = "udp", ports = [443], from = "ALL" },
]
exceptions = ["192.0.2.7"]
""", version=2)
        snapshot = dict(policy=policy, release=self.release("2026-11", policy), audit=False)
        explain = self.app["network_result"]
        for protocol, port, ip, decision in (
            ("tcp", 80, "1.0.1.1", "block (CN)"),
            ("tcp", 80, "192.0.2.9", "allow (outside blocked countries)"),
            ("tcp", 443, "192.0.2.9", "block (outside allowed countries)"),
            ("tcp", 443, "8.8.8.8", "allow (US)"),
            ("udp", 443, "192.0.2.9", "block (all sources)"),
            ("udp", 443, "192.0.2.7", "allow (exception)"),
            ("udp", 443, "fd42::1", "allow (local network)"),
            ("tcp", 25, "1.0.1.1", "out of scope (port)"),
        ):
            with self.subTest(protocol=protocol, port=port, ip=ip):
                self.assertIn(decision, explain(snapshot, ipaddress.ip_network(ip), protocol, port))

    def test_all_condition_runs_without_a_country_download(self):
        policy = self.policy('block = [{ protocol = "tcp", ports = [22], from = "ALL" }]\n', version=2)
        with self.assertRaisesRegex(ValueError, "requires a policy with country rules"):
            self.app["get_release"](SimpleNamespace(month="2026-11", archive=Path("unused.csv.gz")), policy)
        with patch.dict(self.app, fetch_archive=Mock(side_effect=AssertionError("unexpected download"))):
            release = self.app["get_release"](SimpleNamespace(month="2026-11", archive=None), policy)
        self.assertFalse(release["countries"])
        self.assertIn("block (all sources)", self.app["network_result"](
            dict(policy=policy, release=release, audit=False), ipaddress.ip_network("192.0.2.20"), "tcp", 22,
        ))

    def test_local_bypass_explains_real_rules_without_reinterpreting_saved_policy(self):
        policy = self.policy()
        snapshot = dict(policy=policy, release=self.release("2026-11"), audit=False)
        explain = self.app["network_result"]
        for address in ("10.1.2.3", "172.31.0.0/16", "192.168.1.1", "fd00::1", "169.254.1.1", "fe80::1"):
            with self.subTest(address=address):
                self.assertIn("allow (local network)", explain(
                    snapshot, ipaddress.ip_network(address), "tcp", 443,
                ))
        self.assertIn("mixed (allow / block) (local network", explain(
            snapshot, ipaddress.ip_network("192.168.0.0/15"), "tcp", 443,
        ))
        for address in ("127.0.0.0/8", "::1"):
            self.assertIn("allow on lo (loopback)", explain(
                snapshot, ipaddress.ip_network(address), "tcp", 443,
            ))
        for address in ("100.64.0.1", "192.0.2.1", "198.18.0.1", "2001:db8::1"):
            self.assertIn("block (outside allowed countries)", explain(
                snapshot, ipaddress.ip_network(address), "tcp", 443,
            ))
        rules = self.app["rules"]
        self.assertIn("192.168.0.0-192.168.255.255", rules(snapshot, replace=False))
        network = ipaddress.ip_network("192.168.1.1")
        del policy["allow_local_networks"]
        for saved_policy in (policy, dict(policy, allow_local_networks=False)):
            snapshot["policy"] = saved_policy
            self.assertNotIn("set exceptions4", rules(snapshot, replace=False))
            self.assertIn("block (outside allowed countries)", explain(snapshot, network, "tcp", 443))

    def test_bad_archive_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.app["parse_release"](gzip.compress(b"1.0.0.0,1.0.0.5,JP\n"), "2026-11", self.policy())

    def test_tor_match_can_block_an_allowed_country_except_for_trusted_sources(self):
        policy = self.policy()
        policy["tor"] = {"enabled": True, "block": True}
        source = ipaddress.ip_network("133.0.0.10")
        archive = ROOT / "benchmarks/2026-11-28/inputs/dbip-country-lite-2026-11.csv.gz"
        with patch.dict(self.app, download=lambda *_: b"133.0.0.10\n"):
            release = self.app["parse_release"](archive.read_bytes(), "2026-11", policy)
        snapshot = dict(policy=policy, release=release, audit=False)
        explain = self.app["network_result"]
        self.assertIn("block (Tor exit)", explain(snapshot, source, "tcp", 443))
        policy["exceptions"] = self.app["ranges"]([source])
        self.assertIn("allow (exception)", explain(snapshot, source, "tcp", 443))

    def test_mail_requires_a_real_delta_and_previous_baseline(self):
        policy = self.policy('\n[mail]\nfrom="src@example.invalid"\nto="dst@example.invalid"\n')
        old = dict(policy=policy, release=self.release("2026-10"), audit=False)
        new = dict(policy=policy, release=self.release("2026-11"), audit=False)
        same = copy.deepcopy(new)
        same["release"]["month"] = "2026-12"
        with patch("smtplib.SMTP") as smtp:
            self.app["notify"](None, new)
            self.app["notify"](new, same)
            smtp.assert_not_called()
            self.app["notify"](old, new)
            smtp.assert_called_once_with("127.0.0.1", 25, timeout=10)
            message = smtp.return_value.__enter__.return_value.send_message.call_args.args[0]
            self.assertIn("2026-10 -> 2026-11", message.get_content())
            self.assertIn("IPv6:", message.get_content())

    def test_interval_subtraction_handles_exclusion_across_ranges(self):
        self.assertEqual(self.app["subtract"]([(0, 9), (20, 29)], [(3, 24)]), [(0, 2), (25, 29)])

    def test_ssh_port_and_source_are_taken_from_the_connection(self):
        policy = self.policy()
        policy["ports"]["tcp"] = [2222]
        with patch.dict(os.environ, SSH_CONNECTION="192.0.2.7 51234 192.0.2.20 2222"):
            self.assertTrue(self.app["management_warning"](policy))
            policy["exceptions"]["4"] = self.app["ranges"]([ipaddress.ip_network("192.0.2.0/24")])["4"]
            self.assertFalse(self.app["management_warning"](policy))

    def test_late_disk_error_restores_previous_rules(self):
        old = dict(policy=self.policy(), release=self.release("2026-10"), audit=False)
        new = dict(old, release=self.release("2026-11"))
        state = dict(active=old, previous=None, pending=None, update=None)
        calls = []
        with patch.dict(self.app, owned_table=lambda: [{}], replace_rules=lambda snapshot, **_: calls.append(snapshot)):
            with patch.dict(self.app, save_state=lambda *_: self.fail_disk()):
                with self.assertRaises(OSError):
                    self.app["install"](None, state, new)
        self.assertEqual(calls, [new, old])

    def test_noop_confirmation_keeps_previous_snapshot(self):
        active = {"release": {"month": "2026-11"}}
        older = {"release": {"month": "2026-10"}}
        state = dict(active=active, previous=older, pending=None, update=None)
        saved = Mock()
        with patch.dict(self.app, save_state=saved):
            self.app["confirm_state"](None, state, active)
        self.assertIs(saved.call_args.args[1]["previous"], older)

    def test_incomplete_or_missing_table_stops_a_data_update(self):
        snapshot = {"policy": self.policy(), "release": {"month": "2026-11"}}
        state = dict(active=snapshot, previous=None, pending=None, update=None)
        batch = Mock()
        with patch.dict(self.app, owned_table=lambda: None, replace_country_sets=batch):
            with self.assertRaisesRegex(ValueError, "disappeared"):
                self.app["install"](None, state, snapshot, sets_only=True)
        batch.assert_not_called()
        with patch.dict(self.app, owned_table=lambda: [{"set": {"name": "allowed4"}}], apply_nft=batch,
                        country_match=lambda *_: ("==", [])):
            with self.assertRaisesRegex(ValueError, "country sets are missing"):
                self.app["replace_country_sets"](snapshot)
        batch.assert_not_called()

    def test_data_update_recycles_only_inactive_sets_and_replaces_country_rules(self):
        table = [{"set": {"name": name}} for name in ("allowed4", "allowed4_next", "allowed6")]
        for family, active, handle in (("ip", "allowed4_next", 12), ("ip6", "allowed6", 16)):
            match = {"op": "==", "right": f"@{active}",
                     "left": {"payload": {"protocol": family, "field": "saddr"}}}
            table.append({"rule": {"chain": "geofilter_policy", "handle": handle,
                                   "expr": [{"match": match}, {"return": None}]}})
        batch = Mock()
        snapshot = {"policy": self.policy()}
        with patch.dict(self.app, owned_table=lambda: table, apply_nft=batch,
                        country_match=lambda *_: ("==", [])):
            self.app["replace_country_sets"](snapshot)
        self.assertEqual([call.args[0].splitlines() for call in batch.call_args_list], [
            ["delete set inet geoip_web allowed4",
             "add set inet geoip_web allowed4 { type ipv4_addr; flags interval;  }",
             "add set inet geoip_web allowed6_next { type ipv6_addr; flags interval;  }"],
            ["replace rule inet geoip_web geofilter_policy handle 12 ip saddr @allowed4 return",
             "replace rule inet geoip_web geofilter_policy handle 16 ip6 saddr @allowed6_next return"],
        ])

        batch.reset_mock()
        batch.side_effect = [None, OSError("country rule switch failed")]
        save = Mock()
        with patch.dict(self.app, owned_table=lambda: table, apply_nft=batch, save_state=save,
                        country_match=lambda *_: ("==", [])):
            with self.assertRaisesRegex(OSError, "switch failed"):
                self.app["install"](None, {"active": {"release": {}}}, snapshot, sets_only=True)
        self.assertEqual(batch.call_count, 2)
        save.assert_not_called()

    def test_schedule_error_restores_previous_schedule_and_rules(self):
        old, new = {"audit": False}, {"audit": True}
        state = dict(active=old, previous=None, pending=None, update=None)
        rules, timer, saved = Mock(), Mock(side_effect=[OSError("schedule unavailable"), None]), Mock()
        with patch.dict(self.app, owned_table=lambda: [{}], replace_rules=rules,
                        configure_timer=timer, save_state=saved):
            with self.assertRaisesRegex(OSError, "schedule unavailable"):
                self.app["install"](None, state, new, sync_timer=True)
        self.assertEqual([call.args[0] for call in timer.call_args_list], [new, old])
        self.assertEqual([call.args[0] for call in rules.call_args_list], [new, old])
        saved.assert_not_called()

    @staticmethod
    def fail_disk():
        raise OSError("disk full")
