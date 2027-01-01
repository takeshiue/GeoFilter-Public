#!/usr/bin/env python3
"""Filter inbound Linux host services using country and exception lists."""

import argparse
import csv
import fcntl
import gzip
import hashlib
import heapq
import io
import ipaddress
import itertools
import json
import os
import re
import smtplib
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.request
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from functools import lru_cache
from pathlib import Path

# Root-owned CLI invocations should not leave unowned bytecode in the package directory.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import geofilter_data
import geofilter_dbip
import geofilter_traffic
import geofilter_history as history
import geofilter_policy as ordered_policy

TABLE = "geoip_web"
VERSION = "v0.10.0"
CONFIG_VERSION = 5
LEGACY_CONFIG_VERSION = 1
FAMILIES = {4: ipaddress.IPv4Address, 6: ipaddress.IPv6Address}
MAX_ARCHIVE = 16 * 1024 * 1024
CONFIG = Path("/etc/geofilter/config.toml")
STATE = Path("/var/lib/geofilter")
LEGACY_CONFIG = Path("/etc/geoip-web.json")
OWNER = "geofilter_owner_v1"
POLICY_CHAIN = "geofilter_policy"
DENY_CHAIN = "geofilter_denied"
PRIORITY = -5
PROTOCOLS = ("tcp", "udp")
ADDR_FIELDS = {"4": "ip", "6": "ip6"}
TIMER = "geofilter-update.timer"
CONFIRM_SECONDS = 60


def nft(*arguments, text=None, timeout=None):
    return subprocess.run(
        ["/usr/sbin/nft", *arguments],
        input=text,
        text=True,
        stdout=subprocess.PIPE,
        timeout=timeout,
        check=True,
    ).stdout


def table_exists(**options):
    tables = json.loads(nft("-j", "list", "tables", **options))["nftables"]
    return any(item.get("table", {}).get("name") == TABLE
               and item["table"]["family"] == "inet" for item in tables)


def config_source(path):
    from geofilter_ui import read_existing
    raw = read_existing(path)
    if raw is None:
        raise FileNotFoundError(f"configuration file not found: {path}")
    return raw.decode("utf-8")


def read_policy(path):
    config = json.loads(config_source(path))
    required = {"ports", "exceptions"}
    allowed = required | {"config_version", "notes"}
    if not isinstance(config, dict) or not required <= config.keys() <= allowed:
        raise ValueError("config requires ports and exceptions, with optional config_version and notes")
    config_version = config.get("config_version", LEGACY_CONFIG_VERSION)
    if type(config_version) is not int or config_version != LEGACY_CONFIG_VERSION:
        raise ValueError(f"unsupported config_version {config_version!r}; expected {LEGACY_CONFIG_VERSION}")
    if "notes" in config and not isinstance(config["notes"], str):
        raise ValueError("config notes must be a string")
    ports = config["ports"]
    if not isinstance(ports, list) or not ports or any(
        type(port) is not int or not 1 <= port <= 65535 or port == 22 for port in ports
    ):
        raise ValueError("ports must contain TCP ports other than SSH/22")
    if not isinstance(config["exceptions"], list):
        raise ValueError("exceptions must contain explicit CIDRs")
    exceptions = {version: [] for version in FAMILIES}
    for value in config["exceptions"]:
        if not isinstance(value, str) or "/" not in value or "%" in value:
            raise ValueError("exceptions must contain explicit CIDRs")
        network = ipaddress.ip_network(value)
        exceptions[network.version].append(network)
    for version, networks in exceptions.items():
        exceptions[version] = list(ipaddress.collapse_addresses(networks))
        if any(network.prefixlen == 0 for network in exceptions[version]):
            raise ValueError("exceptions cannot allow all sources")
    return sorted(set(ports)), exceptions


def archive_rows(raw):
    if not raw or len(raw) > MAX_ARCHIVE:
        raise ValueError("archive size outside the accepted range")
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as compressed:
        data = compressed.read(64 * 1024 * 1024 + 1)
    if len(data) > 64 * 1024 * 1024:
        raise ValueError("expanded CSV exceeds 64 MiB")
    return csv.reader(io.StringIO(data.decode("utf-8")), strict=True)


def parse_archive(raw, month):
    intervals = {version: [] for version in FAMILIES}
    for low, high, country in archive_rows(raw):
        if country != "JP":
            continue
        start, end = ipaddress.ip_address(low), ipaddress.ip_address(high)
        if type(start) is not type(end) or start > end:
            raise ValueError("invalid JP address interval")
        intervals[start.version].append((int(start), int(end)))
    address_sets = {}
    coverage = {}
    for version, address in FAMILIES.items():
        merged = []
        for start, end in sorted(intervals[version]):
            if merged and start < merged[-1][1] + 1:
                raise ValueError(f"overlapping IPv{version} intervals")
            if merged and start == merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], end)
            else:
                merged.append((start, end))
        if not 1_000 <= len(merged) <= 100_000:
            raise ValueError(f"unexpected IPv{version} interval count: {len(merged)}")
        name = str(version)
        coverage[name] = sum(end - start + 1 for start, end in merged)
        address_sets[name] = [
            str(address(start)) if start == end else f"{address(start)}-{address(end)}"
            for start, end in merged
        ]
    return dict(month=month, sha256=hashlib.sha256(raw).hexdigest(),
                intervals=address_sets, coverage=coverage)


def fetch_archive(month):
    url = f"https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz"
    try:
        raw = download(url, MAX_ARCHIVE)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise FileNotFoundError(f"DB-IP release {month} is not published") from exc
        raise
    geofilter_dbip.verify_official(raw, month)
    return raw


def asn_events(raw, side, minimum_rows):
    """Yield ordered changes in ASN ownership at interval boundaries."""
    ends = {4: -1, 6: -1}
    last_family = 4
    rows = 0
    for row in archive_rows(raw):
        rows += 1
        if len(row) != 4:
            raise ValueError("invalid ASN CSV row")
        low, high, number, _organization = row
        start, end = ipaddress.ip_address(low), ipaddress.ip_address(high)
        family = start.version
        asn = int(number)
        if (family != end.version or family < last_family or int(start) <= ends[family]
                or int(end) < int(start) or not 0 <= asn <= 4294967295):
            raise ValueError("invalid or overlapping ASN interval")
        last_family = family
        ends[family] = int(end)
        yield (family, int(start)), side, asn
        yield (family, int(end) + 1), side, None
    if min(ends.values()) < 0:
        raise ValueError("ASN archive lacks IPv4 or IPv6")
    if rows < minimum_rows:
        raise ValueError("DB-IP ASN Lite archive appears incomplete")


def asn_delta(previous, current, minimum_rows=100_000):
    old = asn_events(previous, 0, minimum_rows) if previous is not None else ()
    changes = heapq.merge(old, asn_events(current, 1, minimum_rows), key=lambda item: item[0])
    counts = {family: dict(added=0, removed=0, reassigned=0) for family in (4, 6)}
    owners = [None, None]
    last = None
    for (family, _address), events in itertools.groupby(changes, key=lambda item: item[0]):
        for _, side, asn in events:
            owners[side] = asn
        before, after = owners
        segment = (family, before, after)
        if before != after and segment != last:
            kind = "added" if before is None else "removed" if after is None else "reassigned"
            counts[family][kind] += 1
        last = segment
    return counts


def update_asn(policy, month):
    if "asn" not in policy:
        return
    target = Path(policy["asn"]["data_file"])
    try:
        with target.open("rb") as stream:
            previous = stream.read(MAX_ARCHIVE + 1)
    except FileNotFoundError:
        previous = None
    try:
        current = download(f"https://download.db-ip.com/free/dbip-asn-lite-{month}.csv.gz", MAX_ARCHIVE)
        counts = asn_delta(previous, current)
    except (OSError, ValueError, EOFError, csv.Error) as error:
        if previous is None:
            raise
        # Only a validated cache may stand in for the failed release.
        asn_delta(None, previous)
        print(f"Warning: ASN update failed; using cached {target}: {error}", file=sys.stderr)
        return
    if current != previous:
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=target.parent) as folder:
            staged = Path(folder) / "asn.gz"
            staged.write_bytes(current)
            os.replace(staged, target)
    changed = any(any(group.values()) for group in counts.values())
    result = "baseline" if previous is None else "changed" if changed else "unchanged"
    summary = f"ASN {month} {result}: {json.dumps(counts, sort_keys=True)}"
    print(summary)
    if result == "changed" and policy.get("mail"):
        send_update_mail(policy["mail"], "GeoFilter ASN ranges updated", summary)


def apply_policy(policy, data):
    ports, exceptions = policy
    service = "tcp dport { " + ", ".join(map(str, ports)) + " }"
    lines = [f"delete table inet {TABLE}"] if table_exists() else []
    lines.append(f"table inet {TABLE} {{")
    for version in FAMILIES:
        elements = ", ".join(data["intervals"][str(version)])
        lines.append(f"set jp{version} {{ type ipv{version}_addr; flags interval; elements = {{ {elements} }}; }}")
    lines.extend([
        "chain inbound {",
        "type filter hook input priority -5; policy accept;",
        f'{service} iifname "lo" return',
        f"{service} ct state established,related return",
    ])
    for version, family in ((4, "ip"), (6, "ip6")):
        networks = ", ".join(map(str, exceptions[version]))
        if networks:
            lines.append(f"{service} {family} saddr {{ {networks} }} counter return")
        lines.append(f"{service} {family} saddr @jp{version} counter return")
    lines.extend([f"{service} counter drop", "}", "}", ""])
    batch = "\n".join(lines)
    nft("-c", "-f", "-", text=batch)
    nft("-f", "-", text=batch)


def install_snapshot(state, policy, candidate, current):
    with tempfile.TemporaryDirectory(dir=state) as temporary:
        stage = Path(temporary)
        staging, previous = stage / "active.json", state / "previous.json"
        atomic_write(staging, json.dumps(candidate))
        previous_saved = False
        if current is not None:
            backup = stage / "previous.json"
            atomic_write(backup, json.dumps(current))
            if previous.exists():
                original_backup = stage / "original.json"
                atomic_write(original_backup, previous.read_text(encoding="utf-8"))
            else:
                original_backup = None
        apply_policy(policy, candidate)
        try:
            if current is not None:
                os.replace(backup, previous)
                previous_saved = True
            os.replace(staging, state / "active.json")
        except OSError:
            try:
                if current is None:
                    nft("delete", "table", "inet", TABLE)
                else:
                    apply_policy(policy, current)
            finally:
                if previous_saved:
                    if original_backup:
                        os.replace(original_backup, previous)
                    else:
                        previous.unlink()
            raise


def update(args, policy, current):
    today = datetime.now(UTC).date()
    month = args.month or today.strftime("%Y-%m")
    if datetime.strptime(month, "%Y-%m").strftime("%Y-%m") != month:
        raise ValueError("month must use YYYY-MM")
    if args.archive:
        with args.archive.open("rb") as archive:
            raw = archive.read(MAX_ARCHIVE + 1)
    else:
        try:
            raw = fetch_archive(month)
        except FileNotFoundError:
            if args.month:
                raise
            month = (today.replace(day=1) - timedelta(days=1)).strftime("%Y-%m")
            raw = fetch_archive(month)
    if current and month < current["month"]:
        raise ValueError("update would replace a newer snapshot")
    candidate = parse_archive(raw, month)
    if current and candidate["sha256"] == current["sha256"] and table_exists():
        print(f"unchanged {month}")
        return
    if current and any(
        not old / 4 <= candidate["coverage"][version] <= old * 4
        for version, old in current["coverage"].items()
    ):
        raise ValueError("address coverage changed by more than a factor of four")
    install_snapshot(args.state_dir, policy, candidate, current)
    counts = {version: len(intervals) for version, intervals in candidate["intervals"].items()}
    print(f"installed {month} IPv4={counts['4']} IPv6={counts['6']} sha256={candidate['sha256']}")


def legacy_main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-v", "--version", action="version", version=f"GeoFilter {VERSION}")
    parser.add_argument("action", choices=("update", "load", "rollback"))
    parser.add_argument("--config", type=Path, default=Path("/etc/geoip-web.json"))
    parser.add_argument("--state-dir", type=Path, default=Path("/var/lib/geoip-web"))
    parser.add_argument("--month", help="select a DB-IP release for bootstrap or testing")
    parser.add_argument("--archive", type=Path, help="use a saved DB-IP CSV gzip")
    args = parser.parse_args()
    if (args.month or args.archive) and args.action != "update":
        parser.error("--month and --archive are update options")
    if args.archive and not args.month:
        parser.error("--archive requires --month")
    if os.geteuid():
        parser.error("run as root")
    os.umask(0o077)
    policy = read_policy(args.config)
    args.state_dir.mkdir(parents=True, exist_ok=True)
    with (args.state_dir / "lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        active = args.state_dir / "active.json"
        current = json.loads(active.read_text(encoding="utf-8")) if active.exists() else None
        if args.action == "update":
            update(args, policy, current)
        elif args.action == "load":
            if current is None:
                raise ValueError("no valid snapshot; run update first")
            apply_policy(policy, current)
            print(f"loaded {current['month']}")
        else:
            previous = json.loads((args.state_dir / "previous.json").read_text(encoding="utf-8"))
            install_snapshot(args.state_dir, policy, previous, current)
            print(f"rolled back to {previous['month']}")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def download(url, limit):
    opener = urllib.request.build_opener(NoRedirect())
    request = urllib.request.Request(url, headers={"User-Agent": f"GeoFilter/{VERSION.lstrip('v')}"})
    deadline = time.monotonic() + 60
    data = bytearray()
    with opener.open(request, timeout=10) as response:
        while chunk := response.read1(65536):
            data.extend(chunk)
            if len(data) > limit or time.monotonic() > deadline:
                raise ValueError(f"download exceeded size or time limit: {url}")
    return bytes(data)


def merged(intervals):
    result = []
    for low, high in sorted((low, high) for low, high in intervals):
        if result and low <= result[-1][1] + 1:
            result[-1] = (result[-1][0], max(high, result[-1][1]))
        else:
            result.append((low, high))
    return result


def subtract(intervals, exclusions):
    """Subtract sorted, nonoverlapping intervals without walking addresses."""
    result = []
    index = 0
    for low, high in intervals:
        while index < len(exclusions) and exclusions[index][1] < low:
            index += 1
        while index < len(exclusions) and exclusions[index][0] <= high:
            start, end = exclusions[index]
            if start > low:
                result.append((low, start - 1))
            low = max(low, end + 1)
            if low > high:
                break
            index += 1
        if low <= high:
            result.append((low, high))
    return result


def ranges(networks):
    return {
        version: merged((int(net.network_address), int(net.broadcast_address))
                        for net in networks if str(net.version) == version)
        for version in ADDR_FIELDS
    }


LOOPBACK_NETWORKS = {4: ipaddress.ip_network("127.0.0.0/8"), 6: ipaddress.ip_network("::1/128")}
LOCAL_RANGES = ranges([ipaddress.ip_network(cidr) for cidr in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
    "fc00::/7", "fe80::/10",
)])


def local_ranges(policy, version):
    # A confirmed snapshot predating this setting retains its original verdicts.
    return LOCAL_RANGES[version] if policy.get("allow_local_networks", False) else []


def bypass_ranges(policy, version):
    return merged([*policy["exceptions"][version], *local_ranges(policy, version)])


def config_section(config, name, defaults):
    values = config.get(name, {})
    if not isinstance(values, dict) or values.keys() - defaults.keys():
        raise ValueError(f"invalid [{name}] settings")
    result = defaults | values
    if any(type(value) is not type(defaults[key]) for key, value in result.items()):
        raise ValueError(f"invalid [{name}] value type")
    return result


def read_block_rules(rules, version):
    if not isinstance(rules, list):
        raise ValueError("block must be an array of rules")
    block = {protocol: {} for protocol in PROTOCOLS}
    ordered = []
    countries = set()
    for index, rule in enumerate(rules, start=1):
        where = f"block rule {index}"
        if not isinstance(rule, dict) or rule.keys() != {"protocol", "ports", "from"}:
            raise ValueError(f"{where} requires protocol, ports, and from")
        protocol, ports, source = rule["protocol"], rule["ports"], rule["from"]
        if protocol not in PROTOCOLS and not (version >= 3 and protocol == "ALL"):
            raise ValueError(f"{where}: unsupported protocol {protocol!r}")
        if version >= 3 and ports == "ALL":
            targets = ["ALL"]
        elif not isinstance(ports, list) or not ports or any(
            type(port) is not int or not 1 <= port <= 65535 for port in ports
        ):
            raise ValueError(f"{where}: ports must contain port numbers from 1 to 65535")
        else:
            targets = ports
            if len(set(ports)) != len(ports):
                seen = set()
                for port in ports:
                    if port in seen:
                        raise ValueError(f"{where}: duplicate {protocol}/{port}")
                    seen.add(port)
        if source == "ALL":
            condition = ("all", [])
        else:
            match = (re.fullmatch(r"(!?)([A-Z]{2}|\([A-Z]{2}(?:\s*,\s*[A-Z]{2})+\))", source)
                     if isinstance(source, str) else None)
            if not match:
                raise ValueError(f"{where}: from must be a country code, country list, ! condition, or ALL")
            codes = sorted(set(re.findall(r"[A-Z]{2}", match[2])))
            condition = ("except" if match[1] else "country", codes)
        ordered.append(dict(protocol=protocol, ports=ports, condition=condition))
        reachable = False
        for transport in PROTOCOLS if protocol == "ALL" else (protocol,):
            lookup = block[transport]
            for port in targets:
                key = str(port)
                if key in lookup or "ALL" in lookup or (port == "ALL" and len(lookup) == 65535):
                    if version == 2:
                        raise ValueError(f"{where}: duplicate {protocol}/{port}")
                    continue
                lookup[key] = condition
                reachable = True
        if reachable:
            countries.update(condition[1])
        else:
            print(f"Warning: {where} is fully covered by earlier rules.", file=sys.stderr)
    return block, sorted(countries), ordered


def load_settings(source):
    try:
        return tomllib.loads(source)
    except tomllib.TOMLDecodeError:
        # Only rule vocabulary and address lists support bare strings.
        string = r""""(?:\\.|[^"\\\n])*"|'[^'\n]*'"""
        comment = r"#[^\n]*"
        address = r"[0-9A-Fa-f.:]++(?:/[0-9]++)?"
        word = r"[A-Za-z][A-Za-z0-9_-]*+"
        country = r"!?(?:\([A-Z]{2}(?:[ \t]*,[ \t]*[A-Z]{2})+\)|[A-Z]{2,3})"
        atom = r"!?[A-Za-z0-9_./:-]++"
        array = rf"\b(?:exceptions|ips|providers|allowed_countries|any_of|all_of|or|and|from)[ \t]*=[ \t]*\[(?:{string}|{comment}|!?[\w.:/-]++|[\s,])*\]"
        scalar = rf"\b(?:(?:protocol|action)[ \t]*=[ \t]*{word}|ports[ \t]*=[ \t]*ALL|from[ \t]*=[ \t]*(?:{country}|{atom}))(?=[ \t]*(?:[,}}#\n]|$))"
        multiline = r'(?s:"""(?:\\.|[^"\\]|"(?!""))*+"{3,5}|\x27{3}.*?\x27{3,5})'
        tokens = rf"{multiline}|{string}|{comment}|(?P<array>{array})|(?P<scalar>{scalar})"

        def normalize(match):
            if match.lastgroup == "scalar":
                key, value = match[0].split("=", 1)
                return key + "= " + json.dumps(value.strip())
            if match.lastgroup != "array":
                return match[0]
            prefix, values = match[0].split("[", 1)
            key = prefix.split("=")[0].strip()
            item_pattern = atom if key in ("any_of", "all_of", "or", "and", "from") else address if key in ("exceptions", "ips") else word
            values = re.sub(rf"{string}|{comment}|(?P<item>{item_pattern})",
                            lambda item: json.dumps(item[0]) if item.lastgroup else item[0], values)
            return prefix + "[" + values

        return tomllib.loads(re.sub(tokens, normalize, source, flags=re.MULTILINE))


def read_config(path, *, require_current=False):
    if path.suffix == ".json":
        ports, exceptions = read_policy(path)
        config = dict(config_version=LEGACY_CONFIG_VERSION, allowed_countries=["JP"], tcp_ports=ports,
                      exceptions=[str(net) for group in exceptions.values() for net in group])
    else:
        source = config_source(path)
        config = load_settings(source)
    if type(config.get("config_version")) is int and config["config_version"] in (4, 5):
        return current_policy(config, source)
    if require_current:
        raise ValueError("configuration upgrade required: use config_version=5 and ordered rules; check the new packaged example")
    keys = {"config_version", "block", "allowed_countries", "allow_local_networks", "tcp_ports", "udp_ports",
            "exceptions", "auto_update", "tor", "debug", "mail", "asn"}
    if config.keys() - keys:
        raise ValueError(f"unknown settings: {', '.join(sorted(config.keys() - keys))}")
    version = config.get("config_version")
    if type(version) is not int or not 1 <= version <= CONFIG_VERSION:
        raise ValueError(f"unsupported config_version {version!r}; expected 1 through {CONFIG_VERSION}")
    policy = {}
    if version >= 2:
        if "block" not in config:
            raise ValueError(f"config_version {version} requires block (use block = [] for no target ports)")
        if config.keys() & {"allowed_countries", "tcp_ports", "udp_ports"}:
            raise ValueError("block rules and the legacy country/port settings cannot be combined")
        policy["block"], countries, ordered = read_block_rules(config["block"], version)
        if version >= 3:
            policy["rules"] = ordered
        ports = {}
        for protocol, lookup in policy["block"].items():
            ports[protocol] = sorted(int(key) for key in lookup if key != "ALL")
            if "ALL" in lookup:
                ports[protocol].append("ALL")
    else:
        if "block" in config:
            raise ValueError("block rules require config_version 2 or 3")
        countries = config.get("allowed_countries", ["JP"])
        if not isinstance(countries, list) or not countries or any(
            not isinstance(code, str) or not re.fullmatch("[A-Z]{2}", code) for code in countries
        ):
            raise ValueError("allowed_countries must contain two-letter country codes")
        ports = {}
        for protocol, default in (("tcp", [80, 443]), ("udp", [])):
            key = f"{protocol}_ports"
            values = config.get(key, default)
            if not isinstance(values, list) or any(
                type(port) is not int or not 1 <= port <= 65535 for port in values
            ):
                raise ValueError(f"{key} must contain port numbers from 1 to 65535")
            ports[protocol] = sorted(set(values))
    values = config.get("exceptions", [])
    if not isinstance(values, list) or any(not isinstance(value, str) or "%" in value for value in values):
        raise ValueError("exceptions must contain IP addresses or CIDRs")
    allow_local = config.get("allow_local_networks", True)
    if type(allow_local) is not bool:
        raise ValueError("allow_local_networks must be true or false")
    policy.update(exceptions=ranges([ipaddress.ip_network(value) for value in values]),
                  allow_local_networks=allow_local)
    if any(bypass_ranges(policy, str(v)) == [(0, (1 << cls(0).max_prefixlen) - 1)]
           for v, cls in FAMILIES.items()):
        raise ValueError("exceptions cannot allow all sources")
    update_settings = config_section(config, "auto_update", {"enabled": False, "time": "04:00"})
    if "asn" in config:
        asn = config_section(config, "asn", {"data_file": "/var/lib/geofilter/asn/dbip-asn-lite.csv.gz"})
        path = Path(asn["data_file"])
        if not path.is_absolute() or path.suffix != ".gz":
            raise ValueError("asn.data_file must be an absolute .gz path")
        policy["asn"] = asn
    if not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", update_settings["time"]):
        raise ValueError("auto_update.time must be local time in HH:MM")
    tor = config_section(config, "tor", {"enabled": False, "block": False})
    if tor["block"] and not tor["enabled"]:
        raise ValueError("tor.block requires tor.enabled")
    debug = config_section(config, "debug", {"enabled": False})
    mail = config_section(config, "mail", {"from": "", "to": ""})
    if "mail" in config and any(not re.fullmatch(r"[^\s<>,@]+@[^\s<>,@]+", value)
                                for value in mail.values()):
        raise ValueError("[mail] requires one from and one to address")
    return dict(config_version=version, countries=sorted(set(countries)), ports=ports,
                **policy, auto_update=update_settings, tor=tor,
                debug=debug["enabled"], mail=mail if "mail" in config else None)


def current_policy(config, source):
    known = {"config_version", "rules", "mail", "geoip", "asn", "cdn", "tor",
             "debug", "auto_update", "history"}
    if config.keys() - known:
        raise ValueError("unsupported ordered-policy settings: " + ", ".join(sorted(config.keys() - known)))
    tor = config_section(config, "tor", {"enabled": False})
    registered = config.get("cdn", {})
    if not isinstance(registered, dict) or registered.keys() - {"fastly", "cloudflare", "cloudfront"}:
        raise ValueError("[cdn] supports fastly, cloudflare and cloudfront")
    cdn = {name: config_section(registered, name, {"data_file": f"/var/lib/geofilter/cdn/{name}.json"})
           for name in registered}
    rows, ports = ordered_policy.parse_rules(config.get("rules"), cdn, tor["enabled"], version=config["config_version"])
    geoip = config_section(config, "geoip", {"data_file": "/var/lib/geofilter/geoip/dbip-country-lite.csv.gz",
                                           "signed_updates_dir": "", "signature_public_key": ""})
    signed_dir, public_key = geoip["signed_updates_dir"], geoip["signature_public_key"]
    configured = config.get("geoip", {}).keys() & {"signed_updates_dir", "signature_public_key"}
    if configured and not all(value and Path(value).is_absolute() for value in (signed_dir, public_key)):
        raise ValueError("[geoip] requires absolute signed_updates_dir and signature_public_key together")
    if not configured:
        del geoip["signed_updates_dir"], geoip["signature_public_key"]
    settings = {"geoip": geoip, "cdn": cdn, "tor": tor}
    atoms = {atom for row in rows for atom in next(iter(row["from"].values()))}
    if "asn" in config or any(re.fullmatch(r"AS\d+", atom) for atom in atoms):
        settings["asn"] = config_section(config, "asn", {"data_file": "/var/lib/geofilter/asn/dbip-asn-lite.csv.gz"})
    paths = [x["data_file"] for x in (geoip, *cdn.values(), *[settings[k] for k in ("asn",) if k in settings])]
    if any(not Path(s).is_absolute() for s in paths) or len({Path(s).resolve() for s in paths}) != len(paths):
        raise ValueError("dataset files must be distinct absolute paths")
    retention = config_section(config, "history", {"keep_generations": 5, "keep_days": 30})
    if retention["keep_generations"] < 5 or retention["keep_days"] < 30:
        raise ValueError("[history] requires keep_generations >= 5 and keep_days >= 30")
    auto = config_section(config, "auto_update", {"enabled": False, "time": "04:00"})
    if not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", auto["time"]):
        raise ValueError("auto_update.time must be HH:MM")
    mail = None
    if "mail" in config:
        mail = config_section(config, "mail", {"from": "", "to": ""})
        if any(not re.fullmatch(r"[^\s<>,@]+@[^\s<>,@]+", value) for value in mail.values()):
            raise ValueError("[mail] requires one from and one to address")
    return dict(config_version=config["config_version"], source=source, rules=rows, ports=ports, history=retention,
                debug=config_section(config, "debug", {"enabled": False})["enabled"],
                mail=mail, auto_update=auto, **settings)


def get_release(args, policy):
    today = datetime.now(UTC).date()
    month = args.month or today.strftime("%Y-%m")
    if not re.fullmatch(r"[0-9]{4}-(?:0[1-9]|1[0-2])", month):
        raise ValueError("month must use YYYY-MM")
    if not policy["countries"]:
        if args.archive:
            raise ValueError("--archive requires a policy with country rules")
        raw = None
    elif args.archive:
        with args.archive.open("rb") as source:
            raw = source.read(MAX_ARCHIVE + 1)
    else:
        try:
            raw = fetch_archive(month)
        except FileNotFoundError:
            if args.month:
                raise
            month = (today.replace(day=1) - timedelta(days=1)).strftime("%Y-%m")
            raw = fetch_archive(month)
    return parse_release(raw, month, policy)


def parse_release(raw, month, policy):
    countries = {code: {version: [] for version in ADDR_FIELDS} for code in policy["countries"]}
    rows = 0
    for low, high, code in archive_rows(raw) if raw is not None else ():
        rows += 1
        if code not in countries:
            continue
        start, end = ipaddress.ip_address(low), ipaddress.ip_address(high)
        if start.version != end.version or start > end:
            raise ValueError(f"invalid DB-IP interval for {code}")
        countries[code][str(start.version)].append((int(start), int(end)))
    if raw is not None and rows < 100_000:
        raise ValueError("DB-IP Country Lite archive appears incomplete")
    for code, families in countries.items():
        if not any(families.values()):
            raise ValueError(f"no country data for {code} in {month}")
        for version, intervals in families.items():
            intervals.sort()
            if any(first[1] >= second[0] for first, second in zip(intervals, intervals[1:])):
                raise ValueError(f"overlapping DB-IP intervals for {code} IPv{version}")
            families[version] = merged(intervals)
    tor = {version: [] for version in ADDR_FIELDS}
    if policy["tor"]["enabled"]:
        raw_tor = download("https://check.torproject.org/torbulkexitlist", 512 * 1024)
        exits = [ipaddress.ip_address(line) for line in raw_tor.decode("ascii").splitlines() if line.strip()]
        if not exits:
            raise ValueError("Tor exit list is empty")
        tor = ranges([ipaddress.ip_network(address) for address in exits])
    return dict(month=month, sha256=hashlib.sha256(raw).hexdigest() if raw is not None else None,
                countries=countries, tor=tor)


def port_targeted(policy, protocol, port):
    ports = policy["ports"][protocol]
    return port in ports or "ALL" in ports


def matching_rule(policy, protocol, port):
    for index, rule in enumerate(policy.get("rules", []), 1):
        if rule["protocol"] in (protocol, "ALL") and (rule["ports"] == "ALL" or port in rule["ports"]):
            return index
    return None


def block_condition(policy, protocol, port):
    if "block" in policy:
        lookup = policy["block"][protocol]
        mode, countries = lookup[str(port) if str(port) in lookup else "ALL"]
        return mode, tuple(countries)
    return "except", tuple(policy["countries"])


def country_groups(policy):
    if "block" not in policy:
        return {POLICY_CHAIN: (("except", tuple(policy["countries"])), policy["ports"])}
    groups = {}
    for protocol in PROTOCOLS:
        for port in policy["ports"][protocol]:
            condition = block_condition(policy, protocol, port)
            groups.setdefault(condition, {}).setdefault(protocol, []).append(port)
    return {f"geofilter_country_{i}": item for i, item in enumerate(groups.items())}


def country_match(snapshot, version, condition):
    mode, codes = condition
    if mode == "all":
        return "==", []
    release = snapshot["release"]
    country = merged(interval for code in codes for interval in release["countries"][code][version])
    tor = release["tor"][version] if snapshot["policy"]["tor"]["block"] else []
    if mode == "country":
        return "!=", merged([*country, *tor])
    return "==", subtract(country, tor)


def effective(snapshot, version, condition):
    op, network = country_match(snapshot, version, condition)
    if op == "!=":
        bits = FAMILIES[int(version)](0).max_prefixlen
        network = subtract([(0, (1 << bits) - 1)], network)
    return merged([*network, *bypass_ranges(snapshot["policy"], version)])


def owned_table(*, ignore_foreign=False, timeout=None):
    options = {} if timeout is None else {"timeout": timeout}
    if not table_exists(**options):
        return None
    objects = json.loads(nft("-j", "-t", "list", "table", "inet", TABLE, **options))["nftables"]
    if not any(obj.get("chain", {}).get("name") == OWNER for obj in objects):
        if ignore_foreign:
            return None
        raise ValueError(f"inet {TABLE} exists without a GeoFilter ownership marker")
    return objects


def nft_elements(version, intervals):
    address = FAMILIES[int(version)]
    return ", ".join(str(address(low)) if low == high else f"{address(low)}-{address(high)}"
                     for low, high in intervals)


def nft_set(selector, version, intervals):
    elements = nft_elements(version, intervals)
    contents = f"elements = {{ {elements} }};" if elements else ""
    return f"set {selector} {{ type ipv{version}_addr; flags interval; {contents} }}"


def country_sets(snapshot, groups):
    for chain, (condition, _) in groups.items():
        if condition[0] != "all":
            for version, family in ADDR_FIELDS.items():
                name = f"allowed{version}" if chain == POLICY_CHAIN else f"{chain}_{version}"
                op, intervals = country_match(snapshot, version, condition)
                yield chain, name, version, family, op, intervals


def country_set_rule(family, op, name):
    operator = "!= " if op == "!=" else ""
    return f"{family} saddr {operator}@{name} return"


def rules(snapshot, replace):
    lines = [f"delete table inet {TABLE}"] if replace else []
    if snapshot is None:
        return "\n".join([*lines, ""]) if lines else ""
    policy = snapshot["policy"]
    if policy["config_version"] in (4, 5):
        return ordered_policy.render(snapshot, replace, nft_set, TABLE, OWNER, PRIORITY, snapshot["generation"])
    # nftables 1.0.x applies the children of a table block only with the add form.
    lines.extend((f"create table inet {TABLE}", f"table inet {TABLE} {{", f"chain {OWNER} {{}}"))
    bypass_rules = []
    for version, family in ADDR_FIELDS.items():
        exceptions = bypass_ranges(policy, version)
        if exceptions:
            lines.append(nft_set(f"exceptions{version}", version, exceptions))
            bypass_rules.append(f"{family} saddr @exceptions{version} return")
    groups = country_groups(policy)
    allow_rules = {chain: [] for chain in groups}
    for chain, name, version, family, op, intervals in country_sets(snapshot, groups):
        lines.append(nft_set(name, version, intervals))
        allow_rules[chain].append(country_set_rule(family, op, name))
    targets = [(protocol, port) for protocol in PROTOCOLS for port in policy["ports"][protocol]]
    grouped = "block" in policy
    if grouped:
        lines.append(f"chain {DENY_CHAIN} {{")
    else:
        lines.extend([f"chain {POLICY_CHAIN} {{", *bypass_rules, *allow_rules[POLICY_CHAIN]])
    if policy["debug"]:
        lines.append('limit rate 5/minute burst 5 packets log prefix "geofilter denied "')
    verdict = "return" if snapshot["audit"] else "drop"
    for protocol, port in targets:
        selector = "1-65535" if port == "ALL" else port
        lines.append(f'{protocol} dport {selector} counter {verdict} comment "{protocol}/{port}"')
    lines.append("}")
    if grouped:
        routes = []
        catch_all = []
        for chain, (condition, ports_by_protocol) in groups.items():
            target = DENY_CHAIN if condition[0] == "all" else chain
            if target == chain:
                lines.extend([f"chain {chain} {{", *allow_rules[chain], f"goto {DENY_CHAIN}", "}"])
            for protocol, ports in ports_by_protocol.items():
                specific = ", ".join(str(port) for port in ports if port != "ALL")
                if specific:
                    routes.append(f"{protocol} dport {{ {specific} }} goto {target}")
                if "ALL" in ports:
                    catch_all.append(f"{protocol} dport 1-65535 goto {target}")
        lines.extend([f"chain {POLICY_CHAIN} {{", *bypass_rules, *routes, *catch_all, "}"])
    lines.extend(["chain inbound {", f"type filter hook input priority {PRIORITY}; policy accept;",
                  'iifname "lo" return', "ct state established,related return"])
    for protocol in PROTOCOLS:
        selected = policy["ports"][protocol]
        if selected:
            selector = "1-65535" if "ALL" in selected else f"{{ {', '.join(map(str, selected))} }}"
            lines.append(f"{protocol} dport {selector} jump {POLICY_CHAIN}")
    lines.extend(["}", "}", ""])
    return "\n".join(lines)


def record_traffic(folder, snapshot, objects, *, fresh=False, started=None):
    try:
        geofilter_traffic.observe(folder, snapshot, objects, fresh=fresh, started=started)
    except Exception as error:  # History is advisory: a damaged file must never stop a firewall update.
        print(f"traffic history checkpoint failed: {error}", file=sys.stderr)


def replace_rules(snapshot, *, ignore_foreign=False, folder=None, previous=None):
    objects = owned_table(ignore_foreign=ignore_foreign)
    batch = rules(snapshot, objects is not None)
    if batch:
        if folder is not None:
            record_traffic(folder, previous, objects)
        started = datetime.now().astimezone()
        apply_nft(batch)
        if folder is not None:
            try:
                new_objects = owned_table() if snapshot is not None else None
            except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
                print(f"traffic history could not read rebuilt table: {error}", file=sys.stderr)
            else:
                record_traffic(folder, snapshot, new_objects, fresh=True, started=started)


def apply_nft(batch):
    nft("-c", "-f", "-", text=batch)
    nft("-f", "-", text=batch)


def replace_country_sets(snapshot):
    objects = owned_table()
    if snapshot["policy"]["config_version"] in (4, 5):
        return ordered_policy.switch_data(snapshot, objects, nft_set, apply_nft, TABLE)
    if objects is None:
        raise ValueError("the GeoFilter table disappeared during update")
    names = {obj["set"]["name"] for obj in objects if "set" in obj}
    policy_rules = [obj["rule"] for obj in objects if "rule" in obj]
    stage, switch = [], []
    groups = country_groups(snapshot["policy"])
    for chain, base, version, family, op, intervals in country_sets(snapshot, groups):
        alternate = f"{base}_next"
        references = []
        for rule in policy_rules:
            if rule.get("chain") != chain:
                continue
            expressions = rule["expr"]
            if len(expressions) != 2 or expressions[1] != {"return": None}:
                continue
            match = expressions[0].get("match", {})
            right = match.get("right")
            if (match.get("op") == op and right in (f"@{base}", f"@{alternate}")
                    and match.get("left") == {"payload": {"protocol": family, "field": "saddr"}}):
                references.append((right[1:], rule["handle"]))
        if len(references) != 1 or references[0][0] not in names:
            raise ValueError("GeoFilter country sets are missing or their rules are incomplete; "
                             "restore the confirmed service before updating")
        current, handle = references[0]
        candidate = alternate if current == base else base
        # Only recycle the inactive set. A packet can still be using the old rule during a commit.
        if candidate in names:
            stage.append(f"delete set inet {TABLE} {candidate}")
        selector = f"inet {TABLE} {candidate}"
        stage.append(f"add {nft_set(selector, version, intervals)}")
        switch.append(f"replace rule inet {TABLE} {chain} handle {handle} "
                      f"{country_set_rule(family, op, candidate)}")
    # Make both sets live before any rule references them.
    if stage:
        # Keep both generations available until the references switch atomically.
        apply_nft("\n".join([*stage, ""]))
        apply_nft("\n".join([*switch, ""]))


def load_state(folder):
    try:
        return json.loads((folder / "state.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return dict(active=None, previous=None, pending=None, update=None)


def atomic_write(path, content):
    with tempfile.TemporaryDirectory(dir=path.parent) as folder:
        staged = Path(folder) / path.name
        with staged.open("w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        # A failed post-rename sync must not leave the new state visible after
        # a caller rolls its nftables transaction back.
        backup = Path(folder) / (path.name + ".previous")
        try:
            os.link(path, backup)
        except FileNotFoundError:
            pass
        os.replace(staged, path)
        try:
            history.sync_directory(path.parent)
        except OSError:
            if backup.exists():
                os.replace(backup, path)
            else:
                path.unlink()
            history.sync_directory(path.parent)
            raise


def save_state(folder, state):
    atomic_write(folder / "state.json", json.dumps(state, separators=(",", ":")))


def confirm_state(folder, state, snapshot, update_result=None, *, sync_timer=False, changes=None):
    old = state["active"]
    previous = state["previous"] if json.dumps(snapshot, sort_keys=True) == json.dumps(old, sort_keys=True) else old
    next_state = dict(state, active=snapshot, previous=previous, pending=None,
                      update=update_result or state["update"])
    last_fetch = state.get("last_fetch")
    if old and last_fetch and "applied" not in last_fetch and last_fetch.get("generation") == old.get("generation"):
        # A state written before "applied" existed ties the checked data to a generation only until the generation moves.
        applied = {name: meta["sha256"] for name, meta in old["release"]["datasets"].items()}
        next_state["last_fetch"] = dict(last_fetch, applied=applied)
    history.transition(next_state, snapshot, "confirmed")
    if snapshot and snapshot.get("generation"):
        if not snapshot["policy"]["mail"]:
            next_state.pop("daily_changes", None)
        elif changes:
            history.enqueue(next_state, changes)
    try:
        if sync_timer:
            configure_timer(snapshot)
        save_state(folder, next_state)
    except Exception:
        if sync_timer:
            try:
                configure_timer(old)
            except (OSError, subprocess.CalledProcessError) as error:
                print(f"could not restore the previous GeoFilter timer settings: {error}", file=sys.stderr)
        raise

    if snapshot and snapshot.get("generation") and snapshot["policy"]["config_version"] == 5:
        try:
            geofilter_data.commit_candidates(folder, snapshot["release"])
        except OSError as exc:
            print(f"confirmed policy; candidate cleanup deferred: {exc}", file=sys.stderr)


def install(folder, state, snapshot, update_result=None, *, sync_timer=False, sets_only=False, changes=None):
    old = state["active"]
    old_live = owned_table() is not None
    if sets_only and not old_live:
        raise ValueError("the GeoFilter table disappeared during update")
    if old_live and old is None:
        raise ValueError("GeoFilter table exists but no confirmed state is available")
    if sets_only:
        replace_country_sets(snapshot)
    else:
        replace_rules(snapshot, folder=folder, previous=old if old_live else None)
    try:
        confirm_state(folder, state, snapshot, update_result, sync_timer=sync_timer, changes=changes)
    except Exception:
        try:
            if sets_only:
                replace_country_sets(old)
            else:
                replace_rules(old if old_live else None, folder=folder, previous=snapshot)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            print(f"could not restore the previous GeoFilter rules: {error}", file=sys.stderr)
        raise


def systemctl(*args):
    subprocess.run(["/usr/bin/systemctl", *args], check=True, stdout=sys.stderr)


def configure_timer(snapshot):
    if snapshot and snapshot.get("generation") and snapshot["policy"].get("mail"):
        systemctl("enable", "--now", "geofilter-notify.timer")
    elif Path("/etc/systemd/system/timers.target.wants/geofilter-notify.timer").is_symlink():
        systemctl("disable", "--now", "geofilter-notify.timer")
    settings = snapshot["policy"]["auto_update"] if snapshot else {"enabled": False}
    folder = Path("/etc/systemd/system") / f"{TIMER}.d"
    path = folder / "10-geofilter-schedule.conf"
    if settings["enabled"]:
        folder.mkdir(exist_ok=True)
        calendar = settings["time"]
        atomic_write(path, "[Timer]\nOnCalendar=\n" + f"OnCalendar=*-*-* {calendar}:00\n")
        systemctl("daemon-reload")
        systemctl("enable", TIMER)
        systemctl("restart", TIMER)
    elif path.exists():
        systemctl("disable", "--now", TIMER)
        path.unlink()
        systemctl("daemon-reload")


def management_warning(policy):
    current = policy["config_version"] in (4, 5)
    if not current and not any(policy["exceptions"].values()):
        print("Warning: no IP exceptions are configured.", file=sys.stderr)
    selected = policy["ports"]["tcp"]
    if current:
        selected = set()
        for row in policy["rules"]:
            if row["action"] == "block" and row["protocol"] in ("tcp", "ALL"):
                selected.update(["ALL"] if row["ports"] == "ALL" else row["ports"])
    if not selected:
        return False
    # OpenSSH reports the actual server-side port, including a per-session override.
    fields = os.environ.get("SSH_CONNECTION", "").split()
    try:
        source = ipaddress.ip_address(fields[0])
        if len(fields) != 4 or not 1 <= int(fields[3]) <= 65535:
            raise ValueError("incomplete SSH_CONNECTION")
    except (IndexError, ValueError):
        sshd = Path("/usr/sbin/sshd")
        if not sshd.is_file():
            return 22 in selected or "ALL" in selected
        config = subprocess.run([str(sshd), "-T"], capture_output=True, text=True)
        if config.returncode:
            return True
        listen = {int(port) for port in re.findall(r"(?m)^port (\d+)$", config.stdout)}
        listen.update(int(port) for port in re.findall(r"(?m)^listenaddress .*:(\d+)$", config.stdout))
        activation = subprocess.run(
            ["/usr/bin/systemctl", "show", "-p", "Listen", "ssh.socket", "sshd.socket"],
            capture_output=True, text=True,
        )
        listen.update(int(port) for port in re.findall(r":(\d+) \(Stream\)", activation.stdout))
        return not listen or "ALL" in selected or bool(listen.intersection(selected))
    if int(fields[3]) not in selected and "ALL" not in selected:
        return False
    if current:
        return True
    source = getattr(source, "ipv4_mapped", None) or source
    return not any(low <= int(source) <= high for low, high in bypass_ranges(policy, str(source.version)))


def confirm(prompt, timeout=None):
    if not sys.stdin.isatty():
        raise ValueError("confirmation requires a terminal; use --apply --commit for unattended use")
    from geofilter_ui import confirm_yes_no
    return confirm_yes_no(prompt, timeout)


def apply_candidate(args, state, snapshot, provisional, changes, *, bridge_confirmation=None):
    if not provisional:
        install(args.state_dir, state, snapshot, sync_timer=args.state_dir == STATE, changes=changes)
        print(f"applied {snapshot['release']['month']}")
        return None
    if args.state_dir != STATE:
        raise ValueError("provisional apply requires the standard state directory")
    live = owned_table() is not None
    if live and state["active"] is None:
        raise ValueError("GeoFilter table exists but no confirmed state is available")
    token = uuid.uuid4().hex
    deadline = time.monotonic() + CONFIRM_SECONDS
    subprocess.run(["/usr/bin/systemd-run", "--quiet", f"--unit=geofilter-expire-{token}",
                    f"--on-active={CONFIRM_SECONDS}s", "--timer-property=AccuracySec=1s",
                    "--property=Restart=on-failure", "--property=RestartSec=5s",
                    "/usr/bin/geofilter", "--expire", token], check=True)
    pending = dict(token=token, deadline=deadline, snapshot=snapshot, old_live=live, changes=changes)
    if bridge_confirmation is not None:
        pending["bridge_confirmation"] = bridge_confirmation
    save_state(args.state_dir, dict(state, pending=pending))
    installed = False
    try:
        replace_rules(snapshot, folder=args.state_dir, previous=state["active"] if live else None)
        installed = True
        save_state(args.state_dir, history.transition(dict(state, pending=pending), snapshot, "provisional"))
    except (OSError, ValueError, subprocess.CalledProcessError):
        old = state["active"] if live else None
        replace_rules(old, folder=args.state_dir, previous=snapshot if installed else old)
        save_state(args.state_dir, state)
        stop_expiry(token)
        raise
    return pending


def restore_pending(folder, state):
    pending = state["pending"]
    replace_rules(state["active"] if pending["old_live"] else None, folder=folder, previous=pending["snapshot"])
    restored = state["active"] if pending["old_live"] else None
    save_state(folder, history.transition(dict(state, pending=None), restored, "restored"))
    geofilter_data.reset_candidates(folder)
    print("provisional rules rolled back")


def stop_expiry(token):
    subprocess.run(["/usr/bin/systemctl", "stop", f"geofilter-expire-{token}.timer"],
                   check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def pattern_delta(old, new):
    counts = {}
    for version in ADDR_FIELDS:
        added = removed = 0
        for condition, _ in country_groups(old["policy"]).values():
            before, after = effective(old, version, condition), effective(new, version, condition)
            added += len(subtract(after, before))
            removed += len(subtract(before, after))
        counts[version] = (added, removed)
    return counts


def notify(old, new):
    mail = new["policy"]["mail"]
    if not mail or old is None:
        return
    counts = pattern_delta(old, new)
    if not any(added or removed for added, removed in counts.values()):
        return
    send_update_mail(mail, "GeoFilter IP ranges updated",
        f"Data: {old['release']['month']} -> {new['release']['month']}\n"
        + "\n".join(f"IPv{v}: +{added} -{removed} intervals" for v, (added, removed) in counts.items())
    )


def send_update_mail(mail, subject, body):
    message = EmailMessage()
    message["From"], message["To"] = mail["from"], mail["to"]
    message["Subject"] = subject
    message.set_content(body)
    with smtplib.SMTP("127.0.0.1", 25, timeout=10) as relay:
        relay.send_message(message)


def refresh(args, state):
    old = state["active"]
    if old is None:
        if args.scheduled:
            return
        raise ValueError("no confirmed policy; run --apply --audit first to start without blocking")
    if args.scheduled and (not old["policy"]["auto_update"]["enabled"] or owned_table() is None):
        return
    if old["policy"]["config_version"] in (4, 5):
        return refresh_current(args, state)
    month = old["release"]["month"]
    stamp = datetime.now(UTC).isoformat(timespec="seconds")
    try:
        release = get_release(args, old["policy"])
        if release["month"] < month:
            raise ValueError("update would replace newer data")
        version = release["month"]
        update_asn(old["policy"], version)
        # Canonical JSON comparison treats intervals loaded from disk and new tuples alike.
        unchanged = json.dumps(release, sort_keys=True) == json.dumps(old["release"], sort_keys=True)
        if unchanged and not args.force:
            save_state(args.state_dir, dict(state, update=f"{stamp} unchanged {version}"))
            print(f"unchanged {version}")
            return
        snapshot = dict(old, release=release)
        for country, families in old["release"]["countries"].items():
            for family, intervals in families.items():
                expected = sum(end - start + 1 for start, end in intervals)
                actual = sum(end - start + 1 for start, end in release["countries"][country][family])
                if expected and (4 * actual < expected or actual > 4 * expected):
                    raise ValueError(f"{country} IPv{family} coverage changed by more than a factor of four")
        if owned_table() is None:
            # Retain an explicitly stopped firewall while preparing its next startup.
            save_state(args.state_dir, dict(state, active=snapshot, previous=state["previous"] if unchanged else old,
                                            update=f"{stamp} saved {version}; firewall stopped"))
            return
        install(args.state_dir, state, snapshot, f"{stamp} installed {version}", sets_only=True)
    except (OSError, ValueError, EOFError, csv.Error, subprocess.CalledProcessError):
        save_state(args.state_dir, dict(state, update=f"{stamp} failed; kept {month}"))
        raise
    print(f"installed {version}")
    try:
        notify(old, snapshot)
    except (OSError, smtplib.SMTPException) as exc:
        save_state(args.state_dir, dict(load_state(args.state_dir),
                                        update=f"{stamp} installed {version}; mail delivery failed"))
        raise OSError(f"rules updated; loopback SMTP delivery failed: {type(exc).__name__}") from exc


def prune(folder):
    try:
        history.cleanup(folder, load_state(folder), save_state)
    except (OSError, KeyError, ValueError, TypeError) as exc:
        print(f"history cleanup deferred: {exc}", file=sys.stderr)


def collect_current(args, state, policy, *, refresh=False, readonly=False, notify=True):
    folder = args.state_dir
    active = state.get("active") or {}
    baseline = active.get("release", {})
    cloudfront = baseline.get("datasets", {}).get("cdn:cloudfront")
    last_fetch = state.get("last_fetch") or {}
    observed = last_fetch.get("datasets", {}).get("cdn:cloudfront", {}).get("publisher_version")
    # A config-only change makes a new generation around the same data, so the data identity must also count.
    same_data = (cloudfront and last_fetch.get("applied", {}).get("cdn:cloudfront") == cloudfront.get("sha256"))
    if (cloudfront and (last_fetch.get("generation") == active.get("generation") or same_data)
            and observed is not None and observed > cloudfront.get("publisher_version", -1)):
        cloudfront = dict(cloudfront, publisher_version=observed)
        baseline = dict(baseline, datasets=baseline["datasets"] | {"cdn:cloudfront": cloudfront})
    mail = active.get("policy", policy).get("mail") if notify and policy["config_version"] == 5 else None
    try:
        return geofilter_data.collect(policy, folder, args.month, args.archive, refresh=refresh,
                                      readonly=readonly, active_release=baseline, queue_alerts=bool(mail) and not readonly)
    finally:
        if mail and not readonly:
            notify_candidates(folder, mail)


def notify_candidates(folder, mail):
    outstanding = geofilter_data.pending_alerts(folder)
    if not outstanding:
        return
    lines = []
    for row in outstanding:
        prior = "retaining applied data" if row["had_applied_data"] else "no applied data"
        source = f"{row['source']} {row['version']}" if "version" in row else row["source"]
        lines.append(f"{source}: {row['status']} ({row['reason']}); {prior}; SHA256 {row['sha256']}")
        lines.append(f"largest added range: {row['largest_added']}")
    try:
        send_update_mail(mail, "GeoFilter dataset requires attention", "\n".join(lines))
    except (OSError, smtplib.SMTPException) as exc:
        print(f"abnormal dataset notification deferred: {exc}", file=sys.stderr)
        return
    geofilter_data.acknowledge_alerts(folder, outstanding)


def refresh_current(args, state):
    old = state["active"]
    folder = args.state_dir
    stamp = history.now()
    try:
        release = collect_current(args, state, old["policy"], refresh=True)
        fallback = [f"{name} ({meta['last_result']}; last success {meta['fetched_at']})"
                    for name, meta in release["datasets"].items() if meta["last_result"].startswith("fallback:")]
        warning = "refresh failed; using last good data: " + ", ".join(fallback) if fallback else ""
        detail = "; " + warning if warning else ""
        # Compare decisions before touching nft. Repacking a database changes its
        # digest but leaves the already installed generation and its object intact.
        changes = geofilter_data.delta(old["release"], release, folder, detail=old["policy"]["config_version"] == 5)
        if not changes:
            checked = dict(generation=old["generation"], datasets=release["datasets"],
                           applied={name: meta["sha256"] for name, meta in old["release"]["datasets"].items()})
            save_state(folder, dict(state, last_fetch=checked, update=f"{stamp} unchanged{detail}"))
            print("kept the active dataset generation" if warning else "no dataset changes")
        elif owned_table() is None:
            save_state(folder, dict(state, update=f"{stamp} cached; firewall stopped{detail}"))
            print("validated updated datasets; firewall is stopped")
        else:
            snapshot = dict(old, release=release)
            history.prepare(folder, snapshot, VERSION)
            install(folder, state, snapshot, f"{stamp} installed{detail}", sets_only=True, changes=changes)
            print(f"installed generation {snapshot['generation']}")
    except (OSError, ValueError, EOFError, csv.Error, subprocess.CalledProcessError) as exc:
        save_state(folder, dict(state, update=f"{stamp} failed: {exc}"))
        raise
    prune(folder)
    if warning:
        if args.scheduled:
            # The CLI reports this on stderr and systemd marks the run degraded.
            # The accepted datasets, generation and notification totals stay committed.
            raise ValueError(warning)
        print(f"Warning: {warning}", file=sys.stderr)


def policy_rows(policy):
    """Yield configured rows in evaluation order, with their effective counter selectors."""
    if "rules" not in policy:
        for protocol in PROTOCOLS:
            for port in policy["ports"][protocol]:
                yield None, "", [(protocol, port)]
        return
    remaining = {proto: set(ports) for proto, ports in policy["ports"].items()}
    for index, rule in enumerate(policy["rules"], 1):
        protocol = "TCP+UDP" if rule["protocol"] == "ALL" else rule["protocol"].upper()
        ports = "all ports" if rule["ports"] == "ALL" else ", ".join(map(str, rule["ports"]))
        targets = []
        for proto in PROTOCOLS if rule["protocol"] == "ALL" else (rule["protocol"],):
            for port in ("ALL",) if rule["ports"] == "ALL" else rule["ports"]:
                if port in remaining[proto]:
                    remaining[proto].remove(port)
                    targets.append((proto, port))
        yield index, f"rule {index} ({protocol} / {ports})", targets


def status_section(english, japanese):
    from geofilter_ui import tr
    print(f"\n[{tr(english, japanese)}]")


def status(state, detail=False):
    objects = owned_table()
    counters = {}
    if objects is None:
        from geofilter_ui import tr
        print(f"inet {TABLE}: table absent")
        print(tr("Not applied: nothing is filtered yet. A saved configuration stays inactive until you run geofilter --apply --audit (observe only) or geofilter --apply.",
                 "未適用: まだ何も制限していません。保存した設定は geofilter --apply --audit（観察のみ）または geofilter --apply を実行するまで有効になりません。"))
    else:
        print(f"inet {TABLE}: input / inbound -> {POLICY_CHAIN}, priority {PRIORITY}")
        for obj in objects:
            rule = obj.get("rule", {})
            if rule.get("chain") in (POLICY_CHAIN, DENY_CHAIN) and rule.get("comment"):
                for expr in rule["expr"]:
                    if "counter" in expr:
                        counters[rule["comment"]] = expr["counter"]
    pending = state["pending"]
    snapshot = pending["snapshot"] if pending else state["active"]
    if snapshot:
        policy = snapshot["policy"]
        if policy["config_version"] in (4, 5):
            current_status(state, snapshot, objects, detail)
            return
        mode = "audit" if snapshot["audit"] else "enforce"
        marker = " (saved, table absent)" if objects is None else " (provisional)" if pending else ""
        data_version = snapshot["release"]["month"] if policy["countries"] else "not required"
        action = "would block" if snapshot["audit"] else "block"
        print(f"mode={mode}{marker}; config={policy['config_version']}; DB-IP={data_version}")
        counter_label = "would block (audit)" if snapshot["audit"] else "blocked"
        status_section("Rules and counters", "ルールとカウンター")
        print(f"Counters: {counter_label} packets and bytes")
        for index, label, targets in policy_rows(policy):
            if index:
                print(label if targets else f"{label}: shadowed by earlier rules")
            for protocol, port in targets:
                key = f"{protocol}/{port}"
                condition, codes = block_condition(policy, protocol, port)
                count = counters.get(key)
                counter_text = (f"{count['packets']} packets, {count['bytes']} bytes {counter_label}"
                                if count is not None else "counter unavailable")
                if condition == "all":
                    scope = "all sources"
                elif condition == "except":
                    scope = f"sources outside {', '.join(codes)} (including unknown countries)"
                else:
                    scope = f"sources in {', '.join(codes)}"
                print(f"{key}: {counter_text} | {action} {scope}")
        print("default: pass")
        if policy["tor"]["block"] and any(policy["ports"].values()):
            print(f"Tor exit nodes: {action} on target ports")
        local = "pass" if policy.get("allow_local_networks", False) else "evaluate rules"
        print(f"exception ranges: {sum(map(len, policy['exceptions'].values()))}; local networks: {local}")
        status_section("Updates", "更新状況")
        print(f"last update: {state['update'] or 'none'}")


def current_status(state, snapshot, objects, detail):
    policy = snapshot["policy"]
    mode, rows = ordered_policy.live_rows(snapshot, objects)
    print(f"mode={mode}; config={policy['config_version']}; generation={snapshot['generation']}" + (" (provisional)" if state["pending"] else ""))
    counts = ordered_policy.counter_values(objects)
    status_section("Rules in evaluation order", "ルールの評価順")
    for n, row in enumerate(policy["rules"], 1):
        action = "would block" if row["action"] == "block" and snapshot["audit"] else row["action"]
        count = counts.get(f"rule:{n}")
        value = f"{count['packets']} packets, {count['bytes']} bytes" if count else "unavailable"
        print(f"{ordered_policy.label(n, row)} | {action}: {value}")
    print("default: pass (no matching rule)")
    status_section("Port counters", "ポート別のカウンター")
    for key, received, denied in rows:
        print(f"{key}: received={received}; {'would block' if snapshot['audit'] else 'blocked'}={denied} packets")
    last_fetch = state.get("last_fetch", {})
    datasets = (last_fetch["datasets"] if last_fetch.get("generation") == snapshot["generation"]
                else snapshot["release"]["datasets"])
    status_section("Filter data", "使用データ")
    print(", ".join(datasets) or "none")
    status_section("Updates", "更新状況")
    print(f"last update: {state['update'] or 'none'}")
    for name, data in datasets.items():
        if detail or data['last_result'].startswith("fallback:"):
            print(f"{name}: last successful fetch={data['fetched_at']}; records={data['counts']}; result={data['last_result']}")


def diagnose_priority():
    chains = json.loads(nft("-j", "list", "chains"))["nftables"]
    first = True
    for obj in chains:
        chain = obj.get("chain", {})
        if (chain.get("hook") == "input" and chain.get("table") != TABLE
                and chain.get("family") in {"inet", "ip", "ip6"}):
            if first:
                status_section("Other input chains (priority)", "ほかの入力チェーン（優先度）")
                first = False
            label = "WARNING: equal priority" if chain["prio"] == PRIORITY else "other input chain"
            print(f"{label}: {chain['family']} {chain['table']} {chain['name']} ({chain['prio']})")


def network_result(snapshot, network, protocol, port, *, display_rule=None):
    if snapshot["policy"]["config_version"] in (4, 5):
        return ordered_policy.format_decision(snapshot, network, protocol, port, display_rule=display_rule)
    policy, release = snapshot["policy"], snapshot["release"]
    version = str(network.version)
    span = [(int(network.network_address), int(network.broadcast_address))]
    tor = release["tor"][version]
    tor_match = bool(subtract(span, tor) != span)
    data_version = release["month"] if policy["countries"] else "not required"
    details = f"config={policy['config_version']} DB-IP={data_version}"
    if policy["tor"]["enabled"]:
        details += f" Tor exit match={'yes' if tor_match else 'no'}"
    if not port_targeted(policy, protocol, port):
        return f"out of scope (port); {details}"
    if "rules" in policy:
        details += f"; rule {matching_rule(policy, protocol, port)}"
    if network.subnet_of(LOOPBACK_NETWORKS[network.version]):
        details += "; allow on lo (loopback)"
    condition = block_condition(policy, protocol, port)
    remaining = span
    reasons = []
    labels = [("exception", policy["exceptions"][version]), ("local network", local_ranges(policy, version))]
    if policy["tor"]["block"]:
        labels.append(("Tor exit", tor))
    labels.extend((code, release["countries"][code][version]) for code in condition[1])
    for label, intervals in labels:
        leftover = subtract(remaining, intervals)
        if leftover != remaining:
            reasons.append(label)
        remaining = leftover
    if remaining:
        reasons.append({"all": "all sources", "except": "outside allowed countries",
                        "country": "outside blocked countries"}[condition[0]])
    permitted = subtract(span, effective(snapshot, version, condition))
    if not permitted:
        decision = "allow"
    elif permitted != span:
        decision = "mixed (allow / would block)" if snapshot["audit"] else "mixed (allow / block)"
    else:
        decision = "would block (audit)" if snapshot["audit"] else "block"
    return f"{decision} ({', '.join(reasons)}); {details}"


def candidate_release(args, state, policy, *, readonly=False):
    if policy["config_version"] in (4, 5):
        return collect_current(args, state, policy, readonly=readonly)
    old = state["active"]
    if old and not args.month:
        release = old["release"]
        if (set(policy["countries"]) <= release["countries"].keys()
                and (not policy["tor"]["enabled"] or old["policy"]["tor"]["enabled"])):
            return dict(release, countries={code: release["countries"][code] for code in policy["countries"]},
                        tor=release["tor"] if policy["tor"]["enabled"] else {v: [] for v in ADDR_FIELDS})
    release = get_release(args, policy)
    if old and release["month"] < old["release"]["month"]:
        raise ValueError("candidate uses older IP data")
    return release


def print_network_results(title, snapshot, network, protocol, port):
    if port is not None:
        print(f"{title}:", network_result(snapshot, network, protocol, port))
        return
    print(f"{title}:")
    policy = snapshot["policy"]
    if policy["config_version"] in (4, 5):
        for proto in (protocol,) if protocol else PROTOCOLS:
            for number in policy["ports"][proto]:
                label = "other ports" if number == "ALL" else str(number)
                print(f"  {proto}/{label}: {network_result(snapshot, network, proto, number)}")
            if "ALL" not in policy["ports"][proto]:
                print(f"  {proto}/other ports: pass (no matching rule)")
        return
    for index, label, targets in policy_rows(policy):
        if not targets:
            if protocol is None or policy["rules"][index - 1]["protocol"] in (protocol, "ALL"):
                print(f"  {label}: shadowed by earlier rules")
            continue
        for transport in (protocol,) if protocol else PROTOCOLS:
            ports = [value for proto, value in targets if proto == transport]
            if not ports:
                continue
            wildcard = "all ports" if policy["ports"][transport] == ["ALL"] else "remaining ports"
            selector = ",".join(wildcard if value == "ALL" else str(value) for value in ports)
            print(f"  {transport}/{selector}: {network_result(snapshot, network, transport, ports[0])}")
    for transport in (protocol,) if protocol else PROTOCOLS:
        targets = policy["ports"][transport]
        if "ALL" not in targets and len(targets) < 65535:
            print(f"  {transport}/other ports: pass (no matching rule)")


def check_network(args, state):
    network = ipaddress.ip_network(args.check_network, strict=False)
    if network.overlaps(LOOPBACK_NETWORKS[network.version]):
        from geofilter_ui import tr
        print(tr("On lo: pass before individual rules. Below: new inbound on non-lo.",
                 "lo 経由なら個別ルールの前で通過します。以下は lo 以外からの新規受信です。"))
    if getattr(args, "generation", None):
        snapshot = history.replay(args.state_dir, args.generation, read_config)
        print_network_results(f"Historical policy {args.generation}", snapshot, network, args.protocol, args.port)
        return
    active = state["active"]
    live = state["pending"]["snapshot"] if state["pending"] else active
    if live:
        title = "Active policy" if owned_table() is not None else "Saved policy (table absent)"
        print_network_results(title, live, network, args.protocol, args.port)
        if live.get("generation"):
            print(f"generation: {live['generation']}")
    else:
        print("No confirmed policy")
    policy = read_config(args.config, require_current=True)
    if live and json.dumps(policy, sort_keys=True) == json.dumps(live["policy"], sort_keys=True):
        return
    if args.port is not None and not port_targeted(policy, args.protocol, args.port):
        print(f"Candidate: out of scope (port); config={policy['config_version']}")
        return
    transports = (args.protocol,) if args.protocol else PROTOCOLS
    if not any(policy["ports"][proto] for proto in transports):
        print("Candidate:")
        for proto in transports:
            print(f"  {proto}/all ports: pass (no matching rule)")
        return
    updated = candidate_release(args, state, policy, readonly=True)
    candidate = dict(policy=policy, release=updated, audit=False)
    print_network_results("Candidate", candidate, network, args.protocol, args.port)


def export_bridge(args, state):
    import geofilter_bridge_export as export

    snapshot = state["pending"]["snapshot"] if state["pending"] else state["active"]
    objects = owned_table()
    table_present = objects is not None
    if snapshot and snapshot["policy"]["config_version"] in (4, 5) and table_present:
        live = dict(status="provisional" if state["pending"] else "active",
                    mode="audit" if snapshot["audit"] else "enforce",
                    generation=snapshot["generation"], **export.summarize(snapshot["policy"]))
    else:
        live = {"status": "inactive"}
    saved_policy = None
    try:
        saved_policy = read_config(args.config, require_current=True)
        saved = dict(status="saved", **export.summarize(saved_policy))
    except FileNotFoundError:
        saved = {"status": "missing"}
    except ValueError:
        saved = {"status": "invalid"}
    report = export.payload(args.node_id, geofilter_traffic.read(args.state_dir), live, saved)
    manifest_version = None
    if live.get("generation") and re.fullmatch(r"[a-f0-9]{20}", live["generation"]):
        try:
            manifest = args.state_dir / "generations" / live["generation"] / "manifest.json"
            manifest_version = json.loads(manifest.read_text())["version"]
        except (OSError, ValueError, KeyError):
            pass
    report["operations"] = export.operations(
        VERSION, state, snapshot, live, saved, table_present, manifest_version=manifest_version,
        fetch_attempts=geofilter_data.attempts(args.state_dir),
        traffic=report["days"].get(datetime.now().astimezone().date().isoformat()),
        configuration_drift=(snapshot["policy"] != saved_policy if "generation" in live and saved_policy else None),
    )
    if "generation" in live and geofilter_traffic.metric_rows(snapshot, objects)[2]:
        report["operations"]["diagnostics"].append("kernel_counter_layout_incomplete")
    if getattr(args, "include_firewall", False):
        ruleset = json.loads(nft("-j", "-t", "list", "ruleset"))["nftables"]
        if len(json.dumps(ruleset, ensure_ascii=True).encode("ascii")) > 1024 * 1024:
            raise ValueError("firewall export exceeds 1 MiB")
        report["firewall"] = ruleset
    export.publish(args.bridge_export, args.export_group, report)


def dispatch(args, state):
    folder, old = args.state_dir, state["active"]
    if getattr(args, "bridge_export", None):
        return export_bridge(args, state)
    if getattr(args, "collect_traffic", False):
        snapshot = state["pending"]["snapshot"] if state["pending"] else old
        geofilter_traffic.observe(folder, snapshot, owned_table() if snapshot else None)
        return None
    if getattr(args, "notify_daily", False):
        return history.deliver(folder, state, send_update_mail, save_state)
    if args.expire:
        if state["pending"] and state["pending"]["token"] == args.expire:
            restore_pending(folder, state)
        return None
    if args.restore or args.shutdown:
        snapshot = old if args.restore else None
        live = state["pending"]["snapshot"] if state["pending"] else old
        replace_rules(snapshot, ignore_foreign=snapshot is None, folder=folder, previous=live)
        save_state(folder, history.transition(dict(state, pending=None), snapshot, "restored" if args.restore else "stopped"))
        if state["pending"]:
            geofilter_data.reset_candidates(folder)
            stop_expiry(state["pending"]["token"])
        return None
    if state["pending"]:
        raise ValueError("a provisional change is awaiting confirmation or expiry; "
                         "if its timer was lost at reboot, run geofilter --restore to restore the "
                         "last confirmed policy, or geofilter --shutdown to stop filtering")
    if getattr(args, "approve_candidate", None):
        source, digest = args.approve_candidate
        geofilter_data.approve_candidate(folder, source, digest)
        print(f"approved {source} {digest}; run --apply or --update to activate")
        return None
    if args.apply:
        policy = read_config(args.config, require_current=True)
        if getattr(args, "expected_source", policy["source"]) != policy["source"]:
            import geofilter_ui
            raise ValueError(geofilter_ui.tr("Configuration changed after preview. Review it again.",
                                             "確認後に設定が変更されました。もう一度確認してください。"))
        release = candidate_release(args, state, policy)
        snapshot = dict(policy=policy, release=release, audit=args.audit)
        changes = {}
        if old and old.get("generation"):
            changes = geofilter_data.delta(old["release"], release, folder, detail=policy["config_version"] == 5)
        if old and old.get("generation") and old["policy"] == policy and old["audit"] == args.audit and not changes:
            snapshot = old
        else:
            history.prepare(folder, snapshot, VERSION)
        diagnose_priority()
        risky = not args.commit and (getattr(args, "require_provisional", False) or management_warning(policy))
        if risky and not getattr(args, "easy_setup", False):
            from geofilter_ui import tr
            if not confirm(tr(f"SSH access is uncertain. Apply provisionally within {CONFIRM_SECONDS}s?",
                              f"SSH 接続を維持できるか不明です。仮適用しますか？（回答期限 {CONFIRM_SECONDS} 秒）"),
                           timeout=CONFIRM_SECONDS):
                raise ValueError("apply cancelled")
        result = apply_candidate(args, state, snapshot, risky, changes if policy["config_version"] == 5 else {})
        if result is None:
            prune(folder)
        return result
    if args.rollback:
        if not state["previous"]:
            raise ValueError("no previous confirmed policy")
        geofilter_data.reset_candidates(folder)
        install(folder, state, state["previous"], sync_timer=folder == STATE)
        prune(folder)
        print(f"rolled back to {state['previous']['release']['month']}")
    else:
        refresh(args, state)
    return None


def bridge_control(args):
    import socket
    import geofilter_control as control
    import geofilter_operations as operations

    if not args.node_id or not control.IDENTIFIER.fullmatch(args.node_id):
        raise ValueError("provide the node ID for bridge control")

    def execute(request):
        if args.bridge_capture:
            return operations.capture_request(args, request)
        if isinstance(request, dict) and "parameters" in request:
            return operations.dispatch(args, request, globals())
        with (args.state_dir / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            state = load_state(args.state_dir)
            control.recover(args.state_dir, state, globals())
            return control.change(args, request, state, globals())

    with socket.socket(fileno=os.dup(0)) as channel:
        control.respond(channel, args.bridge_peer_uid, execute)


def main():
    if "--globalping" in sys.argv[1:]:
        import geofilter_globalping
        sys.exit(geofilter_globalping.run(VERSION, globalping_sample))
    if "--simulate" in sys.argv[1:]:
        import geofilter_simulate
        args = geofilter_simulate.arguments(CONFIG, STATE, load_settings)
        with shared_state_lock(args.state_dir):
            state = {} if args.generation else load_state(args.state_dir)
            return geofilter_simulate.run(args, state, read_config, owned_table)
    if Path(sys.argv[0]).name == "geoip-web.py" and sys.argv[1:] and sys.argv[1] in ("update", "load", "rollback"):
        legacy_main()
        return
    from geofilter_ui import tr
    parser = argparse.ArgumentParser(description=__doc__, epilog=tr(
        "--simulate --from=SOURCE  Show which inbound rule matches a source. See --simulate --help for examples. "
        "--globalping [--detail]  Check one TCP port worldwide (interactive, public results).",
        "--simulate --from=送信元  どの受信ルールに一致するかを調べます。例は --simulate --help。"
        "--globalping [--detail]  世界各地から指定ポートへの TCP 接続を確認します（対話専用、結果は公開）。"))
    parser.add_argument("-v", "--version", action="version", version=f"GeoFilter {VERSION}")
    operations = parser.add_mutually_exclusive_group(required=True)
    operations.add_argument("--status", action="store_true", help="show kernel and saved policy")
    parser.add_argument("--detail", action="store_true", help="show fetch details and changed IP ranges with --status")
    operations.add_argument("--check-network", metavar="IP_OR_CIDR", help="explain an inbound decision")
    operations.add_argument("--verify-googlebot", metavar="IP", help="verify a common Google crawler by reverse and forward DNS")
    operations.add_argument("--apply", action="store_true", help="validate and apply the configuration")
    operations.add_argument("--update", action="store_true", help="refresh the confirmed policy's datasets")
    operations.add_argument("--rollback", action="store_true", help="restore the previous confirmed policy")
    for name in ("restore", "shutdown", "scheduled"):
        operations.add_argument(f"--{name}", action="store_true", help=argparse.SUPPRESS)
    operations.add_argument("--expire", help=argparse.SUPPRESS)
    operations.add_argument("--easy-setup", action="store_true", help="configure services interactively")
    operations.add_argument("--live-audit", action="store_true", help="watch the current packet counters")
    operations.add_argument("--traffic-history", action="store_true", help="show the saved daily traffic counts")
    operations.add_argument("--collect-traffic", action="store_true", help="save a sample of the current packet counters")
    operations.add_argument("--approve-candidate", nargs=2, metavar=("SOURCE", "SHA256"),
                            help="approve one held source candidate for the next apply/update")
    operations.add_argument("--bridge-control", action="store_true", help=argparse.SUPPRESS)
    operations.add_argument("--bridge-capture", action="store_true", help=argparse.SUPPRESS)
    operations.add_argument("--bridge-recover", action="store_true", help=argparse.SUPPRESS)
    operations.add_argument("--bridge-review", metavar="DIGEST",
                            help="show the local preview of a geofilterd configuration operation")
    operations.add_argument("--bridge-approve", nargs=2, metavar=("ACTION", "DIGEST"),
                            help="approve one geofilterd configuration operation locally")
    parser.add_argument("--bridge-peer-uid", type=int, help=argparse.SUPPRESS)
    operations.add_argument("--bridge-export", type=Path, metavar="FILE",
                            help="write a sanitized report for the optional MCP Bridge")
    parser.add_argument("--node-id", help="explicit ID for --bridge-export")
    parser.add_argument("--export-group", type=int, metavar="GID", help="read group for --bridge-export")
    parser.add_argument("--include-firewall", action="store_true",
                        help="include all nftables rules in the protected Bridge export")
    operations.add_argument("--notify-daily", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--answers", type=Path, help="answers file for --easy-setup")
    parser.add_argument("--generation", help="replay --check-network for a retained generation")
    parser.add_argument("--days", type=int, help="number of days to show with --traffic-history (default 7)")
    parser.add_argument("--port", type=int, help="destination port for --check-network (omit to list rules)")
    parser.add_argument("--protocol", choices=PROTOCOLS, help="transport to check (with --port, defaults to tcp)")
    parser.add_argument("--audit", action="store_true", help="count candidates without dropping packets")
    parser.add_argument("--commit", action="store_true", help="confirm --apply without a recovery timer")
    parser.add_argument("--force", action="store_true", help="reapply even if datasets are unchanged")
    parser.add_argument("--config", type=Path, help=f"use a configuration other than {CONFIG}")
    parser.add_argument("--month", help="select a DB-IP release for bootstrap or testing")
    parser.add_argument("--archive", type=Path, help="use a saved DB-IP CSV gzip")
    parser.add_argument("--state-dir", type=Path, default=STATE, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.detail and not args.status:
        parser.error("--detail requires --status")
    if args.include_firewall and args.bridge_export is None:
        parser.error("--include-firewall requires --bridge-export")
    if args.bridge_export is not None:
        if (not args.bridge_export.is_absolute() or not args.node_id or args.export_group is None or args.export_group <= 0
                or args.bridge_peer_uid is not None):
            parser.error("--bridge-export requires an absolute path, --node-id and a positive --export-group, "
                         "and does not take --bridge-peer-uid")
    elif args.bridge_control or args.bridge_capture:
        if not args.node_id or args.bridge_peer_uid is None or args.bridge_peer_uid <= 0 or args.export_group is not None:
            parser.error("--bridge-control requires --node-id and a positive --bridge-peer-uid")
    elif args.node_id is not None or args.export_group is not None or args.bridge_peer_uid is not None:
        parser.error("bridge options require --bridge-export or --bridge-control")
    if args.answers and not args.easy_setup:
        parser.error("--answers requires --easy-setup")
    if args.generation and not args.check_network:
        parser.error("--generation requires --check-network")
    if args.days is not None and (not args.traffic_history or not 1 <= args.days <= geofilter_traffic.RETENTION_DAYS):
        parser.error("--days requires --traffic-history and must be between 1 and 365")
    if args.port is not None and not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if not args.check_network and (args.port is not None or args.protocol):
        parser.error("--port and --protocol require --check-network")
    if (args.commit or args.audit) and not args.apply:
        parser.error("--commit and --audit require --apply")
    if args.force and not args.update:
        parser.error("--force requires --update")
    if (args.month or args.archive) and not (args.apply or args.update):
        parser.error("--month and --archive require --apply or --update")
    if args.archive and not args.month:
        parser.error("--archive requires --month")
    if args.port is not None and args.protocol is None:
        args.protocol = "tcp"
    if args.verify_googlebot:
        print(geofilter_data.googlebot_hostname(args.verify_googlebot))
        return
    if args.traffic_history:
        with shared_state_lock(args.state_dir):
            geofilter_traffic.show(args.state_dir, args.days or 7)
        return
    args.config = args.config or (LEGACY_CONFIG if not CONFIG.exists() and LEGACY_CONFIG.exists() else CONFIG)
    if args.status:
        with shared_state_lock(args.state_dir):
            state = load_state(args.state_dir)
            status(state, args.detail)
            active = state.get("active") or {}
            source = active.get("policy", {}).get("source")
            if source is not None and (not args.config.exists() or config_source(args.config) != source):
                print("\nconfiguration file differs from the confirmed policy")
            attempts = geofilter_data.attempts(args.state_dir)
            if not args.detail:
                attempts = {key: info for key, info in attempts.items()
                            if info["last_result"].startswith(("fallback:", "not applied:"))}
            if attempts:
                status_section("Last fetch attempts", "直近の取得結果")
                for key, info in attempts.items():
                    if args.detail:
                        print(f"{key}: last attempt {json.dumps(info, ensure_ascii=False)}")
                    else:
                        print(f"{key}: {info['last_attempt']} {info['last_result']}; last success={info['fetched_at']}")
            candidates = geofilter_data.candidates(args.state_dir)
            if candidates:
                status_section("Update candidates", "保留・拒否された更新候補")
                for key, row in candidates.items():
                    source = f"{key} {row['version']}" if "version" in row else key
                    print(f"{source}: {row['status']} {row['reason']}; SHA256 {row['sha256']}; approved={row['approved']}")
                    if args.detail:
                        if "publisher_version" in row:
                            print(f"AWS syncToken={row['publisher_version']} notification MD5={row['aws_notification_md5']}")
                        print(f"added={row['added']} removed={row['removed']} largest_added={row['largest_added']}")
            diagnose_priority()
        return
    if args.live_audit:
        import geofilter_ui
        geofilter_ui.live_audit(lambda: live_sample(args.state_dir))
        return
    if args.check_network:
        with shared_state_lock(args.state_dir):
            check_network(args, load_state(args.state_dir))
        return
    if os.geteuid():
        parser.error("run as root")
    os.umask(0o077)
    args.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if args.bridge_control or args.bridge_capture:
        return bridge_control(args)
    if args.bridge_approve or args.bridge_recover or args.bridge_review:
        import geofilter_control as control

        with (args.state_dir / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if args.bridge_recover:
                control.recover(args.state_dir, load_state(args.state_dir), globals())
            elif args.bridge_review:
                print(json.dumps(control.review(args.state_dir, args.bridge_review), indent=2))
            else:
                control.approve(args.state_dir, *args.bridge_approve, atomic_write)
                print("GeoFilter approval recorded for one execution within 300 seconds.")
        return
    if args.easy_setup:
        return setup(args)
    return run_operation(args)


@contextmanager
def shared_state_lock(folder, *, wait=True):
    try:
        lock = (folder / "lock").open("r")
    except FileNotFoundError:
        yield
    else:
        with lock:
            fcntl.flock(lock, fcntl.LOCK_SH if wait else fcntl.LOCK_SH | fcntl.LOCK_NB)
            yield


def globalping_sample(port: int = 443) -> tuple | None:
    if type(port) is not int or not 1 <= port <= 65535:
        return None
    # Don't delay a provisional rollback while waiting for a network measurement.
    with shared_state_lock(STATE, wait=False):
        state = load_state(STATE)
        pending = state.get("pending")
        active = pending["snapshot"] if pending else state.get("active")
        if not active or active["policy"]["config_version"] not in (4, 5):
            return None
        # An ALL counter also includes other destinations, so it cannot measure this port.
        if port not in active["policy"]["ports"].get("tcp", []):
            return None
        objects = owned_table(timeout=1)
        if not objects:
            return None
        handle = next((o["table"].get("handle") for o in objects if "table" in o), None)
        boot = geofilter_traffic.BOOT_ID.read_text().strip()
        mode, rows = ordered_policy.live_rows(active, objects)
        for key, received, denied in rows:
            if key == f"tcp/{port}" and boot and active.get("generation") and all(
                    type(n) is int and 0 <= n <= geofilter_traffic.COUNTER_MAX for n in (handle, received, denied)):
                identity = (mode, bool(pending), boot, handle, active["generation"],
                            geofilter_traffic.config_revision(active["policy"]), key)
                return identity, received, denied
    return None


@lru_cache(maxsize=2)
def live_metadata(folder, inode, modified):
    state = load_state(folder)
    snapshot = state["pending"]["snapshot"] if state.get("pending") else state.get("active")
    if not snapshot or snapshot["policy"]["config_version"] not in (4, 5):
        return None
    return {"audit": snapshot["audit"], "policy": {"ports": snapshot["policy"]["ports"]}}


def live_sample(folder):
    with shared_state_lock(folder):
        try:
            st = (folder / "state.json").stat()
        except FileNotFoundError:
            return "inactive", []
        snapshot = live_metadata(folder, st.st_ino, st.st_mtime_ns)
        return ordered_policy.live_rows(snapshot, owned_table()) if snapshot else ("inactive", [])


def setup(args):
    import geofilter_ui as ui
    expected_source = None
    def preview(path, address, port):
        nonlocal expected_source
        policy = read_config(path, require_current=True)
        expected_source = policy["source"]
        if not address:
            return None
        with (args.state_dir / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            release = candidate_release(args, load_state(args.state_dir), policy, readonly=True)
        snapshot = dict(policy=policy, release=release, audit=False)
        return ordered_policy.decision(snapshot, ipaddress.ip_network(address), "tcp", port)[0][0]

    def apply(path, mode, ssh_changed):
        operation = argparse.Namespace(**vars(args))
        operation.apply, operation.config, operation.audit = True, path, mode == "audit"
        operation.require_provisional = ssh_changed and not operation.audit
        operation.expected_source = expected_source
        operation.commit = operation.audit
        run_operation(operation)
        return True

    return ui.easy_setup(args.config, parse=load_settings, preview=preview, apply=apply,
                         counters=lambda: live_sample(args.state_dir), send_mail=send_update_mail, answers=args.answers)


def run_operation(args):
    with (args.state_dir / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            state = load_state(args.state_dir)
            if args.shutdown:
                if not isinstance(state, dict) or not {"active", "previous", "pending", "update"} <= state.keys():
                    raise ValueError("invalid state fields")
                if any(s is not None and (not isinstance(s, dict) or not {"policy", "release", "audit"} <= s.keys())
                       for s in (state["active"], state["previous"])):
                    raise ValueError("invalid saved policy")
                if state["pending"] is not None and (not isinstance(state["pending"], dict) or
                        not re.fullmatch("[0-9a-f]{32}", str(state["pending"].get("token", "")))):
                    raise ValueError("invalid provisional token")
                if not isinstance(state.get("activity", []), list):
                    raise ValueError("invalid generation history")
        except ValueError as exc:
            if not args.shutdown:
                raise
            replace_rules(None, ignore_foreign=True)
            print(f"Warning: shutdown with unreadable GeoFilter state ({exc}); "
                  f"kept {args.state_dir / 'state.json'} for inspection", file=sys.stderr)
            return
        pending = dispatch(args, state)
    if pending:
        remaining = pending["deadline"] - time.monotonic()
        import geofilter_ui
        accepted = geofilter_ui.confirm_ssh(remaining, CONFIRM_SECONDS)
        with (args.state_dir / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            state = load_state(args.state_dir)
            if not state["pending"] or state["pending"]["token"] != pending["token"]:
                raise ValueError("provisional rules have already rolled back")
            if not accepted or time.monotonic() >= pending["deadline"]:
                restore_pending(args.state_dir, state)
                stop_expiry(pending["token"])
                raise ValueError("provisional apply not confirmed")
            confirmed = pending["snapshot"]
            try:
                confirm_state(args.state_dir, state, confirmed, sync_timer=True, changes=pending.get("changes"))
            except (OSError, subprocess.CalledProcessError):
                restore_pending(args.state_dir, state)
                stop_expiry(pending["token"])
                raise
            stop_expiry(pending["token"])
            prune(args.state_dir)
            print("provisional rules confirmed")


if __name__ == "__main__":
    try:
        main()
    except (OSError, EOFError, TypeError, ValueError, csv.Error, subprocess.CalledProcessError) as exc:
        print(f"geofilter: {exc}", file=sys.stderr)
        sys.exit(1)
