"""Verified data sources and last-known-good datasets for ordered rules."""
import csv
import gzip
import hashlib
import http.client
import io
import ipaddress
import json
import os
import re
import socket
import ssl
import tempfile
import time
import stat
import zlib
import urllib.error
import urllib.request
from urllib.parse import urlsplit
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Iterator

import geofilter_dbip as dbip

LIMIT = 32 * 1024 * 1024
EXPANDED = 128 * 1024 * 1024
MIN_ROWS = 100_000
PROVIDER_CHANGE_PERCENT = 25
AI_FEEDS = {
    "ai:openai-search": "https://openai.com/searchbot.json",
    "ai:openai-user": "https://openai.com/chatgpt-user.json",
    "ai:google-agent": "https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json",
    "crawler:google-common": "https://developers.google.com/static/crawling/ipranges/common-crawlers.json",
    "crawler:bingbot": "https://www.bing.com/toolbox/bingbot.json",
}
URLS = {
    **AI_FEEDS,
    "cdn:cloudflare": "https://api.cloudflare.com/client/v4/ips",
    "cdn:fastly": "https://api.fastly.com/public-ip-list",
    "cdn:cloudfront": "https://ip-ranges.amazonaws.com/ip-ranges.json",
    "tor": "https://check.torproject.org/torbulkexitlist",
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("unexpected redirect from dataset provider")


def download(url: str) -> bytes:
    target = urlsplit(url)
    if target.scheme != "https" or not target.hostname or target.username is not None or target.fragment:
        raise ValueError("dataset URL must be HTTPS without credentials or a fragment")
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    deadline = time.monotonic() + 90
    data = bytearray()
    request = urllib.request.Request(url, headers={"User-Agent": "GeoFilter/0.6"})
    with opener.open(request, timeout=10) as response:
        while chunk := response.read1(65536):
            data.extend(chunk)
            if len(data) > LIMIT or time.monotonic() > deadline:
                raise ValueError("dataset transfer limit exceeded")
    return bytes(data)


def googlebot_hostname(value: str) -> str:
    address = ipaddress.ip_address(value)
    if not address.is_global or address.is_multicast or "%" in value:
        raise ValueError("Googlebot verification requires a public IP address")
    try:
        name = socket.gethostbyaddr(str(address))[0].rstrip(".").lower()
        if not re.fullmatch(r"(?:crawl-[a-z0-9-]+\.googlebot\.com|geo-crawl-[a-z0-9-]+\.geo\.googlebot\.com)", name):
            raise ValueError("PTR does not identify a common Google crawler")
        family = socket.AF_INET if address.version == 4 else socket.AF_INET6
        results = socket.getaddrinfo(name + ".", None, family, socket.SOCK_STREAM)
    except OSError as error:
        raise ValueError("Googlebot DNS verification failed") from error
    if not any(ipaddress.ip_address(item[4][0]) == address for item in results):
        raise ValueError("Googlebot forward lookup does not include the supplied IP")
    return name


def unique_json_pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field in provider JSON")
        result[key] = value
    return result


def provider_json(raw: bytes) -> dict:
    doc = json.loads(raw, object_pairs_hook=unique_json_pairs)
    if not isinstance(doc, dict):
        raise ValueError("provider JSON must contain an object")
    return doc


def cloudfront_version(raw: bytes) -> int:
    token = provider_json(raw).get("syncToken")
    if not isinstance(token, str) or not re.fullmatch(r"[0-9]{1,19}", token):
        raise ValueError("invalid AWS publication syncToken")
    return int(token)


def previous_cloudfront_version(folder: Path, dataset: dict) -> int | None:
    if "publisher_version" in dataset:
        return dataset["publisher_version"]
    if dataset:
        try:
            return cloudfront_version(load_object(folder, dataset["sha256"]))
        except (OSError, ValueError, KeyError):
            # Older installations could accept CloudFront data without a publication token.
            pass
    return None


def read(path: Path, limit: int = LIMIT) -> bytes:
    def opener(name, flags):
        return os.open(name, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with open(path, "rb", opener=opener) as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("expected a regular dataset file")
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("dataset too large")
    return raw


def replace(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            temp = Path(stream.name)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        if hasattr(os, "O_DIRECTORY"):
            parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def load_object(folder, digest):
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("invalid dataset digest")
    data = read(Path(folder) / "objects" / digest)
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("dataset object digest mismatch")
    return data


def check_path(path):
    if not path.is_absolute() or ".." in path.parts or path.resolve() != path:
        raise ValueError(f"unsafe dataset path: {path}")
    for item in (path, *path.parents):
        if item.exists():
            info = item.stat()
            if hasattr(os, "geteuid") and (info.st_uid not in (0, os.geteuid()) or
                    info.st_mode & 0o022 and not (item != path and info.st_mode & stat.S_ISVTX)):
                raise ValueError(f"unsafe dataset path permissions: {item}")
            if item == path and not stat.S_ISREG(info.st_mode):
                raise ValueError(f"dataset path must be a regular file: {item}")


def csv_bytes(raw: bytes) -> Iterator[bytes]:
    size = 0
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        while line := stream.readline(1 << 16):
            size += len(line)
            if size > EXPANDED or len(line) == 1 << 16:
                raise ValueError("expanded database or CSV line exceeds size limit")
            yield line


def csv_lines(raw: bytes) -> Iterator[str]:
    for index, line in enumerate(csv_bytes(raw)):
        yield line.decode("utf-8-sig" if index == 0 else "utf-8")


def db_rows(raw, kind):
    ends = {4: -1, 6: -1}
    rows = 0
    last_family = 4
    for row in csv.reader(csv_lines(raw), strict=True):
        if len(row) != (3 if kind == "country" else 4):
            raise ValueError("invalid database column count")
        low, high = map(ipaddress.ip_address, row[:2])
        family = low.version
        if (high.version != family or high < low or family < last_family
                or int(low) <= ends[family]):
            raise ValueError("invalid or overlapping address range")
        if kind == "country":
            label = row[2]
            if not re.fullmatch("[A-Z]{2}", label):
                raise ValueError("invalid country code")
        else:
            if not re.fullmatch("[0-9]{1,10}", row[2]) or int(row[2]) > 4294967295:
                raise ValueError("invalid ASN")
            label = f"AS{int(row[2])}"
        ends[family] = int(high)
        last_family = family
        rows += 1
        yield family, int(low), int(high), label
    if rows < MIN_ROWS or min(ends.values()) < 0:
        raise ValueError("incomplete database")


def prefixes(kind, raw, *, legacy=False):
    if kind == "tor":
        addresses = [ipaddress.ip_address(line.strip()) for line in raw.decode("ascii").splitlines() if line.strip()]
        if any("%" in str(ip) or not ip.is_global or ip.is_multicast for ip in addresses):
            raise ValueError("unexpected non-public exit address")
        return [ipaddress.ip_network(ip) for ip in addresses]
    doc = provider_json(raw)
    if kind == "cdn:cloudflare":
        if doc.get("success") is not True:
            raise ValueError("Cloudflare returned an error")
        groups = [doc["result"]["ipv4_cidrs"], doc["result"]["ipv6_cidrs"]]
    elif kind == "cdn:fastly":
        groups = [doc["addresses"], doc["ipv6_addresses"]]
    elif kind == "cdn:cloudfront":
        groups = [[entry[field] for entry in doc[key] if entry["service"] == "CLOUDFRONT_ORIGIN_FACING"]
                  for key, field in (("prefixes", "ip_prefix"), ("ipv6_prefixes", "ipv6_prefix"))]
    elif kind in AI_FEEDS:
        entries = doc["prefixes"]
        if not isinstance(entries, list):
            raise ValueError("invalid prefixes list")
        groups = [[], []]
        for entry in entries:
            if not isinstance(entry, dict) or ("ipv4Prefix" in entry) == ("ipv6Prefix" in entry):
                raise ValueError("invalid provider prefix record")
            if "ipv4Prefix" in entry:
                groups[0].append(entry["ipv4Prefix"])
            else:
                groups[1].append(entry["ipv6Prefix"])
    else:
        raise ValueError(f"unknown dataset: {kind}")
    result = []
    for version, group in zip((4, 6), groups):
        if not isinstance(group, list):
            raise ValueError("invalid provider address family")
        if legacy and not group and (kind != "cdn:cloudfront" or version == 4):
            raise ValueError("missing provider address family")
        for value in group:
            if not isinstance(value, str) or "%" in value or "/" not in value:
                raise ValueError("invalid provider CIDR")
            network = ipaddress.ip_network(value)
            if network.version != version:
                raise ValueError("invalid provider range")
            if legacy and (network.prefixlen == 0 or not network.is_global or network.is_multicast):
                raise ValueError("invalid provider range")
            result.append(network)
    if not result:
        raise ValueError("empty provider list")
    return result


def decode(kind, raw, atoms, *, legacy=False):
    selected = {a: {"4": [], "6": []} for a in atoms}
    counts = {"4": 0, "6": 0}
    if kind in ("country", "asn"):
        rows = db_rows(raw, kind)
    else:
        networks = sorted(set(prefixes(kind, raw, legacy=legacy)),
                          key=lambda n: (n.version, int(n.network_address), n.prefixlen))
        if not networks:
            raise ValueError("empty exit or provider list")
        if kind == "tor":
            raw = "".join(f"{n.network_address}\n" for n in networks).encode()
        rows = ((n.version, int(n.network_address), int(n.broadcast_address), kind) for n in networks)
    for version, low, high, label in rows:
        counts[str(version)] += 1
        if label in selected:
            spans = selected[label][str(version)]
            if spans and low <= spans[-1][1] + 1:
                spans[-1][1] = max(high, spans[-1][1])
            else:
                spans.append([low, high])
    if kind == "country" and any(not any(families.values()) for families in selected.values()):
        raise ValueError("requested country is absent from the dataset")
    return raw, selected, counts


def _record(folder, name):
    path = Path(folder) / name
    return json.loads(read(path)) if path.exists() else {}


def _save_record(folder, name, data):
    replace(Path(folder) / name, json.dumps(data, sort_keys=True).encode())


def _feed_state(folder):
    state = _record(folder, "feed-candidates.json")
    if "current" in state:
        return state
    return {"current": state, "outbox": []}


def candidates(folder):
    return _feed_state(folder)["current"]


def pending_alerts(folder):
    return _feed_state(folder)["outbox"]


def _alert_id(source, row):
    return source, row["sha256"], row["reason"], row.get("version")


def acknowledge_alerts(folder, sent_rows):
    state = _feed_state(folder)
    sent = {_alert_id(row["source"], row) for row in sent_rows}
    for source, current in state["current"].items():
        if _alert_id(source, current) in sent:
            current["notified"] = True
    state["outbox"] = [row for row in state["outbox"] if _alert_id(row["source"], row) not in sent]
    _save_record(folder, "feed-candidates.json", state)


def attempts(folder):
    return _record(folder, "feed-attempts.json")


def approve_candidate(folder, source, digest):
    state = _feed_state(folder)
    current = state["current"].get(source, {})
    if current.get("status") != "held" or current.get("sha256") != digest:
        raise ValueError("approval requires the current held source and its exact SHA-256")
    current["approved"] = True
    _save_record(folder, "feed-candidates.json", state)


def mark_notified(folder, source, digest, reason=None):
    records = candidates(folder)
    record = records.get(source, {})
    if record.get("sha256") == digest and (reason is None or reason == record.get("reason")):
        acknowledge_alerts(folder, [dict(record, source=source)])


def commit_candidates(folder, release):
    state = _feed_state(folder)
    records = state["current"]
    retained = {key: record for key, record in records.items()
                if key in release["datasets"] and (
                    release["datasets"][key].get("canonical_sha256") != record["sha256"]
                    or key == "country" and (
                        not record["approved"]
                        or release["datasets"][key]["version"] != record["version"]
                        or release["datasets"][key]["last_result"].startswith("fallback:")
                    )
                )}
    if retained != records:
        state["current"] = retained
        _save_record(folder, "feed-candidates.json", state)
        for key in records.keys() - retained.keys() - {"country"}:
            _held_path(Path(folder), key).unlink(missing_ok=True)


def reset_candidates(folder):
    for key in candidates(folder).keys() - {"country"}:
        _held_path(Path(folder), key).unlink(missing_ok=True)
    for name in ("feed-candidates.json", "feed-attempts.json"):
        (Path(folder) / name).unlink(missing_ok=True)


def cidrs(matches):
    networks = []
    for family, address in (("4", ipaddress.IPv4Address), ("6", ipaddress.IPv6Address)):
        for low, high in matches.get(family, []):
            networks.extend(ipaddress.summarize_address_range(address(low), address(high)))
    return networks


def changed_ranges(previous, current):
    from geofilter_policy import difference

    def subtract(left, right):
        return cidrs({f: difference(left.get(f, []), right.get(f, [])) for f in ("4", "6")})

    added = subtract(current, previous)
    largest = {}
    for n in added:
        f = str(n.version)
        if f not in largest or n.prefixlen < largest[f].prefixlen:
            largest[f] = n
    return dict(added=list(map(str, added)), removed=list(map(str, subtract(previous, current))),
                largest_added={f: str(n) for f, n in largest.items()})


def excessive_provider_changes(previous: dict, changes: dict) -> list[str]:
    excessive = []
    for direction in ("added", "removed"):
        networks = [ipaddress.ip_network(cidr) for cidr in changes[direction]]
        for family in (4, 6):
            # Use address coverage rather than the number of CIDRs, which varies with packing.
            before = sum(high - low + 1 for low, high in previous.get(str(family), []))
            changed = sum(network.num_addresses for network in networks if network.version == family)
            if changed * 100 > before * PROVIDER_CHANGE_PERCENT:
                excessive.append(f"IPv{family} {direction}")
    return excessive


def inspect_candidate(key, current, baseline, records, folder, raw, readonly, observed_at, *,
                      publisher_version: int | None = None):
    networks = cidrs(current)
    text = "".join(f"{n}\n" for n in networks)
    digest = hashlib.sha256(text.encode("ascii")).hexdigest()
    previous = baseline.get("matches", {}).get(key)
    changes = changed_ranges(previous or {}, current)
    wide = [n for n in networks if n.prefixlen <= (6 if n.version == 4 else 1)]
    full = [n for n in wide if n.prefixlen == 0]
    if not full and any(not n.is_global or n.is_multicast for n in prefixes(key, raw)):
        raise ValueError("invalid non-public provider range")
    installed = baseline.get("datasets", {}).get(key, {}).get("canonical_sha256")
    excessive = excessive_provider_changes(previous, changes) if previous is not None else []
    if full or (installed != digest and (wide or excessive)):
        status = "rejected" if full else "held"
        spans = ", ".join(map(str, full or wide))
        reason = f"{status}: {spans}" if spans else status
        if excessive and not full:
            direction = ", ".join(excessive)
            reason += f"{'; ' if spans else ': '}{direction} exceeds {PROVIDER_CHANGE_PERCENT}% of applied coverage"
        old = records.get(key, {})
        same = old.get("sha256") == digest and old.get("reason") == reason
        record = dict(status=status, sha256=digest, raw_sha256=hashlib.sha256(raw).hexdigest(),
                      observed_at=observed_at, reason=reason, **changes,
                      approved=same and old["approved"], notified=same and old["notified"])
        if publisher_version is not None:
            record["publisher_version"] = publisher_version
            record["aws_notification_md5"] = hashlib.md5(raw, usedforsecurity=False).hexdigest()
        if not readonly:
            if status == "held":
                replace(_held_path(folder, key), raw)
            else:
                _held_path(folder, key).unlink(missing_ok=True)
            records[key] = record
        if not (status == "held" and record["approved"]):
            raise ValueError(reason)
    elif not readonly:
        records.pop(key, None)
        _held_path(folder, key).unlink(missing_ok=True)
    return digest, changes


def guard_country(raw: bytes, month: str, current: dict, previous: dict,
                  records: dict, readonly: bool, observed_at: str) -> str:
    digest = hashlib.sha256(raw).hexdigest()
    old = records.get("country", {})
    excessive = dbip.excessive_jp_changes(previous, current) if previous else []
    if excessive:
        reason = f"held: JP {', '.join(excessive)} exceed {dbip.JP_CHANGE_PERCENT}% of applied coverage"
        same = (old.get("status") == "held" and old.get("sha256") == digest
                and old.get("version") == month)
        approved = same and old["approved"]
        if not readonly:
            records["country"] = dict(
                status="held", reason=reason, version=month, sha256=digest, raw_sha256=digest,
                approved=approved, notified=same and old["notified"], observed_at=observed_at,
                **changed_ranges(previous, current),
            )
        if not approved:
            raise ValueError(reason)
    elif not readonly:
        records.pop("country", None)
    return digest


def reject_country(raw: bytes, month: str, reason: str, records: dict, observed_at: str) -> None:
    digest = hashlib.sha256(raw).hexdigest()
    old = records.get("country", {})
    same = old.get("sha256") == digest and old.get("version") == month and old.get("reason") == reason
    records["country"] = dict(status="rejected", reason=reason, version=month, sha256=digest,
                              raw_sha256=digest, approved=False, notified=same and old["notified"],
                              observed_at=observed_at, added=[], removed=[], largest_added={})


def _held_path(folder, key):
    if key not in URLS:
        raise ValueError("unknown provider")
    return folder / "held" / (key.replace(":", "-") + ".json")


def configured_signer(policy):
    """SHA-256 of the signature key a policy demands for country data, or None when updates are unsigned."""
    geoip = policy.get("geoip", {})
    if not geoip.get("signed_updates_dir"):
        return None
    try:
        key_path = Path(geoip["signature_public_key"])
        check_path(key_path)
        return hashlib.sha256(read(key_path, 65536)).hexdigest()
    except (KeyError, OSError, ValueError, RuntimeError):  # RuntimeError: symlink loop in Path.resolve()
        raise ValueError("signature public key unavailable") from None


def dataset_sources(policy, folder, *, query=None):
    include_unused = query is None and policy.get("config_version") != 5
    atoms = set(query or ())
    for rule in policy["rules"]:
        atoms.update(next(iter(rule["from"].values())))
    countries = {a.lstrip("!") for a in atoms if re.fullmatch("!?[A-Z]{2}", a)}
    sources = {}
    if countries:
        sources["country"] = (Path(policy.get("geoip", {}).get("data_file", folder / "geoip/dbip-country-lite.csv.gz")), countries)
    asns = {a for a in atoms if re.fullmatch("AS[0-9]+", a)}
    if "asn" in policy and (asns or include_unused) or (query and asns):
        sources["asn"] = (Path(policy.get("asn", {}).get("data_file", "/var/lib/geofilter/asn/dbip-asn-lite.csv.gz")), asns)
    for name, config in policy.get("cdn", {}).items():
        key = f"cdn:{name}"
        if key not in URLS:
            raise ValueError(f"unknown CDN {name}")
        if key in atoms or include_unused:
            sources[key] = (Path(config["data_file"]), {key})
    for key in sorted(atoms & AI_FEEDS.keys()):
        group, name = key.split(":")
        sources[key] = (folder / group / f"{name}.json", {key})
    if policy.get("tor", {}).get("enabled") and ("tor" in atoms or include_unused):
        sources["tor"] = (Path(policy["tor"].get("data_file", folder / "tor/exit-list.txt")), {"tor"})
    return sources


def collect(policy, folder, month=None, archive=None, refresh=False, readonly=False, *, active_release=None,
            queue_alerts=False):
    folder = Path(folder)
    cache_file = folder / "data-cache.json"
    cache = json.loads(cache_file.read_text()) if cache_file.exists() else {}
    active_release = active_release or {}
    installed = active_release.get("datasets", {})
    modern = policy.get("config_version") == 5
    feed_state = _feed_state(folder)
    records = feed_state["current"]
    observations = attempts(folder)
    now = datetime.now(UTC)
    requested_month = month
    month = month or now.strftime("%Y-%m")
    if not re.fullmatch(r"[0-9]{4}-(0[1-9]|1[0-2])", month):
        raise ValueError("invalid data month")
    sources = dataset_sources(policy, folder)
    geoip = policy.get("geoip", {})
    signed_dir = geoip.get("signed_updates_dir")
    public_key = geoip.get("signature_public_key")
    if archive and signed_dir:
        raise ValueError("--archive cannot be used with signed DB-IP updates")
    if archive and "country" not in sources:
        raise ValueError("--archive requires a country condition")
    result = {"month": month, "datasets": {}, "matches": {}}
    paths = [path for path, _ in sources.values()]
    if len(paths) != len(set(paths)):
        raise ValueError("each dataset requires a distinct cache path")
    errors = []
    when = now.isoformat(timespec="seconds")
    for key, (path, wanted) in sources.items():
        check_path(path)
        cached = cache.get(key, {})
        previous = installed.get(key, {}) if modern else cached
        version = month
        url = URLS.get(key, f"https://download.db-ip.com/free/dbip-{key}-lite-{version}.csv.gz")
        status = "cached"
        if path.exists() and str(path) not in (cached.get("path"), previous.get("path")):
            # An unrelated file must never become a fallback destination.
            decode(key, read(path), wanted, legacy=not modern)
        protected = modern and key.startswith(("ai:", "crawler:", "cdn:"))
        canonical = previous.get("canonical_sha256")
        baseline_version = previous_cloudfront_version(folder, previous) if key == "cdn:cloudfront" else None
        publisher_version = baseline_version
        signer = None
        changes = {}
        try:
            if key == "country" and signed_dir:
                key_path = Path(public_key)
                check_path(key_path)
                signer_key = read(key_path, 65536)
                signer = hashlib.sha256(signer_key).hexdigest()
            if key == "country" and archive:
                raw = read(archive)
                status = "archive"
                url = "local archive"
            elif key == "country" and signed_dir and (
                refresh or not previous or signer != previous.get("signer_sha256")
                or key in records or requested_month and previous.get("version") != requested_month
            ):
                path_to_archive = Path(signed_dir) / dbip.archive_name(version)
                check_path(path_to_archive)
                if not requested_month and not path_to_archive.exists():
                    version = (now.date().replace(day=1) - timedelta(days=1)).strftime("%Y-%m")
                    path_to_archive = Path(signed_dir) / dbip.archive_name(version)
                    check_path(path_to_archive)
                raw = read(path_to_archive)
                try:
                    signature = path_to_archive.with_suffix(".gz.sig")
                    check_path(signature)
                    dbip.verify_signature(raw, version, read(signature, 65536), signer_key)
                except (OSError, ValueError) as error:
                    if not readonly:
                        reject_country(raw, version, str(error), records, when)
                    raise
                status = "signed"
                url = str(path_to_archive)
            elif protected and not refresh and key in records and records[key]["approved"]:
                raw = read(_held_path(folder, key))
                if hashlib.sha256(raw).hexdigest() != records[key]["raw_sha256"]:
                    raise ValueError("held candidate object digest mismatch")
                status = "approved"
            elif (refresh or (protected or key == "country") and key in records or not previous or
                  key in ("country", "asn") and requested_month and previous.get("version") != requested_month):
                try:
                    raw = download(url)
                except urllib.error.HTTPError as error:
                    if error.code != 404 or requested_month or key not in ("country", "asn"):
                        raise
                    version = (now.date().replace(day=1) - timedelta(days=1)).strftime("%Y-%m")
                    url = f"https://download.db-ip.com/free/dbip-{key}-lite-{version}.csv.gz"
                    raw = download(url)
                status = "downloaded"
                if key == "country" and policy.get("config_version") in (4, 5):
                    try:
                        dbip.verify_official(raw, version)
                    except (OSError, ValueError, EOFError, zlib.error, http.client.HTTPException) as error:
                        if not readonly:
                            reject_country(raw, version, str(error), records, when)
                        raise
            else:
                raw = load_object(folder, previous["sha256"])
                version = previous.get("version", month)
                url = previous.get("source", url)
            raw, matches, counts = decode(key, raw, wanted, legacy=not modern)
            if protected:
                if key == "cdn:cloudfront" and status in ("downloaded", "approved"):
                    token = cloudfront_version(raw)
                    if publisher_version is not None and (
                        token < publisher_version or token == publisher_version and matches[key] !=
                        active_release.get("matches", {}).get(key)
                    ):
                        raise ValueError("AWS publication is older or reuses a publication token with different ranges")
                    publisher_version = token
                fetched = records[key]["observed_at"] if status == "approved" else when
                digest, changes = inspect_candidate(key, matches[key], active_release, records, folder, raw,
                                                    readonly, fetched, publisher_version=publisher_version)
                canonical = digest
            if key in ("country", "asn") and previous and version < previous["version"]:
                raise ValueError("refusing older database")
            if previous and (not modern or key in ("country", "asn")) and any(old and (counts[f] * 4 < old or counts[f] > old * 4)
                                for f, old in previous["counts"].items()):
                raise ValueError("unexpected dataset size change")
            if modern and key == "country" and status != "cached":
                if "JP" in matches:
                    old_jp = active_release.get("matches", {}).get("JP", active_release.get("countries", {}).get("JP"))
                    if old_jp is None and previous:
                        _, old_matches, _ = decode(key, load_object(folder, previous["sha256"]), {"JP"})
                        old_jp = old_matches["JP"]
                    canonical = guard_country(raw, version, matches["JP"], old_jp, records, readonly, when)
                elif not readonly:
                    records.pop("country", None)
        except (OSError, ValueError, EOFError, csv.Error, KeyError, TypeError, AttributeError,
                RecursionError, http.client.HTTPException, zlib.error) as error:
            reason = " ".join(str(error).splitlines())
            reason = f"{type(error).__name__}: {ascii(reason)[1:-1][:260]}"
            try:
                if (archive and key == "country" or not previous or
                        key == "country" and signed_dir and
                        (signer is None or previous.get("signer_sha256") != signer) or
                        key in ("country", "asn") and requested_month and previous.get("version") != requested_month):
                    raise ValueError(reason)
                raw = load_object(folder, previous["sha256"])
                raw, matches, counts = decode(key, raw, wanted, legacy=not modern)
                if protected:
                    # Only an active generation with this exact approved digest can grandfather a broad range.
                    canonical, _ = inspect_candidate(key, matches[key], active_release, {}, folder, raw, True, when)
            except (ValueError, OSError, EOFError, zlib.error, KeyError) as missing:
                errors.append(f"{key}: {missing}")
                observations[key] = dict(last_attempt=when, last_result=f"not applied: {missing}",
                                         fetched_at=previous.get("fetched_at"))
                continue
            version, url = previous["version"], previous["source"]
            changes = {}
            canonical = previous.get("canonical_sha256")
            publisher_version = baseline_version
            status = f"fallback: {reason}"
        digest = hashlib.sha256(raw).hexdigest()
        obj = folder / "objects" / digest
        if not readonly:
            if not obj.exists():
                replace(obj, raw)
            else:
                load_object(folder, digest)
            if status != "cached" and (previous.get("sha256") != digest or previous.get("path") != str(path)
                                       or not path.exists() or status.startswith("fallback")):
                replace(path, raw)
        fetched_at = previous.get("fetched_at", when)
        if cached.get("sha256") == digest:
            fetched_at = max(fetched_at, cached["fetched_at"])
        if status in ("downloaded", "archive", "signed"):
            fetched_at = when
        elif status == "approved":
            fetched_at = fetched
        meta = dict(sha256=digest, source=url, version=version, counts=counts, path=str(path),
                    fetched_at=fetched_at, last_result=status)
        if canonical:
            meta["canonical_sha256"] = canonical
        if signer:
            meta["signer_sha256"] = signer
        if publisher_version is not None:
            meta["publisher_version"] = publisher_version
        observations[key] = dict(last_attempt=when, fetched_at=fetched_at, last_result=status,
                                 sha256=digest, version=version, **changes)
        result["datasets"][key] = meta
        result["matches"].update(matches)
        if key == "country":
            result["month"] = version
        if not readonly:
            cache[key] = meta
    if not readonly:
        replace(cache_file, json.dumps(cache, sort_keys=True).encode())
        if queue_alerts and modern:
            outbox = feed_state["outbox"]
            queued = {_alert_id(row["source"], row) for row in outbox}
            for key, row in records.items():
                if key in sources and not row["notified"] and _alert_id(key, row) not in queued:
                    outbox.append(dict(row, source=key, had_applied_data=key in installed))
        _save_record(folder, "feed-candidates.json", feed_state)
        _save_record(folder, "feed-attempts.json", observations)
    if errors:
        raise ValueError("; ".join(errors))
    return result

def events(rows, side):
    for family, low, high, owner in rows:
        yield (family, low), side, owner
        yield (family, high + 1), side, None


def delta(oldrelease, newrelease, folder, *, detail=False):
    import heapq
    import itertools

    changes = {}
    for key, new in newrelease["datasets"].items():
        old = oldrelease["datasets"].get(key)
        if not old or old["sha256"] == new["sha256"]:
            continue
        streams = []
        for side, meta in enumerate((old, new)):
            raw = load_object(folder, meta["sha256"])
            if key in ("country", "asn"):
                rows = db_rows(raw, key)
            else:
                nets = prefixes(key, raw)
                rows = [(v, int(n.network_address), int(n.broadcast_address), key)
                        for v in (4, 6)
                        for n in ipaddress.collapse_addresses(n for n in nets if n.version == v)]
            streams.append(events(rows, side))
        counts = [0, 0, 0]
        owners = [None, None]
        previous = None
        for point, group in itertools.groupby(heapq.merge(*streams, key=lambda e: e[0]), key=lambda e: e[0]):
            for _, side, owner in group:
                owners[side] = owner
            pair = (point[0], *owners)
            if owners[0] != owners[1] and pair != previous:
                counts[0] += owners[1] is not None
                counts[1] += owners[0] is not None
                counts[2] += None not in owners
            previous = pair
        if any(counts):
            changes[key] = counts if detail else counts[:2]
    return changes
