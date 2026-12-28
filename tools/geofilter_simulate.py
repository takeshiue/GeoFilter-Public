"""Explain ordered inbound rules using only verified local data."""

import argparse
import csv
import hashlib
import ipaddress
from pathlib import Path
import re
import subprocess
import zlib

import geofilter_data as data
import geofilter_history as history
import geofilter_policy as policy
from geofilter_ui import japanese, safe, tr


def arguments(config, state, load_settings):
    parser = argparse.ArgumentParser(
        allow_abbrev=False, formatter_class=argparse.RawDescriptionHelpFormatter,
        description=tr(
            "Simulate new inbound traffic without connecting or downloading data.\n"
            "The first matching rule wins. A block in audit mode means would block.",
            "接続やデータ取得を行わず、新規受信を判定します。\n"
            "最初に一致した行で判定を終了し、監査中の block は遮断予定と表示します。"),
        epilog=tr("Examples", "使用例") + """
  geofilter --simulate --from=192.0.2.10 --port=22
  geofilter --simulate --from=asn:10010 --protocol=udp --port=443
  geofilter --simulate --from=all_of:not:JP,not:US --port=443
""" + tr("Mixed results are split by rule. See man geofilter.",
         "範囲内で答えが分かれたら「混在」と表示します。詳細は man geofilter。"))
    parser.add_argument("--simulate", action="store_true", required=True)
    parser.add_argument("--from", dest="source", action="append", required=True, metavar="SOURCE",
                        help=tr("IP, CIDR, country, ASN, provider, any_of or all_of",
                                "IP、CIDR、国、ASN、事業者、any_of または all_of"))
    parser.add_argument("--protocol", choices=("tcp", "udp"), help=tr("Transport", "通信プロトコル"))
    parser.add_argument("--port", help=tr("Destination port (default TCP), omit to list by port",
                                         "宛先ポート（既定はTCP）。省略するとポート別に表示"))
    parser.add_argument("--interface", help=tr("Assume non-loopback unless lo is specified",
                                              "lo なら個別ルールの前で通過。省略時は lo 以外"))
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--config", type=Path, default=config, help=tr("Candidate file", "比較する変更案"))
    group.add_argument("--generation", help=tr("Replay only this generation", "指定した世代だけを照会"))
    parser.add_argument("--state-dir", type=Path, default=state, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.port is not None:
        if not re.fullmatch("[0-9]{1,5}", args.port) or not 1 <= int(args.port) <= 65535:
            parser.error("--port must be between 1 and 65535")
        args.port = int(args.port)
        args.protocol = args.protocol or "tcp"
    if args.generation is not None and not re.fullmatch("[0-9a-f]{20}", args.generation):
        parser.error("invalid generation ID")
    if args.interface is not None and (not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", args.interface)
                                       or args.interface in (".", "..")):
        parser.error("invalid interface name")
    if len(args.source) != 1:
        parser.error("--from must be specified exactly once")
    args.source = args.source[0]
    try:
        value = args.source
        if value.startswith("{"):
            if not value.endswith("}") or any(c in value for c in "\r\n#"):
                raise ValueError("expected one inline table")
            value = load_settings("from = " + value)["from"]
        args.expression = policy.parse_source(value, {"fastly", "cloudflare", "cloudfront"}, True)
    except (ValueError, RecursionError) as exc:
        parser.error("--from: " + safe(exc))
    try:
        args.literal = ipaddress.ip_network(args.source)
    except ValueError:
        args.literal = None
    return args


def relevant_rules(args, cfg):
    if args.interface == "lo":
        return
    remaining = {proto: {args.port} if args.port else set(numbers)
                 for proto, numbers in cfg["ports"].items() if not args.protocol or args.protocol == proto}
    for row in cfg["rules"]:
        needed = False
        for proto, ports in remaining.items():
            if row["protocol"] not in ("ALL", proto):
                continue
            targets = ports if row["ports"] == "ALL" else ports.intersection(row["ports"])
            if not targets:
                continue
            needed = True
            # A terminal match makes later datasets irrelevant only for these ports.
            if "ALL" in row["from"].get("any_of", ()) or row["from"] == args.expression:
                ports.difference_update(targets)
        if needed:
            yield row


class NoLocalData(ValueError):
    """The dataset has never been fetched; --simulate does not download anything."""


def require_signer(key, record, cfg, alternate=None):
    """A candidate that requires signed country data must not be judged with data its signer did not verify.

    Like collect(), config version 4 trusts the cache record; `alternate` carries it, and it counts only
    for the very same data (same SHA-256), never as a fallback to a different copy."""
    if key != "country":
        return
    try:
        signer = data.configured_signer(cfg)
    except ValueError:
        raise ValueError(f"{key}: " + tr("signature public key unavailable", "署名用の公開鍵を読めません")) from None
    if signer is None:
        return
    if not any(item and item.get("signer_sha256") == signer and item.get("sha256") == record.get("sha256")
               for item in (record, alternate)):
        raise ValueError(f"{key}: " + tr("data was not verified by the configured signer",
                                         "設定された署名者で検証されたデータではありません"))


def resolve(args, snapshot, baseline, decoded):
    """A chosen generation must never fall back to a different copy on corruption."""
    cfg = snapshot["policy"]
    if cfg["config_version"] not in (4, 5):
        raise ValueError(tr("simulation requires config_version 4 or 5", "設定形式4・5で照会してください"))
    folder = args.state_dir
    atoms = next(iter(args.expression.values()))
    policy.parse_source(args.expression, cfg["cdn"], cfg["tor"]["enabled"])
    rules = relevant_rules(args, cfg)
    candidate = "release" not in snapshot
    reference = baseline if candidate else snapshot
    pinned = reference["release"].get("datasets", {}) if reference and reference.get("generation") else {}
    matches, sources = {}, []
    for key, (path, wanted) in data.dataset_sources(dict(cfg, rules=rules), folder, query=atoms).items():
        record = pinned.get(key)
        if record is not None and (not candidate or record["path"] == str(path)):
            origin = reference["generation"]
            digest = record["sha256"]
            raw = data.load_object(folder, digest)
        elif candidate:
            record = data._record(folder, "data-cache.json").get(key)
            if not record or record["path"] != str(path):
                raise NoLocalData(f"{key}: " + tr("no verified local data", "検証済みのローカルデータがありません"))
            data.check_path(path)
            origin = tr("verified cache", "検証済みキャッシュ") + " " + str(path)
            digest = record["sha256"]
            raw = data.read(path)
            if hashlib.sha256(raw).hexdigest() != digest:
                raise ValueError(f"{key}: dataset digest mismatch")
        else:
            raise ValueError(f"{key}: " + tr("missing generation data", "指定世代にデータがありません"))
        if candidate:
            cached = data._record(folder, "data-cache.json").get(key) if cfg["config_version"] == 4 else None
            require_signer(key, record, cfg, cached)
        cache_key = key, digest, frozenset(wanted), cfg["config_version"]
        if cache_key not in decoded:
            decoded[cache_key] = data.decode(key, raw, wanted, legacy=cfg["config_version"] == 4)[1]
        matches.update(decoded[cache_key])
        sources.append(f"{key}  {origin}  SHA-256 {digest}")
    return dict(snapshot, release={"matches": matches}), sources


def show(args, snapshot, sources, ports):
    for info in sources:
        print("  " + safe(info))
    for family, address in (("4", ipaddress.IPv4Address), ("6", ipaddress.IPv6Address)):
        if args.literal and args.literal.version != int(family):
            continue
        spans = policy.rule_ranges({"from": args.expression}, family, snapshot["release"])
        if not spans:
            print(f"IPv{family}  " + tr("Empty source set", "該当範囲なし"))
            continue
        total = sum(b - a + 1 for a, b in spans)
        for protocol, port in ports:
            target = port or tr("other ports", "その他のポート")
            if args.interface == "lo":
                results = [("pass", tr("before individual rules", "個別ルールの評価前"), spans)]
            else:
                results = list(policy.partition(snapshot, family, spans, protocol, port))
            mixed = len({action in ("block", "would block") for action, _, _ in results}) > 1
            heading = f"IPv{family}  {protocol.upper()} {target}  {total} " + tr("address" if total == 1 else "addresses", "アドレス")
            print(heading + (tr("  Mixed", "  混在") if mixed else ""))
            for action, detail, hit in results:
                if action == "pass" and args.interface != "lo":
                    detail = tr("no matching rule", "一致なし")
                verdict = tr(action, {"pass": "通過", "bypass": "通過", "block": "遮断",
                                      "would block": "遮断予定"}[action])
                if args.interface == "lo":
                    verdict += " (lo)"
                low, high = hit[0]
                sample = str(address(low)) if low == high else f"{address(low)}-{address(high)}"
                count = sum(b - a + 1 for a, b in hit)
                if japanese():
                    detail = detail.replace("; matched ", "  一致条件 ")
                suffix = "" if args.literal and total == 1 else f"  [{count}]  {sample}"
                print(f"  {verdict}  {detail}{suffix}")


def run(args, state, read_config, owned_table):
    selected = []
    active = state.get("active")
    if args.generation:
        selected.append((tr("Historical", "過去世代"), None))
    else:
        pending = state.get("pending")
        live = pending["snapshot"] if pending else active
        if live:
            selected.append((tr("Provisional", "仮適用中") if pending else tr("Active", "適用中"), live))
        selected.append((tr("Candidate", "変更案"), None))
    print(safe(args.source), tr("New inbound", "新規受信"), args.interface or tr("non-lo", "lo以外"))
    decoded, sides = {}, []
    failed = needs_data = False
    for name, snapshot in selected:
        try:
            if args.generation:
                snapshot = history.replay(args.state_dir, args.generation, read_config)
            unapplied = snapshot is None
            if unapplied:
                snapshot = dict(policy=read_config(args.config, require_current=True), audit=False)
            else:
                if not args.generation and owned_table() is None:
                    name = tr("Saved (currently stopped)", "保存済み・現在停止中")
                if snapshot.get("generation"):
                    name += " " + snapshot["generation"]
            if unapplied:  # A saved file is not live: do not let "(enforce)" read as already enforced.
                name += tr(" (saved file, not applied; evaluated as enforce)", "（保存済みファイル・未適用。強制として評価）")
            else:
                name += tr(" (audit)", "（監査）") if snapshot["audit"] else tr(" (enforce)", "（強制）")
            resolved, sources = resolve(args, snapshot, active, decoded)
            sides.append((name, resolved, sources))
        except (OSError, ValueError, KeyError, TypeError, AttributeError, EOFError, csv.Error, RecursionError,
                zlib.error, subprocess.CalledProcessError) as error:
            failed = True
            needs_data = needs_data or isinstance(error, NoLocalData)
            sides.append((name, None, safe(error)))
    ports = []
    for proto in (args.protocol,) if args.protocol else ("tcp", "udp"):
        numbers = {n for _, s, _ in sides if s for n in s["policy"]["ports"][proto] if n != "ALL"}
        targets = [args.port] if args.port else sorted(numbers) + ([None] if len(numbers) < 65535 else [])
        ports.extend((proto, n) for n in targets)
    for name, snapshot, info in sides:
        print(safe(name))
        if snapshot is None:
            print("  " + tr("Cannot evaluate", "判定不能") + "  " + info)
        else:
            show(args, snapshot, info, ports)
    if needs_data:
        print(tr("--simulate never downloads data. Fetch it first with: geofilter --apply --audit (observation only, nothing is blocked).",
                 "--simulate は通信しません。先に geofilter --apply --audit（観察のみ・遮断なし）でデータを取得してください。"))
    if failed:
        raise SystemExit(1)
