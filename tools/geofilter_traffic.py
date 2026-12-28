"""Persist bounded daily deltas of the counters already maintained by nftables."""
import hashlib
import json
import re
from datetime import datetime, timedelta
from pathlib import Path

import geofilter_data
import geofilter_policy

RETENTION_DAYS = 365
COUNTER_MAX = (1 << 64) - 1
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
FILE_NAME = "traffic-history.json"
SOURCE_LABEL = re.compile(r"(?:!?[A-Z]{2}|ALL|AS[0-9]+|tor|(?:ai|cdn|crawler):[a-z0-9-]+)")


def read(folder: Path) -> dict:
    try:
        state = json.loads((folder / FILE_NAME).read_bytes())
    except FileNotFoundError:
        return {"last": None, "days": {}, "labels": {}}
    if not isinstance(state, dict) or not {"last", "days", "labels"} <= state.keys():
        raise ValueError("invalid traffic history")
    return state


def mask_rule(rule: dict) -> dict:
    operator, atoms = next(iter(rule["from"].items()))
    safe = {operator: [value if SOURCE_LABEL.fullmatch(value) else "<address>" for value in atoms]}
    return rule | {"from": safe}


def config_revision(policy: dict) -> str:
    ports = {protocol: sorted(items, key=str) for protocol, items in policy["ports"].items()}
    meaning = [policy["config_version"], ports, policy["rules"]]
    return hashlib.sha256(json.dumps(meaning, sort_keys=True).encode()).hexdigest()


def capture_segment(day: dict, *, revision: tuple, ports: dict, start: str, end: str,
                    counts: dict, across_midnight: bool, gap: bool) -> None:
    segments = day.setdefault("segments", [])
    # Keep legacy totals even if repeated changes exhaust the bounded attribution journal.
    if segments and not gap:
        previous = segments[-1]
        if (previous["identity"] == list(revision) and previous["end"] == start
                and previous["across_midnight"] == across_midnight
                and previous["start"][-6:] == start[-6:] == end[-6:]):
            previous["end"] = end
            for key, pair in counts.items():
                add_counts(previous["counts"], key, *pair)
            return
    if len(segments) >= 96:
        day["segments_truncated"] = True
        return
    segments.append({"identity": list(revision), "start": start, "end": end,
                     "across_midnight": across_midnight, "ports": ports, "counts": counts})


def metric_rows(snapshot: dict, objects: list) -> tuple[dict, dict, bool]:
    policy = snapshot["policy"]
    mode = "audit" if snapshot["audit"] else "enforce"
    values = geofilter_policy.counter_values(objects)
    expected = {}
    for _, _, port in geofilter_policy.counter_rows(policy):
        for kind in ("received", "blocked"):
            source = f"{kind}:{port}"
            expected[source] = (f"{mode}:{source}", [mode, kind, port])
    for index, rule in enumerate(policy["rules"], 1):
        masked_rule = mask_rule(rule)
        identity = hashlib.sha256(json.dumps(rule, sort_keys=True).encode()).hexdigest()
        key = f"{mode}:rule:{index}:{identity}"
        expected[f"rule:{index}"] = (key, [mode, "rule", geofilter_policy.label(index, masked_rule)])
    counts = {}
    labels = {}
    for comment, (key, label) in expected.items():
        fields = values.get(comment, {})
        pair = [fields.get("packets"), fields.get("bytes")]
        if all(type(value) is int and 0 <= value <= COUNTER_MAX for value in pair):
            counts[key] = pair
            labels[key] = label
    return counts, labels, len(counts) != len(expected)


def add_counts(summary: dict, key: str, packets: int, byte_count: int) -> None:
    totals = summary.setdefault(key, [0, 0])
    totals[0] += packets
    totals[1] += byte_count


def observe(folder: Path, snapshot: dict | None, objects: list | None, *,
            fresh: bool = False, now: datetime | None = None, boot: str | None = None,
            started: datetime | None = None) -> None:
    active = snapshot is not None and snapshot["policy"]["config_version"] in (4, 5) and objects is not None
    state = read(folder)
    last = state["last"]
    if not active and not last:
        return
    now = now or datetime.now().astimezone()
    today = now.date().isoformat()
    captured = now.isoformat(timespec="microseconds")
    day = state["days"].setdefault(today, {"counts": {}, "across_midnight": {}, "gaps": 0, "rebuilds": 0,
                                          "first": captured, "last": captured})
    if now.timestamp() >= datetime.fromisoformat(day["last"]).timestamp():
        day["last"] = captured
    if not active:
        if last and last["table"] is not None and not fresh:
            day["gaps"] += 1
        state["last"] = {"at": captured, "table": None, "counts": {}}
    else:
        handle = next((obj["table"].get("handle") for obj in objects if "table" in obj), None)
        table = [boot if boot is not None else BOOT_ID.read_text().strip(), handle]
        counts, labels, gap = metric_rows(snapshot, objects)
        state["labels"].update(labels)
        before = {}
        target = day["counts"]
        if fresh:
            day["rebuilds"] += 1
            before = {key: [0, 0] for key in counts}
            boundary = started or (datetime.fromisoformat(last["at"]) if last else now)
            if boundary.date() != now.date():
                target = day["across_midnight"]
        elif last and last["table"] is not None:
            last_at = datetime.fromisoformat(last["at"])
            if last["table"] == table and last_at.timestamp() <= now.timestamp():
                before = last["counts"]
                gap |= before.keys() != counts.keys()
                if last_at.date() != now.date():
                    target = day["across_midnight"]
            else:
                gap = True
        known = {}
        identity = (config_revision(snapshot["policy"]), snapshot.get("generation"),
                    "audit" if snapshot["audit"] else "enforce")
        stats_start = (started.isoformat(timespec="microseconds") if fresh and started is not None
                       else last["at"] if last else captured)
        comparable = fresh or (last and last.get("identity") == list(identity))
        for key, (packets, byte_count) in counts.items():
            if key in before:
                old_packets, old_bytes = before[key]
                if packets < old_packets or byte_count < old_bytes:
                    gap = True
                    continue
                delta = (packets - old_packets, byte_count - old_bytes)
                add_counts(target, key, *delta)
                if comparable:
                    known[key] = list(delta)
                else:
                    day["conditions_unknown"] = True
        if known:
            capture_segment(day, revision=identity, ports=snapshot["policy"]["ports"], start=stats_start, end=captured,
                            counts=known, across_midnight=target is day["across_midnight"], gap=gap)
        day["gaps"] += int(gap)
        state["last"] = {"at": captured, "table": table, "counts": counts, "identity": list(identity)}
    cutoff = (now.date() - timedelta(days=RETENTION_DAYS - 1)).isoformat()
    state["days"] = {date: values for date, values in state["days"].items() if date >= cutoff}
    retained = set(state["last"]["counts"])
    for day in state["days"].values():
        retained.update(day["counts"])
        retained.update(day["across_midnight"])
    state["labels"] = {key: value for key, value in state["labels"].items() if key in retained}
    geofilter_data.replace(folder / FILE_NAME, json.dumps(state, separators=(",", ":")).encode())


def show(folder: Path, days: int) -> None:
    from geofilter_ui import tr

    state = read(folder)
    if state["last"] is None:
        print(tr("No traffic samples saved.", "通信履歴はまだありません。"))
        return
    print(tr("Last sample", "最終観測"), state["last"]["at"])
    today = datetime.now().astimezone().date()
    cutoff = (today - timedelta(days=days - 1)).isoformat()
    for date, day in sorted(state["days"].items(), reverse=True):
        if date < cutoff:
            break
        print(date, tr("gaps", "欠測"), day["gaps"], tr("table rebuilds", "ルール表再作成"), day["rebuilds"])
        print(" ", tr("Samples", "観測時刻"), day["first"][11:19], "–", day["last"][11:19])
        for group in ("counts", "across_midnight"):
            if group == "across_midnight" and day[group]:
                print(tr("Intervals crossing midnight (outside daily totals)", "日付をまたいだ増分（日計とは別）"))
            for key, (packets, byte_count) in sorted(day[group].items()):
                mode, kind, name = state["labels"][key]
                audit = mode == "audit"
                mode = tr("audit", "監査") if audit else tr("enforce", "強制")
                metric = {
                    "received": tr("received", "受信"),
                    "blocked": tr("would block", "遮断予定") if audit else tr("blocked", "遮断"),
                    "rule": tr("rule match", "ルール一致"),
                }[kind]
                print(f"  {mode} {metric} {name}  {packets:,} " + tr("packets", "パケット")
                      + f", {byte_count:,} " + tr("bytes", "バイト"))
