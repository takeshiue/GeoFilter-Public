"""Produce database-free, sanitized input for the optional node HTTPS service."""
import json
import os
import re
import socket
import subprocess
import tempfile
from datetime import date as date_type, datetime, timedelta
from pathlib import Path

import geofilter_traffic

NODE_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")
# bridge/node_api.py rejects exports above 64 MiB; the rest of the report needs well under 16 MiB.
DAYS_BUDGET = 48 * 1024 * 1024


def summarize(policy: dict) -> dict:
    return {
        "config_revision": geofilter_traffic.config_revision(policy),
        "config_version": policy["config_version"],
        "ports": policy["ports"],
        "rules": [geofilter_traffic.mask_rule(rule) for rule in policy["rules"]],
    }


def rows(counts: dict, labels: dict, ports: dict | None = None) -> list[dict]:
    result = []
    for key, (packets, byte_count) in sorted(counts.items()):
        mode, kind, selector = labels[key]
        row = {"mode": mode, "packets": str(packets), "bytes": str(byte_count)}
        if kind == "rule":
            row.update(metric="rule_match", label=selector)
        else:
            protocol, port = selector.split("/")
            row.update(metric="would_block" if mode == "audit" and kind == "blocked" else kind,
                       protocol=protocol, port=None if port == "ALL" else int(port),
                       port_scope="remaining" if port == "ALL" else "exact")
            if port == "ALL" and ports is not None:
                row["excluded_ports"] = [value for value in ports[protocol] if value != "ALL"]
        result.append(row)
    return result


def daily(day: dict, labels: dict) -> dict:
    remaining = {group: {key: pair.copy() for key, pair in day[group].items()}
                 for group in ("counts", "across_midnight")}
    segments = []
    for segment in day.get("segments", []):
        counts = segment["counts"]
        group = "across_midnight" if segment["across_midnight"] else "counts"
        for key, (packets, byte_count) in counts.items():
            remaining[group][key][0] -= packets
            remaining[group][key][1] -= byte_count
        revision, generation, mode = segment["identity"]
        segments.append({"config_revision": revision, "generation": generation, "mode": mode,
                         "start": segment["start"], "end": segment["end"],
                         "across_midnight": segment["across_midnight"], "ports": segment["ports"], "metrics": rows(counts, labels, segment["ports"])})
    unknown = {group: rows({key: pair for key, pair in metrics.items()
                            if pair != [0, 0] or not segments}, labels)
               for group, metrics in remaining.items()}
    return {"status": "observed" if segments else "conditions_unknown",
            "conditions_unknown": day.get("conditions_unknown", False) or not segments or any(unknown.values()),
            "first": day["first"], "last": day["last"], "gaps": day["gaps"], "rebuilds": day["rebuilds"],
            "segments": segments, "unattributed": unknown,
            "segments_truncated": day.get("segments_truncated", False)}


def payload(node_id: str, state: dict, live: dict, saved: dict) -> dict:
    if not NODE_ID.fullmatch(node_id):
        raise ValueError("invalid node ID")
    # The node API refuses reports over 64 MiB, which would make every read fail; keep the newest days
    # that fit and say which dates were left out so they are not mistaken for days without samples.
    days = {}
    used = 0
    for date in sorted(state["days"], reverse=True):
        day = daily(state["days"][date], state["labels"])
        used += len(json.dumps(day, separators=(",", ":"))) + len(date) + 6
        if used > DAYS_BUDGET:
            break
        days[date] = day
    result = {"schema_version": 1, "node_id": node_id, "exported_at": datetime.now().astimezone().isoformat(),
              "config": {"active": live, "saved": saved}, "days": dict(sorted(days.items()))}
    if len(days) < len(state["days"]):
        # Days after the newest omitted one that have no entry really had no samples, so they stay no_samples.
        newest_omitted = max(state["days"].keys() - days.keys())
        result["history_truncated_before"] = (date_type.fromisoformat(newest_omitted) + timedelta(days=1)).isoformat()
    return result


def operations(version: str, state: dict, snapshot: dict | None, live: dict, saved: dict,
               table_present: bool, *, manifest_version: str | None = None,
               fetch_attempts: dict | None = None, traffic: dict | None = None,
               configuration_drift: bool | None = None) -> dict:
    datasets = {}
    active_generation = snapshot.get("generation") if snapshot else None
    last_fetch = state.get("last_fetch") or {}
    applied = (snapshot or {}).get("release", {}).get("datasets", {})
    latest = (last_fetch.get("datasets", {})
              if active_generation and last_fetch.get("generation") == active_generation else {})
    attempts = fetch_attempts or {}
    for name in sorted(applied.keys() | latest.keys() | attempts.keys()):
        entry = applied.get(name, {})
        fetched = attempts.get(name, latest.get(name, entry))
        identity_known = bool(fetched.get("sha256") and fetched.get("version"))
        datasets[name] = {
            "applied_sha256": entry.get("sha256"), "applied_version": entry.get("version"),
            "observed_sha256": fetched.get("sha256") if identity_known else None,
            "observed_version": fetched.get("version") if identity_known else None,
            "last_success": fetched.get("fetched_at") if identity_known else None,
            "last_attempt": fetched.get("last_attempt"),
            "fetch_status": str(fetched.get("last_result", "")).split(":", 1)[0] or None,
        }
    flags = [name for name, value in {
        "firewall_inactive": not table_present,
        "active_state_missing": table_present and live["status"] == "inactive",
        "saved_config_unavailable": saved["status"] in ("missing", "invalid"),
        "dataset_fetch_degraded": any(meta["fetch_status"] in ("fallback", "not applied")
                                      for meta in datasets.values()),
        "traffic_incomplete": bool(traffic and (traffic.get("gaps") or traffic.get("conditions_unknown")
                                                or traffic.get("segments_truncated"))),
    }.items() if value]
    try:
        interfaces = json.loads(subprocess.run(
            ["/usr/sbin/ip", "-j", "address", "show"], check=True, capture_output=True, timeout=5,
        ).stdout)
        addresses = sorted({address["local"] for interface in interfaces if interface["ifname"] != "lo"
                            for address in interface.get("addr_info", []) if address["family"] in ("inet", "inet6")})
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        addresses = None
    return {
        "hostname": socket.gethostname(), "geofilter_version": version,
        "active_generation_geofilter_version": manifest_version, "interface_addresses": addresses,
        "table_present": table_present, "active_status": live["status"],
        "active_generation": active_generation, "saved_status": saved["status"],
        "configuration_drift": configuration_drift,
        "datasets": datasets, "recent_generations": state.get("activity", [])[-20:], "diagnostics": flags,
    }


def publish(path: Path, group_id: int, data: dict) -> None:
    # The separate HTTP process receives only this file through its service group.
    temp = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
            temp = Path(stream.name)
            os.fchown(stream.fileno(), -1, group_id)
            os.fchmod(stream.fileno(), 0o640)
            json.dump(data, stream, separators=(",", ":"), ensure_ascii=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)
