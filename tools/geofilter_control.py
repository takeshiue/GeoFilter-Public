"""Local, privileged half of geofilterd's narrowly scoped change API."""
import fcntl
import hashlib
import hmac
import json
import os
import re
import socket
import struct
import subprocess
import sys
from pathlib import Path
import time

import geofilter_ui

ACTIONS = frozenset({"save", "apply", "rollback"})
APPROVABLE_ACTIONS = ACTIONS | {"save_rules", "try_config", "try_config_with_data", "apply_data"}
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
DIGEST = re.compile(r"[a-f0-9]{64}")
APPROVAL_LIFETIME = 300
REQUEST_LIMIT = 32 * 1024
SOURCE = {"any_of": ["crawler:google-common"]}
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")


class Rejected(ValueError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def sha(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def restrict(source: str, app: dict) -> tuple[str, dict, int]:
    before = app["load_settings"](source)
    if before.get("config_version") != 5:
        raise Rejected("unsupported_config")
    policy = app["current_policy"](before, source)
    rows = policy["rules"]
    matches = [i for i, row in enumerate(rows) if "crawler:google-common" in next(iter(row["from"].values()))]
    if len(matches) != 1:
        raise Rejected("requires_one_dedicated_googlebot_rule")
    (index,) = matches
    row = rows[index]
    if (row["from"] != SOURCE or row["action"] != "bypass" or row["protocol"] != "tcp"
            or not isinstance(row["ports"], list) or sorted(row["ports"]) != [80, 443]):
        raise Rejected("requires_dedicated_tcp_80_443_bypass")
    prefix, items, suffix = geofilter_ui.split_rules(source, len(rows))
    items[index], count = re.subn(r"\bports[ \t]*=[ \t]*\[[ \t]*(?:80[ \t]*,[ \t]*443|443[ \t]*,[ \t]*80)[ \t]*\]",
                                 "ports = [443]", items[index])
    if count != 1:
        raise Rejected("cannot_isolate_ports_field")
    updated = prefix + ",".join(items) + suffix
    after = app["load_settings"](updated)
    before["rules"][index]["ports"] = [443]
    if before != after:
        raise Rejected("unsafe_config_edit")
    return updated, app["current_policy"](after, updated), index + 1


def check_request(data: dict, node: str) -> None:
    if not isinstance(data, dict) or data.keys() not in (
        {"action", "subject", "client_id", "node_id", "bridge_peer"},
        {"action", "subject", "client_id", "node_id", "bridge_peer", "digest"},
    ):
        raise Rejected("invalid_request")
    if (data["node_id"] != node or not isinstance(data["action"], str) or data["action"] not in ACTIONS
            or not isinstance(data["bridge_peer"], str) or not DIGEST.fullmatch(data["bridge_peer"])
            or any(not isinstance(data[key], str) or not 1 <= len(data[key]) <= 256
                   or not data[key].isprintable() for key in ("subject", "client_id"))):
        raise Rejected("invalid_request")
    if "digest" in data and (not isinstance(data["digest"], str) or not DIGEST.fullmatch(data["digest"])):
        raise Rejected("invalid_digest")


def plan(data: dict, state: dict, saved: str, app: dict) -> tuple[dict, str, dict]:
    active, previous = state["active"], state["previous"]
    if state["pending"] or not active or not active.get("generation"):
        raise Rejected("no_stable_active_config")
    current = active["policy"]["source"]
    action = data["action"]
    if action == "rollback":
        if not previous or not previous.get("generation") or previous["audit"] != active["audit"]:
            raise Rejected("no_compatible_previous_config")
        if previous["release"]["datasets"] != active["release"]["datasets"]:
            raise Rejected("data_changed_since_apply")
        candidate, _, rule = restrict(previous["policy"]["source"], app)
        if candidate != current or saved != current:
            raise Rejected("no_matching_previous_change")
        new_source, policy = previous["policy"]["source"], previous["policy"]
    else:
        new_source, policy, rule = restrict(current, app)
        if saved != (current if action == "save" else new_source):
            raise Rejected("saved_config_out_of_sync")
    details = {
        "node_id": data["node_id"], "action": action, "subject": data["subject"], "client_id": data["client_id"],
        "bridge_peer": data["bridge_peer"],
        "active_generation": active["generation"], "previous_generation": previous.get("generation") if previous else None,
        "mode": "audit" if active["audit"] else "enforce",
        "active_sha256": sha(current), "saved_sha256": sha(saved), "candidate_sha256": sha(new_source),
        "rule": rule, "selector": "crawler:google-common", "protocol": "tcp",
        "before_ports": [443] if action == "rollback" else [80, 443],
        "after_ports": [80, 443] if action == "rollback" else [443],
    }
    digest = sha(json.dumps(details, sort_keys=True, separators=(",", ":")))
    return dict(details, digest=digest), new_source, policy


def review(folder: Path, digest: str) -> dict:
    if not DIGEST.fullmatch(digest):
        raise Rejected("invalid_digest")
    try:
        details = json.loads((folder / "bridge-preview.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise Rejected("preview_missing") from None
    if details.get("digest") != digest:
        raise Rejected("preview_missing")
    return details


def approve(folder: Path, action: str, digest: str, write) -> None:
    if action not in APPROVABLE_ACTIONS or review(folder, digest)["action"] != action:
        raise Rejected("invalid_approval")
    write(folder / "bridge-approval.json", json.dumps(
        {"action": action, "digest": digest, "boot": BOOT_ID.read_text().strip(),
         "expires": time.monotonic() + APPROVAL_LIFETIME},
    ))


def change(args, data: dict, state: dict, app: dict) -> dict:
    check_request(data, args.node_id)
    saved = app["config_source"](args.config)
    details, new_source, policy = plan(data, state, saved, app)
    if "digest" not in data:
        app["atomic_write"](args.state_dir / "bridge-preview.json", json.dumps(details))
        return dict(status="preview", **details)
    journal, deadline = approved(args.state_dir, data["action"], data["digest"], details["digest"])

    action = data["action"]
    active = state["active"]
    if not app["owned_table"]():
        raise Rejected("active_table_missing")
    if action == "save":
        geofilter_ui.save_candidate(
            args.config, saved.encode("utf-8"), new_source,
            lambda *_: None, None, None, lambda: "save",
            before_replace=lambda: consume(journal, args.state_dir, deadline, app),
        )
        result = "saved"
        generation = active["generation"]
    else:
        directory = os.open(args.config.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(directory, fcntl.LOCK_EX)
            if app["config_source"](args.config) != saved:
                raise Rejected("saved_config_out_of_sync")
            if app["management_warning"](policy):
                raise Rejected("management_access_requires_local_apply")
            consume(journal, args.state_dir, deadline, app)
            if action == "rollback":
                candidate = state["previous"]
                result = "rolled_back"
            else:
                candidate = dict(policy=policy, release=active["release"], audit=active["audit"])
                app["history"].prepare(args.state_dir, candidate, app["VERSION"])
                result = "applied"
            install(args, state, candidate, app)
            generation = candidate["generation"]
        finally:
            os.close(directory)
    print(f"GeoFilter bridge action: {result} node={args.node_id} digest={details['digest']} generation={generation}",
          file=sys.stderr, flush=True)
    return {"status": result, "node_id": args.node_id, "digest": details["digest"], "active_generation": generation}


def approved(folder: Path, action: str, digest: str, expected: str) -> tuple[Path, float]:
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest) or not hmac.compare_digest(digest, expected):
        raise Rejected("stale_preview")
    journal = folder / "bridge-approval.json"
    try:
        approval = json.loads(journal.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise Rejected("approval_required") from None
    if (not isinstance(approval, dict) or approval.keys() != {"action", "digest", "boot", "expires"}
            or approval["action"] != action or not isinstance(approval["digest"], str)
            or not hmac.compare_digest(approval["digest"], digest)
            or approval["boot"] != BOOT_ID.read_text().strip() or type(approval["expires"]) not in (int, float)
            or not 0 < approval["expires"] - time.monotonic() <= APPROVAL_LIFETIME):
        raise Rejected("approval_required")
    return journal, approval["expires"]


def consume(journal: Path, folder: Path, deadline: float, app: dict) -> None:
    if time.monotonic() >= deadline:
        raise Rejected("approval_required")
    # Consume before mutation so a crash or ambiguous result never retries a privileged change.
    journal.unlink()
    app["history"].sync_directory(folder)


def install(args, state: dict, candidate: dict, app: dict) -> None:
    folder = args.state_dir
    journal = folder / "bridge-transaction.json"
    app["atomic_write"](journal, json.dumps({"before": state["active"]["generation"], "after": candidate["generation"]}))
    app["install"](folder, state, candidate)
    journal.unlink()
    app["history"].sync_directory(folder)


def recover(folder, state: dict, app: dict) -> None:
    journal = folder / "bridge-transaction.json"
    try:
        transaction = json.loads(journal.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return
    active = state["active"]
    if not active or state["pending"]:
        raise Rejected("recovery_requires_administrator")
    if active["generation"] == transaction["before"]:
        app["replace_rules"](active, folder=folder, previous=None)
    elif active["generation"] != transaction["after"]:
        raise Rejected("recovery_requires_administrator")
    journal.unlink()
    app["history"].sync_directory(folder)


def respond(sock: socket.socket, peer_uid: int, callback) -> None:
    sock.settimeout(10)
    _, uid, _ = struct.unpack("iII", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII")))
    if uid != peer_uid:
        return
    try:
        with sock.makefile("rb") as incoming:
            raw = incoming.readline(REQUEST_LIMIT + 1)
        if not raw.endswith(b"\n") or len(raw) > REQUEST_LIMIT:
            raise Rejected("invalid_request")
        answer = callback(json.loads(raw))
    except Rejected as exc:
        answer = {"status": "rejected", "error": exc.code}
    except (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError):
        answer = {"status": "error", "error": "operation_failed"}
    encoded = json.dumps(answer, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n"
    if len(encoded) > 2 * 1024 * 1024 - 1024:
        encoded = b'{"status":"error","error":"response_too_large"}\n'
    sock.sendall(encoded)
