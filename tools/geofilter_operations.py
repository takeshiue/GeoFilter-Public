"""Bounded node operations dispatched through the authenticated local control socket."""

import base64
import fcntl
import ipaddress
import json
import os
import re
import signal
import socket
import stat
import subprocess
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

import geofilter_control as control
import geofilter_bridge_export as export
import geofilter_data
import geofilter_policy
import geofilter_traffic

LOG = re.compile(r"^gf ([a-f0-9]{20}) #([0-9]{1,3}) (block|audit) (.*)$")
LOG_FIELDS = re.compile(r"(?:^|\s)(SRC|DST|PROTO|SPT|DPT|LEN)=([^\s]+)")
LIVE_MAX_SECONDS = 60
FETCH_MAX_SECONDS = 105
HEADER = re.compile(r"^(\d+\.\d+) IP6? (\S+) > (\S+): (tcp|UDP)(?:[ ,]|$)")


class FetchExpired(BaseException):
    """Escape per-source fallback handlers when the whole request expires."""


def result(data: dict, **values) -> dict:
    return {"node_id": data["node_id"], "status": "ok", "result": values}


def capture_request(args, data: dict) -> dict:
    validate(args, data)
    if data["action"] != "capture":
        raise control.Rejected("unknown_action")
    parameters = data["parameters"]
    exact(parameters, {"interface", "seconds", "limit"})
    interface, seconds, limit = (parameters[key] for key in ("interface", "seconds", "limit"))
    authorized = os.environ.get("GEOFILTER_CAPTURE_INTERFACES", "").split()
    if (not isinstance(interface, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", interface)
            or interface not in authorized or interface not in {name for _, name in socket.if_nameindex()}
            or type(seconds) is not int or not 1 <= seconds <= 30
            or type(limit) is not int or not 1 <= limit <= 250):
        raise control.Rejected("invalid_capture_parameters")
    executable = next((name for name in ("/usr/bin/tcpdump", "/usr/sbin/tcpdump")
                       if os.access(name, os.X_OK)), None)
    if executable is None:
        raise control.Rejected("capture_unavailable")
    command = [executable, "-Z", "root", "-p", "-Q", "in", "-i", interface, "-s", "128",
               "-l", "-nn", "-tt", "-q", "-c", str(limit), "tcp or udp"]
    start = datetime.now(UTC).isoformat()
    try:
        process = subprocess.run(command, capture_output=True, timeout=seconds, env={"LC_ALL": "C"}, check=True)
        output = process.stdout
        stopped_by = "packet_limit"
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or b""
        stopped_by = "time_limit"
    headers = []
    lines = output.decode("ascii", errors="replace").splitlines()
    for line in lines:
        matched = HEADER.match(line)
        if not matched:
            continue
        stamp, sender, receiver, protocol = matched.groups()
        source, _, source_port = sender.rpartition(".")
        destination, _, destination_port = receiver.rpartition(".")
        try:
            headers.append(dict(at=datetime.fromtimestamp(float(stamp), UTC).isoformat(), protocol=protocol.lower(),
                                source_ip=str(ipaddress.ip_address(source)), source_port=int(source_port),
                                destination_ip=str(ipaddress.ip_address(destination)),
                                destination_port=int(destination_port)))
        except (ValueError, OSError, OverflowError):
            continue
    return result(data, interface=interface, start=start, end=datetime.now(UTC).isoformat(),
                  stopped_by=stopped_by, packets=headers, unparsed=len(lines) - len(headers))


def exact(parameters: dict, fields: set[str]) -> None:
    if not isinstance(parameters, dict) or parameters.keys() != fields:
        raise control.Rejected("invalid_parameters")


def decision(args, data: dict, state: dict, app: dict) -> dict:
    parameters = data["parameters"]
    exact(parameters, {"source_ip", "protocol", "port", "view"})
    source = ipaddress.ip_address(parameters["source_ip"])
    protocol, port, view = (parameters[key] for key in ("protocol", "port", "view"))
    if protocol not in ("tcp", "udp") or type(port) is not int or not 1 <= port <= 65535:
        raise control.Rejected("invalid_parameters")
    snapshot = state["pending"]["snapshot"] if state["pending"] else state["active"]
    if snapshot is None:
        raise control.Rejected("no_active_config")
    table_present = app["owned_table"]() is not None
    if view == "saved":
        policy = app["read_config"](args.config, require_current=True)
        if policy["source"] != snapshot["policy"]["source"]:
            release = release_for_policy(args.state_dir, snapshot, policy)
            snapshot = dict(policy=policy, release=release, audit=snapshot["audit"])
    elif view != "active":
        raise control.Rejected("invalid_parameters")
    answer = app["network_result"](snapshot, ipaddress.ip_network(source), protocol, port,
                                   display_rule=geofilter_traffic.mask_rule)
    return result(data, source_ip=str(source), protocol=protocol, port=port, view=view,
                  generation=snapshot.get("generation"), table_present=table_present, explanation=answer)


def sample(args, app: dict) -> tuple:
    with app["shared_state_lock"](args.state_dir):
        state = app["load_state"](args.state_dir)
        snapshot = state["pending"]["snapshot"] if state["pending"] else state["active"]
        objects = app["owned_table"]()
        if snapshot is None or objects is None:
            raise control.Rejected("no_active_config")
        policy = snapshot["policy"]
        if policy["config_version"] not in (4, 5):
            raise control.Rejected("unsupported_config")
        identity = (snapshot["generation"], snapshot["audit"],
                    tuple(item["table"].get("handle") for item in objects if "table" in item),
                    tuple(item["rule"].get("handle") for item in objects if "rule" in item))
        values, labels, incomplete = geofilter_traffic.metric_rows(snapshot, objects)
        return datetime.now(UTC).isoformat(), identity, values, labels, policy["ports"], incomplete


def live(args, data: dict, app: dict) -> dict:
    parameters = data["parameters"]
    exact(parameters, {"seconds", "block_threshold"})
    seconds = parameters["seconds"]
    threshold = parameters["block_threshold"]
    if (type(seconds) is not int or not 1 <= seconds <= LIVE_MAX_SECONDS
            or threshold is not None and (type(threshold) is not int or threshold < 1)):
        raise control.Rejected("invalid_parameters")
    start, before, baseline, _, _, before_incomplete = sample(args, app)
    time.sleep(seconds)
    end, after, current, labels, ports, after_incomplete = sample(args, app)
    if (before_incomplete or after_incomplete or before != after or current.keys() != baseline.keys() or
            any(row[index] < baseline[name][index] for name, row in current.items() for index in (0, 1))):
        return result(data, start=start, end=end, complete=False, reason="policy_or_counter_changed")
    measures = {name: [row[0] - baseline[name][0], row[1] - baseline[name][1]]
                for name, row in current.items()}
    count = sum(pair[0] for name, pair in measures.items() if labels[name][1] == "blocked")
    return result(data, start=start, end=end, complete=True, generation=before[0],
                  mode="audit" if before[1] else "enforce", metrics=export.rows(measures, labels, ports),
                  block_threshold_exceeded=count >= threshold if threshold is not None else None)


def journal_event(row: dict) -> dict | None:
    message = row.get("MESSAGE")
    match = LOG.fullmatch(message) if isinstance(message, str) else None
    if not match:
        return None
    generation, rule, action, message = match.groups()
    fields = dict(LOG_FIELDS.findall(message))
    if fields.get("PROTO") not in ("TCP", "UDP"):
        return None
    try:
        at = datetime.fromtimestamp(int(row["__REALTIME_TIMESTAMP"]) / 1e6, UTC).isoformat()
        return dict(at=at, generation=generation, rule=int(rule),
                    verdict="blocked" if action == "block" else "would_block",
                    source_ip=str(ipaddress.ip_address(fields["SRC"])),
                    destination_ip=str(ipaddress.ip_address(fields["DST"])),
                    protocol=fields["PROTO"].lower(), source_port=int(fields["SPT"]),
                    destination_port=int(fields["DPT"]), packet_bytes=int(fields["LEN"]))
    except (KeyError, OSError, OverflowError, TypeError, ValueError):
        return None


def journal(data: dict, action: str, *, logging_enabled: bool | None = None) -> dict:
    parameters = data["parameters"]
    if action == "log_size":
        exact(parameters, {"threshold_bytes"})
        threshold = parameters["threshold_bytes"]
        if threshold is not None and (type(threshold) is not int or threshold < 1):
            raise control.Rejected("invalid_parameters")
        files = []
        for directory in (Path("/var/log/journal"), Path("/run/log/journal")):
            for path in sorted(directory.glob("*/*.journal*")):
                try:
                    metadata = path.lstat()
                except FileNotFoundError:
                    continue
                if stat.S_ISREG(metadata.st_mode):
                    files.append({"store": str(directory), "file": path.name, "bytes": metadata.st_size})
        total = sum(item["bytes"] for item in files)
        return result(data, files=files, total_bytes=total, scope="shared_system_journal",
                      threshold_exceeded=total >= threshold if threshold is not None else None)
    exact(parameters, {"minutes", "limit", "source_ip"})
    minutes, limit = parameters["minutes"], parameters["limit"]
    if (type(minutes) is not int or not 1 <= minutes <= 1440 or type(limit) is not int or not 1 <= limit <= 500):
        raise control.Rejected("invalid_parameters")
    address = str(ipaddress.ip_address(parameters["source_ip"])) if parameters["source_ip"] is not None else None
    scan_limit = min(5000, max(500, limit * 10)) if address is not None else limit
    grep = r"^gf [a-f0-9]{20} #[0-9]{1,3} (block|audit) "
    # Compare historical addresses after parsing so IPv6 compression differences do not hide matches.
    process = subprocess.run(
        ["/usr/bin/journalctl", "--no-pager", "--quiet", "--output=json",
         "--output-fields=MESSAGE", "_TRANSPORT=kernel",
         f"--since=-{minutes}min", f"--lines={scan_limit + 1}", f"--grep={grep}"],
        capture_output=True, text=True, timeout=15,
    )
    # journalctl returns 1 for an empty grep result.
    if process.returncode and not (process.returncode == 1 and not process.stdout and not process.stderr):
        process.check_returncode()
    lines = process.stdout.splitlines()
    matching = [event for line in lines[-scan_limit:] if (event := journal_event(json.loads(line))) is not None
                and (address is None or event["source_ip"] == address)]
    rows = matching[-limit:]
    coverage = {"truncated": len(lines) > scan_limit or len(matching) > limit,
                "coverage": "rate_limited_kernel_log", "current_logging_enabled": logging_enabled}
    if action == "log_file":
        raw = "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows).encode("utf-8")
        return result(data, filename="geofilter-blocked.jsonl", content_base64=base64.b64encode(raw).decode("ascii"),
                      media_type="application/x-ndjson", records=len(rows), **coverage)
    return result(data, events=rows, **coverage)


def replace_rules(source: str, rules: list, app: dict) -> str:
    before = app["load_settings"](source)
    if before.get("config_version") != 5 or not isinstance(rules, list) or len(rules) > 64:
        raise control.Rejected("unsupported_config")
    rows = []
    normalized = []
    for row in rules:
        exact(row, {"from", "protocol", "ports", "action"})
        terms = row["from"]
        if isinstance(terms, str):
            # Same parser as the configuration file, so any_of:/all_of: strings keep their meaning.
            try:
                selector, atoms = geofilter_policy.source_expression(terms)
            except ValueError:
                raise control.Rejected("invalid_rule_sources") from None
        elif isinstance(terms, dict) and set(terms) in ({"any_of"}, {"all_of"}):
            selector, atoms = next(iter(terms.items()))
        else:
            raise control.Rejected("invalid_rule_sources")
        if not isinstance(atoms, list) or not all(isinstance(atom, str) for atom in atoms):
            raise control.Rejected("invalid_rule_sources")
        ports = row["ports"]
        if ports != "ALL" and (not isinstance(ports, list) or not all(type(port) is int for port in ports)):
            raise control.Rejected("invalid_rule_ports")
        if row["protocol"] not in ("tcp", "udp", "ALL") or row["action"] not in ("block", "bypass"):
            raise control.Rejected("invalid_rule_action")
        rows.append("    { from = { " + selector + " = " + json.dumps(atoms, ensure_ascii=False)
                    + " }, protocol = " + json.dumps(row["protocol"]) + ", ports = " + json.dumps(ports)
                    + ", action = " + json.dumps(row["action"]) + " }")
        normalized.append(dict(row, **{"from": {selector: atoms}}))
    prefix, _, suffix = control.geofilter_ui.split_rules(source, len(before["rules"]))
    updated = prefix + "\n" + ",\n".join(rows) + "\n" + suffix
    after = app["load_settings"](updated)
    before["rules"] = normalized
    if after != before:
        raise control.Rejected("unsafe_config_edit")
    return updated


def set_debug(source: str, enabled: bool, app: dict) -> str:
    if type(enabled) is not bool:
        raise control.Rejected("invalid_debug_setting")
    expected = app["load_settings"](source)
    value = "true" if enabled else "false"
    if "debug" not in expected:
        candidate = source.rstrip("\n") + "\n\n[debug]\nenabled = " + value + "\n"
    else:
        section = re.compile(r"(?ms)^([ \t]*\[debug\][^\n]*\n)(.*?)(?=^[ \t]*\[|\Z)")
        inline = re.compile(r"(?m)^([ \t]*debug[ \t]*=[ \t]*)\{[^\n]*?\}([ \t]*(?:#.*)?$)")

        def update_section(match: re.Match) -> str:
            body, count = re.subn(r"(?m)^([ \t]*enabled[ \t]*=[ \t]*)(?:true|false)(?=[ \t]*(?:#|$))",
                                  lambda row: row[1] + value, match[2])
            return match[1] + (body if count else "enabled = " + value + "\n" + body)

        candidate, count = section.subn(update_section, source, count=1)
        if not count:
            candidate = inline.sub(lambda row: row[1] + "{ enabled = " + value + " }" + row[2], source, count=1)
    expected["debug"] = {"enabled": enabled}
    if app["load_settings"](candidate) != expected:
        raise control.Rejected("cannot_update_debug_setting")
    return candidate


def dataset_summary(release: dict) -> dict:
    return {name: {"sha256": meta["sha256"], "version": meta.get("version"),
                   "fetched_at": meta.get("fetched_at"), "status": meta["last_result"].split(":", 1)[0]}
            for name, meta in release["datasets"].items()}


def dataset_identities(release: dict) -> dict:
    return {name: meta["sha256"] for name, meta in release["datasets"].items()}


def staged_release(folder: Path, view: str, active: dict, policy: dict) -> dict:
    try:
        update = json.loads((folder / f"bridge-datasets-{view}.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise control.Rejected("no_staged_dataset") from None
    if update["generation"] != active["generation"] or update["policy_sha256"] != control.sha(policy["source"]):
        raise control.Rejected("stale_staged_dataset")
    # The staged data was verified when fetched; the required signer may have changed since.
    if not signed_as_required(folder, update["release"], policy):
        raise control.Rejected("stale_staged_dataset")
    return update["release"]


def masked_rule(rule: dict) -> dict:
    # before_rules keep the configuration file's spelling; an unfamiliar atom such as "not:JP" is masked too, which errs safe.
    key, atoms = geofilter_policy.source_expression(rule["from"])
    return geofilter_traffic.mask_rule(rule | {"from": {key: atoms}})


def signed_as_required(folder: Path, release: dict, policy: dict) -> bool:
    """Applied country data must have been verified by the signer the saved policy now demands."""
    # Decide whether country data matters before reading the key, so a policy that never uses it is not blocked by it.
    if not policy.get("geoip", {}).get("signed_updates_dir") or "country" not in geofilter_data.dataset_sources(policy, folder):
        return True
    try:
        signer = geofilter_data.configured_signer(policy)
    except ValueError:
        raise control.Rejected("signature_key_unavailable") from None
    return release.get("datasets", {}).get("country", {}).get("signer_sha256") == signer


def release_for_policy(folder: Path, active: dict, policy: dict, *, allow_staged: bool = True) -> dict:
    release = active["release"]
    required = set()
    for row in policy["rules"]:
        for atom in next(iter(row["from"].values())):
            atom = atom.lstrip("!")
            if atom != "ALL" and re.match(r"^(?:[A-Z]{2}$|AS[0-9]+$|tor$|(?:ai|crawler|cdn):)", atom):
                required.add(atom)
    if not required <= release["matches"].keys() or not signed_as_required(folder, release, policy):
        if not allow_staged:
            raise control.Rejected("dataset_apply_permission_required")
        return staged_release(folder, "saved", active, policy)
    return release


def ensure_local_timers_unchanged(active: dict, candidate: dict) -> None:
    def settings(policy: dict) -> tuple:
        auto = policy.get("auto_update", {})
        return auto.get("time") if auto.get("enabled") else None, bool(policy.get("mail"))

    if settings(active["policy"]) != settings(candidate):
        raise control.Rejected("local_timer_configuration_required")


def record_action(args, data: dict, operation: str, app: dict, **details) -> None:
    audit = args.state_dir / "bridge-actions.json"
    try:
        history = json.loads(audit.read_text(encoding="utf-8"))
    except FileNotFoundError:
        history = []
    history.append({"at": datetime.now(UTC).isoformat(), "action": operation,
                    "actor": data["subject"], "client_id": data["client_id"], **details})
    app["atomic_write"](audit, json.dumps(history[-100:]))


def changes(args, data: dict, state: dict, app: dict) -> dict:
    action, parameters = data["action"], data["parameters"]
    active = state["active"]
    if active is None or active["policy"]["config_version"] != 5:
        raise control.Rejected("unsupported_config")
    if action in ("confirm_change", "confirm_change_with_data", "confirm_data"):
        exact(parameters, {"generation"})
        pending = state["pending"]
        actor = [data[key] for key in ("subject", "client_id", "bridge_peer")]
        if (not pending or pending.get("bridge_confirmation") != {"actor": actor, "action": action}
                or pending["snapshot"]["generation"] != parameters["generation"]
                or pending["deadline"] <= time.monotonic()):
            raise control.Rejected("confirmation_unavailable")
        snapshot = pending["snapshot"]
        ensure_local_timers_unchanged(active, snapshot["policy"])
        if action == "confirm_change" and snapshot["release"] != active["release"]:
            raise control.Rejected("dataset_apply_permission_required")
        # The signer may have been replaced during the trial window; an unconfirmed change rolls back on its own.
        if not signed_as_required(args.state_dir, snapshot["release"], snapshot["policy"]):
            raise control.Rejected("stale_staged_dataset")
        app["confirm_state"](args.state_dir, state, snapshot, sync_timer=False, changes=pending["changes"])
        app["stop_expiry"](pending["token"])
        record_action(args, data, action, app, generation=parameters["generation"])
        return result(data, generation=parameters["generation"], outcome="confirmed")
    if state["pending"]:
        raise control.Rejected("change_in_progress")
    before = active["policy"]["source"]
    saved = app["config_source"](args.config)
    exact(parameters, {"digest", "rules", "debug_enabled"} if action == "save_rules" else {"digest"})
    details = {key: data[key] for key in ("node_id", "action", "subject", "client_id", "bridge_peer")}
    details.update(generation=active["generation"], saved_sha256=control.sha(saved))
    policy = active["policy"]
    release = active["release"]
    if action == "save_rules":
        rules, debug_enabled = parameters["rules"], parameters["debug_enabled"]
        if rules is None and debug_enabled is None:
            raise control.Rejected("no_config_changes_requested")
        updated = replace_rules(saved, rules, app) if rules is not None else saved
        if debug_enabled is not None:
            updated = set_debug(updated, debug_enabled, app)
        policy = app["current_policy"](app["load_settings"](updated), updated)
        # Parsed like after_rules, so the preview compares like with like instead of raw file spelling against parsed atoms.
        saved_policy = app["current_policy"](app["load_settings"](saved), saved)
        details.update(candidate_sha256=control.sha(updated), before_rules=saved_policy["rules"],
                       after_rules=policy["rules"], before_debug=app["read_config"](args.config)["debug"],
                       after_debug=policy["debug"])
    elif action in ("try_config", "try_config_with_data"):
        policy = app["read_config"](args.config, require_current=True)
        ensure_local_timers_unchanged(active, policy)
        details.update(before_rules=active["policy"]["rules"], after_rules=policy["rules"])
        release = (staged_release(args.state_dir, "saved", active, policy) if action == "try_config_with_data"
                   else release_for_policy(args.state_dir, active, policy, allow_staged=False))
    else:
        if saved != before:
            raise control.Rejected("stale_staged_dataset")
        release = staged_release(args.state_dir, "active", active, policy)
    if action != "save_rules":
        details.update(applied=dataset_identities(active["release"]), candidate=dataset_identities(release))
    digest = control.sha(json.dumps(details, sort_keys=True))
    details["digest"] = digest
    if parameters["digest"] is None:
        app["atomic_write"](args.state_dir / "bridge-preview.json", json.dumps(details))
        # The node-side review file keeps real addresses for the administrator; the MCP reply never does.
        shown = {key: [masked_rule(rule) for rule in value] if key in ("before_rules", "after_rules") else value
                 for key, value in details.items()}
        return result(data, outcome="preview", **shown)
    approval, deadline = control.approved(args.state_dir, action, parameters["digest"], digest)
    if action == "save_rules":
        control.geofilter_ui.save_candidate(
            args.config, saved.encode("utf-8"), updated,
            lambda *_: None, None, None, lambda: "save",
            before_replace=lambda: control.consume(approval, args.state_dir, deadline, app),
        )
        record_action(args, data, action, app, digest=digest)
        return result(data, outcome="saved", digest=digest)
    if app["owned_table"]() is None:
        raise control.Rejected("active_table_missing")
    directory = args.config.parent
    with directory_lock(directory):
        if app["config_source"](args.config) != saved:
            raise control.Rejected("saved_config_out_of_sync")
        control.consume(approval, args.state_dir, deadline, app)
        candidate = dict(policy=policy, release=release, audit=active["audit"])
        app["history"].prepare(args.state_dir, candidate, app["VERSION"])
        deltas = app["geofilter_data"].delta(active["release"], release, args.state_dir, detail=True)
        confirm_action = {"apply_data": "confirm_data", "try_config": "confirm_change",
                          "try_config_with_data": "confirm_change_with_data"}[action]
        confirmation = {"actor": [data[key] for key in ("subject", "client_id", "bridge_peer")],
                        "action": confirm_action}
        pending = app["apply_candidate"](args, state, candidate, True, deltas, bridge_confirmation=confirmation)
        record_action(args, data, action, app, generation=candidate["generation"], digest=digest)
    return result(data, outcome="provisional", generation=candidate["generation"], digest=digest,
                  confirm_within_seconds=max(0, int(pending["deadline"] - time.monotonic())))


@contextmanager
def directory_lock(path: Path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


@contextmanager
def fetch_deadline():
    def expire(_number, _frame):
        raise FetchExpired

    previous = signal.signal(signal.SIGALRM, expire)
    try:
        signal.setitimer(signal.ITIMER_REAL, FETCH_MAX_SECONDS)
        yield
    except FetchExpired:
        raise control.Rejected("dataset_fetch_timeout") from None
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def fetch_datasets(args, data: dict, app: dict) -> dict:
    parameters = data["parameters"]
    exact(parameters, {"view"})
    view = parameters["view"]
    if view not in ("active", "saved"):
        raise control.Rejected("invalid_parameters")
    with (args.state_dir / "lock").open("a") as lock:
        with fetch_deadline():
            fcntl.flock(lock, fcntl.LOCK_EX)
            state = app["load_state"](args.state_dir)
            active = state["active"]
            if not active or active["policy"]["config_version"] != 5:
                raise control.Rejected("unsupported_config")
            if state["pending"]:
                raise control.Rejected("change_in_progress")
            policy = active["policy"] if view == "active" else app["read_config"](args.config, require_current=True)
            release = app["collect_current"](args, state, policy, refresh=True, notify=False)
            fallback = [name for name, meta in release["datasets"].items() if meta["last_result"].startswith("fallback:")]
            if fallback:
                return result(data, outcome="degraded", fallback=fallback)
            staged = json.dumps({"generation": active["generation"], "policy_sha256": control.sha(policy["source"]),
                                 "release": release})
        # Keep the deadline out of the atomic replacement and its filesystem recovery.
        app["atomic_write"](args.state_dir / f"bridge-datasets-{view}.json", staged)
        record_action(args, data, "fetch_data", app, generation=active["generation"])
        return result(data, generation=active["generation"], outcome="staged", view=view,
                      applied=dataset_summary(active["release"]), fetched=dataset_summary(release))


def dispatch_change(args, data: dict, app: dict) -> dict:
    with (args.state_dir / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = app["load_state"](args.state_dir)
        control.recover(args.state_dir, state, app)
        return changes(args, data, state, app)


def validate(args, data: dict) -> None:
    exact(data, {"action", "node_id", "subject", "client_id", "bridge_peer", "parameters"})
    if (data["node_id"] != args.node_id or not isinstance(data["bridge_peer"], str)
            or not control.DIGEST.fullmatch(data["bridge_peer"])
            or any(not isinstance(data[key], str) or not 1 <= len(data[key]) <= 256
                   or not data[key].isprintable() for key in ("subject", "client_id"))):
        raise control.Rejected("invalid_request")


def dispatch(args, data: dict, app: dict) -> dict:
    validate(args, data)
    action = data["action"]
    if action == "live":
        return live(args, data, app)
    if action == "log_size":
        return journal(data, action)
    if action in ("blocked", "log_file"):
        with app["shared_state_lock"](args.state_dir):
            state = app["load_state"](args.state_dir)
            snapshot = state["pending"]["snapshot"] if state["pending"] else state["active"]
            enabled = snapshot["policy"].get("debug") if snapshot else None
        return journal(data, action, logging_enabled=enabled)
    if action == "decision":
        with app["shared_state_lock"](args.state_dir):
            return decision(args, data, app["load_state"](args.state_dir), app)
    if action == "history":
        exact(data["parameters"], set())
        with app["shared_state_lock"](args.state_dir):
            try:
                rows = json.loads((args.state_dir / "bridge-actions.json").read_text(encoding="utf-8"))
            except FileNotFoundError:
                rows = []
            return result(data, actions=rows)
    if action == "fetch_data":
        return fetch_datasets(args, data, app)
    if action not in ("apply_data", "save_rules", "try_config", "try_config_with_data",
                      "confirm_change", "confirm_change_with_data", "confirm_data"):
        raise control.Rejected("unknown_action")
    return dispatch_change(args, data, app)
