"""Generation manifests, lifetime-based retention and daily dataset totals."""

from datetime import UTC, datetime, timedelta
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import uuid


def now():
    return datetime.now(UTC).isoformat()


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def prepare(folder, snapshot, version):
    config = snapshot["policy"]["source"]
    root = folder / "generations"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    generation = uuid.uuid4().hex[:20]
    manifest = dict(generation=generation, prepared_at=now(), activity_index="state.json#activity",
                    version=version, audit=snapshot["audit"],
                    config_sha256=hashlib.sha256(config.encode()).hexdigest(),
                    rules=[dict(number=i, **row) for i, row in enumerate(snapshot["policy"]["rules"], 1)],
                    datasets=snapshot["release"]["datasets"], month=snapshot["release"]["month"],
                    matches=snapshot["release"]["matches"])
    for data in manifest["datasets"].values():
        digest = data["sha256"]
        if not re.fullmatch("[0-9a-f]{64}", digest) or not (folder / "objects" / digest).is_file():
            raise ValueError("generation data missing; could not archive policy")
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        staged = Path(tmp) / "generation"
        staged.mkdir(mode=0o700)
        for name, content in (("config.toml", config), ("manifest.json", json.dumps(manifest))):
            path = staged / name
            with path.open("wb") as out:
                out.write(content.encode())
                out.flush()
                os.fchmod(out.fileno(), 0o400)
                os.fsync(out.fileno())
        sync_directory(staged)
        staged.rename(root / generation)
        sync_directory(root)
        sync_directory(folder)
    snapshot["generation"] = generation


def replay(folder, generation, read_config):
    if not re.fullmatch("[0-9a-f]{20}", generation):
        raise ValueError("invalid generation ID")
    path = folder / "generations" / generation
    try:
        manifest = json.loads((path / "manifest.json").read_text())
        cfg = path / "config.toml"
        if manifest["generation"] != generation or hashlib.sha256(cfg.read_bytes()).hexdigest() != manifest["config_sha256"]:
            raise ValueError("configuration digest mismatch")
        for source in manifest["datasets"].values():
            h = source["sha256"]
            if not re.fullmatch("[0-9a-f]{64}", h):
                raise ValueError("invalid object reference")
            with (folder / "objects" / h).open("rb") as content:
                if hashlib.file_digest(content, "sha256").hexdigest() != h:
                    raise ValueError("object digest mismatch")
        return dict(generation=generation, policy=read_config(cfg), audit=manifest["audit"],
                    release={k: manifest[k] for k in ("datasets", "matches", "month")})
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ValueError(f"historical decision cannot be reproduced for {generation}: {exc}") from exc


def transition(state, snapshot, event, at=None):
    history = list(state.get("activity", []))
    generation = snapshot.get("generation") if snapshot else None
    if history and generation is None and history[-1]["generation"] is None:
        return state
    if history or generation:
        history.append(dict(at=at or now(), generation=generation, event=event))
        state["activity"] = history
    return state


def periods(activity):
    for i, event in enumerate(activity):
        end = event.get("ended_at")
        if end is None and i + 1 < len(activity):
            end = activity[i + 1]["at"]
        yield event, end


def retained(state, history, at):
    latest = {}
    cutoff = at - timedelta(days=history["keep_days"])
    keep = set()
    for i, (event, until) in enumerate(periods(state.get("activity", []))):
        generation = event["generation"]
        if not generation:
            continue
        start = datetime.fromisoformat(event["at"])
        end = datetime.fromisoformat(until) if until is not None else at
        # Wall time may step backwards. Event order still records activation order.
        latest[generation] = i
        if max(start, end) >= cutoff:
            keep.add(generation)
    keep.update(sorted(latest, key=latest.get, reverse=True)[:history["keep_generations"]])
    for name in ("active", "previous"):
        if state.get(name) and state[name].get("generation"):
            keep.add(state[name]["generation"])
    return keep


def cleanup(folder, state, save):
    active = state.get("active")
    if state.get("pending") or not active or not active.get("generation"):
        return
    root = folder / "generations"
    objects = folder / "objects"
    keep = retained(state, active["policy"]["history"], datetime.now(UTC))
    available = {d.name: d for d in root.iterdir() if d.is_dir() and re.fullmatch("[0-9a-f]{20}", d.name)}
    if not keep <= available.keys():
        raise ValueError("history cleanup deferred: a retained generation is missing")
    hashes = set()
    cache = folder / "data-cache.json"
    if cache.is_file():
        hashes.update(v["sha256"] for v in json.loads(cache.read_text()).values())
    for key in keep:
        directory = available[key]
        data = json.loads((directory / "manifest.json").read_text())
        if data["generation"] != key or not (directory / "config.toml").is_file():
            raise ValueError("history cleanup deferred: incomplete manifest")
        hashes.update(d["sha256"] for d in data["datasets"].values())
    if any(not re.fullmatch("[0-9a-f]{64}", h) or not (objects / h).is_file() for h in hashes):
        raise ValueError("history cleanup deferred: a referenced object is missing")
    expired = [available[key] for key in available.keys() - keep]
    if any(d.is_symlink() or set(p.name for p in d.iterdir()) != {"config.toml", "manifest.json"}
           for d in expired):
        raise ValueError("history cleanup deferred: unknown generation files")
    activity = state.get("activity", [])
    compact = []
    for i, (event, end) in enumerate(periods(activity)):
        generation = event["generation"]
        if generation in keep:
            # The successor that closed the interval may itself be expiring.
            compact.append(dict(event, ended_at=end) if end is not None else event)
        elif generation is None and i and activity[i - 1]["generation"] in keep:
            compact.append(event)
    if len(compact) < len(activity):
        # Commit index compaction first. A retry can finish deleting any orphans.
        updated = dict(state, activity=compact)
        save(folder, updated)
        state["activity"] = compact
    for directory in expired:
        (directory / "config.toml").unlink()
        (directory / "manifest.json").unlink()
        directory.rmdir()
    if expired:
        sync_directory(root)
    if objects.is_dir():
        removed_object = False
        for obj in objects.iterdir():
            if obj.is_file() and re.fullmatch("[0-9a-f]{64}", obj.name) and obj.name not in hashes:
                obj.unlink()
                removed_object = True
        if removed_object:
            sync_directory(objects)


def enqueue(state, changes, day=None):
    if not any(any(values) for values in changes.values()):
        return state
    key = day or datetime.now().astimezone().date().isoformat()
    batches = dict(state.get("daily_changes", {}))
    counts = dict(batches.get(key, {}))
    for source, values in changes.items():
        if any(values):
            added, removed, *reassigned = values
            a, r, *prior = counts.get(source, (0, 0))
            counts[source] = [a + added, r + removed]
            if reassigned or prior:
                counts[source].append(sum(prior) + sum(reassigned))
    batches[key] = counts
    state["daily_changes"] = batches
    return state


def deliver(folder, state, send, save, day=None):
    active = state.get("active")
    if not active or not active["policy"].get("mail"):
        return
    today = day or datetime.now().astimezone().date().isoformat()
    for date, counts in sorted(list(state.get("daily_changes", {}).items())):
        if date >= today:
            continue
        lines = []
        for source, (added, removed, *reassigned) in sorted(counts.items()):
            line = f"{source}: +{added} -{removed}"
            if reassigned:
                line += f" (reassigned: {reassigned[0]})"
            lines.append(line)
        body = "\n".join(lines)
        send(active["policy"]["mail"], f"GeoFilter dataset changes {date}", body)
        del state["daily_changes"][date]
        save(folder, state)
