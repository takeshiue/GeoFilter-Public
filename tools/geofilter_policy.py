"""Ordered GeoFilter rules. The same interval model drives nftables and explanations."""

import ipaddress
import re

import geofilter_data


def merge(intervals):
    result = []
    for low, high in sorted(intervals):
        if result and low <= result[-1][1] + 1:
            result[-1][1] = max(high, result[-1][1])
        else:
            result.append([low, high])
    return result


def intersection(left, right):
    i = j = 0
    common = []
    while i < len(left) and j < len(right):
        a, b = left[i]
        c, d = right[j]
        if max(a, c) <= min(b, d):
            common.append([max(a, c), min(b, d)])
        if b <= d:
            i += 1
        if d <= b:
            j += 1
    return common


def difference(left, right):
    result = []
    j = 0
    for low, high in left:
        while j < len(right) and right[j][1] < low:
            j += 1
        while j < len(right) and right[j][0] <= high:
            a, b = right[j]
            if low < a:
                result.append([low, a - 1])
            low = max(low, b + 1)
            if b >= high:
                break
            j += 1
        if low <= high:
            result.append([low, high])
    return result


def valid_atom(value, cdn, tor, version=4):
    if not isinstance(value, str):
        raise ValueError("source must be an IP, CIDR, country, ASN, CDN, tor or ALL")
    if version == 5:
        if re.fullmatch(r"asn:[0-9]+", value):
            value = "AS" + value[4:]
        elif re.fullmatch(r"not:[A-Z]{2}", value):
            value = "!" + value[4:]
    if value == "ALL" or re.fullmatch("!?[A-Z]{2}", value):
        return value
    if version == 5 and value in geofilter_data.AI_FEEDS:
        return value
    if value == "!SELECT_COUNTRY":
        raise ValueError("select allowed Web countries before applying the packaged template")
    if value.startswith("cdn:"):
        if value[4:] not in cdn:
            raise ValueError(f"missing [{value.replace(':', '.')}] definition")
        return value
    if value == "tor":
        if not tor:
            raise ValueError("tor source requires [tor].enabled")
        return value
    if re.fullmatch(r"AS[1-9][0-9]{0,9}", value) and int(value[2:]) <= 4294967295:
        return value
    if "%" in value:
        raise ValueError("scoped addresses are unsupported")
    try:
        ipaddress.ip_network(value)
    except ValueError as exc:
        if "/" in value:
            try:
                corrected = ipaddress.ip_network(value, strict=False)
            except ValueError:
                pass
            else:
                raise ValueError(f"host bits set in {value!r}, use {corrected}") from exc
        raise ValueError(f"invalid source {value!r}") from exc
    return value


def source_expression(source, version=5):
    if isinstance(source, str):
        operator, _, values = source.partition(":")
        if version == 5 and operator in ("any_of", "all_of"):
            source = {operator: values.split(",")}
        else:
            source = {"any_of": [source]}
    if not isinstance(source, dict) or len(source) != 1 or not (source.keys() & {"all_of", "any_of"}):
        raise ValueError("expected a single source or one of any_of/all_of")
    key, atoms = next(iter(source.items()))
    if not isinstance(atoms, list) or not atoms:
        raise ValueError(f"{key} must contain sources")
    return key, atoms


def parse_source(source, cdn, tor, version=5):
    key, atoms = source_expression(source, version)
    return {key: [valid_atom(a, cdn, tor, version) for a in atoms]}


def parse_rules(rows, cdn, tor, *, version=4):
    if not isinstance(rows, list):
        raise ValueError("rules must be an array")
    result = []
    selected = {"tcp": set(), "udp": set()}
    for n, row in enumerate(rows, 1):
        where = f"rule #{n}"
        fields = {"protocol", "ports", "from", "action"}
        if not isinstance(row, dict) or row.keys() != fields:
            raise ValueError(f"{where}: expected fields protocol, ports, from, action")
        proto, ports, source, action = (row[k] for k in ("protocol", "ports", "from", "action"))
        if proto not in ("tcp", "udp", "ALL"):
            raise ValueError(f"{where}: protocol must be tcp, udp or ALL")
        if ports != "ALL" and (not isinstance(ports, list) or not ports or
                               any(type(p) is not int or not 1 <= p <= 65535 for p in ports) or
                               len(set(ports)) != len(ports)):
            raise ValueError(f"{where}: ports must be ALL or a list of distinct ports (1-65535)")
        if action not in ("block", "bypass"):
            raise ValueError(f"{where}: action must be block or bypass")
        try:
            source = parse_source(source, cdn, tor, version)
        except ValueError as exc:
            raise ValueError(f"{where}: from: {exc}") from exc
        result.append({**row, "from": source})
        for transport in ("tcp", "udp") if proto == "ALL" else (proto,):
            selected[transport].update(["ALL"] if ports == "ALL" else ports)
    ports = {k: sorted(p for p in v if p != "ALL") + (["ALL"] if "ALL" in v else [])
             for k, v in selected.items()}
    return result, ports


def atom_ranges(atom, family, release):
    universe = [[0, (1 << (32 if family == "4" else 128)) - 1]]
    if atom == "ALL":
        return universe
    if atom.startswith("!"):
        return difference(universe, atom_ranges(atom[1:], family, release))
    if atom in release["matches"]:
        return release["matches"][atom][family]
    network = ipaddress.ip_network(atom)
    if network.version != int(family):
        return []
    return [[int(network.network_address), int(network.broadcast_address)]]


def rule_ranges(row, family, release):
    op, atoms = next(iter(row["from"].items()))
    if op == "any_of":
        return merge(interval for atom in atoms for interval in atom_ranges(atom, family, release))
    result = atom_ranges(atoms[0], family, release)
    for atom in atoms[1:]:
        result = intersection(result, atom_ranges(atom, family, release))
    return result


def label(index, rule):
    op, atoms = next(iter(rule["from"].items()))
    source = atoms[0] if len(atoms) == 1 else f"{op}({', '.join(atoms)})"
    ports = "ALL" if rule["ports"] == "ALL" else ",".join(map(str, rule["ports"]))
    return f"#{index} from={source} protocol={rule['protocol']} ports={ports} action={rule['action']}"


def partition(snapshot, family, remaining, protocol, port, *, display_rule=None):
    """Only the unmatched intervals reach the next rule."""
    for i, row in enumerate(snapshot["policy"]["rules"], 1):
        if row["protocol"] not in (protocol, "ALL") or (row["ports"] != "ALL" and port not in row["ports"]):
            continue
        hit = intersection(remaining, rule_ranges(row, family, snapshot["release"]))
        if hit:
            atoms = next(iter(row["from"].values()))
            visible = display_rule(row) if display_rule is not None else row
            visible_atoms = next(iter(visible["from"].values()))
            reasons = [shown for atom, shown in zip(atoms, visible_atoms)
                       if intersection(hit, atom_ranges(atom, family, snapshot["release"]))]
            verdict = "would block" if row["action"] == "block" and snapshot["audit"] else row["action"]
            yield verdict, f"{label(i, visible)}; matched {', '.join(reasons)}", hit
            remaining = difference(remaining, hit)
            if not remaining:
                break
    if remaining:
        yield "pass", "no matching rule", remaining


def decision(snapshot, network, protocol, port, *, display_rule=None):
    span = [[int(network.network_address), int(network.broadcast_address)]]
    return [(action, detail) for action, detail, _ in
            partition(snapshot, str(network.version), span, protocol, port, display_rule=display_rule)]


def format_decision(snapshot, network, protocol, port, *, display_rule=None):
    return " | ".join(f"{action} ({detail})" for action, detail in
                      decision(snapshot, network, protocol, port, display_rule=display_rule))


def counter_rows(policy):
    for protocol, ports in policy["ports"].items():
        for port in ports:
            yield protocol, port, f"{protocol}/{port}"


def counter_values(objects):
    values = {}
    for obj in objects or []:
        rule = obj.get("rule", {})
        if "comment" in rule:
            for expr in rule.get("expr", []):
                if "counter" in expr:
                    values[rule["comment"]] = expr["counter"]
    return values


def live_rows(snapshot, objects):
    counts = counter_values(objects)
    mode = "inactive" if objects is None else "audit" if snapshot["audit"] else "enforce"
    rows = []
    for _, _, key in counter_rows(snapshot["policy"]):
        rows.append((key, counts.get("received:" + key, {}).get("packets"),
                     counts.get("blocked:" + key, {}).get("packets")))
    return mode, rows


def nft_match(row, num, family):
    proto, ports = row["protocol"], row["ports"]
    if ports == "ALL":
        transport = "meta l4proto { tcp, udp }" if proto == "ALL" else f"meta l4proto {proto}"
    else:
        numbers = ", ".join(map(str, ports))
        transport = (f"meta l4proto {{ tcp, udp }} th dport {{ {numbers} }}" if proto == "ALL"
                     else f"{proto} dport {{ {numbers} }}")
    return f"{transport} {'ip' if family == '4' else 'ip6'} saddr @s{num}_{family} goto hit{num}"


def render(snapshot, replace, nft_set, table, owner, priority, generation):
    policy = snapshot["policy"]
    lines = [f"delete table inet {table}"] if replace else []
    lines.extend([f"create table inet {table}", f"table inet {table} {{", f"chain {owner} {{}}"])
    verdict = "return" if snapshot["audit"] else "drop"
    for chain, tag, action in (("received", "received", "return"), ("denied", "blocked", verdict)):
        lines.append(f"chain {chain} {{")
        for proto, port, key in counter_rows(policy):
            selector = f"meta l4proto {proto}" if port == "ALL" else f"{proto} dport {port}"
            lines.append(f'{selector} counter {action} comment "{tag}:{key}"')
        lines.append("}")
    for n, row in enumerate(policy["rules"], 1):
        for f in ("4", "6"):
            intervals = rule_ranges(row, f, snapshot["release"])
            lines.append(nft_set(f"s{n}_{f}", f, intervals))
        lines.append(f"chain hit{n} {{")
        if policy["debug"]:
            action = "audit" if snapshot["audit"] and row["action"] == "block" else row["action"]
            lines.append(f'limit rate 5/minute burst 5 packets log prefix "gf {generation} #{n} {action} "')
        action = "goto denied" if row["action"] == "block" else "return"
        lines.extend([f'counter {action} comment "rule:{n}"', "}"])
    lines.extend(["chain inbound {", f"type filter hook input priority {priority}; policy accept;",
                  'iifname "lo" return', "jump received", "ct state established,related return"])
    for n, row in enumerate(policy["rules"], 1):
        for f in ("4", "6"):
            lines.append(nft_match(row, n, f))
    lines.extend(["}", "}", ""])
    return "\n".join(lines)

def switch_data(snapshot, objects, nft_set, apply_nft, table):
    """Stage inactive address sets, then switch every source test and log prefix together."""
    if objects is None:
        raise ValueError("GeoFilter table is absent during update")
    names = {obj["set"]["name"] for obj in objects if "set" in obj}
    refs = {}
    logs = {}
    for obj in objects:
        rule = obj.get("rule", {})
        for expr in rule.get("expr", []):
            right = expr.get("match", {}).get("right")
            if rule["chain"] == "inbound" and isinstance(right, str) and right.startswith("@s"):
                refs[right[1:]] = rule["handle"]
            if "log" in expr:
                logs[rule["chain"]] = rule["handle"]
    stage, switch = [], []
    for n, row in enumerate(snapshot["policy"]["rules"], 1):
        for f in ("4", "6"):
            base = f"s{n}_{f}"
            alternate = base + "_next"
            if len({base, alternate} & refs.keys()) != 1:
                raise ValueError(f"cannot find active GeoFilter set for rule #{n}")
            current = base if base in refs else alternate
            if current not in names:
                raise ValueError(f"missing GeoFilter set for rule #{n}")
            candidate = alternate if current == base else base
            if candidate in names:
                stage.append(f"delete set inet {table} {candidate}")
            intervals = rule_ranges(row, f, snapshot["release"])
            stage.append("add " + nft_set(f"inet {table} {candidate}", f, intervals))
            match = nft_match(row, n, f).replace("@" + base + " ", "@" + candidate + " ")
            switch.append(f"replace rule inet {table} inbound handle {refs[current]} {match}")
        if snapshot["policy"]["debug"]:
            chain = f"hit{n}"
            if chain not in logs:
                raise ValueError(f"missing GeoFilter log rule #{n}")
            action = "audit" if snapshot["audit"] and row["action"] == "block" else row["action"]
            switch.append(f'replace rule inet {table} {chain} handle {logs[chain]} limit rate 5/minute '
                          f'burst 5 packets log prefix "gf {snapshot["generation"]} #{n} {action} "')
    if stage:
        apply_nft("\n".join(stage) + "\n")
        apply_nft("\n".join(switch) + "\n")
