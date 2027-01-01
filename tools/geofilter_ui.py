"""Interactive setup and counter display for the GeoFilter command."""
import curses
import difflib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import socket
import stat
import sys
import tempfile
import time
import tomllib
import unicodedata


def japanese(environ=None):
    env = os.environ if environ is None else environ
    locale = next((env[key] for key in ("LC_ALL", "LC_MESSAGES", "LANG") if env.get(key)), "")
    return re.split(r"[_@.\-]", locale, maxsplit=1)[0].lower() == "ja"


def tr(en, ja):
    return ja if japanese() else en


def safe(value):
    return "".join(ch if ch.isprintable() or ch == "\t" else "?" for ch in str(value))


def confirm_yes_no(prompt: str, timeout: float | None = None, *, ssh: bool = False) -> bool:
    deadline = None if timeout is None else time.monotonic() + timeout
    while True:
        try:
            if deadline is None:
                answer = input(prompt + " [y/N] ")
            else:
                left = deadline - time.monotonic()
                if left <= 0:
                    return False
                if ssh:
                    prompt = tr(f"Confirm the rules? (1 = y, 2 = n, {int(left)} s remaining)",
                                f"ルールを確定しますか？（1 = y、2 = n、残り{int(left)}秒）")
                print(prompt + " [y/N] ", end="", file=sys.stdout if ssh else sys.stderr, flush=True)
                if not select.select([sys.stdin], [], [], max(0, deadline - time.monotonic()))[0]:
                    return False
                answer = sys.stdin.readline()
                if time.monotonic() >= deadline:
                    return False
        except (EOFError, KeyboardInterrupt):
            return False
        answer = answer.strip().lower()
        if answer in ("y", "yes") or (ssh and answer == "1"):
            return True
        if answer in ("", "n", "no") or (ssh and answer == "2"):
            return False
        print(tr("Enter y or n.", "y または n を入力してください。"), file=sys.stderr)


def ssh_connection():
    fields = os.environ.get("SSH_CONNECTION", "").split()
    try:
        if len(fields) == 4:
            address = ipaddress.ip_address(fields[0])
            ipaddress.ip_address(fields[2])
            port = int(fields[3])
            if 1 <= port <= 65535:
                return str(getattr(address, "ipv4_mapped", None) or address), port
    except ValueError:
        pass
    return None, None


def confirm_ssh(seconds, window_seconds):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        return False
    deadline = time.monotonic() + seconds
    print()
    print(tr("Could you log in to this server over a new SSH connection under the new rules?",
             "新しいルールで、このサーバーにSSHでログインできましたか？"), end="\n\n")
    print(tr("The new rules are already active provisionally. GeoFilter lets established SSH connections continue. "
             "Your current session can therefore stay open even if the new rules block your next login.",
             "新しいルールはすでに仮適用されています。GeoFilter は確立済みのSSH接続をそのまま通すため、"
             "今の接続はこの変更では切断されません。そのため、今の端末を操作できていても、次にログインできるかはまだ分かりません。"))
    print(tr("Keep this terminal open. Open another terminal and start a new SSH connection to the same server. "
             "Return to this terminal and choose the result.",
             "今の端末を開いたまま、別のターミナルを開き、同じサーバーに新しくSSHでログインしてください。"
             "その結果をもとに、元の端末で選んでください。"))
    print()
    print(tr("1) The new login succeeded. Confirm these rules.\n2) The new login failed or is untested. Restore the previous rules.",
             "1) 新しくログインできたので、このルールを確定する\n2) ログインできなかった、または未確認なので、元のルールに戻す"))
    print()
    print(tr(f"The previous rules are restored automatically unless you confirm within {window_seconds} seconds of provisional application.",
             f"仮適用の開始から{window_seconds}秒以内に確定しなければ、自動的に元のルールに戻ります。"))
    return confirm_yes_no("", deadline - time.monotonic(), ssh=True)


def screen_text(value, columns):
    result = []
    for ch in safe(value).expandtabs(4):
        width = 2 if unicodedata.east_asian_width(ch) in ("F", "W") else 1
        if width > columns:
            break
        columns -= width
        result.append(ch)
    return "".join(result)


def counter_line(selector, received, denied):
    def field(value, width, align_right=True):
        text = safe(value)
        used = sum(2 if unicodedata.east_asian_width(ch) in ("F", "W") else 1 for ch in text)
        padding = " " * max(0, width - used)
        return padding + text if align_right else text + padding
    return f"{field(selector, 10, False)} {field(received, 12)} {field(denied, 14)}"


def live_audit(counters, *, setup=False):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError(tr("Live monitoring requires a terminal.", "ライブ監査には端末が必要です。"))

    def display(screen):
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        screen.timeout(1000)
        start = time.monotonic()
        offset = 0
        while True:
            mode, rows = counters()
            height, width = screen.getmaxyx()
            controls = [tr("Up/Down: scroll    q: exit", "↑↓ スクロール    q 終了")]
            if setup:
                controls = [tr("Up/Down: scroll    4: exit", "↑↓ スクロール    4 終了"),
                            tr("1: watch    2: edit    3: start blocking", "1 観察継続    2 再設定    3 遮断開始")]
            visible = max(0, height - 2 - len(controls))
            offset = max(0, min(offset, len(rows) - max(1, visible)))
            elapsed = int(time.monotonic() - start)
            title = {"audit": tr("Audit", "監査"), "enforce": tr("Enforcement", "強制")}.get(
                mode, tr("Inactive", "未適用"))
            subset = tr("Would block", "うち遮断予定") if mode == "audit" else tr("Blocked", "うち遮断")
            header = counter_line(tr("Port", "ポート"), tr("Received", "受信"), subset)
            lines = [f"GeoFilter   {title}   {elapsed // 60:02}:{elapsed % 60:02}   " + tr("packets", "パケット"), header]
            for selector, received, denied in rows[offset:offset + visible]:
                lines.append(counter_line(selector, received if received is not None else "-", denied if denied is not None else "-"))
            if not rows and visible:
                lines.append(tr("No active port counters.", "対象ポートのカウンターはありません。"))
            screen.erase()
            first_control = max(0, height - len(controls))
            for y, line in enumerate(lines[:first_control]):
                screen.addstr(y, 0, screen_text(line, max(0, width - 1)))
            for y, line in enumerate(controls[:height], first_control):
                screen.addstr(y, 0, screen_text(line, max(0, width - 1)))
            screen.refresh()
            key = screen.getch()
            if ord("A") <= key <= ord("Z"):
                key = ord(chr(key).lower())
            if key in (ord("q"), 27) or (setup and key == ord("4")):
                return "finish"
            if setup and key in (ord("2"), ord("3"), ord("e"), ord("b")):
                return "edit" if key in (ord("2"), ord("e")) else "enforce"
            if key in (curses.KEY_DOWN, curses.KEY_NPAGE):
                offset += visible if key == curses.KEY_NPAGE else 1
            if key in (curses.KEY_UP, curses.KEY_PPAGE):
                offset -= visible if key == curses.KEY_PPAGE else 1

    try:
        return curses.wrapper(display)
    except curses.error as exc:
        raise ValueError(tr("Cannot display live counters on this terminal.", "この端末ではライブ監査を表示できません。")) from exc


def countries(value):
    values = [v.strip().upper() for v in value.split(",")]
    if not all(re.fullmatch("[A-Z]{2}", v) for v in values):
        raise ValueError
    return list(dict.fromkeys(values))


def addresses(value):
    values = []
    for item in value.split(","):
        item = item.strip()
        if "%" in item:
            raise ValueError
        addr = ipaddress.ip_network(item) if "/" in item else ipaddress.ip_address(item)
        values.append(str(addr))
    return list(dict.fromkeys(values))


def port_number(value):
    number = int(value)
    if not 1 <= number <= 65535:
        raise ValueError
    return number


def mail_address(value):
    if len(value) > 254 or not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+", value):
        raise ValueError
    return value


class Questions:
    def __init__(self, path):
        self.data = None
        self.number = 0
        if path is not None:
            limit = 64 * 1024
            try:
                try:
                    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                except OSError as exc:
                    raise ValueError(tr("Cannot open the answers file (a symbolic link is not accepted): ",
                                        "回答ファイルを開けません（シンボリックリンクは使えません）: ") + exc.strerror) from exc
                with os.fdopen(fd, "rb") as stream:
                    info = os.fstat(stream.fileno())
                    if not stat.S_ISREG(info.st_mode):
                        raise ValueError(tr("The answers file must be a regular file.", "回答ファイルは通常のファイルにしてください。"))
                    if info.st_uid not in {0, os.geteuid()}:
                        # With sudo the executing user is root, so a file made by the login user is rejected.
                        raise ValueError(tr(
                            f"The answers file is owned by uid {info.st_uid}, but it must be owned by the executing user (root under sudo). "
                            "Copy it with: sudo install -m 0600 -o root -g root ANSWERS /run/geofilter-answers.toml",
                            f"回答ファイルの所有者（uid {info.st_uid}）が実行ユーザーと異なります。sudo で実行する場合は root 所有が必要です。"
                            "次のように配置してください: sudo install -m 0600 -o root -g root 回答ファイル /run/geofilter-answers.toml"))
                    if info.st_mode & 0o022:
                        raise ValueError(tr("The answers file must not be writable by group or others (chmod 600).",
                                            "回答ファイルはグループ・他ユーザーが書き込めない権限にしてください（chmod 600）。"))
                    source = stream.read(limit + 1)
                    if len(source) > limit:
                        raise ValueError(tr("The answers file must be 64 KiB or smaller.", "回答ファイルは 64 KiB 以下にしてください。"))
                    try:
                        self.data = tomllib.loads(source.decode("utf-8"))
                    except ValueError as exc:  # tomllib.TOMLDecodeError and UnicodeDecodeError are both ValueErrors
                        raise ValueError(tr("The answers file is not valid UTF-8 TOML: ", "回答ファイルが UTF-8 の TOML として読めません: ") + str(exc)) from exc
            except OSError as exc:
                raise ValueError(tr("Cannot read the answers file: ", "回答ファイルを読めません: ") + exc.strerror) from exc
        elif not sys.stdin.isatty() or not sys.stdout.isatty():
            raise ValueError(tr("Use a terminal or specify --answers FILE.", "端末で実行するか --answers FILE を指定してください。"))

    def stage(self, number, title):
        if self.data is None:
            print(f"\n[{number}/4] {title}")

    def ask(self, key, prompt, default="", check=str, choices=None, *, show_default=True):
        aliases = {str(i): key for i, key in enumerate(choices or (), 1)}
        options = []
        for n, k in aliases.items():
            marker = tr(" (default)", "（既定）") if k == default else ""
            options.append(f"{n}) {choices[k]}{marker}")
        if self.data is None:
            self.number += 1
            prompt = f"{tr('Q', '問')}{self.number}  {prompt}"
            if options:
                prompt += "\n\n  " + "\n  ".join(options)
            hint = f" [{safe(default)}]" if not choices and default != "" and show_default else ""
            if choices and choices.keys() == {"yes", "no"}:
                aliases.update(y="yes", n="no")
                hint = " [Y/n]" if default == "yes" else " [y/N]"
            elif key == "connection":
                aliases.update(y="cdn", yes="cdn", n="direct", no="direct")
            prompt += "\n" + tr("Answer", "回答") + hint + ": "
        while True:
            if self.data is not None:
                if key not in self.data:
                    raise ValueError(tr("Missing answer: ", "回答がありません: ") + key)
                value = self.data.pop(key)
                if type(value) is bool:
                    value = "yes" if value else "no"
                elif type(value) is int:
                    value = str(value)
                elif not isinstance(value, str):
                    value = ""
            else:
                try:
                    print()
                    answer = input(prompt).strip()
                    if choices:
                        answer = answer.lower()
                    value = aliases.get(answer, answer) if answer else str(default)
                except EOFError as exc:
                    raise ValueError(tr("Input ended; setup cancelled.", "入力が終了したため設定を中止しました。")) from exc
            try:
                if not value or choices and value not in choices:
                    raise ValueError
                return check(value)
            except (ValueError, TypeError):
                message = tr("Invalid answer for ", "回答が不正です: ") + key
                if self.data is not None:
                    raise ValueError(message) from None
                print(message)

    def yes(self, key, prompt, default, *, file_default=None, choices=None):
        if self.data is not None and key not in self.data and file_default is not None:
            return file_default
        if choices is None:
            choices = {"yes": tr("yes", "はい"), "no": tr("no", "いいえ")}
        return self.ask(key, prompt, "yes" if default else "no", choices=choices) == "yes"

    def complete(self):
        if self.data:
            keys = ", ".join(safe(k) for k in self.data)
            raise ValueError(tr("Unused or conflicting answers: ", "未使用または矛盾する回答: ") + keys)


# Locate top-level assignments while ignoring quoted strings and commented examples.
TABLE_KEY = r"""(?:[A-Za-z0-9_-]+|"[^"\n]*"|'[^'\n]*')"""
TABLE_HEADER = rf"^[ \t]*\[{{1,2}}[ \t]*{TABLE_KEY}(?:[ \t]*\.[ \t]*{TABLE_KEY})*[ \t]*\]{{1,2}}[ \t]*(?=\#|$)"
LEX = re.compile(
    r"""(?P<rules>^[ \t]*(?:rules|"rules"|'rules')[ \t]*=[ \t]*\[)"""
    + rf"|(?P<table>{TABLE_HEADER})"
    + r"""|(?P<string>\x22{3}(?:\\.|(?!\x22{3}).)*?\x22{3,5}|\x27{3}.*?\x27{3,5}|"(?:\\.|[^"\\])*"|'[^']*')"""
    + r"|(?P<comment>\#[^\n]*)|(?P<punct>[\[\]{},])", re.S | re.M
)
MARK = "# GeoFilter Easy Setup: "
PROVIDERS = {"cloudflare": "Cloudflare", "fastly": "Fastly", "cloudfront": "CloudFront"}
AI = ["ai:openai-search", "ai:openai-user", "ai:google-agent"]
CRAWLERS = ["crawler:google-common", "crawler:bingbot"]
TEMPLATE_COUNTRY = "!SELECT_COUNTRY"
ROUTE = "# GeoFilter Web route: "


def template():
    path = Path(__file__).with_name("geofilter.example.toml")
    if not path.is_file():
        path = Path("/usr/share/doc/geofilter/examples/config.toml")
    return path.read_text(encoding="utf-8")


def split_rules(source, count):
    opened = None
    depth = 0
    items = []
    for token in LEX.finditer(source):
        if opened is None:
            if token.lastgroup == "rules":
                opened = start = token.end()
            continue
        punct = token.group("punct")
        if punct in ("{", "["):
            depth += 1
        elif depth and punct in ("}", "]"):
            depth -= 1
        elif depth == 0 and punct == ",":
            items.append(source[start:token.start()])
            start = token.end()
        elif depth == 0 and punct == "]":
            tail = source[start:token.start()]
            if len(items) < count:
                items.append(tail)
                tail = "\n"
            if len(items) == count:
                return source[:opened], items, tail + source[token.start():]
            break
    raise ValueError(tr("Cannot safely edit the rules array.", "rules 配列の編集位置を確認できません。"))


def signature(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def managed_kind(chunk, row):
    # Only the marker immediately before this rule identifies it as managed.
    match = re.search(r"(?m)^" + re.escape(MARK) + r"([a-z.]+) ([0-9a-f]{64})\n[ \t]*\{", chunk)
    if match and match[2] == signature([match[1], row]):
        return match[1]
    return ""


CDN_EXAMPLE = (MARK + "web.example " +
               signature(["web.example", {"from": "cdn:fastly", "protocol": "tcp", "ports": [80, 443], "action": "bypass"}]) +
               "\n    # { from = cdn:fastly, protocol = tcp, ports = [80, 443], action = bypass },")


def route_digest(route, kinds, rows):
    return signature([route, list(zip(kinds, rows))])


def source_terms(row):
    from geofilter_policy import source_expression
    _, terms = source_expression(row["from"])
    if all(isinstance(t, str) for t in terms):
        return terms
    raise ValueError(tr("Invalid source condition", "送信元の設定が不正です"))


def entry(kind, terms, protocol, ports, action, join="any_of"):
    source = terms[0] if len(terms) == 1 else {join: terms}
    row = {"from": source, "protocol": protocol, "ports": ports, "action": action}
    source_text = json.dumps(source) if isinstance(source, str) else "{ " + join + " = " + json.dumps(terms) + " }"
    line = f'    {{ from = {source_text}, protocol = "{protocol}", ports = {json.dumps(ports)}, action = "{action}" }}'
    return f"\n{MARK}{kind} {signature([kind, row])}\n{line}"


def trusted_source(row, relays):
    from geofilter_policy import source_expression
    operator, terms = source_expression(row["from"])
    trusted_networks = [ipaddress.ip_network(r) for r in relays if not r.startswith("cdn:")]
    def covered(term):
        if term in relays:
            return True
        try:
            net = ipaddress.ip_network(term)
        except ValueError:
            return False
        return any(net.version == r.version and net.subnet_of(r) for r in trusted_networks)
    if operator == "all_of":
        return any(covered(t) for t in terms)
    return all(covered(t) for t in terms)


def rewrite_rules(source, rows, kinds, edits):
    prefix, chunks, suffix = split_rules(source, len(rows))
    bands = []
    for kind in kinds:
        if kind.startswith("web.") and kind != "web.country":
            bands.append("web")
        else:
            bands.append(kind.split(".")[0] if kind.startswith(("local.", "ssh.")) else kind)

    # Replace a managed band at its first old position. New service restrictions
    # precede the local defaults; country restrictions follow them.
    anchors = {}
    for band in edits:
        if band in bands:
            anchors[band] = bands.index(band)
        elif band == "ssh":
            anchors[band] = next((i for i, b in enumerate(bands) if b in ("local", "web", "web.country")), len(rows))
        elif band == "web":
            anchors[band] = next((i for i, b in enumerate(bands) if b in ("local", "web.country")), len(rows))
        else:
            anchors[band] = len(rows)
    # An interleaved manual rule must not change priority because a generated
    # group was rebuilt. Show both positions and leave the file untouched.
    for band in edits:
        positions = [i for i, b in enumerate(bands) if b == band]
        if len(positions) < 2:
            continue
        for i in range(positions[0] + 1, positions[-1]):
            if not bands[i]:
                raise ValueError(f"#{i + 1}: " + tr("manual rule between managed rules; review their order.",
                                                    "管理対象行の間に手動ルールがあります。順序を確認してください。"))
    pieces = [prefix]
    for index in range(len(rows) + 1):
        if index < len(rows) and bands[index] in edits:
            marker = chunks[index].rfind("\n" + MARK + kinds[index] + " ")
            if marker >= 0:
                pieces.append(chunks[index][:marker])
        for band in ("ssh", "web", "web.country"):
            if anchors.get(band) == index:
                pieces.extend(item + "," for item in edits[band])
        if index < len(rows) and bands[index] not in edits:
            pieces.append(chunks[index] + ",")
    return "".join(pieces) + suffix


def check_cdn_order(rows, kinds, relay, services):
    for protocol, ports in services:
        for n, (row, kind) in enumerate(zip(rows, kinds), 1):
            if kind == "web.deny" and row["protocol"] == protocol:
                break
            if row["protocol"] not in ("ALL", protocol) or row["action"] != "bypass":
                continue
            if row["ports"] != "ALL" and not set(ports).intersection(row["ports"]):
                continue
            if not trusted_source(row, relay):
                raise ValueError(f"#{n}: " + tr("a preceding bypass conflicts with CDN-only Web access",
                                                 "先行する bypass が CDN 限定の Web 接続と競合します"))


def update_mail_section(source, mail):
    headers = [m for m in LEX.finditer(source) if m.lastgroup == "table"]
    for index, match in enumerate(headers):
        if tomllib.loads(match.group()) == {"mail": {}}:
            end = headers[index + 1].start() if index + 1 < len(headers) else len(source)
            source = source[:match.start()] + source[end:]
            break
    if mail:
        source = source.rstrip() + "\n\n[mail]\nfrom = " + json.dumps(mail["from"]) + "\nto = " + json.dumps(mail["to"]) + "\n"
    return source


def select_relays(q, previous):
    providers = [term[4:] for term in previous if term.startswith("cdn:")]
    proxy = [term for term in previous if not term.startswith("cdn:")]
    if q.data is not None:
        if "proxy_sources" in q.data:
            return q.ask("proxy_sources", tr("Trusted relay IPs/CIDRs", "信頼する中継元 IP/CIDR"), check=addresses), []
        selected = q.data.pop("cdn_providers", None)
        if (not isinstance(selected, list) or not selected or
                any(not isinstance(name, str) or name not in PROVIDERS for name in selected)
                or len(set(selected)) != len(selected)):
            raise ValueError(tr("Invalid or missing cdn_providers", "cdn_providers が未指定または不正です"))
    else:
        options = list(PROVIDERS) + ["proxy"]
        def parse_selection(answer):
            parts = [item.strip() for item in answer.split(",")]
            if any(n not in ("1", "2", "3", "4") for n in parts) or len(set(parts)) != len(parts):
                raise ValueError
            names = [options[int(n) - 1] for n in parts]
            if "proxy" in names and len(names) != 1:
                raise ValueError
            return names
        old = ["proxy"] if proxy else providers
        default = ",".join(str(options.index(n) + 1) for n in old)
        prompt = tr("Select trusted CDN(s) by number, comma-separated", "利用するCDNを番号で選択（複数はカンマ区切り）")
        labels = {**PROVIDERS, "proxy": tr("Other relay", "その他の中継元")}
        menu = "\n  ".join(f"{n}) {label}" + (tr(" (default)", "（既定）") if key in old else "")
                         for n, (key, label) in enumerate(labels.items(), 1))
        selected = q.ask("cdn_providers", prompt + "\n\n  " + menu, default, parse_selection, show_default=False)
        if selected == ["proxy"]:
            return q.ask("proxy_sources", tr("Trusted relay IPs/CIDRs", "信頼する中継元 IP/CIDR"),
                         ", ".join(proxy), addresses), []
    return ["cdn:" + n for n in selected], selected


def read_existing(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError(tr("Configuration must be a regular file.", "設定には通常ファイルを指定してください。"))
        return stream.read()


def save_candidate(path, original, text, preview, ip, port, decide, *, before_replace=None):
    path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".geofilter-", suffix=".toml")
    staged = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(text)
        verdict = preview(staged, ip, port)
        if ip:
            names = {"bypass": tr("pass", "通過"), "pass": tr("pass", "通過"), "block": tr("block", "遮断")}
            print()
            print(tr("New SSH connection from this source:", "現在の接続元から新規 SSH 接続した場合:"), names.get(verdict, safe(verdict)))
        action = decide()
        if action == "cancel":
            return action
        folder = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(folder, fcntl.LOCK_EX)
            if read_existing(path) != original:
                raise ValueError(tr("Configuration changed; rerun setup.", "設定ファイルが変更されました。再設定してください。"))
            if original is not None:
                metadata = path.stat()
                os.chown(staged, metadata.st_uid, metadata.st_gid)
                staged.chmod(stat.S_IMODE(metadata.st_mode))
            else:
                staged.chmod(0o640)
            with staged.open("rb") as file:
                os.fsync(file.fileno())
            if before_replace is not None:
                before_replace()
            os.replace(staged, path)
            os.fsync(folder)
        finally:
            os.close(folder)
        return action
    finally:
        staged.unlink(missing_ok=True)


def easy_setup(path, *, parse, preview, apply, counters, send_mail, answers=None):
    path = Path(path)
    q = Questions(answers)
    ip, ssh_port = ssh_connection()
    while True:
        original = read_existing(path)
        source = original.decode("utf-8") if original is not None else template()
        crlf = "\r\n" in source and source.count("\r\n") == source.count("\n")
        source = source.replace("\r\n", "\n")
        try:
            raw = parse(source)
        except ValueError as exc:
            raise ValueError(tr("Cannot parse the current configuration.", "現在の設定の構文を解析できません。")) from exc
        if raw.get("config_version") != 5 or not isinstance(raw.get("rules"), list):
            raise ValueError(tr("Easy Setup requires config_version = 5.", "Easy Setup には config_version = 5 が必要です。"))
        for n, row in enumerate(raw["rules"], 1):
            if not isinstance(row, dict) or not {"from", "protocol", "ports", "action"} <= row.keys():
                raise ValueError(tr("Invalid existing rule", "既存のルールが不正です") + f" #{n}")
        prefix, chunks, _ = split_rules(source, len(raw["rules"]))
        rows = raw["rules"]
        kinds = [managed_kind(chunk, row) for chunk, row in zip(chunks, rows)]
        marker = re.search(r"(?m)^" + re.escape(ROUTE) + r"(direct|mixed|cdn_only|ssh) ([0-9a-f]{64})$", prefix)
        saved = marker[1] if marker and marker[2] == route_digest(marker[1], kinds, rows) else None
        fresh = any(k == "web.country" and r["from"] == TEMPLATE_COUNTRY for k, r in zip(kinds, rows))
        for n, (kind, row) in enumerate(zip(kinds, rows), 1):
            if TEMPLATE_COUNTRY in source_terms(row) and kind != "web.country":
                raise ValueError(f"#{n}: " + tr("Select a country in this manually edited rule.",
                                                "手動ルールで国を指定してください。"))
        country_hint = tr("Use two-letter codes: JP for Japan, JP,US for Japan and the US.",
                          "半角の国コードで入力します。日本だけなら JP、日本と米国なら JP,US。")
        if q.data is not None:
            scope = q.ask("scope", "", choices={"web": "Web", "ssh": "SSH", "both": "Web + SSH"})
            route = "ssh" if scope == "ssh" else q.ask("web_path", "", choices={
                "direct": "direct", "mixed": "mixed", "cdn_only": "cdn_only"})
        else:
            q.number = 0
            print(tr("4 steps: Web access → SSH access → Email notifications → Review and apply",
                     "全4段階　① Webへのアクセス　② SSHでのログイン　③ メール通知　④ 内容確認と適用"))
            print(tr("6–17 questions up to the review decision. Direct Web only with email off takes 9. "
                     "If selected, a test email, live audit or SSH login check follows.",
                     "適用方法を選ぶまでに6～17問です。Webを直接公開し、SSHの変更もメール通知もしない場合は9問です。"
                     "選択に応じて、その後にテストメール・監査画面・SSHログインの確認があります。"))
            q.stage(1, tr("Web access (5–9 questions, or 1 if you skip Web)", "Webへのアクセス（5～9問、Webを飛ばす場合は1問）"))
            initial = ({"mixed": "cdn", "cdn_only": "cdn"}.get(saved, saved)
                       or ("direct" if not rows else ""))
            first = q.ask("connection", tr("Does your website use a CDN such as Cloudflare to deliver pages?",
                                           "このWebサイトの配信に Cloudflare などの CDN を使っていますか？"),
                          initial, choices={"direct": tr("no", "いいえ"), "cdn": tr("yes", "はい"),
                                            "ssh": tr("skip Web and go to SSH", "Webの設定を飛ばしてSSHへ")})
            scope = "ssh" if first == "ssh" else "web"
            route = first
        edits = {}
        providers = []
        relay = []
        services = []
        web_ports = []
        old_ssh = [r for k, r in zip(kinds, rows) if k.startswith("ssh.")]
        if scope != "ssh":
            old = [(k, r) for k, r in zip(kinds, rows) if k.startswith("web.")]
            previous = next((source_terms(r) for k, r in old if k == "web.relay"), [])
            if route not in ("direct", "ssh"):
                if q.data is None:
                    print(tr("If you choose no, only the CDN or relay addresses you select may reach the Web ports.",
                             "次の質問で「いいえ」を選ぶと、Web用ポートで許可するのは、後で指定するCDN・中継元からの接続だけです。"))
                    route = "mixed" if q.yes("direct_too", tr("Should visitors also be able to connect directly to this server?",
                                                               "CDNを経由せず、このサーバーに直接アクセスする接続も受け付けますか？"), saved == "mixed") else "cdn_only"
                print(tr("For requests through a CDN, this server sees the CDN's IP address. Set visitor country restrictions at the CDN.",
                         "CDN経由でサーバーに届くのはCDNのIPアドレスです。閲覧者の国別制限はCDN側で設定します。"))
            country_rules = [r for k, r in old if k == "web.country" and r["from"] != TEMPLATE_COUNTRY]
            if route != "cdn_only":
                previous_countries = ", ".join(t.lstrip("!") for t in source_terms(country_rules[0])) if country_rules else ""
                allowed = q.ask("web_countries", tr("Which countries may connect directly to your website?",
                                                    "どの国からWebサイトへの直接アクセスを許可しますか？") + "\n" + country_hint, previous_countries, countries)
            if q.data is None:
                print()
                print(tr("These rules cover HTTPS (TCP 443). You can include two other types of connection.",
                         "ここまで選んだ制限は HTTPS（TCP 443）にかかります。ほかに対象にする通信を選んでください。"))
            http = q.yes("http", tr("Apply the same rules to HTTP (TCP 80)?\nBlocking a certificate authority's HTTP check can prevent issuance or renewal.",
                                    "HTTP（TCP 80）にも同じ制限をかけますか？\n証明書の認証局からのHTTP確認を遮断すると、証明書の発行・更新に失敗することがあります。"), any(80 in r["ports"] for _, r in old))
            h3 = q.yes("http3", tr("Apply the same rules to HTTP/3 (UDP 443)?",
                                   "HTTP/3（UDP 443）にも同じ制限をかけますか？"), any(r["protocol"] == "udp" for _, r in old))
            web_ports = [80, 443] if http else [443]
            services = [("tcp", web_ports)] + ([("udp", [443])] if h3 else [])
            ai = crawler = False
            if route in ("mixed", "cdn_only"):
                relay, providers = select_relays(q, previous)
            if route != "cdn_only":
                access_choices = {
                    "yes": tr("Also allow access from outside the selected countries", "許可した国以外からのアクセスも許可します"),
                    "no": tr("Follow country restrictions", "国別の制限に従う"),
                }
                ai = q.yes(
                    "ai_bypass",
                    tr("Page retrieval by AI services\n\nWhen OpenAI or Google AI services fetch pages from this site for search "
                       "or at a user's request, allow access from outside the selected countries?",
                       "AIサービスによるページ取得\n\nOpenAI や Google の AI サービスが、検索や利用者の依頼でこのサイトの"
                       "ページを取得するとき、許可した国以外からのアクセスも許可しますか？"),
                    saved not in ("direct", "mixed") or "web.ai" in kinds, file_default=True, choices=access_choices)
                crawler = q.yes(
                    "crawler_bypass",
                    tr("Page crawling by search engines\n\nWhen Google or Bing crawl this site to list its pages in search results, "
                       "allow access from outside the selected countries?",
                       "検索エンジンによるページ巡回\n\nGoogle や Bing が、検索結果に掲載するためにこのサイトのページを"
                       "巡回するとき、許可した国以外からのアクセスも許可しますか？"),
                    saved not in ("direct", "mixed") or "web.search" in kinds, file_default=True, choices=access_choices)
            edits.update({"web": [], "web.country": []})
            for proto, ports in services:
                for label, terms in (("relay", relay), ("ai", AI if ai else []), ("search", CRAWLERS if crawler else [])):
                    if terms:
                        edits["web"].append(entry("web." + label, terms, proto, ports, "bypass"))
                if route == "cdn_only":
                    edits["web"].append(entry("web.deny", ["ALL"], proto, ports, "block"))
                else:
                    edits["web.country"].append(entry("web.country", ["!" + code for code in allowed], proto, ports, "block", "all_of"))
        elif fresh:
            edits.update({"web": [], "web.country": []})
        q.stage(2, tr("SSH access (3 questions)", "SSHでのログイン（3問）") if scope == "ssh" else
                tr("SSH access (1 question to keep the current rules, 4 to edit)", "SSHでのログイン（現在のままなら1問、編集するなら4問）"))
        if (q.data is None and scope == "web" and
                q.yes("include_ssh", tr("Edit which sources may log in to this server over SSH?\nChoose no to keep the current SSH rules.",
                                        "このサーバーにSSHでログインできる接続元を指定しますか？\n「いいえ」で現在のSSHルールを維持します。"), False)):
            scope = "both"
        if scope in ("ssh", "both"):
            print(tr("Current SSH source / server port:", "現在のSSH接続元 / サーバー側のポート:"), f"{ip} / {ssh_port}" if ip else tr("unavailable (console)", "取得不能（コンソール）"))
            previous = next((source_terms(r) for r in old_ssh if r["action"] == "bypass"), [])
            by_country = bool(previous) and all(re.fullmatch("[A-Z]{2}", t) for t in previous)
            port = q.ask("ssh_port", tr("Which TCP port do you use to log in over SSH?",
                                        "SSHログインに使っているサーバー側のポート番号は？"), old_ssh[0]["ports"][0] if old_ssh else (ssh_port or 22), port_number)
            kind = q.ask("ssh_policy", tr("How should GeoFilter identify allowed SSH sources?", "SSHログインを許可する接続元をどう指定しますか？"),
                         "country" if by_country else "network", choices={"network": tr("IP address or network", "IPアドレス・ネットワーク範囲"), "country": tr("country", "国")})
            if kind == "network":
                allowed = q.ask("ssh_sources", tr("Enter the source IP addresses or networks you log in from, separated by commas (e.g. 192.0.2.10,198.51.100.0/24).",
                                                  "管理端末から接続するときの送信元IPまたは範囲を入力してください。複数はカンマ区切り（例 192.0.2.10,198.51.100.0/24）。"), ", ".join(previous) if previous and not by_country else ip or "", addresses)
            else:
                allowed = q.ask("ssh_countries", tr("Which countries may you log in from?", "どの国からのSSHログインを許可しますか？") + "\n" + country_hint, ", ".join(previous) if by_country else "", countries)
            edits["ssh"] = [entry("ssh.allow", allowed, "tcp", [port], "bypass"), entry("ssh.deny", ["ALL"], "tcp", [port], "block")]
        candidate = rewrite_rules(source, rows, kinds, edits)
        for provider in providers:
            if provider not in raw.get("cdn", {}):
                candidate = candidate.rstrip() + f'\n\n[cdn.{provider}]\ndata_file = "/var/lib/geofilter/cdn/{provider}.json"\n'
        if "web" in edits:
            candidate = candidate.replace("\n" + CDN_EXAMPLE, "", 1)
            if route == "direct":
                opening = next(t.end() for t in LEX.finditer(candidate) if t.lastgroup == "rules")
                candidate = candidate[:opening] + "\n" + CDN_EXAMPLE + candidate[opening:]
        new_rows = parse(candidate)["rules"]
        _, new_chunks, _ = split_rules(candidate, len(new_rows))
        new_kinds = [managed_kind(c, r) for c, r in zip(new_chunks, new_rows)]
        # A service kept from the previous setup still owns its TCP ports.
        managed_ports = {"web": set(), "ssh": set()}
        for kind, row in zip(new_kinds, new_rows):
            service = kind.partition(".")[0]
            if service in managed_ports and row["protocol"] == "tcp":
                managed_ports[service].update(row["ports"])
        overlap = sorted(managed_ports["web"] & managed_ports["ssh"])
        if overlap:
            raise ValueError(tr("SSH and Web rules share a TCP port", "SSH と Web の TCP ポートが重複しています")
                             + ": " + ", ".join(map(str, overlap)))
        if route == "cdn_only":
            check_cdn_order(new_rows, new_kinds, relay, services)
        new_route = route if scope != "ssh" or fresh else saved
        if marker:
            candidate = candidate.replace(marker[0] + "\n", "", 1)
        if new_route:
            candidate = f"{ROUTE}{new_route} {route_digest(new_route, new_kinds, new_rows)}\n" + candidate
        mail = None
        old_mail = raw.get("mail", {})
        if not isinstance(old_mail, dict):
            raise ValueError(tr("Invalid existing mail settings.", "既存のメール設定が不正です。"))
        q.stage(3, tr("Email notifications (1 question for no, 3 for yes)", "メール通知（受け取らない場合は1問、受け取る場合は3問）"))
        if q.data is None:
            print(tr("On days when the IP lists change, GeoFilter emails a summary. If it holds or rejects an unusual list update, it emails you immediately.",
                     "国別IPなどのリストが更新され、範囲が変わった日に、変更内容を1通にまとめます。異常な範囲の更新を見つけて反映を止めたときは、すぐに知らせます。"))
        if q.yes("mail_enabled", tr("Receive email notifications when IP lists such as country ranges are updated?", "国別IPなどのリストが更新された場合、メールで通知を受け取りますか？"), bool(old_mail)):
            if q.data is None:
                print(tr("Mail is handed to the SMTP service on this host (127.0.0.1:25), so that service must be running and able to deliver. The recipient only receives notices; it grants no administrator rights.",
                         "メールはこのホストの SMTP（127.0.0.1:25）に渡します。このサービスが起動して配送できる必要があります。通知先は通知を受け取るだけで、管理権限は付与しません。"))
            fqdn = socket.getfqdn()
            sender = "geofilter@" + fqdn if "." in fqdn else ""
            mail = {"to": q.ask("mail_to", tr("Recipient", "通知先"), old_mail.get("to", ""), mail_address),
                    "from": q.ask("mail_from", tr("Sender", "差出人"), old_mail.get("from", sender), mail_address)}
        if mail != (old_mail or None):
            candidate = update_mail_section(candidate, mail)
        q.stage(4, tr("Review and apply (1 decision)", "内容確認と適用（適用方法を選ぶ1問）"))
        if scope == "web" and ip:
            print(tr("Current SSH source / server port:", "現在のSSH接続元 / サーバー側のポート:"), f"{ip} / {ssh_port}")
        print()
        print(tr("Configuration changes", "設定の差分") if original is None or source != candidate
              else tr("No configuration changes", "設定の差分はありません。"))
        for line in difflib.unified_diff((source if original is not None else "").splitlines(), candidate.splitlines(), fromfile="current", tofile="candidate", lineterm=""):
            print(safe(line))
        result = parse(candidate)
        print()
        print(tr("Evaluation order (first source, transport and port match wins)", "評価順（送信元・プロトコル・ポートのすべてに最初に一致した行で終了）"))
        if q.data is None:
            print(tr("Read from the top. A bypass passes the connection on to the host firewall. A block drops it in enforcement mode or counts it in audit mode.",
                     "上から順に確認してください。bypass に一致すると後段のファイアウォールへ進みます。block に一致すると、遮断モードでは遮断し、監査モードでは件数を記録します。"))
        if "ssh" in edits:
            print(tr("A broad bypass above the SSH restrictions takes precedence. Check their relative positions below.",
                     "SSH 制限より上に広い bypass があれば、そちらが優先されます。以下の順序を確認してください。"))
        for index, row in enumerate(result["rules"], 1):
            print(f"  #{index} {safe(row['from'])} | {safe(row['protocol'])} / {safe(row['ports'])} | {safe(row['action'])}")
        # Saving a file does not imply that its SSH rules have ever been applied.
        ssh_changed = ("ssh" in edits or bool(old_ssh)
                       or ("web" in edits and ssh_port in web_ports))
        scripted_audit = None
        test_mail = False
        def decide():
            nonlocal scripted_audit, test_mail
            if q.data is None and mail:
                print(tr("Choosing audit or enforce also enables geofilter-notify.timer (daily summary email); it needs the SMTP service on 127.0.0.1:25. 'Save only' enables nothing.",
                         "監査または遮断を選ぶと geofilter-notify.timer（日次の要約メール）も有効になります。127.0.0.1:25 の SMTP が必要です。「保存のみ」では何も有効にしません。"))
            action = q.ask("action", tr("Choose how to proceed", "適用方法"), "audit", choices={"audit": tr("observe without blocking", "遮断せず観察"), "enforce": tr("start blocking", "遮断開始"), "save": tr("save only", "保存のみ"), "cancel": tr("cancel", "取消")})
            if q.data is not None:
                if action == "audit":
                    scripted_audit = q.ask("audit_action", tr("After one counter sample", "カウンターの確認後"), choices={"finish": tr("finish", "終了"), "enforce": tr("start blocking", "遮断開始")})
                if mail and action != "cancel":
                    test_mail = q.yes("send_test", tr("Send a test email?", "テストメールを送信しますか。"), False)
                if (action == "enforce" or scripted_audit == "enforce") and ssh_changed and not sys.stdin.isatty():
                    raise ValueError(tr("SSH enforcement needs a terminal for timed confirmation. Choose audit or save.", "SSH 遮断開始の期限付き確認には端末が必要です。監査または保存を選んでください。"))
            q.complete()
            return action
        text = candidate.replace("\n", "\r\n") if crlf else candidate
        action = save_candidate(path, original, text, preview, ip, ssh_port, decide)
        if action == "cancel":
            return
        print(tr("Configuration saved:", "設定を保存しました:"), safe(path))
        if mail:
            print()
            print(tr("Test email sender / recipient:", "テストメール 差出人 / 宛先:"), safe(mail["from"]), "/", safe(mail["to"]))
            if q.data is None:
                test_mail = q.yes("send_test", tr("Send a test email?", "テストメールを送信しますか。"), False)
            if test_mail:
                try:
                    send_mail(mail, tr("GeoFilter test message", "GeoFilter テストメール"), tr("Test delivery from GeoFilter.", "GeoFilter からのテスト送信です。"))
                except OSError as exc:
                    raise ValueError(tr("Local SMTP delivery failed. Check the listener on 127.0.0.1:25.", "ローカル SMTP に送信できません。127.0.0.1:25 の待ち受けを確認してください。")) from exc
                print(tr("Accepted by SMTP. Check the inbox, then the delivery queue and mail log.", "SMTP が受け付けました。受信箱、未着なら配送キューとメールログを確認してください。"))
            else:
                print(tr("Notification address saved. Delivery has not been checked (no test email was sent).",
                         "通知先を保存しました。送信は確認していません（テストメールは未送信）。"))
        if action == "save":
            return
        if apply(path, action, ssh_changed) is False or action == "enforce":
            return
        if scripted_audit:
            mode, rows = counters()
            print(tr("Received / would block (packets):", "受信 / うち遮断予定（パケット）:") if mode == "audit" else tr("Received / blocked (packets):", "受信 / うち遮断（パケット）:"))
            for selector, rx, denied in rows:
                print(safe(selector), rx, denied)
            next_action = scripted_audit
        else:
            next_action = live_audit(counters, setup=True)
        if next_action == "edit":
            continue
        if next_action == "enforce":
            print(tr("Live audit: start blocking selected.", "監査画面で「遮断開始」が選択されました。"))
            apply(path, "enforce", ssh_changed)
        return
