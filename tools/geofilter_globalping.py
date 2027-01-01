"""Interactive worldwide TCP checks on one public endpoint. Never changes policy."""
import argparse
from collections.abc import Callable
from datetime import datetime, UTC
import http.client
import ipaddress
import json
import math
import os
import pwd
import re
import signal
import socket
import subprocess
import sys
import time
import unicodedata

from geofilter_countries import COUNTRIES
from geofilter_ui import confirm_yes_no, japanese, tr

API = "api.globalping.io"
MEASUREMENTS = "/v1/measurements"
PROBES = "/v1/probes"
LIMITS = "/v1/limits"
BATCH_SIZE = 50
MAX_PROBE_LIST = 12 * 1024 * 1024
MAX_RESPONSE = 256 * 1024
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


class CheckError(Exception):
    """Only locally generated messages may be shown to the terminal."""


class NoProbes(CheckError):
    """The API has no eligible probes for this batch and address family."""


def notice() -> None:
    print(tr(
        "Globalping • Worldwide TCP check\n\n"
        "Only test a server you manage with permission to publish the results.\n"
        "The target IP (including a hidden origin), port and results will be PUBLIC.\n"
        "Before confirmation: DNS for hostnames, then probe and quota lookups.\n"
        "Globalping and its providers see this device's public IP. No target is sent to Globalping yet.\n"
        "One probe per country/territory. Anonymous limits: 250 tests/hour per IP, 50 per request.\n"
        "Processing may occur abroad. Copies may persist indefinitely, even after Ctrl+C.\n"
        "A failed connection does not prove a GeoFilter drop.",
        "Globalping 世界各地からの TCP 接続確認\n\n"
        "測定と結果公開の権限がある、ご自身の管理サーバーだけを指定してください。\n"
        "測定対象の IP、ポート、結果が公開されます。CDN の背後の IP も公開対象です。\n"
        "確認前にホスト名を DNS で解決し、測定地点と残り枠を照会します。\n"
        "Globalping と配信事業者に接続元 IP が伝わります。測定先は同意後に送信します。\n"
        "各国・地域から最大1地点。未認証の無料枠は接続元 IP ごとに毎時250地点、1依頼50地点です。\n"
        "国外処理や無期限保存の可能性があり、Ctrl+C で公開を取り消すことはできません。\n"
        "接続できなくても GeoFilter が遮断したとは断定できません。"))
    print("https://globalping.io/terms\nhttps://globalping.io/terms/privacy-policy\n")


def public_ip(addr: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    ip = ipaddress.ip_address(addr)
    if ("%" in addr or not ip.is_global or ip.is_multicast or ip.is_reserved
            or isinstance(ip, ipaddress.IPv6Address) and (
                ip.is_site_local or ip.ipv4_mapped or ip.teredo or ip.sixtofour
                or ip in ipaddress.IPv6Network("3fff::/20"))):
        raise ValueError
    return ip


def target(value: str) -> str:
    try:
        return str(public_ip(value))
    except ValueError:
        pass
    labels = value.lower().split(".")
    if (not value.isascii() or len(value) > 253 or len(labels) < 2
            or not all(LABEL.fullmatch(s) for s in labels) or not re.fullmatch("[a-z]{2,63}", labels[-1])
            or labels[-1] in {"localhost", "local", "invalid", "internal", "test", "example", "onion", "arpa"}):
        raise CheckError(tr("Enter one public IP or hostname, without a URL, port or CIDR.",
                            "公開 IP またはホスト名を1つ入力してください。URL、ポート、CIDR は含めません。"))
    return value.lower()


def ask_number(prompt: str, default: int, maximum: int) -> int:
    while True:
        value = input(f"{prompt} [{default}]: ").strip()
        if not value:
            return default
        if re.fullmatch("[0-9]{1,5}", value) and 1 <= int(value) <= maximum:
            return int(value)
        print(tr(f"Enter a number from 1 to {maximum}.", f"1〜{maximum} の整数を入力してください。"))


def plan() -> tuple[str, int]:
    notice()
    while True:
        value = input(tr("Public IP or hostname (blank cancels): ",
                         "測定対象の公開 IP またはホスト名（空欄で中止）: ")).strip()
        if not value:
            raise EOFError
        try:
            host = target(value)
            break
        except CheckError as error:
            print(error)
    return host, ask_number(tr("TCP port", "TCP ポート番号"), 443, 65535)


def resolve(host: str) -> list[str]:
    try:
        return [str(public_ip(host))]
    except ValueError:
        pass
    try:
        answers = socket.getaddrinfo(host + ".", None, type=socket.SOCK_STREAM)
        addresses = {public_ip(answer[-1][0]) for answer in answers}
    except ValueError:
        raise CheckError(tr("Non-public DNS answer. Check the public DNS records.",
                            "非公開の解決先が含まれます。公開 DNS の登録を確認してください。")) from None
    except OSError:
        addresses = set()
    if not addresses:
        raise CheckError(tr("DNS lookup failed. Check the hostname or enter its public IP.",
                            "名前解決に失敗しました。ホスト名を確認するか公開 IP を指定してください。"))
    return [str(ip) for ip in sorted(addresses, key=lambda ip: (ip.version, int(ip)))]


def request(version: str, path: str, body: dict | None = None, etag: str = "") -> tuple:
    headers = {"User-Agent": f"GeoFilter/{version}", "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if etag:
        headers["If-None-Match"] = etag
    # Direct verified TLS. No environment proxy, cookies, redirects or automatic POST retry.
    conn = http.client.HTTPSConnection(API, timeout=5)
    try:
        conn.request("POST" if body is not None else "GET", path,
                     json.dumps(body).encode() if body is not None else None, headers)
        response = conn.getresponse()
        status = response.status
        if status == 304 and etag:
            return None, etag
        if status == 422 and body is not None:
            raw = response.read(4097)
            if len(raw) <= 4096:
                error = json.loads(raw)
                if (isinstance(error, dict) and isinstance(error.get("error"), dict)
                        and error["error"].get("type") == "no_probes_found"):
                    raise NoProbes
        if status != (202 if body is not None else 200):
            reason = {
                400: tr("Invalid input", "入力エラー"),
                401: tr("Authentication required", "認証が必要です"),
                403: tr("API request refused", "API が依頼を拒否しました"),
                404: tr("Results unavailable", "測定結果を取得できません"),
                422: tr("No suitable probes", "測定できる地点がありません"),
                429: tr("Rate limit reached", "利用上限に達しました"),
            }.get(status)
            if reason:
                wait = response.getheader("X-RateLimit-Reset" if body is not None else "Retry-After", "")
                if status == 429 and re.fullmatch(r"[0-9]{1,8}", wait):
                    reason += tr(f" (retry after {wait} s)", f"（再試行まで {wait} 秒）")
                if status == 429:
                    remaining = response.getheader("X-RateLimit-Remaining", "")
                    if re.fullmatch("[0-9]{1,8}", remaining):
                        reason += tr(f", {remaining} tests left", f"、残り {remaining} 地点")
                raise CheckError(f"Globalping API {status}: {reason}")
            raise ValueError
        try:
            size = MAX_PROBE_LIST if path == PROBES else MAX_RESPONSE
            raw = response.read(size + 1)
            if len(raw) > size:
                raise ValueError
            item = json.loads(raw)
            if not isinstance(item, list if path == PROBES else dict):
                raise ValueError
        except (OSError, ValueError, http.client.HTTPException, RecursionError):
            if status == 202:
                raise CheckError(tr("Accepted, receipt unavailable.", "受付済み。受付情報の取得に失敗しました。")) from None
            raise
        tag = response.getheader("ETag", "")
        return item, tag if re.fullmatch(r'(?:W/)?"[!-~]{1,128}"', tag) else ""
    finally:
        conn.close()


def coverage(version: str) -> tuple[list[str], int, int, int]:
    try:
        probes, _ = request(version, PROBES)
        countries = set()
        for probe in probes:
            code = probe["location"]["country"]
            if not isinstance(code, str) or not re.fullmatch("[A-Z]{2}", code):
                raise ValueError
            countries.add(code)
        if not countries or len(countries) > 252:
            raise ValueError
        limits, _ = request(version, LIMITS)
        quota = limits["rateLimit"]["measurements"]["create"]
        limit, left, reset = quota["limit"], quota["remaining"], quota["reset"]
        if (quota["type"] != "ip" or not all(type(n) is int for n in (limit, left, reset))
                or not 0 <= left <= limit or limit < 1 or reset < 0):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException, RecursionError):
        raise CheckError(tr("Cannot verify online probes or the free quota. No measurement requested.",
                            "測定地点または無料枠を確認できません。測定依頼は送信していません。")) from None
    return sorted(countries, key=lambda code: (code != "JP", code)), limit, left, reset


def confirm(ip: str, port: int, countries: list[str], limit: int, left: int, reset: int) -> bool:
    count = len(countries)
    batches = math.ceil(count / BATCH_SIZE)
    print(tr(f"\nMeasurement plan\nTarget IP      {ip}\nTCP port       {port}\n"
             f"Worldwide      {count} candidate countries/territories, {batches} requests\n"
             f"Free quota     {limit}/hour, {left} left, up to {count} tests",
             f"\n測定内容の確認\n測定対象 IP    {ip}\nTCP ポート     {port}\n"
             f"全世界         候補 {count} か国・地域、測定依頼 {batches} 件\n"
             f"無料枠         毎時 {limit} 地点、残り {left} 地点、今回最大 {count} 地点"))
    if left < count:
        raise CheckError(tr(f"Insufficient quota. Check again after reset ({reset} s). No measurement requested.",
                            f"無料枠が不足しています。リセット（{reset} 秒後）を待ってください。測定依頼は送信していません。"))
    print(tr(f"Estimated remaining quota: {left - count} tests.\n\n"
             "I have permission to test and publish these results and accept the terms and privacy policy.\n",
             f"測定後の残り   {left - count} 地点（予定）\n\n"
             "測定と公開の権限があり、利用規約・プライバシーポリシーに同意します。\n"))
    return confirm_yes_no(tr("Publish and run all checks?", "上記に同意して一括測定を実行しますか？"))


def payload(ip: str, port: int, countries: list[str]) -> dict:
    # A literal IP pins the confirmed destination. ipVersion only applies to names.
    return {"type": "ping", "target": ip, "timeout": 10,
            "locations": [{"country": country, "limit": 1} for country in countries],
            "measurementOptions": {"protocol": "TCP", "port": port, "packets": 1}}


def matches(report: dict, data: dict) -> bool:
    options = report.get("measurementOptions")
    address = report.get("target")
    ip = public_ip(data["target"])
    return (isinstance(address, str) and public_ip(address) == ip and report.get("type") == "ping"
            and isinstance(options, dict) and options.get("protocol") == "TCP"
            and type(options.get("port", 80)) is int and options.get("port", 80) == data["measurementOptions"]["port"]
            and type(options.get("packets")) is int and options["packets"] == 1
            and options.get("ipVersion", ip.version) == ip.version)


def measure(data: dict, version: str) -> dict:
    requested = len(data["locations"])
    accepted = False
    try:
        receipt, _ = request(version, MEASUREMENTS, data)
        accepted = True
        identifier = receipt.get("id")
        count = receipt.get("probesCount")
        if (not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", identifier)
                or type(count) is not int or not 1 <= count <= requested):
            raise ValueError
        print(tr(f"Measurement ID {identifier} • {count}/{requested} probes accepted. Waiting…",
                 f"測定 ID {identifier}  受付済み（{count}/{requested}地点）。結果を待っています…"), flush=True)
        deadline = time.monotonic() + 22
        tag = ""
        while time.monotonic() < deadline:
            try:
                report, tag = request(version, f"{MEASUREMENTS}/{identifier}", etag=tag)
            except CheckError as error:
                raise CheckError(tr("Accepted. ", "受付済み。") + str(error)) from None
            if report is not None:
                if (report.get("id") != identifier or type(report.get("probesCount")) is not int
                        or report["probesCount"] != count or not matches(report, data)):
                    raise ValueError
                if report.get("status") == "finished":
                    return report
                if report.get("status") != "in-progress":
                    raise ValueError
            time.sleep(0.6)
        raise TimeoutError
    except (OSError, ValueError, http.client.HTTPException, RecursionError):
        if accepted:
            raise CheckError(tr("Accepted, results unavailable. No new request was made.",
                                "受付済み。結果を取得できません。測定の再依頼はしていません。")) from None
        raise CheckError(tr("Submission status unknown. Not retried.",
                            "受付状況は不明です。自動再送はしていません。")) from None


def outcome(result: dict, ip: str) -> str:
    # TCP refusal and timeout both count as a lost packet in the probe's result.
    if result.get("status") == "offline":
        return tr("Unavailable (probe offline)", "測定不能（地点がオフライン）")
    if result.get("status") == "failed":
        return tr("Measurement failed", "測定失敗")
    unknown = tr("Inconclusive", "判定保留")
    addr, stats = result.get("resolvedAddress"), result.get("stats")
    if result.get("status") != "finished" or not isinstance(addr, str) or not isinstance(stats, dict):
        return unknown
    try:
        if str(public_ip(addr)) != ip:
            return unknown
    except ValueError:
        return unknown
    counts = tuple(stats.get(k) for k in ("total", "rcv", "drop", "loss"))
    if not all(type(n) is int for n in counts[:3]) or type(counts[3]) not in (int, float):
        return unknown
    timings = result.get("timings")
    if not all(key in stats for key in ("min", "avg", "max")):
        return unknown
    rtts = (stats["min"], stats["avg"], stats["max"])
    if counts == (1, 0, 1, 100) and timings == [] and rtts == (None, None, None):
        return tr("No TCP connection", "接続不成立")
    if (counts == (1, 1, 0, 0) and isinstance(timings, list) and len(timings) == 1
            and isinstance(timings[0], dict) and all(type(n) in (int, float) for n in rtts)
            and 0 <= rtts[0] == rtts[1] == rtts[2] <= 60000):
        rtt = timings[0].get("rtt")
        if type(rtt) in (int, float) and 0 <= rtt <= 60000:
            return tr("Connected", "接続成功") + f"  {rtt:g} ms"
    return unknown


def rows_for(data: dict, report: dict, detail: bool) -> dict[str, str]:
    requested = {loc["country"] for loc in data["locations"]}
    results = report.get("results")
    if not isinstance(results, list) or len(results) != report["probesCount"]:
        raise CheckError(tr("Invalid result count.", "測定結果の件数が不正です。"))
    rows = {}
    for item in results:
        if not isinstance(item, dict) or not isinstance(item.get("probe"), dict):
            raise CheckError(tr("Invalid probe data.", "測定地点の情報が不正です。"))
        country = item["probe"].get("country")
        result = item.get("result")
        if not isinstance(country, str) or country not in requested or country in rows or not isinstance(result, dict):
            raise CheckError(tr("Unexpected probe data.", "測定地点の情報が依頼と異なります。"))
        rows[country] = outcome(result, data["target"])
        asn = item["probe"].get("asn")
        if detail and type(asn) is int and 0 < asn < 2**32:
            rows[country] += tr(f"  Probe network: AS{asn}", f"  測定元ネットワーク: AS{asn}")
    return rows


def display(ip: str, port: int, countries: list[str], rows: dict[str, str], detail: bool) -> None:
    print(f"\n{datetime.now(UTC).isoformat(timespec='seconds')}  {ip}  TCP {port}")
    print(tr("Country/territory     Result", "国・地域              測定結果"))
    for code in countries:
        name = COUNTRIES.get(code, (code, code))[int(japanese())]
        width = sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in name)
        status = rows.get(code, tr("Not measured", "未測定"))
        print(f"{code}  {name}{' ' * max(2, 18 - width)}{status}")
    missing = sorted(COUNTRIES.keys() - set(countries))
    if missing:
        print(tr(f"\nNo online probe in {len(missing)} countries/territories.",
                 f"\n測定不能（オンライン地点なし）: {len(missing)} か国・地域"))
        if detail:
            print(", ".join(missing))
    print(tr("No TCP connection may mean refusal or timeout. This cannot identify a GeoFilter drop.",
             "接続不成立には接続拒否やタイムアウトが含まれます。GeoFilter による遮断とは断定できません。"))


def worldwide(version: str, ip: str, port: int, countries: list[str], detail: bool) -> int:
    rows = {}
    code = 0
    print()
    for start in range(0, len(countries), BATCH_SIZE):
        batch = countries[start:start + BATCH_SIZE]
        data = payload(ip, port, batch)
        try:
            report = measure(data, version)
            rows.update(rows_for(data, report, detail))
        except NoProbes:
            rows.update(dict.fromkeys(batch, tr("No eligible probes", "測定不能（対応地点なし）")))
        except CheckError as error:
            rows.update(dict.fromkeys(batch, tr("Result unavailable", "結果取得不能")))
            print(error, file=sys.stderr)
            code = 1
            break
    display(ip, port, countries, rows, detail)
    return code


def child(host: str, port: int, detail: bool, version: str, channel: socket.socket) -> int:
    # A hard deadline also covers DNS and peers that stream data indefinitely.
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGALRM})
    signal.alarm(50)
    try:
        lang = "ja" if japanese() else "en"
        os.environ.clear()
        os.environ["LANG"] = lang
        os.chdir("/")
        os.closerange(3, channel.fileno())
        os.closerange(channel.fileno() + 1, os.sysconf("SC_OPEN_MAX"))
        if os.geteuid() == 0:
            user = pwd.getpwnam("nobody")
            if not user.pw_gid or not user.pw_uid:
                raise ValueError
            os.setgroups([])
            os.setgid(user.pw_gid)
            os.setuid(user.pw_uid)
        with open("/proc/self/status", encoding="ascii", errors="replace") as status:
            caps = next((line.split(":", 1)[1] for line in status if line.startswith("CapEff:")), "")
        if not os.getuid() or not os.geteuid() or int(caps, 16):
            raise ValueError
    except (KeyError, OSError, ValueError):
        print(tr("Cannot start unprivileged check.", "非特権で実行できないため中止しました。"))
        return 1
    try:
        choices = resolve(host)
        signal.alarm(0)
        ip = choices[0]
        if len(choices) > 1:
            for index, address in enumerate(choices, 1):
                print(f"  {index}. {address}")
            ip = choices[ask_number(tr("Target IP number", "測定対象 IP の番号"), 1, len(choices)) - 1]
        print(tr("\nChecking online probes and quota…", "\n測定地点と残り枠を確認しています…"), flush=True)
        signal.alarm(35)
        info = coverage(version)
        signal.alarm(0)
        if not confirm(ip, port, *info):
            raise EOFError
    except (EOFError, KeyboardInterrupt):
        print(tr("\nCancelled. No measurement requested.", "\n中止しました。測定依頼は送信していません。"))
        return 2
    except CheckError as error:
        print(error, file=sys.stderr)
        return 1
    # Only a start signal crosses the privilege boundary. Never return local counters to the worker.
    channel.sendall(b"?")
    if channel.recv(1) != b"+":
        return 1
    signal.alarm(40 * math.ceil(len(info[0]) / BATCH_SIZE))
    return worldwide(version, ip, port, info[0], detail)


def external(host: str, port: int, detail: bool, version: str, read_local: Callable) -> int:
    sys.stdout.flush()
    parent, worker = socket.socketpair()
    with parent, worker:
        pid = os.fork()
        if not pid:
            parent.close()
            code = 1
            try:
                code = child(host, port, detail, version, worker)
            except KeyboardInterrupt:
                code = 130
            finally:
                sys.stdout.flush()
                sys.stderr.flush()
                os._exit(code)
        worker.close()
        try:
            started = parent.recv(1) == b"?"
            if started:
                before = sample(read_local, port)
                try:
                    parent.sendall(b"+")
                except BrokenPipeError:
                    pass
            _, status = os.waitpid(pid, 0)
        except (KeyboardInterrupt, OSError):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)
            raise
    if os.WIFSIGNALED(status):
        print(tr("Check interrupted. A submitted measurement may still run.",
                 "確認を中断しました。受理された測定は続く場合があります。"))
        return 1
    code = os.waitstatus_to_exitcode(status)
    if started and code == 0:
        if os.geteuid():
            print(tr("Local counters require administrator privileges.",
                     "一般ユーザーのためローカルのカウンターは取得していません。"))
        else:
            show_change(before, sample(read_local, port), port)
    return code


def sample(read_local: Callable, port: int = 443) -> tuple | None:
    if os.geteuid() != 0:
        return None
    try:
        return read_local(port)
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, AttributeError, ValueError):
        return None


def show_change(before: tuple | None, after: tuple | None, port: int = 443) -> None:
    if not before or not after or before[0] != after[0] or before[1] > after[1] or before[2] > after[2]:
        print(tr(f"Local TCP {port} change unavailable.", f"ローカルの TCP {port} の増分は確認できません。"))
        return
    mode, provisional = before[0][:2]
    print(tr(f"Local TCP {port}, all sources and IP versions. Not attributable to these probes.",
             f"ローカル TCP {port} の参考値（全送信元・両 IP 版の合計。測定との対応は未確認）。"))
    label = tr("would drop", "遮断予定") if mode == "audit" else tr("dropped", "遮断")
    stage = tr(" (provisional)", "（仮適用）") if provisional else ""
    print(f"{mode}{stage}  {tr('received', '受信')} +{after[1]-before[1]}  {label} +{after[2]-before[2]} "
          + tr("packets", "パケット"))


def run(version: str, read_local: Callable) -> int:
    parser = argparse.ArgumentParser(allow_abbrev=False, description=tr(
        "Check one public TCP endpoint worldwide. Interactive only. Results are public.",
        "世界各地から公開 IP の TCP ポートを確認します。対話専用で、結果は公開されます。"))
    parser.add_argument("--globalping", action="store_true", required=True, help=tr(
        "enter a public IP or hostname and TCP port", "公開 IP またはホスト名と TCP ポートを指定します"))
    parser.add_argument("--detail", action="store_true", help=tr(
        "show probe AS numbers and countries without probes", "測定元の AS 番号と地点のない国を表示します"))
    args = parser.parse_args()
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print(tr("Interactive terminal required. Not sent.", "対話端末が必要です。送信していません。"), file=sys.stderr)
        return 2
    try:
        host, port = plan()
    except (EOFError, KeyboardInterrupt):
        print(tr("\nCancelled. Not sent.", "\n中止しました。送信していません。"))
        return 2
    try:
        return external(host, port, args.detail, version, read_local)
    except KeyboardInterrupt:
        print(tr("Stopped. Submitted measurements may still run and be published.",
                 "停止しました。受理された測定は続く場合があります。"))
        return 130
    except OSError:
        print(tr("Cannot complete the check. Verify submitted IDs before retrying.",
                 "確認を完了できません。再実行の前に受付済みの測定 ID を確認してください。"), file=sys.stderr)
        return 1
