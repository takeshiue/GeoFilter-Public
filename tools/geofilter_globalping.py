"""One interactive, unauthenticated public HTTPS comparison. Never changes policy."""
import argparse
from collections.abc import Callable
from datetime import datetime, UTC
import http.client
import ipaddress
import json
import os
import pwd
import re
import signal
import socket
import subprocess
import sys
import time

from geofilter_ui import japanese, tr

API = "api.globalping.io"
MEASUREMENTS = "/v1/measurements"
PATH = "/globalping-health.txt"
MAX_RESPONSE = 256 * 1024
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


class CheckError(Exception):
    """Only locally generated messages may be shown to the terminal."""


def question(en: str, ja: str) -> str:
    answer = input(tr(en, ja)).strip()
    if not answer:
        raise EOFError
    return answer


def plan() -> dict:
    print(tr("Compare two locations using Globalping. Blank input cancels.",
             "Globalping で2地点を比較します。空入力で中止します。"))
    host = question("Public hostname you manage (no URL): ", "管理する公開ホスト名（URL 不可）: ")
    if not host.isascii():
        raise CheckError(tr("Use an ASCII hostname.", "ホスト名は ASCII で入力してください。"))
    host = host.lower()
    labels = host.split(".")
    if (len(host) > 253 or len(labels) < 2 or not all(LABEL.fullmatch(s) for s in labels)
            or not re.fullmatch("[a-z]{2,63}", labels[-1])
            or labels[-1] in {"localhost", "local", "invalid", "internal", "test", "example", "onion", "arpa"}):
        raise CheckError(tr("Enter a public hostname only.", "公開ホスト名だけを指定してください。"))
    locations = []
    for en, ja in (("Country expected to respond (e.g. JP): ", "応答を期待する国（例 JP）: "),
                   ("Comparison country (e.g. US): ", "比較する国（例 US）: ")):
        country = question(en, ja)
        if not re.fullmatch("[a-zA-Z]{2}", country):
            raise CheckError(tr("Use a two-letter country code.", "国コードは英字2文字で指定してください。"))
        locations.append({"country": country.upper(), "limit": 1})
    if locations[0] == locations[1]:
        raise CheckError(tr("Select two different countries.", "異なる2か国を選んでください。"))
    version = question("IP version (4/6): ", "IP バージョン（4/6）: ")
    if version not in ("4", "6"):
        raise CheckError(tr("Choose 4 or 6.", "4 または 6 を指定してください。"))
    return {"type": "http", "target": host, "locations": locations, "timeout": 10,
            "measurementOptions": {"protocol": "HTTPS", "port": 443, "ipVersion": int(version),
                                   "request": {"method": "HEAD", "path": PATH}}}


def confirm(data: dict) -> bool:
    first, second = (item["country"] for item in data["locations"])
    version = data["measurementOptions"]["ipVersion"]
    print(f"\n{API}  →  HEAD https://{data['target']}{PATH}  (TCP 443, IPv{version})")
    print(tr(f"Baseline {first}, comparison {second}. One probe each, one measurement, up to two free tests, no account.",
             f"基準 {first}、比較 {second} 各1地点。測定依頼は1回。未認証で最大2テスト分の無料枠を使います。"))
    print(tr(
        "This device uses DNS and submits the request. Third-party probes contact the site.\n"
        "Globalping and its providers see this device's public IP.\n"
        "Settings and results are PUBLIC, including response headers and certificate details.\n"
        "Check that even errors, cookies and redirects reveal no secrets or personal data.\n"
        "Data may be processed abroad. Copies can persist indefinitely. Ctrl+C cannot undo publication.",
        "この端末から DNS 照会と測定依頼を行い、各国の第三者の観測ホストが対象に接続します。\n"
        "Globalping と配信事業者にこの端末の接続元 IP が伝わります。\n"
        "測定条件と結果は公開されます。応答ヘッダーや証明書情報も公開対象です。\n"
        "エラー応答・Cookie・転送先を含め、秘密や個人情報が出ないことを確認してください。\n"
        "国外処理や第三者の無期限保存があり得ます。Ctrl+C で停止しても公開は取り消せません。"))
    print("https://globalping.io/terms\nhttps://globalping.io/terms/privacy-policy")
    print(tr("I am authorized to test and publish these data and accept the terms and privacy policy.",
             "測定と公開の権限があり、利用規約・プライバシーポリシーと今回の送信・公開に同意します。"))
    return input(tr("Type YES to run once [do not send]: ",
                    "1回だけ実行する場合は YES と入力 [既定は送信しない]: ")).strip() == "YES"


def public_ip(addr: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    ip = ipaddress.ip_address(addr)
    if ("%" in addr or not ip.is_global or ip.is_multicast or ip.is_reserved
            or isinstance(ip, ipaddress.IPv6Address) and (ip.ipv4_mapped or ip.is_site_local)):
        raise ValueError
    return ip


def check_dns(data: dict) -> None:
    # Resolve only after consent. Remote DNS may still differ from the local view.
    try:
        answers = socket.getaddrinfo(data["target"] + ".", 443, type=socket.SOCK_STREAM)
    except OSError:
        raise CheckError(tr("Local DNS lookup failed.", "端末での名前解決に失敗しました。")) from None
    try:
        versions = {public_ip(answer[-1][0]).version for answer in answers}
    except ValueError:
        raise CheckError(tr("Non-public DNS answer. Not submitted.", "非公開の解決先を検出し、依頼を中止しました。")) from None
    if data["measurementOptions"]["ipVersion"] not in versions:
        raise CheckError(tr("No local DNS answer for this IP version.", "指定した IP 版の解決先がありません。"))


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
                raise CheckError(f"Globalping API {status}: {reason}")
            raise ValueError
        try:
            raw = response.read(MAX_RESPONSE + 1)
            if len(raw) > MAX_RESPONSE:
                raise ValueError
            item = json.loads(raw)
            if not isinstance(item, dict):
                raise ValueError
        except (OSError, ValueError, http.client.HTTPException, RecursionError):
            if status == 202:
                raise CheckError(tr("Accepted, receipt unavailable.", "受付済み。受付情報の取得に失敗しました。")) from None
            raise
        tag = response.getheader("ETag", "")
        return item, tag if re.fullmatch(r'(?:W/)?"[!-~]{1,128}"', tag) else ""
    finally:
        conn.close()


def matches(options: dict, expected: dict) -> bool:
    # The API omits default values. Our dedicated path is not a default.
    if not isinstance(options, dict) or not isinstance(options.get("request"), dict):
        return False
    req = options["request"]
    return (options.get("protocol", "HTTPS") == "HTTPS" and options.get("port", 443) == 443
            and options.get("ipVersion", 4) == expected["ipVersion"]
            and req.get("path") == PATH and req.get("method", "HEAD") == "HEAD"
            and not any(req.get(key) for key in ("query", "host", "headers")))


def measure(data: dict, version: str) -> dict:
    check_dns(data)
    accepted = False
    try:
        receipt, _ = request(version, MEASUREMENTS, data)
        accepted = True
        identifier = receipt.get("id")
        count = receipt.get("probesCount")
        if (not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", identifier)
                or type(count) is not int or not 1 <= count <= 2):
            raise ValueError
        print(tr(f"Accepted for {count}/2 probes. Waiting for results…",
                 f"受付済み（{count}/2地点）。結果を待っています…"), flush=True)
        deadline = time.monotonic() + 22
        tag = ""
        while time.monotonic() < deadline:
            try:
                report, tag = request(version, f"{MEASUREMENTS}/{identifier}", etag=tag)
            except CheckError as error:
                raise CheckError(tr("Accepted. ", "受付済み。") + str(error)) from None
            if report is not None:
                if (report.get("id") != identifier or report.get("target") != data["target"]
                        or report.get("type") != "http" or report.get("probesCount") != count
                        or type(report.get("probesCount")) is not int
                        or not matches(report.get("measurementOptions"), data["measurementOptions"])):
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


def display(data: dict, report: dict) -> None:
    requested = [loc["country"] for loc in data["locations"]]
    results = report.get("results")
    if not isinstance(results, list) or len(results) != report["probesCount"]:
        raise CheckError(tr("Invalid result count.", "測定結果の件数が不正です。"))
    rows = {}
    reached = set()
    for item in results:
        if not isinstance(item, dict) or not isinstance(item.get("probe"), dict):
            raise CheckError(tr("Invalid probe data.", "測定地点の情報が不正です。"))
        country = item["probe"].get("country")
        result = item.get("result")
        if country not in requested or country in rows or not isinstance(result, dict):
            raise CheckError(tr("Unexpected probe data.", "測定地点の情報が依頼と異なります。"))
        # Do not interpret rawOutput or print arbitrary text from the remote server.
        rows[country] = tr("Inconclusive", "判定保留")
        if result.get("status") in ("failed", "offline"):
            rows[country] = tr("Measurement failed. Cause unconfirmed.", "測定失敗。原因未確認。")
        elif result.get("status") == "finished":
            code, addr = result.get("statusCode"), result.get("resolvedAddress")
            if type(code) is not int or not 100 <= code <= 599 or not isinstance(addr, str):
                continue
            try:
                ip = public_ip(addr)
            except ValueError:
                continue
            if ip.version != data["measurementOptions"]["ipVersion"]:
                continue
            tls = result.get("tls")
            note = "" if isinstance(tls, dict) and tls.get("authorized") is True else tr(
                " (TLS trust unconfirmed)", "（証明書の信頼性未確認）")
            rows[country] = tr("HTTP response", "応答あり") + f"  HTTP {code}  {ip}{note}"
            reached.add(country)
        asn = item["probe"].get("asn")
        if type(asn) is int and 0 < asn < 2**32:
            rows[country] += f"  AS{asn}"
    print(datetime.now(UTC).isoformat(timespec="seconds"))
    for country in requested:
        print(f"{country}  {rows.get(country, tr('Not measured', '未測定'))}")
    if requested[0] not in reached:
        print(tr("Baseline not confirmed. Check DNS, the listener and upstream firewalls first.",
                 "基準地点からの到達を確認できません。まず DNS・待受・上流の制限を確認してください。"))
    elif requested[1] in reached:
        print(tr("Both locations received responses. If a drop was expected, check the route, mode and rule order.",
                 "両地点で応答がありました。遮断を想定した場合は、経路・適用モード・ルール順を確認してください。"))
    else:
        print(tr("Only the baseline returned a response. The comparison is inconclusive.",
                 "基準地点だけで応答を確認しました。比較地点での遮断は未確認です。"))
    print(tr("Even HTTP 403 means a responder, possibly a CDN, was reached. No response cannot prove a GeoFilter drop.",
             "403 でも応答元（CDN 等）には到達しています。無応答でも GeoFilter の遮断とは断定できません。"))


def child(data: dict, version: str) -> int:
    # A hard deadline also covers DNS and peers that stream data indefinitely.
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGALRM})
    signal.alarm(50)
    try:
        lang = "ja" if japanese() else "en"
        os.environ.clear()
        os.environ["LANG"] = lang
        os.chdir("/")
        os.closerange(3, os.sysconf("SC_OPEN_MAX"))
        if os.geteuid() == 0:
            user = pwd.getpwnam("nobody")
            if not user.pw_gid or not user.pw_uid:
                raise ValueError
            os.setgroups([])
            os.setgid(user.pw_gid)
            os.setuid(user.pw_uid)
        if not os.getuid() or not os.geteuid():
            raise ValueError
    except (KeyError, OSError, ValueError):
        print(tr("Cannot start unprivileged check.", "非特権で実行できないため中止しました。"))
        return 1
    try:
        display(data, measure(data, version))
        return 0
    except CheckError as error:
        print(error)
        return 1


def external(data: dict, version: str) -> int:
    sys.stdout.flush()
    pid = os.fork()
    if not pid:
        code = 1
        try:
            code = child(data, version)
        except KeyboardInterrupt:
            code = 130
        finally:
            sys.stdout.flush()
            os._exit(code)
    try:
        _, status = os.waitpid(pid, 0)
    except KeyboardInterrupt:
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
    return os.waitstatus_to_exitcode(status)


def sample(read_local: Callable) -> tuple | None:
    if os.geteuid() != 0:
        return None
    try:
        return read_local()
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, AttributeError, ValueError):
        return None


def show_change(before: tuple | None, after: tuple | None) -> None:
    if not before or not after or before[0] != after[0] or before[1] > after[1] or before[2] > after[2]:
        print(tr("Local TCP 443 change unavailable.", "ローカルの TCP 443 の増分は確認できません。"))
        return
    mode, provisional = before[0][:2]
    print(tr("Local TCP 443, all sources and IP versions. Not attributable to these probes.",
             "ローカル TCP 443 の参考値（全送信元・両 IP 版の合計。測定との対応は未確認）。"))
    label = tr("would drop", "遮断予定") if mode == "audit" else tr("dropped", "遮断")
    stage = tr(" (provisional)", "（仮適用）") if provisional else ""
    print(f"{mode}{stage}  {tr('received', '受信')} +{after[1]-before[1]}  {label} +{after[2]-before[2]} "
          + tr("packets", "パケット"))


def run(version: str, read_local: Callable) -> int:
    parser = argparse.ArgumentParser(allow_abbrev=False, description=tr(
        "Check a public HTTPS host from two countries. Interactive only. Settings and results are public.",
        "公開 HTTPS ホストへの接続を2か国から確認します。対話専用。条件・結果は公開されます。"))
    parser.add_argument("--globalping", action="store_true", required=True, help=tr(
        "choose the hostname, countries and IP version", "ホスト名・2か国・IP 版を選択します"))
    parser.parse_args()
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print(tr("Interactive terminal required. Not sent.", "対話端末が必要です。送信していません。"), file=sys.stderr)
        return 2
    try:
        data = plan()
        if not confirm(data):
            raise EOFError
    except (EOFError, KeyboardInterrupt):
        print(tr("Cancelled. Not sent.", "中止しました。送信していません。"))
        return 2
    except CheckError as error:
        print(error, file=sys.stderr)
        return 2
    try:
        before = sample(read_local)
        code = external(data, version)
        if code == 0:
            show_change(before, sample(read_local))
        return code
    except KeyboardInterrupt:
        print(tr("Stopped. Submitted measurements may still run and be published.",
                 "停止しました。受理された測定と公開は続く場合があります。"))
        return 130
