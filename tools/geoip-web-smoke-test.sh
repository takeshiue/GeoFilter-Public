#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 || $# -ne 2 ]]; then
    echo 'Usage: sudo ./geoip-web-smoke-test.sh OCTOBER.csv.gz NOVEMBER.csv.gz' >&2
    exit 2
fi
updater=$(dirname "$(realpath "$0")")/geoip-web.py
older=$(realpath "$1")
newer=$(realpath "$2")
tmp=$(mktemp -d)
server_ns="geoip-server-${tmp##*.}"
client_ns="geoip-client-${tmp##*.}"
server_created=0
client_created=0
server_pid=

cleanup() {
    if [[ -n $server_pid ]]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    if [[ $client_created == 1 ]]; then ip netns delete "$client_ns"; fi
    if [[ $server_created == 1 ]]; then ip netns delete "$server_ns"; fi
    rm -f -- "$tmp/config.json" "$tmp/state/active.json" "$tmp/state/previous.json" "$tmp/state/lock"
    if [[ -d $tmp/state ]]; then rmdir -- "$tmp/state"; fi
    rmdir -- "$tmp"
}
trap cleanup EXIT

ip netns add "$server_ns"
server_created=1
ip netns add "$client_ns"
client_created=1
in_server() { ip netns exec "$server_ns" "$@"; }
in_client() { ip netns exec "$client_ns" "$@"; }
update() { in_server python3 "$updater" "$@" --config "$tmp/config.json" --state-dir "$tmp/state"; }
in_server ip link add geoip-s type veth peer name geoip-c
in_server ip link set geoip-c netns "$client_ns"
in_server ip link set geoip-s up
in_client ip link set geoip-c up
in_server ip address add 192.0.2.1/24 dev geoip-s
in_server ip -6 address add 2001:db8:44::1/64 dev geoip-s nodad
for octet in 10 20; do
    in_client ip address add "192.0.2.$octet/24" dev geoip-c
    in_client ip -6 address add "2001:db8:44::$octet/64" dev geoip-c nodad
done
printf '%s\n' '{"ports":[18443],"exceptions":["192.0.2.10/32","2001:db8:44::10/128"]}' > "$tmp/config.json"

update update --month 2026-10 --archive "$older"
october_hash=$(sha256sum < "$tmp/state/active.json")
update update --month 2026-11 --archive "$newer"
november_hash=$(sha256sum < "$tmp/state/active.json")
[[ $october_hash != "$november_hash" ]]
[[ $(sha256sum < "$tmp/state/previous.json") == "$october_hash" ]]

mapfile -t sources < <(python3 - "$tmp/state/active.json" <<'PY'
import ipaddress
import json
import sys

with open(sys.argv[1], encoding="utf-8") as file:
    data = json.load(file)["intervals"]
for family in ("4", "6"):
    first, _, last = data[family][0].partition("-")
    start, end = ipaddress.ip_address(first), ipaddress.ip_address(last or first)
    print(start + 1 if end > start else start)
PY
)
in_client ip address add "${sources[0]}/32" dev geoip-c
in_client ip -6 address add "${sources[1]}/128" dev geoip-c nodad
in_server ip route add "${sources[0]}/32" dev geoip-s
in_server ip -6 route add "${sources[1]}/128" dev geoip-s

ip netns exec "$server_ns" python3 - <<'PY' &
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"geoip probe")

class ServerV6(ThreadingHTTPServer):
    address_family = socket.AF_INET6

for server_type, address in ((ThreadingHTTPServer, "192.0.2.1"), (ServerV6, "2001:db8:44::1")):
    for port in (18443, 18444):
        server = server_type((address, port), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
threading.Event().wait()
PY
server_pid=$!

probe() {
    in_client curl --noproxy '*' -fsS --max-time 1 --interface "$1" "http://$2:$3/" >/dev/null
}
for _ in $(seq 1 20); do
    if probe 192.0.2.20 192.0.2.1 18444 2>/dev/null; then break; fi
    sleep 0.1
done
probe "${sources[0]}" 192.0.2.1 18443
probe "${sources[1]}" '[2001:db8:44::1]' 18443
probe 192.0.2.10 192.0.2.1 18443
probe 2001:db8:44::10 '[2001:db8:44::1]' 18443
echo 'PASS IPv4/IPv6 JP and exception sources'

expect_drop() {
    local code=0
    probe "$1" "$2" 18443 2>/dev/null || code=$?
    [[ $code == 28 ]]
    probe "$1" "$2" 18444
}
expect_drop 192.0.2.20 192.0.2.1
expect_drop 2001:db8:44::20 '[2001:db8:44::1]'
echo 'PASS IPv4/IPv6 unlisted source drop and unrelated port'

before=$(in_server nft -s list table inet geoip_web | sha256sum)
if update update --month 2026-11 --archive /dev/null; then
    echo 'Invalid archive unexpectedly succeeded' >&2
    exit 1
fi
[[ $(in_server nft -s list table inet geoip_web | sha256sum) == "$before" ]]
[[ $(sha256sum < "$tmp/state/active.json") == "$november_hash" ]]
[[ $(sha256sum < "$tmp/state/previous.json") == "$october_hash" ]]
echo 'PASS invalid update keeps live, active, and rollback state'

update rollback
[[ $(sha256sum < "$tmp/state/active.json") == "$october_hash" ]]
update load
echo 'PASS rollback and load'
