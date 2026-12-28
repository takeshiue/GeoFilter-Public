"""Integrity checks for DB-IP Country Lite updates."""
import argparse
import hashlib
import ipaddress
import re
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path

PAGE = "https://db-ip.com/db/download/ip-to-country-lite"
MONTH = re.compile(r"[0-9]{4}-(?:0[1-9]|1[0-2])")
MONTH_NAMES = ("January February March April May June July August September October November December").split()
JP_CHANGE_PERCENT = 10


def archive_name(month: str) -> str:
    if not MONTH.fullmatch(month):
        raise ValueError("invalid DB-IP release month")
    return f"dbip-country-lite-{month}.csv.gz"


class DownloadDetails(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tables: list[list[tuple[str, str]]] = []
        self.table: list[tuple[str, str]] | None = None
        self.field: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "dl":
            self.table = []
        elif tag in ("dt", "dd") and self.table is not None:
            self.field = []

    def handle_data(self, data: str) -> None:
        if self.field is not None:
            self.field.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag in ("dt", "dd") and self.table is not None and self.field is not None:
            self.table.append((tag, "".join(self.field).strip()))
            self.field = None
        elif tag == "dl" and self.table is not None:
            self.tables.append(self.table)
            self.table = None
            self.field = None


def official_sha1(page: bytes, month: str) -> str:
    archive_name(month)
    year, number = month.split("-")
    release = f"{MONTH_NAMES[int(number) - 1]} {year}"
    details = DownloadDetails()
    details.feed(page.decode("utf-8"))
    checksums = []
    for table in details.tables:
        fields = list(zip(table[::2], table[1::2]))
        values = {label: value for (left, label), (right, value) in fields if (left, right) == ("dt", "dd")}
        if values.get("Format") == "CSV" and values.get("Release") == release:
            hashes = [value for (left, label), (right, value) in fields
                      if (left, label, right) == ("dt", "SHA1SUM", "dd")]
            checksums.extend(hashes if len(hashes) == 1 else [""])
    if len(checksums) != 1 or not re.fullmatch(r"[0-9a-fA-F]{40}", checksums[0]):
        raise ValueError(f"no unambiguous official DB-IP CSV checksum for {month}")
    return checksums[0].lower()


def verify_official(raw: bytes, month: str) -> None:
    from geofilter_data import csv_bytes, download

    expected = official_sha1(download(PAGE), month)
    digest = hashlib.sha1()
    for line in csv_bytes(raw):
        digest.update(line)
    if digest.hexdigest() != expected:
        raise ValueError(f"official DB-IP CSV checksum mismatch for {month}")


def manifest(raw: bytes, month: str) -> bytes:
    return f"GeoFilter DB-IP Country Lite v1\n{archive_name(month)}\n{hashlib.sha256(raw).hexdigest()}\n".encode("ascii")


def verify_signature(raw: bytes, month: str, signature: bytes, public_key: bytes) -> None:
    with tempfile.TemporaryDirectory(prefix="geofilter-dbip-") as directory:
        key = Path(directory) / "key.pem"
        sig = Path(directory) / "archive.sig"
        key.write_bytes(public_key)
        sig.write_bytes(signature)
        try:
            result = subprocess.run(
                ["/usr/bin/openssl", "dgst", "-sha256", "-verify", str(key), "-signature", str(sig)],
                input=manifest(raw, month), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10,
            )
        except subprocess.TimeoutExpired as error:
            raise ValueError("DB-IP administrator signature verification timed out") from error
    if result.returncode != 0:
        raise ValueError(f"invalid DB-IP administrator signature for {month}")


def address_count(ranges: list[list[int]]) -> int:
    return sum(high - low + 1 for low, high in ranges)


def excessive_jp_changes(before: dict, after: dict) -> list[str]:
    from geofilter_policy import difference

    excessive = []
    for family in ("4", "6"):
        old, new = before[family], after[family]
        limit = address_count(old) * JP_CHANGE_PERCENT
        for label, left, right in (("additions", new, old), ("removals", old, new)):
            if address_count(difference(left, right)) * 100 > limit:
                excessive.append(f"IPv{family} {label}")
    return excessive


def reference_ranges(content: bytes) -> dict:
    networks = {4: [], 6: []}
    for line in content.decode("ascii").splitlines():
        line = line.partition("#")[0].strip()
        if line:
            if "%" in line or "/" not in line:
                raise ValueError("reference requires one JP CIDR per line")
            network = ipaddress.ip_network(line)
            networks[network.version].append(network)
    if not all(networks.values()):
        raise ValueError("reference requires IPv4 and IPv6 JP ranges")
    return {str(family): [[int(net.network_address), int(net.broadcast_address)]
                         for net in ipaddress.collapse_addresses(group)]
            for family, group in networks.items()}


def review_main() -> None:
    from geofilter_data import changed_ranges, decode, read

    parser = argparse.ArgumentParser(description="Compare a DB-IP update to independently sourced JP CIDRs")
    parser.add_argument("month")
    parser.add_argument("archive", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("--approved-sha256", help="emit signing input only for the reviewed archive SHA-256")
    parser.add_argument("--reference-sha256", help="require the SHA-256 of the reviewed reference")
    args = parser.parse_args()
    if bool(args.approved_sha256) != bool(args.reference_sha256):
        parser.error("provide both reviewed SHA-256 values to emit signing input")
    raw = read(args.archive)
    reference = read(args.reference)
    verify_official(raw, args.month)
    _, matches, _ = decode("country", raw, {"JP"})
    changes = changed_ranges(reference_ranges(reference), matches["JP"])
    digest = hashlib.sha256(raw).hexdigest()
    reference_digest = hashlib.sha256(reference).hexdigest()
    print(f"archive SHA-256: {digest}", file=sys.stderr)
    print(f"reference SHA-256: {reference_digest}", file=sys.stderr)
    for key in ("added", "removed"):
        print(f"JP {key} relative to reference: {' '.join(changes[key])}", file=sys.stderr)
    if args.approved_sha256 is not None:
        if digest != args.approved_sha256 or reference_digest != args.reference_sha256:
            raise ValueError("reviewed archive or reference SHA-256 mismatch")
        sys.stdout.buffer.write(manifest(raw, args.month))


if __name__ == "__main__":
    try:
        review_main()
    except (ValueError, OSError, EOFError) as error:
        sys.exit(str(error))
