import gzip
import hashlib
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import geofilter_data as feeds
import geofilter_dbip as dbip


MONTH = "2026-12"
BASE = b"1.0.0.0,1.0.0.255,JP\n2001:4860::,2001:4860::ff,JP\n"
REPLACEMENT = b"2.0.0.0,2.0.0.255,JP\n2001:4861::,2001:4861::ff,JP\n"


def metadata(csv: bytes, *, month: str = "December 2026", format_name: str = "CSV") -> bytes:
    sha1 = hashlib.sha1(csv).hexdigest()
    return (f"<dl><dt>Format</dt><dd>{format_name}</dd><dt>Release</dt><dd>{month}</dd>"
            f"<dt>SHA1SUM</dt><dd class='small'>{sha1}</dd></dl>").encode()


PACKAGING = Path(__file__).resolve().parents[1] / "packaging"


class UpdateServiceTest(unittest.TestCase):
    def test_scheduled_update_can_create_the_temporary_key_file(self):
        unit = (PACKAGING / "geofilter-update.service").read_text(encoding="utf-8")
        self.assertIn("ProtectSystem=strict", unit)
        self.assertIn("PrivateTmp=yes", unit)


class DbipIntegrityTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        minimum = patch.object(feeds, "MIN_ROWS", 2)
        minimum.start()
        self.addCleanup(minimum.stop)
        self.policy = {"config_version": 5, "rules": [{"from": {"any_of": ["JP"]}}]}

    def online(self, data: bytes, published: bytes, *, previous=None, queue_alerts=False):
        url = f"https://download.db-ip.com/free/{dbip.archive_name(MONTH)}"
        responses = {url: gzip.compress(data, mtime=0), dbip.PAGE: published}
        with patch.object(feeds, "download", side_effect=responses.__getitem__):
            return feeds.collect(self.policy, self.folder, MONTH, refresh=True, active_release=previous,
                                 queue_alerts=queue_alerts)

    def test_authoritative_csv_for_exact_month_and_format(self):
        page = metadata(REPLACEMENT, format_name="MMDB") + metadata(BASE)
        self.assertEqual(dbip.official_sha1(page, MONTH), hashlib.sha1(BASE).hexdigest())
        for invalid in (metadata(BASE, month="November 2026"), metadata(BASE, format_name="MMDB"),
                        metadata(BASE) * 2):
            with self.assertRaisesRegex(ValueError, "no unambiguous"):
                dbip.official_sha1(invalid, MONTH)

    def test_checksum_mismatch_rejected_with_fallback_and_alert(self):
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            self.online(REPLACEMENT, metadata(BASE))
        with self.assertRaises(ValueError):
            feeds.approve_candidate(self.folder, "country", feeds.candidates(self.folder)["country"]["sha256"])
        old = self.online(BASE, metadata(BASE))
        failed = self.online(REPLACEMENT, metadata(BASE), previous=old, queue_alerts=True)
        self.assertEqual(failed["matches"], old["matches"])
        self.assertIn("checksum mismatch", failed["datasets"]["country"]["last_result"])
        self.assertEqual(feeds.pending_alerts(self.folder)[0]["status"], "rejected")

    def test_equal_sized_country_changes_require_exact_approval(self):
        old = self.online(BASE, metadata(BASE))
        failed = self.online(REPLACEMENT, metadata(REPLACEMENT), previous=old, queue_alerts=True)
        self.assertEqual(failed["matches"], old["matches"])
        candidate = feeds.candidates(self.folder)["country"]
        self.assertEqual(candidate["status"], "held")
        self.assertEqual(candidate["added"], ["2.0.0.0/24", "2001:4861::/120"])
        self.assertEqual(candidate["removed"], ["1.0.0.0/24", "2001:4860::/120"])
        feeds.approve_candidate(self.folder, "country", candidate["sha256"])
        changed_again = REPLACEMENT.replace(b"2.0.0.", b"3.0.0.")
        self.assertEqual(self.online(changed_again, metadata(changed_again), previous=old)["matches"], old["matches"])
        self.assertFalse(feeds.candidates(self.folder)["country"]["approved"])
        self.online(REPLACEMENT, metadata(REPLACEMENT), previous=old)
        feeds.approve_candidate(self.folder, "country", candidate["sha256"])
        applied = self.online(REPLACEMENT, metadata(REPLACEMENT), previous=old)
        self.assertNotEqual(applied["matches"], old["matches"])
        feeds.commit_candidates(self.folder, applied)
        self.assertNotIn("country", feeds.candidates(self.folder))

    def test_threshold_checks_each_family_and_direction(self):
        base = {"4": [[0, 99]], "6": [[0, 999]]}
        for below in ({"4": [[10, 109]], "6": base["6"]}, {"4": base["4"], "6": [[100, 1099]]}):
            self.assertFalse(dbip.excessive_jp_changes(base, below))
        for above in ({"4": [[11, 99]], "6": base["6"]}, {"4": base["4"], "6": [[0, 1100]]}):
            self.assertTrue(dbip.excessive_jp_changes(base, above))

    def test_signed_updates_verify_month_content_key_and_required_signature(self):
        key = self.folder / "private.pem"
        public = self.folder / "public.pem"
        openssl = "/usr/bin/openssl"
        subprocess.run([openssl, "ecparam", "-name", "prime256v1", "-genkey", "-out", str(key)], check=True)
        subprocess.run([openssl, "pkey", "-in", str(key), "-pubout", "-out", str(public)], check=True)
        signed = self.folder / "signed"
        signed.mkdir()
        raw = gzip.compress(BASE, mtime=0)
        path = signed / dbip.archive_name(MONTH)
        sig = path.with_suffix(".gz.sig")
        signature = subprocess.check_output([openssl, "dgst", "-sha256", "-sign", str(key)],
                                            input=dbip.manifest(raw, MONTH))
        self.policy["geoip"] = {"signed_updates_dir": str(signed), "signature_public_key": str(public)}
        path.write_bytes(raw)
        with patch.object(feeds, "download", side_effect=AssertionError("signed clients use local files")):
            with self.assertRaises(ValueError):
                feeds.collect(self.policy, self.folder, MONTH)
            sig.write_bytes(signature)
            current = feeds.collect(self.policy, self.folder, MONTH)
            self.assertEqual(current["datasets"]["country"]["last_result"], "signed")
            with self.assertRaisesRegex(ValueError, "--archive"):
                feeds.collect(self.policy, self.folder, MONTH, path)
            path.write_bytes(raw + b"x")
            fallback = feeds.collect(self.policy, self.folder, MONTH, refresh=True, active_release=current)
            self.assertEqual(fallback["matches"], current["matches"])
            self.assertIn("invalid DB-IP administrator signature", fallback["datasets"]["country"]["last_result"])
        with self.assertRaises(ValueError):
            dbip.verify_signature(raw, "2026-11", signature, public.read_bytes())
        subprocess.run([openssl, "ecparam", "-name", "prime256v1", "-genkey", "-out", str(key)], check=True)
        other_key = subprocess.check_output([openssl, "pkey", "-in", str(key), "-pubout"])
        with self.assertRaises(ValueError):
            dbip.verify_signature(raw, MONTH, signature, other_key)

    def test_independent_reference_canonicalization_and_difference(self):
        reference = dbip.reference_ranges(b"1.0.0.128/25\n1.0.0.0/25\n2001:4860::/120\n")
        _, matches, _ = feeds.decode("country", gzip.compress(BASE), {"JP"})
        self.assertEqual(reference, matches["JP"])
        with self.assertRaisesRegex(ValueError, "IPv4 and IPv6"):
            dbip.reference_ranges(b"1.0.0.0/24\n")

    def test_review_emits_manifest_only_for_both_reviewed_files(self):
        archive = self.folder / dbip.archive_name(MONTH)
        reference = self.folder / "independent.cidrs"
        raw = gzip.compress(BASE, mtime=0)
        reference_contents = b"1.0.0.0/24\n2001:4860::/120\n"
        archive.write_bytes(raw)
        reference.write_bytes(reference_contents)
        output = io.TextIOWrapper(io.BytesIO())
        args = ["review", MONTH, str(archive), str(reference)]
        with patch.object(feeds, "download", return_value=metadata(BASE)), patch("sys.stdout", output), patch(
            "sys.stderr", io.StringIO()
        ):
            with patch("sys.argv", args):
                dbip.review_main()
            self.assertEqual(output.buffer.getvalue(), b"")
            args += ["--approved-sha256", hashlib.sha256(raw).hexdigest(),
                     "--reference-sha256", hashlib.sha256(reference_contents).hexdigest()]
            with patch("sys.argv", [*args[:-1], "0" * 64]):
                with self.assertRaisesRegex(ValueError, "reference SHA-256 mismatch"):
                    dbip.review_main()
            with patch("sys.argv", args):
                dbip.review_main()
            self.assertEqual(output.buffer.getvalue(), dbip.manifest(raw, MONTH))

    def test_standalone_review_entry_point(self):
        output = subprocess.check_output([sys.executable, dbip.__file__, "--help"], text=True)
        self.assertIn("--approved-sha256", output)


if __name__ == "__main__":
    unittest.main()
