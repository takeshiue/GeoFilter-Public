"""Check the versioned commit and compatibility with existing configuration."""

import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path("tools/geoip-web.py")
COMMIT = Path("tools/commit-with-version.py")


class VersioningTest(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "GeoFilter uses Linux fcntl")
    def test_short_version(self):
        command = [sys.executable, str(ROOT / SOURCE)]
        version = subprocess.check_output([*command, "--version"], text=True)
        self.assertRegex(version, r"^GeoFilter v\d+\.\d+\.\d+\n\Z")
        for args in (["-v"], ["update", "-v"]):
            with self.subTest(args=args):
                self.assertEqual(subprocess.check_output([*command, *args], text=True), version)

    def test_versioned_commits_keep_unstaged_changes(self):
        with tempfile.TemporaryDirectory() as name:
            repo = Path(name)
            path = repo / SOURCE
            path.parent.mkdir()
            for file in (SOURCE, COMMIT):
                shutil.copyfile(ROOT / file, repo / file)
            initial = re.sub(
                r'^VERSION = "v[0-9]+\.[0-9]+\.[0-9]+"$', 'VERSION = "v0.0.0"',
                path.read_text(encoding="utf-8"), flags=re.MULTILINE,
            )
            path.write_text(initial, encoding="utf-8")

            def git(*args):
                result = subprocess.run(
                    ["git", *args], cwd=repo, capture_output=True, text=True, encoding="utf-8",
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                return result.stdout

            def commit(message):
                result = subprocess.run(
                    [sys.executable, str(COMMIT), message], cwd=repo, capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)

            git("init", "-q")
            git("config", "user.name", "GeoFilter test")
            git("config", "user.email", "test@example.invalid")
            git("config", "commit.gpgsign", "false")
            git("config", "core.hooksPath", ".test-hooks")
            notes = repo / "notes.txt"
            notes.write_text("Initial\n", encoding="utf-8")
            git("add", ".")
            commit("feat: initial commit")
            self.assertIn('VERSION = "v0.0.0"', git("show", f"HEAD:{SOURCE.as_posix()}"))

            path.write_text(initial.replace('VERSION = "v0.0.0"', 'VERSION = "v0.9.9"'), encoding="utf-8")
            git("add", SOURCE.as_posix())
            git("commit", "-m", "test: seed a rollover")
            with path.open("a", encoding="utf-8") as stream:
                stream.write("\n# Keep this unstaged\n")

            for message, expected in (("fix(core): fix", "v0.9.10"), ("feat: feature", "v0.10.0")):
                notes.write_text(message + "\n", encoding="utf-8")
                git("add", "notes.txt")
                commit(message)
                committed = git("show", f"HEAD:{SOURCE.as_posix()}")
                self.assertIn(f'VERSION = "{expected}"', committed)
                self.assertNotIn("Keep this unstaged", committed)
                self.assertIn("Keep this unstaged", git("diff", "--", SOURCE.as_posix()))
                self.assertEqual(git("diff", "--cached", "--", SOURCE.as_posix()), "")

    @unittest.skipUnless(os.name == "posix", "GeoFilter uses Linux fcntl")
    def test_configuration_version(self):
        read_policy = runpy.run_path(str(ROOT / SOURCE))["read_policy"]
        example = ROOT / "tools/geoip-web.example.json"
        configured = json.loads(example.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "config.json"
            legacy = {key: configured[key] for key in ("ports", "exceptions")}
            path.write_text(json.dumps(legacy), encoding="utf-8")
            self.assertEqual(read_policy(path), read_policy(example))
            for version in (0, 2, True, None, "1"):
                with self.subTest(version=version):
                    path.write_text(json.dumps({**legacy, "config_version": version}), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "unsupported config_version"):
                        read_policy(path)


if __name__ == "__main__":
    unittest.main()
