"""Commit staged changes with the matching GeoFilter version increment."""

import argparse
import difflib
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import NamedTemporaryFile

SOURCE = "tools/geoip-web.py"
VERSION = re.compile(rb'^VERSION = "(v([0-9]+)\.([0-9]+)\.([0-9]+))"\r?$', re.MULTILINE)


def git(*args, check=True, data=None):
    return subprocess.run(["git", *args], input=data, stdout=subprocess.PIPE, check=check)


def find_version(source):
    matches = list(VERSION.finditer(source))
    if len(matches) != 1:
        raise ValueError(f"Expected one GeoFilter version in {SOURCE}")
    return matches[0]


def bump(change):
    if git("rev-parse", "--quiet", "--verify", "HEAD", check=False).returncode:
        return

    difference = git("diff", "--cached", "--quiet", "HEAD", "--", check=False).returncode
    if difference not in {0, 1}:
        raise ValueError("Could not inspect the staged changes")
    if difference == 0:
        return

    previous = find_version(git("show", f"HEAD:{SOURCE}").stdout)
    staged = git("show", f":{SOURCE}").stdout
    staged_version = find_version(staged)
    path = Path(SOURCE)
    working = path.read_bytes()
    working_version = find_version(working)
    major, minor, patch = map(int, previous.groups()[1:])
    if change == "feat":
        minor += 1
        patch = 0
    else:
        patch += 1
    next_version = f"v{major}.{minor}.{patch}".encode("ascii")
    if staged_version[1] == working_version[1] == next_version:
        return
    if staged_version[1] != previous[1] or working_version[1] != previous[1]:
        raise ValueError("Resolve the manual version edit before committing")

    updated = staged[:staged_version.start(1)] + next_version + staged[staged_version.end(1):]
    patch_file = b"".join(difflib.diff_bytes(
        difflib.unified_diff, staged.splitlines(keepends=True), updated.splitlines(keepends=True),
        f"a/{SOURCE}".encode(), f"b/{SOURCE}".encode(),
    ))
    with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
    try:
        temporary.write_bytes(working[:working_version.start(1)] + next_version + working[working_version.end(1):])
        temporary.chmod(path.stat().st_mode)
        if path.read_bytes() != working:
            raise ValueError(f"{SOURCE} changed during the version update")
        git("apply", "--cached", data=patch_file)
        try:
            os.replace(temporary, path)
        except OSError:
            git("apply", "--cached", "--reverse", data=patch_file)
            raise
    finally:
        temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("message", help="commit message beginning with fix: or feat:")
    args = parser.parse_args()
    change = re.match(r"^(fix|feat)(?:\([^)]+\))?:", args.message)
    if change is None:
        parser.error("the commit message must start with fix: or feat:")
    try:
        os.chdir(Path(__file__).resolve().parents[1])
        bump(change[1])
        sys.exit(subprocess.call(["git", "commit", "-m", args.message]))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"GeoFilter version update failed: {error}")
