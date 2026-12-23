#!/usr/bin/env python3
"""BLAKE3-bound version stamp & check for bolt-bridge (`X.Y.Z+b3-<52-crockford-of-HEAD^>`)."""
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

sys.dont_write_bytecode = True
CROCKFORD_52 = r"[0-9a-hjkmnp-tv-z]{51}[1h]"
RELEASE = re.compile(rf"([0-9]+\.[0-9]+\.[0-9]+)(?:\+(b3-{CROCKFORD_52}|dev))?")


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout.strip()


def bolt_b3_id(rev: str) -> str:
    exe = os.environ.get("GIT_BOLT_BIN") or "git-bolt"
    p = subprocess.run([exe, "id", rev], check=True, capture_output=True, text=True)
    out = p.stdout.strip().splitlines()[-1].strip().removeprefix("b3:")
    if not re.fullmatch(CROCKFORD_52, out):
        sys.exit(f"unexpected output of git-bolt id (version 6 or later is needed) for {rev!r}: {out!r}")
    return out


def edit(path: str, pattern: str, replacement: str) -> None:
    with open(path, newline="") as f:
        text, n = re.subn(pattern, replacement, f.read(), count=1, flags=re.M)
    if n != 1:
        sys.exit(f"{path}: no line matches {pattern}")
    with open(path, "w", newline="") as f:
        f.write(text)


def check_copies(full: str) -> None:
    manifest = tomllib.loads(Path("Cargo.toml").read_text())
    if manifest["package"]["version"] != full:
        sys.exit(f"Cargo.toml: expected {full}, found {manifest['package']['version']!r}")
    lock = tomllib.loads(Path("Cargo.lock").read_text())
    vers = [p["version"] for p in lock["package"] if p["name"] == "bolt-bridge"]
    if vers != [full]:
        sys.exit(f"Cargo.lock: expected [{full}], found {vers}")


def main() -> int:
    os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    manifest = tomllib.loads(Path("Cargo.toml").read_text())
    m = RELEASE.fullmatch(manifest["package"]["version"])
    if not m:
        sys.exit(f"invalid version {manifest['package']['version']!r}")
    release, named = m.group(1), m.group(2)

    if sys.argv[1:] == ["--check"]:
        full = f"{release}+{named}" if named else release
        check_copies(full)
        if named and named.startswith("b3-"):
            want = "b3-" + bolt_b3_id("HEAD^")
            if named != want:
                sys.exit(f"Cargo.toml version {full} names {named}, but HEAD^ has {want}")
        return 0

    if sys.argv[1:] == ["--dev"]:
        if git("status", "--porcelain"):
            sys.exit("working tree must be clean")
        full = f"{release}+dev"
        edit("Cargo.toml", r'^version = ".*"$', f'version = "{full}"')
        edit("Cargo.lock", r'^(name = "bolt-bridge"\nversion = ")[^"]*', rf"\g<1>{full}")
        check_copies(full)
        git("commit", "-q", "--no-verify", "-m", f"Version {full}: the code after {release}", "--", "Cargo.toml", "Cargo.lock")
        print(full)
        return 0

    if len(sys.argv) != 2 or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", sys.argv[1]):
        sys.exit("usage: python3 tools/gen-ver.py X.Y.Z | --dev | --check")
    if git("status", "--porcelain"):
        sys.exit("working tree must be clean")
    ver = sys.argv[1]
    full = f"{ver}+b3-{bolt_b3_id('HEAD')}"
    edit("Cargo.toml", r'^version = ".*"$', f'version = "{full}"')
    edit("Cargo.lock", r'^(name = "bolt-bridge"\nversion = ")[^"]*', rf"\g<1>{full}")
    check_copies(full)
    git("commit", "-q", "--no-verify", "-m", f"Version {full}", "--", "Cargo.toml", "Cargo.lock")
    stamp = git("rev-parse", "HEAD")
    print(f"version={full}")
    print(f"commit={stamp}")
    print(f"tag=v{ver}+b3-{bolt_b3_id(stamp)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
