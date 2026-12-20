#!/usr/bin/env python3
"""Full local landing gate for bolt-bridge."""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def step(label, cmd):
    print(f"=== {label} ===", flush=True)
    p = subprocess.run(cmd, cwd=ROOT)
    if p.returncode != 0:
        sys.exit(f"FAIL: {label} exited with {p.returncode}")


def main() -> int:
    skip_controls = "--no-controls" in sys.argv[1:]
    step("cargo fetch", ["cargo", "fetch", "--locked"])
    step("rustfmt check", ["cargo", "fmt", "--check"])
    step("clippy (-D warnings)", ["cargo", "clippy", "--locked", "--all-targets", "--", "-D", "warnings"])
    env_doc = os.environ.copy()
    env_doc["RUSTDOCFLAGS"] = "-D warnings"
    print("=== rustdoc (-D warnings) ===", flush=True)
    if subprocess.run(["cargo", "doc", "--locked", "--no-deps"], cwd=ROOT, env=env_doc).returncode != 0:
        sys.exit("FAIL: rustdoc")
    step("cargo nextest", ["cargo", "nextest", "run", "--locked", "--no-fail-fast"])
    step("doctests", ["cargo", "test", "--locked", "--doc"])
    step("build debug binary", ["cargo", "build", "--locked"])
    exe = os.path.join(ROOT, "target", "debug", "bolt-bridge.exe" if os.name == "nt" else "bolt-bridge")
    step("clean-$HOME real-user smoke suite", [sys.executable, "tools/smoke_user_env.py", exe])
    if not skip_controls:
        step("planted-fault controls", [sys.executable, "tools/controls.py"])
    print("ALL GATES PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
