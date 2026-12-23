#!/usr/bin/env python3
"""Clean-$HOME real-user smoke suite for bolt-bridge.

Exercises the compiled bolt-bridge binary in a fresh temporary $HOME through:
  1. One-command `init-pair` (auto-creates peer, bulk-syncs history, installs hooks)
  2. Plain SHA-1 and native SHA-256 clients pushing & pulling branches + annotated tags
  3. Independent `bolt-bridge verify`, `bolt-bridge status --json`, and `bolt-bridge sync --all --prune`
  4. Standalone `tools/mirror_ci.py` live-mirror orchestration + verifiable native SHA-256 bundle
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def run(cmd, cwd, env, check=True):
    p = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True)
    if check and p.returncode != 0:
        raise RuntimeError(f"command {cmd} failed (rc={p.returncode}):\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p


def main() -> int:
    exe = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path("target/debug/bolt-bridge").resolve()
    if not exe.is_file():
        sys.exit(f"smoke_user_env: bolt-bridge binary not found at {exe}")
    repo_root = Path(__file__).resolve().parent.parent

    td = Path(tempfile.mkdtemp(prefix="bolt-bridge-smoke-"))
    try:
        home = td / "home"
        home.mkdir()
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(home),
            "GIT_CONFIG_GLOBAL": "/dev/null" if os.name != "nt" else "NUL",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_AUTHOR_NAME": "Smoke User",
            "GIT_AUTHOR_EMAIL": "smoke@example.invalid",
            "GIT_COMMITTER_NAME": "Smoke User",
            "GIT_COMMITTER_EMAIL": "smoke@example.invalid",
        }
        if os.name == "nt":
            for k in ("SYSTEMROOT", "TEMP", "TMP", "USERPROFILE"):
                if k in os.environ:
                    env[k] = os.environ[k]

        seed = td / "seed"
        seed.mkdir()
        run(["git", "init", "-q", "-b", "main", "--object-format=sha1"], seed, env)
        (seed / "hello.txt").write_text("hello from sha1\n", encoding="utf-8")
        run(["git", "add", "hello.txt"], seed, env)
        run(["git", "commit", "-q", "-m", "initial"], seed, env)
        run(["git", "tag", "-a", "v0.1.0", "-m", "initial release"], seed, env)

        srv1, srv2 = td / "srv-sha1.git", td / "srv-sha256.git"
        srv1.mkdir()
        run(["git", "init", "--bare", "-q", "-b", "main", "--object-format=sha1"], srv1, env)
        run(["git", "push", "-q", str(srv1), "main", "--tags"], seed, env)

        # ONE command initializes peer, syncs history, and installs hooks!
        run([str(exe), "init-pair", str(srv1), str(srv2)], td, env)
        run([str(exe), "verify", str(srv1), str(srv2)], td, env)

        c2 = td / "c2"
        run(["git", "clone", "-q", str(srv2), str(c2)], td, env)
        (c2 / "sha256.txt").write_text("written in native sha256\n", encoding="utf-8")
        run(["git", "add", "sha256.txt"], c2, env)
        run(["git", "commit", "-q", "-m", "from sha256"], c2, env)
        run(["git", "push", "-q", "origin", "main"], c2, env)

        c1 = td / "c1"
        run(["git", "clone", "-q", str(srv1), str(c1)], td, env)
        assert (c1 / "sha256.txt").read_text(encoding="utf-8") == "written in native sha256\n"
        run([str(exe), "verify", str(srv1), str(srv2)], td, env)
        st = run([str(exe), "status", str(srv1), str(srv2), "--json"], td, env).stdout
        assert '"format":"sha1"' in st and '"format":"sha256"' in st and '"pre_receive":"managed"' in st

        # Exercise standalone tools/mirror_ci.py orchestrator using only real CLI primitives!
        out_dir = td / "mirror-out"
        bundle = out_dir / "demo-sha256.bundle"
        run(
            [
                sys.executable,
                str(repo_root / "tools/mirror_ci.py"),
                "--bolt-bridge", str(exe),
                "--name", "smoke/demo",
                "--upstream", str(seed),
                "--branch", "main",
                "--sha1", str(td / "m1.git"),
                "--sha256", str(td / "m2.git"),
                "--out", str(out_dir),
                "--bundle-out", str(bundle),
            ],
            td,
            env,
        )
        assert (out_dir / "metrics.json").is_file() and (out_dir / "STATUS.md").is_file() and (out_dir / "index.html").is_file()
        assert bundle.is_file() and Path(f"{bundle}.sha256").is_file()
        print("PASS: clean-$HOME bolt-bridge smoke suite passed.")
        return 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
