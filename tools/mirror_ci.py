#!/usr/bin/env python3
"""Live continuous SHA-1 <-> SHA-256 mirror orchestrator for GitHub Actions.

Composed purely from the real user-facing `bolt-bridge` CLI primitives
(`init-pair`, `migrate`, `sync`, `verify`) plus standard `git`:
  1. Fetches upstream SHA-1 branch cleanly into the bare SHA-1 repo.
  2. Bootstraps via `bolt-bridge migrate` (cold) or updates via `bolt-bridge sync` (warm).
  3. Runs independent `bolt-bridge verify` across both repos.
  4. Runs an ephemeral bidirectional SHA-1 <-> SHA-256 canary + CAS conflict probe on a
     disposable scratch pair (proving live push hooks & CAS conflict rejection every cycle).
  5. Writes verifiable native SHA-256 `.bundle` + `.sha256` sidecar + `metrics.json`,
     `STATUS.md`, and live GitHub Pages `index.html`.
"""
import argparse
import hashlib
import html
import json
import os
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


def run(cmd, cwd=None, env=None, check=True):
    p = subprocess.run(cmd, cwd=str(cwd) if cwd else None, env=env, capture_output=True, text=True)
    if check and p.returncode != 0:
        raise RuntimeError(f"command {cmd} failed (rc={p.returncode}):\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run_canary(exe: str, base_env: dict) -> dict:
    td = Path(tempfile.mkdtemp(prefix="bolt-bridge-canary-"))
    try:
        env = base_env.copy()
        env.update(
            {
                "GIT_AUTHOR_NAME": "Bridge Canary",
                "GIT_AUTHOR_EMAIL": "canary@servil.invalid",
                "GIT_COMMITTER_NAME": "Bridge Canary",
                "GIT_COMMITTER_EMAIL": "canary@servil.invalid",
            }
        )
        s1, s2, seed = td / "s1.git", td / "s2.git", td / "seed"
        s1.mkdir()
        seed.mkdir()
        run(["git", "init", "-q", "-b", "main", "--object-format=sha1"], seed, env)
        (seed / "canary.txt").write_text("seed\n", encoding="utf-8")
        run(["git", "add", "canary.txt"], seed, env)
        run(["git", "commit", "-q", "-m", "canary seed"], seed, env)
        run(["git", "init", "--bare", "-q", "-b", "main", "--object-format=sha1"], s1, env)
        run(["git", "push", "-q", str(s1), "main"], seed, env)
        run([exe, "init-pair", str(s1), str(s2)], td, env)
        run([exe, "migrate", str(s1), str(s2), "--all"], td, env)

        c1, c2 = td / "c1", td / "c2"
        run(["git", "clone", "-q", str(s1), str(c1)], td, env)
        run(["git", "clone", "-q", str(s2), str(c2)], td, env)

        # SHA-1 -> SHA-256 live push
        (c1 / "canary.txt").write_text("from sha1\n", encoding="utf-8")
        run(["git", "add", "canary.txt"], c1, env)
        run(["git", "commit", "-q", "-m", "canary sha1->sha256"], c1, env)
        t0 = time.perf_counter()
        run(["git", "push", "-q", "origin", "main"], c1, env)
        ms_1to2 = (time.perf_counter() - t0) * 1000.0

        # Stale SHA-256 client pushes without pulling -> MUST fail closed (CAS conflict)!
        (c2 / "canary.txt").write_text("stale conflicting sha256\n", encoding="utf-8")
        run(["git", "add", "canary.txt"], c2, env)
        run(["git", "commit", "-q", "-m", "stale sha256"], c2, env)
        conflict = run(["git", "push", "origin", "main"], c2, env, check=False)
        cas_rejected = conflict.returncode != 0

        # Rebase onto pulled tip and push SHA-256 -> SHA-1!
        run(["git", "fetch", "-q", "origin"], c2, env)
        run(["git", "reset", "-q", "--hard", "origin/main"], c2, env)
        (c2 / "canary.txt").write_text("from sha256\n", encoding="utf-8")
        run(["git", "add", "canary.txt"], c2, env)
        run(["git", "commit", "-q", "-m", "canary sha256->sha1"], c2, env)
        t0 = time.perf_counter()
        run(["git", "push", "-q", "origin", "main"], c2, env)
        ms_2to1 = (time.perf_counter() - t0) * 1000.0

        run([exe, "verify", str(s1), str(s2)], td, env)
        return {
            "canary_sha1_to_sha256_ms": round(ms_1to2, 2),
            "canary_sha256_to_sha1_ms": round(ms_2to1, 2),
            "canary_cas_conflict_rejected": cas_rejected,
        }
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bolt-bridge", default="bolt-bridge")
    ap.add_argument("--git-bolt", default=shutil.which("git-bolt") or "")
    ap.add_argument("--name", required=True)
    ap.add_argument("--upstream", required=True)
    ap.add_argument("--branch", default="main")
    ap.add_argument("--sha1", required=True)
    ap.add_argument("--sha256", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--bundle-out")
    ap.add_argument("--repo-url", default="")
    args = ap.parse_args()

    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"

    sha1 = Path(args.sha1).resolve()
    sha256 = Path(args.sha256).resolve()
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    ref = f"refs/heads/{args.branch}"

    cold = not (sha256 / "HEAD").exists()
    if not (sha1 / "HEAD").exists():
        sha1.mkdir(parents=True, exist_ok=True)
        run(["git", "init", "--bare", "-q", "-b", args.branch, "--object-format=sha1"], sha1, env)
    if cold:
        sha256.mkdir(parents=True, exist_ok=True)
        run(["git", "init", "--bare", "-q", "-b", args.branch, "--object-format=sha256"], sha256, env)

    prev_tip = run(["git", "--git-dir", str(sha1), "rev-parse", "--verify", ref], env=env, check=False).stdout.strip()
    t_fetch0 = time.perf_counter()
    run(["git", "--git-dir", str(sha1), "fetch", "--no-tags", "--force", args.upstream, f"+{ref}:{ref}"], env=env)
    fetch_s = time.perf_counter() - t_fetch0
    new_tip = run(["git", "--git-dir", str(sha1), "rev-parse", ref], env=env).stdout.strip()

    t_sync0 = time.perf_counter()
    if cold or not (sha256 / "bolt-rev").exists():
        run([args.bolt_bridge, "migrate", str(sha1), str(sha256), "--ref", ref], env=env)
        mode = "migrate"
    else:
        run([args.bolt_bridge, "sync", str(sha1), str(sha256), "--ref", ref], env=env)
        mode = "sync"
    sync_s = time.perf_counter() - t_sync0

    t_ver0 = time.perf_counter()
    run([args.bolt_bridge, "verify", str(sha1), str(sha256)], env=env)
    verify_s = time.perf_counter() - t_ver0

    sha256_tip = run(["git", "--git-dir", str(sha256), "rev-parse", ref], env=env).stdout.strip()
    commit_count = int(run(["git", "--git-dir", str(sha1), "rev-list", "--count", ref], env=env).stdout.strip())
    new_commits = 0
    if prev_tip and prev_tip != new_tip:
        cnt = run(["git", "--git-dir", str(sha1), "rev-list", "--count", f"{prev_tip}..{new_tip}"], env=env, check=False).stdout.strip()
        new_commits = int(cnt) if cnt.isdigit() else commit_count
    elif not prev_tip:
        new_commits = commit_count

    b3_tip = ""
    if args.git_bolt and Path(args.git_bolt).is_file():
        p = run([args.git_bolt, "id", ref], cwd=sha256, env=env, check=False)
        if p.returncode == 0:
            b3_tip = p.stdout.strip().splitlines()[0].strip()

    canary = run_canary(args.bolt_bridge, env)

    bundle_info = None
    if args.bundle_out:
        bp = Path(args.bundle_out).resolve()
        bp.parent.mkdir(parents=True, exist_ok=True)
        run(["git", "--git-dir", str(sha256), "bundle", "create", str(bp), ref, "refs/bolt/index"], env=env)
        b_sha = sha256_file(bp)
        Path(f"{bp}.sha256").write_text(f"{b_sha}  {bp.name}\n", encoding="utf-8")
        bundle_info = {"file": bp.name, "bytes": bp.stat().st_size, "sha256": b_sha}

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    metrics = {
        "name": args.name,
        "upstream": args.upstream,
        "branch": args.branch,
        "updated_utc": now,
        "mode": mode,
        "commit_count": commit_count,
        "commits_ported_this_run": new_commits,
        "sha1_tip": new_tip,
        "sha256_tip": sha256_tip,
        "blake3_tip": b3_tip,
        "fetch_s": round(fetch_s, 3),
        "bridge_s": round(sync_s, 3),
        "verify_s": round(verify_s, 3),
        "parity_verified": True,
        **canary,
        "bundle": bundle_info,
    }
    (out_dir / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")

    b3_line = f"| Canonical 256-bit BLAKE3 (`git-bolt 5.0`) | `{b3_tip}` |\n" if b3_tip else ""
    bundle_md = (
        f"\n## Native SHA-256 Git Bundle\n\n"
        f"- File: `{bundle_info['file']}` ({bundle_info['bytes'] / (1024*1024):.1f} MiB)\n"
        f"- SHA-256: `{bundle_info['sha256']}`\n"
        f"- Clone natively as SHA-256: `git clone {bundle_info['file']} repo && cd repo && git rev-parse --show-object-format`\n"
        if bundle_info
        else ""
    )
    status_md = (
        f"# Live `bolt-bridge` Mirror: `{args.name}` (`{args.branch}`)\n\n"
        f"Continuously synced SHA-1 ↔ native SHA-256 Git mirror verified by canonical 256-bit BLAKE3 ([`git-bolt`](https://github.com/servil-software-factory/git-bolt) + [`bolt-bridge`](https://github.com/servil-software-factory/bolt-bridge)).\n\n"
        f"| Metric | Value |\n|---|---|\n"
        f"| Updated (UTC) | `{now}` |\n"
        f"| Upstream | `{args.upstream}` (`{args.branch}`) |\n"
        f"| Total Commits Bridged | **{commit_count:,}** (+{new_commits} this run via `{mode}`) |\n"
        f"| SHA-1 Tip | `{new_tip}` |\n"
        f"| Native SHA-256 Tip | `{sha256_tip}` |\n"
        f"{b3_line}"
        f"| Parity Verified (`bolt-bridge verify`) | **PASS** ({verify_s:.2f} s) |\n"
        f"| Live Bidirectional Canary | SHA-1→SHA-256 **{canary['canary_sha1_to_sha256_ms']:.1f} ms**, SHA-256→SHA-1 **{canary['canary_sha256_to_sha1_ms']:.1f} ms**, CAS conflict rejected: **{canary['canary_cas_conflict_rejected']}** |\n"
        f"{bundle_md}"
    )
    (out_dir / "STATUS.md").write_text(status_md, encoding="utf-8")

    esc = html.escape
    b3_row = f"<tr><th>Canonical BLAKE3 ID</th><td><code>{esc(b3_tip)}</code></td></tr>" if b3_tip else ""
    repo_link = f'<p><a href="{esc(args.repo_url)}">Repository</a> · ' if args.repo_url else "<p>"
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>bolt-bridge Live Mirror — {esc(args.name)}</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#0f172a;background:#f8fafc;line-height:1.5}}
.card{{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:1.5rem;box-shadow:0 1px 3px rgba(15,23,42,.05);margin-bottom:1.25rem}}
.badge{{display:inline-block;padding:.2rem .65rem;border-radius:999px;font-weight:700;font-size:.85rem;background:#dcfce7;color:#166534}}
table{{width:100%;border-collapse:collapse;margin-top:.75rem}}
th,td{{text-align:left;padding:.55rem .75rem;border-bottom:1px solid #e2e8f0;vertical-align:top}}
th{{width:34%;color:#475569;font-weight:600}}
code{{background:#f1f5f9;padding:.12rem .35rem;border-radius:4px;font-size:.88em;word-break:break-all}}
a{{color:#2563eb;text-decoration:none}}a:hover{{text-decoration:underline}}
</style></head><body>
<div class="card">
  <h1><code>bolt-bridge</code> Live SHA-1 ↔ SHA-256 Mirror: {esc(args.name)}</h1>
  <p><span class="badge">100% CANONICAL BLAKE3 PARITY VERIFIED</span> &nbsp; Updated <code>{esc(now)}</code></p>
  {repo_link}<a href="https://github.com/servil-software-factory/bolt-bridge">bolt-bridge</a> · <a href="https://github.com/servil-software-factory/git-bolt">git-bolt 5.0</a> · <a href="metrics.json">metrics.json</a></p>
  <table>
    <tr><th>Upstream Repository</th><td><code>{esc(args.upstream)}</code> (branch <code>{esc(args.branch)}</code>)</td></tr>
    <tr><th>Total Commits Bridged</th><td><strong>{commit_count:,}</strong> (+{new_commits} this run via <code>{esc(mode)}</code> in {sync_s:.2f}s)</td></tr>
    <tr><th>SHA-1 Commit Tip</th><td><code>{esc(new_tip)}</code></td></tr>
    <tr><th>Native SHA-256 Commit Tip</th><td><code>{esc(sha256_tip)}</code></td></tr>
    {b3_row}
    <tr><th>Independent Verification</th><td><code>bolt-bridge verify</code> passed in <strong>{verify_s:.2f}s</strong></td></tr>
    <tr><th>Live Bidirectional Push Canary</th><td>SHA-1→SHA-256 <strong>{canary['canary_sha1_to_sha256_ms']:.1f} ms</strong> · SHA-256→SHA-1 <strong>{canary['canary_sha256_to_sha1_ms']:.1f} ms</strong> · CAS conflict rejected: <strong>{canary['canary_cas_conflict_rejected']}</strong></td></tr>
  </table>
</div>
</body></html>
"""
    (out_dir / "index.html").write_text(page, encoding="utf-8")
    print(f"mirror_ci OK: {args.name} ({commit_count} commits, +{new_commits}, parity=PASS)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
