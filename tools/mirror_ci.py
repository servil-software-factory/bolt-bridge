#!/usr/bin/env python3
"""Live continuous SHA-1 <-> SHA-256 mirror orchestrator for GitHub Actions.

Composed purely from the real user-facing `bolt-bridge` CLI primitives
(`sync`, `verify`) plus standard `git`:
  1. Fetches upstream SHA-1 branch cleanly into the bare SHA-1 repo.
  2. Runs unified `bolt-bridge sync <sha1> <sha256> --ref <ref> --force`
     (auto-creating the bare SHA-256 repo, using Packfile v2 + bounded delta
     repacking on cold start, and incremental delta sync thereafter).
  3. Runs independent `bolt-bridge verify` across both repos.
  4. Writes verifiable native SHA-256 `.bundle` + `.sha256` sidecar + `metrics.json`,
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
from urllib.parse import urlsplit, urlunsplit


def scrub_git_env(base: dict) -> dict:
    env = dict(base)
    for k in list(env):
        if k.startswith("GIT_"):
            del env[k]
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_GLOBAL"] = "NUL" if os.name == "nt" else "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return env


def resolve_executable(val: str) -> str:
    found = shutil.which(val)
    if found:
        return str(Path(found).resolve())
    p = Path(val)
    if p.is_file():
        return str(p.resolve())
    raise FileNotFoundError(f"executable not found: {val}")


def sanitize_url(url: str) -> str:
    if "://" not in url:
        return url
    parts = urlsplit(url)
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    netloc = f"{host}:{port}" if port else host
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def run(cmd, cwd=None, env=None, check=True, redact=()):
    p = subprocess.run(cmd, cwd=str(cwd) if cwd else None, env=env, capture_output=True, encoding="utf-8", errors="replace")
    if check and p.returncode != 0:
        cmd_s = repr(cmd)
        out_s = p.stdout
        err_s = p.stderr
        for secret, repl in redact:
            if secret:
                cmd_s = cmd_s.replace(secret, repl)
                out_s = out_s.replace(secret, repl)
                err_s = err_s.replace(secret, repl)
        raise RuntimeError(f"command {cmd_s} failed (rc={p.returncode}):\nSTDOUT:\n{out_s}\nSTDERR:\n{err_s}")
    return p


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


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

    env = scrub_git_env(os.environ)
    bolt_bridge_bin = resolve_executable(args.bolt_bridge)
    git_bolt_bin = resolve_executable(args.git_bolt) if args.git_bolt else ""
    if args.repo_url and not args.repo_url.startswith(("https://", "http://")):
        raise ValueError(f"--repo-url must use http:// or https://, got {args.repo_url!r}")
    if any(ch.isspace() for ch in args.branch) or ":" in args.branch or "*" in args.branch or args.branch.startswith("-"):
        raise ValueError(f"invalid --branch {args.branch!r}")
    if run(["git", "check-ref-format", "--branch", args.branch], env=env, check=False).returncode != 0:
        raise ValueError(f"invalid --branch {args.branch!r}")
    pub_upstream = sanitize_url(args.upstream)

    sha1 = Path(args.sha1).resolve()
    sha256 = Path(args.sha256).resolve()
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    ref = f"refs/heads/{args.branch}"

    if not (sha1 / "HEAD").exists():
        sha1.mkdir(parents=True, exist_ok=True)
        run(["git", "init", "--bare", "-q", "-b", args.branch, "--object-format=sha1"], sha1, env)

    prev_probe = run(["git", "--git-dir", str(sha1), "rev-parse", "--verify", "--quiet", ref], env=env, check=False)
    prev_tip = prev_probe.stdout.strip() if prev_probe.returncode == 0 else None
    t_fetch0 = time.perf_counter()
    run(
        ["git", "--git-dir", str(sha1), "fetch", "--no-tags", "--force", "--", args.upstream, f"+{ref}:{ref}"],
        env=env,
        redact=((args.upstream, pub_upstream),),
    )
    fetch_s = time.perf_counter() - t_fetch0
    new_tip = run(["git", "--git-dir", str(sha1), "rev-parse", ref], env=env).stdout.strip()

    t_sync0 = time.perf_counter()
    run([bolt_bridge_bin, "sync", str(sha1), str(sha256), "--ref", ref, "--force"], env=env)
    sync_s = time.perf_counter() - t_sync0

    t_ver0 = time.perf_counter()
    run([bolt_bridge_bin, "verify", str(sha1), str(sha256)], env=env)
    verify_s = time.perf_counter() - t_ver0

    sha256_tip = run(["git", "--git-dir", str(sha256), "rev-parse", ref], env=env).stdout.strip()
    commit_count = int(run(["git", "--git-dir", str(sha1), "rev-list", "--count", ref], env=env).stdout.strip())
    new_commits = None
    if prev_tip is None:
        new_commits = commit_count
    elif prev_tip == new_tip:
        new_commits = 0
    else:
        cnt_p = run(["git", "--git-dir", str(sha1), "rev-list", "--count", f"{prev_tip}..{new_tip}"], env=env, check=False)
        if cnt_p.returncode == 0 and cnt_p.stdout.strip().isdigit():
            new_commits = int(cnt_p.stdout.strip())

    b3_tip = ""
    index_fetch_ok = False
    if git_bolt_bin:
        p = run([git_bolt_bin, "id", ref], cwd=sha256, env=env, check=True)
        lines = p.stdout.strip().splitlines()
        if not lines or not lines[0].strip():
            raise RuntimeError("git-bolt id produced empty output")
        b3_tip = lines[0].strip()
        idx_td = Path(tempfile.mkdtemp(prefix="bolt-index-check-"))
        try:
            run(["git", "init", "-q", "-b", "check", "--object-format=sha256"], idx_td, env)
            got = run([git_bolt_bin, "index", "fetch", str(sha256), b3_tip], idx_td, env).stdout.strip()
            if got != sha256_tip:
                raise RuntimeError(f"git-bolt index fetch mismatch: got {got}, expected {sha256_tip}")
            index_fetch_ok = True
        finally:
            shutil.rmtree(idx_td, ignore_errors=True)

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
        "upstream": pub_upstream,
        "branch": args.branch,
        "updated_utc": now,
        "commit_count": commit_count,
        "commits_ported_this_run": new_commits,
        "sha1_tip": new_tip,
        "sha256_tip": sha256_tip,
        "blake3_tip": b3_tip,
        "fetch_s": round(fetch_s, 3),
        "bridge_s": round(sync_s, 3),
        "verify_s": round(verify_s, 3),
        "parity_verified": True,
        "index_fetch_verified": index_fetch_ok,
        "bundle": bundle_info,
    }
    (out_dir / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")

    delta_str = f"+{new_commits}" if new_commits is not None else "n/a"
    b3_line = f"| Canonical 256-bit BLAKE3 (`git-bolt` 6) | `{b3_tip}` |\n" if b3_tip else ""
    bundle_md = (
        f"\n## Native SHA-256 Git Bundle\n\n"
        f"- File: `{bundle_info['file']}` ({bundle_info['bytes'] / (1024*1024):.1f} MiB)\n"
        f"- SHA-256: `{bundle_info['sha256']}`\n"
        f"- Clone natively as SHA-256: `git clone --branch {args.branch} {bundle_info['file']} repo && cd repo && git rev-parse --show-object-format`\n"
        if bundle_info
        else ""
    )
    status_md = (
        f"# Live `bolt-bridge` Mirror: `{args.name}` (`{args.branch}`)\n\n"
        f"Continuously synced SHA-1 <-> native SHA-256 Git mirror verified by canonical 256-bit BLAKE3 ([`git-bolt`](https://github.com/servil-software-factory/git-bolt) + [`bolt-bridge`](https://github.com/servil-software-factory/bolt-bridge)).\n\n"
        f"| Metric | Value |\n|---|---|\n"
        f"| Updated (UTC) | `{now}` |\n"
        f"| Upstream | `{pub_upstream}` (`{args.branch}`) |\n"
        f"| Total Commits Bridged | **{commit_count:,}** ({delta_str} this run in {sync_s:.2f} s) |\n"
        f"| SHA-1 Tip | `{new_tip}` |\n"
        f"| Native SHA-256 Tip | `{sha256_tip}` |\n"
        f"{b3_line}"
        f"| Parity Verified (`bolt-bridge verify`) | **PASS** ({verify_s:.2f} s) |\n"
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
  <h1><code>bolt-bridge</code> Live SHA-1 <-> SHA-256 Mirror: {esc(args.name)}</h1>
  <p><span class="badge">100% CANONICAL BLAKE3 PARITY VERIFIED</span> &nbsp; Updated <code>{esc(now)}</code></p>
  {repo_link}<a href="https://github.com/servil-software-factory/bolt-bridge">bolt-bridge</a> · <a href="https://github.com/servil-software-factory/git-bolt">git-bolt</a> · <a href="metrics.json">metrics.json</a></p>
  <table>
    <tr><th>Upstream Repository</th><td><code>{esc(pub_upstream)}</code> (branch <code>{esc(args.branch)}</code>)</td></tr>
    <tr><th>Total Commits Bridged</th><td><strong>{commit_count:,}</strong> ({esc(delta_str)} this run in {sync_s:.2f}s)</td></tr>
    <tr><th>SHA-1 Commit Tip</th><td><code>{esc(new_tip)}</code></td></tr>
    <tr><th>Native SHA-256 Commit Tip</th><td><code>{esc(sha256_tip)}</code></td></tr>
    {b3_row}
    <tr><th>Independent Verification</th><td><code>bolt-bridge verify</code> passed in <strong>{verify_s:.2f}s</strong></td></tr>
  </table>
</div>
</body></html>
"""
    (out_dir / "index.html").write_text(page, encoding="utf-8")
    print(f"mirror_ci OK: {args.name} ({commit_count} commits, {delta_str}, parity=PASS)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
