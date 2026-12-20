# `bolt-bridge` — Start Migrating from Git SHA-1 to Native SHA-256 Today (Without Waiting for Everyone)

[![CI](https://github.com/servil-software-factory/bolt-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/servil-software-factory/bolt-bridge/actions/workflows/ci.yml)

**`bolt-bridge`** is a fast, linearizable, server-side **bidirectional SHA-1 ↔ SHA-256 Git bridge and migration tool** verified by canonical 256-bit BLAKE3 ([`git-bolt 5.0`](https://github.com/servil-software-factory/git-bolt)).

---

## Why Git's SHA-1 → SHA-256 Migration Has Been Stuck — and How `bolt-bridge` Breaks the Deadlock

Git has supported native SHA-256 repositories (`git init --object-format=sha256`) for years. Almost nobody has switched because stock Git forces an **all-or-nothing flag day**:

- A native SHA-256 Git clone cannot `git fetch` from or `git push` to a SHA-1 server.
- Major hosting platforms (including GitHub, which currently advertises `object-format=sha1`), legacy CI runners, downstream packagers, and contributors still speak SHA-1.
- So every team waits for *everyone else* to move first — and nobody moves.

**`bolt-bridge` eliminates the flag day.** It runs a SHA-1 bare repository and a native SHA-256 bare repository side-by-side as one logical repository:

- **Zero client software required:** Stock SHA-1 Git users keep running ordinary `git clone`, `git fetch`, and `git push`. Early-adopter SHA-256 users clone the native SHA-256 endpoint and push/pull natively. Neither side needs to install `bolt-bridge` or `git-bolt`.
- **Incremental, reversible adoption:** Start with a read-only shadow SHA-256 mirror today (zero disruption to existing users). Let opt-in developers and CI move to SHA-256 next. Flip SHA-256 to primary when you are ready, keeping the SHA-1 endpoint alive for stragglers until the last one migrates.
- **No split-brain:** Both servers share one exclusive lock and validate compare-and-swap (CAS) preconditions across all refs in a push before applying every peer ref update inside **one atomic `git update-ref --stdin` transaction**. If a SHA-1 user and a SHA-256 user push to `main` at the exact same millisecond, exactly one wins and the loser gets a normal non-fast-forward rejection.
- **Cryptographically verified on every single commit:** Every bridged tree and commit is checked to produce the **exact same canonical 256-bit BLAKE3 ID** (`git-bolt 5.0` H3, 52-character lowercase Crockford Base32) on both sides before any ref advances.
- **Shared cross-format commit lookup (`refs/bolt/index` v2):** Both endpoints maintain `git-bolt 5.0`'s hidden commit lookup index, so `git bolt index lookup <b3-id>` and `git bolt index fetch` resolve the exact same commit across both the SHA-1 and SHA-256 repositories using one hash.

```text
  Plain SHA-1 Git client                         Native SHA-256 Git client
  (or git-bolt 5.0 client)                       (or git-bolt 5.0 client)
            │                                               │
            │ git push / git fetch                          │ git push / git fetch
            ▼                                               ▼
  ┌─────────────────────────┐                    ┌─────────────────────────┐
  │    repo-sha1.git        │  pre-receive hook  │    repo-sha256.git      │
  │  (object-format=sha1)   │◄══════════════════►│ (object-format=sha256)  │
  │   + refs/bolt/index v2  │  bolt-bridge CAS   │   + refs/bolt/index v2  │
  └─────────────────────────┘  + BLAKE3 H3 check └─────────────────────────┘
```

---

## Live Continuously Updated High-Traffic Bridged Test Repositories

**[Live Fleet Dashboard → `servil-software-factory.github.io/bolt-bridge`](https://servil-software-factory.github.io/bolt-bridge/)**

We run [`tools/mirror_ci.py`](tools/mirror_ci.py) (driving standard `bolt-bridge migrate`, `sync`, and `verify`) continuously on GitHub Actions to bridge real, high-traffic open-source repositories from upstream SHA-1 into native SHA-256 — verifying 100% canonical BLAKE3 parity, `git-bolt 5.0` commit lookup index fetch, and a live simultaneous SHA-1 vs. SHA-256 push + CAS race canary on every run:

| Upstream Project | Live Mirror Repository | Live Dashboard | Scale |
|---|---|---|---|
| **`curl/curl`** (`master`) | [`servil-software-factory/bridge-live-curl`](https://github.com/servil-software-factory/bridge-live-curl) | [Live status](https://servil-software-factory.github.io/bridge-live-curl/) | ~41k commits, ~303k objects |
| **`neovim/neovim`** (`master`) | [`servil-software-factory/bridge-live-neovim`](https://github.com/servil-software-factory/bridge-live-neovim) | [Live status](https://servil-software-factory.github.io/bridge-live-neovim/) | ~39k commits, ~335k objects |
| **`python/cpython`** (`main`) | [`servil-software-factory/bridge-live-cpython`](https://github.com/servil-software-factory/bridge-live-cpython) | [Live status](https://servil-software-factory.github.io/bridge-live-cpython/) | ~135k commits, ~981k objects |
| **`golang/go`** (`master`) | [`servil-software-factory/bridge-live-go`](https://github.com/servil-software-factory/bridge-live-go) | [Live status](https://servil-software-factory.github.io/bridge-live-go/) | ~66k commits, Go compiler & stdlib |
| **`FFmpeg/FFmpeg`** (`master`) | [`servil-software-factory/bridge-live-ffmpeg`](https://github.com/servil-software-factory/bridge-live-ffmpeg) | [Live status](https://servil-software-factory.github.io/bridge-live-ffmpeg/) | ~118k commits, C/ASM multimedia |
| **`torvalds/linux`** (`master`) | [`servil-software-factory/linux-bolt-bridge-exp`](https://github.com/servil-software-factory/linux-bolt-bridge-exp) | Full 1.51M-commit `refs/bolt/index` | ~1.51M commits, ~12.05M objects |

---

## Benchmarks

![bolt-bridge bare-metal benchmarks](docs/benchmarks.svg)

Measured on bare-metal AMD Ryzen Threadripper PRO 7975WX (32 cores / 64 threads, Linux, Git 2.56.1) — full methodology and raw data in [`BENCHMARKS.md`](BENCHMARKS.md):

| Real Repository | Commits | Objects | Initial `migrate` | Independent `verify` | Live 1-Commit Push (SHA-1 → SHA-256) | Live 1-Commit Push (SHA-256 → SHA-1) |
|---|---:|---:|---:|---:|---:|---:|
| **`curl/curl`** | 40,909 | 302,622 | **36.4 s** | 2.8 s | **56.2 ms** | **58.0 ms** |
| **`neovim/neovim`** | 39,113 | 334,636 | **76.8 s** | 4.7 s | **58.2 ms** | **58.8 ms** |
| **`python/cpython`** | 134,897 | 980,624 | **182.8 s** | 16.5 s | **69.7 ms** | **69.8 ms** |
| **`torvalds/linux`** | 1,510,927 | 12,049,236 | Full Packfile v2 | — | **51.3 ms** (`pre-receive` p50) | **51.3 ms** (`pre-receive` p50) |

---

## 60-Second Quickstart

Requires **Git 2.45+** (Git 2.54+ recommended if clients also use `git-bolt`) and Rust **1.94+**.

```sh
# 1. Build bolt-bridge
cargo build --locked --release

# 2. Initialize & wire a paired SHA-1 + SHA-256 bare server pair
#    (lockfile defaults deterministically to /srv/git/app-sha1.git/bolt-bridge.lock)
bolt-bridge init-pair /srv/git/app-sha1.git /srv/git/app-sha256.git

# 3. Migrate all existing branches and tags from SHA-1 into native SHA-256
#    (unified multi-core Packfile v2 engine; scales cleanly from small repos to monorepos)
bolt-bridge migrate /srv/git/app-sha1.git /srv/git/app-sha256.git --all

# 4. Independently verify 100% canonical 256-bit BLAKE3 parity across every ref
bolt-bridge verify /srv/git/app-sha1.git /srv/git/app-sha256.git
```

Now both endpoints are live:
- Existing SHA-1 users keep pushing to `/srv/git/app-sha1.git` — every commit and tag appears atomically on `/srv/git/app-sha256.git` in ~60 ms.
- Native SHA-256 users clone `/srv/git/app-sha256.git` and push natively — every commit and tag appears atomically on `/srv/git/app-sha1.git` in ~60 ms.

See [`MIGRATION-GUIDE.md`](MIGRATION-GUIDE.md) for the complete phased team migration playbook (including local SHA-256 development over SHA-1 forges, submodules, and rollback).

---

## Honest Boundaries & Known Limitations

- **Foreign commit & tag signatures (`gpgsig`, `gpgsig-sha256`, PGP/SSH tag signatures):** Git signs raw commit/tag payloads containing native SHA-1 or SHA-256 tree and parent OIDs. A SHA-1 signature cannot verify over SHA-256 OIDs (or vice versa), so `bolt-bridge` strips foreign signatures on the opposite side while preserving `mergetag`, `encoding`, `Bolt-Tree`/`Bolt-Commit` BLAKE3 anchor trailers, and translated `bolt-links blake3-v3` headers. End-to-end cryptographic identity across formats is preserved by canonical 256-bit BLAKE3 H3 digests (and `git-bolt` anchor tags).
- **Submodule gitlinks (`160000`):** A 20-byte SHA-1 submodule OID is invalid in a native SHA-256 Git tree and has no format-independent canonical BLAKE3 identity without a separate submodule mapping protocol. `bolt-bridge` fails closed with exit code `1`, naming the exact submodule path and commit OID, so canonical 256-bit BLAKE3 verification is never weakened or bypassed.
- **Same-host peering:** `hook pre-receive` requires both bare repositories to be reachable on the same host (or shared POSIX filesystem with advisory file locking) via the shared lockfile (default `<sha1-repo>/bolt-bridge.lock`). For mirroring an external SHA-1 forge (like GitHub) into native SHA-256, use `bolt-bridge sync` (or [`tools/mirror_ci.py`](tools/mirror_ci.py)).

---

## Documentation & Assurance

- [`MIGRATION-GUIDE.md`](MIGRATION-GUIDE.md) — Phased SHA-1 → SHA-256 migration playbook for real engineering teams
- [`SPEC.md`](SPEC.md) — Normative object translation, atomic CAS, reverse store (`BBRV`), and `refs/bolt/index` v2 specification
- [`BENCHMARKS.md`](BENCHMARKS.md) — Bare-metal benchmark methodology and raw measurements across `curl`, `neovim`, `cpython`, and `linux`
- [`QUALITY.md`](QUALITY.md) — Testing, planted-fault controls, clean-`$HOME` smoke suite, and pre-registered audit records
- [`SECURITY.md`](SECURITY.md) — Threat model, fail-closed invariants, and vulnerability reporting

Licensed under either [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
