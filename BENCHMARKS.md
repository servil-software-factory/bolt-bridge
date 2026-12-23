# `bolt-bridge` Bare-Metal Benchmarks

![bolt-bridge bare-metal benchmarks](docs/benchmarks.svg)

All measurements below were collected on bare-metal **`AMD Ryzen Threadripper PRO 7975WX`** (32 physical cores / 64 threads, Linux, Git 2.56.1) with `bolt-bridge 0.3.0` (`--release`, depending on published `git-bolt 5.0.0+b3-w3rqc9...`) on **2026-12-20 UTC** (with the `torvalds/linux` 223-push live replay measured on the same host on **2026-12-19 UTC**).

## 1. Real High-Traffic Open-Source Repositories

| Repository | Branch | Tip (SHA-1) | Tip (SHA-256) | Commits | Objects | `migrate` | Throughput | `verify` | 1-Commit Push (SHA-1 → SHA-256, median) | 1-Commit Push (SHA-256 → SHA-1, median) |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| **`curl/curl`** | `master` | `ee4a5fa3c07f` | `7d11ed7e30f9` | 40,909 | 302,622 | **36.43 s** | 1,123 c/s | 2.79 s | **56.2 ms** | **58.0 ms** |
| **`neovim/neovim`** | `master` | `bd1947bf2da9` | `e16d1c0e4416` | 39,113 | 334,636 | **76.75 s** | 510 c/s | 4.66 s | **58.2 ms** | **58.8 ms** |
| **`python/cpython`** | `main` | `f9c9b79e0aac` | `102e0b982506` | 134,897 | 980,624 | **182.75 s** | 738 c/s | 16.47 s | **69.7 ms** | **69.8 ms** |
| **`torvalds/linux`** | `master` | `8d2a61e23bd9` | `3818f38ad2e4` | 1,510,927 | 12,049,236 | Full Packfile v2 | — | — | **51.3 ms** (`pre-receive` p50) | **51.3 ms** (`pre-receive` p50) |

### Individual Alternating Live Push Latencies (5 SHA-1→SHA-256 + 5 SHA-256→SHA-1 per repo)
- **`curl/curl`:**
  - SHA-1 → SHA-256 (ms): `[61.0, 56.0, 57.0, 56.2, 55.8]` (median **`56.2 ms`**)
  - SHA-256 → SHA-1 (ms): `[58.5, 57.8, 59.3, 56.6, 58.0]` (median **`58.0 ms`**)
- **`neovim/neovim`:**
  - SHA-1 → SHA-256 (ms): `[59.4, 58.2, 58.1, 57.2, 59.1]` (median **`58.2 ms`**)
  - SHA-256 → SHA-1 (ms): `[62.3, 58.7, 59.2, 58.8, 58.8]` (median **`58.8 ms`**)
- **`python/cpython`:**
  - SHA-1 → SHA-256 (ms): `[77.9, 66.6, 69.7, 70.6, 68.4]` (median **`69.7 ms`**)
  - SHA-256 → SHA-1 (ms): `[71.9, 69.6, 69.8, 69.8, 69.9]` (median **`69.8 ms`**)
- **`torvalds/linux` (223 real Linus pushes, 3,597 commits, 405 merges, 282 `mergetag`s across 4 client personas):**
  - 1-commit push `pre-receive` bridge latency: **`p50 = 51.3 ms`**, **`p95 = 59.2 ms`**
  - Multi-commit pull `pre-receive` bridge latency: **`p50 = 207.3 ms`** (`202.9 ms` SHA-1→SHA-256, `187.5 ms` SHA-256→SHA-1)
  - Simultaneous SHA-1 vs. SHA-256 push races: **`5/5` single-winner CAS** (`0` split-brain)
  - Working-tree parity: independent plain SHA-1 and native SHA-256 clones checked out **byte-for-byte identical 97,293-file trees**.

## 2. Why Live Pushes Stay Under 70 ms Even on Million-Commit Monorepos

Live `pre-receive` pushes do **zero** full-history walks and **zero** full-tree hashes:
1. **O(1) parent resolution:** Single-shard binary search in unified `bolt-b3/<xx>` + single-shard lookup in peer `refs/bolt/index`.
2. **O(delta) tree translation & BLAKE3 hashing:** Multi-parent tree delta porting reuses every unchanged subtree & blob directly from parent `(src_tree, dst_tree)` pairs, writes new objects directly in pure Rust (zero per-object subprocesses), and caches subtree BLAKE3 digests in `bolt-b3/<xx>` — so modifying 1 file in a 97,000-file Linux tree only hashes the ~5 changed path nodes.
3. **Dirty-shard index publishing:** Only the `<00..ff>` shards touched by the newly pushed commits are rewritten.
