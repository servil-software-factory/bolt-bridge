# `bolt-bridge` Bare-Metal Benchmarks

![bolt-bridge bare-metal benchmarks](docs/benchmarks.svg)

All measurements in Section 1 were collected on **2026-12-23 UTC** on a quiet, dedicated bare-metal timing host (**AMD Ryzen 7 9700X**, 8 physical cores / 16 threads, Linux 7.0.0-43-generic, Git **2.98.0**, under exclusive `bench-turn` lock) running **`bolt-bridge 0.3.0`** (`--release`, commit `60b1c0cacd5b22508598f96ca10db0cae12e613f`, `b3:wg9ahjbc37sdgvndbs0ha6a6ejbsq1mrm49xxp6mc209n8cajd0h`, depending on published **`git-bolt 6.1.0`**).

## 1. Real High-Traffic Open-Source Repositories (Ryzen 7 9700X, Git 2.98.0)

| Repository | Branch | Tip (SHA-1) | Commits | Objects | Cold `sync` (incl. delta repack) | Throughput | SHA-256 Pack (1 pack, 0 loose) | `verify` | Warm No-Op `sync` | 1-Commit Push (SHA-1 → SHA-256, median) | 1-Commit Push (SHA-256 → SHA-1, median) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`curl/curl`** | `master` | `650a37714772` | 40,957 | 302,713 | **52.85 s** | 775 c/s | 126.8 MB (from 145.9 MB) | **2.42 s** | 14.7 ms | **32.2 ms** | **30.9 ms** |
| **`neovim/neovim`** | `master` | `177799fc012d` | 39,138 | 334,654 | **116.86 s** | 335 c/s | 147.0 MB (from 338.7 MB) | **6.55 s** | 14.1 ms | **31.9 ms** | **31.2 ms** |
| **`python/cpython`** | `main` | `f6117ef9ec63` | 134,952 | 980,832 | **282.38 s** | 478 c/s | 752.0 MB (from 710.9 MB) | **18.01 s** | 61.9 ms | **89.1 ms** | **90.3 ms** |

*Note:* Cold `sync` timings include Packfile v2 streaming, `git index-pack --strict`, independent read-back canonical BLAKE3 (`b31`) verification of the newly published packfile, `bolt-b3/` + `refs/bolt/index` v3 publishing, and full post-commit delta repack (`git repack -A -d -f`).

### Individual Alternating Live Push Latencies (5 SHA-1→SHA-256 + 5 SHA-256→SHA-1 after 1 warm-up round)
- **`curl/curl`:**
  - SHA-1 → SHA-256 (ms): `[34.81, 32.79, 31.31, 31.79, 32.16]` (median **`32.16 ms`**)
  - SHA-256 → SHA-1 (ms): `[31.12, 30.80, 30.90, 30.39, 30.99]` (median **`30.90 ms`**)
- **`neovim/neovim`:**
  - SHA-1 → SHA-256 (ms): `[33.03, 31.88, 31.71, 32.05, 31.49]` (median **`31.88 ms`**)
  - SHA-256 → SHA-1 (ms): `[31.49, 31.47, 30.89, 30.98, 31.17]` (median **`31.17 ms`**)
- **`python/cpython`:**
  - SHA-1 → SHA-256 (ms): `[91.52, 90.90, 89.13, 87.02, 87.20]` (median **`89.13 ms`**)
  - SHA-256 → SHA-1 (ms): `[94.06, 90.27, 91.51, 89.06, 89.66]` (median **`90.27 ms`**)

### Additional Scale Dogfooding (`torvalds/linux`, `BLAKE3`)
- **`torvalds/linux` (97,630-file current tree + 443 historical 2005 commits with `100664` modes, 2026-12-23 on Threadripper PRO 7975WX):** `100664` historical modes preserved byte-for-byte; live 1-file pushes bridged cleanly in `136 ms` (SHA-1→SHA-256) and `83 ms` (SHA-256→SHA-1), with both SHA-1 and native SHA-256 97k-file checkouts passing `git bolt verify checkout HEAD`. (An earlier 2026-12-19 replay of 223 real Linus pushes / 3,597 commits / 282 `mergetag`s on full 1.51M-commit `torvalds/linux` measured `p50 = 51.3 ms` `pre-receive` latency with `5/5` single-winner concurrent CAS races.)
- **`BLAKE3` (262 refs, 3,247 commits, 2026-12-23 on Threadripper PRO 7975WX):** cold `sync` (including delta repack) in `8.46 s` (15 MB SHA-256 pack), independent `verify` across all 262 refs in `1.40 s`, warm no-op `sync` in `41 ms`.

## 2. Why Live Pushes Stay Fast Even on Huge Monorepos

Live `pre-receive` pushes do **zero** full-history walks and **zero** full-tree hashes:
1. **O(1) parent resolution:** Single-shard binary search in unified `bolt-b3/<xx>` (`BBRV` v4 with object kind tags) + single-shard lookup in peer `refs/bolt/index` v3.
2. **O(delta) tree translation & BLAKE3 hashing:** Multi-parent tree delta porting reuses every unchanged subtree & blob directly from parent `(src_tree, dst_tree)` pairs, writes new loose objects directly in pure Rust (zero per-object `git hash-object` / `git mktree` subprocesses), and caches subtree BLAKE3 digests in `bolt-b3/<xx>` — so modifying 1 file in a 97,000-file Linux tree only hashes the ~5 changed path nodes.
3. **Dirty-shard index publishing:** Only the `<00..ff>` shards touched by the newly pushed commits are rewritten, and `post-receive` updates `refs/bolt/index` in one batched `git rev-list --stdin` call without scanning unrelated blob refs.
