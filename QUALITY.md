# Quality & Assurance (`bolt-bridge`)

Every landing in `bolt-bridge` passes the full local and CI verification gate (`python3 tools/land.py`):

1. **Memory safety & minimal dependency surface:** `#![forbid(unsafe_code)]`, pure-Rust `flate2` (`miniz_oxide`), `git-bolt` 6, `cargo-deny` policy checks (`deny.toml`), `rustfmt --check`, `clippy --all-targets -D warnings`, and `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`.
2. **End-to-end & adversarial test suite (`cargo nextest run --locked --no-fail-fast`):**
   - Bidirectional plain stock Git clients + `git-bolt` 6 clients (`bolt-links` cross-format translation & commit lookup index interoperability), and pairs of repositories from the time of `git-bolt` 5
   - Simultaneous SHA-1 vs. SHA-256 push races (single-winner CAS, zero split-brain)
   - Multi-ref atomic push staging (conflicting second ref leaves first ref untouched on peer) and half-applied push retry self-healing
   - Lightweight, annotated, nested tag-of-tag, and signed tag bridging (byte for byte as Git's own conversion, there and back) and historical `100664` tree-mode preservation in both live and bulk paths
   - Submodule gitlink fail-closed refusal in both cold bulk `sync` and live pushes
   - Unified `sync` Packfile v2 cold start (with dedup header-patching, `--ref` reachability scoping, crash-only pack staging, bounded delta repacking, and `git fsck --full --strict`) plus fast-forward protection (`--force` required to overwrite non-FF branches or modified tags) and `--prune`
   - Corrupt `bolt-b3/` digest shard BLAKE3 checksum detection (exit `3`), independent uncached O(H) `verify` ref/tag/tree divergence detection (exit `2`), complete crash-safe `init-pair` foreign-hook & divergence refusal, and `post-receive` crash resilience
3. **Clean-`$HOME` real-user smoke suite (`tools/smoke_user_env.py`):** Runs the compiled `bolt-bridge` binary (and standalone `tools/mirror_ci.py` orchestrator) in a fresh temporary `$HOME` with zero mocks.
4. **Planted-fault self-tests (`tools/controls.py`):** Plants targeted semantic faults across CAS enforcement, atomic multi-ref staging, `bolt-b3/` digest shard checksums, conflicting digests, signature relocation, `bolt-links` translation, submodule refusal, parity divergence (including non-commit tag tampering), Packfile deduplication, fast-forward protection, foreign-hook refusal, `git-bolt 5` index rebuild, and `VerifiedCommit` format checking, requiring every fault to fail its witness test at runtime.
5. **Causal RED→GREEN CI (`cargo-causal`):** Runs on Linux PR CI alongside macOS and Windows test suites.
6. **Independent 3-family audits:**
   - Unhandcuffed 3-family Simplicity, Consistency & Elegance Audits (`anthropic/claude-fable-5.2`, `google/gemini-4-neon`, `openai/gpt-6.3-astra`), unifying `migrate`+`sync` into one idempotent `sync`, making `init-pair` complete and crash-safe, removing `--lock`, collapsing `bolt-rev`+`bolt-obj-b3` into one `bolt-b3` store (`BBRV` v3), replacing per-object subprocesses & `BatchMktree` with pure-Rust loose objects, fixing `PackWriter::finish` durability and hoisting `Verifier` in `verify` to O(H).
   - Wayback-preregistered 3-family Security & Correctness Audits (`audits/`).
