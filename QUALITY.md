# Quality & Assurance (`bolt-bridge`)

Every landing in `bolt-bridge` passes the full local and CI verification gate (`python3 tools/land.py`):

1. **Memory safety & minimal dependency surface:** `#![forbid(unsafe_code)]`, pure-Rust `flate2` (`miniz_oxide`), `git-bolt` 6, `cargo-deny` policy checks (`deny.toml`), `rustfmt --check`, `clippy --all-targets -D warnings`, and `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`.
2. **End-to-end & adversarial test suite (`cargo nextest run --locked --no-fail-fast`):**
   - Bidirectional plain stock Git clients + `git-bolt` 6 clients (`bolt-links` cross-format translation & commit lookup index interoperability), and pairs of repositories from the time of `git-bolt` 5
   - Simultaneous SHA-1 vs. SHA-256 push races (single-winner CAS, zero split-brain)
   - Multi-ref atomic push staging (conflicting second ref leaves first ref untouched on peer)
   - Lightweight, annotated, nested tag-of-tag, and signed tag bridging (byte for byte as Git's own conversion, there and back)
   - Submodule gitlink fail-closed refusal in both `migrate` and live pushes
   - Unified Packfile v2 `migrate` `gpgsig`-dedup header-patching, `--ref` reachability scoping, crash-only pack staging, and `git fsck --full --strict`
   - Corrupt reverse shard BLAKE3 checksum detection (exit `3`), independent uncached `verify` ref/tag/tree divergence detection (exit `2`), `init-pair` foreign-hook refusal without `--force`, `post-receive` crash resilience, and `sync --all --prune`
3. **Clean-`$HOME` real-user smoke suite (`tools/smoke_user_env.py`):** Runs the compiled `bolt-bridge` binary (and standalone `tools/mirror_ci.py` orchestrator) in a fresh temporary `$HOME` with zero mocks.
4. **Planted-fault self-tests (`tools/controls.py`):** Plants targeted semantic faults across CAS enforcement, atomic multi-ref staging, reverse shard checksums, conflicting digests, signature stripping, `bolt-links` translation, submodule refusal, parity divergence (including non-commit tag tampering), Packfile deduplication, and foreign-hook refusal, requiring every fault to fail its witness test at runtime.
5. **Causal RED→GREEN CI (`cargo-causal`):** Runs on Linux PR CI alongside macOS and Windows test suites.
6. **Independent 3-family audits:**
   - Whole-crate un-handcuffed Simplicity, Consistency & Elegance Audit (`anthropic/claude-fable-5.2`, `google/gemini-4-neon`, `openai/gpt-6.3-astra`), consolidating the crate onto one unified `migrate` engine, `Repo`/`RepoPair`/`BridgeSession`, deterministic default lockfile, and single-tx atomic peer ref + `refs/bolt/index` publication.
   - Wayback-preregistered 3-family Security & Correctness Audit: [`audits/v0.3.0/REPORT.md`](audits/v0.3.0/REPORT.md) (pre-registered at [`PREREGISTRATION.md`](audits/v0.3.0/PREREGISTRATION.md), archived on Wayback Machine before running models; all verified CRITICAL/HIGH/MEDIUM findings remediated in PR #3 with 8 regression tests and 17 planted-fault controls).
