# Changelog

All notable changes to `bolt-bridge` are documented here.

## [0.3.0] — Unreleased

First standalone production crate release of `bolt-bridge`, built on `git-bolt` 6, whose digests are the same for both forms of a commit, also if it merges a signed tag.

### Added
- **Linearizable bidirectional SHA-1 ↔ SHA-256 Git bridge (`init-pair`, `sync`, `hook pre-receive`, `hook post-receive`):**
  - Complete crash-safe `init-pair`: validates foreign hooks before mutating either repo, creates the missing bare peer preserving the existing repo's default branch, synchronizes existing history before arming hooks, and refuses diverging non-empty pairs instead of silently clobbering.
  - Exclusive cross-repo OS advisory locking (`<sha1-repo>/bolt-bridge.lock`, zero split-brain `--lock` override) + upfront refname/CAS validation + **single atomic `git update-ref --stdin --no-deref -z` transaction** committing all peer application refs **and** peer `refs/bolt/index` together (with content-addressed `bolt-b3/` shards written first and half-applied push retries self-healing cleanly).
  - Pure-Rust crash-only loose object writer replacing per-object `git hash-object` and `BatchMktree` subprocesses, preserving exact historical tree modes (including `100664`) identically in live and bulk paths.
  - **Byte-for-byte Git `extensions.compatObjectFormat` parity** (thanks to [`@erenyegit`](https://github.com/erenyegit), [#10](https://github.com/servil-software-factory/bolt-bridge/issues/10)): preserves `gpgsig`/`gpgsig-sha256` on signed commits, relocates/restores foreign trailing signatures in `gpgsig`/`gpgsig-sha256` on annotated tags, and converts embedded `mergetag` headers identically — matching Git 2.56+ `compatObjectFormat` OIDs byte-for-byte in both directions (`SHA-1 <-> SHA-256`), passing `git log --show-signature` without `malformed mergetag`, and importing cleanly into `compatObjectFormat=sha1` without `error: bogus tag object`.
  - Supports lightweight tags, annotated tags, nested tag-of-tag chains (up to depth 16), branch/tag deletions (`sync --all --prune`), safe-by-default fast-forward checks (`--force` required to overwrite non-FF branches or modified tags), and cross-format translation of `git-bolt` stamps (`bolt-links b31` and legacy `blake3-v3`).
  - Fails closed on `160000` submodule gitlinks with clear diagnostics (zero canonical parity exemptions).
- **Unified idempotent `sync` (automatic Packfile v2 cold bulk + incremental delta) & independent O(H) verifier (`verify`, `status`):**
  - Auto-creates a missing destination bare repository in the opposite format, dispatches cold peers through the wave-parallel rayon Packfile v2 engine (crash-only pack staging with fsync + `index-pack --strict`, automatic header-count patching on deduplicated commits, bounded delta repacking, and independent destination tip verification) and warm peers through the incremental delta engine (zero full-history `rev-list` walk).
  - Independent strictly uncached O(H) `verify` (with lock-protected ref snapshot and hoisted `git-bolt` `Verifier`) checks every branch and tag (`commit`, `tree`, `blob`, and nested `tag` metadata + peeled targets).
  - Unified, keyed-BLAKE3-checksummed local digest shards (`BBRV` v3 under `bolt-b3/`) with zero-alloc typed `DigestCache`, symlink refusal, monotonic union, and typed exit codes (`0/1/2/3/4`).
  - Honest `status` reporting managed/foreign/missing hooks, valid v3 `refs/bolt/index`, and verified `bolt-b3/` counts.
- **Continuous live mirror orchestrator (`tools/mirror_ci.py`):**
  - Composed cleanly from the real user CLI (`sync`, `verify`, `git bundle create`), generating verifiable native SHA-256 `.bundle` + `.sha256` sidecars, `STATUS.md`, `metrics.json`, and GitHub Pages `index.html`.
- **Assurance & documentation:**
  - `#![forbid(unsafe_code)]`, `cargo-deny`, end-to-end integration tests, clean-`$HOME` real-user smoke suite, planted-fault self-tests (`tools/controls.py`), Linux/macOS/Windows CI + `cargo-causal`, `MIGRATION-GUIDE.md`, `SPEC.md`, `BENCHMARKS.md`, `QUALITY.md`, `SECURITY.md`, and 3-family Simplicity + Security/Correctness Audits.
