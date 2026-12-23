# Changelog

All notable changes to `bolt-bridge` are documented here.

## [0.3.1] — 2026-12-23

Security and correctness patch release fixing two cross-format equivalence defects reported by [`@erenyegit`](https://github.com/erenyegit) in [GHSA-ccwj-4p23-3cx5](https://github.com/servil-software-factory/bolt-bridge/security/advisories/GHSA-ccwj-4p23-3cx5).

### Fixed
- **Exact `compatObjectFormat` object-twin checks in `sync`, `pre-receive`, and `resolve_peer_commit`:**
  - Replaced canonical-`b31`-only skip/CAS/retry comparisons with a unified, iterative, Θ(V + E), quarantine-safe `objects_match_compat` check covering commits, trees, blobs, and annotated tags (memoizing both verified matches and failing chains, checking live Git object existence on cache hits, and matching `MAX_TAG_DEPTH = 16` parity with `verify`).
  - Commits or annotated tags signed, re-signed, stripped, or rebased onto a re-signed ancestor after initial sync are no longer silently skipped by `sync` (including `--force`), and `resolve_peer_commit` never substitutes an unsigned peer commit sharing the same `b31` digest.
  - Upgraded checksummed local `bolt-b3/` shards to `BBRV` v5 storing `(oid, kind, digest, peer_oid)` (covering `Commit`, `Tree`, `Blob`, and `Tag`) with inductive `roundtrip_exact` propagation, while keeping backward-compatible checksummed reads of `BBRV` v4 shards and upgrading touched shards transparently to v5 on write.
- **Exact pairwise `compatObjectFormat` verification for annotated tags (`verify` and bulk `sync` Phase 6):**
  - Removed first-armor-marker truncation (`strip_canonical_tag_signature` / `canonical_tag_metadata_bytes`) and replaced it with pairwise exact `tags_match_compat` verification (`rewrite_tag_bytes` in either direction plus recursive target verification), catching tag message tampering after quoted armor markers (with or without `gpgsig`) as well as unsynced or stripped tag signatures.

## [0.3.0] — 2026-12-23

First standalone production crate release of `bolt-bridge`, built on `git-bolt` 6.1.0 (`b31`), whose canonical 256-bit BLAKE3 commit digests match identically across SHA-1 and native SHA-256 repositories — including commits merging signed tags.

### Added
- **Linearizable bidirectional SHA-1 ↔ SHA-256 Git bridge (`init-pair`, `sync`, `hook pre-receive`, `hook post-receive`):**
  - Complete crash-safe `init-pair`: validates foreign hooks (`pre-receive`, `post-receive`, `update`, `proc-receive`, `reference-transaction`) and `core.hooksPath` before mutating either repo, creates the missing bare peer preserving the existing repo's default branch, arms hooks under lock with automatic rollback on sync failure, synchronizes all non-reserved `refs/*`, and refuses diverging non-empty pairs instead of silently clobbering.
  - Exclusive cross-repo OS advisory locking (`<sha1-repo>/bolt-bridge.lock`, zero split-brain `--lock` override), upfront `receive.denyDeleteCurrent` / `receive.denyDeletes` / `receive.denyNonFastForwards` policy enforcement across both repos, crash-only `<sha1-repo>/bolt-bridge.pending` retry journal closing the concurrent opposite-side push split-brain window, two-pass CAS validation before any peer object writes, and **single atomic `git update-ref --stdin --no-deref -z` transaction** committing all peer application refs **and** peer `refs/bolt/index` together.
  - Pure-Rust crash-only loose object writer replacing per-object `git hash-object` and `BatchMktree` subprocesses, preserving exact historical tree modes (including `100664`) identically in live and bulk paths.
  - **Byte-for-byte Git `extensions.compatObjectFormat` parity** (thanks to [`@erenyegit`](https://github.com/erenyegit), [#10](https://github.com/servil-software-factory/bolt-bridge/issues/10)): preserves `gpgsig`/`gpgsig-sha256` on signed commits, relocates/restores foreign trailing signatures in `gpgsig`/`gpgsig-sha256` on annotated tags, and converts embedded `mergetag` headers identically — matching Git 2.56+ `compatObjectFormat` OIDs byte-for-byte in both directions (`SHA-1 <-> SHA-256`), passing `git log --show-signature` without `malformed mergetag`, and importing cleanly into `compatObjectFormat=sha1` without `error: bogus tag object`.
  - Supports lightweight tags, annotated tags, nested tag-of-tag chains (up to depth 16), branch/tag deletions (`sync --all --prune`), safe-by-default fast-forward checks (`--force` required to overwrite non-FF branches or modified tags), and cross-format translation of `git-bolt` stamps (`bolt-links b31` and legacy `blake3-v3`).
  - Fails closed on `160000` submodule gitlinks with clear diagnostics (zero canonical parity exemptions).
- **Unified idempotent `sync` (automatic Packfile v2 cold bulk + incremental delta) & independent O(H) verifier (`verify`, `status`):**
  - Auto-creates a missing destination bare repository in the opposite format, dispatches cold peers through the wave-parallel rayon Packfile v2 engine (crash-only pack staging with fsync + `index-pack --strict`, automatic header-count patching on deduplicated commits, bounded delta repacking, and independent destination tip verification) and warm peers through the incremental delta engine (zero full-history `rev-list` walk).
  - Independent strictly uncached O(H) `verify` (with lock-protected ref snapshot and hoisted `git-bolt` `Verifier`) checks every branch and tag (`commit`, `tree`, `blob`, and nested `tag` metadata + peeled targets).
  - Unified, keyed-BLAKE3-checksummed local digest shards (`BBRV` v4 with per-row `ObjKind` under `bolt-b3/`) with zero-alloc typed `DigestCache`, symlink refusal, monotonic union, and typed exit codes (`0/1/2/3/4`).
  - Honest `status` reporting managed/foreign/missing hooks, valid v3 `refs/bolt/index`, and verified `bolt-b3/` counts.
- **Continuous live mirror orchestrator (`tools/mirror_ci.py`):**
  - Composed cleanly from the real user CLI (`sync`, `verify`, `git bundle create`), generating verifiable native SHA-256 `.bundle` + `.sha256` sidecars, `STATUS.md`, `metrics.json`, and GitHub Pages `index.html`.
- **Assurance & documentation:**
  - `#![forbid(unsafe_code)]`, `cargo-deny`, end-to-end integration tests, clean-`$HOME` real-user smoke suite, planted-fault self-tests (`tools/controls.py`), Linux/macOS/Windows CI + `cargo-causal`, `MIGRATION-GUIDE.md`, `SPEC.md`, `BENCHMARKS.md`, `QUALITY.md`, `SECURITY.md`, and 3-family Simplicity + Security/Correctness Audits.
