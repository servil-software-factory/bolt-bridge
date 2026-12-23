# Changelog

All notable changes to `bolt-bridge` are documented here.

## [0.3.0] — Unreleased

First standalone production crate release of `bolt-bridge`, built on `git-bolt` (canonical H3 256-bit BLAKE3 in strict 52-char lowercase Crockford Base32 with canonical `mergetag` parity + `GBIX` v2 commit lookup index).

### Added
- **Linearizable bidirectional SHA-1 ↔ SHA-256 Git bridge (`init-pair`, `hook pre-receive`, `hook post-receive`, `sync`):**
  - Exclusive cross-repo OS advisory locking (default deterministic lockfile `<sha1-repo>/bolt-bridge.lock`, overridable via `--lock`) + upfront CAS checks + **single atomic `git update-ref --stdin --no-deref -z` transaction** committing all peer application refs **and** peer `refs/bolt/index` together (with content-addressed reverse shards written first so post-commit crashes can never wedge the pair).
  - Direct `bolt-rev` CAS matching eliminates `post-receive` index lag races.
  - **Byte-for-byte Git `extensions.compatObjectFormat` parity** (thanks to [`@erenyegit`](https://github.com/erenyegit), [#10](https://github.com/servil-software-factory/bolt-bridge/issues/10)): preserves `gpgsig`/`gpgsig-sha256` on signed commits, relocates/restores foreign trailing signatures in `gpgsig`/`gpgsig-sha256` on annotated tags, and converts embedded `mergetag` headers identically — matching Git 2.56 `compatObjectFormat` OIDs byte-for-byte in both directions (`SHA-1 <-> SHA-256`), passing `git log --show-signature` without `malformed mergetag`, and importing cleanly into `compatObjectFormat=sha1` without `error: bogus tag object`.
  - Supports lightweight tags, annotated tags, nested tag-of-tag chains (up to depth 16), branch/tag deletions (`sync --all --prune`), and `git-bolt` `bolt-links blake3-v3` cross-format translation.
  - `init-pair` refuses to overwrite existing foreign Git hooks unless `--force` is passed.
  - Fails closed on `160000` submodule gitlinks with clear diagnostics (zero canonical parity exemptions).
- **Unified multi-core Packfile v2 migration (`migrate`) & independent uncached verifier (`verify`, `status`):**
  - Wave-parallel rayon Packfile v2 engine strictly reachability-scoped to `--all` or explicit `--ref` specs, crash-only pack staging (`index-pack --strict` inside sibling staging directory + atomic rename), automatic header-count patching on deduplicated commits, on-demand nested `mergetag` tag translation, and non-tautological re-parsed destination tree + commit H3 parity verification (`VerifiedCommit`).
  - Independent uncached `verify` checks every branch and tag (`commit`, `tree`, `blob`, and nested `tag` metadata + peeled targets).
  - Pure-binary, keyed-BLAKE3-checksummed local reverse shards (`BBRV` v1 under `bolt-rev/` and `bolt-obj-b3/`) with symlink refusal, per-session shard caching, crash-only shard rebuilds, and typed exit codes (`0/1/2/3/4`).
- **Continuous live mirror orchestrator (`tools/mirror_ci.py`):**
  - Composed cleanly from the real user CLI (`migrate`, `sync`, `verify`, `git bundle create`), generating verifiable native SHA-256 `.bundle` + `.sha256` sidecars, live bidirectional push + CAS conflict canary metrics, `STATUS.md`, `metrics.json`, and GitHub Pages `index.html`.
- **Assurance & documentation:**
  - `#![forbid(unsafe_code)]`, `cargo-deny`, end-to-end integration tests, clean-`$HOME` real-user smoke suite, planted-fault self-tests (`tools/controls.py`), Linux/macOS/Windows CI + `cargo-causal`, `MIGRATION-GUIDE.md`, `SPEC.md`, `BENCHMARKS.md`, `QUALITY.md`, `SECURITY.md`, and 3-family Simplicity + Security/Correctness Audits.
