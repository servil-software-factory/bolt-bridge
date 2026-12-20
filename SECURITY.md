# Security Policy (`bolt-bridge`)

## Threat Model & Fail-Closed Boundaries

`bolt-bridge` runs on Git servers handling untrusted client pushes across paired SHA-1 and native SHA-256 bare repositories:

- **Zero `unsafe` Rust:** `#![forbid(unsafe_code)]` enforced at crate root and workspace lint level.
- **Scrubbed Git environment & quarantine isolation:** Subprocess calls strip `GIT_DIR`, `GIT_WORK_TREE`, `GIT_CONFIG_*`, and pass `GIT_CONFIG_GLOBAL=/dev/null` and `GIT_CONFIG_NOSYSTEM=1`. `GIT_QUARANTINE_PATH` / `GIT_OBJECT_DIRECTORY` are retained strictly when reading incoming objects inside `pre-receive`, never when writing to the peer repository.
- **Cryptographic parity before ref mutation:** Every newly pushed commit and tree is checked for exact canonical 256-bit BLAKE3 H3 parity across SHA-1 and SHA-256 before any peer ref updates; any disagreement aborts with exit code `2`.
- **Linearizable multi-ref atomicity:** Exclusive advisory locking (`--lock`) + upfront CAS validation + single atomic `git update-ref --stdin --no-deref -z` transaction eliminate split-brain under concurrent or multi-ref pushes.
- **Integrity-protected local state:** Local reverse shards (`bolt-rev/`, `bolt-obj-b3/`) carry versioned headers (`BBRV\x01`), reject symlinks, verify trailing keyed 256-bit BLAKE3 checksums on every read (exit `3` on tampering), refuse conflicting OID→BLAKE3 mappings (exit `2`), and write atomically via temp file + rename.
- **Foreign signatures:** Foreign `gpgsig` / `gpgsig-sha256` headers and tag signatures are stripped on the opposite side rather than emitting unverifiable or misleading signatures. Format-independent integrity is provided by canonical 256-bit BLAKE3 commitments (`git-bolt 5.0`).
- **Submodules:** `160000` gitlinks always fail closed (exit `1`) so canonical 256-bit BLAKE3 parity verification has zero exemptions.

## Reporting Vulnerabilities

Please report security issues privately via GitHub Security Advisories on [`servil-software-factory/bolt-bridge`](https://github.com/servil-software-factory/bolt-bridge/security/advisories/new).
