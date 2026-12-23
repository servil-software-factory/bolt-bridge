# Security Policy (`bolt-bridge`)

## Threat Model & Fail-Closed Boundaries

`bolt-bridge` runs on Git servers handling untrusted client pushes across paired SHA-1 and native SHA-256 bare repositories:

- **Zero `unsafe` Rust:** `#![forbid(unsafe_code)]` enforced at crate root and workspace lint level.
- **Scrubbed Git environment & quarantine isolation:** Subprocess calls strip all `GIT_*` environment variables and pass `GIT_CONFIG_GLOBAL=/dev/null` and `GIT_CONFIG_NOSYSTEM=1`. `GIT_QUARANTINE_PATH` / `GIT_OBJECT_DIRECTORY` / `GIT_ALTERNATE_OBJECT_DIRECTORIES` are retained strictly when reading incoming objects inside `pre-receive`, never when writing to the peer repository.
- **Cryptographic parity before ref mutation:** Every newly pushed commit and tree is checked for the same BLAKE3 digest across SHA-1 and SHA-256 before any peer ref updates; any disagreement aborts with exit code `2`.
- **Linearizable multi-ref atomicity:** Exclusive advisory locking (`<sha1-repo>/bolt-bridge.lock`) + upfront refname/CAS validation + single atomic `git update-ref --stdin --no-deref -z` transaction eliminate split-brain under concurrent or multi-ref pushes. If the local Git process aborts after `pre-receive` commits the peer, retrying the identical push (or running `sync`) heals the pair back into parity.
- **Integrity-protected local state:** Unified local digest shards (`bolt-b3/`) carry versioned headers (`BBRV\x05`, with backward-compatible checksummed `BBRV\x04` reads) with per-row `ObjKind` and verified `peer_oid` fields, reject symlinks, verify trailing 256-bit BLAKE3 integrity checksums on every read (exit `3` on tampering), refuse conflicting kind/digest/peer mappings (exit `2`), and write atomically via fsynced temp file + rename + parent directory fsync.
- **Foreign signatures:** `gpgsig` / `gpgsig-sha256` headers and tag signatures are kept as Git's own conversion keeps them. On the opposite side they cannot be verified, since they cover other IDs. Format-independent integrity is provided by the BLAKE3 digests of `git-bolt` 6.
- **Submodules:** `160000` gitlinks always fail closed (exit `1`) so canonical 256-bit BLAKE3 parity verification has zero exemptions.

## Reporting Vulnerabilities

Please report security issues privately via GitHub Security Advisories on [`servil-software-factory/bolt-bridge`](https://github.com/servil-software-factory/bolt-bridge/security/advisories/new).
