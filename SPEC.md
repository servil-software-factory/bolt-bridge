# `bolt-bridge` Normative Specification

## 1. Scope & Guarantees

`bolt-bridge` maintains cryptographic equivalence between one native Git SHA-1 bare repository (`object-format=sha1`) and one native Git SHA-256 bare repository (`object-format=sha256`) representing the same logical history.

Every bridged ref update MUST satisfy four invariants:
1. **Linearizable Single-Winner CAS:** Concurrent pushes arriving on either endpoint are serialized under one deterministic exclusive OS advisory lock (`<sha1-repo>/bolt-bridge.lock`). Every updated or deleted ref MUST match its expected pre-update state on the peer before any peer ref changes.
2. **Per-Repo Atomic Multi-Ref & Index Transaction (and Honest Cross-Repo Boundary):** A push touching `N >= 1` refs validates all `N` refnames, reserved namespaces, source `old_oid`s, and peer CAS preconditions before any mutation, translates all required objects (pure-Rust crash-only loose objects in live/incremental mode, crash-only Packfile v2 + `git index-pack --strict` in cold bulk mode), verifies all canonical BLAKE3 digests, persists content-addressed digest shards (`bolt-b3/`) first, builds the immutable `refs/bolt/index` commit, and commits all `N` peer ref changes **together with** `refs/bolt/index` inside **one** atomic `git update-ref --stdin --no-deref -z` transaction (`start` → ops → `prepare` → `commit`). Partial failure leaves zero peer refs modified. Because Git cannot perform one filesystem transaction across two separate repositories, if the local receiving Git process aborts *after* `pre-receive` commits the peer and *before* committing local refs, retrying the identical `git push` (or running `bolt-bridge sync`) self-heals the pair back to exact parity cleanly.
3. **BLAKE3 Invariance:** Every bridged tree and commit MUST independently have the exact same digest by the rules of [`SPEC.md` of `git-bolt` 6](https://github.com/servil-software-factory/git-bolt/blob/main/SPEC.md) (`b31`) on both sides (`VerifiedCommit`) before any ref advances. Any mismatch fails closed with exit code `2`.
4. **Zero Client Requirements:** Plain stock Git clients (SHA-1 or SHA-256) need zero client-side software or configuration.

## 2. Deterministic Object Translation Rules

- **Blobs:** Copied byte-for-byte with Git smudge/clean filters disabled (`--no-filters`).
- **Trees:** Parsed raw binary entries preserving exact raw octal mode bytes (including historical `100664` modes). Child tree and blob OIDs are replaced with their paired destination OIDs.
  - Submodule gitlink entries (`160000`) MUST fail closed with exit code `1` naming the submodule path and OID (never bypassing canonical BLAKE3 parity).
- **Commits:**
  - `tree` and `parent` headers are rewritten to their paired destination OIDs.
  - `author`, `committer`, `encoding`, `gpgsig`, `gpgsig-sha256`, unknown custom headers, and message body bytes are preserved verbatim — matching Git's official `hash-function-transition.txt` / `extensions.compatObjectFormat` conversion byte-for-byte.
  - Every `mergetag` header block is unfolded into its embedded tag bytes, converted identically to standalone annotated tags below (rewriting its `object <src-oid>` to `object <dst-oid>` and relocating/restoring embedded tag signatures), and re-folded — eliminating `malformed mergetag` under `git log --show-signature` and `error: bogus tag object` under `extensions.compatObjectFormat`, and the digest of the commit does not cover `mergetag` headers at all (`SPEC.md` §3.3 of `git-bolt` 6).
  - Legacy v1/v2 `bolt-tree`/`bolt-parent`/`bolt-gitlink` headers are stripped on the opposite side; `bolt-links b31 <src_fmt> ...` headers, and those of `git-bolt` 3 to 5 (`bolt-links blake3-v3 <src_fmt> ...`), get the name of the destination format and the mapped tree and parent OIDs. The digests in them stay as they are. A `bolt-links` header in any other form is left out.
- **Annotated Tags:**
  - `object <src-oid>` is rewritten to `object <dst-oid>`, supporting commit, tree, blob, and nested tag-of-tag targets up to `MAX_TAG_DEPTH = 16` (failing closed on deeper nesting or cycles).
  - Signatures follow Git's exact `hash-function-transition.txt` / `object-file-convert.c` conversion: a trailing signature block (`-----BEGIN PGP SIGNATURE-----`, `-----BEGIN PGP MESSAGE-----`, `-----BEGIN SIGNED MESSAGE-----`, or `-----BEGIN SSH SIGNATURE-----`) is relocated into a `gpgsig` header (when converting SHA-1 → SHA-256) or `gpgsig-sha256` header (when converting SHA-256 → SHA-1), while any signature header matching the destination format is restored back onto the tail of the tag body — preserving byte-exact round-trip parity with Git's `extensions.compatObjectFormat` while preserving the tagger, message (including text after quoted armor markers), and format-independent `Bolt-Tree:` / `Bolt-Commit:` trailers.
  - Both `sync` and `verify` compare annotated tags pairwise by exact `compatObjectFormat` equivalence (`rewrite_tag_bytes` in either direction plus recursive target parity), and `sync` / `pre-receive` compare commits, trees, blobs, and tags by exact `compatObjectFormat` object equivalence (not `b31` digest equality alone), so commits or tags signed, re-signed, or modified after initial sync are always carried across or rejected cleanly.

## 3. Storage & Interoperability Formats

### 3.1 `refs/bolt/index`
Both repositories publish and incrementally update `refs/bolt/index` in the format of `SPEC.md` §6 of `git-bolt` 6 (`GBIX` v3, `b31`), for `git bolt index lookup` and `git bolt index fetch`. Legacy `git-bolt <= 5` indexes (`GBIX` version `< 3`) are detected by shard header inspection and rebuilt cleanly on the next update; malformed non-`GBIX` shards fail closed with exit code `3`. Direct client pushes to `refs/bolt/*` or `refs/replace/*` (case-insensitive) are **rejected** by `pre-receive` and `sync`; internal `bolt-bridge` updates advance `refs/bolt/index` directly via atomic `git update-ref` transactions and cross-verify every lookup against checksummed `bolt-b3/` shards (or fresh commit verification).

### 3.2 Checksummed Local Digest Shards (`bolt-b3/<00..ff>`)
Each 256-way sharded local digest cache (`GitOid -> (ObjKind, 32-byte BLAKE3 digest, optional paired peer GitOid)`, covering commits, trees, blobs, and annotated tags, sharded by `oid[0]`) uses the `BBRV` v5 binary layout (with backward-compatible checksummed read support for `BBRV` v4 shards, upgrading touched shards transparently to v5 on write):
```text
bytes 0..4       : magic      = "BBRV"
byte  4          : version    = 5 (readers also accept checksummed v4 shards without peer_oid)
byte  5          : oid_len    = 20 (SHA-1) or 32 (SHA-256)
byte  6          : shard_byte = 0x00..=0xff (MUST match filename)
byte  7          : flags      = 0x00
bytes 8..(N-32)  : sorted, strictly ascending, unique rows of 84 bytes
                   (oid_len - 1 + 1 + 32 + peer_oid_len):
                     [ oid[1..oid_len] ]
                     [ obj_kind (1=commit, 2=tree, 3=blob, 4=tag) ]
                     [ blake3_digest (32 bytes) ]
                     [ peer_oid (32 bytes for SHA-1 repos, 20 bytes for SHA-256 repos; all-zero = unknown) ]
bytes (N-32)..N  : 32-byte BLAKE3 integrity checksum over bytes 0..(N-32), in key derivation mode
                   with the context "bolt-bridge digest shard v5" (or "v4" for legacy v4 shards)
```
Readers refuse symlinks, verify magic/version/oid_len/shard_byte/flags, valid `obj_kind`, stride divisibility, strictly ascending OIDs, and the trailing 32-byte BLAKE3 integrity checksum before trusting any record (failing closed with exit code `3`). Writers perform monotonic union (upgrading unknown `peer_oid` to a verified `peer_oid`), detect conflicting kind, digest, or `peer_oid` for the same OID (exit code `2`), and commit shards atomically via fsynced sibling temp file + rename + parent directory fsync. Derived `bolt-b3/` stores are purely local caches (integrity-checked against corruption, not a secret MAC); Git objects and refs remain the sole source of truth and `bolt-bridge verify` always verifies raw Git objects strictly uncached.

## 4. Process Exit Codes

| Exit Code | Meaning |
|---:|---|
| `0` | Success |
| `1` | Usage, configuration, Git I/O, or unsupported construct (e.g., unmapped submodule) |
| `2` | Cryptographic canonical BLAKE3 parity mismatch or conflicting digest |
| `3` | Corrupted, symlinked, or unreadable local reverse store or index shard |
| `4` | Linearizable CAS / concurrent push / non-fast-forward conflict |
