# `bolt-bridge` Normative Specification

## 1. Scope & Guarantees

`bolt-bridge` maintains cryptographic equivalence between one native Git SHA-1 bare repository (`object-format=sha1`) and one native Git SHA-256 bare repository (`object-format=sha256`) representing the same logical history.

Every bridged ref update MUST satisfy four invariants:
1. **Linearizable Single-Winner CAS:** Concurrent pushes arriving on either endpoint are serialized under one exclusive OS advisory lock (default `<sha1-repo>/bolt-bridge.lock`, overridable via `--lock <path>`). Every updated or deleted ref MUST match its expected pre-update state on the peer before any peer ref changes.
2. **Multi-Ref & Index Atomicity:** A push touching `N >= 1` refs validates all `N` CAS preconditions, translates all required objects, verifies all canonical BLAKE3 digests, persists content-addressed reverse shards (`bolt-rev/`, `bolt-obj-b3/`) first, builds the immutable `refs/bolt/index` commit, and commits all `N` peer ref changes **together with** `refs/bolt/index` inside **one** atomic `git update-ref --stdin --no-deref -z` transaction (`start` → ops → `prepare` → `commit`). Partial failure leaves zero peer refs modified.
3. **Canonical 256-bit BLAKE3 Invariance (`git-bolt 5.0` H3):** Every bridged tree and commit MUST independently compute the exact same 256-bit canonical BLAKE3 H3 digest (encoded in strict 52-character lowercase Crockford Base32 per `git-bolt` `SPEC.md`) on both sides (`VerifiedCommit`) before any ref advances. Any mismatch fails closed with exit code `2`.
4. **Zero Client Requirements:** Plain stock Git clients (SHA-1 or SHA-256) need zero client-side software or configuration.

## 2. Deterministic Object Translation Rules

- **Blobs:** Copied byte-for-byte with Git smudge/clean filters disabled (`--no-filters`).
- **Trees:** Parsed raw binary entries preserving exact raw octal mode bytes (including historical `100664` modes). Child tree and blob OIDs are replaced with their paired destination OIDs.
  - Submodule gitlink entries (`160000`) MUST fail closed with exit code `1` naming the submodule path and OID (never bypassing canonical BLAKE3 parity).
- **Commits:**
  - `tree` and `parent` headers are rewritten to their paired destination OIDs.
  - `author`, `committer`, `encoding`, `gpgsig`, `gpgsig-sha256`, unknown custom headers, and message body bytes are preserved verbatim — matching Git's official `hash-function-transition.txt` / `extensions.compatObjectFormat` conversion byte-for-byte.
  - Every `mergetag` header block is unfolded into its embedded tag bytes, converted identically to standalone annotated tags below (rewriting its `object <src-oid>` to `object <dst-oid>` and relocating/restoring embedded tag signatures), and re-folded — eliminating `malformed mergetag` under `git log --show-signature` and `error: bogus tag object` under `extensions.compatObjectFormat`, while maintaining 100% identical canonical `git-bolt` H3 (`b3:`) commit IDs (`SPEC-v3.md §4`).
  - Legacy v1/v2 `bolt-tree`/`bolt-parent`/`bolt-gitlink` headers are stripped on the opposite side; `bolt-links blake3-v3 <src_fmt> ...` headers are rewritten positionally to `bolt-links blake3-v3 <dst_fmt> ...` using the mapped tree and parent OIDs.
- **Annotated Tags:**
  - `object <src-oid>` is rewritten to `object <dst-oid>`, supporting commit, tree, blob, and nested tag-of-tag targets up to `MAX_TAG_DEPTH = 16` (failing closed on deeper nesting or cycles).
  - Signatures follow Git's exact `hash-function-transition.txt` / `object-file-convert.c` conversion: a trailing signature block (`-----BEGIN PGP SIGNATURE-----`, `-----BEGIN PGP MESSAGE-----`, `-----BEGIN SIGNED MESSAGE-----`, or `-----BEGIN SSH SIGNATURE-----`) is relocated into a `gpgsig` header (when converting SHA-1 → SHA-256) or `gpgsig-sha256` header (when converting SHA-256 → SHA-1), while any signature header matching the destination format is restored back onto the tail of the tag body — preserving byte-exact round-trip parity with Git's `extensions.compatObjectFormat` while preserving the tagger, message, and format-independent `Bolt-Tree:` / `Bolt-Commit:` trailers.

## 3. Storage & Interoperability Formats

### 3.1 `refs/bolt/index` (`GBIX` v2)
Both repositories publish and incrementally update `refs/bolt/index` using `git-bolt 5.0`'s normative `GBIX` v2 binary shard format (`51 B`/row SHA-1, `63 B`/row SHA-256, deterministic `0 +0000` orphan commit with message `git-bolt index v2\n`), verified bit-for-bit compatible with `git bolt index lookup` and `git bolt index fetch`. Direct client pushes to `refs/bolt/*` or `refs/replace/*` (case-insensitive) are **rejected** by `pre-receive` and `migrate`; internal `bolt-bridge` updates advance `refs/bolt/index` directly via atomic `git update-ref` transactions and cross-verify every lookup against checksummed `bolt-rev/` shards.

### 3.2 Checksummed Local Reverse Shards (`bolt-rev/<00..ff>`, `bolt-obj-b3/<00..ff>`)
Each 256-way sharded local reverse lookup file (`GitOid -> 32-byte BLAKE3 digest`, sharded by `oid[0]`) uses the `BBRV` v1 binary layout:
```text
bytes 0..4       : magic      = "BBRV"
byte  4          : version    = 1
byte  5          : oid_len    = 20 (SHA-1) or 32 (SHA-256)
byte  6          : shard_byte = 0x00..=0xff (MUST match filename)
byte  7          : flags      = 0x00
bytes 8..(N-32)  : sorted, strictly ascending, unique rows of (oid_len - 1 + 32) bytes:
                     [ oid[1..oid_len] ] [ blake3_digest (32 bytes) ]
bytes (N-32)..N  : 32-byte keyed BLAKE3 checksum over bytes 0..(N-32)
                   (domain prefix "bolt-bridge reverse shard v1\0")
```
Readers refuse symlinks, verify magic/version/oid_len/shard_byte/flags, stride divisibility, and the trailing 32-byte BLAKE3 checksum before trusting any record (failing closed with exit code `3`). Writers detect conflicting digests for the same OID (exit code `2`) and commit shards atomically via sibling temp file + rename.

## 4. Process Exit Codes

| Exit Code | Meaning |
|---:|---|
| `0` | Success |
| `1` | Usage, configuration, Git I/O, or unsupported construct (e.g., unmapped submodule) |
| `2` | Cryptographic canonical BLAKE3 parity mismatch or conflicting digest |
| `3` | Corrupted, symlinked, or unreadable local reverse store or index shard |
| `4` | Linearizable CAS / concurrent push / non-fast-forward conflict |
