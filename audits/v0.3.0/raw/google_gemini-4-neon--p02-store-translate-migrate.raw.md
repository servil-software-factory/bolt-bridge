### Audit Summary (Partition `p02-store-translate-migrate`)

Reviewed `src/store.rs`, `src/translate.rs`, `src/migrate.rs`, and `tools/mirror_ci.py` against `SPEC.md` and the defensive design assumptions (`src/bridge.rs`, `src/git.rs`, and `src/main.rs` are outside this partition).

Found **3 HIGH**, **6 MEDIUM**, and **4 LOW** concrete defects across cryptographic object translation, Packfile v2 migration, checksummed local reverse stores, and CI canary verification.

---

### Findings

#### 1. [HIGH] Unbounded Recursion Stack Overflow DoS on Deep or Cyclic Git Trees
- **Location:** `src/translate.rs:313-366` (`compute_tree_b3`)
- **Concrete trigger:**
  1. An untrusted client pushes a valid Git commit containing a deeply nested directory hierarchy (e.g., `a/a/a/...` ~2,500–3,000 levels deep on Windows with a 1 MiB stack, or ~15,000–25,000 levels on Linux/macOS with an 8 MiB stack — easily under 1 MiB as a packfile).
  2. Alternatively, `verify` or `sync` encounters a cyclic subtree reference in a corrupted repository.
  3. At `src/translate.rs:336`, `compute_tree_b3` calls itself recursively for every `0o040000` entry with no depth bound and no active-path cycle detection. (Additionally, line 349 discards `kind` with `let (_, braw) = ...` instead of verifying `kind == "blob"`.)
- **Impact:** Aborts the process with `SIGSEGV` / `STATUS_STACK_OVERFLOW`, violating the non-panic / deterministic exit-code (`0/1/2/3/4`) guarantee and enabling remote DoS of server-side hooks and verification.
- **Minimal concrete fix:** Convert `compute_tree_b3` to an iterative post-order DFS using a heap-allocated work stack and a `visiting: HashSet<GitOid>` cycle guard (returning `BridgeError::general("cyclic subtree reference")` on cycles), and check `kind == "blob"` before hashing blob payloads.

---

#### 2. [HIGH] Header-Only Annotated Tags Lose Their Trailing Newline, Producing Corrupt Tag Objects / Failing `index-pack --strict`
- **Location:** `src/translate.rs:236-248, 279-299` (`parse_tag_raw`, `rewrite_tag_bytes`)
- **Concrete trigger:**
  1. A repository contains a valid historical annotated tag with no message body and no `\n\n` separator (created by early Git versions or `git mktag`):
     ```text
     object 0123456789abcdef0123456789abcdef01234567\n
     type commit\n
     tag v0.1\n
     tagger Alice <alice@example.com> 1113690036 -0700\n
     ```
  2. In `parse_tag_raw` (lines 236-240), `raw.windows(2).position(|w| w == b"\n\n")` returns `None`, leaving `body` empty.
  3. `hdr_block.split(|&b| b == b'\n')` yields a trailing empty slice after the final `\n`, which is skipped by `if line.is_empty() { continue; }`.
  4. `rewrite_tag_bytes` joins the headers with `\n` and appends empty `clean_body`, producing `... -0700` with **no terminating `\n`**.
- **Impact:** Produces a malformed Git tag object whose `tagger` line is unterminated. In `cmd_migrate` (`src/migrate.rs:582`), `git index-pack --strict` rejects the packfile and aborts the entire migration; in `bridge`/`sync`, it writes a corrupted tag object that fails `git fsck`. (Note: `parse_commit_raw` has the same trailing-`\n` drop if a commit lacks `\n\n`.)
- **Minimal concrete fix:** When `sep` is `None` and `raw.ends_with(b"\n")`, preserve the terminating newline:
  ```rust
  let (hdr_block, body) = match sep {
      Some(pos) => (&raw[..pos], raw[pos..].to_vec()),
      None if raw.ends_with(b"\n") => (&raw[..raw.len() - 1], b"\n".to_vec()),
      None => (raw, Vec::new()),
  };
  ```

---

#### 3. [HIGH] Crash Window Between `dst` Ref Publication and `src` `refs/bolt/index` Publication Desynchronizes Reverse Index
- **Location:** `src/migrate.rs:632-645` (`cmd_migrate` Phase 6)
- **Concrete trigger:**
  1. `cmd_migrate` executes `pair.dst.update_refs_atomic(&dst_tx_ops)?` at line 638, atomically publishing all migrated branches/tags and `dst`'s `refs/bolt/index`.
  2. The process is killed (`SIGKILL`, OOM, power loss, or I/O error) before `pair.src.update_refs_atomic(...)` at line 644 commits `src`'s `refs/bolt/index`.
- **Impact:** `dst` exposes live migrated refs whose commits are absent from `src`'s `refs/bolt/index`. Subsequent pushes to `dst` that resolve migrated parent commits via `lookup_index_h3` on `src` fail, and `git bolt index lookup` on `src` cannot locate the migrated history.
- **Minimal concrete fix:** Build and atomically update `src`'s `refs/bolt/index` **before** calling `pair.dst.update_refs_atomic(&dst_tx_ops)?`. Since `src` already contains all source commits, publishing `src`'s `refs/bolt/index` first is crash-safe if the process dies before `dst` commits, and guarantees both repos' indexes are consistent the moment `dst`'s refs become visible.

---

#### 4. [MEDIUM] `parse_tag_raw` Rejects Valid Annotated Tags With Non-UTF-8 `tagger` (or Custom) Headers
- **Location:** `src/translate.rs:249-258` (`parse_tag_raw`)
- **Concrete trigger:**
  1. A repository contains an annotated tag whose `tagger` name uses legacy non-UTF-8 bytes (e.g., ISO-8859-1 / Latin-1, common in historical repositories such as `git.git` and the Linux kernel).
  2. Line 250 calls `std::str::from_utf8(v)` unconditionally on **every** header before matching `k.as_str()` against `"object" | "type" | "tag"` (unlike `parse_commit_raw`, which only UTF-8-validates `tree` and `parent`).
- **Impact:** Fails `migrate`, `sync`, and `pre-receive` with `non-UTF-8 tag tagger header` (exit code `1`), breaking lossless translation of valid Git repositories.
- **Minimal concrete fix:** Move `std::str::from_utf8(v)` inside the `"object"`, `"type"`, and `"tag"` match arms so `tagger` and unknown custom headers remain raw `Vec<u8>` bytes.

---

#### 5. [MEDIUM] `strip_tag_signature` Fails on CRLF / `PGP MESSAGE` Signatures and Falsely Truncates Prose Containing Signature Markers
- **Location:** `src/translate.rs:267-277` (`strip_tag_signature`)
- **Concrete trigger:**
  1. *Strip bypass (false negative):* A signed tag produced on Windows with CRLF armor (`\n-----BEGIN PGP SIGNATURE-----\r\n...`) or by older PGP/GPG using `\n-----BEGIN PGP MESSAGE-----\n` does not match `MARKERS` (which hardcode trailing `\n` and omit `PGP MESSAGE`). The foreign signature is copied verbatim to the peer repository.
  2. *False strip (false positive):* An annotated tag whose message prose quotes `\n-----BEGIN PGP SIGNATURE-----\n` (or any other marker) before the end of the message has the rest of the message—including any subsequent `Bolt-Tree:` / `Bolt-Commit:` trailers—silently truncated, because `body.windows(marker.len()).position(...)` cuts at the first occurrence without checking for a trailing `-----END ...-----` block.
- **Impact:** Violates `SPEC.md` §2 by either leaking invalid foreign signatures into the peer repository or silently corrupting tag messages and `Bolt-Tree:` / `Bolt-Commit:` trailers.
- **Minimal concrete fix:** Mirror Git's `parse_signature()` behavior: match only a trailing signature block whose corresponding `-----END <TYPE>-----` sits at the end of `body` (allowing `\r?\n`), recognize `PGP MESSAGE` alongside `PGP SIGNATURE` / `SSH SIGNATURE` / `SIGNED MESSAGE` / `PKCS7`, and cut at the last matching `\n-----BEGIN <TYPE>-----\r?\n`.

---

#### 6. [MEDIUM] Order-Dependent `MAX_TAG_DEPTH` Bypass and Off-by-One in `cmd_migrate` Phase 4
- **Location:** `src/migrate.rs:546-578` (`cmd_migrate` Phase 4)
- **Concrete trigger:**
  1. *Off-by-one:* A chain of 17 nested annotated tags (`t17 -> ... -> t1 -> commit`) exceeds `MAX_TAG_DEPTH = 16`, yet resolves in at most 17 rounds while the check at line 550 is `if tag_rounds > MAX_TAG_DEPTH + 1` (`> 17`).
  2. *Arbitrary-depth bypass:* `tag_map.insert(soid, doid)` (line 572) mutates `tag_map` *inside* the `for soid in pending_tags` loop (iterating in arbitrary `FxHashMap` order). Whenever inner tags happen to precede outer tags in `pending_tags`, multiple nesting levels—potentially an entire chain of 50+ nested tags—resolve in a single round, completely bypassing the depth cap.
- **Impact:** Violates `SPEC.md` §2 (`MAX_TAG_DEPTH = 16`), makes migration acceptance non-deterministic, and allows `cmd_migrate` to publish tag chains that later fail `sync` or `verify`.
- **Minimal concrete fix:** Compute each tag's exact nesting depth (`tag_depth: FxHashMap<GitOid, usize>`, where commit/tree/blob = `0`, tag = `1 + target_depth`) and reject any tag with `depth > MAX_TAG_DEPTH`, or stage resolved tags per round before inserting into `tag_map` with `tag_rounds > MAX_TAG_DEPTH` and an explicit no-progress check (`next.len() == prev_len`) for cycles/missing targets.

---

#### 7. [MEDIUM] Windows 32 KiB `CreateProcess` / Unix `ARG_MAX` Overflow in `git rev-list`
- **Location:** `src/migrate.rs:228-236` (`cmd_migrate`)
- **Concrete trigger:** Running `bolt-bridge migrate --all` on a repository with >500 SHA-256 refs (~32,500 chars) or >790 SHA-1 refs (~32,390 chars) on Windows (32,767-char `CreateProcessW` limit), or tens of thousands of refs on macOS/Linux. All unique tip OIDs are appended directly as CLI arguments to `git rev-list`.
- **Impact:** Full-history migration fails immediately with `os error 206` (Windows) or `E2BIG` (Unix) on normal repositories with many tags or branches.
- **Minimal concrete fix:** Invoke `pair.src.run(&["rev-list", "--objects", "--no-object-names", "--stdin"], Some(&stdin_bytes))` with newline-separated unique tip hex OIDs on stdin.

---

#### 8. [MEDIUM] Unreadable Reverse Store Shards Exit With Code `1` Instead of Normative Exit Code `3`
- **Location:** `src/store.rs:102` (`ShardCache::lookup`), `src/store.rs:134` (`save_sharded_kv`), `src/store.rs:207` (`count_rev_entries`)
- **Concrete trigger:** A shard file under `bolt-rev/` or `bolt-obj-b3/` is made unreadable (`chmod 000`), replaced with a directory, or hits a read error. Each `fs::read(&p)` maps `io::Error` to `BridgeError::general(...)` (exit code `1`).
- **Impact:** Directly violates `SPEC.md` §4 (`3 | Corrupted, symlinked, or unreadable local reverse store or index shard`), misclassifying store faults as general I/O/usage errors.
- **Minimal concrete fix:** Map `fs::read(&p)` failures on reverse shards at lines 102, 134, and 207 to `BridgeError::corrupt_store(...)`.

---

#### 9. [MEDIUM] `ShardCache` Keys Only by Shard Byte `u8`, Risking Silent Cross-Store / Cross-Format Poisoning
- **Location:** `src/store.rs:90-112` (`ShardCache`)
- **Concrete trigger:** Any caller (including library users of `pub struct ShardCache`) reusing one `ShardCache` instance across two stores (`bolt-rev` vs `bolt-obj-b3`) or across both repos in a pair (`sha1` vs `sha256`) for OIDs sharing the same first byte `oid[0]`. `self.shards.contains_key(&shard)` hits on the cached shard from the wrong store/format; across formats (`stride = 51` vs `stride = 63`), `binary_search_payload` slices the wrong buffer with the wrong stride.
- **Impact:** Silently returns wrong digests or false misses without raising an error.
- **Minimal concrete fix:** Either key `shards` by `(PathBuf, String, ObjectFormat, u8)` or bind `(repo, subdir, fmt)` in `ShardCache::new(...)` and validate `oid.format() == self.fmt` on `lookup`.

---

#### 10. [MEDIUM] `tools/mirror_ci.py` Never Fails When CAS Conflict Probe Fails & Missing `--` Guard in `git fetch`
- **Location:** `tools/mirror_ci.py:75-95, 134, 222` (`run_canary`, `main`)
- **Concrete trigger:**
  1. At line 79, `run_canary` records `cas_rejected = conflict.returncode != 0`, embeds it in `metrics.json`/`STATUS.md`/`index.html`, and **never asserts `cas_rejected`**. If a regression causes the stale push to succeed (`returncode == 0`), `mirror_ci.py` still prints `mirror_ci OK ... parity=PASS`, publishes a green parity badge, and exits `0`.
  2. At line 134, `git fetch --no-tags --force <args.upstream> +<ref>:<ref>` passes `args.upstream` without `--`, allowing a value starting with `-` (e.g. `--upload-pack=...`) to be parsed as a Git option. (At line 222, `args.repo_url` is HTML-escaped but not scheme-checked against `javascript:` URLs.)
- **Impact:** Silent false-green CI when the canary conflict check fails, plus CLI option injection if `--upstream` is untrusted.
- **Minimal concrete fix:** Add `if not cas_rejected: raise RuntimeError("canary CAS conflict was not rejected")` in `run_canary`, insert `"--"` before `args.upstream` in `git fetch`, and restrict `args.repo_url` to `http://` / `https://`.

---

#### 11. [LOW] Partial On-Disk Store Mutation on Failure in `save_sharded_kv`
- **Location:** `src/store.rs:129-174` (`save_sharded_kv`)
- **Concrete trigger:** `save_sharded_kv` receives entries spanning shards `01` and `ff`, and shard `ff` fails (conflicting digest or corrupt existing shard `ff`). Because `atomic_write_bytes(&p, &encoded)?` executes inside the shard loop, shards `00..fe` are already overwritten on disk before returning `Err` (leaving the store half-rebuilt when `rebuild == true`).
- **Impact:** Violates all-or-nothing persistence on error during `rebuild` or conflicting-digest detection.
- **Minimal concrete fix:** Decode, merge, conflict-check, and encode all dirty shards into a `Vec<(PathBuf, Vec<u8>)>` first; only write shards to disk once all shards succeed.

---

#### 12. [LOW] `--ref` Allows `refs/bolt/index` and Duplicate Destination Refs, Failing Only After Full Migration
- **Location:** `src/migrate.rs:38-53, 214-223` (`RefSpec::parse`, `cmd_migrate`)
- **Concrete trigger:** Running `bolt-bridge migrate src dst --ref refs/heads/main:refs/bolt/index`, `--ref refs/bolt/index`, or `--ref refs/heads/a:refs/heads/main --ref refs/heads/b:refs/heads/main`. `dst_tx_ops` accumulates duplicate updates for the same ref, failing only at the final `update_refs_atomic` (line 638) after the packfile has been published and `bolt-rev`/`bolt-obj-b3` have been written.
- **Impact:** Leaves behind an unreferenced published packfile and mutated local stores before failing with a raw `git update-ref` duplicate-ref error.
- **Minimal concrete fix:** Reject `r.src_ref == INDEX_REF || r.dst_ref == INDEX_REF` and duplicate `r.dst_ref` values up front before Phase 1.

---

#### 13. [LOW] Duplicate Header Acceptance in `parse_commit_raw` / `parse_tag_raw`, Unchecked `.zip()` in `build_index_commit`, and Zombie Cleanup on Early Error in `migrate.rs`
- **Locations:**
  - `src/translate.rs:138-146, 249-258`: Crafted commits with two `tree` headers (or tags with duplicate `object`/`type`/`tag` headers) overwrite the earlier value instead of failing closed; Git itself reads the *first* `tree` header, creating a parser differential.
  - `src/store.rs:284-298`: `build_index_commit` uses `p.to_string_lossy()` (corrupting non-UTF-8 `TMPDIR` on Unix) and `.zip()` on `hash-object --stdin-paths` output without asserting `lines.len() == written_shards.len()`.
  - `src/migrate.rs:252-366`: Early `Err` returns inside the `cat-file --batch` loop drop `cat` without `kill()`/`wait()` and leave `feeder` detached (leaking a zombie child in long-lived library callers).
- **Minimal concrete fix:** Reject duplicate `tree` / `object` / `type` / `tag` headers; assert `out_lines.len() == written_shards.len()` and use raw OS bytes for paths on Unix; wrap `cat` in a small `Drop` guard that kills/reaps on early return.

---

### Audit Category Coverage Notes
- **Linearizability, CAS, & crash-only atomicity:** `src/bridge.rs` and `src/git.rs` are not in this partition; within `src/migrate.rs`, found the `dst` ref vs. `src` `refs/bolt/index` crash-ordering gap (Finding #3).
- **Cryptographic parity & object translation (`src/translate.rs`, `src/migrate.rs`):** Found Findings #1, #2, #4, #5, and #13. Core canonical BLAKE3 `VerifiedCommit::verify` and `160000` submodule rejection are sound.
- **Packfile v2 migrator (`src/migrate.rs`):** Found Findings #3, #6, #7, #12, and #13. Packfile v2 header/varint/zlib/trailer encoding, `u32` overflow checks, Kahn topological tree/commit sorting, and `gpgsig`-dedup header count rewrite in `PackWriter::finish` are sound.
- **Checksummed local reverse stores & `GBIX` v2 index (`src/store.rs`):** Found Findings #8, #9, #11, and #13. `BBRV` v1 header/MAC/stride validation and binary search are sound.
- **Subprocess, OS, CLI, & `tools/mirror_ci.py`:** `src/main.rs` and `src/git.rs` are not in this partition; within `tools/mirror_ci.py` and `src/migrate.rs`, found Findings #7 and #10.