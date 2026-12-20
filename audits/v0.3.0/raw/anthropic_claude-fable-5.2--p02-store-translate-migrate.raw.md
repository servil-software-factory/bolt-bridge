# Audit of `bolt-bridge` v0.3.0, partition p02-store-translate-migrate

**Scope.** I reviewed `src/store.rs`, `src/translate.rs`, `src/migrate.rs`, `tools/mirror_ci.py` and `SPEC.md` by reading only; nothing was compiled or run. `src/bridge.rs`, `src/git.rs` and `src/main.rs` were not in this partition, so hook-path linearizability, `update_refs_atomic`, `refuse_symlink`, `atomic_write_bytes`, env scrubbing and exit-code mapping are not audited here. The files carried no line numbers, so locations are function names with approximate (`~`) lines. Where a finding depends on unseen code (the `git-bolt` canonicalizer, `git.rs`), I say so.

---

## 1. Linearizability, CAS and crash atomicity (migrate path only)

### M-1 · MEDIUM · `migrate.rs` `cmd_migrate` Phase 6 (~L575–590): the CAS is tautological, so migrate force-overwrites diverged peer refs
- **Trigger:** `expected_old` is `pair.dst.resolve_direct_ref(dst_ref)`, read moments earlier under the same lock. Suppose the dst `refs/heads/main` holds commits that are not ancestors of the src tip (SHA-256-side pushes, or a mismatched warm pair). `migrate --ref refs/heads/main` (as `mirror_ci.py` runs whenever `bolt-rev/` is missing) rewinds the ref and exits `0`.
- **Impact:** SPEC §1.1 intends exit `4` for non-fast-forward conflicts; instead peer history is silently discarded.
- **Fix:** Accept only `cur_dst == None`, `cur_dst == dst_oid`, or `cur_dst` mapping via `bolt-rev` to an ancestor of the src tip. Otherwise return a CAS error (exit `4`) unless an explicit `--force` is given.

### M-2 · MEDIUM · `migrate.rs` `cmd_migrate` tail (~L612–622): source `refs/bolt/index` is published in a second transaction after dst is committed
- **Trigger:** A crash, or a `build_index_commit` / `update_refs_atomic` failure on src, after `pair.dst.update_refs_atomic` succeeds.
- **Impact:** Dst refs and index are advanced while src `refs/bolt/index` lacks the H3→SHA-1 rows, and the command reports failure after mutating the peer. Whether later SHA-256→SHA-1 pushes then fail or re-translate signed commits into different SHA-1 OIDs depends on `bridge.rs`.
- **Fix:** Publish the src index first (it is content-addressed and harmless if dst then fails), then the dst transaction. Alternatively have sync self-heal by rebuilding missing index rows from `bolt-rev`.

### M-3 · MEDIUM · `migrate.rs` `PackWriter::finish` and Phase 5 (~L160–195, ~L556–566): the pack is never fsynced, and an existing pack is trusted blindly
- **Trigger:** Power loss after the renames and ref transaction. `File::flush` is a no-op; there is no `sync_all` on the pack, idx or `objects/pack`.
- **Impact:** Refs can point into a truncated or empty pack, corrupting the repo, contrary to "crash-only pack publication". On re-run the pack is deterministic, so `final_pack.exists()` is true and the damaged file is kept.
- **Related:** The pack keeps umask permissions rather than `0444` / `core.sharedRepository`, so with umask 077 other service users cannot read it.
- **Fix:** `sync_all()` the pack and idx before rename and fsync the directory after. When the final name exists, verify it or replace it unconditionally. Simplest is to stream into `git index-pack --stdin --strict`, which handles naming, fsync and permissions.

### M-4 · LOW · `migrate.rs` (~L249–254): stale stage directories leak
- **Trigger:** SIGKILL, OOM or power loss during a migrate; `StageGuard` never runs and only the current PID's directory is removed on the next start.
- **Impact:** Multi-GB `incoming.pack` files accumulate under `objects/pack/.bolt-bridge-stage-<pid>`, which `git gc` does not clean.
- **Fix:** After taking the lock, remove every `.bolt-bridge-stage-*` directory.

### M-5 · LOW · `RefSpec::parse` / `cmd_migrate`: `refs/bolt/*` and duplicate destinations are not rejected up front
- **Trigger:** `--ref refs/heads/x:refs/bolt/index`, `--ref refs/bolt/index`, or two specs with the same dst.
- **Impact:** The failure only occurs inside the ref transaction ("multiple updates"), after the pack is published and the stores rewritten. The `name == INDEX_REF` filter in the `--all` branch is dead code, since only `refs/heads` and `refs/tags` are listed.
- **Fix:** Reject `refs/bolt/` on either side and duplicate `dst_ref`s before any work.

---

## 2. Cryptographic parity and object translation

### T-1 · CRITICAL · `translate.rs` `parse_tag_raw` (~L275–283) + `rewrite_tag_bytes`; `parse_commit_raw` (~L147–156) + `rewrite_commit_bytes`: last-wins, position-agnostic header parsing diverges from Git
Git reads `object`/`type`/`tag` and `tree`/`parent` positionally at the start of the object. The bridge scans all headers, lets the last `object`/`tree` win, and rewrites every occurrence.

- **Tag trigger (no parity check exists for tags):**
  1. Push a tag whose bytes are `object A\ntype commit\ntag v1\ntagger T <t@x> 1 +0000\nobject B\n\nmsg`, with B reachable from any migrated ref.
  2. Git accepts it; as far as I recall, `extraHeaderEntry` is ignored by fsck even under `--strict`. On SHA-1, `v1^{}` is A.
  3. The bridge takes `target = B`, emits `object B'` twice, and `index-pack --strict` passes.
  4. On SHA-256, `v1^{}` is B'. `migrate` exits `0`.
- **Commit trigger (conditional):** `tree A\nauthor…\ncommitter…\ntree B\n\n` passes fsck. Git uses tree A; the bridge uses B and writes `tree B'` twice. Whether `VerifiedCommit` catches this depends on whether `build_canonical_commit_v3` strips all `tree` lines; I could not check.
- **Out-of-position parent:** A `parent P` header after `committer` is treated as a real parent, so the H3 and the Kahn graph disagree with Git's graph. If P is unreachable, migrate fails with "missing reachable parent commit".
- **Impact:** The same tag name resolves to different commits for SHA-1 and SHA-256 clients, with the bridge reporting success. This is a parity bypass and a supply-chain risk.
- **Fix:** Parse as Git does and reject everything else with exit `1`:
  - Tags: line 1 `object`, line 2 `type`, line 3 `tag`, optional `tagger`; reject any later `object`/`type`/`tag` key.
  - Commits: line 1 `tree`, then contiguous `parent` lines; reject any later `tree`/`parent` key.
  - Check the declared tag `type` against the actual object kind.

### T-2 · HIGH · `translate.rs` `strip_tag_signature` (~L292–302): cuts at the first marker anywhere, not the trailing signature
- **Trigger:** A tag message that quotes a line `-----BEGIN PGP SIGNATURE-----` mid-message, followed by more text or `Bolt-Tree:`/`Bolt-Commit:` trailers.
- **Impact:** Everything after the first marker is dropped on the peer. Tags have no BLAKE3 check, so this is silent and exits `0`. SPEC §2 says "trailing" blocks only; Git's `parse_signed_buffer` uses the last marker line.
- **Stripping gaps:**
  - `-----BEGIN PGP MESSAGE-----`, which Git recognises, is not stripped.
  - A marker followed by `\r\n` is not matched.
  - `gpgsig`/`gpgsig-sha256` headers on tags are copied verbatim.
- **Fix:** Scan line by line and cut at the last line starting with a known marker prefix (add `PGP MESSAGE`).

### M-6 · HIGH · `migrate.rs` Phase 2 (~L395–425), Phase 6 (~L570–585); `translate.rs` `VerifiedCommit::verify`: the "non-tautological" verification is largely tautological
- **Trees:** `dst_b3` is computed by re-parsing `dst_raw`, which was just serialized from the same `mode_raw`/`name`, and looking digests up in `dst_blob_b3`/`dst_tree_b3`, which were filled from the same source-side digests. `src_b3 != dst_b3` cannot fire.
- **Commits:** `verify` hashes both sides with the same `parent_h3s` slice and caller-supplied tree digests. It only proves the header rewrite kept the non-stripped bytes.
- **Phase 6:** The "read-back verification" checks only that the tip exists with the expected kind. Nothing is re-derived from the published pack.
- **Knock-on:** Migrate then writes the same digest for the src and dst OIDs into both `bolt-obj-b3/` stores. Any later `compute_tree_b3` call with a `shard_cache` compares the cache with itself.
- **Impact:** SPEC §1.3 ("independently compute … on both sides") is not met. A translation bug or the T-1/T-3 differentials are certified rather than detected.
- **Fix:** After `index-pack`, for every tip run uncached `compute_tree_b3(…, None)` against a dst `BatchReader`. Recompute the H3 chain from dst commit bytes, with parent H3s derived from dst parents. Peel tags on both sides and compare the peeled H3.

### T-3 · MEDIUM · `translate.rs` `compute_tree_b3` (~L352–372); `migrate.rs` Phase 2 (~L370, ~L398): exact mode equality instead of a type mask, and blob kind is never checked
- **Trigger:**
  - An entry `160755 sub\0<oid of a blob that exists elsewhere>`. Git treats `(mode & 0170000) == 0160000` as a gitlink; the bridge treats it as a blob. `fail_submodule` is skipped, and I expect `index-pack --strict` to pass (`badFilemode` is informational and gitlinks are not link-checked).
  - An entry `40755 dir`, which Git treats as a directory, takes the blob path and fails with "missing child blob".
  - In `compute_tree_b3`, `let (_, braw) = reader.read_object(…)` hashes whatever object the OID names (tree, commit, tag) as file content. On a cache hit it returns a cached tree digest as `Blob(d)`.
- **Impact:** A violation of the SPEC §2 MUST ("fail closed naming the submodule path and OID"). Whether a gitlink is actually bridged as a blob depends on `canonicalize_mode` accepting `160755`, which I could not check.
- **Fix:** Classify with `mode & 0o170000`. Require `kind == "blob"` on the blob path. Use separate caches or a type tag for tree and blob digests. Reject modes outside Git's set, including the leading `+` that `from_str_radix` accepts.

### T-4 · MEDIUM · `translate.rs` `parse_commit_raw` / `parse_tag_raw` (the `sep == None` branch): the trailing newline is dropped when there is no blank-line separator
- **Trigger:** An object `tree X\nauthor …\ncommitter …\n` with no `\n\n`.
- **Impact:** The rewrite joins headers with `\n` and appends an empty body, so the peer object lacks the final `\n`. Translation is not lossless. For commits this is either a false exit `2` or silent loss, depending on the canonicalizer. For tags, strict fsck then fails.
- **Fix:** Keep the trailing bytes after the last header verbatim, or reject objects without a separator.

### T-5 · MEDIUM · `translate.rs` `parse_tag_raw` (~L276): UTF-8 is enforced on every tag header
- **Trigger:** A historical tag with a Latin-1 `tagger` name. `from_utf8(v)` runs before the `match k`.
- **Impact:** `migrate` fails with exit `1` on a legitimate object. Commits with non-UTF-8 author lines are accepted, so the behaviour is inconsistent.
- **Fix:** Decode only inside the `object`/`type`/`tag` arms.

### T-6 · MEDIUM · `translate.rs` `compute_tree_b3`: unbounded recursion
- **Trigger:** A push containing trees nested thousands deep. Git only bounds this with `core.maxTreeDepth` in newer versions, and that default is large relative to a 1 MiB Windows main-thread stack.
- **Impact:** Stack overflow aborts the process instead of returning exit `0`–`4`; if this runs in a hook, the hook crashes.
- **Fix:** Use an explicit work stack or a depth limit that returns exit `1`.

### M-7 · LOW · `migrate.rs` Phase 4 (~L527–552): tag-depth enforcement is order-dependent and off by one
- **Trigger:** A nested tag chain deeper than 16. Tags that resolve earlier in the same hash-map pass let deeper tags resolve in the same round, so such a chain can pass. The `> MAX_TAG_DEPTH + 1` bound also admits depth 17.
- **Impact:** SPEC §2's "fail closed on deeper nesting" is not reliably enforced. A wrong `type` header yields a misleading "depth exceeds" error.
- **Fix:** Compute depth per tag by following `target` links and reject `> MAX_TAG_DEPTH`. Report a type mismatch separately.

### T-7 · LOW · `translate.rs` `translate_bolt_links`: digests are copied unverified
- **Trigger:** A source commit with a `bolt-links` header whose `:<dig>` values are wrong or forged.
- **Impact:** The bridge re-emits them bound to the destination OIDs without comparing them to the tree and parent digests it just computed.
- **Fix:** Compare against the computed digests, or drop the header on mismatch.

---

## 3. Packfile v2 migrator

Pack entry headers, zlib framing, the SHA-1/SHA-256 trailer, the count-rewrite path in `finish` for `gpgsig` twins, the pack-before-idx rename order and both Kahn sorts read as correct. I found no pipe deadlock. Defects:

### M-8 · MEDIUM · `migrate.rs` (~L236–246): every tip is passed on the `rev-list` argv
- **Trigger:** `migrate --all` on a repo with many distinct tips. Windows allows about 32 K characters of command line (roughly 790 SHA-1 or 500 SHA-256 tips). Linux `ARG_MAX` is reached at tens of thousands.
- **Impact:** The spawn fails and migration is impossible on that platform.
- **Fix:** `rev-list --objects --no-object-names --stdin`.

### M-9 · MEDIUM · `migrate.rs` Phases 1–3: memory use is unbounded
- **Trigger:** A large history. Every raw tree and commit is held in RAM, then again as `parsed_trees`. The OID list is held as bytes, as `Vec<String>` and as a clone for the feeder. A blob batch holds raw and compressed copies, and a single large blob is roughly doubled.
- **Impact:** The process is OOM-killed, and the stage directory leaks (M-4).
- **Fix:** Spool trees to disk or re-read them through a `BatchReader` in topological order. Stream large blobs through the encoder.

### M-10 · LOW · `migrate.rs` Phase 5: assorted
- `index-pack --strict` turns fsck warnings into errors, as far as I recall including zero-padded modes and bad timezones. Legacy histories the spec promises to preserve then fail. Use `--fsck-objects` with an explicit severity list, or document it.
- `to_string_lossy()` on the idx and pack paths breaks non-UTF-8 repo paths on Unix. Pass `OsStr`.
- On an early `?` return, the `cat-file` child is neither killed nor waited.

---

## 4. Reverse stores and the `GBIX` index (`store.rs`)

The BBRV encode/decode, checksum-before-trust and write-then-delete rebuild order read as correct. Defects:

### S-1 · MEDIUM · `ShardCache::lookup` (~L100–118): the cache is keyed only by `shard: u8`
- **Trigger:** One `ShardCache` reused across `repo` or `subdir`, for example for both `bolt-rev` and `bolt-obj-b3`, or for both sides of a pair in `verify`.
- **Impact:** The first shard loaded answers every later query. A SHA-1 payload searched with a SHA-256 stride silently returns a wrong hit or miss. Negative entries are never invalidated after `save_sharded_kv`. The only caller visible here uses one repo and subdir, so this is a latent API hazard.
- **Fix:** Bind the cache to `(repo, subdir, fmt)` at construction, or key by `(PathBuf, u8)`.

### S-2 · MEDIUM · `lookup_index_h3` (~L236): `oids.into_iter().next()` picks an arbitrary twin
- **Trigger:** Signature-only twins S and S' on the SHA-1 side share one H3, because `gpgsig` is stripped. The SHA-1 index holds two rows for that H3 and this returns whichever sorts first.
- **Impact:** A reverse mapping from the SHA-256 commit can resolve to the twin the SHA-1 ref does not point at. That could cause a spurious CAS failure or a translated child with the wrong parent, depending on `bridge.rs`.
- **Fix:** Return all OIDs and let the caller disambiguate against the ref or expected old value, or error on multiple.

### S-3 · MEDIUM · `ShardCache::lookup`, `save_sharded_kv`, `count_rev_entries`: an unreadable shard maps to exit `1`
- **Trigger:** A shard path that is a directory or has `EACCES`.
- **Impact:** `fs::read` errors become `BridgeError::general`. SPEC §4 requires exit `3` for an unreadable store. The same applies to an `ls-tree` failure on a corrupt index commit.
- **Fix:** Use `BridgeError::corrupt_store`.

### S-4 · LOW–MEDIUM · `save_sharded_kv(rebuild = true)` via `migrate --all`: valid mappings are dropped
- **Trigger:** `--all` covers only `refs/heads` and `refs/tags` but rebuilds all four stores and the index from that set. With zero commit entries (for example only tag→blob refs) `by_shard` is empty.
- **Impact:** Mappings for commits reachable only from other refs, migrated earlier with `--ref refs/notes/…`, are deleted. In the empty case all 256 `bolt-rev` shards are deleted while `refs/bolt/index` is untouched, so the two desynchronise.
- **Fix:** Merge on `--all` (the entries are content-addressed) and rebuild only on an explicit `--rebuild`.

### S-5 · LOW · `build_index_commit` (~L270–300)
- New rows are appended to the decoded shard with no sort or dedupe. Re-running `migrate --ref` and twin commits (identical `(H3, D)` rows) both feed duplicates. Unless `encode_shard` sorts and dedupes, which I could not check, this either errors on re-run or grows the index. Dedupe explicitly.
- `zip(written_shards, out.lines())` silently truncates if `hash-object` prints fewer lines. Assert the counts are equal.
- A shard name such as `+f` is accepted by `u8::from_str_radix` as `0x0f`. Require two lowercase hex digits. Entries with any other name or mode are silently dropped from the rewritten index.
- `p.to_string_lossy()` with newline-delimited `--stdin-paths` breaks on a non-UTF-8 or newline-containing temp path. Feed blobs over `--stdin` instead.

### S-6 · LOW · `decode_rev_shard_checked`: row ordering is not validated
- **Trigger:** A checksum-valid shard with unsorted or duplicate rows.
- **Impact:** `binary_search_payload` returns false negatives. SPEC §3.2 requires strictly ascending rows.
- **Fix:** Check ordering once at load time.

---

## 5. Subprocess, OS and `tools/mirror_ci.py`

Every subprocess uses argv lists, so I found no shell injection. Defects:

### P-1 · MEDIUM · `run_canary` (~L80–86): the CAS probe is not probative and not enforced
- **Trigger:** After the SHA-1 push is bridged, `s2`'s `main` has already advanced. Stock Git rejects the stale push as a plain non-fast-forward before any bridge CAS logic runs. `cas_rejected` is any non-zero return code and is never asserted.
- **Impact:** A build with broken CAS still publishes the green "PARITY VERIFIED" page, with `CAS conflict rejected: False` at worst.
- **Fix:** Fail the run if the push is not rejected and check the rejection came from the bridge (hook stderr or exit `4`). Add a real concurrent-push probe.

### P-2 · MEDIUM · `run_canary` and the `git-bolt id` call: relative executable paths with `cwd=`
- **Trigger:** `--bolt-bridge ./target/release/bolt-bridge`. The main flow works, but canary calls use `cwd=td`, and POSIX resolves the relative path after `chdir`.
- **Impact:** `FileNotFoundError` on Linux and macOS, while Windows resolves it. The `--git-bolt` call with `cwd=sha256` has the same problem, and `check=False` does not catch the exception.
- **Fix:** Resolve both once at start-up with `shutil.which(x) or os.path.abspath(x)`.

### P-3 · LOW–MEDIUM · `main`: `args.upstream` is published verbatim
- **Trigger:** An upstream URL with embedded credentials, such as `https://user:token@host/…`.
- **Impact:** The URL is written to `metrics.json`, `STATUS.md` and `index.html` (GitHub Pages) and echoed in `RuntimeError` text.
- **Fix:** Strip userinfo before writing or raising.

### P-4 · LOW · `mirror_ci.py`: assorted
- Inherited `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE` and global or system config are not scrubbed. A global `core.hooksPath` disables the canary's bridge hooks. An ambient `GIT_DIR` makes `git init`/`commit` hit the wrong repo. Drop `GIT_*` and set `GIT_CONFIG_GLOBAL=/dev/null` and `GIT_CONFIG_NOSYSTEM=1`.
- `git fetch … args.upstream` has no `--`. A leading-dash upstream or a `--branch` containing `:` reaches Git or `--ref` as an option or refspec. Add `--` and validate the branch.
- Every bridge failure becomes a `RuntimeError` and exit `1`, so codes `2`/`3`/`4` are lost to CI. Propagate the child's return code.
- `fetch --force` moves the SHA-1 ref before `sync` runs. If upstream was rewritten and `sync` refuses, the pair stays diverged. Fetch to a staging ref and move it only after the bridge succeeds.

---

## Cross-partition items to confirm (not findings)

- **Replace refs.** `rev-list` and `cat-file --batch` honour `refs/replace/*` unless `Repo::cmd()` sets `GIT_NO_REPLACE_OBJECTS=1`. If it does not, a pushed replace ref makes migrate translate different content under the original OID.
- **Index pushes.** SPEC §3.1 says direct `refs/bolt/index` pushes are "ignored by pre-receive". If that means accepted rather than rejected, a client can poison the index. `lookup_index_h3` should then cross-check each returned OID against `bolt-rev`.
- **Tag mappings.** Tag mappings are not persisted and signature stripping is lossy. Check how `bridge.rs` derives the expected peer value for updating or deleting a signed tag from the SHA-256 side.