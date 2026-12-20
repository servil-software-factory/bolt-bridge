### Audit Scope (`p01-bridge-git-cli`)
Reviewed files in this partition: `src/lib.rs`, `src/error.rs`, `src/git.rs`, `src/bridge.rs`, `src/main.rs`, `SPEC.md`, and `SECURITY.md`.  
*(Note: `src/translate.rs`, `src/migrate.rs`, `src/store.rs`, and `tools/mirror_ci.py` are outside this partition and were not audited here. No standalone defects were found in `src/lib.rs` or `src/error.rs`.)*

---

### Findings

#### 1. CRITICAL — Tautological `dst_tree_b3` verification defeats independent cross-format BLAKE3 parity checks
- **Location:** `src/bridge.rs` — `BridgeSession::port_blob`, `BridgeSession::port_tree_delta`, `BridgeSession::port_commit_graph`, and `BridgeSession::port_target`
- **Concrete trigger / exploit scenario:**
  1. In `BridgeSession::port_tree_delta`, `b3` is computed from the **source** tree's `canon_entries`, and then immediately inserted into the **destination** cache and pending shard list:
     ```rust
     let dst_tree_oid = self.dst_mktree.write_tree(&refs_slice)?;
     let canonical = encode_canonical_tree_oid(&canon_entries).map_err(BridgeError::general)?;
     let b3 = self.ctx.hash_dir(&canonical);
     self.tree_map.insert(src_tree, (dst_tree_oid, b3));
     self.src_tree_b3.insert(src_tree, b3);
     self.dst_tree_b3.insert(dst_tree_oid, b3);
     self.new_src_obj.push((src_tree, b3));
     self.new_dst_obj.push((dst_tree_oid, b3));
     ```
     Similarly, `port_blob` inserts `(dst_oid, b3)` directly into `self.dst_blob_b3` and `self.new_dst_obj` from the source blob bytes.
  2. Immediately afterward, `BridgeSession::port_commit_graph` attempts to independently verify `dst_tree`:
     ```rust
     let (dst_tree, src_tree_b3) = self.port_tree_delta(parsed.tree, base_st, base_dt)?;
     let dst_tree_b3 = compute_tree_b3(
         self.pair.dst.dir(), &mut self.dst_reader, self.pair.dst.fmt(), &self.ctx,
         dst_tree, &mut self.dst_blob_b3, &mut self.dst_tree_b3,
         Some((&mut self.dst_obj_cache, &mut self.new_dst_obj)),
     )?;
     ...
     let witness = VerifiedCommit::verify(&self.ctx, oid, dst_oid, src_tree_b3, dst_tree_b3, &parent_h3s, &raw, &rewritten)?;
     ```
  3. Because `dst_tree` was just inserted into `self.dst_tree_b3` with value `src_tree_b3`, `compute_tree_b3` returns an immediate cache hit (`dst_tree_b3 == src_tree_b3`) **without reading a single byte of `dst_tree` (or its newly written subtrees/blobs) from `self.dst_reader`**.
  4. For example, if a historical/crafted source tree contains zero-padded octal modes (`040000` / `0100644`) or anything normalized/altered by `git mktree --batch -z` (or any storage/serialization discrepancy on `dst`), `VerifiedCommit::verify` tautologically passes and persists the wrong `B3`/`H3` digests into `dst`'s `bolt-obj-b3`, `bolt-rev`, and `refs/bolt/index`. Additionally, direct `tree` and `blob` ref targets in `port_target` perform no destination verification at all.
- **Impact:** Directly violates `SPEC.md` Invariant 3 (independent canonical 256-bit BLAKE3 verification on both sides before any ref advances). Any discrepancy in destination tree/blob creation is masked during `pre-receive`/`sync`, poisons `dst`'s checksummed reverse stores and `refs/bolt/index`, and causes subsequent uncached `bolt-bridge verify` to fail with exit code `2`.
- **Minimal concrete fix:**
  Remove `self.dst_tree_b3.insert(dst_tree_oid, b3)` and `self.new_dst_obj.push((dst_tree_oid, b3))` from `port_tree_delta` (and `self.dst_blob_b3.insert(dst_oid, b3)` / `self.new_dst_obj.push((dst_oid, b3))` from `port_blob`, and `self.new_dst_obj.push((bd, b3))` on the `src_tree == bs` fast path). Let `compute_tree_b3` on `dst_tree` read back the actual written objects from `self.dst_reader` to independently compute `dst_tree_b3` and populate `dst_tree_b3`/`new_dst_obj`. Also verify destination `B3` for direct `tree`/`blob` targets in `port_target`, and pass `--no-filters` to `git hash-object` per `SPEC.md` Section 2.

---

#### 2. CRITICAL — Untrusted push to `refs/bolt/index` + unverified `resolve_peer_commit` allows bypassing BLAKE3 parity and injecting arbitrary peer commits
- **Location:** `src/bridge.rs` — `BridgeSession::execute_batch` (`if upd.refname == INDEX_REF { continue; }`) and `BridgeSession::resolve_peer_commit`
- **Concrete trigger / exploit scenario:**
  1. Paired repos `repo-a.git` (SHA-1) and `repo-b.git` (SHA-256) share a legitimate commit `C1` / `C1'`.
  2. An untrusted pusher pushes a backdoored commit `C_evil'` to a scratch branch on `repo-b.git` (so `C_evil'` exists in `repo-b.git`'s object store).
  3. The attacker locally builds a `GBIX` v2 commit mapping `H3(C1) -> C_evil'` and runs:
     `git push --force repo-b.git <forged-gbix-commit>:refs/bolt/index`.
     Because `execute_batch` ignores `INDEX_REF` (`continue`), `pre-receive` exits `0` and `repo-b.git` accepts the attacker's forged `refs/bolt/index`.
  4. Next, a victim pushes a new branch `refs/heads/release` at `C1` (or a new branch `refs/heads/feat` at `C2` whose parent is `C1`) on `repo-a.git` (`old_oid = None`).
  5. `resolve_peer_commit(C1)` reads `H3(C1)` from `repo-a.git`'s `bolt-rev`, queries `lookup_index_h3` against the forged `refs/bolt/index` on `repo-b.git`, gets `peer_oid = C_evil'`, and returns `Ok(Some((C_evil', H3(C1))))` **without verifying `C_evil'`'s actual H3** (not even checking `repo-b.git`'s local checksummed `bolt-rev`).
  6. For `refs/heads/release` (`C1`), `repo-b.git` sets `refs/heads/release = C_evil'` directly. For `refs/heads/feat` (`C2`), `port_commit_graph` writes `C2'` with `parent = C_evil'`, passes `parent_h3s = [H3(C1)]` (taken from `src`) into `VerifiedCommit::verify` — which passes — and advances `refs/heads/feat` on `repo-b.git` to a commit with backdoored ancestry.
  7. Alternatively, pushing malformed bytes to `refs/bolt/index` permanently DoSes all future bridging with exit code `3` (`CorruptStore`).
- **Impact:** Any untrusted user with push access can completely bypass canonical 256-bit BLAKE3 parity on the paired repository, redirect newly pushed branches/parents to arbitrary attacker-controlled commits, or permanently DoS the bridge.
- **Minimal concrete fix:**
  1. In `BridgeSession::resolve_peer_commit`, verify the `peer_oid` returned by `lookup_index_h3` against `self.dst_rev_cache.lookup(self.pair.dst.dir(), "bolt-rev", peer_oid)?` (falling back to independently computing `peer_oid`'s H3 if absent from `bolt-rev`); if it does not equal `h3`, fail closed with `BridgeError::verification(...)` (exit `2`).
  2. Reject direct client pushes to `refs/bolt/index` in `cmd_pre_receive` (internal updates by `bolt-bridge` use `git update-ref`, which does not invoke `pre-receive`), and update `SPEC.md` Section 3.1 accordingly.

---

#### 3. HIGH — CAS bypass when `upd.old_oid` is `Some(_)` and the ref does not exist on peer (`current_dst == None`)
- **Location:** `src/bridge.rs` — `BridgeSession::resolve_expected_peer_oid` and `BridgeSession::execute_batch`
- **Concrete trigger / exploit scenario:**
  1. Both `repo-a.git` and `repo-b.git` have an annotated tag `refs/tags/v1.0` pointing to `T1` / `T1'` (or a tree/blob ref, or a commit ref whose `old_oid` is not in `src`'s `bolt-rev` or `dst`'s `refs/bolt/index`).
  2. `refs/tags/v1.0` is deleted on `repo-b.git` (or never existed there), so `current_dst` is `None`.
  3. A client force-updates `refs/tags/v1.0` on `repo-a.git` from `T1` (`old_oid = Some(T1)`) to `T2` (`new_oid = Some(T2)`).
  4. In `execute_batch`, `resolve_expected_peer_oid(T1, None)` checks `src_rev_cache` (which only stores commits, so returns `None`), then hits:
     ```rust
     let Some(cd) = current_dst else {
         return Ok(None);
     };
     ```
     returning `Ok(None)`.
  5. `execute_batch` checks `if current_dst != expected_old_dst` -> `None != None` is **`false`**, so CAS passes and `refs/tags/v1.0 = T2'` is created/resurrected on `repo-b.git` instead of failing with exit code `4`.
- **Impact:** Violates `SPEC.md` Invariant 1 (Linearizable Single-Winner CAS). Concurrent deletions of annotated tags (or non-indexed refs) on the peer can be silently overwritten/resurrected, and out-of-sync refs bypass conflict detection.
- **Minimal concrete fix:**
  In `BridgeSession::execute_batch`, treat `(Some(_), None)` as an unconditional conflict before calling `resolve_expected_peer_oid`:
  ```rust
  let expected_old_dst = match (upd.old_oid, current_dst) {
      (None, None) => None,
      (None, Some(_)) | (Some(_), None) => {
          return Err(BridgeError::conflict(format!(
              "concurrent push / non-fast-forward on {:?}: peer state {:?} does not match source old_oid {:?}",
              sanitize_for_tty(&upd.refname),
              current_dst.map(|o| o.to_hex()),
              upd.old_oid.map(|o| o.to_hex()),
          )));
      }
      (Some(old_s), Some(cd)) => self.resolve_expected_peer_oid(old_s, Some(cd))?,
  };
  ```

---

#### 4. HIGH — Pipe deadlock in `BatchReader::drop` (and `BatchMktree::drop`) permanently wedges the server lock
- **Location:** `src/git.rs` — `BatchReader::read_object`, `BatchReader::drop`, and `BatchMktree::drop`
- **Concrete trigger / exploit scenario:**
  1. An untrusted client pushes an object whose `cat-file --batch` payload exceeds available memory (causing `buf.try_reserve(want)` to return `Err`), or triggers an early error on `!line.ends_with('\n')` (line > 512 bytes) or payload/header parse failure in `BatchReader::read_object`.
  2. `read_object` returns `Err(...)` without draining `self.stdout` or killing `self.child`.
  3. As the stack unwinds, `BatchReader::drop` runs **before** struct fields are dropped — meaning `self.stdout` (the read end of `git cat-file --batch`'s stdout pipe) is **still open**:
     ```rust
     impl Drop for BatchReader {
         fn drop(&mut self) {
             if let Some(mut stdin) = self.stdin.take() {
                 let _ = stdin.flush();
             }
             let _ = self.child.wait();
             ...
         }
     }
     ```
  4. `git cat-file --batch` is blocked in `write(1, ...)` on a full stdout pipe buffer and will never read EOF from `stdin`. `self.child.wait()` **deadlocks indefinitely**.
  5. Because `BatchReader` is dropped inside `cmd_pre_receive` / `cmd_sync` **before** `_guard` (`bolt-bridge.lock`) is dropped, the exclusive lock is held forever.
- **Impact:** Permanent server-wide deadlock (all subsequent pushes and syncs on both SHA-1 and SHA-256 repos hang indefinitely on `acquire_lock`).
- **Minimal concrete fix:**
  Store `stdout: Option<BufReader<ChildStdout>>` in `BatchReader` and `BatchMktree`. In `Drop::drop`, drop both `self.stdin.take()` and `self.stdout.take()` before `self.child.wait()` (and call `self.take_err()` / `self.child.kill()` on mid-stream protocol/allocation errors in `read_object` and `write_tree`).

---

#### 5. HIGH — `cmd_sync` / `cmd_sync --all --prune` fails or silently skips annotated tags, non-`heads`/`tags` refs, and post-crash commits
- **Location:** `src/bridge.rs` — `cmd_sync`; `src/main.rs` — `"sync"` arm
- **Concrete trigger / exploit scenario:**
  1. **Updating an existing annotated tag (or tree/blob ref):** `repo-a.git` and `repo-b.git` are synced with annotated tag `refs/tags/v1.0`. User force-moves `refs/tags/v1.0` on `repo-a.git` and runs `bolt-bridge sync repo-a.git repo-b.git --all`. Because `bolt-rev` and `refs/bolt/index` only record commits, `lookup_rev_h3(pair.dst.dir(), cd)` returns `None`, and `cmd_sync` aborts with exit code `4` (`cannot map existing peer ref ... back to source repository`).
  2. **Pruning a deleted annotated tag (`sync --all --prune`):** User deletes `refs/tags/v1.0` on `repo-a.git` and runs `bolt-bridge sync repo-a.git repo-b.git --all --prune`. In the prune loop, `let Some(h3) = lookup_rev_h3(pair.dst.dir(), *cd)? else { continue };` silently skips `refs/tags/v1.0`. `cmd_sync` exits `0`, leaving the stale tag on `repo-b.git` and causing `bolt-bridge verify` to fail with exit code `2`.
  3. **Post-crash `post-receive` lockout:** If `post-receive` previously crashed on `src` before updating `src`'s `refs/bolt/index`, `src`'s `bolt-rev` has the commit but `src`'s `refs/bolt/index` does not. `cmd_sync` calls `lookup_index_h3(..., src_idx, h3)` -> `None`, causing updates to wedge with exit code `4` and `--prune` to silently skip deletions.
  4. **`--ref` outside `refs/heads` / `refs/tags`:** Running `bolt-bridge sync src.git dst.git --ref refs/notes/commits` when `refs/notes/commits` already exists on `dst` fails with exit code `4` because `dst_refs` only calls `list_refs(&["refs/heads", "refs/tags"])`, treating `cur_dst` as `None`.
  5. **`--prune` with `--ref`:** `bolt-bridge sync src.git dst.git --ref refs/heads/main --prune` is accepted by `src/main.rs` without error and silently ignores `--prune`.
- **Impact:** Breaks `sync` and `sync --all --prune` for annotated tags, non-branch/tag refs, and post-crash recovery, causing either permanent conflict lockouts (exit `4`) or silent repository divergence (exit `0` followed by `verify` exit `2`).
- **Minimal concrete fix:**
  - In `--ref` mode, resolve each ref's `cur_dst` via `pair.dst.resolve_direct_ref(refname)?` rather than only scanning `refs/heads` and `refs/tags`.
  - Allow `cmd_sync` (which already holds the exclusive lock and has observed `cur_dst` directly on `dst`) to use `cur_dst` directly as the `dst` CAS precondition (without requiring a `bolt-rev` -> `src_idx` round-trip that cannot represent annotated tags/trees/blobs or recover from `src_idx` lag), and do not silently `continue` in `--prune`.
  - Reject `--prune` when `--all` is not set (exit `1`).

---

#### 6. MEDIUM — Crashed `post-receive` leaves commits permanently unindexed in `refs/bolt/index`, causing signed-commit lineage divergence on reverse pushes
- **Location:** `src/bridge.rs` — `update_local_index_for_updates` and `BridgeSession::resolve_peer_commit`
- **Concrete trigger / exploit scenario:**
  1. Client pushes a GPG-signed commit `B_signed` (parent `A`) on `refs/heads/main` to `repo-a.git` (SHA-1).
  2. `pre-receive` strips `gpgsig`, writes unsigned `B'` to `repo-b.git` (SHA-256), records `B_signed -> H3` in `repo-a.git`'s `bolt-rev`, records `H3 -> B'` in `repo-b.git`'s `refs/bolt/index`, and advances `repo-b.git`'s `refs/heads/main` to `B'`.
  3. `git-receive-pack` advances `repo-a.git`'s `refs/heads/main` to `B_signed`, then `post-receive` crashes (OOM/SIGKILL/power loss) before updating `repo-a.git`'s `refs/bolt/index`.
  4. Subsequent pushes on `repo-a.git` run `git rev-list <old>..<new>` in `update_local_index_for_updates`, which never backfills `B_signed` (and also silently skips indexing via `let Ok(out) = ... else { continue }` whenever `old` is a blob/tree).
  5. A client then pushes a new branch `refs/heads/feat` to `repo-b.git` (`old_oid = None`, `new_oid = C'` with parent `B'`).
  6. `pre-receive` on `repo-b.git` calls `resolve_peer_commit(B')`: `H3` is missing from `repo-a.git`'s `refs/bolt/index`, so `port_commit_graph` re-translates `B'` back to SHA-1, creating an **unsigned duplicate commit `B_unsigned != B_signed`** on `repo-a