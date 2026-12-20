### Audit Report — Partition `p01-bridge-git-cli` (`bolt-bridge` `v0.3.0`, commit `f7e7d8dfb5bda57ce504078c78fd73e622d738bd`)

Reviewed files: `src/lib.rs`, `src/error.rs`, `src/git.rs`, `src/bridge.rs`, `src/main.rs`, `SPEC.md`, `SECURITY.md`.
*(Note: `src/translate.rs`, `src/migrate.rs`, `src/store.rs`, and `tools/mirror_ci.py` were not part of this partition.)*

---

#### 1. Tautological tree/blob parity verification & unverified `bolt-obj-b3` writes in `BridgeSession`
- **Severity:** `HIGH`
- **Exact location:** `src/bridge.rs:264-266` (`BridgeSession::port_blob`), `src/bridge.rs:344-352` (`BridgeSession::port_tree_delta`), `src/bridge.rs:423-438` (`BridgeSession::port_commit_graph`)
- **Concrete trigger / exploit scenario:**
  1. During `pre-receive` or `sync`, `port_commit_graph` translates a commit's tree via `self.port_tree_delta(parsed.tree, base_st, base_dt)?`.
  2. Inside `port_tree_delta` (lines 345–352), `b3` is computed from `src`'s tree entries (`canon_entries`), and then immediately inserted into `self.dst_tree_b3` and `self.new_dst_obj` under `dst_tree_oid`:
     ```rust
     self.dst_tree_b3.insert(dst_tree_oid, b3);
     self.new_src_obj.push((src_tree, b3));
     self.new_dst_obj.push((dst_tree_oid, b3));
     ```
     Similarly, `port_blob` (lines 264–266) inserts `src`'s blob digest `b3` directly into `self.dst_blob_b3` and `self.new_dst_obj` under `dst_oid`.
  3. Immediately after `port_tree_delta` returns `(dst_tree, src_tree_b3)`, `port_commit_graph` (lines 424–433) calls `compute_tree_b3` on `dst_tree`, passing `&mut self.dst_blob_b3` and `&mut self.dst_tree_b3`.
  4. Because `dst_tree` was just inserted into `self.dst_tree_b3` with `src_tree_b3`, `compute_tree_b3` hits the in-memory cache and returns `src_tree_b3` without ever reading `dst_tree` or any newly written child trees/blobs back from `self.dst_reader`.
- **Impact:** Violates `SPEC.md` §1 Invariant 3 ("Every bridged tree and commit MUST independently compute the exact same 256-bit canonical BLAKE3 H3 digest on both sides (`VerifiedCommit`) before any ref advances"). The `src_tree_b3 == dst_tree_b3` check in `VerifiedCommit::verify` is tautological for all newly translated trees/blobs. Any discrepancy introduced when writing to `dst` (e.g., octal mode normalization such as leading-zero modes stripped by `git mktree`, or a corrupted/unexpected destination object) is not detected before advancing peer refs, and `src`'s unverified digest is persisted into `dst`'s `bolt-obj-b3/` shard.
- **Minimal concrete fix:** Remove `self.dst_tree_b3.insert(dst_tree_oid, b3)` and `self.new_dst_obj.push((dst_tree_oid, b3))` from `port_tree_delta` (and `self.dst_blob_b3.insert(dst_oid, b3)` / `self.new_dst_obj.push((dst_oid, b3))` from `port_blob`). Let the subsequent `compute_tree_b3` call on `dst_tree` independently read the written objects back from `self.dst_reader` and populate `self.dst_tree_b3`, `self.dst_blob_b3`, and `self.new_dst_obj`.

---

#### 2. `cmd_sync` fails on annotated tag updates, silently skips annotated tag `--prune`, and wedges after a crashed `post-receive`
- **Severity:** `HIGH`
- **Exact location:** `src/bridge.rs:688-719` (`cmd_sync`)
- **Concrete trigger / exploit scenario:**
  1. For every existing peer ref (`cur_dst = Some(cd)`) that differs from `src` (or is absent from `src` under `--all --prune`), `cmd_sync` attempts to map `cd` back to `old_src` exclusively via `lookup_rev_h3(pair.dst.dir(), cd)` followed by `lookup_index_h3(..., src_idx, h3)`.
  2. **Annotated tags (and tree/blob refs):** Only commits are recorded in `bolt-rev/` and `refs/bolt/index`.
     - Force-updating an existing annotated tag on `src` and running `bolt-bridge sync src dst --all` (or `--ref refs/tags/<tag>`) always fails `lookup_rev_h3` and returns `BridgeError::conflict` (exit `4`).
     - Deleting an annotated tag on `src` and running `bolt-bridge sync src dst --all --prune` hits `let Some(h3) = lookup_rev_h3(...)? else { continue };` (line 710) and silently skips pruning the tag on `dst`.
  3. **Post-crash `post-receive` lag:** If a previous push to `src` updated `dst` in `pre-receive` but `src`'s `post-receive` crashed before updating `src`'s `refs/bolt/index`, then `lookup_index_h3(src, src_idx, h3)` returns `None`. Subsequent `bolt-bridge sync src dst --all` fails with exit `4` on updates and silently skips deletions under `--prune`.
- **Impact:** Annotated tags cannot be force-updated or pruned via `sync`, leaving paired repos out of parity (subsequent `bolt-bridge verify` fails with exit `2`). Crashed `post-receive` hooks wedge `sync` until manual intervention.
- **Minimal concrete fix:** Since `cmd_sync` holds the exclusive bridge lock and reads `cur_dst` directly from `dst`, pass the peer's observed `expected_old_dst: Option<GitOid>` directly into the atomic transaction (e.g., via an internal `SyncOp` or `execute_sync_batch`) rather than round-tripping `cur_dst -> bolt-rev -> src refs/bolt/index -> expected_old_dst`.

---

#### 3. CAS bypass in `BridgeSession::execute_batch` when `upd.old_oid` is `Some(_)` and `current_dst` is `None`
- **Severity:** `MEDIUM`
- **Exact location:** `src/bridge.rs:153-169` (`BridgeSession::resolve_expected_peer_oid`), `src/bridge.rs:475-487` (`BridgeSession::execute_batch`)
- **Concrete trigger / exploit scenario:**
  1. Suppose `src` has an annotated tag `refs/tags/v1` at `T1_src` (or a commit ref not present in `dst`'s `refs/bolt/index`), while `dst` does **not** have `refs/tags/v1` (`current_dst == None`).
  2. A client force-updates `refs/tags/v1` on `src` (`old_oid = Some(T1_src)`, `new_oid = Some(T2_src)`).
  3. In `execute_batch`:
     - `current_dst` is `None`.
     - `resolve_expected_peer_oid(T1_src, None)` checks `src_rev_cache` (returns `None` for tags/trees/blobs, or misses `dst_idx` for unindexed commits), then hits `let Some(cd) = current_dst else { return Ok(None); };` and returns `Ok(None)`.
     - Line 480 evaluates `if current_dst != expected_old_dst` (`None != None`), which is `false`.
  4. CAS succeeds and `dst` creates `refs/tags/v1` at `T2_dst`.
- **Impact:** Violates `SPEC.md` §1 Invariant 1 ("Every updated or deleted ref MUST match its expected pre-update state on the peer before any peer ref changes"). Updating a ref that exists on `src` but is missing on `dst` bypasses CAS instead of failing with `BridgeError::conflict` (exit `4`).
- **Minimal concrete fix:** In `execute_batch`, reject whenever `upd.old_oid.is_some()` and `expected_old_dst.is_none()`:
  ```rust
  if current_dst != expected_old_dst || (upd.old_oid.is_some() && expected_old_dst.is_none()) {
      return Err(BridgeError::conflict(...));
  }
  ```

---

#### 4. Crashed `post-receive` causes history fork & index overwrite when a new branch/merge on the peer builds on a `gpgsig`-signed commit
- **Severity:** `MEDIUM`
- **Exact location:** `src/bridge.rs:136-149` (`BridgeSession::resolve_peer_commit`), `src/bridge.rs:357-449` (`BridgeSession::port_commit_graph`)
- **Concrete trigger / exploit scenario:**
  1. Client A pushes a `gpgsig`-signed commit `C1` on `refs/heads/main` to `R1`. `R1`'s `pre-receive` strips `gpgsig`, writes unsigned `C1'` to `R2`, persists `C1 -> H3` in `R1/bolt-rev/`, `C1' -> H3` in `R2/bolt-rev/`, and updates `R2`'s `refs/heads/main` + `refs/bolt/index`.
  2. `R1`'s `post-receive` crashes before updating `R1`'s `refs/bolt/index` (so `R1`'s `refs/bolt/index` lacks `H3 -> C1`, even though `R1/bolt-rev/` has `C1 -> H3`).
  3. Client B pushes a new branch `refs/heads/feature` (`old_oid = None`, `new_oid = Some(C2')`, parent `C1'`) to `R2`.
  4. Because `old_oid` is `None`, `resolve_expected_peer_oid` is not called for `C1'`. `port_commit_graph(C2')` calls `resolve_peer_commit(C1')`, which finds `H3` in `R2/bolt-rev/` but misses in `R1`'s `refs/bolt/index`, returning `Ok(None)`.
  5. `port_commit_graph` therefore re-translates `C1'` (unsigned) back into `R1`, creating a distinct commit `C1_unsigned != C1` with the same `H3`, parents `C2` on `C1_unsigned`, and writes `(H3, C1_unsigned)` into `R1`'s `refs/bolt/index`.
- **Impact:** Forks commit ancestry on `R1` (`refs/heads/main` points to `C1` while `refs/heads/feature` descends from `C1_unsigned`, breaking merge-base computation) and overwrites `H3`'s canonical mapping in `R1`'s `refs/bolt/index`.
- **Minimal concrete fix:** When `resolve_peer_commit` finds `h3` in `src`'s `bolt-rev/` (meaning the commit was already bridged) but misses in `dst`'s `refs/bolt/index`, reconcile `dst`'s missing `refs/bolt/index` entries from `dst`'s `bolt-rev/` shards (or current `dst` refs) before falling back to re-translation, so `C1'` resolves to the existing `C1` on `R1`.

---

#### 5. Pipe deadlock in `BatchReader::drop` on mid-stream error
- **Severity:** `MEDIUM`
- **Exact location:** `src/git.rs:384-439` (`BatchReader::read_object`, `BatchReader::drop`)
- **Concrete trigger / exploit scenario:**
  1. `BatchReader::read_object` writes an OID to `git cat-file --batch`'s `stdin` and then returns `Err(...)` before consuming the full object payload from `stdout` (e.g., `oversized or truncated cat-file --batch header`, `bad object size`, or `buf.try_reserve` failure on a large object whose size exceeds the OS pipe buffer).
  2. When `BatchReader` is dropped, `Drop::drop` closes `self.stdin` and calls `self.child.wait()` **while `self.stdout` is still open** (struct fields are only dropped after `Drop::drop` returns).
  3. Because `git cat-file --batch` is blocked in `write(1, ...)` on a full stdout pipe, it never loops back to read EOF from `stdin` and never receives `EPIPE`/`SIGPIPE`, so `self.child.wait()` hangs indefinitely.
- **Impact:** Deadlocks the `bolt-bridge` process while holding the exclusive advisory lock (`bolt-bridge.lock`), wedging all subsequent pushes and syncs across both repositories.
- **Minimal concrete fix:** Wrap `stdout` in `Option<BufReader<ChildStdout>>` in `BatchReader` (and `BatchMktree`) and call `drop(self.stdout.take());` before `self.child.wait()` in `Drop::drop` (and/or call `self.take_err()` before returning `Err` in `read_object`).

---

### Categories with No Defects Found in This Partition
- **`src/lib.rs`, `src/error.rs`, `src/main.rs`:** No defects found; `#![forbid(unsafe_code)]`, exit code mappings (`0/1/2/3/4`), hook shell quoting (`shell_quote`), and CLI argument handling are sound.
- **Subprocess environment scrubbing (`src/git.rs:build_git_cmd`):** `GIT_*` variables and quarantine paths are properly isolated between `src` (`with_quarantine`) and `dst`.
- **Packfile v2 migrator (`src/migrate.rs`), reverse stores (`src/store.rs`), object translation (`src/translate.rs`), `tools/mirror_ci.py`:** Not included in this partition.