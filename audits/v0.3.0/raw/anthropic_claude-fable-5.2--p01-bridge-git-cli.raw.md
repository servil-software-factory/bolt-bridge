# bolt-bridge v0.3.0 pre-release audit — partition p01-bridge-git-cli

**Scope.** The partition contained `src/lib.rs`, `src/error.rs`, `src/git.rs`, `src/bridge.rs`, `src/main.rs`, `SPEC.md` and `SECURITY.md`. It did not contain `src/translate.rs`, `src/migrate.rs`, `src/store.rs` or `tools/mirror_ci.py`, so category 3, category 4 and the translation half of category 2 are unaudited, not clean.

**Method.** This is a static read; nothing was built or run. Locations are given by function because I can't produce reliable line numbers from the paste. Findings that depend on code outside the partition say so.

---

## Category 1 — Linearizability, CAS, crash atomicity

### F1. CRITICAL — `refs/bolt/index` is client-writable and trusted without verification
**Location:** `bridge.rs` `execute_batch` (`if upd.refname == INDEX_REF { continue; }`), `resolve_peer_commit`, the early return in `port_commit_graph`, and `cmd_sync`.

**Trigger:**
1. The attacker has ordinary push access and gets a commit `E` into the SHA-1 repo on any throwaway ref.
2. The attacker runs `git push -f sha1 crafted:refs/bolt/index`, where `crafted` is a GBIX v2 commit mapping `H3(P) → E` for an existing commit `P`.
3. `pre-receive` skips the ref and exits 0, so Git accepts it. SPEC §3.1 documents this as "ignored".
4. Anyone pushes a new branch at `P'` (the SHA-256 twin of `P`) to the SHA-256 side.
5. `old_oid` is `None`, so `commit_map` is empty. `resolve_peer_commit` reads the source `bolt-rev` to get the H3, looks it up in the poisoned index, and gets `E`.
6. `port_commit_graph` returns `E` immediately and the peer ref is set to `E`. No check is made.

The same lookup supplies non-tip and merge parents, so the translated commit's parent becomes `E`. `VerifiedCommit` receives the source-derived `parent_h3s` and passes.

Nothing at these call sites checks that the destination `bolt-rev[peer_oid]` equals the H3. I can't see whether `lookup_index_h3` does so internally.

Two variants:
- Deleting the index ref makes every later cross-side push re-translate history.
- Pushing to it repeatedly races the legitimate index CAS and gives other users spurious exit-4 conflicts.

**Impact:** SPEC invariant 3 is bypassed. The two repos serve different content under the same ref name, and the bridge reports success.

**Fix:**
- Reject any client update under `refs/bolt/`, compared case-insensitively for macOS and Windows filesystems.
- After every index lookup, require `dst_rev_cache.lookup(peer_oid) == Some(h3)`.

### F2. CRITICAL — the peer is committed before the source, with no rollback, and `old` is client-supplied
**Location:** `bridge.rs` `cmd_pre_receive` / `execute_batch`; this is architectural.

`pre-receive` commits the peer transaction, exits and releases the lock. Only then does `receive-pack` migrate the quarantine and update the local refs. Nothing reconciles the two if the local update fails. Stock ways it fails:
- `receive.denyNonFastForwards` or `receive.denyDeletes` on the receiving repo. These are checked after `pre-receive`.
- An `update` hook declining, a local ref-lock failure, or `receive-pack` being killed.
- One ref of a non-atomic multi-ref push failing locally. The peer got all N refs; the source got N-1.

A client can also force the failure. The `old` value on hook stdin is what the client sent, and Git only checks it in the ref transaction after `pre-receive`. The hook never compares it with the real source ref. As I recall Git's `receive-pack`, this is how it behaves, but confirm it.

**Trigger (forged `old`):**
1. Push `S1`, a commit carrying a junk `gpgsig` header, to `main`.
2. Push its signature-stripped twin `S1'` to a side ref. It has the same H3 and the same peer `D1`.
3. With a custom client, send `S1' S2 refs/heads/main`.
4. The peer CAS passes, because `bolt-rev[S1']` equals `bolt-rev[D1]`. The peer moves to `D2`.
5. The local transaction fails with "is at S1 but expected S1'".

This relies on H3 ignoring `gpgsig`, which the design requires.

**Impact:** Permanent split-brain on that ref. Every later push to either side fails with exit 4 until an admin intervenes. This breaks invariants 1 and 2 and the "no wedge" property.

A smaller consequence of the same window: `sync --all --prune` running between peer commit and local commit can delete a just-created peer branch.

**Fix:**
- In `pre-receive`, require `src.resolve_direct_ref(ref) == upd.old_oid`.
- Write an intent journal before the peer transaction and clear it in `post-receive`. On every lock acquisition, reconcile any outstanding journal by rolling the peer back with CAS if the source never advanced.
- Refuse to install when `denyNonFastForwards`, `denyDeletes` or an `update` hook is present, or pre-evaluate those policies in the hook.

### F3. HIGH — index lag after a failed or late `post-receive` creates twin commits and wedges `sync`
**Location:** `bridge.rs` `cmd_post_receive`, `resolve_peer_commit`, `cmd_sync`.

The receiving repo's own index is written only by `post-receive`. The doc comment on `resolve_expected_peer_oid` claims immunity to lag, but that holds only for the old tip.

**Trigger:**
1. A push of signed commit `S1` lands on the SHA-1 side. `post-receive` dies, or simply hasn't acquired the lock yet.
2. A SHA-256 push creates a branch whose parent is `D1`.
3. `resolve_peer_commit(D1)` misses in the SHA-1 index, so `D1` is re-translated to `S1'`. `S1'` differs from `S1` because the signature was stripped.
4. The index now maps `H3 → S1'`, and the new SHA-1 branch descends from `S1'`.

**Impact:**
- The two sides have different graph shapes and merge bases.
- The late `post-receive` then tries to add `H3 → S1`. What happens depends on `build_index_commit`, which I can't see.
- `cmd_sync` hits "cannot map existing peer ref" (exit 4) for the same reason.
- `cmd_sync` returns early when `updates.is_empty()`, so it never repairs the index.

**Fix:** Keep a local H3→OID forward shard on both sides, written in `pre-receive` alongside `bolt-rev`. Resolve from that and treat `refs/bolt/index` as publish-only. Make `sync` backfill the index before its early return.

### F4. MEDIUM — `sync` edge cases
**Location:** `bridge.rs` `cmd_sync`; `main.rs` `"sync"` arm.

- **Annotated tags can't be moved.** The reverse mapping uses `lookup_rev_h3`, which covers commits only. A changed annotated tag ref always fails with exit 4 and a misleading "run migrate" message.
- **Prune silently skips.** `--prune` uses `else { continue }` for anything it can't map, including every annotated tag. It exits 0 with stale peer refs left behind.
- **Missing `--ref` succeeds.** A `--ref` that doesn't exist on the source, or is a symref, is dropped silently. The output is "synced 0 updated", exit 0.
- **`--ref --prune` is ignored.** `--prune` without `--all` does nothing and gives no error.
- **Refs outside heads/tags always conflict.** `dst_refs` lists only `refs/heads` and `refs/tags`. For `--ref refs/notes/x`, `cur_dst` is `None`, then `execute_batch` sees the real ref and returns exit 4 every time, even when in sync.

**Fix:** Map tags through `tags_canonically_equal` or a tag shard. Fail, or at least report, on unmappable or missing refs. Reject `--prune` without `--all`. Resolve `cur_dst` with `resolve_direct_ref` in `--ref` mode.

### F5. LOW — the lock path is not persisted
**Location:** `git.rs` `default_lock_path`; `bridge.rs` `cmd_init_pair`.

`init-pair --lock /x` bakes `/x` into the hooks. A later `sync` or `migrate` without `--lock` takes `<sha1>/bolt-bridge.lock` instead, so it has no mutual exclusion with the hooks.

**Fix:** Store the path in repo config, for example `bolt.lockfile`, and have every command read it.

### F6. LOW — conflict classification relies on stderr substrings
**Location:** `git.rs` `update_refs_atomic`.

"cannot lock ref" also matches directory/file conflicts and stale `.lock` files. Those are reported as exit 4 with "pull & rebase" advice. The tested string also includes the repo path, so a path containing "is at" turns every failure into exit 4.

**Fix:** Test only Git's stderr, and match the specific "is at … but expected" and "reference already exists" forms.

---

## Category 2 — Cryptographic parity

### F7. HIGH — the destination-side tree digest is tautological and parent H3s are shared
**Location:** `bridge.rs` `port_tree_delta`, `port_blob`, `port_commit_graph`, `port_target`.

- **Pre-seeded memo.** `port_tree_delta` inserts the source-derived digest into `dst_tree_b3[dst_tree_oid]`, and `port_blob` does the same for `dst_blob_b3`. `port_commit_graph` then calls `compute_tree_b3` on the destination with those same maps. Unless `compute_tree_b3` ignores its memo for the root (it is in `translate.rs`, which I can't see), it returns the seeded value. `VerifiedCommit` then compares a value with itself.
- **One parent list.** A single `parent_h3s` vector is passed for both sides. Destination parents are never hashed independently.
- **Unverified reuse.** Unchanged entries reuse `bdoid` from the base pairing without reading it. One branch pushes `(bdoid, source_digest)` into `new_dst_obj`, so the unverified value is persisted and later trusted through `dst_obj_cache`.
- **No check for bare trees, blobs and tags.** A ref or tag pointing directly at a tree or blob goes through `port_target` with no destination-side recomputation.

**Trigger:** F1 is one. Another is a source tree with a zero-padded mode such as `040000`. `mk_canon_entry` is given `mode_raw`, but `mktree` rewrites the mode as `40000`. If the canonical form includes the raw mode bytes, the live bridge passes and a later `verify` fails with exit 2.

**Impact:** Invariant 3 ("independently compute … on both sides") does not hold on the hot path.

**Fix:** Don't seed the destination memos from the source. Compute the destination tree with fresh maps and no cache for new objects. Derive destination parent H3s from the destination side. Verify tree, blob and tag targets as well.

### F8. MEDIUM — `compute_commit_h3` bypasses the hardened `Repo` wrapper
**Location:** `bridge.rs` `compute_commit_h3` (`GitRepo::open(Some(repo.dir()))`).

This path ignores `build_git_cmd`, so there is no environment scrub, no `--no-replace-objects` and no per-repo quarantine choice. The effects depend on git-bolt's `GitRepo`, which is outside the partition:
- Inside `pre-receive`, the process environment has `GIT_OBJECT_DIRECTORY` pointing at the source quarantine. The call for the peer in the `resolve_expected_peer_oid` fallback would then read the wrong object store and fail with exit 1.
- The hook bridges any `refs/*`, including `refs/replace/*`. A client-pushed replace ref could change what `verify` hashes.
- `From<BoltError>` maps every git-bolt failure to exit 1, including any that are really verification or store failures.

**Fix:** Run git-bolt through a scrubbed environment, or scrub the process environment once at hook start and pass quarantine explicitly. Reject `refs/replace/*`.

### F9. MEDIUM — `hash-object` without `--literally` rejects historical commits and tags
**Location:** `bridge.rs` `port_commit_graph`, `port_target`.

As I recall, Git 2.40 and later run a strict fsck in `hash-object`, so a commit with a bad timezone or a missing space before the email is refused. The source repo accepts such commits because `receive.fsckObjects` is off by default. Confirm against the Git versions you support.

**Impact:** Any push or sync whose range includes such a commit fails with exit 1. This contradicts "preserved verbatim".

**Fix:** Write with `--literally`, or use a loose-object or `fast-import` writer, and rely on the bridge's own parser.

### F10. LOW — `verify` gaps
**Location:** `bridge.rs` `cmd_verify_parity`; `git.rs` `list_refs`.

- **False positive.** It takes no lock, so a push between the two ref listings, or in the F2 window, gives a spurious exit 2.
- **False negative (scope).** It checks only `refs/heads` and `refs/tags`, while the hooks bridge all of `refs/*`.
- **False negative (names).** Ref names go through `from_utf8_lossy`. Two distinct non-UTF-8 names collapse to one map key.

**Fix:** Take the lock and retry once on mismatch. Cover every bridged namespace. Handle ref names as bytes.

---

## Category 3 — Packfile migrator
Not reviewable; `src/migrate.rs` was not in the partition.

## Category 4 — Reverse stores and GBIX
`src/store.rs` was not in the partition. One finding from `git.rs` affects it.

### F11. MEDIUM — `atomic_write_bytes` is not durable
**Location:** `git.rs` `atomic_write_bytes`.

`File::flush` is a no-op, and there is no `sync_all` on the file or the parent directory. After power loss the rename can survive with empty or partial contents. A shard then fails its checksum (exit 3) on every push until rebuilt. An empty hook file fails to exec, so every push to that repo is rejected.

**Fix:** Call `f.sync_all()` before the rename and fsync the parent directory after it.

---

## Category 5 — Subprocess, OS, CLI

I found no command, flag or shell injection. All subprocess arguments are passed as argv; `shell_quote` is correct; ref names are forced under `refs/` and checked; revision ranges are hex.

### F12. MEDIUM — `BatchReader::drop` can deadlock while holding the bridge lock
**Location:** `git.rs` `read_object`, `impl Drop for BatchReader`.

**Trigger:** `read_object` returns early with payload unread. This happens when `try_reserve` fails on a blob larger than the memory limit, or when `usize::try_from` fails on a 32-bit build. `cat-file` is then blocked writing to a full stdout pipe. `Drop` closes stdin and calls `wait()`, which never returns. The session is dropped inside `execute_batch` while `_guard` is still live.

**Impact:** One oversized push hangs every later push on both repos.

**Fix:** On any error path, and in `Drop`, kill the child or drop `stdout` before `wait()`.

### F13. MEDIUM — unbounded recursion and memory
**Location:** `bridge.rs` `port_tree_delta`; `git.rs` `read_object`, `run_git_raw`.

- `port_tree_delta` recurses once per tree level. A deeply nested tree overflows the stack, and the process aborts with an exit code outside 0–4.
- Blobs are fully buffered and then copied again by `inp.to_vec()`.
- One `hash-object` process is spawned per blob, commit and tag, all under the global lock.

**Fix:** Add a depth cap or an explicit stack. Stream blobs. Use one long-lived writer process.

### F14. LOW — smaller boundary issues
- **Hook install window** (`cmd_init_pair`). The file is renamed into place and then chmod-ed. During `--force` on a live server the hook is briefly non-executable, Git skips it, and a push bypasses the bridge. Set the mode on the temp file before the rename.
- **Windows UNC paths** (`strip_windows_verbatim_prefix`). `\\?\UNC\srv\share` becomes the relative path `UNC\srv\share`. `normalize_hook_path` also uses a lossy `display()`.
- **`post-receive` cost and errors** (`update_local_index_for_updates`). Every new ref runs a full-history `rev-list` under the lock. `rev-list` failures are swallowed with `else { continue }`. Non-UTF-8 hook input makes `read_to_string` fail, so the index update is skipped.
- **Environment scrub is a denylist** (`build_git_cmd`). `GIT_SHALLOW_FILE`, `GIT_GRAFT_FILE` and `GIT_EXEC_PATH` pass through. The `git init` and `rev-parse --git-dir` calls are not scrubbed at all.
- **Symlink checks are check-then-open** (`acquire_lock`, `atomic_write_bytes`). There is no `O_NOFOLLOW`, and only the immediate parent is checked. A symlinked lock or hook also yields exit 3, which the spec reserves for stores.
- **Temp directory** (`TempDir::create`). It is chmod-ed after creation. Create it with mode 0700.
- **Error text.** Hook errors sent to clients include server filesystem paths.

---

## Priorities
F1 and F2 should block the release, because each lets an ordinary pusher break the core guarantee. F7 is what lets F1 pass verification, so fix it together with them. F3, F12 and F9 are the next most likely to cause production incidents.