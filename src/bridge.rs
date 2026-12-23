//! Linearizable multi-ref bidirectional bridge engine (`BridgeSession`), hooks (`pre-receive`,
//! `post-receive`), complete crash-safe `init-pair`, unified `sync`, independent O(H) `verify`,
//! and `status`.

use crate::error::BridgeError;
use crate::git::{
    BatchReader, RefState, RefTxOp, Repo, RepoPair, acquire_lock, atomic_write_bytes, atomic_write_executable, is_reserved_bridge_ref, opposite_format,
    refuse_symlink, strip_windows_verbatim_prefix,
};
use crate::store::{
    DigestCache, DigestEntry, ObjKind, all_bridged_commits, build_index_commit, count_digest_entries, current_index, index_or_new, lookup_index_all, rows_of,
    save_digest_entries,
};
use crate::translate::{
    MAX_TAG_DEPTH, MAX_TREE_DEPTH, TreeMode, VerifiedCommit, commits_own_bytes_match_compat, compute_commit_b3, compute_tree_b3, encode_raw_tree,
    extract_mergetag_targets, fail_submodule, hash_tree, parse_commit_raw, parse_raw_tree, parse_tag_raw, peel_tag_to_commit, rewrite_commit_bytes,
    rewrite_tag_bytes, tag_roundtrips, tags_match_compat, tags_match_compat_dir,
};
use git_bolt::canonical::{Target, hash_file};
use git_bolt::chain::Verifier as GbVerifier;
use git_bolt::digest::{B3Digest, Digest, Format as GbFormat, Scope as GbScope};
use git_bolt::git::{GitOid, GitRepo, ObjectFormat, resolve_real_git as gb_resolve_real_git};
use git_bolt::index::{INDEX_REF, IndexRow};
use git_bolt::text::sanitize_for_tty;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

const HOOK_MARKER: &str = "# managed by bolt-bridge";

/// One ref update line from `pre-receive` or `post-receive`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefUpdate {
    pub old_oid: Option<GitOid>,
    pub new_oid: Option<GitOid>,
    pub refname: String,
}

/// Checked ref selection for `sync`: makes `--all` + `--ref` and `--prune` without `--all` unwriteable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RefSelection {
    All { prune: bool },
    Named(Vec<String>),
}

/// Summary of a bridged batch or `sync` run.
#[derive(Clone, Debug, Default)]
pub struct BridgeStats {
    pub refs_updated: usize,
    pub refs_deleted: usize,
    pub commits_translated: usize,
    pub trees_translated: usize,
    pub blobs_translated: usize,
    pub tags_translated: usize,
}

/// Summary of an independent parity verification run.
#[derive(Clone, Debug)]
pub struct VerifyStats {
    pub refs_checked: usize,
}

/// Hook installation state reported by `status`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HookState {
    Managed,
    Foreign,
    Missing,
}

impl HookState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Managed => "managed",
            Self::Foreign => "foreign",
            Self::Missing => "missing",
        }
    }
}

/// Status summary for one side of a bridged pair.
#[derive(Clone, Debug)]
pub struct RepoStatus {
    pub path: String,
    pub format: String,
    pub branch_count: usize,
    pub tag_count: usize,
    pub has_index: bool,
    pub digest_shards: usize,
    pub digest_entries: usize,
    pub pre_receive: HookState,
    pub post_receive: HookState,
}

/// Parse standard Git `pre-receive` / `post-receive` stdin lines: `<old> <new> <refname>`.
/// Strips only trailing `\r`/`\n` (never `str::trim()`) so valid Git refnames containing
/// Unicode whitespace (such as U+00A0 NBSP) are preserved verbatim.
pub fn parse_hook_lines(input: &str, fmt: ObjectFormat) -> Result<Vec<RefUpdate>, BridgeError> {
    let zero = "0".repeat(fmt.hex_len());
    let mut out = Vec::new();
    for raw_line in input.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, ' ');
        let old_s = parts.next().ok_or_else(|| BridgeError::general("malformed hook line: missing old oid"))?;
        let new_s = parts.next().ok_or_else(|| BridgeError::general("malformed hook line: missing new oid"))?;
        let refname = parts.next().ok_or_else(|| BridgeError::general("malformed hook line: missing refname"))?;
        let old_oid = if old_s == zero { None } else { Some(GitOid::from_hex(old_s, fmt).map_err(BridgeError::general)?) };
        let new_oid = if new_s == zero { None } else { Some(GitOid::from_hex(new_s, fmt).map_err(BridgeError::general)?) };
        out.push(RefUpdate { old_oid, new_oid, refname: refname.to_owned() });
    }
    Ok(out)
}

/// Open a `git_bolt::GitRepo` for parallel multi-worker verification ONLY when `git-bolt`'s
/// resolved `git` executable matches `repo.real_git()` (so explicit `BOLT_BRIDGE_REAL_GIT`
/// overrides are always honored via the pure-`Repo` fallback).
pub(crate) fn open_fast_git_repo(repo: &Repo) -> Option<GitRepo> {
    let gb_git = gb_resolve_real_git().ok()?;
    if repo.real_git() != Path::new("git") {
        let gb_canon = fs::canonicalize(&gb_git).unwrap_or(gb_git);
        let our_canon = fs::canonicalize(repo.real_git()).unwrap_or_else(|_| repo.real_git().to_path_buf());
        if gb_canon != our_canon {
            return None;
        }
    }
    GitRepo::open(Some(repo.dir())).ok()
}

/// Strictly uncached (across runs) canonical object verifier with O(H) in-memory memoization:
/// uses `git-bolt`'s multi-worker parallel `Verifier` whenever `repo.real_git()` matches
/// `git-bolt`'s resolved Git binary, and falls back seamlessly to `Repo`'s scrubbed `BatchReader`
/// when `BOLT_BRIDGE_REAL_GIT` overrides Git to a different executable.
pub(crate) struct CanonicalVerifier<'r> {
    repo: &'r Repo,
    fast: Option<GbVerifier<'r>>,
    reader: BatchReader,
    blob_b3: HashMap<GitOid, B3Digest>,
    tree_b3: HashMap<GitOid, B3Digest>,
    commit_b3: HashMap<GitOid, B3Digest>,
}

impl<'r> CanonicalVerifier<'r> {
    pub(crate) fn new(repo: &'r Repo, fast_repo: Option<&'r mut GitRepo>) -> Result<Self, BridgeError> {
        let fast = fast_repo.map(|r| GbVerifier::new(r, false));
        Ok(Self { repo, fast, reader: repo.reader()?, blob_b3: HashMap::new(), tree_b3: HashMap::new(), commit_b3: HashMap::new() })
    }

    pub(crate) fn repo(&self) -> &'r Repo {
        self.repo
    }

    pub(crate) fn reader_mut(&mut self) -> &mut BatchReader {
        &mut self.reader
    }

    fn digest_loaded(&mut self, oid: GitOid, kind: &str, raw: &[u8]) -> Result<String, BridgeError> {
        match kind {
            "commit" => {
                let d = if let Some(ref mut fast) = self.fast {
                    fast.digest(&oid, GbScope::Commit, GbFormat::B31)
                        .map_err(|e| BridgeError::verification(format!("canonical verify {}: {}", oid.to_hex(), e.message)))?
                } else {
                    compute_commit_b3(&mut self.reader, self.repo.fmt(), oid, &mut self.blob_b3, &mut self.tree_b3, &mut self.commit_b3, None)?
                };
                Ok(format!("commit:{}", Digest::new(d)))
            }
            "tree" => {
                let d = compute_tree_b3(&mut self.reader, self.repo.fmt(), oid, &mut self.blob_b3, &mut self.tree_b3, None)?;
                Ok(format!("tree:{}", Digest::new(d)))
            }
            "blob" => Ok(format!("blob:{}", Digest::new(hash_file(raw)))),
            other => Err(BridgeError::general(format!("unsupported object kind {other:?}"))),
        }
    }

    pub(crate) fn digest_non_tag(&mut self, oid: GitOid) -> Result<String, BridgeError> {
        let (kind, raw) = self.reader.read_object(&oid.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing object {}", oid.to_hex())))?;
        self.digest_loaded(oid, &kind, &raw)
    }
}

/// Strictly uncached pairwise ref verification across SHA-1 and SHA-256:
/// - commits, trees, and blobs verify identical canonical 256-bit BLAKE3 (`git-bolt` 6 `b31`),
/// - annotated tags verify exact Git `compatObjectFormat` header/message/signature parity
///   (catching tampering anywhere in the message, including text after quoted armor markers)
///   and recursively verify their targets up to `MAX_TAG_DEPTH`.
pub(crate) fn verify_ref_pair(
    v1: &mut CanonicalVerifier<'_>,
    oid1: GitOid,
    v2: &mut CanonicalVerifier<'_>,
    oid2: GitOid,
    depth: usize,
) -> Result<Result<(), String>, BridgeError> {
    if depth > MAX_TAG_DEPTH {
        return Err(BridgeError::general(format!("nested annotated tag depth exceeds {MAX_TAG_DEPTH}")));
    }
    let (k1, raw1) = v1.reader_mut().read_object(&oid1.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing object {}", oid1.to_hex())))?;
    let (k2, raw2) = v2.reader_mut().read_object(&oid2.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing object {}", oid2.to_hex())))?;
    if k1 != k2 {
        return Ok(Err(format!("object kind mismatch ({k1} != {k2})")));
    }
    if k1 == "tag" {
        let p1 = parse_tag_raw(&raw1, v1.repo().fmt())?;
        let p2 = parse_tag_raw(&raw2, v2.repo().fmt())?;
        if !tags_match_compat(&p1, &raw1, v1.repo().fmt(), &p2, &raw2, v2.repo().fmt()) {
            return Ok(Err("annotated tag mismatch (headers, message, or signature differ)".to_owned()));
        }
        return verify_ref_pair(v1, p1.target, v2, p2.target, depth + 1);
    }
    let d1 = v1.digest_loaded(oid1, &k1, &raw1)?;
    let d2 = v2.digest_loaded(oid2, &k2, &raw2)?;
    if d1 != d2 {
        return Ok(Err(format!("canonical digest mismatch ({d1} != {d2})")));
    }
    Ok(Ok(()))
}

/// Per-repository state inside `BridgeSession`.
struct Side {
    reader: BatchReader,
    cache: DigestCache,
    blob_b3: HashMap<GitOid, B3Digest>,
    tree_b3: HashMap<GitOid, B3Digest>,
    commit_b3: HashMap<GitOid, B3Digest>,
    pending_b3: Vec<DigestEntry>,
}

impl Side {
    fn open(repo: &Repo) -> Result<Self, BridgeError> {
        Ok(Self {
            reader: repo.reader()?,
            cache: DigestCache::new(repo),
            blob_b3: HashMap::new(),
            tree_b3: HashMap::new(),
            commit_b3: HashMap::new(),
            pending_b3: Vec::new(),
        })
    }
}

/// Crash-only journal of in-flight `pre-receive` ref transitions (`<sha1-repo>/bolt-bridge.pending`),
/// always accessed under `bolt-bridge.lock`. Distinguishes genuine same-side retries of a half-applied
/// push from concurrent opposite-side pushes landing between `pre-receive` and local `git-receive-pack` commit.
#[derive(Clone, Debug, Default)]
struct PendingJournal {
    path: PathBuf,
    entries: Vec<PendingEntry>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PendingEntry {
    origin: ObjectFormat,
    old_oid: Option<GitOid>,
    new_oid: Option<GitOid>,
    refname: String,
}

impl PendingJournal {
    fn load(pair: &RepoPair) -> Result<Self, BridgeError> {
        let path = pair.sha1().dir().join("bolt-bridge.pending");
        refuse_symlink(&path)?;
        let mut entries = Vec::new();
        if path.exists() {
            let text = fs::read_to_string(&path).map_err(|e| BridgeError::corrupt_store(format!("read {}: {e}", path.display())))?;
            for line in text.lines() {
                if line.is_empty() {
                    continue;
                }
                let mut parts = line.splitn(4, '\t');
                let fmt = match parts.next() {
                    Some("sha1") => ObjectFormat::Sha1,
                    Some("sha256") => ObjectFormat::Sha256,
                    _ => return Err(BridgeError::corrupt_store("corrupt bolt-bridge.pending format")),
                };
                let zero = "0".repeat(fmt.hex_len());
                let old_s = parts.next().ok_or_else(|| BridgeError::corrupt_store("corrupt bolt-bridge.pending old_oid"))?;
                let new_s = parts.next().ok_or_else(|| BridgeError::corrupt_store("corrupt bolt-bridge.pending new_oid"))?;
                let refname = parts.next().ok_or_else(|| BridgeError::corrupt_store("corrupt bolt-bridge.pending refname"))?.to_owned();
                let old_oid = if old_s == zero { None } else { Some(GitOid::from_hex(old_s, fmt).map_err(BridgeError::corrupt_store)?) };
                let new_oid = if new_s == zero { None } else { Some(GitOid::from_hex(new_s, fmt).map_err(BridgeError::corrupt_store)?) };
                entries.push(PendingEntry { origin: fmt, old_oid, new_oid, refname });
            }
        }
        Ok(Self { path, entries })
    }

    fn has_same_side(&self, origin: ObjectFormat, upd: &RefUpdate) -> bool {
        self.entries.iter().any(|e| e.origin == origin && e.refname == upd.refname && e.old_oid == upd.old_oid && e.new_oid == upd.new_oid)
    }

    fn has_opposite_side(&self, origin: ObjectFormat, refname: &str) -> bool {
        self.entries.iter().any(|e| e.origin != origin && e.refname == refname)
    }

    fn record_batch(&mut self, origin: ObjectFormat, updates: &[RefUpdate]) -> Result<(), BridgeError> {
        let incoming: HashSet<&str> = updates.iter().map(|u| u.refname.as_str()).collect();
        self.entries.retain(|e| !incoming.contains(e.refname.as_str()));
        for u in updates {
            self.entries.push(PendingEntry { origin, old_oid: u.old_oid, new_oid: u.new_oid, refname: u.refname.clone() });
        }
        self.save()
    }

    fn clear_matching(&mut self, origin: ObjectFormat, updates: &[RefUpdate]) -> Result<(), BridgeError> {
        let before = self.entries.len();
        let done: HashSet<(&str, Option<GitOid>, Option<GitOid>)> = updates.iter().map(|u| (u.refname.as_str(), u.old_oid, u.new_oid)).collect();
        self.entries.retain(|e| !(e.origin == origin && done.contains(&(e.refname.as_str(), e.old_oid, e.new_oid))));
        if self.entries.len() != before {
            self.save()?;
        }
        Ok(())
    }

    fn clear_refs<'a>(&mut self, refnames: impl IntoIterator<Item = &'a str>) -> Result<(), BridgeError> {
        let before = self.entries.len();
        let set: HashSet<&str> = refnames.into_iter().collect();
        self.entries.retain(|e| !set.contains(e.refname.as_str()));
        if self.entries.len() != before {
            self.save()?;
        }
        Ok(())
    }

    fn save(&self) -> Result<(), BridgeError> {
        if self.entries.is_empty() {
            if self.path.exists() {
                let _ = fs::remove_file(&self.path);
            }
            return Ok(());
        }
        let mut buf = String::new();
        for e in &self.entries {
            let zero = "0".repeat(e.origin.hex_len());
            let old_s = e.old_oid.map_or_else(|| zero.clone(), |o| o.to_hex());
            let new_s = e.new_oid.map_or_else(|| zero.clone(), |o| o.to_hex());
            buf.push_str(e.origin.as_str());
            buf.push('\t');
            buf.push_str(&old_s);
            buf.push('\t');
            buf.push_str(&new_s);
            buf.push('\t');
            buf.push_str(&e.refname);
            buf.push('\n');
        }
        atomic_write_bytes(&self.path, buf.as_bytes())
    }
}

/// Stateful per-batch incremental translation & verification session.
struct BridgeSession {
    pair: RepoPair,
    src: Side,
    dst: Side,
    dst_idx_ref: Option<GitOid>,
    dst_idx: Option<GitOid>,
    src_idx_rebuild_rows: Option<Vec<IndexRow>>,
    commit_map: HashMap<GitOid, (GitOid, B3Digest, bool)>,
    verified_pairs: HashSet<(GitOid, GitOid)>,
    mismatch_pairs: HashSet<(GitOid, GitOid)>,
    verified_peer_of: HashMap<GitOid, (GitOid, bool)>,
    in_progress_commits: HashSet<GitOid>,
    tree_map: HashMap<GitOid, (GitOid, B3Digest)>,
    blob_map: HashMap<GitOid, (GitOid, B3Digest)>,
    new_src_idx_rows: Vec<IndexRow>,
    new_dst_idx_rows: Vec<IndexRow>,
    stats: BridgeStats,
}

impl BridgeSession {
    /// Pure read-only initialization: opens streaming readers & caches without mutating either repo.
    fn open(pair: RepoPair) -> Result<Self, BridgeError> {
        let src = Side::open(pair.src())?;
        let dst = Side::open(pair.dst())?;
        let dst_idx_ref = pair.dst().resolve_direct_ref(INDEX_REF)?;
        Ok(Self {
            pair,
            src,
            dst,
            dst_idx_ref,
            dst_idx: None,
            src_idx_rebuild_rows: None,
            commit_map: HashMap::new(),
            verified_pairs: HashSet::new(),
            mismatch_pairs: HashSet::new(),
            verified_peer_of: HashMap::new(),
            in_progress_commits: HashSet::new(),
            tree_map: HashMap::new(),
            blob_map: HashMap::new(),
            new_src_idx_rows: Vec::new(),
            new_dst_idx_rows: Vec::new(),
            stats: BridgeStats::default(),
        })
    }

    fn ensure_dst_index(&mut self) -> Result<GitOid, BridgeError> {
        if let Some(idx) = self.dst_idx {
            return Ok(idx);
        }
        let idx = index_or_new(self.pair.dst(), &mut self.dst.reader)?;
        self.dst_idx = Some(idx);
        Ok(idx)
    }

    /// If `src` carries a legacy `git-bolt <= 5` (`GBIX` v1/v2) `refs/bolt/index`, populate
    /// `src/bolt-b3/` once so existing bridged history is recognized without re-translation.
    fn upgrade_legacy_src_if_needed(&mut self) -> Result<(), BridgeError> {
        if self.src_idx_rebuild_rows.is_none()
            && self.pair.src().resolve_ref_state(INDEX_REF)? != RefState::Absent
            && current_index(self.pair.src(), &mut self.src.reader)?.is_none()
        {
            let rev_list = all_bridged_commits(self.pair.src())?;
            let rows = rows_of(self.pair.src(), &mut self.src.reader, &rev_list)?;
            self.src.cache = DigestCache::new(self.pair.src());
            self.src_idx_rebuild_rows = Some(rows);
        }
        Ok(())
    }

    fn commit_digest_on_dst(&mut self, peer_oid: GitOid) -> Result<B3Digest, BridgeError> {
        match self.dst.cache.lookup(peer_oid, ObjKind::Commit)? {
            Some(d) => Ok(d),
            None => compute_commit_b3(
                &mut self.dst.reader,
                self.pair.dst().fmt(),
                peer_oid,
                &mut self.dst.blob_b3,
                &mut self.dst.tree_b3,
                &mut self.dst.commit_b3,
                Some((&mut self.dst.cache, &mut self.dst.pending_b3)),
            ),
        }
    }

    fn resolve_peer_commit(&mut self, src_oid: GitOid) -> Result<Option<(GitOid, B3Digest, bool)>, BridgeError> {
        if let Some(&mapped) = self.commit_map.get(&src_oid) {
            return Ok(Some(mapped));
        }
        if let Some((digest, cached_peer)) = self.src.cache.lookup_with_peer(src_oid, ObjKind::Commit)? {
            // Always cross-verify any `refs/bolt/index` rows for `digest` on `dst` so a poisoned
            // `refs/bolt/index` fails closed with exit 2 even when `bolt-b3/` holds `peer_oid`
            // (while empty `matches` from `post-receive` lag still resolves via `cached_peer`).
            let dst_idx = self.ensure_dst_index()?;
            let matches = lookup_index_all(&mut self.dst.reader, self.pair.dst().fmt(), dst_idx, digest)?;
            for &idx_oid in &matches {
                let of_peer = self.commit_digest_on_dst(idx_oid)?;
                if of_peer != digest {
                    return Err(BridgeError::verification(format!(
                        "refs/bolt/index says that {} has {}, but it has {}",
                        idx_oid.to_hex(),
                        Digest::new(digest),
                        Digest::new(of_peer)
                    )));
                }
            }
            if let Some(peer_oid) = cached_peer
                && self.dst.reader.read_object(&peer_oid.to_hex())?.is_some_and(|(k, _)| k == "commit")
            {
                let (of_peer, rt) = match self.dst.cache.lookup_with_peer(peer_oid, ObjKind::Commit)? {
                    Some((d, p)) => (d, p == Some(src_oid)),
                    None => (self.commit_digest_on_dst(peer_oid)?, false),
                };
                if of_peer != digest {
                    return Err(BridgeError::verification(format!(
                        "bolt-b3 says that {} pairs with {} ({}), but peer has {}",
                        src_oid.to_hex(),
                        peer_oid.to_hex(),
                        Digest::new(digest),
                        Digest::new(of_peer)
                    )));
                }
                self.commit_map.insert(src_oid, (peer_oid, digest, rt));
                return Ok(Some((peer_oid, digest, rt)));
            }
            for peer_oid in matches {
                if self.objects_match_compat(src_oid, peer_oid)? {
                    let rt = self.verified_peer_of.get(&src_oid).is_some_and(|&(p, r)| p == peer_oid && r)
                        || self.dst.cache.lookup_with_peer(peer_oid, ObjKind::Commit)?.is_some_and(|(_, p)| p == Some(src_oid));
                    self.commit_map.insert(src_oid, (peer_oid, digest, rt));
                    return Ok(Some((peer_oid, digest, rt)));
                }
            }
            return Ok(None);
        }
        // Fallback: exact pairing already proven in this session via `objects_match_compat`
        // (covers repos whose derived `bolt-b3/` shards were cleared on both sides).
        if let Some(&(peer_oid, rt)) = self.verified_peer_of.get(&src_oid)
            && self.dst.reader.read_object(&peer_oid.to_hex())?.is_some_and(|(k, _)| k == "commit")
        {
            let of_peer = self.commit_digest_on_dst(peer_oid)?;
            self.commit_map.insert(src_oid, (peer_oid, of_peer, rt));
            return Ok(Some((peer_oid, of_peer, rt)));
        }
        Ok(None)
    }

    /// Iterative, Θ(V + E), quarantine-safe exact Git `compatObjectFormat` object-pair check
    /// (covering commits, trees, blobs, and annotated tags). Uses verified `bolt-b3/` `peer_oid`
    /// rows (checked for live Git object existence) for O(1) warm short-circuiting, memoizes
    /// both verified matches AND failed chains across refs (avoiding Θ(MN) re-walks on shared
    /// histories), enforces `MAX_TAG_DEPTH` identically to `verify_ref_pair`, and falls back to
    /// raw Git object comparison when `bolt-b3/` is absent, v4-only, or misses.
    fn objects_match_compat(&mut self, root_src: GitOid, root_dst: GitOid) -> Result<bool, BridgeError> {
        if self.verified_pairs.contains(&(root_src, root_dst)) {
            return Ok(true);
        }
        if self.mismatch_pairs.contains(&(root_src, root_dst)) {
            return Ok(false);
        }
        let src_fmt = self.pair.src().fmt();
        let dst_fmt = self.pair.dst().fmt();

        type VerifiedRec = (GitOid, GitOid, ObjKind, Option<B3Digest>, Option<B3Digest>);
        let mut nodes: Vec<(GitOid, GitOid, Option<usize>)> = vec![(root_src, root_dst, None)];
        let mut stack: Vec<(usize, usize, usize)> = vec![(0, 0, 0)];
        let mut seen: HashSet<(GitOid, GitOid)> = HashSet::new();
        let mut newly_verified: Vec<VerifiedRec> = Vec::new();
        let mut all_fwd_ok = true;
        let mut all_rev_ok = true;

        let mark_mismatch = |mismatch_pairs: &mut HashSet<(GitOid, GitOid)>, nodes: &[(GitOid, GitOid, Option<usize>)], start: usize| {
            let mut cur = Some(start);
            while let Some(idx) = cur {
                let (s, d, parent) = nodes[idx];
                if !mismatch_pairs.insert((s, d)) {
                    break;
                }
                cur = parent;
            }
        };

        while let Some((node_idx, tag_depth, tree_depth)) = stack.pop() {
            if tag_depth > MAX_TAG_DEPTH {
                return Err(BridgeError::general(format!("nested annotated tag depth exceeds {MAX_TAG_DEPTH}")));
            }
            if tree_depth > MAX_TREE_DEPTH {
                return Err(BridgeError::general(format!("tree nesting depth exceeds {MAX_TREE_DEPTH}")));
            }
            let (soid, doid, _) = nodes[node_idx];
            if self.mismatch_pairs.contains(&(soid, doid)) {
                mark_mismatch(&mut self.mismatch_pairs, &nodes, node_idx);
                return Ok(false);
            }
            if self.verified_pairs.contains(&(soid, doid)) {
                if !self.dst.cache.lookup_any(doid)?.is_some_and(|c| c.peer == Some(soid))
                    && !self.verified_peer_of.get(&soid).is_some_and(|&(p, rt)| p == doid && rt)
                {
                    all_rev_ok = false;
                }
                continue;
            }
            if !seen.insert((soid, doid)) {
                continue;
            }
            let src_c = self.src.cache.lookup_any(soid)?;
            let dst_c = self.dst.cache.lookup_any(doid)?;
            let src_peer = src_c.and_then(|c| c.peer);
            let dst_peer = dst_c.and_then(|c| c.peer);
            if src_peer == Some(doid) && self.dst.reader.read_object(&doid.to_hex())?.is_some() {
                if dst_peer != Some(soid) {
                    all_rev_ok = false;
                }
                continue;
            }
            if dst_peer == Some(soid) && self.src.reader.read_object(&soid.to_hex())?.is_some() {
                if src_peer != Some(doid) {
                    all_fwd_ok = false;
                }
                continue;
            }
            if src_peer.is_some() && dst_peer.is_some() {
                mark_mismatch(&mut self.mismatch_pairs, &nodes, node_idx);
                return Ok(false);
            }
            if let (Some(sc), Some(dc)) = (src_c, dst_c)
                && sc.kind == ObjKind::Blob
                && dc.kind == ObjKind::Blob
            {
                if sc.digest != dc.digest {
                    mark_mismatch(&mut self.mismatch_pairs, &nodes, node_idx);
                    return Ok(false);
                }
                newly_verified.push((soid, doid, ObjKind::Blob, Some(sc.digest), Some(dc.digest)));
                continue;
            }

            let Some((skind, sraw)) = self.src.reader.read_object(&soid.to_hex())? else {
                mark_mismatch(&mut self.mismatch_pairs, &nodes, node_idx);
                return Ok(false);
            };
            let Some((dkind, draw)) = self.dst.reader.read_object(&doid.to_hex())? else {
                mark_mismatch(&mut self.mismatch_pairs, &nodes, node_idx);
                return Ok(false);
            };
            if skind != dkind {
                mark_mismatch(&mut self.mismatch_pairs, &nodes, node_idx);
                return Ok(false);
            }

            match skind.as_str() {
                "blob" => {
                    if sraw != draw {
                        mark_mismatch(&mut self.mismatch_pairs, &nodes, node_idx);
                        return Ok(false);
                    }
                    let b3 = hash_file(&sraw);
                    newly_verified.push((soid, doid, ObjKind::Blob, Some(b3), Some(b3)));
                }
                "tree" => {
                    let s_entries = parse_raw_tree(&sraw, src_fmt)?;
                    let d_entries = parse_raw_tree(&draw, dst_fmt)?;
                    if s_entries.len() != d_entries.len() {
                        mark_mismatch(&mut self.mismatch_pairs, &nodes, node_idx);
                        return Ok(false);
                    }
                    for (se, de) in s_entries.iter().zip(d_entries.iter()) {
                        if se.mode.is_gitlink() {
                            return Err(fail_submodule(&se.name, se.oid));
                        }
                        if de.mode.is_gitlink() {
                            return Err(fail_submodule(&de.name, de.oid));
                        }
                        if se.mode != de.mode || se.name != de.name {
                            mark_mismatch(&mut self.mismatch_pairs, &nodes, node_idx);
                            return Ok(false);
                        }
                        let child_idx = nodes.len();
                        nodes.push((se.oid, de.oid, Some(node_idx)));
                        stack.push((child_idx, 0, tree_depth + 1));
                    }
                    let sb3 = src_c.filter(|c| c.kind == ObjKind::Tree).map(|c| c.digest);
                    let db3 = dst_c.filter(|c| c.kind == ObjKind::Tree).map(|c| c.digest);
                    newly_verified.push((soid, doid, ObjKind::Tree, sb3, db3));
                }
                "tag" => {
                    let sp = parse_tag_raw(&sraw, src_fmt)?;
                    let dp = parse_tag_raw(&draw, dst_fmt)?;
                    let (fwd_ok, rev_ok) = tags_match_compat_dir(&sp, &sraw, src_fmt, &dp, &draw, dst_fmt);
                    if !fwd_ok && !rev_ok {
                        mark_mismatch(&mut self.mismatch_pairs, &nodes, node_idx);
                        return Ok(false);
                    }
                    all_fwd_ok &= fwd_ok;
                    all_rev_ok &= rev_ok;
                    let child_idx = nodes.len();
                    nodes.push((sp.target, dp.target, Some(node_idx)));
                    stack.push((child_idx, tag_depth + 1, 0));
                    newly_verified.push((soid, doid, ObjKind::Tag, Some(hash_file(&sraw)), Some(hash_file(&draw))));
                }
                "commit" => {
                    let sp = parse_commit_raw(&sraw, src_fmt)?;
                    let dp = parse_commit_raw(&draw, dst_fmt)?;
                    if sp.parents.len() != dp.parents.len() {
                        mark_mismatch(&mut self.mismatch_pairs, &nodes, node_idx);
                        return Ok(false);
                    }
                    let s_mts = extract_mergetag_targets(&sp, src_fmt)?;
                    let d_mts = extract_mergetag_targets(&dp, dst_fmt)?;
                    let (fwd_ok, rev_ok) = commits_own_bytes_match_compat(&sp, &sraw, src_fmt, &dp, &draw, dst_fmt, &s_mts, &d_mts)?;
                    if !fwd_ok && !rev_ok {
                        mark_mismatch(&mut self.mismatch_pairs, &nodes, node_idx);
                        return Ok(false);
                    }
                    all_fwd_ok &= fwd_ok;
                    all_rev_ok &= rev_ok;
                    let tree_idx = nodes.len();
                    nodes.push((sp.tree, dp.tree, Some(node_idx)));
                    stack.push((tree_idx, 0, 0));
                    for (&ps, &pd) in sp.parents.iter().zip(dp.parents.iter()) {
                        let p_idx = nodes.len();
                        nodes.push((ps, pd, Some(node_idx)));
                        stack.push((p_idx, 0, 0));
                    }
                    for ((sm, _), (dm, _)) in s_mts.iter().zip(d_mts.iter()) {
                        let m_idx = nodes.len();
                        nodes.push((*sm, *dm, Some(node_idx)));
                        stack.push((m_idx, 0, 0));
                    }
                    let sb3 = src_c.filter(|c| c.kind == ObjKind::Commit).map(|c| c.digest);
                    let db3 = dst_c.filter(|c| c.kind == ObjKind::Commit).map(|c| c.digest);
                    newly_verified.push((soid, doid, ObjKind::Commit, sb3, db3));
                }
                _ => {
                    mark_mismatch(&mut self.mismatch_pairs, &nodes, node_idx);
                    return Ok(false);
                }
            }
        }

        // Only after EVERY reachable node succeeded: record verified pairs & upgrade caches!
        // `all_fwd_ok` / `all_rev_ok` propagate ancestor round-trip losses inductively so no
        // non-injective reverse `peer_oid` can ever be persisted.
        for (soid, doid, kind, sb3, db3) in newly_verified {
            self.verified_pairs.insert((soid, doid));
            if kind == ObjKind::Commit {
                self.verified_peer_of.insert(soid, (doid, all_rev_ok));
            }
            if all_fwd_ok && let Some(d) = sb3 {
                self.src.pending_b3.push(DigestEntry { oid: soid, kind, digest: d, peer: Some(doid) });
            }
            if all_rev_ok && let Some(d) = db3 {
                self.dst.pending_b3.push(DigestEntry { oid: doid, kind, digest: d, peer: Some(soid) });
            }
        }
        Ok(true)
    }

    fn port_blob(&mut self, src_oid: GitOid) -> Result<(GitOid, B3Digest), BridgeError> {
        if let Some(&v) = self.blob_map.get(&src_oid) {
            return Ok(v);
        }
        let (kind, raw) = self.src.reader.read_object(&src_oid.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing blob {}", src_oid.to_hex())))?;
        if kind != "blob" {
            return Err(BridgeError::general(format!("expected blob {}, got {kind}", src_oid.to_hex())));
        }
        let dst_oid = self.pair.dst().write_loose("blob", &raw)?;
        let b3 = hash_file(&raw);
        self.blob_map.insert(src_oid, (dst_oid, b3));
        self.src.blob_b3.insert(src_oid, b3);
        self.src.pending_b3.push(DigestEntry { oid: src_oid, kind: ObjKind::Blob, digest: b3, peer: Some(dst_oid) });
        self.dst.pending_b3.push(DigestEntry { oid: dst_oid, kind: ObjKind::Blob, digest: b3, peer: Some(src_oid) });
        self.stats.blobs_translated += 1;
        Ok((dst_oid, b3))
    }

    fn port_tree_delta(
        &mut self,
        src_tree: GitOid,
        base_src_tree: Option<GitOid>,
        base_dst_tree: Option<GitOid>,
        depth: usize,
    ) -> Result<(GitOid, B3Digest), BridgeError> {
        if depth > MAX_TREE_DEPTH {
            return Err(BridgeError::general(format!("tree nesting depth exceeds {MAX_TREE_DEPTH}")));
        }
        if let Some(&v) = self.tree_map.get(&src_tree) {
            return Ok(v);
        }
        if let (Some(bs), Some(bd)) = (base_src_tree, base_dst_tree)
            && src_tree == bs
        {
            let b3 = compute_tree_b3(
                &mut self.src.reader,
                self.pair.src().fmt(),
                src_tree,
                &mut self.src.blob_b3,
                &mut self.src.tree_b3,
                Some((&mut self.src.cache, &mut self.src.pending_b3)),
            )?;
            self.tree_map.insert(src_tree, (bd, b3));
            return Ok((bd, b3));
        }

        let (kind, sraw) =
            self.src.reader.read_object(&src_tree.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing tree {}", src_tree.to_hex())))?;
        if kind != "tree" {
            return Err(BridgeError::general(format!("expected tree {}, got {kind}", src_tree.to_hex())));
        }
        let s_entries = parse_raw_tree(&sraw, self.pair.src().fmt())?;

        let mut base_by_name: HashMap<Vec<u8>, (TreeMode, GitOid, GitOid)> = HashMap::new();
        if let (Some(bs), Some(bd)) = (base_src_tree, base_dst_tree) {
            let (_, bs_raw) = self.src.reader.read_object(&bs.to_hex())?.ok_or_else(|| BridgeError::general("missing base src tree"))?;
            let (_, bd_raw) = self.dst.reader.read_object(&bd.to_hex())?.ok_or_else(|| BridgeError::general("missing base dst tree"))?;
            let bs_e = parse_raw_tree(&bs_raw, self.pair.src().fmt())?;
            let bd_e = parse_raw_tree(&bd_raw, self.pair.dst().fmt())?;
            let bd_map: HashMap<Vec<u8>, (TreeMode, GitOid)> = bd_e.into_iter().map(|e| (e.name, (e.mode, e.oid))).collect();
            for se in bs_e {
                if let Some(&(dm, doid)) = bd_map.get(&se.name)
                    && dm == se.mode
                {
                    base_by_name.insert(se.name, (se.mode, se.oid, doid));
                }
            }
        }

        let mut dst_entries: Vec<(TreeMode, Vec<u8>, GitOid)> = Vec::with_capacity(s_entries.len());
        let mut targets = Vec::with_capacity(s_entries.len());
        for se in &s_entries {
            let base_match = base_by_name.get(&se.name).copied();
            if se.mode.is_dir() {
                let (doid, b3) = match base_match {
                    Some((bm, bsoid, bdoid)) if bm.is_dir() && bsoid == se.oid => {
                        let b3 = compute_tree_b3(
                            &mut self.src.reader,
                            self.pair.src().fmt(),
                            se.oid,
                            &mut self.src.blob_b3,
                            &mut self.src.tree_b3,
                            Some((&mut self.src.cache, &mut self.src.pending_b3)),
                        )?;
                        self.tree_map.insert(se.oid, (bdoid, b3));
                        (bdoid, b3)
                    }
                    Some((bm, bsoid, bdoid)) if bm.is_dir() => self.port_tree_delta(se.oid, Some(bsoid), Some(bdoid), depth + 1)?,
                    _ => self.port_tree_delta(se.oid, None, None, depth + 1)?,
                };
                targets.push(Target::Directory(b3));
                dst_entries.push((se.mode, se.name.clone(), doid));
            } else if se.mode.is_gitlink() {
                return Err(fail_submodule(&se.name, se.oid));
            } else {
                let (doid, b3) = match base_match {
                    Some((bm, bsoid, bdoid)) if bm == se.mode && bsoid == se.oid => {
                        let b3 = if let Some(&d) = self.src.blob_b3.get(&se.oid) {
                            d
                        } else if let Some(d) = self.src.cache.lookup(se.oid, ObjKind::Blob)? {
                            self.src.blob_b3.insert(se.oid, d);
                            d
                        } else {
                            let (bkind, braw) = self.src.reader.read_object(&se.oid.to_hex())?.ok_or_else(|| BridgeError::general("missing unchanged blob"))?;
                            if bkind != "blob" {
                                return Err(BridgeError::general(format!("expected blob {}, got {bkind}", se.oid.to_hex())));
                            }
                            let d = hash_file(&braw);
                            self.src.blob_b3.insert(se.oid, d);
                            self.src.pending_b3.push(DigestEntry { oid: se.oid, kind: ObjKind::Blob, digest: d, peer: Some(bdoid) });
                            self.dst.pending_b3.push(DigestEntry { oid: bdoid, kind: ObjKind::Blob, digest: d, peer: Some(se.oid) });
                            d
                        };
                        self.blob_map.insert(se.oid, (bdoid, b3));
                        (bdoid, b3)
                    }
                    _ => self.port_blob(se.oid)?,
                };
                targets.push(Target::File(b3));
                dst_entries.push((se.mode, se.name.clone(), doid));
            }
        }

        let refs_slice: Vec<(TreeMode, &[u8], GitOid)> = dst_entries.iter().map(|(m, n, o)| (*m, n.as_slice(), *o)).collect();
        let dst_tree_oid = self.pair.dst().write_loose("tree", &encode_raw_tree(&refs_slice))?;
        let b3 = hash_tree(&s_entries, &targets)?;
        self.tree_map.insert(src_tree, (dst_tree_oid, b3));
        self.src.tree_b3.insert(src_tree, b3);
        self.src.pending_b3.push(DigestEntry { oid: src_tree, kind: ObjKind::Tree, digest: b3, peer: Some(dst_tree_oid) });
        self.dst.pending_b3.push(DigestEntry { oid: dst_tree_oid, kind: ObjKind::Tree, digest: b3, peer: Some(src_tree) });
        self.stats.trees_translated += 1;
        Ok((dst_tree_oid, b3))
    }

    fn port_commit_graph(&mut self, tip_src: GitOid) -> Result<(GitOid, bool), BridgeError> {
        if let Some((dst_oid, _, rt)) = self.resolve_peer_commit(tip_src)? {
            return Ok((dst_oid, rt));
        }
        if self.in_progress_commits.contains(&tip_src) {
            return Err(BridgeError::general(format!("cyclic commit/mergetag dependency involving {}", tip_src.to_hex())));
        }
        let mut stack: Vec<(GitOid, bool)> = vec![(tip_src, false)];
        let mut raw_cache: HashMap<GitOid, Vec<u8>> = HashMap::new();
        let mut visited: HashSet<GitOid> = HashSet::new();
        let mut order: Vec<GitOid> = Vec::new();
        while let Some((oid, expanded)) = stack.pop() {
            if self.resolve_peer_commit(oid)?.is_some() {
                continue;
            }
            if expanded {
                order.push(oid);
                continue;
            }
            if !visited.insert(oid) {
                continue;
            }
            let (kind, raw) = self.src.reader.read_object(&oid.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing commit {}", oid.to_hex())))?;
            if kind != "commit" {
                return Err(BridgeError::general(format!("expected commit {}, got {kind}", oid.to_hex())));
            }
            let parsed = parse_commit_raw(&raw, self.pair.src().fmt())?;
            let mt_targets = extract_mergetag_targets(&parsed, self.pair.src().fmt())?;
            raw_cache.insert(oid, raw);
            stack.push((oid, true));
            let src_fmt = self.pair.src().fmt();
            for (mt_oid, mt_type) in mt_targets {
                let dep_commit = match mt_type.as_str() {
                    "commit" => Some(mt_oid),
                    "tag" => peel_tag_to_commit(mt_oid, |t| {
                        let (k, r) = self
                            .src
                            .reader
                            .read_object(&t.to_hex())?
                            .ok_or_else(|| BridgeError::general(format!("missing mergetag target tag {}", t.to_hex())))?;
                        if k != "tag" {
                            return Err(BridgeError::general(format!("mergetag target {} declared as tag, found {k}", t.to_hex())));
                        }
                        parse_tag_raw(&r, src_fmt)
                    })?,
                    _ => None,
                };
                if let Some(c) = dep_commit
                    && c != oid
                    && self.resolve_peer_commit(c)?.is_none()
                    && !visited.contains(&c)
                {
                    stack.push((c, false));
                }
            }
            for p in parsed.parents.into_iter().rev() {
                if self.resolve_peer_commit(p)?.is_none() && !visited.contains(&p) {
                    stack.push((p, false));
                }
            }
        }

        let mut src_commit_trees: HashMap<GitOid, GitOid> = HashMap::new();
        let mut dst_commit_trees: HashMap<GitOid, GitOid> = HashMap::new();
        for oid in order {
            if self.commit_map.contains_key(&oid) {
                continue;
            }
            if !self.in_progress_commits.insert(oid) {
                return Err(BridgeError::general(format!("cyclic commit/mergetag dependency involving {}", oid.to_hex())));
            }
            let raw = raw_cache.remove(&oid).ok_or_else(|| BridgeError::general("missing cached commit"))?;
            let parsed = parse_commit_raw(&raw, self.pair.src().fmt())?;
            let mut dst_parents = Vec::with_capacity(parsed.parents.len());
            let mut parent_digests = Vec::with_capacity(parsed.parents.len());
            let mut deps_rt = true;
            for &p in &parsed.parents {
                let (dp, ph3, prt) = self.resolve_peer_commit(p)?.ok_or_else(|| BridgeError::general(format!("parent {} missing peer mapping", p.to_hex())))?;
                dst_parents.push(dp);
                parent_digests.push(ph3);
                deps_rt &= prt;
            }

            let (base_st, base_dt) = if let (Some(&sp0), Some(&dp0)) = (parsed.parents.first(), dst_parents.first()) {
                let st = if let Some(&t) = src_commit_trees.get(&sp0) {
                    Some(t)
                } else if let Some((_, prow)) = self.src.reader.read_object(&sp0.to_hex())? {
                    let t = parse_commit_raw(&prow, self.pair.src().fmt())?.tree;
                    src_commit_trees.insert(sp0, t);
                    Some(t)
                } else {
                    None
                };
                let dt = if let Some(&t) = dst_commit_trees.get(&dp0) {
                    Some(t)
                } else if let Some((_, prow)) = self.dst.reader.read_object(&dp0.to_hex())? {
                    let t = parse_commit_raw(&prow, self.pair.dst().fmt())?.tree;
                    dst_commit_trees.insert(dp0, t);
                    Some(t)
                } else {
                    None
                };
                (st, dt)
            } else {
                (None, None)
            };

            let (dst_tree, src_tree_b3) = self.port_tree_delta(parsed.tree, base_st, base_dt, 0)?;
            let dst_tree_b3 = compute_tree_b3(
                &mut self.dst.reader,
                self.pair.dst().fmt(),
                dst_tree,
                &mut self.dst.blob_b3,
                &mut self.dst.tree_b3,
                Some((&mut self.dst.cache, &mut self.dst.pending_b3)),
            )?;
            let mut mergetag_extra: HashMap<(GitOid, String), GitOid> = HashMap::new();
            for (mt_oid, mt_type) in extract_mergetag_targets(&parsed, self.pair.src().fmt())? {
                if mt_type == "commit" && parsed.parents.contains(&mt_oid) {
                    continue;
                }
                if !mergetag_extra.contains_key(&(mt_oid, mt_type.clone())) {
                    let (dst_mt, actual_kind, mt_rt) = self.port_target(mt_oid, 0)?;
                    if actual_kind != mt_type {
                        return Err(BridgeError::general(format!(
                            "mergetag target {} declared as {:?}, found {actual_kind}",
                            mt_oid.to_hex(),
                            sanitize_for_tty(&mt_type)
                        )));
                    }
                    deps_rt &= mt_rt;
                    mergetag_extra.insert((mt_oid, mt_type), dst_mt);
                }
            }
            let (rewritten, own_rt) = rewrite_commit_bytes(&parsed, dst_tree, &dst_parents, self.pair.src().fmt(), self.pair.dst().fmt(), |target, kind| {
                mergetag_extra
                    .get(&(target, kind.to_owned()))
                    .copied()
                    .ok_or_else(|| BridgeError::general(format!("missing mergetag target {kind} {}", target.to_hex())))
            })?;
            let roundtrip_exact = own_rt && deps_rt;
            let dst_oid = self.pair.dst().write_loose("commit", &rewritten)?;
            // Independently resolve destination parents out of the rewritten commit bytes so
            // `VerifiedCommit::verify` truly verifies BOTH sides rather than passing one slice twice!
            let parsed_dst = parse_commit_raw(&rewritten, self.pair.dst().fmt())?;
            let mut dst_parent_digests = Vec::with_capacity(parsed_dst.parents.len());
            for &dp in &parsed_dst.parents {
                let d = if let Some(&cached) = self.dst.commit_b3.get(&dp) {
                    cached
                } else if let Some(disk) = self.dst.cache.lookup(dp, ObjKind::Commit)? {
                    self.dst.commit_b3.insert(dp, disk);
                    disk
                } else {
                    compute_commit_b3(
                        &mut self.dst.reader,
                        self.pair.dst().fmt(),
                        dp,
                        &mut self.dst.blob_b3,
                        &mut self.dst.tree_b3,
                        &mut self.dst.commit_b3,
                        Some((&mut self.dst.cache, &mut self.dst.pending_b3)),
                    )?
                };
                dst_parent_digests.push(d);
            }
            let witness = VerifiedCommit::verify(oid, dst_oid, src_tree_b3, dst_tree_b3, &parent_digests, &dst_parent_digests, &raw, &rewritten)?;

            self.in_progress_commits.remove(&oid);
            src_commit_trees.insert(oid, parsed.tree);
            dst_commit_trees.insert(dst_oid, dst_tree);
            self.commit_map.insert(witness.src(), (witness.dst(), witness.digest().bytes, roundtrip_exact));
            self.src.commit_b3.insert(witness.src(), witness.digest().bytes);
            self.dst.commit_b3.insert(witness.dst(), witness.digest().bytes);
            self.src.pending_b3.push(DigestEntry { oid: witness.src(), kind: ObjKind::Commit, digest: witness.digest().bytes, peer: Some(witness.dst()) });
            self.dst.pending_b3.push(DigestEntry {
                oid: witness.dst(),
                kind: ObjKind::Commit,
                digest: witness.digest().bytes,
                peer: roundtrip_exact.then_some(witness.src()),
            });
            self.new_src_idx_rows.push(IndexRow { digest: witness.digest().bytes, oid: witness.src() });
            self.new_dst_idx_rows.push(IndexRow { digest: witness.digest().bytes, oid: witness.dst() });
            self.stats.commits_translated += 1;
        }
        let &(dst_oid, _, rt) = &self.commit_map[&tip_src];
        Ok((dst_oid, rt))
    }

    fn port_target(&mut self, src_oid: GitOid, depth: usize) -> Result<(GitOid, String, bool), BridgeError> {
        if depth > MAX_TAG_DEPTH {
            return Err(BridgeError::general(format!("nested annotated tag depth exceeds {MAX_TAG_DEPTH}")));
        }
        let (kind, raw) =
            self.src.reader.read_object(&src_oid.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing object {}", src_oid.to_hex())))?;
        match kind.as_str() {
            "commit" => {
                let (dst_oid, rt) = self.port_commit_graph(src_oid)?;
                Ok((dst_oid, kind, rt))
            }
            "tree" => {
                let (dst_tree, src_b3) = self.port_tree_delta(src_oid, None, None, 0)?;
                let dst_b3 = compute_tree_b3(
                    &mut self.dst.reader,
                    self.pair.dst().fmt(),
                    dst_tree,
                    &mut self.dst.blob_b3,
                    &mut self.dst.tree_b3,
                    Some((&mut self.dst.cache, &mut self.dst.pending_b3)),
                )?;
                if src_b3 != dst_b3 {
                    return Err(BridgeError::verification(format!("canonical tree BLAKE3 mismatch on {}", src_oid.to_hex())));
                }
                Ok((dst_tree, kind, true))
            }
            "blob" => {
                let (dst_blob, src_b3) = self.port_blob(src_oid)?;
                let (dk, draw) = self
                    .dst
                    .reader
                    .read_object(&dst_blob.to_hex())?
                    .ok_or_else(|| BridgeError::verification(format!("missing written blob {}", dst_blob.to_hex())))?;
                if dk != "blob" || hash_file(&draw) != src_b3 {
                    return Err(BridgeError::verification(format!("canonical blob BLAKE3 mismatch on {}", src_oid.to_hex())));
                }
                Ok((dst_blob, kind, true))
            }
            "tag" => {
                let parsed = parse_tag_raw(&raw, self.pair.src().fmt())?;
                let (dst_target, actual_type, target_rt) = self.port_target(parsed.target, depth + 1)?;
                if actual_type != parsed.target_type {
                    return Err(BridgeError::general(format!(
                        "annotated tag declared type {:?} does not match actual target kind {:?}",
                        sanitize_for_tty(&parsed.target_type),
                        actual_type
                    )));
                }
                let rewritten = rewrite_tag_bytes(&parsed, dst_target, self.pair.src().fmt(), self.pair.dst().fmt());
                let dst_parsed = parse_tag_raw(&rewritten, self.pair.dst().fmt())?;
                if dst_parsed.target != dst_target || !tags_match_compat(&parsed, &raw, self.pair.src().fmt(), &dst_parsed, &rewritten, self.pair.dst().fmt()) {
                    return Err(BridgeError::verification(format!("canonical annotated tag mismatch on {}", src_oid.to_hex())));
                }
                let rt_ok = target_rt && tag_roundtrips(&parsed, &raw, self.pair.src().fmt(), &dst_parsed, self.pair.dst().fmt());
                let dst_oid = self.pair.dst().write_loose("tag", &rewritten)?;
                self.src.pending_b3.push(DigestEntry { oid: src_oid, kind: ObjKind::Tag, digest: hash_file(&raw), peer: Some(dst_oid) });
                self.dst.pending_b3.push(DigestEntry { oid: dst_oid, kind: ObjKind::Tag, digest: hash_file(&rewritten), peer: rt_ok.then_some(src_oid) });
                self.stats.tags_translated += 1;
                Ok((dst_oid, kind, rt_ok))
            }
            other => Err(BridgeError::general(format!("unsupported Git object type {other:?}"))),
        }
    }

    fn flush_stores_and_commit_tx(mut self, mut tx_ops: Vec<RefTxOp>, publish_src_index: bool) -> Result<BridgeStats, BridgeError> {
        save_digest_entries(self.pair.src(), &self.src.pending_b3)?;
        save_digest_entries(self.pair.dst(), &self.dst.pending_b3)?;

        // For `sync`, publish `src`'s `refs/bolt/index` BEFORE committing `dst`'s refs (matching bulk crash order)
        // using the `VerifiedCommit` mappings already computed in memory (zero full-history `rev-list`!).
        if publish_src_index {
            let cur_src_ref = self.pair.src().resolve_direct_ref(INDEX_REF)?;
            let new_src_idx = if let Some(mut rebuild_rows) = self.src_idx_rebuild_rows.take() {
                rebuild_rows.extend_from_slice(&self.new_src_idx_rows);
                build_index_commit(self.pair.src(), &mut self.src.reader, None, &rebuild_rows, true)?
            } else if let Some(existing) = current_index(self.pair.src(), &mut self.src.reader)? {
                if self.new_src_idx_rows.is_empty() {
                    existing
                } else {
                    build_index_commit(self.pair.src(), &mut self.src.reader, Some(existing), &self.new_src_idx_rows, false)?
                }
            } else {
                index_or_new(self.pair.src(), &mut self.src.reader)?
            };
            if cur_src_ref != Some(new_src_idx) {
                self.pair.src().update_refs_atomic(&[RefTxOp::Update { refname: INDEX_REF.to_owned(), expected_old: cur_src_ref, new_oid: new_src_idx }])?;
            }
        }

        let dst_base = self.ensure_dst_index()?;
        let new_dst_idx = if self.new_dst_idx_rows.is_empty() {
            dst_base
        } else {
            build_index_commit(self.pair.dst(), &mut self.dst.reader, Some(dst_base), &self.new_dst_idx_rows, false)?
        };
        if self.dst_idx_ref != Some(new_dst_idx) {
            tx_ops.push(RefTxOp::Update { refname: INDEX_REF.to_owned(), expected_old: self.dst_idx_ref, new_oid: new_dst_idx });
        }
        self.pair.dst().update_refs_atomic(&tx_ops)?;
        Ok(self.stats)
    }

    fn execute_batch(mut self, updates: &[RefUpdate]) -> Result<BridgeStats, BridgeError> {
        if std::env::var_os("GIT_NAMESPACE").is_some_and(|v| !v.is_empty()) {
            return Err(BridgeError::general("GIT_NAMESPACE is unsupported by bolt-bridge"));
        }
        // Pass 1a: Validate refnames, reserved namespaces, source `old_oid`, and BOTH repos'
        // Git `receive.*` policies (`denyDeleteCurrent`, `denyDeletes`, `denyNonFastForwards`)
        // BEFORE mutating any object or ref on the peer!
        check_receive_policies(&self.pair, updates)?;
        for upd in updates {
            if is_reserved_bridge_ref(&upd.refname) {
                return Err(BridgeError::general(format!("refusing client push to reserved namespace {:?}", sanitize_for_tty(&upd.refname))));
            }
            self.pair.src().validate_refname(&upd.refname)?;
            let actual_src = self.pair.src().resolve_direct_ref(&upd.refname)?;
            if actual_src != upd.old_oid {
                return Err(BridgeError::conflict(format!(
                    "stale or mismatched source old_oid on {:?}: source is at {:?}, push declared {:?}",
                    sanitize_for_tty(&upd.refname),
                    actual_src.map(|o| o.to_hex()),
                    upd.old_oid.map(|o| o.to_hex())
                )));
            }
        }
        self.upgrade_legacy_src_if_needed()?;

        // Pass 1b: Validate ALL peer CAS preconditions up front (zero peer object writes until all N pass!).
        let mut journal = PendingJournal::load(&self.pair)?;
        let origin = self.pair.src().fmt();
        enum PlannedAction {
            SkipAlreadyApplied,
            Delete { refname: String, expected_old: Option<GitOid> },
            Update { refname: String, expected_old: Option<GitOid>, new_src: GitOid },
        }
        let mut planned: Vec<PlannedAction> = Vec::with_capacity(updates.len());
        let mut pending_to_record: Vec<RefUpdate> = Vec::new();
        for upd in updates {
            let current_dst = self.pair.dst().resolve_direct_ref(&upd.refname)?;
            let same_side_pending = journal.has_same_side(origin, upd);
            let opp_side_pending = journal.has_opposite_side(origin, &upd.refname);

            let expected_old_dst = match (upd.old_oid, current_dst) {
                (None, None) => None,
                (None, Some(cd)) => {
                    if same_side_pending && !opp_side_pending && self.is_already_applied(upd.new_oid, Some(cd))? {
                        planned.push(PlannedAction::SkipAlreadyApplied);
                        continue;
                    }
                    return Err(BridgeError::conflict(format!(
                        "concurrent push / non-fast-forward on {:?}: peer is at {:?}, source old_oid was None (pull & rebase/merge first)",
                        sanitize_for_tty(&upd.refname),
                        cd.to_hex(),
                    )));
                }
                (Some(_), None) => {
                    if same_side_pending && !opp_side_pending && upd.new_oid.is_none() {
                        planned.push(PlannedAction::SkipAlreadyApplied);
                        continue;
                    }
                    return Err(BridgeError::conflict(format!(
                        "concurrent push / non-fast-forward on {:?}: peer is at None, source old_oid was {:?} (pull & rebase/merge first)",
                        sanitize_for_tty(&upd.refname),
                        upd.old_oid.map(|o| o.to_hex())
                    )));
                }
                (Some(old_s), Some(cd)) => {
                    if self.objects_match_compat(old_s, cd)? {
                        Some(cd)
                    } else {
                        None
                    }
                }
            };
            if current_dst != expected_old_dst {
                if same_side_pending && !opp_side_pending && upd.old_oid != upd.new_oid && self.is_already_applied(upd.new_oid, current_dst)? {
                    planned.push(PlannedAction::SkipAlreadyApplied);
                    continue;
                }
                return Err(BridgeError::conflict(format!(
                    "concurrent push / non-fast-forward on {:?}: peer is at {:?}, expected {:?} (pull & rebase/merge first)",
                    sanitize_for_tty(&upd.refname),
                    current_dst.map(|o| o.to_hex()),
                    expected_old_dst.map(|o| o.to_hex())
                )));
            }
            match upd.new_oid {
                None => planned.push(PlannedAction::Delete { refname: upd.refname.clone(), expected_old: expected_old_dst }),
                Some(new_s) => planned.push(PlannedAction::Update { refname: upd.refname.clone(), expected_old: expected_old_dst, new_src: new_s }),
            }
            pending_to_record.push(upd.clone());
        }

        // Pass 2: All N CAS checks & policies passed — translate objects, record pending journal, and commit peer tx!
        let mut tx_ops: Vec<RefTxOp> = Vec::with_capacity(planned.len() + 1);
        for action in planned {
            match action {
                PlannedAction::SkipAlreadyApplied => {}
                PlannedAction::Delete { refname, expected_old } => {
                    if let Some(old_d) = expected_old {
                        tx_ops.push(RefTxOp::Delete { refname, expected_old: old_d });
                        self.stats.refs_deleted += 1;
                    }
                }
                PlannedAction::Update { refname, expected_old, new_src } => {
                    let (new_d, _, _) = self.port_target(new_src, 0)?;
                    tx_ops.push(RefTxOp::Update { refname, expected_old, new_oid: new_d });
                    self.stats.refs_updated += 1;
                }
            }
        }
        if !pending_to_record.is_empty() {
            journal.record_batch(origin, &pending_to_record)?;
        }
        self.flush_stores_and_commit_tx(tx_ops, false)
    }

    /// Quarantine-safe check whether a retried push's target state was already committed to `dst`
    /// by an earlier `pre-receive` whose local Git ref update aborted (gated by `PendingJournal`).
    fn is_already_applied(&mut self, new_src: Option<GitOid>, current_dst: Option<GitOid>) -> Result<bool, BridgeError> {
        match (new_src, current_dst) {
            (None, None) => Ok(true),
            (Some(ns), Some(cd)) => self.objects_match_compat(ns, cd),
            _ => Ok(false),
        }
    }

    fn execute_sync_ops(mut self, ops: &[SyncOp], force: bool) -> Result<BridgeStats, BridgeError> {
        let mut tx_ops: Vec<RefTxOp> = Vec::with_capacity(ops.len() + 1);
        for op in ops {
            match op {
                SyncOp::Update { refname, expected_dst, new_src } => {
                    let (new_d, _, _) = self.port_target(*new_src, 0)?;
                    if let Some(cd) = *expected_dst {
                        check_sync_fast_forward(self.pair.dst(), refname, cd, new_d, force)?;
                    }
                    tx_ops.push(RefTxOp::Update { refname: refname.clone(), expected_old: *expected_dst, new_oid: new_d });
                    self.stats.refs_updated += 1;
                }
                SyncOp::Delete { refname, expected_dst } => {
                    tx_ops.push(RefTxOp::Delete { refname: refname.clone(), expected_old: *expected_dst });
                    self.stats.refs_deleted += 1;
                }
            }
        }
        let pair = self.pair.clone();
        let stats = self.flush_stores_and_commit_tx(tx_ops, true)?;
        let mut journal = PendingJournal::load(&pair)?;
        journal.clear_refs(ops.iter().map(|op| match op {
            SyncOp::Update { refname, .. } | SyncOp::Delete { refname, .. } => refname.as_str(),
        }))?;
        Ok(stats)
    }
}

fn config_bool_true(repo: &Repo, key: &str) -> bool {
    repo.config_get(key).is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "yes" | "on" | "1"))
}

fn deny_delete_current_active(repo: &Repo) -> bool {
    match repo.config_get("receive.denyDeleteCurrent").as_deref().map(str::to_ascii_lowercase).as_deref() {
        Some("false" | "no" | "off" | "0" | "ignore" | "warn") => false,
        _ => true,
    }
}

/// Emulate Git's per-ref `receive.*` policy checks (`denyDeleteCurrent`, `denyDeletes`,
/// `denyNonFastForwards`) for BOTH repos in `pre-receive` BEFORE mutating the peer, preventing
/// local `receive-pack` from rejecting a push after the peer already committed!
fn check_receive_policies(pair: &RepoPair, updates: &[RefUpdate]) -> Result<(), BridgeError> {
    let src_head = pair.src().head_symref();
    let dst_head = pair.dst().head_symref();
    let src_deny_del_cur = deny_delete_current_active(pair.src());
    let dst_deny_del_cur = deny_delete_current_active(pair.dst());
    let deny_deletes = config_bool_true(pair.src(), "receive.denyDeletes") || config_bool_true(pair.dst(), "receive.denyDeletes");
    let deny_non_ff = config_bool_true(pair.src(), "receive.denyNonFastForwards") || config_bool_true(pair.dst(), "receive.denyNonFastForwards");

    for upd in updates {
        let is_branch = upd.refname.starts_with("refs/heads/");
        if upd.new_oid.is_none() {
            if deny_deletes && is_branch {
                return Err(BridgeError::general(format!("deletion of {:?} prohibited by receive.denyDeletes", sanitize_for_tty(&upd.refname))));
            }
            if (src_deny_del_cur && src_head.as_deref() == Some(upd.refname.as_str()))
                || (dst_deny_del_cur && dst_head.as_deref() == Some(upd.refname.as_str()))
            {
                return Err(BridgeError::general(format!(
                    "deletion of current branch {:?} prohibited by receive.denyDeleteCurrent",
                    sanitize_for_tty(&upd.refname)
                )));
            }
        } else if deny_non_ff
            && is_branch
            && let (Some(old_s), Some(new_s)) = (upd.old_oid, upd.new_oid)
            && old_s != new_s
            && !pair.src().is_ancestor(old_s, new_s).unwrap_or(false)
        {
            return Err(BridgeError::general(format!(
                "non-fast-forward update on {:?} prohibited by receive.denyNonFastForwards",
                sanitize_for_tty(&upd.refname)
            )));
        }
    }
    Ok(())
}

pub(crate) fn check_sync_fast_forward(dst: &Repo, refname: &str, cur_dst: GitOid, new_dst: GitOid, force: bool) -> Result<(), BridgeError> {
    if force || cur_dst == new_dst {
        return Ok(());
    }
    let is_ff = if refname.starts_with("refs/tags/") {
        false
    } else {
        let mut rd = dst.reader()?;
        let cur_is_commit = rd.read_object(&cur_dst.to_hex())?.is_some_and(|(k, _)| k == "commit");
        let new_is_commit = rd.read_object(&new_dst.to_hex())?.is_some_and(|(k, _)| k == "commit");
        cur_is_commit && new_is_commit && dst.is_ancestor(cur_dst, new_dst)?
    };
    if !is_ff {
        return Err(BridgeError::conflict(format!(
            "non-fast-forward update on {:?}: destination is at {}, refusing to overwrite with {} (re-run with --force to overwrite)",
            sanitize_for_tty(refname),
            cur_dst.to_hex(),
            new_dst.to_hex()
        )));
    }
    Ok(())
}

enum SyncOp {
    Update { refname: String, expected_dst: Option<GitOid>, new_src: GitOid },
    Delete { refname: String, expected_dst: GitOid },
}

pub fn cmd_pre_receive(real_git: &Path, src_dir: &Path, peer_dir: &Path, stdin_text: &str) -> Result<BridgeStats, BridgeError> {
    let pair = RepoPair::open(real_git, src_dir, peer_dir)?.with_quarantined_src();
    let _guard = acquire_lock(&pair.default_lock_path())?;
    let updates = parse_hook_lines(stdin_text, pair.src().fmt())?;
    BridgeSession::open(pair)?.execute_batch(&updates)
}

pub fn cmd_post_receive(real_git: &Path, src_dir: &Path, peer_dir: &Path, stdin_text: &str) -> Result<usize, BridgeError> {
    let pair = RepoPair::open(real_git, src_dir, peer_dir)?;
    let _guard = acquire_lock(&pair.default_lock_path())?;
    let updates = parse_hook_lines(stdin_text, pair.src().fmt())?;
    let mut journal = PendingJournal::load(&pair)?;
    journal.clear_matching(pair.src().fmt(), &updates)?;
    update_local_index_for_updates(pair.src(), &updates)
}

/// Update `repo`'s `refs/bolt/index` using ONE batched `git rev-list --stdin` call (avoiding
/// O(refs * H) walks on multi-ref creates and handling non-commit `old_oid` -> commit `new_oid`).
fn update_local_index_for_updates(repo: &Repo, updates: &[RefUpdate]) -> Result<usize, BridgeError> {
    let mut reader = repo.reader()?;
    let before = repo.resolve_direct_ref(INDEX_REF)?;
    let existing_v3 = current_index(repo, &mut reader)?;
    let base = match existing_v3 {
        Some(idx) => idx,
        None => index_or_new(repo, &mut reader)?,
    };

    let mut is_commit_ish = |oid: GitOid| -> bool {
        let mut cur = oid;
        for _ in 0..=MAX_TAG_DEPTH {
            match reader.read_object(&cur.to_hex()) {
                Ok(Some((k, _))) if k == "commit" => return true,
                Ok(Some((k, raw))) if k == "tag" => match parse_tag_raw(&raw, repo.fmt()) {
                    Ok(p) => cur = p.target,
                    Err(_) => return false,
                },
                _ => return false,
            }
        }
        false
    };

    let mut touched_refs: HashSet<&str> = HashSet::new();
    let mut positives: Vec<GitOid> = Vec::new();
    let mut negatives: Vec<GitOid> = Vec::new();
    let mut needs_untouched_negatives = false;
    for u in updates {
        if u.refname == INDEX_REF {
            continue;
        }
        touched_refs.insert(u.refname.as_str());
        let old_is_commit = u.old_oid.is_some_and(&mut is_commit_ish);
        if let Some(old_oid) = u.old_oid
            && old_is_commit
        {
            negatives.push(old_oid);
        }
        if let Some(new_oid) = u.new_oid
            && is_commit_ish(new_oid)
        {
            positives.push(new_oid);
            if !old_is_commit {
                needs_untouched_negatives = true;
            }
        }
    }

    let mut rows = Vec::new();
    if !positives.is_empty() {
        // Only scan untouched refs when a ref was created (or changed from non-commit to commit),
        // use `for-each-ref` metadata (zero blob reads!), and ONLY pass an untouched commit as
        // `--not` if it is ALREADY indexed in `existing_v3` so concurrent ref creates can never
        // cancel each other out before either post-receive indexes the shared commit!
        if needs_untouched_negatives && let Some(v3_idx) = existing_v3 {
            let out = repo
                .run(&["for-each-ref", "--format=%(symref)\t%(objecttype)\t%(objectname)\t%(*objecttype)\t%(*objectname)\t%(refname)", "--", "refs"], None)?;
            let text = std::str::from_utf8(&out).map_err(|_| BridgeError::general("non-UTF-8 refname in repository (unsupported)"))?;
            let mut cache = DigestCache::new(repo);
            let mut seen_commits: HashSet<GitOid> = HashSet::new();
            for line in text.lines() {
                let mut parts = line.splitn(6, '\t');
                let sym = parts.next().unwrap_or("");
                let otype = parts.next().unwrap_or("");
                let oid_s = parts.next().unwrap_or("");
                let ptype = parts.next().unwrap_or("");
                let poid_s = parts.next().unwrap_or("");
                let rname = parts.next().unwrap_or("");
                if !sym.is_empty() || rname.is_empty() || is_reserved_bridge_ref(rname) || touched_refs.contains(rname) {
                    continue;
                }
                let commit_hex = if otype == "commit" {
                    oid_s
                } else if otype == "tag" && ptype == "commit" {
                    poid_s
                } else {
                    continue;
                };
                let Ok(coid) = GitOid::from_hex(commit_hex.trim(), repo.fmt()) else {
                    continue;
                };
                if !seen_commits.insert(coid) {
                    continue;
                }
                if let Some(digest) = cache.lookup(coid, ObjKind::Commit)?
                    && lookup_index_all(&mut reader, repo.fmt(), v3_idx, digest)?.contains(&coid)
                {
                    negatives.push(coid);
                }
            }
        }
        let mut stdin = Vec::with_capacity((positives.len() + negatives.len()) * 66 + 8);
        for o in &positives {
            stdin.extend_from_slice(o.to_hex().as_bytes());
            stdin.push(b'\n');
        }
        if !negatives.is_empty() {
            stdin.extend_from_slice(b"--not\n");
            for o in &negatives {
                stdin.extend_from_slice(o.to_hex().as_bytes());
                stdin.push(b'\n');
            }
        }
        let commits = repo.run(&["rev-list", "--stdin"], Some(&stdin))?;
        rows = rows_of(repo, &mut reader, &commits)?;
        rows.sort_unstable();
        rows.dedup();
    }

    let new_idx = if rows.is_empty() { base } else { build_index_commit(repo, &mut reader, Some(base), &rows, false)? };
    if before != Some(new_idx) {
        repo.update_refs_atomic(&[RefTxOp::Update { refname: INDEX_REF.to_owned(), expected_old: before, new_oid: new_idx }])?;
    }
    Ok(rows.len())
}

fn inspect_hook(repo_dir: &Path, name: &str) -> HookState {
    let p = repo_dir.join("hooks").join(name);
    if !p.is_file() {
        return HookState::Missing;
    }
    match fs::read_to_string(&p) {
        Ok(text) if text.contains(HOOK_MARKER) => HookState::Managed,
        _ => HookState::Foreign,
    }
}

fn check_no_foreign_hooks(real_git: &Path, repo_dir: &Path, force: bool) -> Result<(), BridgeError> {
    if !repo_dir.exists() {
        return Ok(());
    }
    let hooks_dir = repo_dir.join("hooks");
    refuse_symlink(&hooks_dir)?;
    if force {
        return Ok(());
    }
    if repo_dir.join("HEAD").exists()
        && let Ok(repo) = Repo::open(real_git, repo_dir)
        && let Some(hp) = repo.config_get("core.hooksPath")
    {
        return Err(BridgeError::general(format!(
            "repository {} sets core.hooksPath={:?}, which bypasses managed hooks (unset core.hooksPath or re-run with --force)",
            repo_dir.display(),
            sanitize_for_tty(&hp)
        )));
    }
    for name in ["pre-receive", "post-receive", "update", "proc-receive", "reference-transaction"] {
        if inspect_hook(repo_dir, name) == HookState::Foreign {
            let p = hooks_dir.join(name);
            return Err(BridgeError::general(format!("refusing to overwrite existing foreign hook {} (re-run with --force to replace)", p.display())));
        }
    }
    Ok(())
}

fn hook_script(bin_abs: &Path, phase: &str, peer_dir: &Path) -> String {
    let bin_q = shell_quote(&normalize_hook_path(bin_abs));
    let peer_q = shell_quote(&normalize_hook_path(peer_dir));
    format!("#!/bin/sh\n{HOOK_MARKER}\nset -eu\nexec {bin_q} hook {phase} --peer {peer_q}\n")
}

/// Complete, crash-safe pair initialization:
/// 1. Validates foreign hooks / `core.hooksPath` / symlinks BEFORE mutating either repo.
/// 2. Creates the missing bare peer (preserving the existing repo's default branch).
/// 3. Under `bolt-bridge.lock`, re-checks hooks and arms managed hooks BEFORE syncing so no
///    concurrent unbridged push can slip through while history is being copied.
/// 4. Synchronizes all non-reserved `refs/*` (or verifies parity if both sides already have refs).
pub fn cmd_init_pair(real_git: &Path, repo_a: &Path, repo_b: &Path, bin_path: &Path, force: bool) -> Result<(PathBuf, PathBuf), BridgeError> {
    check_no_foreign_hooks(real_git, repo_a, force)?;
    check_no_foreign_hooks(real_git, repo_b, force)?;

    let a_exists = repo_a.join("HEAD").exists();
    let b_exists = repo_b.join("HEAD").exists();
    let (a, b) = match (a_exists, b_exists) {
        (false, false) => (Repo::init_bare(real_git, repo_a, ObjectFormat::Sha1, "main")?, Repo::init_bare(real_git, repo_b, ObjectFormat::Sha256, "main")?),
        (true, false) => {
            let a = Repo::open(real_git, repo_a)?;
            let opp = opposite_format(a.fmt());
            let branch = a.head_branch().unwrap_or_else(|| "main".to_owned());
            let b = Repo::init_bare(real_git, repo_b, opp, &branch)?;
            (a, b)
        }
        (false, true) => {
            let b = Repo::open(real_git, repo_b)?;
            let opp = opposite_format(b.fmt());
            let branch = b.head_branch().unwrap_or_else(|| "main".to_owned());
            let a = Repo::init_bare(real_git, repo_a, opp, &branch)?;
            (a, b)
        }
        (true, true) => (Repo::open(real_git, repo_a)?, Repo::open(real_git, repo_b)?),
    };

    let pair = RepoPair::new(a, b)?;
    let _guard = acquire_lock(&pair.default_lock_path())?;
    check_no_foreign_hooks(real_git, pair.sha1().dir(), force)?;
    check_no_foreign_hooks(real_git, pair.sha256().dir(), force)?;

    let refs_a = pair.src().list_bridged_refs()?;
    let refs_b = pair.dst().list_bridged_refs()?;
    if !refs_a.is_empty() && !refs_b.is_empty() {
        verify_ref_snapshots(&pair, &refs_a, &refs_b).map_err(|e| {
            if e.kind() == crate::error::ErrorKind::Verification {
                BridgeError::conflict(format!(
                    "both repositories already contain differing refs or history ({e}); reconcile with `bolt-bridge sync <src> <dst> --all [--prune] [--force]` before retrying init-pair"
                ))
            } else {
                e
            }
        })?;
    }

    // Arm hooks WHILE holding `bolt-bridge.lock` BEFORE syncing so concurrent pushes block on
    // the lock until sync finishes — and automatically roll back newly written hooks if the
    // initial sync fails (e.g. unsupported submodule), avoiding armed hooks on an unbridged pair!
    struct HookRollbackGuard {
        saved: Vec<(PathBuf, Option<Vec<u8>>)>,
        armed: bool,
    }
    impl Drop for HookRollbackGuard {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            for (path, prev) in &self.saved {
                match prev {
                    Some(bytes) => {
                        let _ = atomic_write_executable(path, bytes);
                    }
                    None => {
                        let _ = fs::remove_file(path);
                    }
                }
            }
        }
    }

    let mut rollback = HookRollbackGuard { saved: Vec::with_capacity(4), armed: true };
    let bin_abs = fs::canonicalize(bin_path).unwrap_or_else(|_| bin_path.to_path_buf());
    for (this_repo, peer_repo) in [(pair.sha1(), pair.sha256()), (pair.sha256(), pair.sha1())] {
        let hooks = this_repo.dir().join("hooks");
        refuse_symlink(&hooks)?;
        fs::create_dir_all(&hooks).map_err(|e| BridgeError::general(format!("create hooks dir: {e}")))?;
        for phase in ["pre-receive", "post-receive"] {
            let p = hooks.join(phase);
            let prev = if p.is_file() { fs::read(&p).ok() } else { None };
            rollback.saved.push((p.clone(), prev));
            let body = hook_script(&bin_abs, phase, peer_repo.dir());
            atomic_write_executable(&p, body.as_bytes())?;
        }
    }

    match (!refs_a.is_empty(), !refs_b.is_empty()) {
        (true, false) => {
            let _ = sync_locked(&pair, RefSelection::All { prune: false }, false)?;
        }
        (false, true) => {
            let rev_pair = RepoPair::new(pair.dst().clone(), pair.src().clone())?;
            let _ = sync_locked(&rev_pair, RefSelection::All { prune: false }, false)?;
        }
        _ => {}
    }
    rollback.armed = false;

    Ok((pair.sha1().dir().to_path_buf(), pair.sha256().dir().to_path_buf()))
}

fn normalize_hook_path(p: &Path) -> String {
    let s = p.display().to_string();
    let stripped = strip_windows_verbatim_prefix(&s);
    #[cfg(windows)]
    {
        stripped.replace('\\', "/")
    }
    #[cfg(not(windows))]
    {
        stripped.into_owned()
    }
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Unified idempotent `sync`: validates selection before creating a missing destination bare peer,
/// dispatches automatically to the Packfile v2 bulk engine on cold destinations and to the
/// incremental delta engine on warm destinations, and refuses non-fast-forward overwrites unless `force`.
pub fn cmd_sync(real_git: &Path, src_dir: &Path, dst_dir: &Path, selection: RefSelection, force: bool) -> Result<BridgeStats, BridgeError> {
    let src = Repo::open(real_git, src_dir)?;
    if let RefSelection::Named(ref refs) = selection {
        if refs.is_empty() {
            return Err(BridgeError::general("sync requires --all or at least one --ref <refname>"));
        }
        for r in refs {
            if is_reserved_bridge_ref(r) {
                return Err(BridgeError::general(format!("refusing to sync reserved ref {:?}", sanitize_for_tty(r))));
            }
            src.validate_refname(r)?;
            if src.resolve_direct_ref(r)?.is_none() {
                return Err(BridgeError::general(format!("source ref not found: {}", sanitize_for_tty(r))));
            }
        }
    }
    let dst = if dst_dir.join("HEAD").exists() {
        Repo::open(real_git, dst_dir)?
    } else {
        let branch = src.head_branch().unwrap_or_else(|| "main".to_owned());
        Repo::init_bare(real_git, dst_dir, opposite_format(src.fmt()), &branch)?
    };
    let pair = RepoPair::new(src, dst)?;
    let _guard = acquire_lock(&pair.default_lock_path())?;
    sync_locked(&pair, selection, force)
}

fn sync_locked(pair: &RepoPair, selection: RefSelection, force: bool) -> Result<BridgeStats, BridgeError> {
    let (all, prune, src_refs) = match selection {
        RefSelection::All { prune } => (true, prune, pair.src().list_bridged_refs()?),
        RefSelection::Named(refs) => {
            if refs.is_empty() {
                return Err(BridgeError::general("sync requires --all or at least one --ref <refname>"));
            }
            let mut m = BTreeMap::new();
            for r in refs {
                if is_reserved_bridge_ref(&r) {
                    return Err(BridgeError::general(format!("refusing to sync reserved ref {:?}", sanitize_for_tty(&r))));
                }
                pair.src().validate_refname(&r)?;
                let o = pair.src().resolve_direct_ref(&r)?.ok_or_else(|| BridgeError::general(format!("source ref not found: {}", sanitize_for_tty(&r))))?;
                m.insert(r, o);
            }
            (false, false, m)
        }
    };

    let dst_refs = pair.dst().list_bridged_refs()?;
    let dst_is_cold = dst_refs.is_empty() && pair.dst().resolve_ref_state(INDEX_REF)? == RefState::Absent;
    if dst_is_cold && !src_refs.is_empty() {
        return crate::migrate::sync_bulk(pair, &src_refs, all, force);
    }

    let mut session = BridgeSession::open(pair.clone())?;
    session.upgrade_legacy_src_if_needed()?;
    let mut ops = Vec::new();
    for (refname, src_oid) in &src_refs {
        let cur_dst = if all { dst_refs.get(refname).copied() } else { pair.dst().resolve_direct_ref(refname)? };
        if let Some(cd) = cur_dst
            && session.objects_match_compat(*src_oid, cd)?
        {
            continue;
        }
        ops.push(SyncOp::Update { refname: refname.clone(), expected_dst: cur_dst, new_src: *src_oid });
    }
    if prune && all {
        for (refname, cd) in &dst_refs {
            if src_refs.contains_key(refname) {
                continue;
            }
            ops.push(SyncOp::Delete { refname: refname.clone(), expected_dst: *cd });
        }
    }
    session.execute_sync_ops(&ops, force)
}

pub fn cmd_verify_parity(real_git: &Path, repo_a: &Path, repo_b: &Path) -> Result<VerifyStats, BridgeError> {
    let pair = RepoPair::open(real_git, repo_a, repo_b)?;
    let (r1, r2) = {
        let _guard = acquire_lock(&pair.default_lock_path())?;
        (pair.src().list_bridged_refs()?, pair.dst().list_bridged_refs()?)
    };
    verify_ref_snapshots(&pair, &r1, &r2)
}

fn verify_ref_snapshots(pair: &RepoPair, r1: &BTreeMap<String, GitOid>, r2: &BTreeMap<String, GitOid>) -> Result<VerifyStats, BridgeError> {
    let k1_set: BTreeSet<&String> = r1.keys().collect();
    let k2_set: BTreeSet<&String> = r2.keys().collect();
    let missing_in_2: Vec<String> = k1_set.difference(&k2_set).map(|s| (*s).clone()).collect();
    let missing_in_1: Vec<String> = k2_set.difference(&k1_set).map(|s| (*s).clone()).collect();

    let mut mismatches = Vec::new();
    if !missing_in_1.is_empty() || !missing_in_2.is_empty() {
        if !missing_in_1.is_empty() {
            mismatches.push(format!("refs missing in {}: {:?}", pair.src().dir().display(), missing_in_1));
        }
        if !missing_in_2.is_empty() {
            mismatches.push(format!("refs missing in {}: {:?}", pair.dst().dir().display(), missing_in_2));
        }
        return Err(BridgeError::verification(mismatches.join("; ")));
    }

    let mut gb1 = open_fast_git_repo(pair.src());
    let mut gb2 = open_fast_git_repo(pair.dst());
    let mut v1 = CanonicalVerifier::new(pair.src(), gb1.as_mut())?;
    let mut v2 = CanonicalVerifier::new(pair.dst(), gb2.as_mut())?;

    let mut checked = 0usize;
    for refname in k1_set {
        if let Err(reason) = verify_ref_pair(&mut v1, r1[refname], &mut v2, r2[refname], 0)? {
            mismatches.push(format!("ref {refname}: {reason}"));
        }
        checked += 1;
    }

    if !mismatches.is_empty() {
        return Err(BridgeError::verification(mismatches.join("; ")));
    }
    Ok(VerifyStats { refs_checked: checked })
}

pub fn cmd_status(real_git: &Path, repo_a: &Path, repo_b: &Path) -> Result<(RepoStatus, RepoStatus), BridgeError> {
    let pair = RepoPair::open(real_git, repo_a, repo_b)?;
    let inspect = |r: &Repo| -> Result<RepoStatus, BridgeError> {
        let branches = r.list_refs(&["refs/heads"])?.len();
        let tags = r.list_refs(&["refs/tags"])?.len();
        let mut reader = r.reader()?;
        let has_index = current_index(r, &mut reader)?.is_some();
        let (digest_shards, digest_entries) = count_digest_entries(r)?;
        Ok(RepoStatus {
            path: r.dir().display().to_string(),
            format: r.fmt().as_str().to_owned(),
            branch_count: branches,
            tag_count: tags,
            has_index,
            digest_shards,
            digest_entries,
            pre_receive: inspect_hook(r.dir(), "pre-receive"),
            post_receive: inspect_hook(r.dir(), "post-receive"),
        })
    };
    Ok((inspect(pair.src())?, inspect(pair.dst())?))
}
