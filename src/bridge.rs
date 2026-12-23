//! Linearizable multi-ref bidirectional bridge engine (`BridgeSession`), hooks (`pre-receive`,
//! `post-receive`), `init-pair`, `sync`, independent uncached `verify`, and `status`.

use crate::error::BridgeError;
use crate::git::{
    BatchMktree, BatchReader, RefTxOp, Repo, RepoPair, acquire_lock, atomic_write_executable, is_reserved_bridge_ref, strip_windows_verbatim_prefix,
};
use crate::store::{ShardCache, build_index_commit, count_rev_entries, h3_from_bytes, lookup_index_h3, save_obj_b3_entries, save_rev_map_entries};
use crate::translate::{
    MAX_TAG_DEPTH, MAX_TREE_DEPTH, VerifiedCommit, canonical_tag_metadata_bytes, compute_tree_b3, extract_mergetag_targets, fail_submodule, mk_canon_entry,
    parse_commit_raw, parse_raw_tree, parse_tag_raw, rewrite_commit_bytes, rewrite_tag_bytes,
};
use git_bolt::base32::to_crockford_32;
use git_bolt::canonical::{B3Digest, CanonicalTreeTargetOid, ContextKeys, H3Digest, encode_canonical_tree_oid, sanitize_for_tty};
use git_bolt::git::{GitOid, GitRepo, ObjectFormat};
use git_bolt::hooks::inspect_revision_links;
use git_bolt::index::{INDEX_REF, IndexRow};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// One ref update line from `pre-receive`, `post-receive`, or `sync`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefUpdate {
    pub old_oid: Option<GitOid>,
    pub new_oid: Option<GitOid>,
    pub refname: String,
}

/// Summary of a bridged batch.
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
    pub mismatches: Vec<String>,
}

/// Status summary for one side of a bridged pair.
#[derive(Clone, Debug)]
pub struct RepoStatus {
    pub path: String,
    pub format: String,
    pub branch_count: usize,
    pub tag_count: usize,
    pub has_index: bool,
    pub rev_shards: usize,
    pub rev_entries: usize,
    pub obj_b3_shards: usize,
    pub obj_b3_entries: usize,
    pub has_pre_receive: bool,
    pub has_post_receive: bool,
}

/// Parse standard Git `pre-receive` / `post-receive` stdin lines: `<old> <new> <refname>`.
pub fn parse_hook_lines(input: &str, fmt: ObjectFormat) -> Result<Vec<RefUpdate>, BridgeError> {
    let zero = "0".repeat(fmt.hex_len());
    let mut out = Vec::new();
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(3, ' ');
        let old_s = parts.next().ok_or_else(|| BridgeError::general("malformed hook line: missing old oid"))?;
        let new_s = parts.next().ok_or_else(|| BridgeError::general("malformed hook line: missing new oid"))?;
        let refname = parts.next().ok_or_else(|| BridgeError::general("malformed hook line: missing refname"))?;
        let old_oid = if old_s == zero { None } else { Some(GitOid::from_hex(old_s, fmt).map_err(BridgeError::general)?) };
        let new_oid = if new_s == zero { None } else { Some(GitOid::from_hex(new_s, fmt).map_err(BridgeError::general)?) };
        out.push(RefUpdate { old_oid, new_oid, refname: refname.to_owned() });
    }
    Ok(out)
}

/// Stateful per-batch translation & verification session holding all caches and streaming pipes.
struct BridgeSession {
    pair: RepoPair,
    ctx: ContextKeys,
    src_reader: BatchReader,
    dst_reader: BatchReader,
    dst_mktree: BatchMktree,
    dst_idx: Option<GitOid>,
    src_rev_cache: ShardCache,
    dst_rev_cache: ShardCache,
    src_obj_cache: ShardCache,
    dst_obj_cache: ShardCache,
    commit_map: HashMap<GitOid, (GitOid, H3Digest)>,
    in_progress_commits: HashSet<GitOid>,
    tree_map: HashMap<GitOid, (GitOid, B3Digest)>,
    blob_map: HashMap<GitOid, (GitOid, B3Digest)>,
    src_blob_b3: HashMap<GitOid, B3Digest>,
    src_tree_b3: HashMap<GitOid, B3Digest>,
    dst_blob_b3: HashMap<GitOid, B3Digest>,
    dst_tree_b3: HashMap<GitOid, B3Digest>,
    new_src_rev: Vec<(GitOid, H3Digest)>,
    new_dst_rev: Vec<(GitOid, H3Digest)>,
    new_src_obj: Vec<(GitOid, B3Digest)>,
    new_dst_obj: Vec<(GitOid, B3Digest)>,
    new_dst_idx_rows: Vec<IndexRow>,
    stats: BridgeStats,
}

impl BridgeSession {
    fn open(pair: RepoPair) -> Result<Self, BridgeError> {
        let src_reader = pair.src.reader()?;
        let dst_reader = pair.dst.reader()?;
        let dst_mktree = pair.dst.mktree()?;
        let dst_idx = pair.dst.resolve_direct_ref(INDEX_REF)?;
        Ok(Self {
            pair,
            ctx: ContextKeys::new(),
            src_reader,
            dst_reader,
            dst_mktree,
            dst_idx,
            src_rev_cache: ShardCache::default(),
            dst_rev_cache: ShardCache::default(),
            src_obj_cache: ShardCache::default(),
            dst_obj_cache: ShardCache::default(),
            commit_map: HashMap::new(),
            in_progress_commits: HashSet::new(),
            tree_map: HashMap::new(),
            blob_map: HashMap::new(),
            src_blob_b3: HashMap::new(),
            src_tree_b3: HashMap::new(),
            dst_blob_b3: HashMap::new(),
            dst_tree_b3: HashMap::new(),
            new_src_rev: Vec::new(),
            new_dst_rev: Vec::new(),
            new_src_obj: Vec::new(),
            new_dst_obj: Vec::new(),
            new_dst_idx_rows: Vec::new(),
            stats: BridgeStats::default(),
        })
    }

    fn resolve_peer_commit(&mut self, src_oid: GitOid) -> Result<Option<(GitOid, H3Digest)>, BridgeError> {
        if let Some(&mapped) = self.commit_map.get(&src_oid) {
            return Ok(Some(mapped));
        }
        let Some(h3_bytes) = self.src_rev_cache.lookup(self.pair.src.dir(), "bolt-rev", src_oid)? else {
            return Ok(None);
        };
        let h3 = h3_from_bytes(h3_bytes);
        let Some(idx_oid) = self.dst_idx else { return Ok(None) };
        let Some(peer_oid) = lookup_index_h3(&mut self.dst_reader, self.pair.dst.fmt(), idx_oid, h3)? else {
            return Ok(None);
        };
        // Cross-verify the index hint against dst's checksummed `bolt-rev` (or independent H3)
        // so a poisoned or stale `refs/bolt/index` can never redirect commits!
        let peer_h3_ok = if let Some(dst_h3) = self.dst_rev_cache.lookup(self.pair.dst.dir(), "bolt-rev", peer_oid)? {
            dst_h3 == h3_bytes
        } else {
            compute_commit_h3(&self.pair.dst, peer_oid)? == h3
        };
        if !peer_h3_ok {
            return Err(BridgeError::verification(format!(
                "refs/bolt/index entry for b3:{} points to mismatched peer commit {}",
                h3.to_crockford(),
                peer_oid.to_hex()
            )));
        }
        self.commit_map.insert(src_oid, (peer_oid, h3));
        Ok(Some((peer_oid, h3)))
    }

    /// Resolve the expected peer OID corresponding to `src_old_oid` for strict CAS verification.
    /// Checks `bolt-rev` on BOTH sides first (O(1) and 100% immune to `post-receive` index lag!).
    fn resolve_expected_peer_oid(&mut self, src_old_oid: GitOid, current_dst: Option<GitOid>) -> Result<Option<GitOid>, BridgeError> {
        if let Some(h3_s) = self.src_rev_cache.lookup(self.pair.src.dir(), "bolt-rev", src_old_oid)? {
            if let Some(cd) = current_dst
                && self.dst_rev_cache.lookup(self.pair.dst.dir(), "bolt-rev", cd)? == Some(h3_s)
            {
                let h3 = h3_from_bytes(h3_s);
                self.commit_map.insert(src_old_oid, (cd, h3));
                return Ok(Some(cd));
            }
            if let Some((peer_oid, _)) = self.resolve_peer_commit(src_old_oid)? {
                return Ok(Some(peer_oid));
            }
        }
        let Some(cd) = current_dst else {
            return Ok(None);
        };
        let Some((sk, sraw)) = self.src_reader.read_object(&src_old_oid.to_hex())? else {
            return Ok(None);
        };
        let Some((dk, draw)) = self.dst_reader.read_object(&cd.to_hex())? else {
            return Ok(None);
        };
        if sk != dk {
            return Ok(None);
        }
        let equal = match sk.as_str() {
            "commit" => {
                let h1 = compute_commit_h3(&self.pair.src, src_old_oid)?;
                let h2 = compute_commit_h3(&self.pair.dst, cd)?;
                if h1 == h2 {
                    self.commit_map.insert(src_old_oid, (cd, h1));
                    true
                } else {
                    false
                }
            }
            "blob" => self.ctx.hash_file(&sraw) == self.ctx.hash_file(&draw),
            "tree" => {
                let b1 = compute_tree_b3(
                    self.pair.src.dir(),
                    &mut self.src_reader,
                    self.pair.src.fmt(),
                    &self.ctx,
                    src_old_oid,
                    &mut self.src_blob_b3,
                    &mut self.src_tree_b3,
                    Some((&mut self.src_obj_cache, &mut self.new_src_obj)),
                )?;
                let b2 = compute_tree_b3(
                    self.pair.dst.dir(),
                    &mut self.dst_reader,
                    self.pair.dst.fmt(),
                    &self.ctx,
                    cd,
                    &mut self.dst_blob_b3,
                    &mut self.dst_tree_b3,
                    Some((&mut self.dst_obj_cache, &mut self.new_dst_obj)),
                )?;
                b1 == b2
            }
            "tag" => self.tags_canonically_equal(src_old_oid, cd, 0)?,
            _ => false,
        };
        Ok(equal.then_some(cd))
    }

    fn tags_canonically_equal(&mut self, src_tag: GitOid, dst_tag: GitOid, depth: usize) -> Result<bool, BridgeError> {
        if depth >= MAX_TAG_DEPTH {
            return Err(BridgeError::general(format!("nested annotated tag depth exceeds {MAX_TAG_DEPTH}")));
        }
        let Some((sk, sraw)) = self.src_reader.read_object(&src_tag.to_hex())? else { return Ok(false) };
        let Some((dk, draw)) = self.dst_reader.read_object(&dst_tag.to_hex())? else { return Ok(false) };
        if sk != "tag" || dk != "tag" {
            return Ok(false);
        }
        let sp = parse_tag_raw(&sraw, self.pair.src.fmt())?;
        let dp = parse_tag_raw(&draw, self.pair.dst.fmt())?;
        if sp.target_type != dp.target_type || sp.tag_name != dp.tag_name {
            return Ok(false);
        }
        if canonical_tag_metadata_bytes(&sp) != canonical_tag_metadata_bytes(&dp) {
            return Ok(false);
        }
        match sp.target_type.as_str() {
            "tag" => self.tags_canonically_equal(sp.target, dp.target, depth + 1),
            "commit" => Ok(self.resolve_expected_peer_oid(sp.target, Some(dp.target))? == Some(dp.target)),
            "blob" => {
                let (_, sb) = self.src_reader.read_object(&sp.target.to_hex())?.ok_or_else(|| BridgeError::general("missing tag blob"))?;
                let (_, db) = self.dst_reader.read_object(&dp.target.to_hex())?.ok_or_else(|| BridgeError::general("missing peer tag blob"))?;
                Ok(self.ctx.hash_file(&sb) == self.ctx.hash_file(&db))
            }
            "tree" => {
                let b1 = compute_tree_b3(
                    self.pair.src.dir(),
                    &mut self.src_reader,
                    self.pair.src.fmt(),
                    &self.ctx,
                    sp.target,
                    &mut self.src_blob_b3,
                    &mut self.src_tree_b3,
                    Some((&mut self.src_obj_cache, &mut self.new_src_obj)),
                )?;
                let b2 = compute_tree_b3(
                    self.pair.dst.dir(),
                    &mut self.dst_reader,
                    self.pair.dst.fmt(),
                    &self.ctx,
                    dp.target,
                    &mut self.dst_blob_b3,
                    &mut self.dst_tree_b3,
                    Some((&mut self.dst_obj_cache, &mut self.new_dst_obj)),
                )?;
                Ok(b1 == b2)
            }
            _ => Ok(false),
        }
    }

    fn port_blob(&mut self, src_oid: GitOid) -> Result<(GitOid, B3Digest), BridgeError> {
        if let Some(&v) = self.blob_map.get(&src_oid) {
            return Ok(v);
        }
        let (kind, raw) = self.src_reader.read_object(&src_oid.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing blob {}", src_oid.to_hex())))?;
        if kind != "blob" {
            return Err(BridgeError::general(format!("expected blob {}, got {kind}", src_oid.to_hex())));
        }
        let dst_hex = String::from_utf8_lossy(&self.pair.dst.run(&["hash-object", "-w", "--no-filters", "--stdin"], Some(&raw))?).trim().to_owned();
        let dst_oid = GitOid::from_hex(&dst_hex, self.pair.dst.fmt()).map_err(BridgeError::general)?;
        let b3 = self.ctx.hash_file(&raw);
        self.blob_map.insert(src_oid, (dst_oid, b3));
        self.src_blob_b3.insert(src_oid, b3);
        self.new_src_obj.push((src_oid, b3));
        // Do NOT seed `self.dst_blob_b3` or `self.new_dst_obj` from source bytes — let
        // destination `compute_tree_b3` independently read back and hash the written object!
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
                self.pair.src.dir(),
                &mut self.src_reader,
                self.pair.src.fmt(),
                &self.ctx,
                src_tree,
                &mut self.src_blob_b3,
                &mut self.src_tree_b3,
                Some((&mut self.src_obj_cache, &mut self.new_src_obj)),
            )?;
            self.tree_map.insert(src_tree, (bd, b3));
            return Ok((bd, b3));
        }

        let (kind, sraw) =
            self.src_reader.read_object(&src_tree.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing tree {}", src_tree.to_hex())))?;
        if kind != "tree" {
            return Err(BridgeError::general(format!("expected tree {}, got {kind}", src_tree.to_hex())));
        }
        let s_entries = parse_raw_tree(&sraw, self.pair.src.fmt())?;

        let mut base_by_name: HashMap<Vec<u8>, (u32, GitOid, GitOid)> = HashMap::new();
        if let (Some(bs), Some(bd)) = (base_src_tree, base_dst_tree) {
            let (_, bs_raw) = self.src_reader.read_object(&bs.to_hex())?.ok_or_else(|| BridgeError::general("missing base src tree"))?;
            let (_, bd_raw) = self.dst_reader.read_object(&bd.to_hex())?.ok_or_else(|| BridgeError::general("missing base dst tree"))?;
            let bs_e = parse_raw_tree(&bs_raw, self.pair.src.fmt())?;
            let bd_e = parse_raw_tree(&bd_raw, self.pair.dst.fmt())?;
            let bd_map: HashMap<Vec<u8>, (u32, GitOid)> = bd_e.into_iter().map(|e| (e.name, (e.mode, e.oid))).collect();
            for se in bs_e {
                if let Some(&(dm, doid)) = bd_map.get(&se.name)
                    && dm == se.mode
                {
                    base_by_name.insert(se.name, (se.mode, se.oid, doid));
                }
            }
        }

        let mut dst_entries: Vec<(u32, Vec<u8>, GitOid)> = Vec::with_capacity(s_entries.len());
        let mut canon_entries = Vec::with_capacity(s_entries.len());
        for se in s_entries {
            let base_match = base_by_name.get(&se.name).copied();
            let ftype = se.mode & 0o170000;
            if ftype == 0o040000 {
                let (doid, b3) = match base_match {
                    Some((bm, bsoid, bdoid)) if (bm & 0o170000) == 0o040000 && bsoid == se.oid => {
                        let b3 = compute_tree_b3(
                            self.pair.src.dir(),
                            &mut self.src_reader,
                            self.pair.src.fmt(),
                            &self.ctx,
                            se.oid,
                            &mut self.src_blob_b3,
                            &mut self.src_tree_b3,
                            Some((&mut self.src_obj_cache, &mut self.new_src_obj)),
                        )?;
                        self.tree_map.insert(se.oid, (bdoid, b3));
                        (bdoid, b3)
                    }
                    Some((bm, bsoid, bdoid)) if (bm & 0o170000) == 0o040000 => self.port_tree_delta(se.oid, Some(bsoid), Some(bdoid), depth + 1)?,
                    _ => self.port_tree_delta(se.oid, None, None, depth + 1)?,
                };
                canon_entries.push(mk_canon_entry(&se.mode_raw, se.name.clone(), CanonicalTreeTargetOid::Tree(b3))?);
                dst_entries.push((se.mode, se.name, doid));
            } else if ftype == 0o160000 {
                return Err(fail_submodule(&se.name, se.oid));
            } else {
                let (doid, b3) = match base_match {
                    Some((bm, bsoid, bdoid)) if bm == se.mode && bsoid == se.oid => {
                        let b3 = if let Some(&d) = self.src_blob_b3.get(&se.oid) {
                            d
                        } else if let Some(d) = self.src_obj_cache.lookup(self.pair.src.dir(), "bolt-obj-b3", se.oid)? {
                            self.src_blob_b3.insert(se.oid, d);
                            d
                        } else {
                            let (bkind, braw) = self.src_reader.read_object(&se.oid.to_hex())?.ok_or_else(|| BridgeError::general("missing unchanged blob"))?;
                            if bkind != "blob" {
                                return Err(BridgeError::general(format!("expected blob {}, got {bkind}", se.oid.to_hex())));
                            }
                            let d = self.ctx.hash_file(&braw);
                            self.src_blob_b3.insert(se.oid, d);
                            self.new_src_obj.push((se.oid, d));
                            d
                        };
                        self.blob_map.insert(se.oid, (bdoid, b3));
                        (bdoid, b3)
                    }
                    _ => self.port_blob(se.oid)?,
                };
                canon_entries.push(mk_canon_entry(&se.mode_raw, se.name.clone(), CanonicalTreeTargetOid::Blob(b3))?);
                dst_entries.push((se.mode, se.name, doid));
            }
        }

        let refs_slice: Vec<(u32, &[u8], GitOid)> = dst_entries.iter().map(|(m, n, o)| (*m, n.as_slice(), *o)).collect();
        let dst_tree_oid = self.dst_mktree.write_tree(&refs_slice)?;
        let canonical = encode_canonical_tree_oid(&canon_entries).map_err(BridgeError::general)?;
        let b3 = self.ctx.hash_dir(&canonical);
        self.tree_map.insert(src_tree, (dst_tree_oid, b3));
        self.src_tree_b3.insert(src_tree, b3);
        self.new_src_obj.push((src_tree, b3));
        // Do NOT seed `self.dst_tree_b3` or `self.new_dst_obj` from source bytes — let
        // destination `compute_tree_b3` independently read back and verify the written tree!
        self.stats.trees_translated += 1;
        Ok((dst_tree_oid, b3))
    }

    /// Peel a `mergetag` tag chain (bounded by `MAX_TAG_DEPTH` + cycle guard) to discover
    /// any terminal commit target so `port_commit_graph` schedules it iteratively before the merge.
    fn peel_mergetag_tag_to_commit(&mut self, mut cur: GitOid) -> Result<Option<GitOid>, BridgeError> {
        let mut seen = HashSet::new();
        for _ in 0..=MAX_TAG_DEPTH {
            if !seen.insert(cur) {
                return Err(BridgeError::general(format!("cyclic mergetag tag target {}", cur.to_hex())));
            }
            let (kind, raw) =
                self.src_reader.read_object(&cur.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing mergetag target tag {}", cur.to_hex())))?;
            if kind != "tag" {
                return Err(BridgeError::general(format!("mergetag target {} declared as tag, found {kind}", cur.to_hex())));
            }
            let tag = parse_tag_raw(&raw, self.pair.src.fmt())?;
            match tag.target_type.as_str() {
                "commit" => return Ok(Some(tag.target)),
                "tag" => cur = tag.target,
                _ => return Ok(None),
            }
        }
        Err(BridgeError::general(format!("nested annotated tag depth exceeds {MAX_TAG_DEPTH}")))
    }

    fn port_commit_graph(&mut self, tip_src: GitOid) -> Result<GitOid, BridgeError> {
        if let Some((dst_oid, _)) = self.resolve_peer_commit(tip_src)? {
            return Ok(dst_oid);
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
            let (kind, raw) = self.src_reader.read_object(&oid.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing commit {}", oid.to_hex())))?;
            if kind != "commit" {
                return Err(BridgeError::general(format!("expected commit {}, got {kind}", oid.to_hex())));
            }
            let parsed = parse_commit_raw(&raw, self.pair.src.fmt())?;
            let mt_targets = extract_mergetag_targets(&parsed, self.pair.src.fmt())?;
            raw_cache.insert(oid, raw);
            stack.push((oid, true));
            for (mt_oid, mt_type) in mt_targets {
                let dep_commit = match mt_type.as_str() {
                    "commit" => Some(mt_oid),
                    "tag" => self.peel_mergetag_tag_to_commit(mt_oid)?,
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
            let parsed = parse_commit_raw(&raw, self.pair.src.fmt())?;
            let mut dst_parents = Vec::with_capacity(parsed.parents.len());
            let mut parent_h3s = Vec::with_capacity(parsed.parents.len());
            for &p in &parsed.parents {
                let (dp, ph3) = self.resolve_peer_commit(p)?.ok_or_else(|| BridgeError::general(format!("parent {} missing peer mapping", p.to_hex())))?;
                dst_parents.push(dp);
                parent_h3s.push(ph3);
            }

            let (base_st, base_dt) = if let (Some(&sp0), Some(&dp0)) = (parsed.parents.first(), dst_parents.first()) {
                let st = if let Some(&t) = src_commit_trees.get(&sp0) {
                    Some(t)
                } else if let Some((_, prow)) = self.src_reader.read_object(&sp0.to_hex())? {
                    let t = parse_commit_raw(&prow, self.pair.src.fmt())?.tree;
                    src_commit_trees.insert(sp0, t);
                    Some(t)
                } else {
                    None
                };
                let dt = if let Some(&t) = dst_commit_trees.get(&dp0) {
                    Some(t)
                } else if let Some((_, prow)) = self.dst_reader.read_object(&dp0.to_hex())? {
                    let t = parse_commit_raw(&prow, self.pair.dst.fmt())?.tree;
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
                self.pair.dst.dir(),
                &mut self.dst_reader,
                self.pair.dst.fmt(),
                &self.ctx,
                dst_tree,
                &mut self.dst_blob_b3,
                &mut self.dst_tree_b3,
                Some((&mut self.dst_obj_cache, &mut self.new_dst_obj)),
            )?;
            let mut mergetag_extra: HashMap<(GitOid, String), GitOid> = HashMap::new();
            for (mt_oid, mt_type) in extract_mergetag_targets(&parsed, self.pair.src.fmt())? {
                if mt_type == "commit" && parsed.parents.contains(&mt_oid) {
                    continue;
                }
                if !mergetag_extra.contains_key(&(mt_oid, mt_type.clone())) {
                    let (dst_mt, actual_kind) = self.port_target(mt_oid, 0)?;
                    if actual_kind != mt_type {
                        return Err(BridgeError::general(format!(
                            "mergetag target {} declared as {:?}, found {actual_kind}",
                            mt_oid.to_hex(),
                            sanitize_for_tty(&mt_type)
                        )));
                    }
                    mergetag_extra.insert((mt_oid, mt_type), dst_mt);
                }
            }
            let rewritten = rewrite_commit_bytes(&parsed, dst_tree, &dst_parents, self.pair.src.fmt(), self.pair.dst.fmt(), |target, kind| {
                mergetag_extra
                    .get(&(target, kind.to_owned()))
                    .copied()
                    .ok_or_else(|| BridgeError::general(format!("missing mergetag target {kind} {}", target.to_hex())))
            })?;
            let dst_hex = String::from_utf8_lossy(&self.pair.dst.run(&["hash-object", "-t", "commit", "-w", "--stdin"], Some(&rewritten))?).trim().to_owned();
            let dst_oid = GitOid::from_hex(&dst_hex, self.pair.dst.fmt()).map_err(BridgeError::general)?;
            let witness = VerifiedCommit::verify(&self.ctx, oid, dst_oid, src_tree_b3, dst_tree_b3, &parent_h3s, &raw, &rewritten)?;

            self.in_progress_commits.remove(&oid);
            src_commit_trees.insert(oid, parsed.tree);
            dst_commit_trees.insert(dst_oid, dst_tree);
            self.commit_map.insert(witness.src(), (witness.dst(), witness.h3()));
            self.new_src_rev.push((witness.src(), witness.h3()));
            self.new_dst_rev.push((witness.dst(), witness.h3()));
            self.new_dst_idx_rows.push(IndexRow { digest: *witness.h3().as_bytes(), oid: witness.dst() });
            self.stats.commits_translated += 1;
        }
        Ok(self.commit_map[&tip_src].0)
    }

    fn port_target(&mut self, src_oid: GitOid, depth: usize) -> Result<(GitOid, String), BridgeError> {
        if depth > MAX_TAG_DEPTH {
            return Err(BridgeError::general(format!("nested annotated tag depth exceeds {MAX_TAG_DEPTH}")));
        }
        let (kind, raw) =
            self.src_reader.read_object(&src_oid.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing object {}", src_oid.to_hex())))?;
        match kind.as_str() {
            "commit" => Ok((self.port_commit_graph(src_oid)?, kind)),
            "tree" => {
                let (dst_tree, src_b3) = self.port_tree_delta(src_oid, None, None, 0)?;
                let dst_b3 = compute_tree_b3(
                    self.pair.dst.dir(),
                    &mut self.dst_reader,
                    self.pair.dst.fmt(),
                    &self.ctx,
                    dst_tree,
                    &mut self.dst_blob_b3,
                    &mut self.dst_tree_b3,
                    Some((&mut self.dst_obj_cache, &mut self.new_dst_obj)),
                )?;
                if src_b3 != dst_b3 {
                    return Err(BridgeError::verification(format!("canonical tree BLAKE3 mismatch on {}", src_oid.to_hex())));
                }
                Ok((dst_tree, kind))
            }
            "blob" => {
                let (dst_blob, src_b3) = self.port_blob(src_oid)?;
                let (dk, draw) = self
                    .dst_reader
                    .read_object(&dst_blob.to_hex())?
                    .ok_or_else(|| BridgeError::verification(format!("missing written blob {}", dst_blob.to_hex())))?;
                if dk != "blob" || self.ctx.hash_file(&draw) != src_b3 {
                    return Err(BridgeError::verification(format!("canonical blob BLAKE3 mismatch on {}", src_oid.to_hex())));
                }
                Ok((dst_blob, kind))
            }
            "tag" => {
                let parsed = parse_tag_raw(&raw, self.pair.src.fmt())?;
                let (dst_target, actual_type) = self.port_target(parsed.target, depth + 1)?;
                if actual_type != parsed.target_type {
                    return Err(BridgeError::general(format!(
                        "annotated tag declared type {:?} does not match actual target kind {:?}",
                        sanitize_for_tty(&parsed.target_type),
                        actual_type
                    )));
                }
                let rewritten = rewrite_tag_bytes(&parsed, dst_target, self.pair.src.fmt(), self.pair.dst.fmt());
                let dst_hex = String::from_utf8_lossy(&self.pair.dst.run(&["hash-object", "-t", "tag", "-w", "--stdin"], Some(&rewritten))?).trim().to_owned();
                let dst_oid = GitOid::from_hex(&dst_hex, self.pair.dst.fmt()).map_err(BridgeError::general)?;
                self.stats.tags_translated += 1;
                Ok((dst_oid, kind))
            }
            other => Err(BridgeError::general(format!("unsupported Git object type {other:?}"))),
        }
    }

    fn flush_stores_and_commit_tx(self, mut tx_ops: Vec<RefTxOp>) -> Result<BridgeStats, BridgeError> {
        if !self.new_src_rev.is_empty() {
            save_rev_map_entries(self.pair.src.dir(), self.pair.src.fmt(), &self.new_src_rev, false)?;
        }
        if !self.new_dst_rev.is_empty() {
            save_rev_map_entries(self.pair.dst.dir(), self.pair.dst.fmt(), &self.new_dst_rev, false)?;
        }
        if !self.new_src_obj.is_empty() {
            save_obj_b3_entries(self.pair.src.dir(), self.pair.src.fmt(), &self.new_src_obj, false)?;
        }
        if !self.new_dst_obj.is_empty() {
            save_obj_b3_entries(self.pair.dst.dir(), self.pair.dst.fmt(), &self.new_dst_obj, false)?;
        }
        if !self.new_dst_idx_rows.is_empty() {
            let new_idx = build_index_commit(&self.pair.dst, self.dst_idx, &self.new_dst_idx_rows, false)?;
            tx_ops.push(RefTxOp::Update { refname: INDEX_REF.to_owned(), expected_old: self.dst_idx, new_oid: new_idx });
        }
        self.pair.dst.update_refs_atomic(&tx_ops)?;
        Ok(self.stats)
    }

    fn execute_batch(mut self, updates: &[RefUpdate]) -> Result<BridgeStats, BridgeError> {
        let mut tx_ops: Vec<RefTxOp> = Vec::with_capacity(updates.len() + 1);
        for upd in updates {
            if is_reserved_bridge_ref(&upd.refname) {
                return Err(BridgeError::general(format!("refusing client push to reserved namespace {:?}", sanitize_for_tty(&upd.refname))));
            }
            self.pair.src.validate_refname(&upd.refname)?;
            // Verify the client-supplied `old_oid` matches the ACTUAL source ref under lock
            // so forged client `old` values cannot advance the peer before local rejection!
            let actual_src = self.pair.src.resolve_direct_ref(&upd.refname)?;
            if actual_src != upd.old_oid {
                return Err(BridgeError::conflict(format!(
                    "stale or mismatched source old_oid on {:?}: source is at {:?}, push declared {:?}",
                    sanitize_for_tty(&upd.refname),
                    actual_src.map(|o| o.to_hex()),
                    upd.old_oid.map(|o| o.to_hex())
                )));
            }
            let current_dst = self.pair.dst.resolve_direct_ref(&upd.refname)?;
            let expected_old_dst = match (upd.old_oid, current_dst) {
                (None, None) => None,
                (None, Some(_)) | (Some(_), None) => {
                    return Err(BridgeError::conflict(format!(
                        "concurrent push / non-fast-forward on {:?}: peer is at {:?}, source old_oid was {:?} (pull & rebase/merge first)",
                        sanitize_for_tty(&upd.refname),
                        current_dst.map(|o| o.to_hex()),
                        upd.old_oid.map(|o| o.to_hex())
                    )));
                }
                (Some(old_s), Some(cd)) => self.resolve_expected_peer_oid(old_s, Some(cd))?,
            };
            if current_dst != expected_old_dst {
                return Err(BridgeError::conflict(format!(
                    "concurrent push / non-fast-forward on {:?}: peer is at {:?}, expected {:?} (pull & rebase/merge first)",
                    sanitize_for_tty(&upd.refname),
                    current_dst.map(|o| o.to_hex()),
                    expected_old_dst.map(|o| o.to_hex())
                )));
            }
            match upd.new_oid {
                None => {
                    if let Some(old_d) = expected_old_dst {
                        tx_ops.push(RefTxOp::Delete { refname: upd.refname.clone(), expected_old: old_d });
                        self.stats.refs_deleted += 1;
                    }
                }
                Some(new_s) => {
                    let (new_d, _) = self.port_target(new_s, 0)?;
                    tx_ops.push(RefTxOp::Update { refname: upd.refname.clone(), expected_old: expected_old_dst, new_oid: new_d });
                    self.stats.refs_updated += 1;
                }
            }
        }
        self.flush_stores_and_commit_tx(tx_ops)
    }

    fn execute_sync_ops(mut self, ops: &[SyncOp]) -> Result<BridgeStats, BridgeError> {
        let mut tx_ops: Vec<RefTxOp> = Vec::with_capacity(ops.len() + 1);
        for op in ops {
            match op {
                SyncOp::Update { refname, expected_dst, new_src } => {
                    let (new_d, _) = self.port_target(*new_src, 0)?;
                    tx_ops.push(RefTxOp::Update { refname: refname.clone(), expected_old: *expected_dst, new_oid: new_d });
                    self.stats.refs_updated += 1;
                }
                SyncOp::Delete { refname, expected_dst } => {
                    tx_ops.push(RefTxOp::Delete { refname: refname.clone(), expected_old: *expected_dst });
                    self.stats.refs_deleted += 1;
                }
            }
        }
        self.flush_stores_and_commit_tx(tx_ops)
    }
}

enum SyncOp {
    Update { refname: String, expected_dst: Option<GitOid>, new_src: GitOid },
    Delete { refname: String, expected_dst: GitOid },
}

pub fn cmd_pre_receive(real_git: &Path, src_dir: &Path, peer_dir: &Path, lock_path: Option<&Path>, stdin_text: &str) -> Result<BridgeStats, BridgeError> {
    let src = Repo::open(real_git, src_dir)?.with_quarantine();
    let dst = Repo::open(real_git, peer_dir)?;
    let pair = RepoPair::new(src, dst)?;
    let lock_file = lock_path.map(Path::to_path_buf).unwrap_or_else(|| pair.default_lock_path());
    let _guard = acquire_lock(&lock_file)?;
    let updates = parse_hook_lines(stdin_text, pair.src.fmt())?;
    BridgeSession::open(pair)?.execute_batch(&updates)
}

pub fn cmd_post_receive(real_git: &Path, src_dir: &Path, peer_dir: &Path, lock_path: Option<&Path>, stdin_text: &str) -> Result<usize, BridgeError> {
    let pair = RepoPair::open(real_git, src_dir, peer_dir)?;
    let lock_file = lock_path.map(Path::to_path_buf).unwrap_or_else(|| pair.default_lock_path());
    let _guard = acquire_lock(&lock_file)?;
    let updates = parse_hook_lines(stdin_text, pair.src.fmt())?;
    update_local_index_for_updates(&pair.src, &updates)
}

pub(crate) fn update_local_index_for_updates(repo: &Repo, updates: &[RefUpdate]) -> Result<usize, BridgeError> {
    let mut rows = Vec::new();
    let mut seen = HashSet::new();
    let mut rev_cache = ShardCache::default();
    let mut new_rev = Vec::new();
    for u in updates {
        if u.refname == INDEX_REF {
            continue;
        }
        let Some(new_oid) = u.new_oid else { continue };
        let range = match u.old_oid {
            Some(old) => format!("{}..{}", old.to_hex(), new_oid.to_hex()),
            None => new_oid.to_hex(),
        };
        let Ok(out) = repo.run(&["rev-list", &range], None) else { continue };
        for line in String::from_utf8_lossy(&out).lines() {
            let s = line.trim();
            if s.is_empty() {
                continue;
            }
            let Ok(oid) = GitOid::from_hex(s, repo.fmt()) else { continue };
            if !seen.insert(oid) {
                continue;
            }
            let digest = if let Some(d) = rev_cache.lookup(repo.dir(), "bolt-rev", oid)? {
                d
            } else {
                let h3 = compute_commit_h3(repo, oid)?;
                new_rev.push((oid, h3));
                *h3.as_bytes()
            };
            rows.push(IndexRow { digest, oid });
        }
    }
    if !new_rev.is_empty() {
        save_rev_map_entries(repo.dir(), repo.fmt(), &new_rev, false)?;
    }
    if !rows.is_empty() {
        let cur_idx = repo.resolve_direct_ref(INDEX_REF)?;
        let new_idx = build_index_commit(repo, cur_idx, &rows, false)?;
        repo.update_refs_atomic(&[RefTxOp::Update { refname: INDEX_REF.to_owned(), expected_old: cur_idx, new_oid: new_idx }])?;
    }
    Ok(rows.len())
}

pub fn cmd_init_pair(
    real_git: &Path,
    repo_a: &Path,
    repo_b: &Path,
    lock_path: Option<&Path>,
    bin_path: &Path,
    force: bool,
) -> Result<(PathBuf, PathBuf), BridgeError> {
    let a_exists = repo_a.join("HEAD").exists();
    let b_exists = repo_b.join("HEAD").exists();
    if !a_exists && !b_exists {
        fs::create_dir_all(repo_a).map_err(|e| BridgeError::general(format!("create {}: {e}", repo_a.display())))?;
        let st = std::process::Command::new(real_git)
            .args(["init", "--bare", "-q", "-b", "main", "--object-format=sha1"])
            .arg(repo_a)
            .status()
            .map_err(|e| BridgeError::general(format!("git init sha1: {e}")))?;
        if !st.success() {
            return Err(BridgeError::general("git init --bare --object-format=sha1 failed"));
        }
    }
    let a_now = repo_a.join("HEAD").exists();
    if a_now && !b_exists {
        let a_repo = Repo::open(real_git, repo_a)?;
        let opp = if a_repo.fmt() == ObjectFormat::Sha1 { "sha256" } else { "sha1" };
        fs::create_dir_all(repo_b).map_err(|e| BridgeError::general(format!("create {}: {e}", repo_b.display())))?;
        let st = std::process::Command::new(real_git)
            .args(["init", "--bare", "-q", "-b", "main", &format!("--object-format={opp}")])
            .arg(repo_b)
            .status()
            .map_err(|e| BridgeError::general(format!("git init {opp}: {e}")))?;
        if !st.success() {
            return Err(BridgeError::general(format!("git init --bare --object-format={opp} failed")));
        }
    } else if !a_now && b_exists {
        let b_repo = Repo::open(real_git, repo_b)?;
        let opp = if b_repo.fmt() == ObjectFormat::Sha1 { "sha256" } else { "sha1" };
        fs::create_dir_all(repo_a).map_err(|e| BridgeError::general(format!("create {}: {e}", repo_a.display())))?;
        let st = std::process::Command::new(real_git)
            .args(["init", "--bare", "-q", "-b", "main", &format!("--object-format={opp}")])
            .arg(repo_a)
            .status()
            .map_err(|e| BridgeError::general(format!("git init {opp}: {e}")))?;
        if !st.success() {
            return Err(BridgeError::general(format!("git init --bare --object-format={opp} failed")));
        }
    }

    let pair = RepoPair::open(real_git, repo_a, repo_b)?;
    let bin_abs = fs::canonicalize(bin_path).unwrap_or_else(|_| bin_path.to_path_buf());
    let lock_arg = lock_path.map(|p| {
        let abs = if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir().unwrap_or_default().join(p) };
        format!(" --lock {}", shell_quote(&normalize_hook_path(&abs)))
    });

    for (this_repo, peer_repo) in [(pair.sha1(), pair.sha256()), (pair.sha256(), pair.sha1())] {
        let hooks = this_repo.dir().join("hooks");
        fs::create_dir_all(&hooks).map_err(|e| BridgeError::general(format!("create hooks dir: {e}")))?;
        let bin_q = shell_quote(&normalize_hook_path(&bin_abs));
        let peer_q = shell_quote(&normalize_hook_path(peer_repo.dir()));
        let lock_s = lock_arg.as_deref().unwrap_or("");
        let pre = format!("#!/bin/sh\n# managed by bolt-bridge\nset -eu\nexec {bin_q} hook pre-receive --peer {peer_q}{lock_s}\n");
        let post = format!("#!/bin/sh\n# managed by bolt-bridge\nset -eu\nexec {bin_q} hook post-receive --peer {peer_q}{lock_s}\n");
        for (name, body) in [("pre-receive", pre), ("post-receive", post)] {
            let p = hooks.join(name);
            if p.exists() && !force {
                let prev = fs::read_to_string(&p).unwrap_or_default();
                if !prev.contains("# managed by bolt-bridge") {
                    return Err(BridgeError::general(format!("refusing to overwrite existing foreign hook {} (re-run with --force to replace)", p.display())));
                }
            }
            atomic_write_executable(&p, body.as_bytes())?;
        }
    }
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

pub fn cmd_sync(
    real_git: &Path,
    src_dir: &Path,
    dst_dir: &Path,
    refs: &[String],
    all: bool,
    prune: bool,
    lock_path: Option<&Path>,
) -> Result<BridgeStats, BridgeError> {
    if all && !refs.is_empty() {
        return Err(BridgeError::general("--all and --ref are mutually exclusive"));
    }
    if !all && refs.is_empty() {
        return Err(BridgeError::general("sync requires --all or at least one --ref <refname>"));
    }
    if prune && !all {
        return Err(BridgeError::general("--prune requires --all"));
    }
    let pair = RepoPair::open(real_git, src_dir, dst_dir)?;
    let lock_file = lock_path.map(Path::to_path_buf).unwrap_or_else(|| pair.default_lock_path());
    let _guard = acquire_lock(&lock_file)?;

    let src_refs: BTreeMap<String, GitOid> = if all {
        pair.src.list_refs(&["refs/heads", "refs/tags"])?
    } else {
        let mut m = BTreeMap::new();
        for r in refs {
            if is_reserved_bridge_ref(r) {
                return Err(BridgeError::general(format!("refusing to sync reserved ref {:?}", sanitize_for_tty(r))));
            }
            pair.src.validate_refname(r)?;
            let o = pair.src.resolve_direct_ref(r)?.ok_or_else(|| BridgeError::general(format!("source ref not found: {}", sanitize_for_tty(r))))?;
            m.insert(r.clone(), o);
        }
        m
    };

    let mut session = BridgeSession::open(pair.clone())?;
    let mut ops = Vec::new();
    let mut local_idx_updates = Vec::new();
    let dst_refs = if all { pair.dst.list_refs(&["refs/heads", "refs/tags"])? } else { BTreeMap::new() };

    for (refname, src_oid) in &src_refs {
        if is_reserved_bridge_ref(refname) {
            continue;
        }
        let cur_dst = if all { dst_refs.get(refname).copied() } else { pair.dst.resolve_direct_ref(refname)? };
        if let Some(cd) = cur_dst
            && session.resolve_expected_peer_oid(*src_oid, Some(cd))? == Some(cd)
        {
            continue;
        }
        ops.push(SyncOp::Update { refname: refname.clone(), expected_dst: cur_dst, new_src: *src_oid });
        local_idx_updates.push(RefUpdate { old_oid: None, new_oid: Some(*src_oid), refname: refname.clone() });
    }
    if prune && all {
        for (refname, cd) in &dst_refs {
            if is_reserved_bridge_ref(refname) || src_refs.contains_key(refname) {
                continue;
            }
            ops.push(SyncOp::Delete { refname: refname.clone(), expected_dst: *cd });
        }
    }
    if ops.is_empty() {
        return Ok(BridgeStats::default());
    }
    let stats = session.execute_sync_ops(&ops)?;
    let _ = update_local_index_for_updates(&pair.src, &local_idx_updates)?;
    Ok(stats)
}

pub fn cmd_verify_parity(real_git: &Path, repo_a: &Path, repo_b: &Path) -> Result<VerifyStats, BridgeError> {
    let pair = RepoPair::open(real_git, repo_a, repo_b)?;
    let r1 = pair.src.list_refs(&["refs/heads", "refs/tags"])?;
    let r2 = pair.dst.list_refs(&["refs/heads", "refs/tags"])?;

    let k1_set: BTreeSet<&String> = r1.keys().filter(|k| k.as_str() != INDEX_REF).collect();
    let k2_set: BTreeSet<&String> = r2.keys().filter(|k| k.as_str() != INDEX_REF).collect();
    let missing_in_2: Vec<String> = k1_set.difference(&k2_set).map(|s| (*s).clone()).collect();
    let missing_in_1: Vec<String> = k2_set.difference(&k1_set).map(|s| (*s).clone()).collect();

    let mut mismatches = Vec::new();
    if !missing_in_1.is_empty() || !missing_in_2.is_empty() {
        if !missing_in_1.is_empty() {
            mismatches.push(format!("refs missing in {}: {:?}", pair.src.dir().display(), missing_in_1));
        }
        if !missing_in_2.is_empty() {
            mismatches.push(format!("refs missing in {}: {:?}", pair.dst.dir().display(), missing_in_2));
        }
        return Err(BridgeError::verification(mismatches.join("; ")));
    }

    let ctx = ContextKeys::new();
    let mut rd1 = pair.src.reader()?;
    let mut rd2 = pair.dst.reader()?;
    let mut b1 = HashMap::new();
    let mut t1 = HashMap::new();
    let mut b2 = HashMap::new();
    let mut t2 = HashMap::new();

    let mut checked = 0usize;
    for refname in k1_set {
        let o1 = r1[refname];
        let o2 = r2[refname];
        let d1 = canonical_object_digest(&pair.src, &mut rd1, &ctx, o1, &mut b1, &mut t1, 0)?;
        let d2 = canonical_object_digest(&pair.dst, &mut rd2, &ctx, o2, &mut b2, &mut t2, 0)?;
        if d1 != d2 {
            mismatches.push(format!("ref {refname}: canonical digest mismatch ({d1} != {d2})"));
        }
        checked += 1;
    }

    if !mismatches.is_empty() {
        return Err(BridgeError::verification(mismatches.join("; ")));
    }
    Ok(VerifyStats { refs_checked: checked, mismatches })
}

fn canonical_object_digest(
    repo: &Repo,
    reader: &mut BatchReader,
    ctx: &ContextKeys,
    oid: GitOid,
    blob_b3: &mut HashMap<GitOid, B3Digest>,
    tree_b3: &mut HashMap<GitOid, B3Digest>,
    depth: usize,
) -> Result<String, BridgeError> {
    if depth > MAX_TAG_DEPTH {
        return Err(BridgeError::general(format!("nested annotated tag depth exceeds {MAX_TAG_DEPTH}")));
    }
    let (kind, raw) = reader.read_object(&oid.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing object {}", oid.to_hex())))?;
    match kind.as_str() {
        "commit" => {
            let h3 = compute_commit_h3(repo, oid)?;
            Ok(format!("commit:b3:{}", h3.to_crockford()))
        }
        "tree" => {
            let d = compute_tree_b3(repo.dir(), reader, repo.fmt(), ctx, oid, blob_b3, tree_b3, None)?;
            Ok(format!("tree:b3:{}", to_crockford_32(&d)))
        }
        "blob" => Ok(format!("blob:b3:{}", to_crockford_32(&ctx.hash_file(&raw)))),
        "tag" => {
            let parsed = parse_tag_raw(&raw, repo.fmt())?;
            let target_d = canonical_object_digest(repo, reader, ctx, parsed.target, blob_b3, tree_b3, depth + 1)?;
            let meta = canonical_tag_metadata_bytes(&parsed);
            let meta_h = to_crockford_32(&ctx.hash_file(&meta));
            Ok(format!("tag:{meta_h}->{target_d}"))
        }
        other => Err(BridgeError::general(format!("unsupported object kind {other:?}"))),
    }
}

pub fn cmd_status(real_git: &Path, repo_a: &Path, repo_b: &Path) -> Result<(RepoStatus, RepoStatus), BridgeError> {
    let pair = RepoPair::open(real_git, repo_a, repo_b)?;
    let inspect = |r: &Repo| -> Result<RepoStatus, BridgeError> {
        let branches = r.list_refs(&["refs/heads"])?.len();
        let tags = r.list_refs(&["refs/tags"])?.len();
        let has_index = r.resolve_direct_ref(INDEX_REF)?.is_some();
        let (rev_shards, rev_entries) = count_rev_entries(r.dir(), "bolt-rev", r.fmt())?;
        let (obj_b3_shards, obj_b3_entries) = count_rev_entries(r.dir(), "bolt-obj-b3", r.fmt())?;
        Ok(RepoStatus {
            path: r.dir().display().to_string(),
            format: r.fmt().as_str().to_owned(),
            branch_count: branches,
            tag_count: tags,
            has_index,
            rev_shards,
            rev_entries,
            obj_b3_shards,
            obj_b3_entries,
            has_pre_receive: r.dir().join("hooks/pre-receive").is_file(),
            has_post_receive: r.dir().join("hooks/post-receive").is_file(),
        })
    };
    Ok((inspect(&pair.src)?, inspect(&pair.dst)?))
}

fn compute_commit_h3(repo: &Repo, oid: GitOid) -> Result<H3Digest, BridgeError> {
    let mut gr = GitRepo::open(Some(repo.dir()))?;
    let (_, link_rep) = inspect_revision_links(&mut gr, &oid.to_hex(), None, None, true, false)?;
    link_rep.and_then(|r| r.digest).ok_or_else(|| BridgeError::general(format!("git-bolt did not produce H3 digest for {}", oid.to_hex())))
}
