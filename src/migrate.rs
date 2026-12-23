//! Wave-parallel Packfile v2 cold-start bulk sync engine (`sync_bulk`):
//! strictly reachability-scoped to selected refs, crash-only pack publication,
//! non-tautological destination tip verification, single-transaction atomic ref + index commit,
//! and bounded delta repacking.

use crate::bridge::{BridgeStats, CanonicalVerifier, check_sync_fast_forward};
use crate::error::BridgeError;
use crate::git::{BatchReader, RefTxOp, RepoPair, hash_git_object};
use crate::store::{build_index_commit, current_index, save_digest_entries};
use crate::translate::{
    MAX_TAG_DEPTH, ParsedTag, TreeMode, VerifiedCommit, encode_raw_tree, extract_mergetag_targets, fail_submodule, hash_tree, iter_raw_tree, parse_commit_raw,
    parse_raw_tree, parse_tag_raw, peel_tag_to_commit, rewrite_commit_bytes, rewrite_tag_bytes,
};
use flate2::{Compression, write::ZlibEncoder};
use git_bolt::canonical::{Target, hash_file};
use git_bolt::digest::B3Digest;
use git_bolt::git::{GitOid, ObjectFormat};
use git_bolt::index::{INDEX_REF, IndexRow};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::process::Stdio;

const OBJ_COMMIT: u8 = 1;
const OBJ_TREE: u8 = 2;
const OBJ_BLOB: u8 = 3;
const OBJ_TAG: u8 = 4;

fn encode_pack_entry(obj_type: u8, payload: &[u8]) -> Result<Vec<u8>, BridgeError> {
    let mut out = Vec::with_capacity(16 + (payload.len() / 2).max(64));
    let mut size = payload.len();
    let mut first = (obj_type << 4) | ((size & 0x0f) as u8);
    size >>= 4;
    if size > 0 {
        first |= 0x80;
    }
    out.push(first);
    while size > 0 {
        let mut b = (size & 0x7f) as u8;
        size >>= 7;
        if size > 0 {
            b |= 0x80;
        }
        out.push(b);
    }
    let mut z = ZlibEncoder::new(out, Compression::fast());
    z.write_all(payload).map_err(|e| BridgeError::general(format!("zlib compress pack entry: {e}")))?;
    z.finish().map_err(|e| BridgeError::general(format!("zlib finish pack entry: {e}")))
}

struct PackWriter {
    file: BufWriter<File>,
    path: PathBuf,
    fmt: ObjectFormat,
    expected: u32,
    written: u32,
    seen: FxHashSet<GitOid>,
    sha1: Sha1,
    sha256: Sha256,
}

impl PackWriter {
    fn create(path: PathBuf, fmt: ObjectFormat, expected: u32) -> Result<Self, BridgeError> {
        let f = fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|e| BridgeError::general(format!("create pack {}: {e}", path.display())))?;
        let mut w = Self {
            file: BufWriter::with_capacity(4 * 1024 * 1024, f),
            path,
            fmt,
            expected,
            written: 0,
            seen: FxHashSet::default(),
            sha1: Sha1::new(),
            sha256: Sha256::new(),
        };
        let mut hdr = [0u8; 12];
        hdr[0..4].copy_from_slice(b"PACK");
        hdr[4..8].copy_from_slice(&2u32.to_be_bytes());
        hdr[8..12].copy_from_slice(&expected.to_be_bytes());
        w.write_hashed(&hdr)?;
        Ok(w)
    }

    fn write_hashed(&mut self, bytes: &[u8]) -> Result<(), BridgeError> {
        self.file.write_all(bytes).map_err(|e| BridgeError::general(format!("write pack: {e}")))?;
        match self.fmt {
            ObjectFormat::Sha1 => self.sha1.update(bytes),
            ObjectFormat::Sha256 => self.sha256.update(bytes),
        }
        Ok(())
    }

    fn write_encoded(&mut self, oid: GitOid, encoded: &[u8]) -> Result<(), BridgeError> {
        if !self.seen.insert(oid) {
            return Ok(());
        }
        self.write_hashed(encoded)?;
        self.written = self.written.checked_add(1).ok_or_else(|| BridgeError::general("pack object count overflow"))?;
        Ok(())
    }

    fn finish(mut self) -> Result<(PathBuf, String), BridgeError> {
        self.file.flush().map_err(|e| BridgeError::general(format!("flush pack: {e}")))?;
        let mut f = self.file.into_inner().map_err(|e| BridgeError::general(format!("finalize pack writer: {e}")))?;
        let trailer: Vec<u8> = if self.written == self.expected {
            match self.fmt {
                ObjectFormat::Sha1 => self.sha1.finalize().to_vec(),
                ObjectFormat::Sha256 => self.sha256.finalize().to_vec(),
            }
        } else {
            f.seek(SeekFrom::Start(8)).map_err(|e| BridgeError::general(e.to_string()))?;
            f.write_all(&self.written.to_be_bytes()).map_err(|e| BridgeError::general(e.to_string()))?;
            f.seek(SeekFrom::Start(0)).map_err(|e| BridgeError::general(e.to_string()))?;
            let mut buf = vec![0u8; 256 * 1024];
            let mut h1 = Sha1::new();
            let mut h2 = Sha256::new();
            loop {
                let n = f.read(&mut buf).map_err(|e| BridgeError::general(e.to_string()))?;
                if n == 0 {
                    break;
                }
                match self.fmt {
                    ObjectFormat::Sha1 => h1.update(&buf[..n]),
                    ObjectFormat::Sha256 => h2.update(&buf[..n]),
                }
            }
            match self.fmt {
                ObjectFormat::Sha1 => h1.finalize().to_vec(),
                ObjectFormat::Sha256 => h2.finalize().to_vec(),
            }
        };
        f.write_all(&trailer).map_err(|e| BridgeError::general(format!("write pack trailer: {e}")))?;
        f.sync_all().map_err(|e| BridgeError::general(format!("sync pack: {e}")))?;
        Ok((self.path, git_bolt::hex::to_hex(&trailer)))
    }
}

/// Unified tag translator for both Phase 3 `mergetag` (`type tag`) dependencies and Phase 4 standalone tags.
struct BulkTagCtx<'a> {
    pair: &'a RepoPair,
    parsed_tags: FxHashMap<GitOid, ParsedTag>,
    src_reader: Option<BatchReader>,
    tag_map: FxHashMap<GitOid, (GitOid, usize)>,
    visiting: FxHashSet<GitOid>,
}

impl<'a> BulkTagCtx<'a> {
    fn new(pair: &'a RepoPair, raw_tags: &FxHashMap<GitOid, Vec<u8>>) -> Result<Self, BridgeError> {
        let mut parsed_tags = FxHashMap::with_capacity_and_hasher(raw_tags.len(), Default::default());
        for (&oid, raw) in raw_tags {
            parsed_tags.insert(oid, parse_tag_raw(raw, pair.src().fmt())?);
        }
        Ok(Self { pair, parsed_tags, src_reader: None, tag_map: FxHashMap::default(), visiting: FxHashSet::default() })
    }

    fn load_tag(&mut self, oid: GitOid) -> Result<ParsedTag, BridgeError> {
        if let Some(tag) = self.parsed_tags.get(&oid) {
            return Ok(tag.clone());
        }
        let reader = match &mut self.src_reader {
            Some(r) => r,
            None => {
                self.src_reader = Some(self.pair.src().reader()?);
                self.src_reader.as_mut().expect("reader initialized")
            }
        };
        let (kind, raw) = reader.read_object(&oid.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing tag {}", oid.to_hex())))?;
        if kind != "tag" {
            return Err(BridgeError::general(format!("expected tag {}, found {kind}", oid.to_hex())));
        }
        let parsed = parse_tag_raw(&raw, self.pair.src().fmt())?;
        self.parsed_tags.insert(oid, parsed.clone());
        Ok(parsed)
    }

    fn translate_tag(
        &mut self,
        soid: GitOid,
        depth: usize,
        commit_map: &FxHashMap<GitOid, (GitOid, B3Digest)>,
        tree_map: &FxHashMap<GitOid, (GitOid, B3Digest)>,
        blob_map: &FxHashMap<GitOid, (GitOid, B3Digest)>,
        writer: &mut PackWriter,
        stats: &mut BridgeStats,
    ) -> Result<(GitOid, usize), BridgeError> {
        if let Some(&mapped) = self.tag_map.get(&soid) {
            return Ok(mapped);
        }
        if depth > MAX_TAG_DEPTH {
            return Err(BridgeError::general(format!("nested annotated tag depth exceeds {MAX_TAG_DEPTH}")));
        }
        if !self.visiting.insert(soid) {
            return Err(BridgeError::general(format!("cyclic annotated tag reference at {}", soid.to_hex())));
        }
        let res = (|| {
            let parsed = self.load_tag(soid)?;
            let (dst_target, tag_depth) = match parsed.target_type.as_str() {
                "commit" => {
                    let &(d, _) =
                        commit_map.get(&parsed.target).ok_or_else(|| BridgeError::general(format!("missing tag target commit {}", parsed.target.to_hex())))?;
                    (d, 1usize)
                }
                "tree" => {
                    let &(d, _) =
                        tree_map.get(&parsed.target).ok_or_else(|| BridgeError::general(format!("missing tag target tree {}", parsed.target.to_hex())))?;
                    (d, 1usize)
                }
                "blob" => {
                    let &(d, _) =
                        blob_map.get(&parsed.target).ok_or_else(|| BridgeError::general(format!("missing tag target blob {}", parsed.target.to_hex())))?;
                    (d, 1usize)
                }
                "tag" => {
                    let (d, child_depth) = self.translate_tag(parsed.target, depth + 1, commit_map, tree_map, blob_map, writer, stats)?;
                    (d, child_depth + 1)
                }
                other => return Err(BridgeError::general(format!("unsupported tag target type {other:?}"))),
            };
            if tag_depth > MAX_TAG_DEPTH {
                return Err(BridgeError::general(format!("nested annotated tag depth exceeds {MAX_TAG_DEPTH}")));
            }
            let rewritten = rewrite_tag_bytes(&parsed, dst_target, self.pair.src().fmt(), self.pair.dst().fmt());
            let doid = hash_git_object(self.pair.dst().fmt(), "tag", &rewritten);
            let enc = encode_pack_entry(OBJ_TAG, &rewritten)?;
            writer.write_encoded(doid, &enc)?;
            self.tag_map.insert(soid, (doid, tag_depth));
            stats.tags_translated += 1;
            Ok((doid, tag_depth))
        })();
        self.visiting.remove(&soid);
        res
    }
}

/// Cold-start bulk sync: caller must already hold the pair lock and have validated `targets`.
pub(crate) fn sync_bulk(pair: &RepoPair, targets: &BTreeMap<String, GitOid>, rebuild_index: bool, force: bool) -> Result<BridgeStats, BridgeError> {
    if targets.is_empty() {
        return Ok(BridgeStats::default());
    }

    // Pass unique tip OIDs via `--stdin` so repos with thousands of tags never hit OS ARG_MAX / Windows 32K limits.
    let mut rev_stdin = Vec::with_capacity(targets.len() * 65);
    let mut unique_tips: FxHashSet<GitOid> = FxHashSet::default();
    for &oid in targets.values() {
        if unique_tips.insert(oid) {
            rev_stdin.extend_from_slice(oid.to_hex().as_bytes());
            rev_stdin.push(b'\n');
        }
    }
    let reachable_bytes = pair.src().run(&["rev-list", "--objects", "--no-object-names", "--stdin"], Some(&rev_stdin))?;
    let total_objects = reachable_bytes.split(|&b| b == b'\n').filter(|line| !line.trim_ascii().is_empty()).count();
    let total_expected = u32::try_from(total_objects).map_err(|_| BridgeError::general("reachable object count exceeds u32::MAX"))?;

    let pack_dir = pair.dst().dir().join("objects/pack");
    fs::create_dir_all(&pack_dir).map_err(|e| BridgeError::general(format!("create objects/pack: {e}")))?;
    if let Ok(rd) = fs::read_dir(&pack_dir) {
        for ent in rd.flatten() {
            if let Some(name) = ent.file_name().to_str()
                && name.starts_with(".bolt-bridge-stage-")
            {
                let _ = fs::remove_dir_all(ent.path());
            }
        }
    }
    let stage_dir = pack_dir.join(format!(".bolt-bridge-stage-{}", std::process::id()));
    fs::create_dir_all(&stage_dir).map_err(|e| BridgeError::general(format!("create stage dir: {e}")))?;
    let _stage_cleanup = StageGuard(stage_dir.clone());

    let mut writer = PackWriter::create(stage_dir.join("incoming.pack"), pair.dst().fmt(), total_expected)?;

    let mut cat = ChildGuard(
        pair.src()
            .cmd()
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| BridgeError::general(format!("spawn cat-file --batch: {e}")))?,
    );
    let mut cat_in = cat.0.stdin.take().ok_or_else(|| BridgeError::general("missing cat-file stdin"))?;
    let feeder = std::thread::spawn(move || -> std::io::Result<()> {
        let mut bw = BufWriter::with_capacity(256 * 1024, &mut cat_in);
        for line in reachable_bytes.split(|&b| b == b'\n') {
            let t = line.trim_ascii();
            if !t.is_empty() {
                bw.write_all(t)?;
                bw.write_all(b"\n")?;
            }
        }
        bw.flush()
    });
    let mut cat_out = BufReader::with_capacity(1024 * 1024, cat.0.stdout.take().ok_or_else(|| BridgeError::general("missing cat-file stdout"))?);

    let mut blob_map: FxHashMap<GitOid, (GitOid, B3Digest)> = FxHashMap::default();
    let mut tree_oids: Vec<GitOid> = Vec::new();
    let mut raw_trees: Vec<Vec<u8>> = Vec::new();
    let mut raw_commits: FxHashMap<GitOid, Vec<u8>> = FxHashMap::default();
    let mut raw_tags: FxHashMap<GitOid, Vec<u8>> = FxHashMap::default();
    let mut blob_batch: Vec<(GitOid, Vec<u8>)> = Vec::new();
    let mut blob_batch_bytes = 0usize;
    let mut stats = BridgeStats::default();

    let flush_blobs = |batch: &mut Vec<(GitOid, Vec<u8>)>,
                       blob_map: &mut FxHashMap<GitOid, (GitOid, B3Digest)>,
                       writer: &mut PackWriter,
                       dst_fmt: ObjectFormat|
     -> Result<usize, BridgeError> {
        let items: Vec<(GitOid, GitOid, B3Digest, Vec<u8>)> = batch
            .par_drain(..)
            .map(|(soid, raw)| {
                let doid = hash_git_object(dst_fmt, "blob", &raw);
                let b3 = hash_file(&raw);
                let enc = encode_pack_entry(OBJ_BLOB, &raw)?;
                Ok((soid, doid, b3, enc))
            })
            .collect::<Result<Vec<_>, BridgeError>>()?;
        let n = items.len();
        for (soid, doid, b3, enc) in items {
            writer.write_encoded(doid, &enc)?;
            blob_map.insert(soid, (doid, b3));
        }
        Ok(n)
    };

    let mut header_line = String::new();
    for _ in 0..total_objects {
        header_line.clear();
        let n = cat_out.read_line(&mut header_line).map_err(|e| BridgeError::general(format!("read cat-file header: {e}")))?;
        if n == 0 {
            return Err(BridgeError::general("unexpected EOF from git cat-file --batch during bulk sync"));
        }
        let trimmed = header_line.trim_end_matches(['\r', '\n']);
        let mut parts = trimmed.split(' ');
        let oid_s = parts.next().ok_or_else(|| BridgeError::general("malformed cat-file header"))?;
        let kind = parts.next().ok_or_else(|| BridgeError::general("malformed cat-file kind"))?;
        let size: usize = parts
            .next()
            .ok_or_else(|| BridgeError::general("malformed cat-file size"))?
            .parse()
            .map_err(|_| BridgeError::general("malformed cat-file object size"))?;
        let oid = GitOid::from_hex(oid_s, pair.src().fmt()).map_err(BridgeError::general)?;
        let mut payload = Vec::new();
        payload.try_reserve_exact(size).map_err(|_| BridgeError::general(format!("allocation failed for {size}-byte object")))?;
        payload.resize(size, 0);
        cat_out.read_exact(&mut payload).map_err(|e| BridgeError::general(format!("read cat-file payload: {e}")))?;
        let mut lf = [0u8; 1];
        cat_out.read_exact(&mut lf).map_err(|e| BridgeError::general(format!("read cat-file LF: {e}")))?;

        match kind {
            "blob" => {
                blob_batch_bytes += payload.len();
                blob_batch.push((oid, payload));
                if blob_batch.len() >= 2048 || blob_batch_bytes >= 32 * 1024 * 1024 {
                    stats.blobs_translated += flush_blobs(&mut blob_batch, &mut blob_map, &mut writer, pair.dst().fmt())?;
                    blob_batch_bytes = 0;
                }
            }
            "tree" => {
                tree_oids.push(oid);
                raw_trees.push(payload);
            }
            "commit" => {
                raw_commits.insert(oid, payload);
            }
            "tag" => {
                raw_tags.insert(oid, payload);
            }
            other => return Err(BridgeError::general(format!("unsupported object kind {other:?}"))),
        }
    }
    if !blob_batch.is_empty() {
        stats.blobs_translated += flush_blobs(&mut blob_batch, &mut blob_map, &mut writer, pair.dst().fmt())?;
    }
    let _ = feeder.join();
    let cat_status = cat.0.wait().map_err(|e| BridgeError::general(format!("wait cat-file: {e}")))?;
    if !cat_status.success() {
        return Err(BridgeError::general("git cat-file --batch failed during bulk sync"));
    }

    // Phase 2: Low-RAM O(V + E) Kahn wave-parallel bottom-up tree translation.
    let tree_idx: FxHashMap<GitOid, usize> = tree_oids.iter().enumerate().map(|(i, &o)| (o, i)).collect();
    let mut tree_indeg = vec![0u32; tree_oids.len()];
    let mut tree_parents: Vec<Vec<usize>> = vec![Vec::new(); tree_oids.len()];
    for (i, raw) in raw_trees.iter().enumerate() {
        let mut seen_children: FxHashSet<usize> = FxHashSet::default();
        for entry in iter_raw_tree(raw, pair.src().fmt()) {
            let e = entry?;
            if e.mode.is_gitlink() {
                return Err(fail_submodule(e.name, e.oid));
            }
            if e.mode.is_dir() {
                let &ci = tree_idx.get(&e.oid).ok_or_else(|| BridgeError::general("missing reachable child subtree"))?;
                if seen_children.insert(ci) {
                    tree_indeg[i] += 1;
                    tree_parents[ci].push(i);
                }
            }
        }
    }

    let mut tree_map: FxHashMap<GitOid, (GitOid, B3Digest)> = FxHashMap::with_capacity_and_hasher(tree_oids.len(), Default::default());
    let mut tree_wave: Vec<usize> = (0..tree_oids.len()).filter(|&i| tree_indeg[i] == 0).collect();
    let mut trees_done = 0usize;
    while !tree_wave.is_empty() {
        let process_tree = |&i: &usize| -> Result<(GitOid, GitOid, B3Digest, Vec<u8>), BridgeError> {
            let soid = tree_oids[i];
            let entries = parse_raw_tree(&raw_trees[i], pair.src().fmt())?;
            let mut dst_entries: Vec<(TreeMode, &[u8], GitOid)> = Vec::with_capacity(entries.len());
            let mut targets = Vec::with_capacity(entries.len());
            for e in &entries {
                let (doid, target) = if e.mode.is_dir() {
                    let &(d, b3) = tree_map.get(&e.oid).ok_or_else(|| BridgeError::general("missing child tree"))?;
                    (d, Target::Directory(b3))
                } else {
                    let &(d, b3) = blob_map.get(&e.oid).ok_or_else(|| BridgeError::general("missing child blob"))?;
                    (d, Target::File(b3))
                };
                dst_entries.push((e.mode, e.name.as_slice(), doid));
                targets.push(target);
            }
            let dst_raw = encode_raw_tree(&dst_entries);
            let doid = hash_git_object(pair.dst().fmt(), "tree", &dst_raw);
            let b3 = hash_tree(&entries, &targets)?;
            let enc = encode_pack_entry(OBJ_TREE, &dst_raw)?;
            Ok((soid, doid, b3, enc))
        };
        let built: Vec<_> = if tree_wave.len() >= 16 {
            tree_wave.par_iter().map(process_tree).collect::<Result<Vec<_>, _>>()?
        } else {
            tree_wave.iter().map(process_tree).collect::<Result<Vec<_>, _>>()?
        };
        for (soid, doid, b3, enc) in built {
            writer.write_encoded(doid, &enc)?;
            tree_map.insert(soid, (doid, b3));
            stats.trees_translated += 1;
        }
        trees_done += tree_wave.len();
        let mut next_wave = Vec::new();
        for i in tree_wave {
            raw_trees[i] = Vec::new();
            for &pi in &tree_parents[i] {
                tree_indeg[pi] -= 1;
                if tree_indeg[pi] == 0 {
                    next_wave.push(pi);
                }
            }
        }
        tree_wave = next_wave;
    }
    if trees_done != tree_oids.len() {
        return Err(BridgeError::general("cyclic subtree reference encountered during bulk sync"));
    }
    drop(raw_trees);

    let mut tag_ctx = BulkTagCtx::new(pair, &raw_tags)?;

    // Phase 3: O(V + E) Kahn wave-parallel topological commit translation + `VerifiedCommit` check.
    let commit_oids: Vec<GitOid> = raw_commits.keys().copied().collect();
    let commit_idx: FxHashMap<GitOid, usize> = commit_oids.iter().enumerate().map(|(i, &o)| (o, i)).collect();
    let mut parsed_commits: Vec<crate::translate::ParsedCommit> = Vec::with_capacity(commit_oids.len());
    let mut mergetag_deps: Vec<Vec<(GitOid, String)>> = Vec::with_capacity(commit_oids.len());
    let mut commit_indeg = vec![0u32; commit_oids.len()];
    let mut commit_children: Vec<Vec<usize>> = vec![Vec::new(); commit_oids.len()];
    for (i, &oid) in commit_oids.iter().enumerate() {
        let parsed = parse_commit_raw(&raw_commits[&oid], pair.src().fmt())?;
        let mt_targets = extract_mergetag_targets(&parsed, pair.src().fmt())?;
        let mut seen_deps: FxHashSet<usize> = FxHashSet::default();
        for &p in &parsed.parents {
            let &pi = commit_idx.get(&p).ok_or_else(|| BridgeError::general("missing reachable parent commit"))?;
            if seen_deps.insert(pi) {
                commit_indeg[i] += 1;
                commit_children[pi].push(i);
            }
        }
        for (target, kind) in &mt_targets {
            let dep_commit = match kind.as_str() {
                "commit" => Some(*target),
                "tag" => peel_tag_to_commit(*target, |t| tag_ctx.load_tag(t))?,
                _ => None,
            };
            if let Some(c_oid) = dep_commit
                && let Some(&pi) = commit_idx.get(&c_oid)
                && pi != i
                && seen_deps.insert(pi)
            {
                commit_indeg[i] += 1;
                commit_children[pi].push(i);
            }
        }
        parsed_commits.push(parsed);
        mergetag_deps.push(mt_targets);
    }

    let mut commit_map: FxHashMap<GitOid, (GitOid, B3Digest)> = FxHashMap::with_capacity_and_hasher(commit_oids.len(), Default::default());
    let mut commit_wave: Vec<usize> = (0..commit_oids.len()).filter(|&i| commit_indeg[i] == 0).collect();
    let mut commits_done = 0usize;
    while !commit_wave.is_empty() {
        for &i in &commit_wave {
            for (target, kind) in &mergetag_deps[i] {
                if kind == "tag" {
                    tag_ctx.translate_tag(*target, 1, &commit_map, &tree_map, &blob_map, &mut writer, &mut stats)?;
                }
            }
        }
        let process_commit = |&i: &usize| -> Result<(VerifiedCommit, Vec<u8>), BridgeError> {
            let soid = commit_oids[i];
            let parsed = &parsed_commits[i];
            let raw = &raw_commits[&soid];
            let &(dst_tree, tb3) = tree_map.get(&parsed.tree).ok_or_else(|| BridgeError::general("missing translated commit tree"))?;
            let mut dst_parents = Vec::with_capacity(parsed.parents.len());
            let mut parent_digests = Vec::with_capacity(parsed.parents.len());
            for &p in &parsed.parents {
                let &(dp, ph3) = commit_map.get(&p).ok_or_else(|| BridgeError::general("missing translated parent"))?;
                dst_parents.push(dp);
                parent_digests.push(ph3);
            }
            let rewritten = rewrite_commit_bytes(parsed, dst_tree, &dst_parents, pair.src().fmt(), pair.dst().fmt(), |target, kind| match kind {
                "commit" => {
                    commit_map.get(&target).map(|&(d, _)| d).ok_or_else(|| BridgeError::general(format!("missing mergetag target commit {}", target.to_hex())))
                }
                "tree" => {
                    tree_map.get(&target).map(|&(d, _)| d).ok_or_else(|| BridgeError::general(format!("missing mergetag target tree {}", target.to_hex())))
                }
                "blob" => {
                    blob_map.get(&target).map(|&(d, _)| d).ok_or_else(|| BridgeError::general(format!("missing mergetag target blob {}", target.to_hex())))
                }
                "tag" => tag_ctx
                    .tag_map
                    .get(&target)
                    .map(|&(d, _)| d)
                    .ok_or_else(|| BridgeError::general(format!("missing mergetag target tag {}", target.to_hex()))),
                other => Err(BridgeError::general(format!("unsupported mergetag target type {other:?}"))),
            })?;
            let doid = hash_git_object(pair.dst().fmt(), "commit", &rewritten);
            let witness = VerifiedCommit::verify(soid, doid, tb3, tb3, &parent_digests, &parent_digests, raw, &rewritten)?;
            let enc = encode_pack_entry(OBJ_COMMIT, &rewritten)?;
            Ok((witness, enc))
        };
        let built: Vec<_> = if commit_wave.len() >= 16 {
            commit_wave.par_iter().map(process_commit).collect::<Result<Vec<_>, _>>()?
        } else {
            commit_wave.iter().map(process_commit).collect::<Result<Vec<_>, _>>()?
        };
        for (witness, enc) in built {
            writer.write_encoded(witness.dst(), &enc)?;
            commit_map.insert(witness.src(), (witness.dst(), witness.digest().bytes));
            stats.commits_translated += 1;
        }
        commits_done += commit_wave.len();
        let mut next_wave = Vec::new();
        for i in commit_wave {
            for &ci in &commit_children[i] {
                commit_indeg[ci] -= 1;
                if commit_indeg[ci] == 0 {
                    next_wave.push(ci);
                }
            }
        }
        commit_wave = next_wave;
    }
    if commits_done != commit_oids.len() {
        return Err(BridgeError::general("cyclic parent commit reference encountered during bulk sync"));
    }
    drop(parsed_commits);
    drop(mergetag_deps);
    drop(raw_commits);

    // Phase 4: All remaining annotated tags via the same unified `BulkTagCtx::translate_tag`.
    let remaining_tags: Vec<GitOid> = tag_ctx.parsed_tags.keys().copied().collect();
    for soid in remaining_tags {
        tag_ctx.translate_tag(soid, 1, &commit_map, &tree_map, &blob_map, &mut writer, &mut stats)?;
    }
    let tag_map = tag_ctx.tag_map;
    drop(tag_ctx.src_reader);

    // Phase 5: Crash-only pack finalization, fsync & strict `git index-pack --strict` before atomic move.
    let (pack_tmp, pack_hex) = writer.finish()?;
    let idx_tmp = stage_dir.join("incoming.idx");
    pair.dst().run(&["index-pack", "--strict", "-o", &idx_tmp.to_string_lossy(), &pack_tmp.to_string_lossy()], None)?;
    if let Ok(f) = File::open(&idx_tmp) {
        let _ = f.sync_all();
    }
    let final_pack = pack_dir.join(format!("pack-{pack_hex}.pack"));
    let final_idx = pack_dir.join(format!("pack-{pack_hex}.idx"));
    fs::rename(&pack_tmp, &final_pack).map_err(|e| BridgeError::general(format!("publish pack: {e}")))?;
    fs::rename(&idx_tmp, &final_idx).map_err(|e| BridgeError::general(format!("publish idx: {e}")))?;

    // Phase 6: Independent uncached read-back verification of every destination tip (commits, tags, trees, blobs)!
    let mut dst_tx_ops: Vec<RefTxOp> = Vec::with_capacity(targets.len() + 1);
    let mut src_git = git_bolt::git::GitRepo::open(Some(pair.src().dir()))?;
    let mut dst_git = git_bolt::git::GitRepo::open(Some(pair.dst().dir()))?;
    let mut src_ver = CanonicalVerifier::new(pair.src(), &mut src_git)?;
    let mut dst_ver = CanonicalVerifier::new(pair.dst(), &mut dst_git)?;
    for (refname, &src_oid) in targets {
        let dst_oid = if let Some(&(d, _)) = commit_map.get(&src_oid) {
            d
        } else if let Some(&(d, _)) = tag_map.get(&src_oid) {
            d
        } else if let Some(&(d, _)) = tree_map.get(&src_oid) {
            d
        } else if let Some(&(d, _)) = blob_map.get(&src_oid) {
            d
        } else {
            return Err(BridgeError::general(format!("missing translated target for {refname}")));
        };
        let d_src = src_ver.digest(src_oid, 0)?;
        let d_dst = dst_ver.digest(dst_oid, 0)?;
        if d_src != d_dst {
            return Err(BridgeError::verification(format!("independent destination parity mismatch on {refname}: {d_src} != {d_dst}")));
        }
        let cur_dst = pair.dst().resolve_direct_ref(refname)?;
        if let Some(cd) = cur_dst {
            if cd == dst_oid {
                continue;
            }
            check_sync_fast_forward(pair.dst(), refname, cd, dst_oid, force)?;
        }
        dst_tx_ops.push(RefTxOp::Update { refname: refname.clone(), expected_old: cur_dst, new_oid: dst_oid });
        stats.refs_updated += 1;
    }

    // Persist unified `bolt-b3/` digest stores on both sides.
    let mut src_b3: Vec<(GitOid, B3Digest)> = Vec::with_capacity(commit_map.len() + blob_map.len() + tree_map.len());
    let mut dst_b3: Vec<(GitOid, B3Digest)> = Vec::with_capacity(commit_map.len() + blob_map.len() + tree_map.len());
    for (&s, &(d, h)) in &commit_map {
        src_b3.push((s, h));
        dst_b3.push((d, h));
    }
    for (&s, &(d, b3)) in &blob_map {
        src_b3.push((s, b3));
        dst_b3.push((d, b3));
    }
    for (&s, &(d, b3)) in &tree_map {
        src_b3.push((s, b3));
        dst_b3.push((d, b3));
    }
    save_digest_entries(pair.src(), &src_b3)?;
    save_digest_entries(pair.dst(), &dst_b3)?;

    // Publish `src`'s content-addressed `refs/bolt/index` BEFORE committing `dst`'s refs so a
    // crash immediately after `dst` commits can never leave `src` missing index entries.
    let src_idx_rows: Vec<IndexRow> = commit_map.iter().map(|(&oid, &(_, digest))| IndexRow { digest, oid }).collect();
    let dst_idx_rows: Vec<IndexRow> = commit_map.values().map(|&(oid, digest)| IndexRow { digest, oid }).collect();
    if !src_idx_rows.is_empty() {
        let cur_src_idx = pair.src().resolve_direct_ref(INDEX_REF)?;
        let existing = current_index(pair.src(), src_ver.reader_mut())?;
        let new_src_idx = build_index_commit(pair.src(), src_ver.reader_mut(), existing, &src_idx_rows, rebuild_index)?;
        pair.src().update_refs_atomic(&[RefTxOp::Update { refname: INDEX_REF.to_owned(), expected_old: cur_src_idx, new_oid: new_src_idx }])?;
    }
    if !dst_idx_rows.is_empty() {
        let cur_dst_idx = pair.dst().resolve_direct_ref(INDEX_REF)?;
        let existing = current_index(pair.dst(), dst_ver.reader_mut())?;
        let new_dst_idx = build_index_commit(pair.dst(), dst_ver.reader_mut(), existing, &dst_idx_rows, rebuild_index)?;
        dst_tx_ops.push(RefTxOp::Update { refname: INDEX_REF.to_owned(), expected_old: cur_dst_idx, new_oid: new_dst_idx });
    }
    drop(src_ver);
    drop(dst_ver);
    drop(src_git);
    drop(dst_git);
    pair.dst().update_refs_atomic(&dst_tx_ops)?;

    // Delta-repack the fresh destination pack with bounded memory so cold mirrors stay compact.
    if stats.blobs_translated + stats.trees_translated + stats.commits_translated > 0 {
        pair.dst().run(&["repack", "-a", "-d", "-f", "--window-memory=512m", "--threads=2", "-q"], None)?;
    }

    Ok(stats)
}

struct ChildGuard(std::process::Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct StageGuard(PathBuf);
impl Drop for StageGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
