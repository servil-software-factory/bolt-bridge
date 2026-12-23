//! Wave-parallel Packfile v2 cold-start bulk sync engine (`sync_bulk`):
//! strictly reachability-scoped to selected refs, crash-only pack publication,
//! non-tautological destination tip verification, single-transaction atomic ref + index commit,
//! and bounded delta repacking.

use crate::bridge::{BridgeStats, CanonicalVerifier, check_sync_fast_forward, open_fast_git_repo, verify_ref_pair};
use crate::error::BridgeError;
use crate::git::{BatchReader, RefTxOp, RepoPair, hash_git_object, sync_dir};
use crate::store::{DigestEntry, ObjKind, build_index_commit, current_index, save_digest_entries};
use crate::translate::{
    MAX_TAG_DEPTH, MAX_TREE_DEPTH, ParsedTag, TreeMode, VerifiedCommit, encode_raw_tree, extract_mergetag_targets, fail_submodule, hash_tree, iter_raw_tree,
    parse_commit_raw, parse_raw_tree, parse_tag_raw, peel_tag_to_commit, rewrite_commit_bytes, rewrite_tag_bytes, tag_roundtrips,
};
use flate2::{Compression, write::ZlibEncoder};
use git_bolt::canonical::{Target, hash_file};
use git_bolt::digest::{B3Digest, Digest};
use git_bolt::git::{GitOid, ObjectFormat};
use git_bolt::index::{INDEX_REF, IndexRow};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::ffi::OsStr;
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
                let n = match f.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(BridgeError::general(e.to_string())),
                };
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

#[derive(Clone, Copy)]
struct BulkTagEntry {
    doid: GitOid,
    depth: usize,
    src_b3: B3Digest,
    dst_b3: B3Digest,
    roundtrip_exact: bool,
}

/// Unified tag translator for both Phase 3 `mergetag` (`type tag`) dependencies and Phase 4 standalone tags.
struct BulkTagCtx<'a> {
    pair: &'a RepoPair,
    parsed_tags: FxHashMap<GitOid, (ParsedTag, Vec<u8>)>,
    src_reader: Option<BatchReader>,
    tag_map: FxHashMap<GitOid, BulkTagEntry>,
    visiting: FxHashSet<GitOid>,
}

impl<'a> BulkTagCtx<'a> {
    fn new(pair: &'a RepoPair, raw_tags: FxHashMap<GitOid, Vec<u8>>) -> Result<Self, BridgeError> {
        let mut parsed_tags = FxHashMap::with_capacity_and_hasher(raw_tags.len(), Default::default());
        for (oid, raw) in raw_tags {
            let parsed = parse_tag_raw(&raw, pair.src().fmt())?;
            parsed_tags.insert(oid, (parsed, raw));
        }
        Ok(Self { pair, parsed_tags, src_reader: None, tag_map: FxHashMap::default(), visiting: FxHashSet::default() })
    }

    fn load_tag_with_raw(&mut self, oid: GitOid) -> Result<(ParsedTag, Vec<u8>), BridgeError> {
        if let Some((tag, raw)) = self.parsed_tags.get(&oid) {
            return Ok((tag.clone(), raw.clone()));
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
        self.parsed_tags.insert(oid, (parsed.clone(), raw.clone()));
        Ok((parsed, raw))
    }

    fn load_tag(&mut self, oid: GitOid) -> Result<ParsedTag, BridgeError> {
        Ok(self.load_tag_with_raw(oid)?.0)
    }

    #[allow(clippy::too_many_arguments)]
    fn translate_tag(
        &mut self,
        soid: GitOid,
        depth: usize,
        commit_map: &FxHashMap<GitOid, (GitOid, B3Digest, bool)>,
        tree_map: &FxHashMap<GitOid, (GitOid, B3Digest)>,
        blob_map: &FxHashMap<GitOid, (GitOid, B3Digest)>,
        writer: &mut PackWriter,
        stats: &mut BridgeStats,
    ) -> Result<(GitOid, usize), BridgeError> {
        if let Some(&mapped) = self.tag_map.get(&soid) {
            return Ok((mapped.doid, mapped.depth));
        }
        if depth > MAX_TAG_DEPTH {
            return Err(BridgeError::general(format!("nested annotated tag depth exceeds {MAX_TAG_DEPTH}")));
        }
        if !self.visiting.insert(soid) {
            return Err(BridgeError::general(format!("cyclic annotated tag reference at {}", soid.to_hex())));
        }
        let res = (|| {
            let (parsed, raw) = self.load_tag_with_raw(soid)?;
            let (dst_target, tag_depth, target_rt) = match parsed.target_type.as_str() {
                "commit" => {
                    let &(d, _, rt) =
                        commit_map.get(&parsed.target).ok_or_else(|| BridgeError::general(format!("missing tag target commit {}", parsed.target.to_hex())))?;
                    (d, 1usize, rt)
                }
                "tree" => {
                    let &(d, _) =
                        tree_map.get(&parsed.target).ok_or_else(|| BridgeError::general(format!("missing tag target tree {}", parsed.target.to_hex())))?;
                    (d, 1usize, true)
                }
                "blob" => {
                    let &(d, _) =
                        blob_map.get(&parsed.target).ok_or_else(|| BridgeError::general(format!("missing tag target blob {}", parsed.target.to_hex())))?;
                    (d, 1usize, true)
                }
                "tag" => {
                    let (d, child_depth) = self.translate_tag(parsed.target, depth + 1, commit_map, tree_map, blob_map, writer, stats)?;
                    let rt = self.tag_map.get(&parsed.target).is_some_and(|e| e.roundtrip_exact);
                    (d, child_depth + 1, rt)
                }
                other => return Err(BridgeError::general(format!("unsupported tag target type {other:?}"))),
            };
            if tag_depth > MAX_TAG_DEPTH {
                return Err(BridgeError::general(format!("nested annotated tag depth exceeds {MAX_TAG_DEPTH}")));
            }
            let rewritten = rewrite_tag_bytes(&parsed, dst_target, self.pair.src().fmt(), self.pair.dst().fmt());
            let dst_parsed = parse_tag_raw(&rewritten, self.pair.dst().fmt())?;
            let roundtrip_exact = target_rt && tag_roundtrips(&parsed, &raw, self.pair.src().fmt(), &dst_parsed, self.pair.dst().fmt());
            let doid = hash_git_object(self.pair.dst().fmt(), "tag", &rewritten);
            let enc = encode_pack_entry(OBJ_TAG, &rewritten)?;
            writer.write_encoded(doid, &enc)?;
            self.tag_map.insert(soid, BulkTagEntry { doid, depth: tag_depth, src_b3: hash_file(&raw), dst_b3: hash_file(&rewritten), roundtrip_exact });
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
    // Record one representative parent edge `(parent_idx, entry_name)` per child subtree so any
    // nested `160000` submodule error reports its full repository-relative path.
    let tree_idx: FxHashMap<GitOid, usize> = tree_oids.iter().enumerate().map(|(i, &o)| (o, i)).collect();
    let mut tree_indeg = vec![0u32; tree_oids.len()];
    let mut tree_parents: Vec<Vec<usize>> = vec![Vec::new(); tree_oids.len()];
    let mut parent_link: Vec<Option<(usize, Vec<u8>)>> = vec![None; tree_oids.len()];
    let mut found_gitlink: Option<(usize, Vec<u8>, GitOid)> = None;
    for (i, raw) in raw_trees.iter().enumerate() {
        let mut seen_children: FxHashSet<usize> = FxHashSet::default();
        for entry in iter_raw_tree(raw, pair.src().fmt()) {
            let e = entry?;
            if e.mode.is_gitlink() {
                if found_gitlink.is_none() {
                    found_gitlink = Some((i, e.name.to_vec(), e.oid));
                }
                continue;
            }
            if e.mode.is_dir() {
                let &ci = tree_idx.get(&e.oid).ok_or_else(|| BridgeError::general("missing reachable child subtree"))?;
                if parent_link[ci].is_none() {
                    parent_link[ci] = Some((i, e.name.to_vec()));
                }
                if seen_children.insert(ci) {
                    tree_indeg[i] += 1;
                    tree_parents[ci].push(i);
                }
            }
        }
    }
    if let Some((mut cur, leaf, oid)) = found_gitlink {
        let mut parts: Vec<Vec<u8>> = vec![leaf];
        let mut seen = FxHashSet::default();
        while seen.insert(cur)
            && let Some((parent, name)) = parent_link[cur].as_ref()
        {
            parts.push(name.clone());
            cur = *parent;
        }
        parts.reverse();
        let full_path = parts.join(&b'/');
        return Err(fail_submodule(&full_path, oid));
    }
    drop(parent_link);

    let mut tree_map: FxHashMap<GitOid, (GitOid, B3Digest, B3Digest)> = FxHashMap::with_capacity_and_hasher(tree_oids.len(), Default::default());
    let mut dst_blob_b3: FxHashMap<GitOid, B3Digest> = blob_map.values().copied().collect();
    let mut dst_tree_b3: FxHashMap<GitOid, B3Digest> = FxHashMap::with_capacity_and_hasher(tree_oids.len(), Default::default());
    let mut tree_wave: Vec<usize> = (0..tree_oids.len()).filter(|&i| tree_indeg[i] == 0).collect();
    let mut trees_done = 0usize;
    let mut tree_depth = 0usize;
    while !tree_wave.is_empty() {
        tree_depth += 1;
        if tree_depth > MAX_TREE_DEPTH {
            return Err(BridgeError::general(format!("tree nesting depth exceeds {MAX_TREE_DEPTH}")));
        }
        let process_tree = |&i: &usize| -> Result<(GitOid, GitOid, B3Digest, B3Digest, Vec<u8>), BridgeError> {
            let soid = tree_oids[i];
            let entries = parse_raw_tree(&raw_trees[i], pair.src().fmt())?;
            let mut dst_entries: Vec<(TreeMode, &[u8], GitOid)> = Vec::with_capacity(entries.len());
            let mut targets = Vec::with_capacity(entries.len());
            for e in &entries {
                let (doid, target) = if e.mode.is_dir() {
                    let &(d, sb3, _) = tree_map.get(&e.oid).ok_or_else(|| BridgeError::general("missing child tree"))?;
                    (d, Target::Directory(sb3))
                } else {
                    let &(d, b3) = blob_map.get(&e.oid).ok_or_else(|| BridgeError::general("missing child blob"))?;
                    (d, Target::File(b3))
                };
                dst_entries.push((e.mode, e.name.as_slice(), doid));
                targets.push(target);
            }
            let dst_raw = encode_raw_tree(&dst_entries);
            let doid = hash_git_object(pair.dst().fmt(), "tree", &dst_raw);
            let src_b3 = hash_tree(&entries, &targets)?;
            let dst_parsed = parse_raw_tree(&dst_raw, pair.dst().fmt())?;
            let mut dst_targets = Vec::with_capacity(dst_parsed.len());
            for de in &dst_parsed {
                let target = if de.mode.is_dir() {
                    let &db3 = dst_tree_b3.get(&de.oid).ok_or_else(|| BridgeError::general("missing dst child tree b3"))?;
                    Target::Directory(db3)
                } else {
                    let &db3 = dst_blob_b3.get(&de.oid).ok_or_else(|| BridgeError::general("missing dst child blob b3"))?;
                    Target::File(db3)
                };
                dst_targets.push(target);
            }
            let db3 = hash_tree(&dst_parsed, &dst_targets)?;
            if src_b3 != db3 {
                return Err(BridgeError::verification(format!("tree BLAKE3 mismatch on {}", soid.to_hex())));
            }
            let enc = encode_pack_entry(OBJ_TREE, &dst_raw)?;
            Ok((soid, doid, src_b3, db3, enc))
        };
        let built: Vec<_> = if tree_wave.len() >= 16 {
            tree_wave.par_iter().map(process_tree).collect::<Result<Vec<_>, _>>()?
        } else {
            tree_wave.iter().map(process_tree).collect::<Result<Vec<_>, _>>()?
        };
        for (soid, doid, src_b3, db3, enc) in built {
            writer.write_encoded(doid, &enc)?;
            tree_map.insert(soid, (doid, src_b3, db3));
            dst_tree_b3.insert(doid, db3);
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
    dst_blob_b3.clear();
    dst_tree_b3.clear();
    drop(raw_trees);
    let tree_map_2: FxHashMap<GitOid, (GitOid, B3Digest)> = tree_map.iter().map(|(&s, &(d, sb3, _))| (s, (d, sb3))).collect();

    let mut tag_ctx = BulkTagCtx::new(pair, raw_tags)?;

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

    let mut commit_map: FxHashMap<GitOid, (GitOid, B3Digest, bool)> = FxHashMap::with_capacity_and_hasher(commit_oids.len(), Default::default());
    let mut dst_commit_b3: FxHashMap<GitOid, B3Digest> = FxHashMap::with_capacity_and_hasher(commit_oids.len(), Default::default());
    let mut commit_wave: Vec<usize> = (0..commit_oids.len()).filter(|&i| commit_indeg[i] == 0).collect();
    let mut commits_done = 0usize;
    while !commit_wave.is_empty() {
        for &i in &commit_wave {
            for (target, kind) in &mergetag_deps[i] {
                if kind == "tag" {
                    tag_ctx.translate_tag(*target, 1, &commit_map, &tree_map_2, &blob_map, &mut writer, &mut stats)?;
                }
            }
        }
        let process_commit = |&i: &usize| -> Result<(VerifiedCommit, Vec<u8>, bool), BridgeError> {
            let soid = commit_oids[i];
            let parsed = &parsed_commits[i];
            let raw = &raw_commits[&soid];
            let &(dst_tree, src_tb3, dst_tb3) = tree_map.get(&parsed.tree).ok_or_else(|| BridgeError::general("missing translated commit tree"))?;
            let mut dst_parents = Vec::with_capacity(parsed.parents.len());
            let mut src_parent_digests = Vec::with_capacity(parsed.parents.len());
            let mut deps_rt = true;
            for &p in &parsed.parents {
                let &(dp, ph3, prt) = commit_map.get(&p).ok_or_else(|| BridgeError::general("missing translated parent"))?;
                dst_parents.push(dp);
                src_parent_digests.push(ph3);
                deps_rt &= prt;
            }
            for (target, kind) in &mergetag_deps[i] {
                match kind.as_str() {
                    "commit" => {
                        if let Some(&(_, _, rt)) = commit_map.get(target) {
                            deps_rt &= rt;
                        }
                    }
                    "tag" => {
                        if let Some(e) = tag_ctx.tag_map.get(target) {
                            deps_rt &= e.roundtrip_exact;
                        }
                    }
                    _ => {}
                }
            }
            let (rewritten, own_rt) = rewrite_commit_bytes(parsed, dst_tree, &dst_parents, pair.src().fmt(), pair.dst().fmt(), |target, kind| match kind {
                "commit" => commit_map
                    .get(&target)
                    .map(|&(d, _, _)| d)
                    .ok_or_else(|| BridgeError::general(format!("missing mergetag target commit {}", target.to_hex()))),
                "tree" => {
                    tree_map.get(&target).map(|&(d, _, _)| d).ok_or_else(|| BridgeError::general(format!("missing mergetag target tree {}", target.to_hex())))
                }
                "blob" => {
                    blob_map.get(&target).map(|&(d, _)| d).ok_or_else(|| BridgeError::general(format!("missing mergetag target blob {}", target.to_hex())))
                }
                "tag" => {
                    tag_ctx.tag_map.get(&target).map(|e| e.doid).ok_or_else(|| BridgeError::general(format!("missing mergetag target tag {}", target.to_hex())))
                }
                other => Err(BridgeError::general(format!("unsupported mergetag target type {other:?}"))),
            })?;
            let roundtrip_exact = own_rt && deps_rt;
            let parsed_dst = parse_commit_raw(&rewritten, pair.dst().fmt())?;
            let mut dst_parent_digests = Vec::with_capacity(parsed_dst.parents.len());
            for &dp in &parsed_dst.parents {
                let &ph3 =
                    dst_commit_b3.get(&dp).ok_or_else(|| BridgeError::verification(format!("rewritten commit parent {} missing digest", dp.to_hex())))?;
                dst_parent_digests.push(ph3);
            }
            let doid = hash_git_object(pair.dst().fmt(), "commit", &rewritten);
            let witness = VerifiedCommit::verify(soid, doid, src_tb3, dst_tb3, &src_parent_digests, &dst_parent_digests, raw, &rewritten)?;
            let enc = encode_pack_entry(OBJ_COMMIT, &rewritten)?;
            Ok((witness, enc, roundtrip_exact))
        };
        let built: Vec<_> = if commit_wave.len() >= 16 {
            commit_wave.par_iter().map(process_commit).collect::<Result<Vec<_>, _>>()?
        } else {
            commit_wave.iter().map(process_commit).collect::<Result<Vec<_>, _>>()?
        };
        for (witness, enc, roundtrip_exact) in built {
            writer.write_encoded(witness.dst(), &enc)?;
            commit_map.insert(witness.src(), (witness.dst(), witness.digest().bytes, roundtrip_exact));
            dst_commit_b3.insert(witness.dst(), witness.digest().bytes);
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
    drop(dst_commit_b3);

    // Phase 4: All remaining annotated tags via the same unified `BulkTagCtx::translate_tag`.
    let remaining_tags: Vec<GitOid> = tag_ctx.parsed_tags.keys().copied().collect();
    for soid in remaining_tags {
        tag_ctx.translate_tag(soid, 1, &commit_map, &tree_map_2, &blob_map, &mut writer, &mut stats)?;
    }
    let tag_map = tag_ctx.tag_map;
    drop(tag_ctx.src_reader);

    // Phase 5: Crash-only pack finalization, fsync (pack + idx + directory) & strict `git index-pack --strict`.
    let (pack_tmp, pack_hex) = writer.finish()?;
    let idx_tmp = stage_dir.join("incoming.idx");
    pair.dst().run_os(&[OsStr::new("index-pack"), OsStr::new("--strict"), OsStr::new("-o"), idx_tmp.as_os_str(), pack_tmp.as_os_str()], None)?;
    sync_staged_idx(&idx_tmp)?;
    let final_pack = pack_dir.join(format!("pack-{pack_hex}.pack"));
    let final_idx = pack_dir.join(format!("pack-{pack_hex}.idx"));
    let mut published_guard = PublishedPackGuard::new(final_pack.clone(), final_idx.clone());
    if !final_pack.exists() {
        fs::rename(&pack_tmp, &final_pack).map_err(|e| BridgeError::general(format!("publish pack: {e}")))?;
        published_guard.mark_pack_created();
    }
    if !final_idx.exists() {
        fs::rename(&idx_tmp, &final_idx).map_err(|e| BridgeError::general(format!("publish idx: {e}")))?;
        published_guard.mark_idx_created();
    }
    sync_dir(&pack_dir)?;

    // Phase 6: Independent uncached read-back verification of every destination tip (commits, tags,
    // trees, blobs) straight from the newly published packfile via parallel `git-bolt::Verifier`,
    // cross-checked against our Phase 1-3 source engine digests before updating `bolt-b3/` or refs!
    let mut dst_tx_ops: Vec<RefTxOp> = Vec::with_capacity(targets.len() + 1);
    let mut src_gb = open_fast_git_repo(pair.src());
    let mut dst_gb = open_fast_git_repo(pair.dst());
    let mut src_ver = CanonicalVerifier::new(pair.src(), src_gb.as_mut())?;
    let mut dst_ver = CanonicalVerifier::new(pair.dst(), dst_gb.as_mut())?;
    for (refname, &src_oid) in targets {
        let (dst_oid, expected_engine_digest) = if let Some(&(d, b3, _)) = commit_map.get(&src_oid) {
            (d, Some(format!("commit:{}", Digest::new(b3))))
        } else if let Some(entry) = tag_map.get(&src_oid) {
            (entry.doid, None)
        } else if let Some(&(d, b3, _)) = tree_map.get(&src_oid) {
            (d, Some(format!("tree:{}", Digest::new(b3))))
        } else if let Some(&(d, b3)) = blob_map.get(&src_oid) {
            (d, Some(format!("blob:{}", Digest::new(b3))))
        } else {
            return Err(BridgeError::general(format!("missing translated target for {refname}")));
        };
        if let Some(eng) = expected_engine_digest {
            let d_dst = dst_ver.digest_non_tag(dst_oid)?;
            if d_dst != eng {
                return Err(BridgeError::verification(format!("independent destination parity mismatch on {refname}: {d_dst} != {eng}")));
            }
        } else if let Err(reason) = verify_ref_pair(&mut src_ver, src_oid, &mut dst_ver, dst_oid, 0)? {
            return Err(BridgeError::verification(format!("independent destination parity mismatch on {refname}: {reason}")));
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

    // Persist unified `bolt-b3/` digest stores on both sides (typed with `ObjKind` + exact `peer_oid`).
    let total_b3 = commit_map.len() + blob_map.len() + tree_map.len() + tag_map.len();
    let mut src_b3: Vec<DigestEntry> = Vec::with_capacity(total_b3);
    let mut dst_b3: Vec<DigestEntry> = Vec::with_capacity(total_b3);
    for (&s, &(d, h, rt)) in &commit_map {
        src_b3.push(DigestEntry { oid: s, kind: ObjKind::Commit, digest: h, peer: Some(d) });
        dst_b3.push(DigestEntry { oid: d, kind: ObjKind::Commit, digest: h, peer: rt.then_some(s) });
    }
    for (&s, &(d, b3)) in &blob_map {
        src_b3.push(DigestEntry { oid: s, kind: ObjKind::Blob, digest: b3, peer: Some(d) });
        dst_b3.push(DigestEntry { oid: d, kind: ObjKind::Blob, digest: b3, peer: Some(s) });
    }
    for (&s, &(d, b3, _)) in &tree_map {
        src_b3.push(DigestEntry { oid: s, kind: ObjKind::Tree, digest: b3, peer: Some(d) });
        dst_b3.push(DigestEntry { oid: d, kind: ObjKind::Tree, digest: b3, peer: Some(s) });
    }
    for (&s, &entry) in &tag_map {
        src_b3.push(DigestEntry { oid: s, kind: ObjKind::Tag, digest: entry.src_b3, peer: Some(entry.doid) });
        dst_b3.push(DigestEntry { oid: entry.doid, kind: ObjKind::Tag, digest: entry.dst_b3, peer: entry.roundtrip_exact.then_some(s) });
    }
    save_digest_entries(pair.src(), &src_b3)?;
    save_digest_entries(pair.dst(), &dst_b3)?;

    // Publish `src`'s content-addressed `refs/bolt/index` BEFORE committing `dst`'s refs so a
    // crash immediately after `dst` commits can never leave `src` missing index entries.
    let src_idx_rows: Vec<IndexRow> = commit_map.iter().map(|(&oid, &(_, digest, _))| IndexRow { digest, oid }).collect();
    let dst_idx_rows: Vec<IndexRow> = commit_map.values().map(|&(oid, digest, _)| IndexRow { digest, oid }).collect();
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
    pair.dst().update_refs_atomic(&dst_tx_ops)?;
    published_guard.commit();

    // Best-effort post-commit delta repack (`-A` keeps unreachable mergetag-only tag targets intact):
    // refs are already committed atomically, so repack failures warn without misreporting sync failure.
    let repack_threads = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 8));
    if stats.blobs_translated + stats.trees_translated + stats.commits_translated > 0
        && let Err(e) = pair.dst().run(&["repack", "-A", "-d", "-f", "--window-memory=256m", &format!("--threads={repack_threads}"), "-q"], None)
    {
        eprintln!("bolt-bridge: warning: sync committed cleanly, but optional delta repack failed: {e}");
    }

    Ok(stats)
}

/// Fsync a Git-created `0444` pack index file cleanly on both Unix (`fsync` works on read-only fds)
/// and Windows (`FlushFileBuffers` requires write access, so clear/restore readonly around sync).
fn sync_staged_idx(path: &std::path::Path) -> Result<(), BridgeError> {
    #[cfg(unix)]
    {
        File::open(path).and_then(|f| f.sync_all()).map_err(|e| BridgeError::general(format!("sync staged pack index {}: {e}", path.display())))
    }
    #[cfg(not(unix))]
    {
        let meta = fs::metadata(path).map_err(|e| BridgeError::general(format!("stat staged pack index {}: {e}", path.display())))?;
        let orig_perms = meta.permissions();
        let was_ro = orig_perms.readonly();
        if was_ro {
            let mut rw = orig_perms.clone();
            rw.set_readonly(false);
            fs::set_permissions(path, rw).map_err(|e| BridgeError::general(format!("chmod rw {}: {e}", path.display())))?;
        }
        let res = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .and_then(|f| f.sync_all())
            .map_err(|e| BridgeError::general(format!("sync staged pack index {}: {e}", path.display())));
        if was_ro {
            let _ = fs::set_permissions(path, orig_perms);
        }
        res
    }
}

struct PublishedPackGuard {
    pack: PathBuf,
    idx: PathBuf,
    created_pack: bool,
    created_idx: bool,
    committed: bool,
}

impl PublishedPackGuard {
    fn new(pack: PathBuf, idx: PathBuf) -> Self {
        Self { pack, idx, created_pack: false, created_idx: false, committed: false }
    }
    fn mark_pack_created(&mut self) {
        self.created_pack = true;
    }
    fn mark_idx_created(&mut self) {
        self.created_idx = true;
    }
    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for PublishedPackGuard {
    fn drop(&mut self) {
        if !self.committed {
            if self.created_idx {
                let _ = fs::remove_file(&self.idx);
            }
            if self.created_pack {
                let _ = fs::remove_file(&self.pack);
            }
        }
    }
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
