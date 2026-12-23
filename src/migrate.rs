//! Unified wave-parallel Packfile v2 full-history migration engine (`cmd_migrate`):
//! strictly reachability-scoped to `--all` or explicit `--ref`s, crash-only pack publication,
//! non-tautological destination tip verification, and single-transaction atomic ref + index commit.

use crate::error::BridgeError;
use crate::git::{RefTxOp, RepoPair, acquire_lock, is_reserved_bridge_ref};
use crate::store::{build_index_commit, save_obj_b3_entries, save_rev_map_entries};
use crate::translate::{
    MAX_TAG_DEPTH, VerifiedCommit, compute_tree_b3, extract_mergetag_targets, fail_submodule, mk_canon_entry, parse_commit_raw, parse_raw_tree, parse_tag_raw,
    rewrite_commit_bytes, rewrite_tag_bytes,
};
use flate2::{Compression, write::ZlibEncoder};
use git_bolt::canonical::{B3Digest, CanonicalTreeTargetOid, ContextKeys, H3Digest, encode_canonical_tree_oid, sanitize_for_tty};
use git_bolt::git::{GitOid, ObjectFormat};
use git_bolt::index::{INDEX_REF, IndexRow};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;

const OBJ_COMMIT: u8 = 1;
const OBJ_TREE: u8 = 2;
const OBJ_BLOB: u8 = 3;
const OBJ_TAG: u8 = 4;

/// A ref mapping specification (`--ref <src-ref>[:<dst-ref>]`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefSpec {
    pub src_ref: String,
    pub dst_ref: String,
}

impl RefSpec {
    pub fn parse(spec: &str) -> Result<Self, BridgeError> {
        let (src, dst) = match spec.split_once(':') {
            Some((s, d)) => (s, d),
            None => (spec, spec),
        };
        if !src.starts_with("refs/") || !dst.starts_with("refs/") {
            return Err(BridgeError::general(format!(
                "invalid --ref {:?}: must be a full ref name under refs/ (e.g. refs/heads/main)",
                sanitize_for_tty(spec)
            )));
        }
        Ok(Self { src_ref: src.to_owned(), dst_ref: dst.to_owned() })
    }
}

/// Statistics returned by `cmd_migrate`.
#[derive(Clone, Debug, Default)]
pub struct MigrateStats {
    pub refs_migrated: usize,
    pub commits_migrated: usize,
    pub trees_migrated: usize,
    pub blobs_migrated: usize,
    pub tags_migrated: usize,
}

fn hash_git_object(fmt: ObjectFormat, kind: &str, payload: &[u8]) -> GitOid {
    let hdr = format!("{kind} {}\0", payload.len());
    match fmt {
        ObjectFormat::Sha1 => {
            let mut h = Sha1::new();
            h.update(hdr.as_bytes());
            h.update(payload);
            GitOid::from_bytes(&h.finalize(), fmt).expect("sha1 digest is 20 bytes")
        }
        ObjectFormat::Sha256 => {
            let mut h = Sha256::new();
            h.update(hdr.as_bytes());
            h.update(payload);
            GitOid::from_bytes(&h.finalize(), fmt).expect("sha256 digest is 32 bytes")
        }
    }
}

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
        if self.written == self.expected {
            let trailer: Vec<u8> = match self.fmt {
                ObjectFormat::Sha1 => self.sha1.finalize().to_vec(),
                ObjectFormat::Sha256 => self.sha256.finalize().to_vec(),
            };
            f.write_all(&trailer).map_err(|e| BridgeError::general(format!("write pack trailer: {e}")))?;
            f.flush().map_err(|e| BridgeError::general(format!("flush pack trailer: {e}")))?;
            return Ok((self.path, git_bolt::hex::to_hex(&trailer)));
        }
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
        let trailer: Vec<u8> = match self.fmt {
            ObjectFormat::Sha1 => h1.finalize().to_vec(),
            ObjectFormat::Sha256 => h2.finalize().to_vec(),
        };
        f.write_all(&trailer).map_err(|e| BridgeError::general(e.to_string()))?;
        f.sync_all().map_err(|e| BridgeError::general(e.to_string()))?;
        Ok((self.path, git_bolt::hex::to_hex(&trailer)))
    }
}

pub fn cmd_migrate(
    real_git: &Path,
    src_dir: &Path,
    dst_dir: &Path,
    refs: &[RefSpec],
    all: bool,
    lock_path: Option<&Path>,
) -> Result<MigrateStats, BridgeError> {
    if all && !refs.is_empty() {
        return Err(BridgeError::general("--all and --ref are mutually exclusive"));
    }
    let pair = RepoPair::open(real_git, src_dir, dst_dir)?;
    let lock_file = lock_path.map(Path::to_path_buf).unwrap_or_else(|| pair.default_lock_path());
    let _guard = acquire_lock(&lock_file)?;

    let mut targets: Vec<(String, String, GitOid)> = Vec::new();
    let mut seen_dst_refs: FxHashSet<String> = FxHashSet::default();
    if all {
        for (name, oid) in pair.src.list_refs(&["refs/heads", "refs/tags"])? {
            if is_reserved_bridge_ref(&name) {
                continue;
            }
            targets.push((name.clone(), name, oid));
        }
    } else {
        for r in refs {
            if is_reserved_bridge_ref(&r.src_ref) || is_reserved_bridge_ref(&r.dst_ref) {
                return Err(BridgeError::general(format!(
                    "refusing to migrate reserved ref {:?} -> {:?}",
                    sanitize_for_tty(&r.src_ref),
                    sanitize_for_tty(&r.dst_ref)
                )));
            }
            if !seen_dst_refs.insert(r.dst_ref.clone()) {
                return Err(BridgeError::general(format!("duplicate destination ref {:?}", sanitize_for_tty(&r.dst_ref))));
            }
            pair.src.validate_refname(&r.src_ref)?;
            pair.dst.validate_refname(&r.dst_ref)?;
            let oid = pair
                .src
                .resolve_direct_ref(&r.src_ref)?
                .ok_or_else(|| BridgeError::general(format!("source ref not found: {}", sanitize_for_tty(&r.src_ref))))?;
            targets.push((r.src_ref.clone(), r.dst_ref.clone(), oid));
        }
    }
    if targets.is_empty() {
        return Err(BridgeError::general("no refs selected to migrate (specify --all or --ref refs/heads/<branch>)"));
    }

    // Pass unique tip OIDs via `--stdin` so repos with thousands of tags never hit OS ARG_MAX / Windows 32K limits.
    let mut rev_stdin = Vec::with_capacity(targets.len() * 65);
    let mut unique_tips: FxHashSet<GitOid> = FxHashSet::default();
    for (_, _, oid) in &targets {
        if unique_tips.insert(*oid) {
            rev_stdin.extend_from_slice(oid.to_hex().as_bytes());
            rev_stdin.push(b'\n');
        }
    }
    let reachable_bytes = pair.src.run(&["rev-list", "--objects", "--no-object-names", "--stdin"], Some(&rev_stdin))?;
    let total_objects = reachable_bytes.split(|&b| b == b'\n').filter(|line| !line.trim_ascii().is_empty()).count();
    let total_expected = u32::try_from(total_objects).map_err(|_| BridgeError::general("reachable object count exceeds u32::MAX"))?;

    let pack_dir = pair.dst.dir().join("objects/pack");
    fs::create_dir_all(&pack_dir).map_err(|e| BridgeError::general(format!("create objects/pack: {e}")))?;
    // Sweep any stale `.bolt-bridge-stage-*` directories left by an earlier SIGKILL/power loss.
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

    let tmp_pack_path = stage_dir.join("incoming.pack");
    let writer = Mutex::new(PackWriter::create(tmp_pack_path, pair.dst.fmt(), total_expected)?);

    let mut cat = ChildGuard(
        pair.src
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

    let ctx = ContextKeys::new();
    let mut blob_map: FxHashMap<GitOid, (GitOid, B3Digest)> = FxHashMap::default();
    let mut tree_oids: Vec<GitOid> = Vec::new();
    let mut raw_trees: Vec<Vec<u8>> = Vec::new();
    let mut raw_commits: FxHashMap<GitOid, Vec<u8>> = FxHashMap::default();
    let mut raw_tags: FxHashMap<GitOid, Vec<u8>> = FxHashMap::default();
    let mut blob_batch: Vec<(GitOid, Vec<u8>)> = Vec::new();
    let mut blob_batch_bytes = 0usize;
    let mut stats = MigrateStats::default();

    let flush_blobs = |batch: &mut Vec<(GitOid, Vec<u8>)>,
                       blob_map: &mut FxHashMap<GitOid, (GitOid, B3Digest)>,
                       writer: &Mutex<PackWriter>,
                       dst_fmt: ObjectFormat,
                       ctx: &ContextKeys|
     -> Result<usize, BridgeError> {
        let items: Vec<(GitOid, GitOid, B3Digest, Vec<u8>)> = batch
            .par_drain(..)
            .map(|(soid, raw)| {
                let doid = hash_git_object(dst_fmt, "blob", &raw);
                let b3 = ctx.hash_file(&raw);
                let enc = encode_pack_entry(OBJ_BLOB, &raw)?;
                Ok((soid, doid, b3, enc))
            })
            .collect::<Result<Vec<_>, BridgeError>>()?;
        let n = items.len();
        let mut w = writer.lock().map_err(|_| BridgeError::general("pack writer mutex poisoned"))?;
        for (soid, doid, b3, enc) in items {
            w.write_encoded(doid, &enc)?;
            blob_map.insert(soid, (doid, b3));
        }
        Ok(n)
    };

    let mut header_line = String::new();
    for _ in 0..total_objects {
        header_line.clear();
        let n = cat_out.read_line(&mut header_line).map_err(|e| BridgeError::general(format!("read cat-file header: {e}")))?;
        if n == 0 {
            return Err(BridgeError::general("unexpected EOF from git cat-file --batch during migrate"));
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
        let oid = GitOid::from_hex(oid_s, pair.src.fmt()).map_err(BridgeError::general)?;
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
                    stats.blobs_migrated += flush_blobs(&mut blob_batch, &mut blob_map, &writer, pair.dst.fmt(), &ctx)?;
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
        stats.blobs_migrated += flush_blobs(&mut blob_batch, &mut blob_map, &writer, pair.dst.fmt(), &ctx)?;
    }
    let _ = feeder.join();
    let cat_status = cat.0.wait().map_err(|e| BridgeError::general(format!("wait cat-file: {e}")))?;
    if !cat_status.success() {
        return Err(BridgeError::general("git cat-file --batch failed during migrate"));
    }

    // Phase 2: Low-RAM O(V + E) Kahn wave-parallel bottom-up tree translation.
    // Scans raw tree bytes directly (zero per-entry heap allocations) to build the DAG,
    // parses only the active wave, and frees each wave's raw bytes immediately upon completion!
    let tree_idx: FxHashMap<GitOid, usize> = tree_oids.iter().enumerate().map(|(i, &o)| (o, i)).collect();
    let mut tree_indeg = vec![0u32; tree_oids.len()];
    let mut tree_parents: Vec<Vec<usize>> = vec![Vec::new(); tree_oids.len()];
    let src_oid_len = pair.src.fmt().oid_len();
    for (i, raw) in raw_trees.iter().enumerate() {
        let mut seen_children: FxHashSet<usize> = FxHashSet::default();
        let mut pos = 0usize;
        while pos < raw.len() {
            let sp = raw[pos..].iter().position(|&b| b == b' ').ok_or_else(|| BridgeError::general("malformed tree mode"))? + pos;
            let mode_raw = &raw[pos..sp];
            if mode_raw.is_empty() || !mode_raw.iter().all(|b| matches!(b, b'0'..=b'7')) {
                return Err(BridgeError::general("bad octal mode in tree"));
            }
            let mode = u32::from_str_radix(std::str::from_utf8(mode_raw).expect("ascii"), 8).map_err(|_| BridgeError::general("bad octal mode in tree"))?;
            let nul = raw[sp + 1..].iter().position(|&b| b == 0).ok_or_else(|| BridgeError::general("malformed tree entry name"))? + sp + 1;
            let name = &raw[sp + 1..nul];
            let oid_end = nul + 1 + src_oid_len;
            if oid_end > raw.len() {
                return Err(BridgeError::general("truncated tree object OID"));
            }
            let child_oid = GitOid::from_bytes(&raw[nul + 1..oid_end], pair.src.fmt()).map_err(BridgeError::general)?;
            let ftype = mode & 0o170000;
            if ftype == 0o160000 {
                return Err(fail_submodule(name, child_oid));
            }
            if ftype == 0o040000 {
                let &ci = tree_idx.get(&child_oid).ok_or_else(|| BridgeError::general("missing reachable child subtree"))?;
                if seen_children.insert(ci) {
                    tree_indeg[i] += 1;
                    tree_parents[ci].push(i);
                }
            }
            pos = oid_end;
        }
    }

    let mut tree_map: FxHashMap<GitOid, (GitOid, B3Digest, B3Digest)> = FxHashMap::with_capacity_and_hasher(tree_oids.len(), Default::default());
    let mut dst_blob_b3: FxHashMap<GitOid, B3Digest> = blob_map.values().copied().collect();
    let mut dst_tree_b3: FxHashMap<GitOid, B3Digest> = FxHashMap::with_capacity_and_hasher(tree_oids.len(), Default::default());
    let mut tree_wave: Vec<usize> = (0..tree_oids.len()).filter(|&i| tree_indeg[i] == 0).collect();
    let mut trees_done = 0usize;
    while !tree_wave.is_empty() {
        let process_tree = |&i: &usize| -> Result<(GitOid, GitOid, B3Digest, B3Digest, Vec<u8>), BridgeError> {
            let soid = tree_oids[i];
            let entries = parse_raw_tree(&raw_trees[i], pair.src.fmt())?;
            let mut dst_raw = Vec::with_capacity(entries.len() * 48);
            let mut canon_src = Vec::with_capacity(entries.len());
            for e in &entries {
                let (doid, target) = if (e.mode & 0o170000) == 0o040000 {
                    let &(d, sb3, _) = tree_map.get(&e.oid).ok_or_else(|| BridgeError::general("missing child tree"))?;
                    (d, CanonicalTreeTargetOid::Tree(sb3))
                } else {
                    let &(d, b3) = blob_map.get(&e.oid).ok_or_else(|| BridgeError::general("missing child blob"))?;
                    (d, CanonicalTreeTargetOid::Blob(b3))
                };
                dst_raw.extend_from_slice(&e.mode_raw);
                dst_raw.push(b' ');
                dst_raw.extend_from_slice(&e.name);
                dst_raw.push(0);
                dst_raw.extend_from_slice(doid.as_bytes());
                canon_src.push(mk_canon_entry(&e.mode_raw, e.name.clone(), target)?);
            }
            let doid = hash_git_object(pair.dst.fmt(), "tree", &dst_raw);
            let src_b3 = ctx.hash_dir(&encode_canonical_tree_oid(&canon_src).map_err(BridgeError::general)?);
            let dst_parsed = parse_raw_tree(&dst_raw, pair.dst.fmt())?;
            let mut canon_dst = Vec::with_capacity(dst_parsed.len());
            for de in dst_parsed {
                let target = if (de.mode & 0o170000) == 0o040000 {
                    let &db3 = dst_tree_b3.get(&de.oid).ok_or_else(|| BridgeError::general("missing dst child tree b3"))?;
                    CanonicalTreeTargetOid::Tree(db3)
                } else {
                    let &db3 = dst_blob_b3.get(&de.oid).ok_or_else(|| BridgeError::general("missing dst child blob b3"))?;
                    CanonicalTreeTargetOid::Blob(db3)
                };
                canon_dst.push(mk_canon_entry(&de.mode_raw, de.name, target)?);
            }
            let dst_b3 = ctx.hash_dir(&encode_canonical_tree_oid(&canon_dst).map_err(BridgeError::general)?);
            if src_b3 != dst_b3 {
                return Err(BridgeError::verification(format!("tree BLAKE3 mismatch on {}", soid.to_hex())));
            }
            let enc = encode_pack_entry(OBJ_TREE, &dst_raw)?;
            Ok((soid, doid, src_b3, dst_b3, enc))
        };
        let built: Vec<_> = if tree_wave.len() >= 16 {
            tree_wave.par_iter().map(process_tree).collect::<Result<Vec<_>, _>>()?
        } else {
            tree_wave.iter().map(process_tree).collect::<Result<Vec<_>, _>>()?
        };
        let mut w = writer.lock().map_err(|_| BridgeError::general("pack writer mutex poisoned"))?;
        for (soid, doid, src_b3, dst_b3, enc) in built {
            w.write_encoded(doid, &enc)?;
            tree_map.insert(soid, (doid, src_b3, dst_b3));
            dst_tree_b3.insert(doid, dst_b3);
            stats.trees_migrated += 1;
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
        return Err(BridgeError::general("cyclic subtree reference encountered during migrate"));
    }
    dst_blob_b3.clear();
    dst_tree_b3.clear();
    drop(raw_trees);

    let mut tag_map: FxHashMap<GitOid, (GitOid, usize)> = FxHashMap::default();
    let mut parsed_tags: FxHashMap<GitOid, crate::translate::ParsedTag> = FxHashMap::default();
    for (&oid, raw) in &raw_tags {
        parsed_tags.insert(oid, parse_tag_raw(raw, pair.src.fmt())?);
    }
    let mut src_reader_opt: Option<crate::git::BatchReader> = None;

    // Peel a `mergetag` tag chain (bounded by `MAX_TAG_DEPTH` + cycle guard) to discover
    // any terminal commit dependency so Kahn's topological scheduler orders it before the merge.
    let mut peel_mergetag_commit = |mut cur: GitOid| -> Result<Option<GitOid>, BridgeError> {
        let mut seen = FxHashSet::default();
        for _ in 0..=MAX_TAG_DEPTH {
            if !seen.insert(cur) {
                return Err(BridgeError::general(format!("cyclic mergetag tag target {}", cur.to_hex())));
            }
            if !parsed_tags.contains_key(&cur) {
                let reader = match &mut src_reader_opt {
                    Some(r) => r,
                    None => {
                        src_reader_opt = Some(pair.src.reader()?);
                        src_reader_opt.as_mut().expect("just initialized")
                    }
                };
                let (kind, raw) =
                    reader.read_object(&cur.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing mergetag target tag {}", cur.to_hex())))?;
                if kind != "tag" {
                    return Err(BridgeError::general(format!("mergetag target {} declared as tag, found {kind}", cur.to_hex())));
                }
                parsed_tags.insert(cur, parse_tag_raw(&raw, pair.src.fmt())?);
            }
            let tag = &parsed_tags[&cur];
            match tag.target_type.as_str() {
                "commit" => return Ok(Some(tag.target)),
                "tag" => cur = tag.target,
                _ => return Ok(None),
            }
        }
        Err(BridgeError::general(format!("nested annotated tag depth exceeds {MAX_TAG_DEPTH}")))
    };

    // Phase 3: O(V + E) Kahn wave-parallel topological commit translation + non-tautological `VerifiedCommit` H3 check!
    let commit_oids: Vec<GitOid> = raw_commits.keys().copied().collect();
    let commit_idx: FxHashMap<GitOid, usize> = commit_oids.iter().enumerate().map(|(i, &o)| (o, i)).collect();
    let mut parsed_commits: Vec<crate::translate::ParsedCommit> = Vec::with_capacity(commit_oids.len());
    let mut mergetag_deps: Vec<Vec<(GitOid, String)>> = Vec::with_capacity(commit_oids.len());
    let mut commit_indeg = vec![0u32; commit_oids.len()];
    let mut commit_children: Vec<Vec<usize>> = vec![Vec::new(); commit_oids.len()];
    for (i, &oid) in commit_oids.iter().enumerate() {
        let parsed = parse_commit_raw(&raw_commits[&oid], pair.src.fmt())?;
        let mt_targets = extract_mergetag_targets(&parsed, pair.src.fmt())?;
        let mut seen_deps: FxHashSet<usize> = FxHashSet::default();
        for &p in &parsed.parents {
            let &pi = commit_idx.get(&p).ok_or_else(|| BridgeError::general("missing reachable parent commit"))?;
            if seen_deps.insert(pi) {
                commit_indeg[i] += 1;
                commit_children[pi].push(i);
            }
        }
        // Any commit named directly OR transitively via a `type tag` `mergetag` header must be translated first.
        for (target, kind) in &mt_targets {
            let dep_commit = match kind.as_str() {
                "commit" => Some(*target),
                "tag" => peel_mergetag_commit(*target)?,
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

    // On-demand tag translator for nested `mergetag` (`type tag`) headers encountered during Phase 3.
    #[allow(clippy::too_many_arguments)]
    fn translate_tag_on_demand(
        soid: GitOid,
        depth: usize,
        pair: &RepoPair,
        parsed_tags: &mut FxHashMap<GitOid, crate::translate::ParsedTag>,
        src_reader_opt: &mut Option<crate::git::BatchReader>,
        commit_map: &FxHashMap<GitOid, (GitOid, H3Digest)>,
        tree_map: &FxHashMap<GitOid, (GitOid, B3Digest, B3Digest)>,
        blob_map: &FxHashMap<GitOid, (GitOid, B3Digest)>,
        tag_map: &mut FxHashMap<GitOid, (GitOid, usize)>,
        writer: &Mutex<PackWriter>,
        stats: &mut MigrateStats,
    ) -> Result<(GitOid, usize), BridgeError> {
        if let Some(&mapped) = tag_map.get(&soid) {
            return Ok(mapped);
        }
        if depth > MAX_TAG_DEPTH {
            return Err(BridgeError::general(format!("nested annotated tag depth exceeds {MAX_TAG_DEPTH}")));
        }
        if !parsed_tags.contains_key(&soid) {
            let reader = match src_reader_opt {
                Some(r) => r,
                None => {
                    *src_reader_opt = Some(pair.src.reader()?);
                    src_reader_opt.as_mut().expect("just initialized")
                }
            };
            let (kind, raw) =
                reader.read_object(&soid.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing mergetag target tag {}", soid.to_hex())))?;
            if kind != "tag" {
                return Err(BridgeError::general(format!("mergetag target {} declared as tag, found {kind}", soid.to_hex())));
            }
            parsed_tags.insert(soid, parse_tag_raw(&raw, pair.src.fmt())?);
        }
        let parsed = parsed_tags[&soid].clone();
        let (dst_target, tag_depth) = match parsed.target_type.as_str() {
            "commit" => {
                let &(d, _) = commit_map
                    .get(&parsed.target)
                    .ok_or_else(|| BridgeError::general(format!("missing mergetag tag target commit {}", parsed.target.to_hex())))?;
                (d, 1usize)
            }
            "tree" => {
                let &(d, _, _) =
                    tree_map.get(&parsed.target).ok_or_else(|| BridgeError::general(format!("missing mergetag tag target tree {}", parsed.target.to_hex())))?;
                (d, 1usize)
            }
            "blob" => {
                let &(d, _) =
                    blob_map.get(&parsed.target).ok_or_else(|| BridgeError::general(format!("missing mergetag tag target blob {}", parsed.target.to_hex())))?;
                (d, 1usize)
            }
            "tag" => {
                let (d, child_depth) = translate_tag_on_demand(
                    parsed.target,
                    depth + 1,
                    pair,
                    parsed_tags,
                    src_reader_opt,
                    commit_map,
                    tree_map,
                    blob_map,
                    tag_map,
                    writer,
                    stats,
                )?;
                (d, child_depth + 1)
            }
            other => return Err(BridgeError::general(format!("unsupported tag target type {other:?}"))),
        };
        if tag_depth > MAX_TAG_DEPTH {
            return Err(BridgeError::general(format!("nested annotated tag depth exceeds {MAX_TAG_DEPTH}")));
        }
        let rewritten = rewrite_tag_bytes(&parsed, dst_target, pair.src.fmt(), pair.dst.fmt());
        let doid = hash_git_object(pair.dst.fmt(), "tag", &rewritten);
        let enc = encode_pack_entry(OBJ_TAG, &rewritten)?;
        let mut w = writer.lock().map_err(|_| BridgeError::general("pack writer mutex poisoned"))?;
        w.write_encoded(doid, &enc)?;
        tag_map.insert(soid, (doid, tag_depth));
        stats.tags_migrated += 1;
        Ok((doid, tag_depth))
    }

    let mut commit_map: FxHashMap<GitOid, (GitOid, H3Digest)> = FxHashMap::with_capacity_and_hasher(commit_oids.len(), Default::default());
    let mut commit_wave: Vec<usize> = (0..commit_oids.len()).filter(|&i| commit_indeg[i] == 0).collect();
    let mut commits_done = 0usize;
    while !commit_wave.is_empty() {
        // Pre-resolve any rare nested `type tag` mergetag targets sequentially before parallel wave execution.
        for &i in &commit_wave {
            for (target, kind) in &mergetag_deps[i] {
                if kind == "tag" && !tag_map.contains_key(target) {
                    translate_tag_on_demand(
                        *target,
                        1,
                        &pair,
                        &mut parsed_tags,
                        &mut src_reader_opt,
                        &commit_map,
                        &tree_map,
                        &blob_map,
                        &mut tag_map,
                        &writer,
                        &mut stats,
                    )?;
                }
            }
        }
        let process_commit = |&i: &usize| -> Result<(VerifiedCommit, Vec<u8>), BridgeError> {
            let soid = commit_oids[i];
            let parsed = &parsed_commits[i];
            let raw = &raw_commits[&soid];
            let &(dst_tree, src_tb3, dst_tb3) = tree_map.get(&parsed.tree).ok_or_else(|| BridgeError::general("missing translated commit tree"))?;
            let mut dst_parents = Vec::with_capacity(parsed.parents.len());
            let mut parent_h3s = Vec::with_capacity(parsed.parents.len());
            for &p in &parsed.parents {
                let &(dp, ph3) = commit_map.get(&p).ok_or_else(|| BridgeError::general("missing translated parent"))?;
                dst_parents.push(dp);
                parent_h3s.push(ph3);
            }
            let rewritten = rewrite_commit_bytes(parsed, dst_tree, &dst_parents, pair.src.fmt(), pair.dst.fmt(), |target, kind| match kind {
                "commit" => {
                    commit_map.get(&target).map(|&(d, _)| d).ok_or_else(|| BridgeError::general(format!("missing mergetag target commit {}", target.to_hex())))
                }
                "tree" => {
                    tree_map.get(&target).map(|&(d, _, _)| d).ok_or_else(|| BridgeError::general(format!("missing mergetag target tree {}", target.to_hex())))
                }
                "blob" => {
                    blob_map.get(&target).map(|&(d, _)| d).ok_or_else(|| BridgeError::general(format!("missing mergetag target blob {}", target.to_hex())))
                }
                "tag" => tag_map.get(&target).map(|&(d, _)| d).ok_or_else(|| BridgeError::general(format!("missing mergetag target tag {}", target.to_hex()))),
                other => Err(BridgeError::general(format!("unsupported mergetag target type {other:?}"))),
            })?;
            let doid = hash_git_object(pair.dst.fmt(), "commit", &rewritten);
            let witness = VerifiedCommit::verify(&ctx, soid, doid, src_tb3, dst_tb3, &parent_h3s, raw, &rewritten)?;
            let enc = encode_pack_entry(OBJ_COMMIT, &rewritten)?;
            Ok((witness, enc))
        };
        let built: Vec<_> = if commit_wave.len() >= 16 {
            commit_wave.par_iter().map(process_commit).collect::<Result<Vec<_>, _>>()?
        } else {
            commit_wave.iter().map(process_commit).collect::<Result<Vec<_>, _>>()?
        };
        let mut w = writer.lock().map_err(|_| BridgeError::general("pack writer mutex poisoned"))?;
        for (witness, enc) in built {
            w.write_encoded(witness.dst(), &enc)?;
            commit_map.insert(witness.src(), (witness.dst(), witness.h3()));
            stats.commits_migrated += 1;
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
        return Err(BridgeError::general("cyclic parent commit reference encountered during migrate"));
    }
    drop(parsed_commits);
    drop(mergetag_deps);
    drop(raw_commits);
    drop(src_reader_opt);

    // Phase 4: Annotated tags with exact per-tag depth enforcement (`depth <= MAX_TAG_DEPTH`).
    let mut pending_tags: Vec<GitOid> = parsed_tags.keys().copied().filter(|o| !tag_map.contains_key(o)).collect();
    while !pending_tags.is_empty() {
        let prev_len = pending_tags.len();
        let mut next = Vec::new();
        let mut resolved_round: Vec<(GitOid, GitOid, usize, Vec<u8>)> = Vec::new();
        for soid in pending_tags {
            let parsed = &parsed_tags[&soid];
            let resolved_target = match parsed.target_type.as_str() {
                "commit" => commit_map.get(&parsed.target).map(|&(d, _)| (d, 1usize)),
                "tree" => tree_map.get(&parsed.target).map(|&(d, _, _)| (d, 1usize)),
                "blob" => blob_map.get(&parsed.target).map(|&(d, _)| (d, 1usize)),
                "tag" => tag_map.get(&parsed.target).map(|&(d, depth)| (d, depth + 1)),
                other => return Err(BridgeError::general(format!("unsupported tag target type {other:?}"))),
            };
            let Some((dst_target, depth)) = resolved_target else {
                next.push(soid);
                continue;
            };
            if depth > MAX_TAG_DEPTH {
                return Err(BridgeError::general(format!("nested annotated tag depth exceeds {MAX_TAG_DEPTH}")));
            }
            let rewritten = rewrite_tag_bytes(parsed, dst_target, pair.src.fmt(), pair.dst.fmt());
            let doid = hash_git_object(pair.dst.fmt(), "tag", &rewritten);
            let enc = encode_pack_entry(OBJ_TAG, &rewritten)?;
            resolved_round.push((soid, doid, depth, enc));
        }
        if resolved_round.is_empty() && next.len() == prev_len {
            return Err(BridgeError::general("cyclic or mismatched-type annotated tag target encountered during migrate"));
        }
        let mut w = writer.lock().map_err(|_| BridgeError::general("pack writer mutex poisoned"))?;
        for (soid, doid, depth, enc) in resolved_round {
            w.write_encoded(doid, &enc)?;
            tag_map.insert(soid, (doid, depth));
            stats.tags_migrated += 1;
        }
        pending_tags = next;
    }

    // Phase 5: Crash-only pack finalization, fsync & strict `git index-pack --strict` before atomic move!
    let (pack_tmp, pack_hex) = writer.into_inner().map_err(|_| BridgeError::general("pack writer poisoned"))?.finish()?;
    let idx_tmp = stage_dir.join("incoming.idx");
    pair.dst.run(&["index-pack", "--strict", "-o", &idx_tmp.to_string_lossy(), &pack_tmp.to_string_lossy()], None)?;
    if let Ok(f) = File::open(&idx_tmp) {
        let _ = f.sync_all();
    }
    let final_pack = pack_dir.join(format!("pack-{pack_hex}.pack"));
    let final_idx = pack_dir.join(format!("pack-{pack_hex}.idx"));
    fs::rename(&pack_tmp, &final_pack).map_err(|e| BridgeError::general(format!("publish pack: {e}")))?;
    fs::rename(&idx_tmp, &final_idx).map_err(|e| BridgeError::general(format!("publish idx: {e}")))?;

    // Phase 6: Independent uncached read-back verification of every migrated destination tip!
    let mut dst_tx_ops: Vec<RefTxOp> = Vec::with_capacity(targets.len() + 1);
    let mut dst_reader = pair.dst.reader()?;
    let mut verify_blobs = std::collections::HashMap::new();
    let mut verify_trees = std::collections::HashMap::new();
    for (_src_ref, dst_ref, src_oid) in &targets {
        let dst_oid = if let Some(&(d, _)) = commit_map.get(src_oid) {
            let (kind, raw) = dst_reader
                .read_object(&d.to_hex())?
                .ok_or_else(|| BridgeError::verification(format!("published pack missing migrated commit {} for {dst_ref}", d.to_hex())))?;
            if kind != "commit" {
                return Err(BridgeError::verification(format!("published pack tip {dst_ref} kind mismatch: expected commit, got {kind}")));
            }
            let parsed_dst = parse_commit_raw(&raw, pair.dst.fmt())?;
            let actual_tree_b3 =
                compute_tree_b3(pair.dst.dir(), &mut dst_reader, pair.dst.fmt(), &ctx, parsed_dst.tree, &mut verify_blobs, &mut verify_trees, None)?;
            let src_parsed = parse_commit_raw(
                &pair.src.reader()?.read_object(&src_oid.to_hex())?.ok_or_else(|| BridgeError::general("missing src tip"))?.1,
                pair.src.fmt(),
            )?;
            let expected_tree_b3 = tree_map[&src_parsed.tree].1;
            if actual_tree_b3 != expected_tree_b3 {
                return Err(BridgeError::verification(format!("independent destination tip tree BLAKE3 mismatch on {dst_ref}")));
            }
            d
        } else if let Some(&(d, _)) = tag_map.get(src_oid) {
            let (kind, _) = dst_reader
                .read_object(&d.to_hex())?
                .ok_or_else(|| BridgeError::verification(format!("published pack missing migrated tag {} for {dst_ref}", d.to_hex())))?;
            if kind != "tag" {
                return Err(BridgeError::verification(format!("published pack tip {dst_ref} kind mismatch: expected tag, got {kind}")));
            }
            d
        } else if let Some(&(d, expected_b3, _)) = tree_map.get(src_oid) {
            let actual_b3 = compute_tree_b3(pair.dst.dir(), &mut dst_reader, pair.dst.fmt(), &ctx, d, &mut verify_blobs, &mut verify_trees, None)?;
            if actual_b3 != expected_b3 {
                return Err(BridgeError::verification(format!("independent destination tip tree BLAKE3 mismatch on {dst_ref}")));
            }
            d
        } else if let Some(&(d, expected_b3)) = blob_map.get(src_oid) {
            let (kind, raw) = dst_reader
                .read_object(&d.to_hex())?
                .ok_or_else(|| BridgeError::verification(format!("published pack missing migrated blob {} for {dst_ref}", d.to_hex())))?;
            if kind != "blob" || ctx.hash_file(&raw) != expected_b3 {
                return Err(BridgeError::verification(format!("independent destination blob BLAKE3 mismatch on {dst_ref}")));
            }
            d
        } else {
            return Err(BridgeError::general(format!("missing translated target for {dst_ref}")));
        };
        let cur_dst = pair.dst.resolve_direct_ref(dst_ref)?;
        dst_tx_ops.push(RefTxOp::Update { refname: dst_ref.clone(), expected_old: cur_dst, new_oid: dst_oid });
        stats.refs_migrated += 1;
    }

    let src_rev: Vec<(GitOid, H3Digest)> = commit_map.iter().map(|(&s, &(_, h))| (s, h)).collect();
    let dst_rev: Vec<(GitOid, H3Digest)> = commit_map.iter().map(|(_, &(d, h))| (d, h)).collect();
    let mut src_obj: Vec<(GitOid, B3Digest)> = Vec::with_capacity(blob_map.len() + tree_map.len());
    let mut dst_obj: Vec<(GitOid, B3Digest)> = Vec::with_capacity(blob_map.len() + tree_map.len());
    for (&s, &(d, b3)) in &blob_map {
        src_obj.push((s, b3));
        dst_obj.push((d, b3));
    }
    for (&s, &(d, b3, _)) in &tree_map {
        src_obj.push((s, b3));
        dst_obj.push((d, b3));
    }
    save_rev_map_entries(pair.src.dir(), pair.src.fmt(), &src_rev, all)?;
    save_rev_map_entries(pair.dst.dir(), pair.dst.fmt(), &dst_rev, all)?;
    save_obj_b3_entries(pair.src.dir(), pair.src.fmt(), &src_obj, all)?;
    save_obj_b3_entries(pair.dst.dir(), pair.dst.fmt(), &dst_obj, all)?;

    // Publish `src`'s content-addressed `refs/bolt/index` BEFORE committing `dst`'s refs so a
    // crash immediately after `dst` commits can NEVER leave `src` missing index entries!
    let src_idx_rows: Vec<IndexRow> = src_rev.iter().map(|&(oid, h)| IndexRow { digest: *h.as_bytes(), oid }).collect();
    let dst_idx_rows: Vec<IndexRow> = dst_rev.iter().map(|&(oid, h)| IndexRow { digest: *h.as_bytes(), oid }).collect();
    if !src_idx_rows.is_empty() {
        let cur_src_idx = pair.src.resolve_direct_ref(INDEX_REF)?;
        let new_src_idx = build_index_commit(&pair.src, cur_src_idx, &src_idx_rows, all)?;
        pair.src.update_refs_atomic(&[RefTxOp::Update { refname: INDEX_REF.to_owned(), expected_old: cur_src_idx, new_oid: new_src_idx }])?;
    }
    if !dst_idx_rows.is_empty() {
        let cur_dst_idx = pair.dst.resolve_direct_ref(INDEX_REF)?;
        let new_dst_idx = build_index_commit(&pair.dst, cur_dst_idx, &dst_idx_rows, all)?;
        dst_tx_ops.push(RefTxOp::Update { refname: INDEX_REF.to_owned(), expected_old: cur_dst_idx, new_oid: new_dst_idx });
    }
    pair.dst.update_refs_atomic(&dst_tx_ops)?;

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
