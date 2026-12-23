//! Crash-only, BLAKE3-checksummed pure-binary local reverse stores (`bolt-rev`, `bolt-obj-b3`)
//! with per-session shard caching, plus `refs/bolt/index` of `git-bolt` 6 (`SPEC.md` §6) single-shard
//! lookup and pure object-building commit constructor (atomic ref publication left to caller!).

use crate::error::BridgeError;
use crate::git::{BatchReader, Repo, TempDir, atomic_write_bytes, refuse_symlink};
use git_bolt::canonical::hash_with_context;
use git_bolt::chain::Verifier;
use git_bolt::digest::{B3Digest, Digest, Format, Scope};
use git_bolt::error::BoltError;
use git_bolt::git::{GitOid, GitRepo, ObjectFormat};
use git_bolt::index::{INDEX_REF, IndexRow, decode_shard, encode_shard};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

const REV_MAGIC: &[u8; 4] = b"BBRV";
/// Version 1 had the digests of git-bolt 5. Such a file is no error, but nothing in it is used.
const REV_VERSION: u8 = 2;
const REV_HEADER_LEN: usize = 8;
pub const ALL_COMMITS: &[&str] = &["rev-list", "--branches", "--tags"];
/// What the commit of an index ends in.
const INDEX_MESSAGE: &str = "\n\ngit-bolt index v3 (b31)\n";
const REV_CHECKSUM_LEN: usize = 32;
const REV_CHECKSUM_CTX: &str = "bolt-bridge reverse shard v2";

fn is_of_version_1(raw: &[u8]) -> bool {
    raw.starts_with(REV_MAGIC) && raw.get(4) == Some(&1)
}

fn encode_rev_shard(fmt: ObjectFormat, shard: u8, rows: &[(Vec<u8>, [u8; 32])]) -> Vec<u8> {
    let tail_len = fmt.oid_len() - 1;
    let stride = tail_len + 32;
    let mut buf = Vec::with_capacity(REV_HEADER_LEN + rows.len() * stride + REV_CHECKSUM_LEN);
    buf.extend_from_slice(REV_MAGIC);
    buf.push(REV_VERSION);
    buf.push(fmt.oid_len() as u8);
    buf.push(shard);
    buf.push(0);
    for (tail, digest) in rows {
        debug_assert_eq!(tail.len(), tail_len);
        buf.extend_from_slice(tail);
        buf.extend_from_slice(digest);
    }
    let mac = hash_with_context(REV_CHECKSUM_CTX, &buf);
    buf.extend_from_slice(&mac);
    buf
}

fn decode_rev_shard_checked<'a>(raw: &'a [u8], fmt: ObjectFormat, shard: u8, label: &str) -> Result<&'a [u8], BridgeError> {
    if raw.len() < REV_HEADER_LEN + REV_CHECKSUM_LEN {
        return Err(BridgeError::corrupt_store(format!("{label} shard {shard:02x}: truncated ({} bytes)", raw.len())));
    }
    let (body, mac) = raw.split_at(raw.len() - REV_CHECKSUM_LEN);
    if &body[0..4] != REV_MAGIC || body[4] != REV_VERSION || body[5] != fmt.oid_len() as u8 || body[6] != shard || body[7] != 0 {
        return Err(BridgeError::corrupt_store(format!("{label} shard {shard:02x}: invalid header")));
    }
    let expected = hash_with_context(REV_CHECKSUM_CTX, body);
    if mac != expected.as_slice() {
        return Err(BridgeError::corrupt_store(format!("{label} shard {shard:02x}: BLAKE3 checksum mismatch")));
    }
    let payload = &body[REV_HEADER_LEN..];
    let tail_len = fmt.oid_len() - 1;
    let stride = tail_len + 32;
    if !payload.len().is_multiple_of(stride) {
        return Err(BridgeError::corrupt_store(format!("{label} shard {shard:02x}: payload length {} not divisible by {stride}", payload.len())));
    }
    let mut prev_tail: Option<&[u8]> = None;
    for chunk in payload.chunks_exact(stride) {
        let tail = &chunk[..tail_len];
        if let Some(prev) = prev_tail
            && tail <= prev
        {
            return Err(BridgeError::corrupt_store(format!("{label} shard {shard:02x}: non-ascending or duplicate OID row")));
        }
        prev_tail = Some(tail);
    }
    Ok(payload)
}

fn binary_search_payload(payload: &[u8], oid: GitOid) -> Option<[u8; 32]> {
    let tail = &oid.as_bytes()[1..];
    let stride = tail.len() + 32;
    let count = payload.len() / stride;
    let (mut lo, mut hi) = (0usize, count);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let cur = &payload[mid * stride..mid * stride + tail.len()];
        match cur.cmp(tail) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => {
                let mut d = [0u8; 32];
                d.copy_from_slice(&payload[mid * stride + tail.len()..(mid + 1) * stride]);
                return Some(d);
            }
        }
    }
    None
}

/// Per-session verified shard cache keyed by `(repo, subdir, fmt, shard)` so cross-store
/// or cross-format aliasing is impossible.
#[derive(Default)]
pub struct ShardCache {
    shards: HashMap<(PathBuf, String, ObjectFormat, u8), Option<Vec<u8>>>,
}

impl ShardCache {
    pub fn lookup(&mut self, repo: &Path, subdir: &str, oid: GitOid) -> Result<Option<[u8; 32]>, BridgeError> {
        let shard = oid.as_bytes()[0];
        let key = (repo.to_path_buf(), subdir.to_owned(), oid.format(), shard);
        if !self.shards.contains_key(&key) {
            let dir = repo.join(subdir);
            refuse_symlink(&dir)?;
            let p = dir.join(format!("{shard:02x}"));
            refuse_symlink(&p)?;
            let entry = if p.exists() {
                let raw = fs::read(&p).map_err(|e| BridgeError::corrupt_store(format!("read {}: {e}", p.display())))?;
                if is_of_version_1(&raw) { None } else { Some(decode_rev_shard_checked(&raw, oid.format(), shard, subdir)?.to_vec()) }
            } else {
                None
            };
            self.shards.insert(key.clone(), entry);
        }
        Ok(self.shards[&key].as_deref().and_then(|payload| binary_search_payload(payload, oid)))
    }
}

/// Crash-only sharded KV persistence: decodes, conflict-checks, and encodes ALL dirty shards
/// in memory first before writing any shard atomically via sibling temp+rename.
fn save_sharded_kv(repo: &Path, subdir: &str, fmt: ObjectFormat, entries: &[(GitOid, [u8; 32])], rebuild: bool) -> Result<(), BridgeError> {
    let dir = repo.join(subdir);
    refuse_symlink(&dir)?;
    fs::create_dir_all(&dir).map_err(|e| BridgeError::general(format!("create {}: {e}", dir.display())))?;
    let tail_len = fmt.oid_len() - 1;
    let stride = tail_len + 32;

    let mut by_shard: BTreeMap<u8, Vec<(Vec<u8>, [u8; 32])>> = BTreeMap::new();
    for &(oid, val) in entries {
        if oid.format() != fmt {
            return Err(BridgeError::corrupt_store(format!("object format mismatch writing {subdir}")));
        }
        let b = oid.as_bytes();
        by_shard.entry(b[0]).or_default().push((b[1..].to_vec(), val));
    }

    let mut ready_writes: Vec<(PathBuf, Vec<u8>)> = Vec::with_capacity(by_shard.len());
    for (&shard, added) in &by_shard {
        let p = dir.join(format!("{shard:02x}"));
        refuse_symlink(&p)?;
        let mut merged = added.clone();
        if !rebuild && p.exists() {
            let prev = fs::read(&p).map_err(|e| BridgeError::corrupt_store(format!("read {}: {e}", p.display())))?;
            let payload = if is_of_version_1(&prev) { &[] } else { decode_rev_shard_checked(&prev, fmt, shard, subdir)? };
            for chunk in payload.chunks_exact(stride) {
                let mut d = [0u8; 32];
                d.copy_from_slice(&chunk[tail_len..]);
                merged.push((chunk[..tail_len].to_vec(), d));
            }
        }
        merged.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let mut deduped: Vec<(Vec<u8>, [u8; 32])> = Vec::with_capacity(merged.len());
        for row in merged {
            if let Some(last) = deduped.last()
                && last.0 == row.0
            {
                if last.1 != row.1 {
                    return Err(BridgeError::verification(format!(
                        "{subdir} shard {shard:02x}: conflicting BLAKE3 digests for same Git OID ({} vs {})",
                        Digest::new(last.1),
                        Digest::new(row.1)
                    )));
                }
                continue;
            }
            deduped.push(row);
        }
        ready_writes.push((p, encode_rev_shard(fmt, shard, &deduped)));
    }

    for (p, encoded) in &ready_writes {
        atomic_write_bytes(p, encoded)?;
    }

    if rebuild {
        for shard in 0u8..=255 {
            if !by_shard.contains_key(&shard) {
                let p = dir.join(format!("{shard:02x}"));
                refuse_symlink(&p)?;
                if p.exists() {
                    let _ = fs::remove_file(&p);
                }
            }
        }
    }
    Ok(())
}

pub fn save_rev_map_entries(repo: &Path, fmt: ObjectFormat, entries: &[(GitOid, B3Digest)], rebuild: bool) -> Result<(), BridgeError> {
    save_sharded_kv(repo, "bolt-rev", fmt, entries, rebuild)
}

#[cfg(test)]
fn lookup_rev(repo: &Path, oid: GitOid) -> Result<Option<B3Digest>, BridgeError> {
    ShardCache::default().lookup(repo, "bolt-rev", oid)
}

pub fn save_obj_b3_entries(repo: &Path, fmt: ObjectFormat, entries: &[(GitOid, B3Digest)], rebuild: bool) -> Result<(), BridgeError> {
    save_sharded_kv(repo, "bolt-obj-b3", fmt, entries, rebuild)
}

pub fn count_rev_entries(repo: &Path, subdir: &str, fmt: ObjectFormat) -> Result<(usize, usize), BridgeError> {
    let dir = repo.join(subdir);
    refuse_symlink(&dir)?;
    if !dir.exists() {
        return Ok((0, 0));
    }
    let stride = (fmt.oid_len() - 1) + 32;
    let (mut shards, mut rows) = (0usize, 0usize);
    for shard in 0u8..=255 {
        let p = dir.join(format!("{shard:02x}"));
        refuse_symlink(&p)?;
        if !p.exists() {
            continue;
        }
        let raw = fs::read(&p).map_err(|e| BridgeError::corrupt_store(format!("read {}: {e}", p.display())))?;
        if is_of_version_1(&raw) {
            continue;
        }
        let payload = decode_rev_shard_checked(&raw, fmt, shard, subdir)?;
        shards += 1;
        rows += payload.len() / stride;
    }
    Ok((shards, rows))
}

/// Finds the commit with a digest in the index of a repository.
pub fn lookup_index(reader: &mut BatchReader, fmt: ObjectFormat, idx_commit: GitOid, digest: B3Digest) -> Result<Option<GitOid>, BridgeError> {
    let spec = format!("{}:{:02x}", idx_commit.to_hex(), digest[0]);
    let Some((kind, raw)) = reader.read_object(&spec)? else {
        return Ok(None);
    };
    if kind != "blob" {
        return Err(BridgeError::corrupt_store(format!("expected blob at {spec}, got {kind}")));
    }
    let rows = decode_shard(&raw, fmt, digest[0]).map_err(|e| BridgeError::corrupt_store(format!("{spec}: {e}")))?;
    let at = rows.partition_point(|row| row.digest < digest);
    Ok(rows.get(at).filter(|row| row.digest == digest).map(|row| row.oid))
}

/// The index of a repository, unless there is none, or one with the digests of `git-bolt` 5.
pub fn current_index(repo: &Repo) -> Result<Option<GitOid>, BridgeError> {
    let Some(index) = repo.resolve_direct_ref(INDEX_REF)? else { return Ok(None) };
    let is_new = repo.reader()?.read_object(&index.to_hex())?.is_some_and(|(kind, raw)| kind == "commit" && raw.ends_with(INDEX_MESSAGE.as_bytes()));
    Ok(is_new.then_some(index))
}

/// The same, but then this makes one of all commits that branches and tags lead to. No ref leads to it yet.
pub fn index_or_new(repo: &Repo) -> Result<GitOid, BridgeError> {
    match current_index(repo)? {
        Some(index) => Ok(index),
        None => build_index_commit(repo, None, &rows_of(repo, &repo.run(ALL_COMMITS, None)?)?, true),
    }
}

/// The commits that `git rev-list` found, with their digests. Those that are not in `bolt-rev` are computed, and are there then.
pub fn rows_of(repo: &Repo, rev_list: &[u8]) -> Result<Vec<IndexRow>, BridgeError> {
    let mut opened = GitRepo::open(Some(repo.dir()))?;
    let mut verifier = Verifier::new(&mut opened, false);
    let (mut known, mut rows, mut computed) = (ShardCache::default(), Vec::new(), Vec::new());
    for line in String::from_utf8_lossy(rev_list).lines() {
        let oid = GitOid::from_hex(line, repo.fmt())?;
        let digest = match known.lookup(repo.dir(), "bolt-rev", oid)? {
            Some(digest) => digest,
            None => {
                let digest = verifier.digest(&oid, Scope::Commit, Format::B31).map_err(BoltError::from)?;
                computed.push((oid, digest));
                digest
            }
        };
        rows.push(IndexRow { digest, oid });
    }
    save_rev_map_entries(repo.dir(), repo.fmt(), &computed, false)?;
    Ok(rows)
}

/// Build the files, the directory and the commit of an index (`SPEC.md` §6 of `git-bolt`) in `repo`, WITHOUT mutating
/// `refs/bolt/index`!
/// Callers stage the returned commit OID inside their atomic `update_refs_atomic` transaction
/// alongside application refs.
pub fn build_index_commit(repo: &Repo, existing_idx: Option<GitOid>, new_rows: &[IndexRow], rebuild: bool) -> Result<GitOid, BridgeError> {
    let fmt = repo.fmt();
    let mut shards: BTreeMap<u8, GitOid> = BTreeMap::new();
    if !rebuild && let Some(idx) = existing_idx {
        let ls = repo.run(&["ls-tree", "--full-tree", "-z", &idx.to_hex()], None)?;
        for rec in ls.split(|&b| b == 0) {
            if rec.is_empty() {
                continue;
            }
            let Some(tab) = rec.iter().position(|&b| b == b'\t') else { continue };
            let name = &rec[tab + 1..];
            if name.len() != 2 || !name.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                continue;
            }
            let Ok(name_s) = std::str::from_utf8(name) else { continue };
            let Ok(sb) = u8::from_str_radix(name_s, 16) else { continue };
            let meta = std::str::from_utf8(&rec[..tab]).map_err(|_| BridgeError::corrupt_store("non-utf8 ls-tree record in refs/bolt/index"))?;
            let parts: Vec<&str> = meta.split_whitespace().collect();
            if parts.len() == 3 && parts[0] == "100644" && parts[1] == "blob" {
                shards.insert(sb, GitOid::from_hex(parts[2], fmt).map_err(BridgeError::corrupt_store)?);
            }
        }
    }

    let mut dirty: BTreeMap<u8, Vec<IndexRow>> = BTreeMap::new();
    for &r in new_rows {
        dirty.entry(r.digest[0]).or_default().push(r);
    }

    let mut reader = if !dirty.is_empty() && !shards.is_empty() { Some(repo.reader()?) } else { None };
    let tmp = TempDir::create("bolt-bridge-gbix")?;
    let mut written_shards = Vec::with_capacity(dirty.len());
    let mut paths_in = Vec::with_capacity(dirty.len() * 64);
    for (sb, mut rows) in dirty {
        if let Some(&prev_oid) = shards.get(&sb) {
            let (_, raw) = reader
                .as_mut()
                .expect("reader present")
                .read_object(&prev_oid.to_hex())?
                .ok_or_else(|| BridgeError::corrupt_store(format!("missing index shard {sb:02x}")))?;
            let mut prev = decode_shard(&raw, fmt, sb).map_err(|e| BridgeError::corrupt_store(e.to_string()))?;
            prev.append(&mut rows);
            rows = prev;
        }
        let encoded = encode_shard(fmt, sb, &rows).map_err(|e| BridgeError::general(e.to_string()))?;
        let p = tmp.path().join(format!("{sb:02x}"));
        fs::write(&p, &encoded).map_err(|e| BridgeError::general(format!("write temp shard: {e}")))?;
        written_shards.push(sb);
        paths_in.extend_from_slice(p.to_string_lossy().as_bytes());
        paths_in.push(b'\n');
    }
    drop(reader);

    if !written_shards.is_empty() {
        let out = repo.run(&["hash-object", "-w", "--no-filters", "--stdin-paths"], Some(&paths_in))?;
        let out_str = String::from_utf8_lossy(&out);
        let lines: Vec<&str> = out_str.lines().collect();
        if lines.len() != written_shards.len() {
            return Err(BridgeError::general(format!("hash-object returned {} OIDs for {} index shards", lines.len(), written_shards.len())));
        }
        for (sb, line) in written_shards.into_iter().zip(lines) {
            shards.insert(sb, GitOid::from_hex(line.trim(), fmt).map_err(BridgeError::general)?);
        }
    }
    drop(tmp);

    let mut tree_in = String::with_capacity(shards.len() * 64);
    for (&sb, oid) in &shards {
        tree_in.push_str(&format!("100644 blob {}\t{sb:02x}\n", oid.to_hex()));
    }
    let root_tree = GitOid::from_hex(String::from_utf8_lossy(&repo.run(&["mktree"], Some(tree_in.as_bytes()))?).trim(), fmt).map_err(BridgeError::general)?;
    let commit_raw =
        format!("tree {}\nauthor git-bolt <git-bolt@localhost> 0 +0000\ncommitter git-bolt <git-bolt@localhost> 0 +0000{INDEX_MESSAGE}", root_tree.to_hex());
    GitOid::from_hex(String::from_utf8_lossy(&repo.run(&["hash-object", "-t", "commit", "-w", "--stdin"], Some(commit_raw.as_bytes()))?).trim(), fmt)
        .map_err(BridgeError::general)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rev_shard_roundtrip_and_tamper_detection() {
        let td = TempDir::create("rev-shard-test").unwrap();
        let o1 = GitOid::from_hex(&"ab".repeat(20), ObjectFormat::Sha1).unwrap();
        let o2 = GitOid::from_hex(&format!("ab{}", "cd".repeat(19)), ObjectFormat::Sha1).unwrap();
        let (h1, h2) = ([0x11; 32], [0x22; 32]);
        save_rev_map_entries(td.path(), ObjectFormat::Sha1, &[(o2, h2), (o1, h1)], true).unwrap();
        assert_eq!(lookup_rev(td.path(), o1).unwrap(), Some(h1));
        assert_eq!(lookup_rev(td.path(), o2).unwrap(), Some(h2));

        let err = save_rev_map_entries(td.path(), ObjectFormat::Sha1, &[(o1, [0x99; 32])], false).unwrap_err();
        assert_eq!(err.kind(), crate::error::ErrorKind::Verification);

        let shard_path = td.path().join("bolt-rev/ab");
        let mut bytes = fs::read(&shard_path).unwrap();
        bytes[10] ^= 0x01;
        fs::write(&shard_path, &bytes).unwrap();
        let err = lookup_rev(td.path(), o1).unwrap_err();
        assert_eq!(err.kind(), crate::error::ErrorKind::CorruptStore);

        // One of version 1 has the digests of git-bolt 5, so it counts for nothing, and is replaced.
        bytes[4] = 1;
        fs::write(&shard_path, &bytes).unwrap();
        assert_eq!(lookup_rev(td.path(), o1).unwrap(), None);
        assert_eq!(count_rev_entries(td.path(), "bolt-rev", ObjectFormat::Sha1).unwrap(), (0, 0));
        save_rev_map_entries(td.path(), ObjectFormat::Sha1, &[(o2, [0x33; 32])], false).unwrap();
        assert_eq!([o1, o2].map(|oid| lookup_rev(td.path(), oid).unwrap()), [None, Some([0x33; 32])]);
    }
}
