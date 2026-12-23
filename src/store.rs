//! Crash-only, BLAKE3-checksummed unified local digest store (`bolt-b3/`, `BBRV` v3)
//! with zero-allocation per-repo shard caching, plus `refs/bolt/index` of `git-bolt` 6
//! (`SPEC.md` §6) single-shard lookup and subprocess-free commit builder.

use crate::error::BridgeError;
use crate::git::{BatchReader, Repo, atomic_write_bytes, refuse_symlink};
use crate::translate::{TreeMode, encode_raw_tree, parse_commit_raw, parse_raw_tree};
use git_bolt::canonical::hash_with_context;
use git_bolt::chain::Verifier;
use git_bolt::digest::{B3Digest, Digest, Format, Scope};
use git_bolt::error::BoltError;
use git_bolt::git::{GitOid, GitRepo, ObjectFormat};
use git_bolt::index::{INDEX_REF, IndexRow, decode_shard, encode_shard};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const STORE_DIR: &str = "bolt-b3";
const STORE_MAGIC: &[u8; 4] = b"BBRV";
const STORE_VERSION: u8 = 3;
const STORE_HEADER_LEN: usize = 8;
const STORE_CHECKSUM_LEN: usize = 32;
const STORE_CHECKSUM_CTX: &str = "bolt-bridge digest shard v3";
const INDEX_COMMIT_MESSAGE: &str = "\n\ngit-bolt index v3 (b31)\n";
pub const ALL_COMMITS: &[&str] = &["rev-list", "--branches", "--tags"];

fn encode_shard_file(fmt: ObjectFormat, shard: u8, rows: &[(Vec<u8>, B3Digest)]) -> Vec<u8> {
    let tail_len = fmt.oid_len() - 1;
    let stride = tail_len + 32;
    let mut buf = Vec::with_capacity(STORE_HEADER_LEN + rows.len() * stride + STORE_CHECKSUM_LEN);
    buf.extend_from_slice(STORE_MAGIC);
    buf.push(STORE_VERSION);
    buf.push(fmt.oid_len() as u8);
    buf.push(shard);
    buf.push(0);
    for (tail, digest) in rows {
        debug_assert_eq!(tail.len(), tail_len);
        buf.extend_from_slice(tail);
        buf.extend_from_slice(digest);
    }
    let mac = hash_with_context(STORE_CHECKSUM_CTX, &buf);
    buf.extend_from_slice(&mac);
    buf
}

fn decode_shard_checked<'a>(raw: &'a [u8], fmt: ObjectFormat, shard: u8) -> Result<&'a [u8], BridgeError> {
    if raw.len() < STORE_HEADER_LEN + STORE_CHECKSUM_LEN {
        return Err(BridgeError::corrupt_store(format!("{STORE_DIR} shard {shard:02x}: truncated ({} bytes)", raw.len())));
    }
    let (body, mac) = raw.split_at(raw.len() - STORE_CHECKSUM_LEN);
    if &body[0..4] != STORE_MAGIC || body[4] != STORE_VERSION || body[5] != fmt.oid_len() as u8 || body[6] != shard || body[7] != 0 {
        return Err(BridgeError::corrupt_store(format!("{STORE_DIR} shard {shard:02x}: invalid header")));
    }
    let expected = hash_with_context(STORE_CHECKSUM_CTX, body);
    if mac != expected.as_slice() {
        return Err(BridgeError::corrupt_store(format!("{STORE_DIR} shard {shard:02x}: BLAKE3 checksum mismatch")));
    }
    let payload = &body[STORE_HEADER_LEN..];
    let tail_len = fmt.oid_len() - 1;
    let stride = tail_len + 32;
    if !payload.len().is_multiple_of(stride) {
        return Err(BridgeError::corrupt_store(format!("{STORE_DIR} shard {shard:02x}: payload length {} not divisible by {stride}", payload.len())));
    }
    let mut prev_tail: Option<&[u8]> = None;
    for chunk in payload.chunks_exact(stride) {
        let tail = &chunk[..tail_len];
        if let Some(prev) = prev_tail
            && tail <= prev
        {
            return Err(BridgeError::corrupt_store(format!("{STORE_DIR} shard {shard:02x}: non-ascending or duplicate OID row")));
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

/// Per-repository verified shard cache for `<repo>/bolt-b3/{00..ff}`.
/// Bound at construction to one `(repo_dir, fmt)` so cross-repo or cross-format aliasing is unwriteable.
pub struct DigestCache {
    dir: PathBuf,
    fmt: ObjectFormat,
    shards: [Option<Option<Vec<u8>>>; 256],
}

impl DigestCache {
    pub fn new(repo: &Repo) -> Self {
        Self::for_dir(repo.dir(), repo.fmt())
    }

    pub(crate) fn for_dir(repo_dir: &Path, fmt: ObjectFormat) -> Self {
        Self { dir: repo_dir.join(STORE_DIR), fmt, shards: std::array::from_fn(|_| None) }
    }

    pub fn lookup(&mut self, oid: GitOid) -> Result<Option<B3Digest>, BridgeError> {
        if oid.format() != self.fmt {
            return Err(BridgeError::corrupt_store(format!("object format mismatch reading {STORE_DIR}")));
        }
        let shard = oid.as_bytes()[0];
        let slot = &mut self.shards[shard as usize];
        if slot.is_none() {
            refuse_symlink(&self.dir)?;
            let p = self.dir.join(format!("{shard:02x}"));
            refuse_symlink(&p)?;
            let loaded = if p.exists() {
                let raw = fs::read(&p).map_err(|e| BridgeError::corrupt_store(format!("read {}: {e}", p.display())))?;
                Some(decode_shard_checked(&raw, self.fmt, shard)?.to_vec())
            } else {
                None
            };
            *slot = Some(loaded);
        }
        Ok(slot.as_ref().and_then(|opt| opt.as_deref()).and_then(|payload| binary_search_payload(payload, oid)))
    }
}

/// Crash-only monotonic union into `<repo>/bolt-b3/{00..ff}`: decodes, conflict-checks,
/// and encodes all dirty shards in memory before writing any shard atomically.
pub fn save_digest_entries(repo: &Repo, entries: &[(GitOid, B3Digest)]) -> Result<(), BridgeError> {
    save_digest_entries_in(repo.dir(), repo.fmt(), entries)
}

fn save_digest_entries_in(repo_dir: &Path, fmt: ObjectFormat, entries: &[(GitOid, B3Digest)]) -> Result<(), BridgeError> {
    if entries.is_empty() {
        return Ok(());
    }
    let dir = repo_dir.join(STORE_DIR);
    refuse_symlink(&dir)?;
    fs::create_dir_all(&dir).map_err(|e| BridgeError::general(format!("create {}: {e}", dir.display())))?;
    let tail_len = fmt.oid_len() - 1;
    let stride = tail_len + 32;

    let mut by_shard: BTreeMap<u8, Vec<(Vec<u8>, B3Digest)>> = BTreeMap::new();
    for &(oid, val) in entries {
        if oid.format() != fmt {
            return Err(BridgeError::corrupt_store(format!("object format mismatch writing {STORE_DIR}")));
        }
        let b = oid.as_bytes();
        by_shard.entry(b[0]).or_default().push((b[1..].to_vec(), val));
    }

    let mut ready_writes: Vec<(PathBuf, Vec<u8>)> = Vec::with_capacity(by_shard.len());
    for (&shard, added) in &by_shard {
        let p = dir.join(format!("{shard:02x}"));
        refuse_symlink(&p)?;
        let mut merged = added.clone();
        if p.exists() {
            let prev = fs::read(&p).map_err(|e| BridgeError::corrupt_store(format!("read {}: {e}", p.display())))?;
            let payload = decode_shard_checked(&prev, fmt, shard)?;
            for chunk in payload.chunks_exact(stride) {
                let mut d = [0u8; 32];
                d.copy_from_slice(&chunk[tail_len..]);
                merged.push((chunk[..tail_len].to_vec(), d));
            }
        }
        merged.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let mut deduped: Vec<(Vec<u8>, B3Digest)> = Vec::with_capacity(merged.len());
        for row in merged {
            if let Some(last) = deduped.last()
                && last.0 == row.0
            {
                if last.1 != row.1 {
                    return Err(BridgeError::verification(format!(
                        "{STORE_DIR} shard {shard:02x}: conflicting BLAKE3 digests for same Git OID ({} vs {})",
                        Digest::new(last.1),
                        Digest::new(row.1)
                    )));
                }
                continue;
            }
            deduped.push(row);
        }
        ready_writes.push((p, encode_shard_file(fmt, shard, &deduped)));
    }

    for (p, encoded) in &ready_writes {
        atomic_write_bytes(p, encoded)?;
    }
    Ok(())
}

pub fn count_digest_entries(repo: &Repo) -> Result<(usize, usize), BridgeError> {
    let dir = repo.dir().join(STORE_DIR);
    refuse_symlink(&dir)?;
    if !dir.exists() {
        return Ok((0, 0));
    }
    let stride = (repo.fmt().oid_len() - 1) + 32;
    let (mut shards, mut rows) = (0usize, 0usize);
    for shard in 0u8..=255 {
        let p = dir.join(format!("{shard:02x}"));
        refuse_symlink(&p)?;
        if !p.exists() {
            continue;
        }
        let raw = fs::read(&p).map_err(|e| BridgeError::corrupt_store(format!("read {}: {e}", p.display())))?;
        let payload = decode_shard_checked(&raw, repo.fmt(), shard)?;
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

fn read_index_tree_shards(reader: &mut BatchReader, fmt: ObjectFormat, idx_commit: GitOid) -> Result<BTreeMap<u8, GitOid>, BridgeError> {
    let (kind, raw) =
        reader.read_object(&idx_commit.to_hex())?.ok_or_else(|| BridgeError::corrupt_store(format!("missing index commit {}", idx_commit.to_hex())))?;
    if kind != "commit" {
        return Err(BridgeError::corrupt_store(format!("refs/bolt/index is {kind}, expected commit")));
    }
    let parsed = parse_commit_raw(&raw, fmt).map_err(|e| BridgeError::corrupt_store(format!("invalid index commit: {e}")))?;
    let (tkind, traw) =
        reader.read_object(&parsed.tree.to_hex())?.ok_or_else(|| BridgeError::corrupt_store(format!("missing index tree {}", parsed.tree.to_hex())))?;
    if tkind != "tree" {
        return Err(BridgeError::corrupt_store(format!("index root {} is {tkind}, expected tree", parsed.tree.to_hex())));
    }
    let mut shards = BTreeMap::new();
    for ent in parse_raw_tree(&traw, fmt).map_err(|e| BridgeError::corrupt_store(format!("invalid index tree: {e}")))? {
        if ent.mode.bits() == 0o100644
            && ent.name.len() == 2
            && ent.name.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && let Ok(s) = std::str::from_utf8(&ent.name)
            && let Ok(sb) = u8::from_str_radix(s, 16)
        {
            shards.insert(sb, ent.oid);
        }
    }
    Ok(shards)
}

/// Return the repository's `refs/bolt/index` OID if it is a valid `git-bolt 6` (`GBIX` v3) index.
/// Returns `Ok(None)` if absent OR if it is a legacy `git-bolt <= 5` (`GBIX` version `< 3`) index
/// so callers cleanly rebuild a `v3` index. Fails closed (`CorruptStore`) on damaged shards.
pub fn current_index(repo: &Repo, reader: &mut BatchReader) -> Result<Option<GitOid>, BridgeError> {
    let Some(idx) = repo.resolve_direct_ref(INDEX_REF)? else {
        return Ok(None);
    };
    let shards = read_index_tree_shards(reader, repo.fmt(), idx)?;
    let Some((&first_sb, &first_oid)) = shards.iter().next() else {
        return Ok(Some(idx));
    };
    let (kind, raw) = reader.read_object(&first_oid.to_hex())?.ok_or_else(|| BridgeError::corrupt_store(format!("missing index shard {first_sb:02x}")))?;
    if kind != "blob" {
        return Err(BridgeError::corrupt_store(format!("index shard {first_sb:02x} is {kind}, expected blob")));
    }
    if raw.starts_with(b"GBIX") && raw.get(4).is_some_and(|&v| v < 3) {
        return Ok(None);
    }
    decode_shard(&raw, repo.fmt(), first_sb).map_err(|e| BridgeError::corrupt_store(format!("index shard {first_sb:02x}: {e}")))?;
    Ok(Some(idx))
}

/// Return the existing valid v3 index OID, or build one from all branches & tags
/// (without mutating `refs/bolt/index` yet).
pub fn index_or_new(repo: &Repo, reader: &mut BatchReader) -> Result<GitOid, BridgeError> {
    match current_index(repo, reader)? {
        Some(idx) => Ok(idx),
        None => {
            let rows = rows_of(repo, &repo.run(ALL_COMMITS, None)?)?;
            build_index_commit(repo, reader, None, &rows, true)
        }
    }
}

/// Return `IndexRow`s for every commit OID listed in `rev_list`, using `<repo>/bolt-b3/`
/// when present and computing & persisting any missing commit digests via `git-bolt`.
pub fn rows_of(repo: &Repo, rev_list: &[u8]) -> Result<Vec<IndexRow>, BridgeError> {
    let mut opened = GitRepo::open(Some(repo.dir()))?;
    let mut verifier = Verifier::new(&mut opened, false);
    let mut cache = DigestCache::new(repo);
    let mut rows = Vec::new();
    let mut computed = Vec::new();
    for line in String::from_utf8_lossy(rev_list).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let oid = GitOid::from_hex(trimmed, repo.fmt())?;
        let digest = match cache.lookup(oid)? {
            Some(d) => d,
            None => {
                let d = verifier.digest(&oid, Scope::Commit, Format::B31).map_err(BoltError::from)?;
                computed.push((oid, d));
                d
            }
        };
        rows.push(IndexRow { digest, oid });
    }
    save_digest_entries(repo, &computed)?;
    Ok(rows)
}

/// Build the shard blobs, root tree, and commit of `refs/bolt/index` (`SPEC.md` §6 of `git-bolt` 6)
/// purely via crash-only loose objects (zero subprocesses, zero temp directories), WITHOUT
/// mutating `refs/bolt/index`. Callers stage the returned OID in their atomic ref transaction.
pub fn build_index_commit(
    repo: &Repo,
    reader: &mut BatchReader,
    existing_idx: Option<GitOid>,
    new_rows: &[IndexRow],
    rebuild: bool,
) -> Result<GitOid, BridgeError> {
    let fmt = repo.fmt();
    let mut shards: BTreeMap<u8, GitOid> = if !rebuild && let Some(idx) = existing_idx { read_index_tree_shards(reader, fmt, idx)? } else { BTreeMap::new() };

    let mut dirty: BTreeMap<u8, Vec<IndexRow>> = BTreeMap::new();
    for &r in new_rows {
        dirty.entry(r.digest[0]).or_default().push(r);
    }

    for (sb, mut rows) in dirty {
        if let Some(&prev_oid) = shards.get(&sb) {
            let (_, raw) = reader.read_object(&prev_oid.to_hex())?.ok_or_else(|| BridgeError::corrupt_store(format!("missing index shard {sb:02x}")))?;
            let mut prev = decode_shard(&raw, fmt, sb).map_err(|e| BridgeError::corrupt_store(e.to_string()))?;
            prev.append(&mut rows);
            rows = prev;
        }
        let encoded = encode_shard(fmt, sb, &rows).map_err(|e| BridgeError::general(e.to_string()))?;
        let blob_oid = repo.write_loose("blob", &encoded)?;
        shards.insert(sb, blob_oid);
    }

    // `"00".."ff"` ASCII byte order is identical to `u8` ascending order in `BTreeMap`.
    let mode_file = TreeMode::parse(b"100644")?;
    let hex_names: Vec<[u8; 2]> = shards.keys().map(|&sb| [hex_nibble(sb >> 4), hex_nibble(sb & 0x0f)]).collect();
    let tree_entries: Vec<(TreeMode, &[u8], GitOid)> = shards.values().zip(&hex_names).map(|(&oid, name)| (mode_file, name.as_slice(), oid)).collect();
    let root_tree = repo.write_loose("tree", &encode_raw_tree(&tree_entries))?;
    let commit_raw = format!(
        "tree {}\nauthor git-bolt <git-bolt@localhost> 0 +0000\ncommitter git-bolt <git-bolt@localhost> 0 +0000{INDEX_COMMIT_MESSAGE}",
        root_tree.to_hex()
    );
    repo.write_loose("commit", commit_raw.as_bytes())
}

const fn hex_nibble(v: u8) -> u8 {
    if v < 10 { b'0' + v } else { b'a' + (v - 10) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_shard_roundtrip_conflict_and_tamper_detection() {
        let base = std::env::temp_dir().join(format!("bolt-b3-shard-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let o1 = GitOid::from_hex(&"ab".repeat(20), ObjectFormat::Sha1).unwrap();
        let o2 = GitOid::from_hex(&format!("ab{}", "cd".repeat(19)), ObjectFormat::Sha1).unwrap();
        let (h1, h2) = ([0x11; 32], [0x22; 32]);
        save_digest_entries_in(&base, ObjectFormat::Sha1, &[(o2, h2), (o1, h1)]).unwrap();
        let mut cache = DigestCache::for_dir(&base, ObjectFormat::Sha1);
        assert_eq!(cache.lookup(o1).unwrap(), Some(h1));
        assert_eq!(cache.lookup(o2).unwrap(), Some(h2));

        let err = save_digest_entries_in(&base, ObjectFormat::Sha1, &[(o1, [0x99; 32])]).unwrap_err();
        assert_eq!(err.kind(), crate::error::ErrorKind::Verification);

        let shard_path = base.join("bolt-b3/ab");
        let orig = fs::read(&shard_path).unwrap();
        let mut tampered = orig.clone();
        tampered[10] ^= 0x01;
        fs::write(&shard_path, &tampered).unwrap();
        assert_eq!(DigestCache::for_dir(&base, ObjectFormat::Sha1).lookup(o1).unwrap_err().kind(), crate::error::ErrorKind::CorruptStore);

        let mut bad_ver = orig;
        bad_ver[4] = 1;
        fs::write(&shard_path, &bad_ver).unwrap();
        assert_eq!(DigestCache::for_dir(&base, ObjectFormat::Sha1).lookup(o1).unwrap_err().kind(), crate::error::ErrorKind::CorruptStore);

        let _ = fs::remove_dir_all(&base);
    }
}
