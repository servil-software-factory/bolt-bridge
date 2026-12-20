//! Deterministic lossless Git object translation across SHA-1 <-> SHA-256:
//! raw trees (preserving historical octal modes), commits (`mergetag`/`encoding` preserved,
//! `bolt-links blake3-v3` translated, foreign `gpgsig`/`gpgsig-sha256` stripped), annotated
//! tags (nested up to `MAX_TAG_DEPTH`), strict fail-closed submodule rejection, and
//! non-tautological canonical 256-bit BLAKE3 H3 verification (`VerifiedCommit`).

use crate::error::BridgeError;
use crate::git::BatchReader;
use crate::store::{ShardCache, h3_from_bytes};
use git_bolt::canonical::{
    B3Digest, CanonicalTreeEntryOid, CanonicalTreeTargetOid, ContextKeys, H3Digest, build_canonical_commit_v3, canonicalize_mode, encode_canonical_tree_oid,
    sanitize_for_tty,
};
use git_bolt::git::{GitOid, ObjectFormat};
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub const MAX_TAG_DEPTH: usize = 16;
pub const MAX_TREE_DEPTH: usize = 4096;

/// Unforgeable witness that `src` and `dst` commits have been verified to produce the exact
/// same canonical 256-bit BLAKE3 H3 tree and commit digest across formats.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedCommit {
    src: GitOid,
    dst: GitOid,
    h3: H3Digest,
}

impl VerifiedCommit {
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        ctx: &ContextKeys,
        src: GitOid,
        dst: GitOid,
        src_tree_b3: B3Digest,
        dst_tree_b3: B3Digest,
        parent_h3s: &[H3Digest],
        src_raw: &[u8],
        dst_raw: &[u8],
    ) -> Result<Self, BridgeError> {
        let st = h3_from_bytes(src_tree_b3);
        let dt = h3_from_bytes(dst_tree_b3);
        if st != dt {
            return Err(BridgeError::verification(format!(
                "canonical tree BLAKE3 mismatch on commit {}: b3:{} != b3:{}",
                src.to_hex(),
                st.to_crockford(),
                dt.to_crockford()
            )));
        }
        let h3_s = h3_from_bytes(ctx.hash_commit(&build_canonical_commit_v3(&st, parent_h3s, src_raw)));
        let h3_d = h3_from_bytes(ctx.hash_commit(&build_canonical_commit_v3(&dt, parent_h3s, dst_raw)));
        if h3_s != h3_d {
            return Err(BridgeError::verification(format!(
                "canonical commit BLAKE3 H3 mismatch on {}: b3:{} != b3:{}",
                src.to_hex(),
                h3_s.to_crockford(),
                h3_d.to_crockford()
            )));
        }
        Ok(Self { src, dst, h3: h3_s })
    }

    pub const fn src(&self) -> GitOid {
        self.src
    }

    pub const fn dst(&self) -> GitOid {
        self.dst
    }

    pub const fn h3(&self) -> H3Digest {
        self.h3
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawTreeEntry {
    pub mode_raw: Vec<u8>,
    pub mode: u32,
    pub name: Vec<u8>,
    pub oid: GitOid,
}

pub fn parse_raw_tree(raw: &[u8], fmt: ObjectFormat) -> Result<Vec<RawTreeEntry>, BridgeError> {
    let oid_len = fmt.oid_len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let sp = raw[i..].iter().position(|&b| b == b' ').ok_or_else(|| BridgeError::general("malformed tree mode"))? + i;
        let mode_raw = raw[i..sp].to_vec();
        if mode_raw.is_empty() || !mode_raw.iter().all(|b| matches!(b, b'0'..=b'7')) {
            return Err(BridgeError::general(format!("bad octal mode {:?}", sanitize_for_tty(&String::from_utf8_lossy(&mode_raw)))));
        }
        let mode_s = std::str::from_utf8(&mode_raw).expect("octal digits are ASCII");
        let mode = u32::from_str_radix(mode_s, 8).map_err(|_| BridgeError::general(format!("bad octal mode {:?}", sanitize_for_tty(mode_s))))?;
        let nul = raw[sp + 1..].iter().position(|&b| b == 0).ok_or_else(|| BridgeError::general("malformed tree entry name"))? + sp + 1;
        let name = raw[sp + 1..nul].to_vec();
        let oid_start = nul + 1;
        let oid_end = oid_start + oid_len;
        if oid_end > raw.len() {
            return Err(BridgeError::general("truncated tree object OID"));
        }
        let oid = GitOid::from_bytes(&raw[oid_start..oid_end], fmt).map_err(BridgeError::general)?;
        out.push(RawTreeEntry { mode_raw, mode, name, oid });
        i = oid_end;
    }
    Ok(out)
}

pub fn fail_submodule(name: &[u8], oid: GitOid) -> BridgeError {
    BridgeError::general(format!(
        "unsupported submodule gitlink {:?} -> {} (submodule OIDs are hash-format-specific; cannot bridge with canonical BLAKE3 parity)",
        sanitize_for_tty(&String::from_utf8_lossy(name)),
        oid.to_hex()
    ))
}

#[derive(Clone, Debug)]
pub struct ParsedCommit {
    pub tree: GitOid,
    pub parents: Vec<GitOid>,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

pub fn parse_commit_raw(raw: &[u8], fmt: ObjectFormat) -> Result<ParsedCommit, BridgeError> {
    let sep = raw.windows(2).position(|w| w == b"\n\n");
    let (hdr_block, body) = match sep {
        Some(pos) => (&raw[..pos], raw[pos..].to_vec()),
        None if raw.ends_with(b"\n") => (&raw[..raw.len() - 1], b"\n".to_vec()),
        None => (raw, Vec::new()),
    };
    let mut headers: Vec<(String, Vec<u8>)> = Vec::new();
    for line in hdr_block.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(b" ") {
            let last = headers.last_mut().ok_or_else(|| BridgeError::general("commit header continuation without header"))?;
            last.1.push(b'\n');
            last.1.extend_from_slice(line);
        } else {
            let sp = line.iter().position(|&b| b == b' ').ok_or_else(|| BridgeError::general("malformed commit header without space"))?;
            let k = std::str::from_utf8(&line[..sp]).map_err(|_| BridgeError::general("non-ASCII commit header key"))?.to_owned();
            headers.push((k, line[sp + 1..].to_vec()));
        }
    }
    let (first_k, first_v) = headers.first().ok_or_else(|| BridgeError::general("commit missing tree header"))?;
    if first_k != "tree" {
        return Err(BridgeError::general("commit must begin with tree header"));
    }
    let tree_s = std::str::from_utf8(first_v).map_err(|_| BridgeError::general("non-UTF-8 commit tree header"))?;
    let tree = GitOid::from_hex(tree_s, fmt).map_err(BridgeError::general)?;

    let mut parents = Vec::new();
    let mut in_parents = true;
    for (k, v) in headers.iter().skip(1) {
        if k == "tree" {
            return Err(BridgeError::general("duplicate or out-of-position commit tree header"));
        }
        if k == "parent" {
            if !in_parents {
                return Err(BridgeError::general("out-of-position commit parent header"));
            }
            let s = std::str::from_utf8(v).map_err(|_| BridgeError::general("non-UTF-8 commit parent header"))?;
            parents.push(GitOid::from_hex(s, fmt).map_err(BridgeError::general)?);
        } else {
            in_parents = false;
        }
    }
    Ok(ParsedCommit { tree, parents, headers, body })
}

pub fn rewrite_commit_bytes(
    parsed: &ParsedCommit,
    dst_tree: GitOid,
    dst_parents: &[GitOid],
    src_fmt: ObjectFormat,
    dst_fmt: ObjectFormat,
) -> Result<Vec<u8>, BridgeError> {
    let mut out = Vec::with_capacity(parsed.body.len() + 512);
    let mut p_idx = 0usize;
    let mut first = true;
    for (k, v) in &parsed.headers {
        if k == "gpgsig" || k == "gpgsig-sha256" || k == "bolt-tree" || k == "bolt-parent" || k == "bolt-gitlink" {
            continue;
        }
        if k == "bolt-links" {
            if let Some(translated) = translate_bolt_links(v, parsed.tree, &parsed.parents, dst_tree, dst_parents, src_fmt, dst_fmt) {
                if !first {
                    out.push(b'\n');
                }
                first = false;
                out.extend_from_slice(translated.as_bytes());
            }
            continue;
        }
        if !first {
            out.push(b'\n');
        }
        first = false;
        if k == "tree" {
            out.extend_from_slice(b"tree ");
            out.extend_from_slice(dst_tree.to_hex().as_bytes());
        } else if k == "parent" {
            let dp = dst_parents.get(p_idx).ok_or_else(|| BridgeError::general("parent index out of range"))?;
            p_idx += 1;
            out.extend_from_slice(b"parent ");
            out.extend_from_slice(dp.to_hex().as_bytes());
        } else {
            out.extend_from_slice(k.as_bytes());
            out.push(b' ');
            out.extend_from_slice(v);
        }
    }
    out.extend_from_slice(&parsed.body);
    Ok(out)
}

fn translate_bolt_links(
    raw_val: &[u8],
    src_tree: GitOid,
    src_parents: &[GitOid],
    dst_tree: GitOid,
    dst_parents: &[GitOid],
    src_fmt: ObjectFormat,
    dst_fmt: ObjectFormat,
) -> Option<String> {
    let s = std::str::from_utf8(raw_val).ok()?;
    let toks: Vec<&str> = s.split(' ').collect();
    if toks.len() < 3 || toks[0] != "blake3-v3" || toks[1] != src_fmt.as_str() {
        return None;
    }
    let mut translated = format!("bolt-links blake3-v3 {}", dst_fmt.as_str());
    for tok in &toks[2..] {
        let (kind_oid, dig) = tok.split_once(':')?;
        if kind_oid.len() <= 2 || kind_oid.as_bytes()[1] != b'=' {
            return None;
        }
        let ch = kind_oid.as_bytes()[0];
        let src_oid = GitOid::from_hex(&kind_oid[2..], src_fmt).ok()?;
        let mapped = match ch {
            b't' if src_oid == src_tree => dst_tree,
            b'p' => {
                let pos = src_parents.iter().position(|&p| p == src_oid)?;
                *dst_parents.get(pos)?
            }
            _ => return None,
        };
        translated.push(' ');
        translated.push(ch as char);
        translated.push('=');
        translated.push_str(&mapped.to_hex());
        translated.push(':');
        translated.push_str(dig);
    }
    Some(translated)
}

#[derive(Clone, Debug)]
pub struct ParsedTag {
    pub target: GitOid,
    pub target_type: String,
    pub tag_name: Vec<u8>,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

pub fn parse_tag_raw(raw: &[u8], fmt: ObjectFormat) -> Result<ParsedTag, BridgeError> {
    let sep = raw.windows(2).position(|w| w == b"\n\n");
    let (hdr_block, body) = match sep {
        Some(pos) => (&raw[..pos], raw[pos..].to_vec()),
        None if raw.ends_with(b"\n") => (&raw[..raw.len() - 1], b"\n".to_vec()),
        None => (raw, Vec::new()),
    };
    let mut headers: Vec<(String, Vec<u8>)> = Vec::new();
    for line in hdr_block.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(b" ") {
            let last = headers.last_mut().ok_or_else(|| BridgeError::general("tag header continuation without header"))?;
            last.1.push(b'\n');
            last.1.extend_from_slice(line);
        } else {
            let sp = line.iter().position(|&b| b == b' ').ok_or_else(|| BridgeError::general("malformed tag header"))?;
            let k = std::str::from_utf8(&line[..sp]).map_err(|_| BridgeError::general("non-ASCII tag header key"))?.to_owned();
            headers.push((k, line[sp + 1..].to_vec()));
        }
    }
    if headers.len() < 3 || headers[0].0 != "object" || headers[1].0 != "type" || headers[2].0 != "tag" {
        return Err(BridgeError::general("annotated tag must begin with object, type, and tag headers in order"));
    }
    for (k, _) in headers.iter().skip(3) {
        if matches!(k.as_str(), "object" | "type" | "tag") {
            return Err(BridgeError::general(format!("duplicate or out-of-position tag {k} header")));
        }
    }
    let obj_s = std::str::from_utf8(&headers[0].1).map_err(|_| BridgeError::general("non-ASCII tag object header"))?;
    let target = GitOid::from_hex(obj_s, fmt).map_err(BridgeError::general)?;
    let target_type = std::str::from_utf8(&headers[1].1).map_err(|_| BridgeError::general("non-ASCII tag type header"))?.to_owned();
    let tag_name = headers[2].1.clone();
    Ok(ParsedTag { target, target_type, tag_name, headers, body })
}

fn strip_tag_signature(body: &[u8]) -> Vec<u8> {
    const BLOCKS: &[(&[u8], &[u8])] = &[
        (b"-----BEGIN PGP SIGNATURE-----", b"-----END PGP SIGNATURE-----"),
        (b"-----BEGIN PGP MESSAGE-----", b"-----END PGP MESSAGE-----"),
        (b"-----BEGIN SSH SIGNATURE-----", b"-----END SSH SIGNATURE-----"),
        (b"-----BEGIN SIGNED MESSAGE-----", b"-----END SIGNED MESSAGE-----"),
        (b"-----BEGIN PKCS7-----", b"-----END PKCS7-----"),
    ];
    let mut end = body.len();
    while end > 0 && matches!(body[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    let trimmed = &body[..end];
    for &(begin_marker, end_marker) in BLOCKS {
        if !trimmed.ends_with(end_marker) {
            continue;
        }
        let end_start = trimmed.len() - end_marker.len();
        if end_start > 0 && trimmed[end_start - 1] != b'\n' {
            continue;
        }
        let search_region = &trimmed[..end_start];
        let mut cut: Option<usize> = None;
        let mut line_start = 0usize;
        for line in search_region.split_inclusive(|&b| b == b'\n') {
            let line_no_eol = line.strip_suffix(b"\n").unwrap_or(line);
            let line_no_eol = line_no_eol.strip_suffix(b"\r").unwrap_or(line_no_eol);
            if line_no_eol == begin_marker {
                cut = Some(line_start);
            }
            line_start += line.len();
        }
        if let Some(pos) = cut {
            return body[..pos].to_vec();
        }
    }
    body.to_vec()
}

pub fn rewrite_tag_bytes(parsed: &ParsedTag, dst_target: GitOid) -> Vec<u8> {
    let clean_body = strip_tag_signature(&parsed.body);
    let mut out = Vec::with_capacity(clean_body.len() + 256);
    let mut first = true;
    for (k, v) in &parsed.headers {
        if k == "gpgsig" || k == "gpgsig-sha256" {
            continue;
        }
        if !first {
            out.push(b'\n');
        }
        first = false;
        if k == "object" {
            out.extend_from_slice(b"object ");
            out.extend_from_slice(dst_target.to_hex().as_bytes());
        } else {
            out.extend_from_slice(k.as_bytes());
            out.push(b' ');
            out.extend_from_slice(v);
        }
    }
    out.extend_from_slice(&clean_body);
    out
}

pub fn mk_canon_entry(mode_raw: &[u8], name: Vec<u8>, target: CanonicalTreeTargetOid) -> Result<CanonicalTreeEntryOid, BridgeError> {
    let (mode, mode_val) = canonicalize_mode(mode_raw).map_err(BridgeError::general)?;
    Ok(CanonicalTreeEntryOid { mode, mode_val, name, target })
}

/// Iteratively compute canonical `b3_tree` for `root_tree_oid` using a heap work stack and
/// cycle guard (immune to stack overflow on deeply nested or cyclic trees).
pub fn compute_tree_b3(
    repo_dir: &Path,
    reader: &mut BatchReader,
    fmt: ObjectFormat,
    ctx: &ContextKeys,
    root_tree_oid: GitOid,
    blob_b3: &mut HashMap<GitOid, B3Digest>,
    tree_b3: &mut HashMap<GitOid, B3Digest>,
    mut shard_cache: Option<(&mut ShardCache, &mut Vec<(GitOid, B3Digest)>)>,
) -> Result<B3Digest, BridgeError> {
    if let Some(&d) = tree_b3.get(&root_tree_oid) {
        return Ok(d);
    }
    if let Some((ref mut sc, _)) = shard_cache
        && let Some(d) = sc.lookup(repo_dir, "bolt-obj-b3", root_tree_oid)?
    {
        tree_b3.insert(root_tree_oid, d);
        return Ok(d);
    }

    struct Frame {
        oid: GitOid,
        entries: Vec<RawTreeEntry>,
        next_idx: usize,
        canon: Vec<CanonicalTreeEntryOid>,
    }

    let mut stack: Vec<Frame> = Vec::new();
    let mut visiting: HashSet<GitOid> = HashSet::new();

    let push_tree = |oid: GitOid, reader: &mut BatchReader, stack: &mut Vec<Frame>, visiting: &mut HashSet<GitOid>| -> Result<(), BridgeError> {
        if !visiting.insert(oid) {
            return Err(BridgeError::general(format!("cyclic subtree reference at {}", oid.to_hex())));
        }
        let (kind, raw) = reader.read_object(&oid.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing tree {}", oid.to_hex())))?;
        if kind != "tree" {
            return Err(BridgeError::general(format!("expected tree {}, got {kind}", oid.to_hex())));
        }
        let entries = parse_raw_tree(&raw, fmt)?;
        let cap = entries.len();
        stack.push(Frame { oid, entries, next_idx: 0, canon: Vec::with_capacity(cap) });
        Ok(())
    };

    push_tree(root_tree_oid, reader, &mut stack, &mut visiting)?;

    while let Some(frame) = stack.last_mut() {
        if frame.next_idx < frame.entries.len() {
            let entry = frame.entries[frame.next_idx].clone();
            let file_type = entry.mode & 0o170000;
            if file_type == 0o160000 {
                return Err(fail_submodule(&entry.name, entry.oid));
            } else if file_type == 0o040000 {
                let resolved = if let Some(&d) = tree_b3.get(&entry.oid) {
                    Some(d)
                } else if let Some((ref mut sc, _)) = shard_cache
                    && let Some(d) = sc.lookup(repo_dir, "bolt-obj-b3", entry.oid)?
                {
                    tree_b3.insert(entry.oid, d);
                    Some(d)
                } else {
                    None
                };
                if let Some(d) = resolved {
                    frame.canon.push(mk_canon_entry(&entry.mode_raw, entry.name, CanonicalTreeTargetOid::Tree(d))?);
                    frame.next_idx += 1;
                } else {
                    push_tree(entry.oid, reader, &mut stack, &mut visiting)?;
                }
            } else {
                let d = if let Some(&cached) = blob_b3.get(&entry.oid) {
                    cached
                } else if let Some((ref mut sc, _)) = shard_cache
                    && let Some(disk) = sc.lookup(repo_dir, "bolt-obj-b3", entry.oid)?
                {
                    blob_b3.insert(entry.oid, disk);
                    disk
                } else {
                    let (bkind, braw) =
                        reader.read_object(&entry.oid.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing blob {}", entry.oid.to_hex())))?;
                    if bkind != "blob" {
                        return Err(BridgeError::general(format!("expected blob {}, got {bkind}", entry.oid.to_hex())));
                    }
                    let bd = ctx.hash_file(&braw);
                    blob_b3.insert(entry.oid, bd);
                    if let Some((_, ref mut nc)) = shard_cache {
                        nc.push((entry.oid, bd));
                    }
                    bd
                };
                frame.canon.push(mk_canon_entry(&entry.mode_raw, entry.name, CanonicalTreeTargetOid::Blob(d))?);
                frame.next_idx += 1;
            }
        } else {
            let done = stack.pop().expect("frame present");
            visiting.remove(&done.oid);
            let canonical = encode_canonical_tree_oid(&done.canon).map_err(BridgeError::general)?;
            let d = ctx.hash_dir(&canonical);
            tree_b3.insert(done.oid, d);
            if let Some((_, ref mut nc)) = shard_cache {
                nc.push((done.oid, d));
            }
        }
    }

    Ok(tree_b3[&root_tree_oid])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_tag_signature_preserves_bolt_trailers_and_drops_foreign_sig() {
        let body = b"\nRelease v5.0.0\n\nBolt-Tree: b3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0\nBolt-Commit: b3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb0\n-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n";
        let cleaned = strip_tag_signature(body);
        let text = std::str::from_utf8(&cleaned).unwrap();
        assert!(text.contains("Bolt-Tree: b3:"));
        assert!(text.contains("Bolt-Commit: b3:"));
        assert!(!text.contains("SSH SIGNATURE"));
    }

    #[test]
    fn rewrite_commit_translates_bolt_links_and_strips_gpgsig() {
        let st = GitOid::from_hex(&"11".repeat(20), ObjectFormat::Sha1).unwrap();
        let sp = GitOid::from_hex(&"22".repeat(20), ObjectFormat::Sha1).unwrap();
        let dt = GitOid::from_hex(&"aa".repeat(32), ObjectFormat::Sha256).unwrap();
        let dp = GitOid::from_hex(&"bb".repeat(32), ObjectFormat::Sha256).unwrap();
        let raw = format!(
            "tree {}\nparent {}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n fake\n -----END PGP SIGNATURE-----\nbolt-links blake3-v3 sha1 t={}:{} p={}:{}\n\nhello\n",
            st.to_hex(),
            sp.to_hex(),
            st.to_hex(),
            "33".repeat(32),
            sp.to_hex(),
            "44".repeat(32),
        );
        let parsed = parse_commit_raw(raw.as_bytes(), ObjectFormat::Sha1).unwrap();
        let rewritten = rewrite_commit_bytes(&parsed, dt, &[dp], ObjectFormat::Sha1, ObjectFormat::Sha256).unwrap();
        let s = String::from_utf8(rewritten).unwrap();
        assert!(s.contains(&format!("tree {}", dt.to_hex())));
        assert!(s.contains(&format!("parent {}", dp.to_hex())));
        assert!(s.contains(&format!("bolt-links blake3-v3 sha256 t={}:{} p={}:{}", dt.to_hex(), "33".repeat(32), dp.to_hex(), "44".repeat(32))));
        assert!(!s.contains("gpgsig"));
    }
}
