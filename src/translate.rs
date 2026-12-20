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
use std::collections::HashMap;
use std::path::Path;

pub const MAX_TAG_DEPTH: usize = 16;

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
        let mode_s = std::str::from_utf8(&mode_raw).map_err(|_| BridgeError::general("non-utf8 tree mode"))?;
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
    let mut tree = None;
    let mut parents = Vec::new();
    for (k, v) in &headers {
        if k == "tree" {
            let s = std::str::from_utf8(v).map_err(|_| BridgeError::general("non-UTF-8 commit tree header"))?;
            tree = Some(GitOid::from_hex(s, fmt).map_err(BridgeError::general)?);
        } else if k == "parent" {
            let s = std::str::from_utf8(v).map_err(|_| BridgeError::general("non-UTF-8 commit parent header"))?;
            parents.push(GitOid::from_hex(s, fmt).map_err(BridgeError::general)?);
        }
    }
    Ok(ParsedCommit { tree: tree.ok_or_else(|| BridgeError::general("commit missing tree header"))?, parents, headers, body })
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
    pub tag_name: String,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

pub fn parse_tag_raw(raw: &[u8], fmt: ObjectFormat) -> Result<ParsedTag, BridgeError> {
    let sep = raw.windows(2).position(|w| w == b"\n\n");
    let (hdr_block, body) = match sep {
        Some(pos) => (&raw[..pos], raw[pos..].to_vec()),
        None => (raw, Vec::new()),
    };
    let mut headers: Vec<(String, Vec<u8>)> = Vec::new();
    for line in hdr_block.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let sp = line.iter().position(|&b| b == b' ').ok_or_else(|| BridgeError::general("malformed tag header"))?;
        let k = std::str::from_utf8(&line[..sp]).map_err(|_| BridgeError::general("non-ASCII tag header key"))?.to_owned();
        headers.push((k, line[sp + 1..].to_vec()));
    }
    let (mut target, mut target_type, mut tag_name) = (None, None, None);
    for (k, v) in &headers {
        let s = std::str::from_utf8(v).map_err(|_| BridgeError::general(format!("non-UTF-8 tag {k} header")))?;
        match k.as_str() {
            "object" => target = Some(GitOid::from_hex(s, fmt).map_err(BridgeError::general)?),
            "type" => target_type = Some(s.to_owned()),
            "tag" => tag_name = Some(s.to_owned()),
            _ => {}
        }
    }
    Ok(ParsedTag {
        target: target.ok_or_else(|| BridgeError::general("annotated tag missing object header"))?,
        target_type: target_type.ok_or_else(|| BridgeError::general("annotated tag missing type header"))?,
        tag_name: tag_name.ok_or_else(|| BridgeError::general("annotated tag missing tag header"))?,
        headers,
        body,
    })
}

fn strip_tag_signature(body: &[u8]) -> Vec<u8> {
    const MARKERS: &[&[u8]] =
        &[b"\n-----BEGIN PGP SIGNATURE-----\n", b"\n-----BEGIN SSH SIGNATURE-----\n", b"\n-----BEGIN SIGNED MESSAGE-----\n", b"\n-----BEGIN PKCS7-----\n"];
    let mut cut = body.len();
    for marker in MARKERS {
        if let Some(pos) = body.windows(marker.len()).position(|w| w == *marker) {
            cut = cut.min(pos + 1);
        }
    }
    body[..cut].to_vec()
}

pub fn rewrite_tag_bytes(parsed: &ParsedTag, dst_target: GitOid) -> Vec<u8> {
    let clean_body = strip_tag_signature(&parsed.body);
    let mut out = Vec::with_capacity(clean_body.len() + 256);
    let mut first = true;
    for (k, v) in &parsed.headers {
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

/// Compute canonical `b3_tree` for `tree_oid` (pass `shard_cache = None` for strictly uncached verification).
pub fn compute_tree_b3(
    repo_dir: &Path,
    reader: &mut BatchReader,
    fmt: ObjectFormat,
    ctx: &ContextKeys,
    tree_oid: GitOid,
    blob_b3: &mut HashMap<GitOid, B3Digest>,
    tree_b3: &mut HashMap<GitOid, B3Digest>,
    mut shard_cache: Option<(&mut ShardCache, &mut Vec<(GitOid, B3Digest)>)>,
) -> Result<B3Digest, BridgeError> {
    if let Some(&d) = tree_b3.get(&tree_oid) {
        return Ok(d);
    }
    if let Some((ref mut sc, _)) = shard_cache
        && let Some(d) = sc.lookup(repo_dir, "bolt-obj-b3", tree_oid)?
    {
        tree_b3.insert(tree_oid, d);
        return Ok(d);
    }
    let (kind, raw) = reader.read_object(&tree_oid.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing tree {}", tree_oid.to_hex())))?;
    if kind != "tree" {
        return Err(BridgeError::general(format!("expected tree {}, got {kind}", tree_oid.to_hex())));
    }
    let parsed = parse_raw_tree(&raw, fmt)?;
    let mut entries = Vec::with_capacity(parsed.len());
    for entry in parsed {
        let target = if entry.mode == 0o040000 {
            let sub_cache = shard_cache.as_mut().map(|(sc, nc)| (&mut **sc, &mut **nc));
            CanonicalTreeTargetOid::Tree(compute_tree_b3(repo_dir, reader, fmt, ctx, entry.oid, blob_b3, tree_b3, sub_cache)?)
        } else if entry.mode == 0o160000 {
            return Err(fail_submodule(&entry.name, entry.oid));
        } else {
            let d = if let Some(&cached) = blob_b3.get(&entry.oid) {
                cached
            } else if let Some((ref mut sc, _)) = shard_cache
                && let Some(disk) = sc.lookup(repo_dir, "bolt-obj-b3", entry.oid)?
            {
                blob_b3.insert(entry.oid, disk);
                disk
            } else {
                let (_, braw) = reader.read_object(&entry.oid.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing blob {}", entry.oid.to_hex())))?;
                let bd = ctx.hash_file(&braw);
                blob_b3.insert(entry.oid, bd);
                if let Some((_, ref mut nc)) = shard_cache {
                    nc.push((entry.oid, bd));
                }
                bd
            };
            CanonicalTreeTargetOid::Blob(d)
        };
        entries.push(mk_canon_entry(&entry.mode_raw, entry.name, target)?);
    }
    let canonical = encode_canonical_tree_oid(&entries).map_err(BridgeError::general)?;
    let d = ctx.hash_dir(&canonical);
    tree_b3.insert(tree_oid, d);
    if let Some((_, ref mut nc)) = shard_cache {
        nc.push((tree_oid, d));
    }
    Ok(d)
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
