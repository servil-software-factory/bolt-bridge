//! Deterministic lossless Git object translation across SHA-1 <-> SHA-256 matching
//! Git's `hash-function-transition.txt` / `extensions.compatObjectFormat`:
//! raw trees (preserving historical octal modes), commits (`gpgsig`/`gpgsig-sha256`
//! preserved verbatim, `mergetag` embedded tags converted identically to standalone
//! tags, `encoding` preserved, stamps of git-bolt 6 and 3 to 5 translated), annotated tags
//! (foreign trailing signatures relocated into `gpgsig`/`gpgsig-sha256` and restored
//! on round-trip, nested up to `MAX_TAG_DEPTH`), strict fail-closed submodule rejection,
//! and verification that both forms of a commit have one BLAKE3 digest (`VerifiedCommit`).

use crate::error::BridgeError;
use crate::git::BatchReader;
use crate::store::ShardCache;
use git_bolt::canonical::{GIT_TAG_SIG_MARKERS, Target, canonical_commit, canonical_tree, canonicalize_mode, hash_commit, hash_directory, hash_file};
use git_bolt::digest::{B3Digest, Digest, Format};
use git_bolt::git::{GitOid, ObjectFormat};
use git_bolt::text::sanitize_for_tty;
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub const MAX_TAG_DEPTH: usize = 16;
pub const MAX_TREE_DEPTH: usize = 4096;

/// Unforgeable witness that `src` and `dst` commits have been verified to produce the exact
/// same BLAKE3 digests of its files and of itself (`SPEC.md` of git-bolt 6) across formats.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedCommit {
    src: GitOid,
    dst: GitOid,
    digest: Digest,
}

impl VerifiedCommit {
    pub fn verify(
        src: GitOid,
        dst: GitOid,
        src_tree_b3: B3Digest,
        dst_tree_b3: B3Digest,
        parents: &[B3Digest],
        src_raw: &[u8],
        dst_raw: &[u8],
    ) -> Result<Self, BridgeError> {
        let same = |what: &str, a: B3Digest, b: B3Digest| {
            let differ =
                || BridgeError::verification(format!("{what} of commit {} have different digests: {} != {}", src.to_hex(), Digest::new(a), Digest::new(b)));
            if a == b { Ok(Digest::new(a)) } else { Err(differ()) }
        };
        same("the files", src_tree_b3, dst_tree_b3)?;
        let [of_src, of_dst] = [src_raw, dst_raw].map(|raw| hash_commit(Format::B31, &canonical_commit(Format::B31, &src_tree_b3, parents, raw)));
        Ok(Self { src, dst, digest: same("the two forms", of_src, of_dst)? })
    }

    pub const fn src(&self) -> GitOid {
        self.src
    }

    pub const fn dst(&self) -> GitOid {
        self.dst
    }

    pub const fn digest(&self) -> Digest {
        self.digest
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

/// Unfold a raw `mergetag` commit header value (continuation lines prefixed by a
/// single `' '`) into raw embedded tag object bytes (ending in `\n`).
pub fn unfold_mergetag_value(val: &[u8]) -> Vec<u8> {
    let mut embedded = Vec::with_capacity(val.len() + 1);
    for (idx, line) in val.split(|&b| b == b'\n').enumerate() {
        if idx > 0 {
            embedded.push(b'\n');
            embedded.extend_from_slice(line.strip_prefix(b" ").unwrap_or(line));
        } else {
            embedded.extend_from_slice(line);
        }
    }
    embedded.push(b'\n');
    embedded
}

/// Fold raw embedded tag object bytes back into a `mergetag ` commit header line
/// plus single-space-indented continuation lines (no trailing `\n`).
fn fold_mergetag_bytes(tag_bytes: &[u8], out: &mut Vec<u8>) {
    let trimmed = tag_bytes.strip_suffix(b"\n").unwrap_or(tag_bytes);
    out.extend_from_slice(b"mergetag ");
    for (idx, line) in trimmed.split(|&b| b == b'\n').enumerate() {
        if idx > 0 {
            out.push(b'\n');
            out.push(b' ');
        }
        out.extend_from_slice(line);
    }
}

/// Parse every `mergetag` header on `parsed` and return `(target_oid, target_type)` pairs.
pub fn extract_mergetag_targets(parsed: &ParsedCommit, fmt: ObjectFormat) -> Result<Vec<(GitOid, String)>, BridgeError> {
    let mut targets = Vec::new();
    for (k, v) in &parsed.headers {
        if k == "mergetag" {
            let emb = unfold_mergetag_value(v);
            let tag = parse_tag_raw(&emb, fmt)?;
            targets.push((tag.target, tag.target_type));
        }
    }
    Ok(targets)
}

pub fn rewrite_commit_bytes<F>(
    parsed: &ParsedCommit,
    dst_tree: GitOid,
    dst_parents: &[GitOid],
    src_fmt: ObjectFormat,
    dst_fmt: ObjectFormat,
    mut resolve_mergetag_target: F,
) -> Result<Vec<u8>, BridgeError>
where
    F: FnMut(GitOid, &str) -> Result<GitOid, BridgeError>,
{
    let mut out = Vec::with_capacity(parsed.body.len() + 512);
    let mut p_idx = 0usize;
    let mut first = true;
    for (k, v) in &parsed.headers {
        if k == "bolt-tree" || k == "bolt-parent" || k == "bolt-gitlink" {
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
        } else if k == "mergetag" {
            let emb_raw = unfold_mergetag_value(v);
            let emb_parsed = parse_tag_raw(&emb_raw, src_fmt)?;
            let dst_emb_target = if emb_parsed.target_type == "commit"
                && let Some(pos) = parsed.parents.iter().position(|&p| p == emb_parsed.target)
            {
                *dst_parents.get(pos).ok_or_else(|| BridgeError::general("mergetag parent index out of range"))?
            } else {
                resolve_mergetag_target(emb_parsed.target, &emb_parsed.target_type)?
            };
            let rewritten_tag = rewrite_tag_bytes(&emb_parsed, dst_emb_target, src_fmt, dst_fmt);
            fold_mergetag_bytes(&rewritten_tag, &mut out);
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
    // That of git-bolt 6, and that of versions 3 to 5. The digests are the same with either kind of ID.
    if toks.len() < 3 || !["b31", "blake3-v3"].contains(&toks[0]) || toks[1] != src_fmt.as_str() {
        return None;
    }
    let mut translated = format!("bolt-links {} {}", toks[0], dst_fmt.as_str());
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

/// Split a tag body (bytes after `\n\n`) into `(message, Some(trailing_sig))`
/// using Git's exact `gpg-interface.c` `parse_signature()` rule: find the **last**
/// line start beginning with one of `GIT_TAG_SIG_MARKERS`.
fn split_git_tag_signature(msg_body: &[u8]) -> (&[u8], Option<&[u8]>) {
    let mut last_cut: Option<usize> = None;
    let mut pos = 0usize;
    while pos < msg_body.len() {
        let tail = &msg_body[pos..];
        if GIT_TAG_SIG_MARKERS.iter().any(|m| tail.starts_with(m)) {
            last_cut = Some(pos);
        }
        match tail.iter().position(|&b| b == b'\n') {
            Some(nl) => pos += nl + 1,
            None => break,
        }
    }
    match last_cut {
        Some(cut) => (&msg_body[..cut], Some(&msg_body[cut..])),
        None => (msg_body, None),
    }
}

/// Truncate a tag body (bytes after `\n\n`) at the **first** Git signature armor line
/// for format-independent canonical tag comparison (matching `SPEC-v3` `mergetag` rules).
fn strip_canonical_tag_signature(msg_body: &[u8]) -> &[u8] {
    let mut pos = 0usize;
    while pos < msg_body.len() {
        let tail = &msg_body[pos..];
        if GIT_TAG_SIG_MARKERS.iter().any(|m| tail.starts_with(m)) {
            return &msg_body[..pos];
        }
        match tail.iter().position(|&b| b == b'\n') {
            Some(nl) => pos += nl + 1,
            None => break,
        }
    }
    msg_body
}

const fn sig_header_for_format(fmt: ObjectFormat) -> &'static str {
    match fmt {
        ObjectFormat::Sha1 => "gpgsig",
        ObjectFormat::Sha256 => "gpgsig-sha256",
    }
}

/// Unfold a tag's `gpgsig` / `gpgsig-sha256` header value back into a raw trailing
/// signature block (exact inverse of folding: strips the single leading `' '` on
/// continuation lines and appends the stripped final `\n`, preserving any extra
/// trailing blank lines byte-for-byte).
fn unfold_sig_header_value(val: &[u8]) -> Vec<u8> {
    let mut sig = Vec::with_capacity(val.len() + 1);
    for (idx, line) in val.split(|&b| b == b'\n').enumerate() {
        if idx > 0 {
            sig.push(b'\n');
            sig.extend_from_slice(line.strip_prefix(b" ").unwrap_or(line));
        } else {
            sig.extend_from_slice(line);
        }
    }
    sig.push(b'\n');
    sig
}

/// Rewrite an annotated tag across object formats matching Git's official
/// `hash-function-transition.txt` / `object-file-convert.c` `convert_tag_object`:
/// - rewrites `object <src>` to `object <dst>`,
/// - relocates any trailing `src_fmt` signature into `gpgsig` (for SHA-1) or `gpgsig-sha256` (for SHA-256),
/// - restores any `dst_fmt` signature header back onto the tail of the tag body (exact round-trip).
pub fn rewrite_tag_bytes(parsed: &ParsedTag, dst_target: GitOid, src_fmt: ObjectFormat, dst_fmt: ObjectFormat) -> Vec<u8> {
    let src_sig_hdr = sig_header_for_format(src_fmt);
    let dst_sig_hdr = sig_header_for_format(dst_fmt);

    let (has_sep, clean_msg, trailing_sig) = if let Some(msg_part) = parsed.body.strip_prefix(b"\n\n") {
        let (clean, sig) = split_git_tag_signature(msg_part);
        (true, clean, sig)
    } else {
        (false, parsed.body.as_slice(), None)
    };

    let mut restored_dst_sigs: Vec<Vec<u8>> = Vec::new();
    let mut out = Vec::with_capacity(parsed.body.len() + 512);
    let mut first = true;
    for (k, v) in &parsed.headers {
        if k == dst_sig_hdr {
            restored_dst_sigs.push(unfold_sig_header_value(v));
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
    if let Some(sig) = trailing_sig {
        if !first {
            out.push(b'\n');
        }
        out.extend_from_slice(src_sig_hdr.as_bytes());
        out.push(b' ');
        let trimmed = sig.strip_suffix(b"\n").unwrap_or(sig);
        for (idx, line) in trimmed.split(|&b| b == b'\n').enumerate() {
            if idx > 0 {
                out.push(b'\n');
                out.push(b' ');
            }
            out.extend_from_slice(line);
        }
    }
    if has_sep {
        out.extend_from_slice(b"\n\n");
        out.extend_from_slice(clean_msg);
        for rs in restored_dst_sigs {
            out.extend_from_slice(&rs);
        }
    } else if !restored_dst_sigs.is_empty() {
        out.extend_from_slice(b"\n\n");
        for rs in restored_dst_sigs {
            out.extend_from_slice(&rs);
        }
    } else {
        out.extend_from_slice(clean_msg);
    }
    out
}

/// Format-independent, signature-free canonical tag metadata bytes for parity
/// verification (`tags_canonically_equal` and `canonical_object_digest`):
/// omits `object`, `gpgsig`, `gpgsig-sha256`, and any trailing Git tag signature.
pub fn canonical_tag_metadata_bytes(parsed: &ParsedTag) -> Vec<u8> {
    let mut out = Vec::with_capacity(parsed.body.len() + 256);
    let mut first = true;
    for (k, v) in &parsed.headers {
        if k == "object" || k == "gpgsig" || k == "gpgsig-sha256" {
            continue;
        }
        if !first {
            out.push(b'\n');
        }
        first = false;
        out.extend_from_slice(k.as_bytes());
        out.push(b' ');
        out.extend_from_slice(v);
    }
    if let Some(msg_part) = parsed.body.strip_prefix(b"\n\n") {
        out.extend_from_slice(b"\n\n");
        out.extend_from_slice(strip_canonical_tag_signature(msg_part));
    } else {
        out.extend_from_slice(&parsed.body);
    }
    out
}

/// The digest of a directory with these entries, for each of which `targets` has what is in it.
pub fn hash_tree(entries: &[RawTreeEntry], targets: &[Target]) -> Result<B3Digest, BridgeError> {
    let entry = |(entry, target): (&'_ RawTreeEntry, &Target)| Ok((canonicalize_mode(&entry.mode_raw)?.0.to_vec(), entry.name.clone(), *target));
    let entries: Vec<(Vec<u8>, Vec<u8>, Target)> = entries.iter().zip(targets).map(entry).collect::<Result<_, String>>().map_err(BridgeError::general)?;
    let entries: Vec<_> = entries.iter().map(|(mode, name, target)| (&mode[..], &name[..], *target)).collect();
    canonical_tree(&entries).map(|raw| hash_directory(&raw)).map_err(BridgeError::general)
}

/// Iteratively compute canonical `b3_tree` for `root_tree_oid` using a heap work stack and
/// cycle guard (immune to stack overflow on deeply nested or cyclic trees).
pub fn compute_tree_b3(
    repo_dir: &Path,
    reader: &mut BatchReader,
    fmt: ObjectFormat,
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
        targets: Vec<Target>,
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
        stack.push(Frame { oid, entries, next_idx: 0, targets: Vec::with_capacity(cap) });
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
                    frame.targets.push(Target::Directory(d));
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
                    let bd = hash_file(&braw);
                    blob_b3.insert(entry.oid, bd);
                    if let Some((_, ref mut nc)) = shard_cache {
                        nc.push((entry.oid, bd));
                    }
                    bd
                };
                frame.targets.push(Target::File(d));
                frame.next_idx += 1;
            }
        } else {
            let done = stack.pop().expect("frame present");
            visiting.remove(&done.oid);
            let d = hash_tree(&done.entries, &done.targets)?;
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
    fn rewrite_tag_relocates_signature_to_gpgsig_and_roundtrips_exactly() {
        let st = GitOid::from_hex(&"11".repeat(20), ObjectFormat::Sha1).unwrap();
        let dt = GitOid::from_hex(&"aa".repeat(32), ObjectFormat::Sha256).unwrap();
        let raw_sha1 = format!(
            "object {}\ntype commit\ntag v5.0.0\ntagger A <a@b> 1 +0000\n\nRelease v5.0.0\n\nBolt-Tree: b3:{}\nBolt-Commit: b3:{}\n-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n",
            st.to_hex(),
            "a".repeat(52),
            "b".repeat(52),
        );
        let p1 = parse_tag_raw(raw_sha1.as_bytes(), ObjectFormat::Sha1).unwrap();
        let raw_sha256 = rewrite_tag_bytes(&p1, dt, ObjectFormat::Sha1, ObjectFormat::Sha256);
        let s256 = std::str::from_utf8(&raw_sha256).unwrap();
        assert!(s256.contains(&format!("object {}\n", dt.to_hex())));
        assert!(s256.contains("gpgsig -----BEGIN SSH SIGNATURE-----\n AAAA\n -----END SSH SIGNATURE-----\n\nRelease v5.0.0\n"));
        assert!(s256.contains("Bolt-Tree: b3:"));
        assert!(s256.contains("Bolt-Commit: b3:"));
        // Round-trip SHA-256 -> SHA-1 must recover the exact original SHA-1 tag bytes!
        let p2 = parse_tag_raw(&raw_sha256, ObjectFormat::Sha256).unwrap();
        let rt_sha1 = rewrite_tag_bytes(&p2, st, ObjectFormat::Sha256, ObjectFormat::Sha1);
        assert_eq!(rt_sha1, raw_sha1.as_bytes(), "SHA-1 -> SHA-256 -> SHA-1 tag roundtrip must be byte-exact");
        assert_eq!(canonical_tag_metadata_bytes(&p1), canonical_tag_metadata_bytes(&p2));

        // Extra trailing blank line after signature (`\n\n`) must also round-trip byte-for-byte!
        let raw_extra_blank = format!(
            "object {}\ntype commit\ntag v5.0.1\ntagger A <a@b> 1 +0000\n\nmsg\n-----BEGIN PGP SIGNATURE-----\nAAA\n-----END PGP SIGNATURE-----\n\n",
            st.to_hex(),
        );
        let eb1 = parse_tag_raw(raw_extra_blank.as_bytes(), ObjectFormat::Sha1).unwrap();
        let eb256 = rewrite_tag_bytes(&eb1, dt, ObjectFormat::Sha1, ObjectFormat::Sha256);
        let eb2 = parse_tag_raw(&eb256, ObjectFormat::Sha256).unwrap();
        let eb_rt = rewrite_tag_bytes(&eb2, st, ObjectFormat::Sha256, ObjectFormat::Sha1);
        assert_eq!(eb_rt, raw_extra_blank.as_bytes(), "extra trailing blank line after signature must round-trip byte-for-byte");
    }

    #[test]
    fn rewrite_commit_preserves_gpgsig_translates_bolt_links_and_converts_mergetag() {
        let st = GitOid::from_hex(&"11".repeat(20), ObjectFormat::Sha1).unwrap();
        let sp = GitOid::from_hex(&"22".repeat(20), ObjectFormat::Sha1).unwrap();
        let dt = GitOid::from_hex(&"aa".repeat(32), ObjectFormat::Sha256).unwrap();
        let dp = GitOid::from_hex(&"bb".repeat(32), ObjectFormat::Sha256).unwrap();
        let raw = format!(
            "tree {}\nparent {}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n fake\n -----END PGP SIGNATURE-----\nmergetag object {}\n type commit\n tag v1\n tagger A <a@b> 1 +0000\n \n release\n -----BEGIN SSH SIGNATURE-----\n SIG\n -----END SSH SIGNATURE-----\nbolt-links blake3-v3 sha1 t={}:{} p={}:{}\n\nhello\n",
            st.to_hex(),
            sp.to_hex(),
            sp.to_hex(),
            st.to_hex(),
            "33".repeat(32),
            sp.to_hex(),
            "44".repeat(32),
        );
        let parsed = parse_commit_raw(raw.as_bytes(), ObjectFormat::Sha1).unwrap();
        let rewritten = rewrite_commit_bytes(&parsed, dt, &[dp], ObjectFormat::Sha1, ObjectFormat::Sha256, |o, _| {
            Err(BridgeError::general(format!("unexpected target {}", o.to_hex())))
        })
        .unwrap();
        let s = String::from_utf8(rewritten).unwrap();
        assert!(s.contains(&format!("tree {}", dt.to_hex())));
        assert!(s.contains(&format!("parent {}", dp.to_hex())));
        assert!(s.contains("gpgsig -----BEGIN PGP SIGNATURE-----\n fake\n -----END PGP SIGNATURE-----\n"));
        assert!(s.contains(&format!(
            "mergetag object {}\n type commit\n tag v1\n tagger A <a@b> 1 +0000\n gpgsig -----BEGIN SSH SIGNATURE-----\n  SIG\n  -----END SSH SIGNATURE-----\n \n release\n",
            dp.to_hex()
        )));
        assert!(s.contains(&format!("bolt-links blake3-v3 sha256 t={}:{} p={}:{}", dt.to_hex(), "33".repeat(32), dp.to_hex(), "44".repeat(32))));
    }

    #[test]
    fn stamps_of_both_formats_are_translated() {
        let sha1 = |byte: &str| GitOid::from_hex(&byte.repeat(20), ObjectFormat::Sha1).unwrap();
        let sha256 = |byte: &str| GitOid::from_hex(&byte.repeat(32), ObjectFormat::Sha256).unwrap();
        let translate = |stamp: String| {
            translate_bolt_links(stamp.as_bytes(), sha1("11"), &[sha1("22")], sha256("aa"), &[sha256("bb")], ObjectFormat::Sha1, ObjectFormat::Sha256)
        };
        let (tree, parent) = ("11".repeat(20), "22".repeat(20));
        for name in ["b31", "blake3-v3"] {
            let expected = format!("bolt-links {name} sha256 t={}:X p={}:Y", "aa".repeat(32), "bb".repeat(32));
            assert_eq!(translate(format!("{name} sha1 t={tree}:X p={parent}:Y")), Some(expected));
        }
        // What nobody knows how to translate is left out: another format, one for the other kind of ID, and one that a rebase left behind.
        for stamp in [
            format!("b32 sha1 t={tree}:X p={parent}:Y"),
            format!("b31 sha256 t={}:X", "aa".repeat(32)),
            format!("b31 sha1 t={tree}:X p={}:Y", "33".repeat(20)),
            format!("b31 sha1 t={}:X p={parent}:Y", "33".repeat(20)),
        ] {
            assert_eq!(translate(stamp.clone()), None, "{stamp}");
        }
    }
}
