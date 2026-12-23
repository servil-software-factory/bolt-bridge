//! Deterministic lossless Git object translation across SHA-1 <-> SHA-256 matching
//! Git's `hash-function-transition.txt` / `extensions.compatObjectFormat`:
//! raw trees (preserving historical octal modes), commits (`gpgsig`/`gpgsig-sha256`
//! preserved verbatim, `mergetag` embedded tags converted identically to standalone
//! tags, `encoding` preserved, stamps of git-bolt 6 and 3 to 5 translated), annotated tags
//! (foreign trailing signatures relocated into `gpgsig`/`gpgsig-sha256` and restored
//! on round-trip, nested up to `MAX_TAG_DEPTH`), strict fail-closed submodule rejection,
//! and verification that both forms of a commit have one BLAKE3 digest (`VerifiedCommit`).

use crate::error::BridgeError;
use crate::git::{BatchReader, hash_git_object};
use crate::store::{DigestCache, DigestEntry, ObjKind};
use git_bolt::canonical::{GIT_TAG_SIG_MARKERS, Target, canonical_commit, canonical_tree, canonicalize_mode, hash_commit, hash_directory, hash_file};
use git_bolt::digest::{B3Digest, Digest, Format};
use git_bolt::git::{GitOid, ObjectFormat};
use git_bolt::text::sanitize_for_tty;
use std::collections::{HashMap, HashSet};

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
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        src: GitOid,
        dst: GitOid,
        src_tree_b3: B3Digest,
        dst_tree_b3: B3Digest,
        src_parents: &[B3Digest],
        dst_parents: &[B3Digest],
        src_raw: &[u8],
        dst_raw: &[u8],
    ) -> Result<Self, BridgeError> {
        if src.format() == dst.format() {
            return Err(BridgeError::verification(format!("commit {} and {} have the same object format", src.to_hex(), dst.to_hex())));
        }
        if hash_git_object(src.format(), "commit", src_raw) != src || hash_git_object(dst.format(), "commit", dst_raw) != dst {
            return Err(BridgeError::verification(format!("commit OID/payload mismatch for {} -> {}", src.to_hex(), dst.to_hex())));
        }
        let same = |what: &str, a: B3Digest, b: B3Digest| {
            let differ =
                || BridgeError::verification(format!("{what} of commit {} have different digests: {} != {}", src.to_hex(), Digest::new(a), Digest::new(b)));
            if a == b { Ok(Digest::new(a)) } else { Err(differ()) }
        };
        same("the files", src_tree_b3, dst_tree_b3)?;
        if src_parents != dst_parents {
            return Err(BridgeError::verification(format!("the parents of commit {} have different digests", src.to_hex())));
        }
        let of_src = hash_commit(Format::B31, &canonical_commit(Format::B31, &src_tree_b3, src_parents, src_raw));
        let of_dst = hash_commit(Format::B31, &canonical_commit(Format::B31, &dst_tree_b3, dst_parents, dst_raw));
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

/// Stack-allocated Git tree octal mode preserving exact historical mode bytes (e.g. `100664`, `40000`)
/// coupled tightly to its parsed `u32` bits so the two representations can never desync.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TreeMode {
    raw: [u8; 7],
    len: u8,
    bits: u32,
}

impl TreeMode {
    pub fn parse(raw: &[u8]) -> Result<Self, BridgeError> {
        if raw.is_empty() || raw.len() > 7 || !raw.iter().all(|b| matches!(b, b'0'..=b'7')) {
            return Err(BridgeError::general(format!("bad octal mode {:?}", sanitize_for_tty(&String::from_utf8_lossy(raw)))));
        }
        let s = std::str::from_utf8(raw).expect("octal digits are ASCII");
        let bits = u32::from_str_radix(s, 8).map_err(|_| BridgeError::general(format!("bad octal mode {:?}", sanitize_for_tty(s))))?;
        let mut buf = [0u8; 7];
        buf[..raw.len()].copy_from_slice(raw);
        Ok(Self { raw: buf, len: raw.len() as u8, bits })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.raw[..self.len as usize]
    }

    pub const fn bits(&self) -> u32 {
        self.bits
    }

    pub const fn is_dir(&self) -> bool {
        (self.bits & 0o170000) == 0o040000
    }

    pub const fn is_gitlink(&self) -> bool {
        // Match Git's `canon_mode`: any mode not regular file (10xxxx), symlink (12xxxx), or dir (04xxxx) is a gitlink.
        let ft = self.bits & 0o170000;
        !matches!(ft, 0o040000 | 0o100000 | 0o120000)
    }
}

/// Borrowed raw Git tree entry for zero-allocation scanning.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TreeEntryRef<'a> {
    pub mode: TreeMode,
    pub name: &'a [u8],
    pub oid: GitOid,
}

/// Zero-allocation iterator over raw Git tree bytes.
pub struct TreeIter<'a> {
    raw: &'a [u8],
    fmt: ObjectFormat,
    pos: usize,
}

pub fn iter_raw_tree(raw: &[u8], fmt: ObjectFormat) -> TreeIter<'_> {
    TreeIter { raw, fmt, pos: 0 }
}

impl<'a> Iterator for TreeIter<'a> {
    type Item = Result<TreeEntryRef<'a>, BridgeError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.raw.len() {
            return None;
        }
        let res = (|| {
            let sp = self.raw[self.pos..].iter().position(|&b| b == b' ').ok_or_else(|| BridgeError::general("malformed tree mode"))? + self.pos;
            let mode = TreeMode::parse(&self.raw[self.pos..sp])?;
            let nul = self.raw[sp + 1..].iter().position(|&b| b == 0).ok_or_else(|| BridgeError::general("malformed tree entry name"))? + sp + 1;
            let name = &self.raw[sp + 1..nul];
            if name.is_empty() {
                return Err(BridgeError::general("empty filename in tree entry"));
            }
            let oid_start = nul + 1;
            let oid_end = oid_start + self.fmt.oid_len();
            if oid_end > self.raw.len() {
                return Err(BridgeError::general("truncated tree object OID"));
            }
            let oid = GitOid::from_bytes(&self.raw[oid_start..oid_end], self.fmt).map_err(BridgeError::general)?;
            self.pos = oid_end;
            Ok(TreeEntryRef { mode, name, oid })
        })();
        if res.is_err() {
            self.pos = self.raw.len();
        }
        Some(res)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawTreeEntry {
    pub mode: TreeMode,
    pub name: Vec<u8>,
    pub oid: GitOid,
}

pub fn parse_raw_tree(raw: &[u8], fmt: ObjectFormat) -> Result<Vec<RawTreeEntry>, BridgeError> {
    iter_raw_tree(raw, fmt).map(|r| r.map(|e| RawTreeEntry { mode: e.mode, name: e.name.to_vec(), oid: e.oid })).collect()
}

/// Encode raw Git tree bytes preserving exact entry mode bytes (including historical `100664`).
pub fn encode_raw_tree(entries: &[(TreeMode, &[u8], GitOid)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(entries.len() * 48);
    for &(mode, name, oid) in entries {
        out.extend_from_slice(mode.as_bytes());
        out.push(b' ');
        out.extend_from_slice(name);
        out.push(0);
        out.extend_from_slice(oid.as_bytes());
    }
    out
}

pub fn fail_submodule(name: &[u8], oid: GitOid) -> BridgeError {
    BridgeError::general(format!(
        "unsupported submodule gitlink {:?} -> {} (submodule OIDs are hash-format-specific; cannot bridge with canonical BLAKE3 parity)",
        sanitize_for_tty(&String::from_utf8_lossy(name)),
        oid.to_hex()
    ))
}

fn parse_git_headers(raw: &[u8], kind: &str) -> Result<(Vec<(String, Vec<u8>)>, Vec<u8>), BridgeError> {
    let sep = raw.windows(2).position(|w| w == b"\n\n");
    let (hdr_block, body) = match sep {
        Some(pos) => (&raw[..pos], raw[pos..].to_vec()),
        None if raw.ends_with(b"\n") => (&raw[..raw.len() - 1], b"\n".to_vec()),
        None => (raw, Vec::new()),
    };
    let mut headers: Vec<(String, Vec<u8>)> = Vec::new();
    for line in hdr_block.split(|&b| b == b'\n') {
        if line.is_empty() {
            return Err(BridgeError::general(format!("empty line in {kind} header block")));
        }
        if line.starts_with(b" ") {
            let last = headers.last_mut().ok_or_else(|| BridgeError::general(format!("{kind} header continuation without header")))?;
            last.1.push(b'\n');
            last.1.extend_from_slice(line);
        } else {
            let sp = line.iter().position(|&b| b == b' ').ok_or_else(|| BridgeError::general(format!("malformed {kind} header without space")))?;
            let k = std::str::from_utf8(&line[..sp]).map_err(|_| BridgeError::general(format!("non-ASCII {kind} header key")))?.to_owned();
            headers.push((k, line[sp + 1..].to_vec()));
        }
    }
    Ok((headers, body))
}

/// Unfold a multi-line Git header value (`mergetag`, `gpgsig`, `gpgsig-sha256`):
/// strips the single leading `' '` on continuation lines and appends the stripped final `\n`.
pub fn unfold_git_header(val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(val.len() + 1);
    for (idx, line) in val.split(|&b| b == b'\n').enumerate() {
        if idx > 0 {
            out.push(b'\n');
            out.extend_from_slice(line.strip_prefix(b" ").unwrap_or(line));
        } else {
            out.extend_from_slice(line);
        }
    }
    out.push(b'\n');
    out
}

/// Fold raw multi-line payload bytes into `<key> <line0>\n <line1>...` (no trailing `\n`).
fn fold_git_header(key: &str, bytes: &[u8], out: &mut Vec<u8>) {
    let trimmed = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    out.extend_from_slice(key.as_bytes());
    out.push(b' ');
    for (idx, line) in trimmed.split(|&b| b == b'\n').enumerate() {
        if idx > 0 {
            out.push(b'\n');
            out.push(b' ');
        }
        out.extend_from_slice(line);
    }
}

#[derive(Clone, Debug)]
pub struct ParsedCommit {
    pub tree: GitOid,
    pub parents: Vec<GitOid>,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

pub fn parse_commit_raw(raw: &[u8], fmt: ObjectFormat) -> Result<ParsedCommit, BridgeError> {
    let (headers, body) = parse_git_headers(raw, "commit")?;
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

/// Parse every `mergetag` header on `parsed` and return `(target_oid, target_type)` pairs.
pub fn extract_mergetag_targets(parsed: &ParsedCommit, fmt: ObjectFormat) -> Result<Vec<(GitOid, String)>, BridgeError> {
    let mut targets = Vec::new();
    for (k, v) in &parsed.headers {
        if k == "mergetag" {
            let emb = unfold_git_header(v);
            let tag = parse_tag_raw(&emb, fmt)?;
            targets.push((tag.target, tag.target_type));
        }
    }
    Ok(targets)
}

/// Peel a `mergetag` tag chain (bounded by `MAX_TAG_DEPTH` + cycle guard) to discover any
/// terminal commit dependency so topological commit schedulers translate it first.
pub fn peel_tag_to_commit<F>(mut cur: GitOid, mut load_tag: F) -> Result<Option<GitOid>, BridgeError>
where
    F: FnMut(GitOid) -> Result<ParsedTag, BridgeError>,
{
    let mut seen = HashSet::new();
    for _ in 0..MAX_TAG_DEPTH {
        if !seen.insert(cur) {
            return Err(BridgeError::general(format!("cyclic mergetag tag target {}", cur.to_hex())));
        }
        let tag = load_tag(cur)?;
        match tag.target_type.as_str() {
            "commit" => return Ok(Some(tag.target)),
            "tag" => cur = tag.target,
            _ => return Ok(None),
        }
    }
    Err(BridgeError::general(format!("nested annotated tag depth exceeds {MAX_TAG_DEPTH}")))
}

/// Rewrite a commit across object formats matching Git's `extensions.compatObjectFormat`.
/// Returns `(rewritten_bytes, roundtrip_exact)` where `roundtrip_exact` is `true` iff no
/// legacy/unrecognized `bolt-*` header was dropped and every `mergetag` round-trips byte-exact.
pub fn rewrite_commit_bytes<F>(
    parsed: &ParsedCommit,
    dst_tree: GitOid,
    dst_parents: &[GitOid],
    src_fmt: ObjectFormat,
    dst_fmt: ObjectFormat,
    mut resolve_mergetag_target: F,
) -> Result<(Vec<u8>, bool), BridgeError>
where
    F: FnMut(GitOid, &str) -> Result<GitOid, BridgeError>,
{
    let mut out = Vec::with_capacity(parsed.body.len() + 512);
    let mut p_idx = 0usize;
    let mut first = true;
    let mut roundtrip_exact = true;
    for (k, v) in &parsed.headers {
        if k == "bolt-tree" || k == "bolt-parent" || k == "bolt-gitlink" {
            roundtrip_exact = false;
            continue;
        }
        if k == "bolt-links" {
            if let Some(translated) = translate_bolt_links(v, parsed.tree, &parsed.parents, dst_tree, dst_parents, src_fmt, dst_fmt) {
                if !first {
                    out.push(b'\n');
                }
                first = false;
                out.extend_from_slice(translated.as_bytes());
            } else {
                roundtrip_exact = false;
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
            let emb_raw = unfold_git_header(v);
            let emb_parsed = parse_tag_raw(&emb_raw, src_fmt)?;
            let dst_emb_target = if emb_parsed.target_type == "commit"
                && let Some(pos) = parsed.parents.iter().position(|&p| p == emb_parsed.target)
            {
                *dst_parents.get(pos).ok_or_else(|| BridgeError::general("mergetag parent index out of range"))?
            } else {
                resolve_mergetag_target(emb_parsed.target, &emb_parsed.target_type)?
            };
            let rewritten_tag = rewrite_tag_bytes(&emb_parsed, dst_emb_target, src_fmt, dst_fmt);
            if roundtrip_exact {
                let dst_emb_parsed = parse_tag_raw(&rewritten_tag, dst_fmt)?;
                if !tag_roundtrips(&emb_parsed, &emb_raw, src_fmt, &dst_emb_parsed, dst_fmt) {
                    roundtrip_exact = false;
                }
            }
            fold_git_header("mergetag", &rewritten_tag, &mut out);
        } else {
            out.extend_from_slice(k.as_bytes());
            out.push(b' ');
            out.extend_from_slice(v);
        }
    }
    out.extend_from_slice(&parsed.body);
    Ok((out, roundtrip_exact))
}

/// Check whether two commits' own bytes (headers, `gpgsig*`, `mergetag`, `bolt-links`, message)
/// are exact `compatObjectFormat` twins assuming their trees, parents, and `mergetag` targets match.
/// Returns `(fwd_matches, rev_matches)` where `fwd_matches` means `fmt1 -> fmt2` yields `raw2`
/// and `rev_matches` means `fmt2 -> fmt1` yields `raw1`.
#[allow(clippy::too_many_arguments)]
pub fn commits_own_bytes_match_compat(
    p1: &ParsedCommit,
    raw1: &[u8],
    fmt1: ObjectFormat,
    p2: &ParsedCommit,
    raw2: &[u8],
    fmt2: ObjectFormat,
    mt1: &[(GitOid, String)],
    mt2: &[(GitOid, String)],
) -> Result<(bool, bool), BridgeError> {
    if fmt1 == fmt2 || p1.parents.len() != p2.parents.len() || mt1.len() != mt2.len() {
        return Ok((false, false));
    }
    let mut fwd_mt: HashMap<(GitOid, &str), GitOid> = HashMap::with_capacity(mt1.len());
    let mut rev_mt: HashMap<(GitOid, &str), GitOid> = HashMap::with_capacity(mt2.len());
    for ((o1, t1), (o2, t2)) in mt1.iter().zip(mt2.iter()) {
        if t1 != t2 {
            return Ok((false, false));
        }
        if let Some(&prev) = fwd_mt.get(&(*o1, t1.as_str()))
            && prev != *o2
        {
            return Ok((false, false));
        }
        if let Some(&prev) = rev_mt.get(&(*o2, t2.as_str()))
            && prev != *o1
        {
            return Ok((false, false));
        }
        fwd_mt.insert((*o1, t1.as_str()), *o2);
        rev_mt.insert((*o2, t2.as_str()), *o1);
    }
    let (fwd, _) = rewrite_commit_bytes(p1, p2.tree, &p2.parents, fmt1, fmt2, |target, kind| {
        fwd_mt.get(&(target, kind)).copied().ok_or_else(|| BridgeError::general("missing mergetag mapping"))
    })?;
    let (rev, _) = rewrite_commit_bytes(p2, p1.tree, &p1.parents, fmt2, fmt1, |target, kind| {
        rev_mt.get(&(target, kind)).copied().ok_or_else(|| BridgeError::general("missing mergetag mapping"))
    })?;
    Ok((fwd == raw2, rev == raw1))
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
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

pub fn parse_tag_raw(raw: &[u8], fmt: ObjectFormat) -> Result<ParsedTag, BridgeError> {
    let (headers, body) = parse_git_headers(raw, "tag")?;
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
    Ok(ParsedTag { target, target_type, headers, body })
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

const fn sig_header_for_format(fmt: ObjectFormat) -> &'static str {
    match fmt {
        ObjectFormat::Sha1 => "gpgsig",
        ObjectFormat::Sha256 => "gpgsig-sha256",
    }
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
            restored_dst_sigs.push(unfold_git_header(v));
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
        fold_git_header(src_sig_hdr, sig, &mut out);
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

/// Check whether rewriting `dst_parsed` back from `dst_fmt` to `src_fmt` recovers `raw_src`
/// byte-for-byte. (Only false for edge cases like a signed tag whose message also contains a
/// quoted armor marker, where Git's syntactic `parse_signature` is one-way from the signed side.)
pub fn tag_roundtrips(p_src: &ParsedTag, raw_src: &[u8], src_fmt: ObjectFormat, dst_parsed: &ParsedTag, dst_fmt: ObjectFormat) -> bool {
    rewrite_tag_bytes(dst_parsed, p_src.target, dst_fmt, src_fmt) == raw_src
}

/// Directional pairwise exact Git `compatObjectFormat` tag check: returns `(fwd_matches, rev_matches)`
/// where `fwd_matches` means `fmt1 -> fmt2` yields `raw2` and `rev_matches` means `fmt2 -> fmt1` yields `raw1`.
pub fn tags_match_compat_dir(p1: &ParsedTag, raw1: &[u8], fmt1: ObjectFormat, p2: &ParsedTag, raw2: &[u8], fmt2: ObjectFormat) -> (bool, bool) {
    if fmt1 == fmt2 || p1.target_type != p2.target_type {
        return (false, false);
    }
    (rewrite_tag_bytes(p1, p2.target, fmt1, fmt2) == raw2, rewrite_tag_bytes(p2, p1.target, fmt2, fmt1) == raw1)
}

/// Pairwise exact Git `compatObjectFormat` tag check: verifies that all headers, tagger,
/// message bytes (including text after quoted armor markers), and signatures match in at
/// least one translation direction (`fmt1 -> fmt2` or `fmt2 -> fmt1`), given paired targets.
pub fn tags_match_compat(p1: &ParsedTag, raw1: &[u8], fmt1: ObjectFormat, p2: &ParsedTag, raw2: &[u8], fmt2: ObjectFormat) -> bool {
    let (fwd, rev) = tags_match_compat_dir(p1, raw1, fmt1, p2, raw2, fmt2);
    fwd || rev
}

/// Compute the canonical `git-bolt` 6 directory BLAKE3 digest for `entries` paired with `targets`.
pub fn hash_tree(entries: &[RawTreeEntry], targets: &[Target]) -> Result<B3Digest, BridgeError> {
    let mut canon: Vec<(&[u8], &[u8], Target)> = Vec::with_capacity(entries.len());
    for (entry, &target) in entries.iter().zip(targets) {
        let (mode_s, _) = canonicalize_mode(entry.mode.as_bytes()).map_err(BridgeError::general)?;
        canon.push((mode_s, entry.name.as_slice(), target));
    }
    canonical_tree(&canon).map(|raw| hash_directory(&raw)).map_err(BridgeError::general)
}

/// Iteratively compute canonical `b3_tree` for `root_tree_oid` using a heap work stack,
/// `MAX_TREE_DEPTH` enforcement, object-kind validation, and a cycle guard.
pub fn compute_tree_b3(
    reader: &mut BatchReader,
    fmt: ObjectFormat,
    root_tree_oid: GitOid,
    blob_b3: &mut HashMap<GitOid, B3Digest>,
    tree_b3: &mut HashMap<GitOid, B3Digest>,
    mut disk_cache: Option<(&mut DigestCache, &mut Vec<DigestEntry>)>,
) -> Result<B3Digest, BridgeError> {
    if let Some(&d) = tree_b3.get(&root_tree_oid) {
        return Ok(d);
    }
    if let Some((ref mut dc, _)) = disk_cache
        && let Some(d) = dc.lookup(root_tree_oid, ObjKind::Tree)?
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
        if stack.len() >= MAX_TREE_DEPTH {
            return Err(BridgeError::general(format!("tree nesting depth exceeds {MAX_TREE_DEPTH}")));
        }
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
            if entry.mode.is_gitlink() {
                return Err(fail_submodule(&entry.name, entry.oid));
            } else if entry.mode.is_dir() {
                let resolved = if let Some(&d) = tree_b3.get(&entry.oid) {
                    Some(d)
                } else if let Some((ref mut dc, _)) = disk_cache
                    && let Some(d) = dc.lookup(entry.oid, ObjKind::Tree)?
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
                } else if let Some((ref mut dc, _)) = disk_cache
                    && let Some(disk) = dc.lookup(entry.oid, ObjKind::Blob)?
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
                    if let Some((_, ref mut nc)) = disk_cache {
                        nc.push(DigestEntry { oid: entry.oid, kind: ObjKind::Blob, digest: bd, peer: None });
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
            if let Some((_, ref mut nc)) = disk_cache {
                nc.push(DigestEntry { oid: done.oid, kind: ObjKind::Tree, digest: d, peer: None });
            }
        }
    }

    Ok(tree_b3[&root_tree_oid])
}

/// Iteratively compute the canonical `git-bolt` 6 (`b31`) commit digest through `reader`
/// (honoring `BOLT_BRIDGE_REAL_GIT`, scrubbed `GIT_*`, quarantine isolation, and fail-closed
/// submodule rejection) with O(H) in-memory memoization across calls.
pub fn compute_commit_b3(
    reader: &mut BatchReader,
    fmt: ObjectFormat,
    tip_oid: GitOid,
    blob_b3: &mut HashMap<GitOid, B3Digest>,
    tree_b3: &mut HashMap<GitOid, B3Digest>,
    commit_b3: &mut HashMap<GitOid, B3Digest>,
    mut disk_cache: Option<(&mut DigestCache, &mut Vec<DigestEntry>)>,
) -> Result<B3Digest, BridgeError> {
    if let Some(&d) = commit_b3.get(&tip_oid) {
        return Ok(d);
    }
    if let Some((ref mut dc, _)) = disk_cache
        && let Some(d) = dc.lookup(tip_oid, ObjKind::Commit)?
    {
        commit_b3.insert(tip_oid, d);
        return Ok(d);
    }

    let mut stack: Vec<(GitOid, bool)> = vec![(tip_oid, false)];
    let mut visiting: HashSet<GitOid> = HashSet::new();
    let mut visited: HashSet<GitOid> = HashSet::new();
    let mut order: Vec<GitOid> = Vec::new();
    let mut parsed_parents: HashMap<GitOid, Vec<GitOid>> = HashMap::new();

    while let Some((oid, expanded)) = stack.pop() {
        if commit_b3.contains_key(&oid) || visited.contains(&oid) {
            continue;
        }
        if expanded {
            visiting.remove(&oid);
            visited.insert(oid);
            order.push(oid);
            continue;
        }
        if let Some((ref mut dc, _)) = disk_cache
            && let Some(d) = dc.lookup(oid, ObjKind::Commit)?
        {
            commit_b3.insert(oid, d);
            visited.insert(oid);
            continue;
        }
        if !visiting.insert(oid) {
            return Err(BridgeError::general(format!("cyclic parent commit reference at {}", oid.to_hex())));
        }
        let (kind, raw) = reader.read_object(&oid.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing commit {}", oid.to_hex())))?;
        if kind != "commit" {
            return Err(BridgeError::general(format!("expected commit {}, got {kind}", oid.to_hex())));
        }
        let parsed = parse_commit_raw(&raw, fmt)?;
        let parents = parsed.parents;
        parsed_parents.insert(oid, parents.clone());
        stack.push((oid, true));
        for p in parents.into_iter().rev() {
            if !commit_b3.contains_key(&p) && !visited.contains(&p) {
                stack.push((p, false));
            }
        }
    }

    for oid in order {
        if commit_b3.contains_key(&oid) {
            continue;
        }
        let (kind, raw) = reader.read_object(&oid.to_hex())?.ok_or_else(|| BridgeError::general(format!("missing commit {}", oid.to_hex())))?;
        if kind != "commit" {
            return Err(BridgeError::general(format!("expected commit {}, got {kind}", oid.to_hex())));
        }
        let parsed = parse_commit_raw(&raw, fmt)?;
        let tb3 = compute_tree_b3(reader, fmt, parsed.tree, blob_b3, tree_b3, disk_cache.as_mut().map(|(dc, nc)| (&mut **dc, &mut **nc)))?;
        let parents = parsed_parents.remove(&oid).unwrap_or(parsed.parents);
        let mut p_digests = Vec::with_capacity(parents.len());
        for p in parents {
            let pd = *commit_b3.get(&p).ok_or_else(|| BridgeError::general(format!("missing parent digest for {}", p.to_hex())))?;
            p_digests.push(pd);
        }
        let d = hash_commit(Format::B31, &canonical_commit(Format::B31, &tb3, &p_digests, &raw));
        commit_b3.insert(oid, d);
        if let Some((_, ref mut nc)) = disk_cache {
            nc.push(DigestEntry { oid, kind: ObjKind::Commit, digest: d, peer: None });
        }
    }
    Ok(commit_b3[&tip_oid])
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
        assert!(tags_match_compat(&p1, raw_sha1.as_bytes(), ObjectFormat::Sha1, &p2, &raw_sha256, ObjectFormat::Sha256));

        // Quoted armor followed by text + real signature: exact twin matches, modified post-quote text fails!
        let quoted_alice = format!(
            "object {}\ntype commit\ntag v1\ntagger A <a@b> 1 +0000\n\nrelease\n-----BEGIN PGP SIGNATURE-----\nquoted\n-----END PGP SIGNATURE-----\nby alice\n-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n",
            st.to_hex()
        );
        let qa1 = parse_tag_raw(quoted_alice.as_bytes(), ObjectFormat::Sha1).unwrap();
        let qa256_raw = rewrite_tag_bytes(&qa1, dt, ObjectFormat::Sha1, ObjectFormat::Sha256);
        let qa256 = parse_tag_raw(&qa256_raw, ObjectFormat::Sha256).unwrap();
        assert!(tags_match_compat(&qa1, quoted_alice.as_bytes(), ObjectFormat::Sha1, &qa256, &qa256_raw, ObjectFormat::Sha256));
        assert!(tags_match_compat(&qa256, &qa256_raw, ObjectFormat::Sha256, &qa1, quoted_alice.as_bytes(), ObjectFormat::Sha1));
        assert!(!tag_roundtrips(&qa1, quoted_alice.as_bytes(), ObjectFormat::Sha1, &qa256, ObjectFormat::Sha256));
        let tampered_mallory = format!(
            "object {}\ntype commit\ntag v1\ntagger A <a@b> 1 +0000\n\nrelease\n-----BEGIN PGP SIGNATURE-----\nquoted\n-----END PGP SIGNATURE-----\nby mallory\n",
            dt.to_hex()
        );
        let tm = parse_tag_raw(tampered_mallory.as_bytes(), ObjectFormat::Sha256).unwrap();
        assert!(!tags_match_compat(&qa1, quoted_alice.as_bytes(), ObjectFormat::Sha1, &tm, tampered_mallory.as_bytes(), ObjectFormat::Sha256));
        let tampered_kept_sig = String::from_utf8(qa256_raw.clone()).unwrap().replace("by alice", "by mallory");
        let tks = parse_tag_raw(tampered_kept_sig.as_bytes(), ObjectFormat::Sha256).unwrap();
        assert!(!tags_match_compat(&qa1, quoted_alice.as_bytes(), ObjectFormat::Sha1, &tks, tampered_kept_sig.as_bytes(), ObjectFormat::Sha256));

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
        let (rewritten, rt_ok) = rewrite_commit_bytes(&parsed, dt, &[dp], ObjectFormat::Sha1, ObjectFormat::Sha256, |o, _| {
            Err(BridgeError::general(format!("unexpected target {}", o.to_hex())))
        })
        .unwrap();
        assert!(rt_ok);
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
    fn verified_commit_rejects_same_format_and_parent_mismatch() {
        let raw_s1 = b"tree 1111111111111111111111111111111111111111\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nhi\n";
        let raw_d1 = b"tree aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nhi\n";
        let s1 = hash_git_object(ObjectFormat::Sha1, "commit", raw_s1);
        let d1 = hash_git_object(ObjectFormat::Sha256, "commit", raw_d1);
        assert_eq!(VerifiedCommit::verify(s1, s1, [1; 32], [1; 32], &[], &[], raw_s1, raw_s1).unwrap_err().kind(), crate::error::ErrorKind::Verification);
        assert_eq!(
            VerifiedCommit::verify(s1, d1, [1; 32], [1; 32], &[[2; 32]], &[[3; 32]], raw_s1, raw_d1).unwrap_err().kind(),
            crate::error::ErrorKind::Verification
        );
        // Swapped/wrong OID must also fail closed!
        let wrong_d = GitOid::from_hex(&"ff".repeat(32), ObjectFormat::Sha256).unwrap();
        assert_eq!(VerifiedCommit::verify(s1, wrong_d, [1; 32], [1; 32], &[], &[], raw_s1, raw_d1).unwrap_err().kind(), crate::error::ErrorKind::Verification);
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
