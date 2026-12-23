//! Hardened Git repository handles (`Repo`, `RepoPair`), pure-Rust loose object writer,
//! atomic multi-ref transactions, bounded-stderr streaming plumbing, and filesystem guards.

use crate::error::BridgeError;
use flate2::{Compression, write::ZlibEncoder};
use git_bolt::git::{GitOid, ObjectFormat};
use git_bolt::text::sanitize_for_tty;
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_STDERR_BYTES: usize = 8192;
const NULL_GIT_CONFIG: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Checked handle to a bare/local Git repository with immutable, verified `ObjectFormat`.
#[derive(Clone, Debug)]
pub struct Repo {
    real_git: PathBuf,
    dir: PathBuf,
    fmt: ObjectFormat,
    quarantined: bool,
}

/// Return the opposite Git hash format (`Sha1 <-> Sha256`).
pub(crate) const fn opposite_format(fmt: ObjectFormat) -> ObjectFormat {
    match fmt {
        ObjectFormat::Sha1 => ObjectFormat::Sha256,
        ObjectFormat::Sha256 => ObjectFormat::Sha1,
    }
}

/// Strip Windows verbatim prefix (`\\?\` or `\\?\UNC\`) emitted by `fs::canonicalize`
/// so Git for Windows accepts both drive and network-share paths in `--git-dir` and hooks.
pub(crate) fn strip_windows_verbatim_prefix(s: &str) -> Cow<'_, str> {
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        Cow::Owned(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        Cow::Borrowed(rest)
    } else {
        Cow::Borrowed(s)
    }
}

/// True if `refname` lies inside a reserved namespace (`refs/bolt/` or `refs/replace/`,
/// compared ASCII case-insensitively and normalizing trailing `.`/space (NTFS) and
/// non-ASCII ignorable codepoints (HFS+) without collapsing distinct ASCII names like `refs/bo-lt/`).
pub fn is_reserved_bridge_ref(refname: &str) -> bool {
    let mut parts = refname.split('/');
    let Some(first) = parts.next() else { return false };
    let Some(second) = parts.next() else { return false };
    let norm = |s: &str| s.chars().filter(|c| c.is_ascii()).collect::<String>().trim_end_matches(['.', ' ']).to_ascii_lowercase();
    norm(first) == "refs" && matches!(norm(second).as_str(), "bolt" | "replace")
}

/// Resolution state of a Git ref name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RefState {
    Absent,
    Direct(GitOid),
    Symbolic(String),
}

/// Sync parent directory metadata on Unix for power-loss durability after atomic renames.
pub(crate) fn sync_dir(dir: &Path) -> Result<(), BridgeError> {
    #[cfg(unix)]
    {
        let f = File::open(dir).map_err(|e| BridgeError::general(format!("open dir {} for sync: {e}", dir.display())))?;
        f.sync_all().map_err(|e| BridgeError::general(format!("sync dir {}: {e}", dir.display())))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

pub fn canonicalize_git_path(path: &Path) -> Result<PathBuf, BridgeError> {
    let p = fs::canonicalize(path).map_err(|e| BridgeError::general(format!("open repo {}: {e}", path.display())))?;
    if let Some(s) = p.to_str() {
        let trimmed = strip_windows_verbatim_prefix(s);
        if trimmed.as_ref() != s {
            return Ok(PathBuf::from(trimmed.into_owned()));
        }
    }
    Ok(p)
}

/// Compute the Git object ID (`sha1` or `sha256`) of a raw object payload.
pub fn hash_git_object(fmt: ObjectFormat, kind: &str, payload: &[u8]) -> GitOid {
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

/// Crash-only pure-Rust Git loose object writer (`objects/xx/yyyy...`).
/// Skips rewriting when the content-addressed file already exists; otherwise writes
/// a zlib-compressed Git loose object via fsynced sibling temp + atomic rename.
pub fn write_loose_object(repo_dir: &Path, fmt: ObjectFormat, kind: &str, payload: &[u8]) -> Result<GitOid, BridgeError> {
    let oid = hash_git_object(fmt, kind, payload);
    let hex = oid.to_hex();
    let objects_dir = repo_dir.join("objects");
    let fanout_dir = objects_dir.join(&hex[..2]);
    let obj_path = fanout_dir.join(&hex[2..]);
    refuse_symlink(&objects_dir)?;
    refuse_symlink(&fanout_dir)?;
    refuse_symlink(&obj_path)?;
    if obj_path.exists() {
        return Ok(oid);
    }
    let hdr = format!("{kind} {}\0", payload.len());
    let enc = {
        let mut enc = ZlibEncoder::new(Vec::with_capacity(hdr.len() + (payload.len() / 2).max(64)), Compression::fast());
        enc.write_all(hdr.as_bytes()).and_then(|()| enc.write_all(payload)).map_err(|e| BridgeError::general(format!("zlib compress {kind}: {e}")))?;
        enc.finish().map_err(|e| BridgeError::general(format!("zlib finish {kind}: {e}")))?
    };
    atomic_write_with_mode(&obj_path, &enc, false, true)?;
    Ok(oid)
}

impl Repo {
    pub fn open(real_git: &Path, path: &Path) -> Result<Self, BridgeError> {
        let dir = canonicalize_git_path(path)?;
        let raw = run_git_raw(real_git, &dir, &["rev-parse", "--show-object-format"], None, false)?;
        let fmt = match String::from_utf8_lossy(&raw).trim() {
            "sha1" => ObjectFormat::Sha1,
            "sha256" => ObjectFormat::Sha256,
            other => return Err(BridgeError::general(format!("unsupported Git object format {:?} in {}", sanitize_for_tty(other), dir.display()))),
        };
        Ok(Self { real_git: real_git.to_path_buf(), dir, fmt, quarantined: false })
    }

    pub fn init_bare(real_git: &Path, path: &Path, fmt: ObjectFormat, default_branch: &str) -> Result<Self, BridgeError> {
        if path.exists() {
            if !path.is_dir() {
                return Err(BridgeError::general(format!("cannot initialize bare repo at non-directory {}", path.display())));
            }
            if fs::read_dir(path).map_err(|e| BridgeError::general(format!("read {}: {e}", path.display())))?.next().is_some() {
                return Err(BridgeError::general(format!(
                    "refusing to initialize bare repository in non-empty directory {} (pass an existing bare repository or a new/empty path)",
                    path.display()
                )));
            }
        }
        fs::create_dir_all(path).map_err(|e| BridgeError::general(format!("create {}: {e}", path.display())))?;
        let abs_path = canonicalize_git_path(path)?;
        let out = build_git_cmd(real_git, None, false)
            .args(["init", "--bare", "-q", "-b", default_branch, &format!("--object-format={}", fmt.as_str()), "--"])
            .arg(&abs_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| BridgeError::general(format!("spawn git init: {e}")))?;
        if !out.status.success() {
            let err = sanitize_for_tty(String::from_utf8_lossy(&out.stderr).trim());
            return Err(BridgeError::general(format!("git init --bare --object-format={} failed for {}: {err}", fmt.as_str(), abs_path.display())));
        }
        Self::open(real_git, &abs_path)
    }

    pub fn with_quarantine(&self) -> Self {
        Self { quarantined: true, ..self.clone() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn real_git(&self) -> &Path {
        &self.real_git
    }

    pub const fn fmt(&self) -> ObjectFormat {
        self.fmt
    }

    pub fn cmd(&self) -> Command {
        build_git_cmd(&self.real_git, Some(&self.dir), self.quarantined)
    }

    pub fn run(&self, args: &[&str], input: Option<&[u8]>) -> Result<Vec<u8>, BridgeError> {
        run_git_raw(&self.real_git, &self.dir, args, input, self.quarantined)
    }

    pub fn run_os(&self, args: &[&OsStr], input: Option<&[u8]>) -> Result<Vec<u8>, BridgeError> {
        run_git_raw_os(&self.real_git, &self.dir, args, input, self.quarantined).map_err(|(msg, _)| BridgeError::general(msg))
    }

    pub fn reader(&self) -> Result<BatchReader, BridgeError> {
        BatchReader::spawn(self)
    }

    pub fn write_loose(&self, kind: &str, payload: &[u8]) -> Result<GitOid, BridgeError> {
        write_loose_object(&self.dir, self.fmt, kind, payload)
    }

    /// Return the full symbolic target of `HEAD` (e.g. `refs/heads/main`), if symbolic.
    pub fn head_symref(&self) -> Option<String> {
        let out = self.run(&["symbolic-ref", "HEAD"], None).ok()?;
        let full = std::str::from_utf8(&out).ok()?.trim_end_matches(['\r', '\n']);
        (!full.is_empty()).then(|| full.to_owned())
    }

    /// Return the branch name under `refs/heads/` pointed to by `HEAD`, unaffected by tag name collisions.
    pub fn head_branch(&self) -> Option<String> {
        let full = self.head_symref()?;
        let branch = full.strip_prefix("refs/heads/")?;
        (!branch.is_empty()).then(|| branch.to_owned())
    }

    /// Read a local repository Git config value (ignoring global/system config), returning `None` if unset.
    pub fn config_get(&self, key: &str) -> Option<String> {
        let out = self.run(&["config", "--get", "--", key], None).ok()?;
        let val = std::str::from_utf8(&out).ok()?.trim().to_owned();
        (!val.is_empty()).then_some(val)
    }

    /// True if `ancestor` is an ancestor of `descendant` (or equal) in this repository.
    pub fn is_ancestor(&self, ancestor: GitOid, descendant: GitOid) -> Result<bool, BridgeError> {
        if ancestor.format() != self.fmt || descendant.format() != self.fmt {
            return Err(BridgeError::general("object format mismatch in merge-base --is-ancestor"));
        }
        let status = self
            .cmd()
            .args(["merge-base", "--is-ancestor", &ancestor.to_hex(), &descendant.to_hex()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| BridgeError::general(format!("spawn git merge-base --is-ancestor: {e}")))?;
        match status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            code => Err(BridgeError::general(format!("git merge-base --is-ancestor exited with {code:?}"))),
        }
    }

    pub fn validate_refname(&self, refname: &str) -> Result<(), BridgeError> {
        if !refname.starts_with("refs/") || refname.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(BridgeError::general(format!("invalid refname {:?}: must be a full ref under refs/", sanitize_for_tty(refname))));
        }
        let status = self
            .cmd()
            .args(["check-ref-format", refname])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| BridgeError::general(format!("spawn git check-ref-format: {e}")))?;
        if !status.success() {
            return Err(BridgeError::general(format!("invalid Git refname {:?}", sanitize_for_tty(refname))));
        }
        Ok(())
    }

    pub fn resolve_ref_state(&self, refname: &str) -> Result<RefState, BridgeError> {
        let out = self.run(&["for-each-ref", "--format=%(symref)\t%(objectname)\t%(refname)", "--", refname], None)?;
        let text = std::str::from_utf8(&out).map_err(|_| BridgeError::general("non-UTF-8 refname in repository"))?;
        for line in text.lines() {
            let mut parts = line.splitn(3, '\t');
            let sym = parts.next().unwrap_or("");
            let oid_s = parts.next().unwrap_or("");
            let name = parts.next().unwrap_or("");
            if name != refname {
                continue;
            }
            if !sym.is_empty() {
                return Ok(RefState::Symbolic(sym.to_owned()));
            }
            if !oid_s.is_empty() {
                return Ok(RefState::Direct(GitOid::from_hex(oid_s.trim(), self.fmt).map_err(BridgeError::general)?));
            }
        }
        // Dangling symbolic refs are omitted by `for-each-ref`; probe explicitly via `symbolic-ref`.
        if let Ok(sym_out) = self.run(&["symbolic-ref", "--", refname], None) {
            let target = String::from_utf8_lossy(&sym_out).trim_end_matches(['\r', '\n']).to_owned();
            if !target.is_empty() {
                return Ok(RefState::Symbolic(target));
            }
        }
        Ok(RefState::Absent)
    }

    pub fn resolve_direct_ref(&self, refname: &str) -> Result<Option<GitOid>, BridgeError> {
        match self.resolve_ref_state(refname)? {
            RefState::Direct(oid) => Ok(Some(oid)),
            RefState::Absent => Ok(None),
            RefState::Symbolic(target) => Err(BridgeError::general(format!(
                "ref {:?} is a symbolic ref (-> {:?}); symbolic refs outside HEAD are unsupported",
                sanitize_for_tty(refname),
                sanitize_for_tty(&target)
            ))),
        }
    }

    pub fn list_refs(&self, prefixes: &[&str]) -> Result<BTreeMap<String, GitOid>, BridgeError> {
        let mut args = vec!["for-each-ref", "--format=%(symref)\t%(objectname)\t%(refname)", "--"];
        args.extend_from_slice(prefixes);
        let out = self.run(&args, None)?;
        let text = std::str::from_utf8(&out).map_err(|_| BridgeError::general("non-UTF-8 refname in repository (unsupported)"))?;
        let mut refs = BTreeMap::new();
        for line in text.lines() {
            let mut parts = line.splitn(3, '\t');
            let sym = parts.next().unwrap_or("");
            let oid_s = parts.next().unwrap_or("");
            let name = parts.next().unwrap_or("");
            if !sym.is_empty() || name.is_empty() || oid_s.is_empty() {
                continue;
            }
            refs.insert(name.to_owned(), GitOid::from_hex(oid_s.trim(), self.fmt).map_err(BridgeError::general)?);
        }
        Ok(refs)
    }

    /// List all non-reserved direct refs in the repository (`refs/*` excluding `refs/bolt/*` and `refs/replace/*`).
    pub fn list_bridged_refs(&self) -> Result<BTreeMap<String, GitOid>, BridgeError> {
        Ok(self.list_refs(&["refs"])?.into_iter().filter(|(k, _)| !is_reserved_bridge_ref(k)).collect())
    }

    pub fn update_refs_atomic(&self, ops: &[RefTxOp]) -> Result<(), BridgeError> {
        if ops.is_empty() {
            return Ok(());
        }
        let zero = "0".repeat(self.fmt.hex_len());
        let mut script = Vec::with_capacity(ops.len() * 160 + 32);
        script.extend_from_slice(b"start\0");
        for op in ops {
            let refname = match op {
                RefTxOp::Update { refname, .. } | RefTxOp::Delete { refname, .. } => refname.as_str(),
            };
            if !refname.starts_with("refs/") || refname.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err(BridgeError::general(format!("invalid refname {:?} in ref transaction", sanitize_for_tty(refname))));
            }
            match op {
                RefTxOp::Update { refname, expected_old, new_oid } => {
                    if new_oid.format() != self.fmt || expected_old.is_some_and(|o| o.format() != self.fmt) {
                        return Err(BridgeError::general(format!("object format mismatch updating ref {:?}", sanitize_for_tty(refname))));
                    }
                    let old_hex = expected_old.map_or_else(|| zero.clone(), |o| o.to_hex());
                    script.extend_from_slice(b"update ");
                    script.extend_from_slice(refname.as_bytes());
                    script.push(0);
                    script.extend_from_slice(new_oid.to_hex().as_bytes());
                    script.push(0);
                    script.extend_from_slice(old_hex.as_bytes());
                    script.push(0);
                }
                RefTxOp::Delete { refname, expected_old } => {
                    if expected_old.format() != self.fmt {
                        return Err(BridgeError::general(format!("object format mismatch deleting ref {:?}", sanitize_for_tty(refname))));
                    }
                    script.extend_from_slice(b"delete ");
                    script.extend_from_slice(refname.as_bytes());
                    script.push(0);
                    script.extend_from_slice(expected_old.to_hex().as_bytes());
                    script.push(0);
                }
            }
        }
        script.extend_from_slice(b"prepare\0commit\0");
        run_git_raw_with_stderr(&self.real_git, &self.dir, &["update-ref", "--stdin", "--no-deref", "-z"], Some(&script), self.quarantined).map_err(
            |(msg, stderr)| {
                if (stderr.contains("is at ") && stderr.contains("but expected"))
                    || stderr.contains("reference is missing but expected")
                    || stderr.contains("unable to resolve reference")
                    || stderr.contains("reference already exists")
                    || stderr.contains("exists; cannot create")
                    || (stderr.contains("cannot lock ref") && stderr.contains("File exists"))
                {
                    BridgeError::conflict(format!("atomic peer ref transaction conflicted: {stderr}"))
                } else {
                    BridgeError::general(msg)
                }
            },
        )?;
        Ok(())
    }
}

/// Verified directed pair of opposite-format repositories (`src.fmt() != dst.fmt()`).
#[derive(Clone, Debug)]
pub struct RepoPair {
    src: Repo,
    dst: Repo,
}

impl RepoPair {
    pub fn open(real_git: &Path, src_path: &Path, dst_path: &Path) -> Result<Self, BridgeError> {
        Self::new(Repo::open(real_git, src_path)?, Repo::open(real_git, dst_path)?)
    }

    pub fn new(src: Repo, dst: Repo) -> Result<Self, BridgeError> {
        if src.fmt() == dst.fmt() {
            return Err(BridgeError::general(format!(
                "source and peer repositories both use {} (expected one sha1 and one sha256 repository)",
                src.fmt().as_str()
            )));
        }
        Ok(Self { src, dst })
    }

    pub fn with_quarantined_src(&self) -> Self {
        Self { src: self.src.with_quarantine(), dst: self.dst.clone() }
    }

    pub fn src(&self) -> &Repo {
        &self.src
    }

    pub fn dst(&self) -> &Repo {
        &self.dst
    }

    pub fn sha1(&self) -> &Repo {
        if self.src.fmt() == ObjectFormat::Sha1 { &self.src } else { &self.dst }
    }

    pub fn sha256(&self) -> &Repo {
        if self.src.fmt() == ObjectFormat::Sha256 { &self.src } else { &self.dst }
    }

    /// Deterministic pair lockfile path (`<sha1_repo>/bolt-bridge.lock`).
    pub fn default_lock_path(&self) -> PathBuf {
        self.sha1().dir().join("bolt-bridge.lock")
    }
}

const QUARANTINE_VARS: &[&str] = &["GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_QUARANTINE_PATH"];

fn build_git_cmd(real_git: &Path, repo: Option<&Path>, keep_quarantine: bool) -> Command {
    let mut cmd = Command::new(real_git);
    for (k, _) in std::env::vars_os() {
        let Some(ks) = k.to_str() else { continue };
        let upper = ks.to_ascii_uppercase();
        if !upper.starts_with("GIT_") {
            continue;
        }
        if keep_quarantine && QUARANTINE_VARS.contains(&upper.as_str()) {
            continue;
        }
        cmd.env_remove(&k);
    }
    if let Some(dir) = repo {
        cmd.arg("--no-replace-objects").arg("--git-dir").arg(dir);
    }
    cmd.env("LC_ALL", "C").env("GIT_TERMINAL_PROMPT", "0").env("GIT_CONFIG_GLOBAL", NULL_GIT_CONFIG).env("GIT_CONFIG_NOSYSTEM", "1");
    cmd
}

fn drain_bounded_stderr(stderr: Option<ChildStderr>) -> String {
    let mut kept = Vec::new();
    if let Some(mut s) = stderr {
        let _ = s.by_ref().take(MAX_STDERR_BYTES as u64).read_to_end(&mut kept);
        let _ = std::io::copy(&mut s, &mut std::io::sink());
    }
    sanitize_for_tty(String::from_utf8_lossy(&kept).trim())
}

fn run_git_raw(real_git: &Path, repo: &Path, args: &[&str], input: Option<&[u8]>, keep_quarantine: bool) -> Result<Vec<u8>, BridgeError> {
    run_git_raw_with_stderr(real_git, repo, args, input, keep_quarantine).map_err(|(msg, _)| BridgeError::general(msg))
}

fn run_git_raw_with_stderr(real_git: &Path, repo: &Path, args: &[&str], input: Option<&[u8]>, keep_quarantine: bool) -> Result<Vec<u8>, (String, String)> {
    let os_args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    run_git_raw_os(real_git, repo, &os_args, input, keep_quarantine)
}

fn run_git_raw_os(real_git: &Path, repo: &Path, args: &[&OsStr], input: Option<&[u8]>, keep_quarantine: bool) -> Result<Vec<u8>, (String, String)> {
    let mut cmd = build_git_cmd(real_git, Some(repo), keep_quarantine);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if input.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().map_err(|e| (format!("spawn git {args:?}: {e}"), String::new()))?;
    let err_h = std::thread::spawn({
        let stderr = child.stderr.take();
        move || drain_bounded_stderr(stderr)
    });
    let write_h = if let Some(inp) = input {
        let mut stdin = child.stdin.take().ok_or_else(|| ("missing git stdin pipe".to_owned(), String::new()))?;
        let data = inp.to_vec();
        Some(std::thread::spawn(move || stdin.write_all(&data)))
    } else {
        None
    };
    let mut stdout = Vec::new();
    if let Some(mut out_pipe) = child.stdout.take() {
        out_pipe.read_to_end(&mut stdout).map_err(|e| (format!("read git {args:?} stdout: {e}"), String::new()))?;
    }
    let status = child.wait().map_err(|e| (format!("wait git {args:?}: {e}"), String::new()))?;
    let err_s = err_h.join().unwrap_or_default();
    if let Some(wh) = write_h {
        let _ = wh.join();
    }
    if !status.success() {
        return Err((format!("git {args:?} failed in {}: {err_s}", repo.display()), err_s));
    }
    Ok(stdout)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RefTxOp {
    Update { refname: String, expected_old: Option<GitOid>, new_oid: GitOid },
    Delete { refname: String, expected_old: GitOid },
}

pub fn refuse_symlink(path: &Path) -> Result<(), BridgeError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(BridgeError::corrupt_store(format!("refusing symlink at {}", path.display()))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(BridgeError::general(format!("stat {}: {e}", path.display()))),
    }
}

pub fn atomic_write_bytes(dest: &Path, bytes: &[u8]) -> Result<(), BridgeError> {
    atomic_write_with_mode(dest, bytes, false, false)
}

/// Atomically write an executable script with `0o755` set on the temp file BEFORE rename
/// (eliminating any non-executable window when replacing hooks on a live repository).
pub fn atomic_write_executable(dest: &Path, bytes: &[u8]) -> Result<(), BridgeError> {
    atomic_write_with_mode(dest, bytes, true, false)
}

fn atomic_write_with_mode(dest: &Path, bytes: &[u8], executable: bool, content_addressed: bool) -> Result<(), BridgeError> {
    refuse_symlink(dest)?;
    let parent = dest.parent().ok_or_else(|| BridgeError::general(format!("missing parent dir for {}", dest.display())))?;
    refuse_symlink(parent)?;
    fs::create_dir_all(parent).map_err(|e| BridgeError::general(format!("create dir {}: {e}", parent.display())))?;
    let fname = dest.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let prefix = if content_addressed { "tmp_obj_" } else { "." };
    let (tmp, mut f) = {
        let mut created = None;
        for _ in 0..64 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp = parent.join(format!("{prefix}{fname}.tmp.{}.{seq}", std::process::id()));
            match OpenOptions::new().create_new(true).write(true).open(&tmp) {
                Ok(file) => {
                    created = Some((tmp, file));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(BridgeError::general(format!("create temp {}: {e}", tmp.display()))),
            }
        }
        created.ok_or_else(|| BridgeError::general(format!("could not allocate unique temp file in {}", parent.display())))?
    };
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(BridgeError::general(format!("write temp {}: {e}", tmp.display())));
    }
    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = f.set_permissions(fs::Permissions::from_mode(0o755)) {
            let _ = fs::remove_file(&tmp);
            return Err(BridgeError::general(format!("chmod +x temp {}: {e}", tmp.display())));
        }
    }
    #[cfg(not(unix))]
    let _ = executable;
    drop(f);
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        if content_addressed && dest.exists() {
            return Ok(());
        }
        return Err(BridgeError::general(format!("rename {} -> {}: {e}", tmp.display(), dest.display())));
    }
    sync_dir(parent)?;
    Ok(())
}

pub fn acquire_lock(path: &Path) -> Result<File, BridgeError> {
    if let Some(p) = path.parent() {
        refuse_symlink(p)?;
        fs::create_dir_all(p).map_err(|e| BridgeError::general(format!("create lock dir {}: {e}", p.display())))?;
    }
    refuse_symlink(path)?;
    let f =
        OpenOptions::new().create(true).read(true).write(true).open(path).map_err(|e| BridgeError::general(format!("open lock {}: {e}", path.display())))?;
    f.lock().map_err(|e| BridgeError::general(format!("lock {}: {e}", path.display())))?;
    Ok(f)
}

pub struct BatchReader {
    child: Child,
    stdin: Option<BufWriter<ChildStdin>>,
    stdout: Option<BufReader<ChildStdout>>,
    err_thread: Option<std::thread::JoinHandle<String>>,
}

impl BatchReader {
    pub fn spawn(repo: &Repo) -> Result<Self, BridgeError> {
        let mut child = repo
            .cmd()
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| BridgeError::general(format!("spawn cat-file --batch: {e}")))?;
        let stdin = Some(BufWriter::new(child.stdin.take().ok_or_else(|| BridgeError::general("missing cat-file stdin"))?));
        let stdout = Some(BufReader::with_capacity(256 * 1024, child.stdout.take().ok_or_else(|| BridgeError::general("missing cat-file stdout"))?));
        let stderr = child.stderr.take();
        let err_thread = Some(std::thread::spawn(move || drain_bounded_stderr(stderr)));
        Ok(Self { child, stdin, stdout, err_thread })
    }

    fn take_err(&mut self) -> String {
        drop(self.stdin.take());
        drop(self.stdout.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.err_thread.take().and_then(|h| h.join().ok()).unwrap_or_default()
    }

    pub fn read_object(&mut self, spec: &str) -> Result<Option<(String, Vec<u8>)>, BridgeError> {
        if spec.contains('\n') || spec.contains('\r') || spec.contains('\0') {
            return Err(BridgeError::general("invalid object spec containing control bytes"));
        }
        let write_res = match self.stdin.as_mut() {
            Some(stdin) => stdin.write_all(spec.as_bytes()).and_then(|()| stdin.write_all(b"\n")).and_then(|()| stdin.flush()),
            None => Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "cat-file stdin closed")),
        };
        if let Err(e) = write_res {
            let err = self.take_err();
            return Err(BridgeError::general(format!("write cat-file spec: {e} ({err})")));
        }
        let mut line = String::new();
        let n = {
            let stdout = self.stdout.as_mut().ok_or_else(|| BridgeError::general("cat-file stdout closed"))?;
            stdout.take(512).read_line(&mut line).map_err(|e| BridgeError::general(format!("read cat-file header: {e}")))?
        };
        if n == 0 {
            let err = self.take_err();
            return Err(BridgeError::general(format!("unexpected EOF from git cat-file --batch: {err}")));
        }
        if !line.ends_with('\n') {
            let _ = self.take_err();
            return Err(BridgeError::general("oversized or truncated cat-file --batch header"));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.ends_with(" missing") {
            return Ok(None);
        }
        let mut parts = trimmed.split(' ');
        let _oid = parts.next().ok_or_else(|| BridgeError::general("malformed cat-file header"))?;
        let kind = parts.next().ok_or_else(|| BridgeError::general("malformed cat-file kind"))?.to_owned();
        let size: usize = match parts.next().and_then(|s| s.parse::<u64>().ok()).and_then(|n| usize::try_from(n).ok()) {
            Some(s) => s,
            None => {
                let _ = self.take_err();
                return Err(BridgeError::general(format!("bad object size in {:?}", sanitize_for_tty(trimmed))));
            }
        };
        let mut buf = Vec::new();
        let mut remaining = size;
        let mut chunk = [0u8; 64 * 1024];
        while remaining > 0 {
            let want = remaining.min(chunk.len());
            if let Err(e) = self.stdout.as_mut().expect("stdout open").read_exact(&mut chunk[..want]) {
                let _ = self.take_err();
                return Err(BridgeError::general(format!("read cat-file payload: {e}")));
            }
            if buf.try_reserve(want).is_err() {
                let _ = self.take_err();
                return Err(BridgeError::general(format!("object payload allocation failed ({size} bytes)")));
            }
            buf.extend_from_slice(&chunk[..want]);
            remaining -= want;
        }
        let mut lf = [0u8; 1];
        if let Err(e) = self.stdout.as_mut().expect("stdout open").read_exact(&mut lf) {
            let _ = self.take_err();
            return Err(BridgeError::general(format!("read cat-file trailing LF: {e}")));
        }
        Ok(Some((kind, buf)))
    }
}

impl Drop for BatchReader {
    fn drop(&mut self) {
        // Close BOTH stdin AND stdout BEFORE waiting so neither Windows grandchildren nor
        // unread stdout pipes on error paths can deadlock `wait()`!
        if let Some(mut stdin) = self.stdin.take() {
            let _ = stdin.flush();
        }
        drop(self.stdout.take());
        let _ = self.child.wait();
        if let Some(h) = self.err_thread.take() {
            let _ = h.join();
        }
    }
}

pub fn current_git_dir(real_git: &Path) -> Result<PathBuf, BridgeError> {
    if let Some(d) = std::env::var_os("GIT_DIR")
        && !d.is_empty()
    {
        let p = PathBuf::from(d);
        return Ok(canonicalize_git_path(&p).unwrap_or(p));
    }
    let out = build_git_cmd(real_git, None, false)
        .args(["rev-parse", "--git-dir"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| BridgeError::general(format!("git rev-parse --git-dir: {e}")))?;
    if !out.status.success() {
        return Err(BridgeError::general(format!("not inside a Git repository: {}", sanitize_for_tty(String::from_utf8_lossy(&out.stderr).trim()))));
    }
    let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    Ok(canonicalize_git_path(&p).unwrap_or(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_verbatim_prefixes_normalize_cleanly() {
        assert_eq!(strip_windows_verbatim_prefix(r"\\?\C:\repos\a.git").as_ref(), r"C:\repos\a.git");
        assert_eq!(strip_windows_verbatim_prefix(r"\\?\UNC\server\share\a.git").as_ref(), r"\\server\share\a.git");
        assert_eq!(strip_windows_verbatim_prefix(r"\\server\share\a.git").as_ref(), r"\\server\share\a.git");
        assert_eq!(strip_windows_verbatim_prefix("/srv/git/a.git").as_ref(), "/srv/git/a.git");
    }

    #[test]
    fn reserved_bridge_refs_reject_aliases_without_blocking_distinct_ascii_namespaces() {
        assert!(is_reserved_bridge_ref("refs/bolt/index"));
        assert!(is_reserved_bridge_ref("refs/BOLT./index"));
        assert!(is_reserved_bridge_ref("refs/bo\u{200c}lt/index"));
        assert!(is_reserved_bridge_ref("refs/replace/deadbeef"));
        assert!(!is_reserved_bridge_ref("refs/bo-lt/topic"));
        assert!(!is_reserved_bridge_ref("refs/re-place/test"));
    }
}
