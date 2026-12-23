//! Security & correctness regression tests closing every verified finding from the
//! Wayback-preregistered v0.3.0 3-family audit (`audits/v0.3.0/`).

use git_bolt::git::resolve_real_git;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const NULL_CFG: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };
static SEQ: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);
impl TestDir {
    fn create(label: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("bolt-bridge-audit-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join("home")).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scrub(cmd: &mut Command, home: &Path) {
    for k in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_QUARANTINE_PATH",
        "GIT_CONFIG",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_PREFIX",
    ] {
        cmd.env_remove(k);
    }
    cmd.env("HOME", home)
        .env("GIT_CONFIG_GLOBAL", NULL_CFG)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", "Audit Tester")
        .env("GIT_AUTHOR_EMAIL", "audit@example.invalid")
        .env("GIT_COMMITTER_NAME", "Audit Tester")
        .env("GIT_COMMITTER_EMAIL", "audit@example.invalid");
}

fn git_raw_in(dir: &Path, home: &Path, args: &[&str], input: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(resolve_real_git().unwrap());
    cmd.current_dir(dir).args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if input.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    scrub(&mut cmd, home);
    let mut child = cmd.spawn().unwrap();
    if let Some(inp) = input {
        child.stdin.take().unwrap().write_all(inp).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn git(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = git_raw_in(dir, home, args, None);
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn git_in(dir: &Path, home: &Path, args: &[&str], input: &[u8]) -> String {
    let out = git_raw_in(dir, home, args, Some(input));
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn bridge(home: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bolt-bridge"));
    cmd.args(args).stdin(Stdio::null());
    scrub(&mut cmd, home);
    cmd.output().unwrap()
}

fn bridge_ok(home: &Path, args: &[&str]) -> String {
    let out = bridge(home, args);
    assert!(out.status.success(), "bolt-bridge {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn rejects_client_push_to_refs_bolt_index_and_refs_replace() {
    let td = TestDir::create("reserved-refs");
    let home = td.path().join("home");
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");
    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    fs::write(seed.join("a.txt"), "hello\n").unwrap();
    git(&seed, &home, &["add", "a.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "c1"]);

    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main"]);
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    bridge_ok(&home, &["migrate", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--all"]);

    let c1 = td.path().join("c1");
    git(td.path(), &home, &["clone", "-q", srv1.to_str().unwrap(), c1.to_str().unwrap()]);
    for forbidden in ["HEAD:refs/bolt/index", "HEAD:refs/BOLT/index", "HEAD:refs/replace/deadbeef"] {
        let out = git_raw_in(&c1, &home, &["push", "--force", "origin", forbidden], None);
        assert!(!out.status.success(), "push to {forbidden} must be rejected");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("reserved namespace"), "unexpected stderr for {forbidden}: {err}");
    }
}

#[test]
fn rejects_poisoned_refs_bolt_index_via_bolt_rev_cross_check() {
    let td = TestDir::create("poisoned-index");
    let home = td.path().join("home");
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");
    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    fs::write(seed.join("a.txt"), "c1\n").unwrap();
    git(&seed, &home, &["add", "a.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "c1"]);
    fs::write(seed.join("a.txt"), "c2\n").unwrap();
    git(&seed, &home, &["add", "a.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "c2"]);

    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main"]);
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    bridge_ok(&home, &["migrate", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--all"]);

    // Poison srv2's `refs/bolt/index` so c1's digest points to c2's SHA-256 OID!
    let c1_s1 = git(&srv1, &home, &["rev-parse", "refs/heads/main~1"]).trim().to_owned();
    let c2_s2 = git(&srv2, &home, &["rev-parse", "refs/heads/main"]).trim().to_owned();
    let mut r1 = git_bolt::git::GitRepo::open(Some(&srv1)).unwrap();
    let c1 = r1.rev_parse(&c1_s1).unwrap();
    let digest = git_bolt::chain::Verifier::new(&mut r1, false).digest(&c1, git_bolt::digest::Scope::Commit, git_bolt::digest::Format::B31).unwrap();
    let wrong_oid = git_bolt::git::GitOid::from_hex(&c2_s2, git_bolt::git::ObjectFormat::Sha256).unwrap();
    let bad_row = git_bolt::index::IndexRow { digest, oid: wrong_oid };
    let shard = digest[0];
    let bad_blob = git_bolt::index::encode_shard(git_bolt::git::ObjectFormat::Sha256, shard, &[bad_row]).unwrap();
    let bad_blob_oid = git_in(&srv2, &home, &["hash-object", "-w", "--stdin"], &bad_blob).trim().to_owned();
    let bad_tree = git_in(&srv2, &home, &["mktree"], format!("100644 blob {bad_blob_oid}\t{shard:02x}\n").as_bytes()).trim().to_owned();
    let bad_idx_commit = git_in(
        &srv2,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {bad_tree}\nauthor git-bolt <git-bolt@localhost> 0 +0000\ncommitter git-bolt <git-bolt@localhost> 0 +0000\n\ngit-bolt index v3 (b31)\n")
            .as_bytes(),
    )
    .trim()
    .to_owned();
    git(&srv2, &home, &["update-ref", "refs/bolt/index", &bad_idx_commit]);

    // Pushing a new branch at c1 on srv1 must FAIL CLOSED (exit 2) instead of silently assigning c2 on srv2!
    let c1_clone = td.path().join("c1");
    git(td.path(), &home, &["clone", "-q", srv1.to_str().unwrap(), c1_clone.to_str().unwrap()]);
    let push = git_raw_in(&c1_clone, &home, &["push", "origin", &format!("{c1_s1}:refs/heads/poison-test")], None);
    assert!(!push.status.success(), "push relying on poisoned refs/bolt/index must fail closed");
    assert!(
        String::from_utf8_lossy(&push.stderr).contains("refs/bolt/index says that"),
        "expected mismatch diagnostic, got: {}",
        String::from_utf8_lossy(&push.stderr)
    );
}

#[test]
fn rejects_forged_client_old_oid_and_some_none_cas_bypass() {
    let td = TestDir::create("cas-hardening");
    let home = td.path().join("home");
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");
    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    fs::write(seed.join("a.txt"), "v1\n").unwrap();
    git(&seed, &home, &["add", "a.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "c1"]);
    git(&seed, &home, &["tag", "-a", "v1", "HEAD", "-m", "tag 1"]);

    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main", "--tags"]);
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    bridge_ok(&home, &["migrate", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--all"]);

    // 1. Delete refs/tags/v1 ONLY on srv2 -> invoking pre-receive with Some(tag1) -> Some(tag1) MUST fail with exit 4 (CAS)!
    let tag1 = git(&srv1, &home, &["rev-parse", "refs/tags/v1"]).trim().to_owned();
    git(&srv2, &home, &["update-ref", "-d", "refs/tags/v1"]);
    let real_git = resolve_real_git().unwrap();
    let err = bolt_bridge::pre_receive(&real_git, &srv1, &srv2, None, &format!("{tag1} {tag1} refs/tags/v1\n")).unwrap_err();
    assert_eq!(err.kind(), bolt_bridge::ErrorKind::Conflict, "Some(old) vs None(peer) must be Conflict, got: {err}");

    // 2. Forged client old_oid on pre-receive stdin (zero OID when ref actually exists on src) MUST fail with exit 4!
    let main_oid = git(&srv1, &home, &["rev-parse", "refs/heads/main"]).trim().to_owned();
    let zero = "0".repeat(40);
    let err2 = bolt_bridge::pre_receive(&real_git, &srv1, &srv2, None, &format!("{zero} {main_oid} refs/heads/main\n")).unwrap_err();
    assert_eq!(err2.kind(), bolt_bridge::ErrorKind::Conflict, "forged old_oid must be Conflict, got: {err2}");
}

#[test]
fn rejects_duplicate_or_out_of_position_tag_and_commit_headers() {
    let td = TestDir::create("dup-headers");
    let home = td.path().join("home");
    let src = td.path().join("src.git");
    let dst = td.path().join("dst.git");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();
    git(&src, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&dst, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha256"]);

    let blob = git_in(&src, &home, &["hash-object", "-w", "--stdin"], b"hi\n").trim().to_owned();
    let tree = git_in(&src, &home, &["mktree"], format!("100644 blob {blob}\thi.txt\n").as_bytes()).trim().to_owned();
    let c1 = git_in(
        &src,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {tree}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nc1\n").as_bytes(),
    )
    .trim()
    .to_owned();
    let c2 = git_in(
        &src,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {tree}\nparent {c1}\nauthor A <a@b> 2 +0000\ncommitter A <a@b> 2 +0000\n\nc2\n").as_bytes(),
    )
    .trim()
    .to_owned();
    // Craft a tag with TWO `object` headers (Git resolves first = c1, naive last-wins resolved c2!).
    let crafted_tag = git_in(
        &src,
        &home,
        &["hash-object", "-t", "tag", "--literally", "-w", "--stdin"],
        format!("object {c1}\ntype commit\ntag v1\ntagger A <a@b> 2 +0000\nobject {c2}\n\nforged\n").as_bytes(),
    )
    .trim()
    .to_owned();
    git(&src, &home, &["update-ref", "refs/heads/main", &c2]);
    git(&src, &home, &["update-ref", "refs/tags/v1", &crafted_tag]);

    let out = bridge(&home, &["migrate", src.to_str().unwrap(), dst.to_str().unwrap(), "--all"]);
    assert!(!out.status.success(), "tag with duplicate object header must fail closed");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("duplicate or out-of-position tag object header"),
        "unexpected error: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn preserves_mid_message_markers_non_utf8_tagger_and_header_only_tag_newline() {
    let td = TestDir::create("tag-fidelity");
    let home = td.path().join("home");
    let src = td.path().join("src.git");
    let dst = td.path().join("dst.git");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();
    git(&src, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&dst, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha256"]);

    let blob = git_in(&src, &home, &["hash-object", "-w", "--stdin"], b"ok\n").trim().to_owned();
    let tree = git_in(&src, &home, &["mktree"], format!("100644 blob {blob}\tok.txt\n").as_bytes()).trim().to_owned();
    let c1 = git_in(
        &src,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {tree}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nc1\n").as_bytes(),
    )
    .trim()
    .to_owned();
    git(&src, &home, &["update-ref", "refs/heads/main", &c1]);

    // 1. Tag quoting `-----BEGIN PGP SIGNATURE-----` in the MIDDLE of documentation prose (NO trailing sig!).
    let prose_tag = git_in(
        &src,
        &home,
        &["hash-object", "-t", "tag", "-w", "--stdin"],
        format!("object {c1}\ntype commit\ntag prose\ntagger A <a@b> 1 +0000\n\nExample:\n-----BEGIN PGP SIGNATURE-----\nMore release notes after example!\n")
            .as_bytes(),
    )
    .trim()
    .to_owned();
    git(&src, &home, &["update-ref", "refs/tags/prose", &prose_tag]);

    // 2. Tag with ISO-8859-1 non-UTF-8 tagger name + trailing CRLF PGP MESSAGE signature.
    let mut latin1_tag = Vec::new();
    latin1_tag.extend_from_slice(format!("object {c1}\ntype commit\ntag latin1\ntagger Ren").as_bytes());
    latin1_tag.push(0xe9); // ISO-8859-1 'é'
    latin1_tag.extend_from_slice(b" <r@b> 1 +0000\n\nBody\n-----BEGIN PGP MESSAGE-----\r\nFAKE\r\n-----END PGP MESSAGE-----\r\n");
    let latin1_oid = git_in(&src, &home, &["hash-object", "-t", "tag", "-w", "--stdin"], &latin1_tag).trim().to_owned();
    git(&src, &home, &["update-ref", "refs/tags/latin1", &latin1_oid]);

    // 3. Header-only historical tag with NO `\n\n` body separator (only trailing `\n`).
    let hdr_only = git_in(
        &src,
        &home,
        &["hash-object", "-t", "tag", "--literally", "-w", "--stdin"],
        format!("object {c1}\ntype commit\ntag hdr-only\ntagger A <a@b> 1 +0000\n").as_bytes(),
    )
    .trim()
    .to_owned();
    git(&src, &home, &["update-ref", "refs/tags/hdr-only", &hdr_only]);

    bridge_ok(&home, &["migrate", src.to_str().unwrap(), dst.to_str().unwrap(), "--all"]);
    bridge_ok(&home, &["verify", src.to_str().unwrap(), dst.to_str().unwrap()]);

    let dst_prose = git(&dst, &home, &["cat-file", "tag", "refs/tags/prose"]);
    assert!(dst_prose.contains("More release notes after example!"), "mid-message prose was wrongly truncated: {dst_prose}");
    let dst_latin1 = git_raw_in(&dst, &home, &["cat-file", "tag", "refs/tags/latin1"], None).stdout;
    assert!(dst_latin1.windows(2).any(|w| w == [b'n', 0xe9]), "ISO-8859-1 tagger byte must be preserved");
    let latin1_s = String::from_utf8_lossy(&dst_latin1);
    assert!(
        latin1_s.contains("gpgsig -----BEGIN PGP MESSAGE-----\r\n FAKE\r\n -----END PGP MESSAGE-----\r\n\nBody\n"),
        "trailing CRLF PGP MESSAGE must relocate into gpgsig header (Git compatObjectFormat): {latin1_s:?}"
    );
    assert!(
        !latin1_s.split("\n\n").nth(1).unwrap_or("").contains("PGP MESSAGE"),
        "SHA-256 tag body must not retain raw SHA-1 trailing signature: {latin1_s:?}"
    );
    let dst_hdr = git_raw_in(&dst, &home, &["cat-file", "tag", "refs/tags/hdr-only"], None).stdout;
    assert!(dst_hdr.ends_with(b"\n"), "header-only tag must keep trailing newline");
}

#[test]
fn sync_updates_and_prunes_annotated_tags_and_handles_explicit_notes_refs_idempotently() {
    let td = TestDir::create("sync-edge-cases");
    let home = td.path().join("home");
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");
    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    fs::write(seed.join("a.txt"), "v1\n").unwrap();
    git(&seed, &home, &["add", "a.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "c1"]);
    git(&seed, &home, &["tag", "-a", "rel-1", "HEAD", "-m", "v1"]);

    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main", "--tags"]);
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    bridge_ok(&home, &["migrate", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--all"]);

    // 1. Force-update annotated tag on srv1 and sync --all -> updates cleanly!
    let tip1 = git(&srv1, &home, &["rev-parse", "refs/heads/main"]).trim().to_owned();
    git(&srv1, &home, &["tag", "-f", "-a", "rel-1", &tip1, "-m", "v1 revised"]);
    bridge_ok(&home, &["sync", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--all"]);
    assert!(git(&srv2, &home, &["cat-file", "tag", "refs/tags/rel-1"]).contains("v1 revised"));
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // 2. Delete annotated tag on srv1 and sync --all --prune -> deleted on srv2!
    git(&srv1, &home, &["update-ref", "-d", "refs/tags/rel-1"]);
    bridge_ok(&home, &["sync", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--all", "--prune"]);
    assert!(!git_raw_in(&srv2, &home, &["show-ref", "--verify", "--quiet", "refs/tags/rel-1"], None).status.success());
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // 3. Explicit --ref refs/notes/commits syncs idempotently on second invocation!
    git(&srv1, &home, &["update-ref", "refs/notes/commits", &tip1]);
    bridge_ok(&home, &["sync", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--ref", "refs/notes/commits"]);
    let second = bridge_ok(&home, &["sync", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--ref", "refs/notes/commits"]);
    assert!(second.contains("synced 0 updated, 0 deleted"), "second notes sync must be a no-op: {second}");

    // 4. --prune without --all MUST fail with exit 1!
    let bad_prune = bridge(&home, &["sync", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--ref", "refs/heads/main", "--prune"]);
    assert_eq!(bad_prune.status.code(), Some(1));
}

#[test]
fn windows_unc_and_drive_verbatim_prefixes_normalize_cleanly() {
    assert_eq!(bolt_bridge::strip_windows_verbatim_prefix(r"\\?\C:\repos\a.git").as_ref(), r"C:\repos\a.git");
    assert_eq!(bolt_bridge::strip_windows_verbatim_prefix(r"\\?\UNC\server\share\a.git").as_ref(), r"\\server\share\a.git");
    assert_eq!(bolt_bridge::strip_windows_verbatim_prefix(r"\\server\share\a.git").as_ref(), r"\\server\share\a.git");
    assert_eq!(bolt_bridge::strip_windows_verbatim_prefix("/srv/git/a.git").as_ref(), "/srv/git/a.git");
}

#[test]
fn rejects_nested_tags_exceeding_max_depth_deterministically_in_migrate() {
    let td = TestDir::create("tag-depth");
    let home = td.path().join("home");
    let src = td.path().join("src.git");
    let dst = td.path().join("dst.git");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();
    git(&src, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&dst, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha256"]);

    let blob = git_in(&src, &home, &["hash-object", "-w", "--stdin"], b"hi\n").trim().to_owned();
    let tree = git_in(&src, &home, &["mktree"], format!("100644 blob {blob}\thi.txt\n").as_bytes()).trim().to_owned();
    let c1 = git_in(
        &src,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {tree}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nc1\n").as_bytes(),
    )
    .trim()
    .to_owned();
    git(&src, &home, &["update-ref", "refs/heads/main", &c1]);

    // Build a 17-deep nested tag chain (exceeds MAX_TAG_DEPTH = 16).
    let mut target = c1;
    let mut target_type = "commit";
    for i in 1..=17 {
        let raw = format!("object {target}\ntype {target_type}\ntag t{i}\ntagger A <a@b> {i} +0000\n\nlayer {i}\n");
        target = git_in(&src, &home, &["hash-object", "-t", "tag", "-w", "--stdin"], raw.as_bytes()).trim().to_owned();
        target_type = "tag";
    }
    git(&src, &home, &["update-ref", "refs/tags/too-deep", &target]);

    let out = bridge(&home, &["migrate", src.to_str().unwrap(), dst.to_str().unwrap(), "--all"]);
    assert!(!out.status.success(), "17-deep tag chain must fail closed");
    assert!(String::from_utf8_lossy(&out.stderr).contains("nested annotated tag depth exceeds 16"));
}
