//! Integration tests for unified Packfile v2 `migrate` (`gpgsig`-dedup header rewrite,
//! `--ref` reachability scoping), `sync --all --prune`, `init-pair` foreign-hook guard,
//! and crash resilience when `post-receive` does not run.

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
        let p = std::env::temp_dir().join(format!("bolt-bridge-mig-{label}-{}-{n}", std::process::id()));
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
        .env("GIT_AUTHOR_NAME", "Mig Tester")
        .env("GIT_AUTHOR_EMAIL", "mig@example.invalid")
        .env("GIT_COMMITTER_NAME", "Mig Tester")
        .env("GIT_COMMITTER_EMAIL", "mig@example.invalid");
}

fn git_with_input(dir: &Path, home: &Path, args: &[&str], input: Option<&[u8]>) -> String {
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
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn git(dir: &Path, home: &Path, args: &[&str]) -> String {
    git_with_input(dir, home, args, None)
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
fn migrate_handles_gpgsig_dedup_and_ref_reachability_scoping() {
    let td = TestDir::create("pack-dedup-and-scope");
    let home = td.path().join("home");
    let src = td.path().join("src.git");
    let dst = td.path().join("dst.git");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();
    git(&src, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&dst, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha256"]);

    let blob = git_with_input(&src, &home, &["hash-object", "-w", "--stdin"], Some(b"hello pack migrate\n")).trim().to_owned();
    let tree = git_with_input(&src, &home, &["mktree"], Some(format!("100644 blob {blob}\thello.txt\n").as_bytes())).trim().to_owned();
    // Compute the real canonical BLAKE3 digest of `tree` so the legacy `bolt-tree` header verifies cleanly under `git-bolt`,
    // while being stripped on SHA-256 translation so `ca` (plain) and `cb` (carrying legacy `bolt-tree`) collapse to ONE
    // SHA-256 commit — exercising PackWriter object-count patching (`written < expected`).
    let ctx = git_bolt::canonical::ContextKeys::new();
    let blob_b3 = ctx.hash_file(b"hello pack migrate\n");
    let canon_tree = git_bolt::canonical::encode_canonical_tree_oid(&[git_bolt::canonical::CanonicalTreeEntryOid {
        mode: b"100644".to_vec(),
        mode_val: 0o100644,
        name: b"hello.txt".to_vec(),
        target: git_bolt::canonical::CanonicalTreeTargetOid::Blob(blob_b3),
    }])
    .unwrap();
    let tree_b3_hex = git_bolt::hex::to_hex(&ctx.hash_dir(&canon_tree));
    let raw_a = format!("tree {tree}\nauthor A <a@b> 1700000000 +0000\ncommitter A <a@b> 1700000000 +0000\n\nsame commit\n");
    let raw_b =
        format!("tree {tree}\nauthor A <a@b> 1700000000 +0000\ncommitter A <a@b> 1700000000 +0000\nbolt-tree blake3 {tree} {tree_b3_hex}\n\nsame commit\n");
    // Two commits differing in `gpgsig` MUST stay distinct (matching Git compatObjectFormat).
    let raw_sig_a = format!(
        "tree {tree}\nauthor A <a@b> 1700000000 +0000\ncommitter A <a@b> 1700000000 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n SIG_A\n -----END PGP SIGNATURE-----\n\nsigned commit\n"
    );
    let raw_sig_b = format!(
        "tree {tree}\nauthor A <a@b> 1700000000 +0000\ncommitter A <a@b> 1700000000 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n SIG_B\n -----END PGP SIGNATURE-----\n\nsigned commit\n"
    );
    let ca = git_with_input(&src, &home, &["hash-object", "-t", "commit", "-w", "--stdin"], Some(raw_a.as_bytes())).trim().to_owned();
    let cb = git_with_input(&src, &home, &["hash-object", "-t", "commit", "-w", "--stdin"], Some(raw_b.as_bytes())).trim().to_owned();
    let sa = git_with_input(&src, &home, &["hash-object", "-t", "commit", "-w", "--stdin"], Some(raw_sig_a.as_bytes())).trim().to_owned();
    let sb = git_with_input(&src, &home, &["hash-object", "-t", "commit", "-w", "--stdin"], Some(raw_sig_b.as_bytes())).trim().to_owned();
    assert_ne!(ca, cb);
    assert_ne!(sa, sb);
    git(&src, &home, &["update-ref", "refs/heads/main", &ca]);
    git(&src, &home, &["update-ref", "refs/heads/dup", &cb]);
    git(&src, &home, &["update-ref", "refs/heads/sig-a", &sa]);
    git(&src, &home, &["update-ref", "refs/heads/sig-b", &sb]);
    git(&src, &home, &["tag", "-a", "v1.0", &ca, "-m", "annotated tag"]);

    // Also plant an UNREACHABLE commit containing a submodule gitlink!
    // `--all` and `--ref` MUST ignore unreachable dangling objects cleanly!
    let bad_tree = git_with_input(&src, &home, &["mktree"], Some(b"160000 commit 1234567890abcdef1234567890abcdef12345678\tsub\n")).trim().to_owned();
    let bad_commit_raw = format!("tree {bad_tree}\nauthor A <a@b> 1700000001 +0000\ncommitter A <a@b> 1700000001 +0000\n\ndangling sub\n");
    let _dangling = git_with_input(&src, &home, &["hash-object", "-t", "commit", "-w", "--stdin"], Some(bad_commit_raw.as_bytes()));

    // 1. `--all` handles legacy-header dedup + preserves distinct gpgsig commits + ignores dangling submodule commit + passes fsck & verify!
    bridge_ok(&home, &["migrate", src.to_str().unwrap(), dst.to_str().unwrap(), "--all"]);
    git(&dst, &home, &["fsck", "--full", "--strict"]);
    bridge_ok(&home, &["verify", src.to_str().unwrap(), dst.to_str().unwrap()]);
    assert_eq!(git(&dst, &home, &["rev-parse", "refs/heads/main"]).trim(), git(&dst, &home, &["rev-parse", "refs/heads/dup"]).trim());
    assert_ne!(git(&dst, &home, &["rev-parse", "refs/heads/sig-a"]).trim(), git(&dst, &home, &["rev-parse", "refs/heads/sig-b"]).trim());

    // 2. `--ref` migrates ONLY the requested ref!
    let dst_one = td.path().join("dst-one.git");
    fs::create_dir_all(&dst_one).unwrap();
    git(&dst_one, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha256"]);
    bridge_ok(&home, &["migrate", src.to_str().unwrap(), dst_one.to_str().unwrap(), "--ref", "refs/heads/main"]);
    git(&dst_one, &home, &["fsck", "--full", "--strict"]);
    let refs_out = git(&dst_one, &home, &["for-each-ref", "--format=%(refname)", "refs/heads"]);
    assert_eq!(refs_out.trim(), "refs/heads/main");
}

#[test]
fn init_pair_refuses_foreign_hook_without_force_and_sync_prune_plus_post_receive_crash_resilience() {
    let td = TestDir::create("init-sync-resilience");
    let home = td.path().join("home");
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");

    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    fs::write(seed.join("a.txt"), "v1\n").unwrap();
    git(&seed, &home, &["add", "a.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "c1"]);
    git(&seed, &home, &["branch", "ephemeral"]);

    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main", "ephemeral"]);

    // Plant a foreign pre-receive hook -> init-pair MUST refuse without --force!
    fs::write(srv1.join("hooks/pre-receive"), "#!/bin/sh\necho custom hook\n").unwrap();
    let fail = bridge(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    assert!(!fail.status.success(), "init-pair must refuse to clobber foreign hook without --force");
    assert!(String::from_utf8_lossy(&fail.stderr).contains("foreign hook"));

    // With --force, init-pair succeeds cleanly!
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--force"]);
    bridge_ok(&home, &["migrate", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--all"]);

    // Crash resilience: remove srv1's post-receive hook so srv1's refs/bolt/index lags behind a push!
    // Because pre-receive writes bolt-rev BEFORE peer ref tx and checks bolt-rev directly, pushing
    // immediately from SHA-256 back to SHA-1 MUST succeed without any CAS wedge!
    fs::remove_file(srv1.join("hooks/post-receive")).unwrap();
    let c1 = td.path().join("c1");
    git(td.path(), &home, &["clone", "-q", srv1.to_str().unwrap(), c1.to_str().unwrap()]);
    fs::write(c1.join("a.txt"), "from sha1 without post-receive\n").unwrap();
    git(&c1, &home, &["add", "a.txt"]);
    git(&c1, &home, &["commit", "-q", "-m", "c2"]);
    git(&c1, &home, &["push", "-q", "origin", "main"]);

    let c2 = td.path().join("c2");
    git(td.path(), &home, &["clone", "-q", srv2.to_str().unwrap(), c2.to_str().unwrap()]);
    assert_eq!(fs::read_to_string(c2.join("a.txt")).unwrap(), "from sha1 without post-receive\n");
    fs::write(c2.join("a.txt"), "immediately back from sha256\n").unwrap();
    git(&c2, &home, &["add", "a.txt"]);
    git(&c2, &home, &["commit", "-q", "-m", "c3"]);
    git(&c2, &home, &["push", "-q", "origin", "main"]);
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // Test `sync --all --prune`: delete `ephemeral` directly on srv1 and sync -> deleted on srv2!
    git(&srv1, &home, &["update-ref", "-d", "refs/heads/ephemeral"]);
    bridge_ok(&home, &["sync", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--all", "--prune"]);
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
}
