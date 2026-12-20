//! End-to-end bidirectional SHA-1 <-> SHA-256 bridge integration tests:
//! plain Git clients, git-bolt 5.0 clients, concurrent push races, multi-ref atomicity,
//! branch deletes, and non-fast-forward conflict rejection.

use git_bolt::git::resolve_real_git;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

const NULL_CFG: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };
static SEQ: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);
impl TestDir {
    fn create(label: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("bolt-bridge-test-{label}-{}-{n}", std::process::id()));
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
        .env("GIT_AUTHOR_NAME", "Bridge Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.invalid")
        .env("GIT_COMMITTER_NAME", "Bridge Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.invalid");
}

fn git_raw(dir: &Path, home: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(resolve_real_git().unwrap());
    cmd.current_dir(dir).args(args).stdin(Stdio::null());
    scrub(&mut cmd, home);
    cmd.output().unwrap()
}

fn git(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = git_raw(dir, home, args);
    assert!(out.status.success(), "git {args:?} failed in {}: {}", dir.display(), String::from_utf8_lossy(&out.stderr));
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

fn write_and_commit(wt: &Path, home: &Path, rel: &str, body: &str, msg: &str) -> String {
    let p = wt.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&p, body).unwrap();
    git(wt, home, &["add", rel]);
    git(wt, home, &["commit", "-q", "-m", msg]);
    git(wt, home, &["rev-parse", "HEAD"]).trim().to_owned()
}

#[test]
fn bidirectional_plain_clients_merge_delete_and_parity() {
    let td = TestDir::create("bidir-plain");
    let home = td.path().join("home");
    let srv1 = td.path().join("srv-sha1.git");
    let srv2 = td.path().join("srv-sha256.git");
    let lock = td.path().join("bridge.lock");

    // 1. Seed a SHA-1 bare repo with nested files, branch, and merge commit.
    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    write_and_commit(&seed, &home, "README.md", "hello bridge\n", "initial commit");
    write_and_commit(&seed, &home, "src/lib.rs", "pub fn x() -> u32 { 1 }\n", "add lib");
    git(&seed, &home, &["checkout", "-q", "-b", "feature"]);
    write_and_commit(&seed, &home, "src/feat.rs", "pub fn f() -> u32 { 2 }\n", "feature commit");
    git(&seed, &home, &["checkout", "-q", "main"]);
    write_and_commit(&seed, &home, "docs/guide.md", "guide\n", "docs on main");
    git(&seed, &home, &["merge", "-q", "--no-ff", "feature", "-m", "merge feature"]);

    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main", "feature"]);

    // 2. Initialize pair (using default deterministic lockfile!) and bulk-migrate all refs SHA-1 -> SHA-256.
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    bridge_ok(&home, &["migrate", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--all"]);
    let verify_out = bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    assert!(verify_out.contains("VERIFIED: 2 refs match 100% canonical 256-bit BLAKE3"));

    // 3. Plain stock Git SHA-256 client clones, commits, and pushes -> SHA-1 server updates automatically!
    let c2 = td.path().join("client-sha256");
    git(td.path(), &home, &["clone", "-q", srv2.to_str().unwrap(), c2.to_str().unwrap()]);
    assert_eq!(git(&c2, &home, &["rev-parse", "--show-object-format"]).trim(), "sha256");
    write_and_commit(&c2, &home, "src/from_sha256.rs", "pub const N: usize = 256;\n", "commit from native sha256");
    git(&c2, &home, &["push", "-q", "origin", "main"]);

    // 4. Plain stock Git SHA-1 client clones, verifies file from SHA-256 arrived, commits & pushes back!
    let c1 = td.path().join("client-sha1");
    git(td.path(), &home, &["clone", "-q", srv1.to_str().unwrap(), c1.to_str().unwrap()]);
    assert_eq!(git(&c1, &home, &["rev-parse", "--show-object-format"]).trim(), "sha1");
    assert_eq!(fs::read_to_string(c1.join("src/from_sha256.rs")).unwrap(), "pub const N: usize = 256;\n");
    write_and_commit(&c1, &home, "src/from_sha1.rs", "pub const M: usize = 1;\n", "commit from plain sha1");
    git(&c1, &home, &["push", "-q", "origin", "main"]);

    // 5. SHA-256 client pulls SHA-1 commit and verifies byte-for-byte identical trees + delete branch!
    git(&c2, &home, &["pull", "-q", "--ff-only", "origin", "main"]);
    assert_eq!(fs::read_to_string(c2.join("src/from_sha1.rs")).unwrap(), "pub const M: usize = 1;\n");
    git(&c2, &home, &["push", "-q", "origin", ":refs/heads/feature"]);

    // Feature branch deleted on BOTH servers, main matches 100% by canonical BLAKE3!
    assert!(!git_raw(&srv1, &home, &["show-ref", "--verify", "--quiet", "refs/heads/feature"]).status.success());
    assert!(!git_raw(&srv2, &home, &["show-ref", "--verify", "--quiet", "refs/heads/feature"]).status.success());
    let v2 = bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    assert!(v2.contains("1 refs match"));

    // Status JSON works cleanly and default lockfile lives under sha1 repo.
    assert!(srv1.join("bolt-bridge.lock").exists());
    let st = bridge_ok(&home, &["status", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--json"]);
    assert!(st.contains(r#""format":"sha1""#) && st.contains(r#""format":"sha256""#) && st.contains(r#""pre_receive":true"#));
    let _ = lock;
}

#[test]
fn multi_ref_push_atomicity_prevents_partial_peer_mutation() {
    let td = TestDir::create("multi-ref-atomic");
    let home = td.path().join("home");
    let srv1 = td.path().join("srv-sha1.git");
    let srv2 = td.path().join("srv-sha256.git");
    let lock = td.path().join("bridge.lock");

    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    write_and_commit(&seed, &home, "a.txt", "v1\n", "init");
    git(&seed, &home, &["branch", "other"]);

    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main", "other"]);

    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--lock", lock.to_str().unwrap()]);
    bridge_ok(&home, &["migrate", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--all"]);

    // Clone two clients on SHA-1 and SHA-256.
    let c1 = td.path().join("c1");
    let c2 = td.path().join("c2");
    git(td.path(), &home, &["clone", "-q", srv1.to_str().unwrap(), c1.to_str().unwrap()]);
    git(td.path(), &home, &["clone", "-q", srv2.to_str().unwrap(), c2.to_str().unwrap()]);

    // c1 prepares a valid fast-forward commit on `main` AND a conflicting commit on `other`!
    write_and_commit(&c1, &home, "a.txt", "from c1 main\n", "c1 main");
    git(&c1, &home, &["checkout", "-q", "-b", "other", "origin/other"]);
    write_and_commit(&c1, &home, "o.txt", "from c1 other\n", "c1 other");

    // Advance `other` on srv2 directly (simulating a concurrent winner on SHA-256) WITHOUT updating srv1's `other`?
    // Even simpler: push `other` from c2 to srv2 cleanly, while manually rolling back srv1's `other` would simulate desync;
    // OR better: advance `other` on srv2 directly bypassing hook so srv1's `other` is stale vs srv2's `other`!
    let main_before_2 = git(&srv2, &home, &["rev-parse", "refs/heads/main"]).trim().to_owned();
    let other_before_2 = git(&srv2, &home, &["rev-parse", "refs/heads/other"]).trim().to_owned();
    git(&c2, &home, &["checkout", "-q", "-b", "other", "origin/other"]);
    let c2_other = write_and_commit(&c2, &home, "o2.txt", "conflicting other\n", "c2 other");
    // Write c2_other directly into srv2 without invoking pre-receive (simulating mid-flight peer divergence on `other`).
    let saved_hook = srv2.join("hooks/pre-receive");
    let bak_hook = td.path().join("pre-receive.bak");
    fs::rename(&saved_hook, &bak_hook).unwrap();
    git(&c2, &home, &["push", "-q", "origin", "other"]);
    fs::rename(&bak_hook, &saved_hook).unwrap();
    assert_eq!(git(&srv2, &home, &["rev-parse", "refs/heads/other"]).trim(), c2_other);
    assert_ne!(c2_other, other_before_2);

    // Now c1 pushes BOTH `main` (valid!) and `other` (conflicting!) in ONE `git push`!
    // Multi-ref atomic staging MUST reject the entire push AND leave `main` UNCHANGED on srv2!
    let push_out = git_raw(&c1, &home, &["push", "origin", "main", "other"]);
    assert!(!push_out.status.success(), "multi-ref push with conflicting second ref must fail");
    let main_after_2 = git(&srv2, &home, &["rev-parse", "refs/heads/main"]).trim().to_owned();
    assert_eq!(main_after_2, main_before_2, "valid first ref `main` must NOT be committed on peer when second ref fails!");
}

#[test]
fn concurrent_sha1_vs_sha256_push_races_preserve_linearizability() {
    let td = TestDir::create("race-cas");
    let home = td.path().join("home");
    let srv1 = td.path().join("srv-sha1.git");
    let srv2 = td.path().join("srv-sha256.git");
    let lock = td.path().join("bridge.lock");

    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    write_and_commit(&seed, &home, "n.txt", "0\n", "base");
    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main"]);

    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--lock", lock.to_str().unwrap()]);
    bridge_ok(&home, &["migrate", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--all"]);

    let c1 = td.path().join("c1");
    let c2 = td.path().join("c2");
    git(td.path(), &home, &["clone", "-q", srv1.to_str().unwrap(), c1.to_str().unwrap()]);
    git(td.path(), &home, &["clone", "-q", srv2.to_str().unwrap(), c2.to_str().unwrap()]);

    for round in 1..=5 {
        git(&c1, &home, &["fetch", "-q", "origin"]);
        git(&c1, &home, &["reset", "-q", "--hard", "origin/main"]);
        git(&c2, &home, &["fetch", "-q", "origin"]);
        git(&c2, &home, &["reset", "-q", "--hard", "origin/main"]);

        write_and_commit(&c1, &home, "n.txt", &format!("sha1 round {round}\n"), &format!("sha1 r{round}"));
        write_and_commit(&c2, &home, "n.txt", &format!("sha256 round {round}\n"), &format!("sha256 r{round}"));

        let (c1p, c2p, h1, h2) = (c1.clone(), c2.clone(), home.clone(), home.clone());
        let t1 = thread::spawn(move || git_raw(&c1p, &h1, &["push", "origin", "main"]).status.success());
        let t2 = thread::spawn(move || git_raw(&c2p, &h2, &["push", "origin", "main"]).status.success());
        let (ok1, ok2) = (t1.join().unwrap(), t2.join().unwrap());
        assert_ne!(ok1, ok2, "round {round}: exactly one racing push must win (got sha1={ok1}, sha256={ok2})");

        // Zero split-brain: both servers must verify 100% BLAKE3 parity immediately after every race!
        bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    }
}

#[test]
fn git_bolt_v5_stamped_commits_and_gbix_v2_index_interoperate_across_sha1_and_sha256() {
    let td = TestDir::create("gitbolt-v5-interop");
    let home = td.path().join("home");
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");
    let lock = td.path().join("bridge.lock");

    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    write_and_commit(&seed, &home, "a.txt", "root\n", "root");
    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main"]);

    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--lock", lock.to_str().unwrap()]);
    bridge_ok(&home, &["migrate", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--all"]);

    // Verify `git-bolt` library itself can lookup the migrated commit inside BOTH servers' `refs/bolt/index` (GBIX v2)!
    let mut r1 = git_bolt::git::GitRepo::open(Some(&srv1)).unwrap();
    let mut r2 = git_bolt::git::GitRepo::open(Some(&srv2)).unwrap();
    let (_, l1) = git_bolt::hooks::inspect_revision_links(&mut r1, "refs/heads/main", None, None, true, false).unwrap();
    let h3_str = l1.unwrap().digest.unwrap().to_crockford();
    let q = git_bolt::index::IndexQuery::parse(&h3_str[..12]).unwrap();
    let opts = git_bolt::index::LookupOptions { hint_only: false, allow_shallow: false, strict: false };
    let lu1 = git_bolt::index::lookup_index(&mut r1, &q, &opts).unwrap();
    let lu2 = git_bolt::index::lookup_index(&mut r2, &q, &opts).unwrap();
    assert_eq!(lu1.source, git_bolt::index::LookupSource::Index);
    assert_eq!(lu2.source, git_bolt::index::LookupSource::Index);
    assert_eq!(lu1.digest, lu2.digest);
    assert_eq!(lu1.git_oid.to_hex(), git(&srv1, &home, &["rev-parse", "refs/heads/main"]).trim());
    assert_eq!(lu2.git_oid.to_hex(), git(&srv2, &home, &["rev-parse", "refs/heads/main"]).trim());

    // Also test a commit carrying real `bolt-links blake3-v3 sha1` header pushed through the bridge -> translated to `sha256` & verified strict!
    let c1 = td.path().join("c1");
    git(td.path(), &home, &["clone", "-q", srv1.to_str().unwrap(), c1.to_str().unwrap()]);
    let plain_hex = write_and_commit(&c1, &home, "b.txt", "stamped\n", "plain before stamp");
    let plain_oid = git_bolt::git::GitOid::from_hex(&plain_hex, git_bolt::git::ObjectFormat::Sha1).unwrap();
    // Stamp commit via git-bolt's own library API and move HEAD to it!
    let mut rc1 = git_bolt::git::GitRepo::open(Some(&c1)).unwrap();
    let stamped_sha1 = git_bolt::chain::add_blake3_headers_to_commit(&mut rc1, &plain_oid).unwrap();
    git(&c1, &home, &["reset", "-q", "--hard", &stamped_sha1.to_hex()]);
    assert!(git(&c1, &home, &["cat-file", "commit", &stamped_sha1.to_hex()]).contains("bolt-links blake3-v3 sha1"));
    git(&c1, &home, &["push", "-q", "origin", "main"]);

    // Verify the bridged commit on the SHA-256 server carries a valid translated `bolt-links blake3-v3 sha256` header AND passes strict check!
    let bridged_sha256 = git(&srv2, &home, &["rev-parse", "refs/heads/main"]).trim().to_owned();
    let raw2 = git(&srv2, &home, &["cat-file", "commit", &bridged_sha256]);
    assert!(raw2.contains("bolt-links blake3-v3 sha256"), "expected translated sha256 bolt-links header, got:\n{raw2}");
    let (rep2, links2) = git_bolt::hooks::inspect_revision_links(&mut r2, "refs/heads/main", None, None, true, false).unwrap();
    assert_eq!(rep2.status, git_bolt::chain::CommitmentStatus::Verified);
    let (_, links1_new) = git_bolt::hooks::inspect_revision_links(&mut r1, "refs/heads/main", None, None, true, false).unwrap();
    assert_eq!(links1_new.unwrap().digest, links2.unwrap().digest, "stamped commit canonical H3 must match across SHA-1 and SHA-256");
}

#[test]
fn windows_verbatim_unc_prefix_is_stripped_for_git_dir() {
    assert_eq!(bolt_bridge::strip_windows_verbatim_prefix(r"\\?\C:\Users\runner\repo.git").as_ref(), r"C:\Users\runner\repo.git");
    assert_eq!(bolt_bridge::strip_windows_verbatim_prefix("/tmp/repo.git").as_ref(), "/tmp/repo.git");
}
