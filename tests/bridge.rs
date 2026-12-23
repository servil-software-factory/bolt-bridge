//! End-to-end bidirectional SHA-1 <-> SHA-256 bridge integration tests:
//! plain Git clients, git-bolt 5.0 clients, concurrent push races, multi-ref atomicity,
//! branch deletes, and non-fast-forward conflict rejection.

use git_bolt::chain::{Stamp, Verifier};
use git_bolt::digest::{Digest, Format, Scope};
use git_bolt::git::{GitRepo, resolve_real_git};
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
fn stamps_and_the_index_of_git_bolt_work_on_both_sides() {
    let td = TestDir::create("git-bolt-interop");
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

    // `git-bolt` itself finds the commit by its digest in the index of either server.
    let open = |dir: &std::path::Path| GitRepo::open(Some(dir)).unwrap();
    let id = |dir: &std::path::Path, rev: &str| git(dir, &home, &["rev-parse", rev]).trim().to_owned();
    let digest = |dir: &std::path::Path, rev: &str| {
        let oid = open(dir).rev_parse(rev).unwrap();
        Digest::new(Verifier::new(&mut open(dir), false).digest(&oid, Scope::Commit, Format::B31).unwrap())
    };
    let found = |dir: &std::path::Path, digest: Digest| git_bolt::index::lookup(&mut open(dir), &digest.text()[..12].parse().unwrap()).unwrap().to_hex();
    let root = digest(&srv1, "refs/heads/main");
    assert_eq!(root, digest(&srv2, "refs/heads/main"));
    for dir in [&srv1, &srv2] {
        assert_eq!(found(dir, root), id(dir, "refs/heads/main"));
    }

    // A commit with a stamp of git-bolt 6, and one with a stamp of git-bolt 5, which has the same digests here:
    // only their text is different, and the one of its files is the same in every version.
    let c1 = td.path().join("c1");
    git(td.path(), &home, &["clone", "-q", srv1.to_str().unwrap(), c1.to_str().unwrap()]);
    let plain = write_and_commit(&c1, &home, "b.txt", "stamped\n", "plain before stamp");
    let plain = git_bolt::git::GitOid::from_hex(&plain, git_bolt::git::ObjectFormat::Sha1).unwrap();
    let stamped = git_bolt::chain::stamp_commit(&mut open(&c1), &plain).unwrap().to_hex();
    git(&c1, &home, &["reset", "-q", "--hard", &stamped]);
    assert!(git(&c1, &home, &["cat-file", "commit", &stamped]).contains("\nbolt-links b31 sha1 t="));
    git(&c1, &home, &["push", "-q", "origin", "main"]);
    let raw = git(&srv2, &home, &["cat-file", "commit", "refs/heads/main"]);
    assert!(raw.contains("\nbolt-links b31 sha256 t="), "expected a stamp with the IDs of that repository, got:\n{raw}");
    let mut there = open(&srv2);
    let oid = there.rev_parse("refs/heads/main").unwrap();
    assert_eq!(Verifier::new(&mut there, false).commit(&oid).unwrap().stamp, Stamp::Verified);
    assert_eq!(digest(&srv1, "refs/heads/main"), digest(&srv2, "refs/heads/main"));

    // The hooks bring the index up to date.
    let (tree, parent) = (id(&c1, "HEAD^{tree}"), id(&c1, "HEAD"));
    let hex = |byte: &str| byte.repeat(32);
    let old = format!(
        "tree {tree}\nparent {parent}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\nbolt-links blake3-v3 sha1 t={tree}:{} p={parent}:{}\n\nold\n",
        hex("11"),
        hex("22")
    );
    fs::write(td.path().join("old"), old).unwrap();
    let old = git(&c1, &home, &["hash-object", "-t", "commit", "-w", td.path().join("old").to_str().unwrap()]).trim().to_owned();
    git(&c1, &home, &["push", "-q", "origin", &format!("{old}:refs/heads/main")]);
    let raw = git(&srv2, &home, &["cat-file", "commit", "refs/heads/main"]);
    let (tree, parent) = (id(&srv2, "refs/heads/main^{tree}"), id(&srv2, "refs/heads/main~1"));
    assert!(raw.contains(&format!("\nbolt-links blake3-v3 sha256 t={tree}:{} p={parent}:{}\n", hex("11"), hex("22"))), "{raw}");
    for dir in [&srv1, &srv2] {
        assert_eq!(found(dir, digest(dir, "refs/heads/main")), id(dir, "refs/heads/main"));
        assert_eq!(found(dir, root), id(dir, "refs/heads/main~2"));
    }
}

/// `bolt-bridge` with `git-bolt` 5 kept other digests, and an index with them. A pair from that time goes on without
/// any command: what was kept is ignored, and made anew with the next push.
#[test]
fn a_pair_from_the_time_of_git_bolt_5_goes_on() {
    let td = TestDir::create("from-git-bolt-5");
    let home = td.path().join("home");
    let (seed, srv1, srv2) = (td.path().join("seed"), td.path().join("srv1.git"), td.path().join("srv2.git"));
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    write_and_commit(&seed, &home, "a.txt", "root\n", "root");
    write_and_commit(&seed, &home, "a.txt", "second\n", "second");
    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main"]);
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    bridge_ok(&home, &["migrate", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--all"]);
    let before = git(&srv2, &home, &["rev-list", "refs/heads/main"]);
    for dir in [&srv1, &srv2] {
        for store in ["bolt-rev", "bolt-obj-b3"] {
            for file in fs::read_dir(dir.join(store)).unwrap().map(|file| file.unwrap().path()) {
                let mut raw = fs::read(&file).unwrap();
                raw[4] = 1;
                fs::write(&file, raw).unwrap();
            }
        }
        // The files of its index say that they are of version 2.
        let files = td.path().join("index-v2");
        fs::create_dir_all(&files).unwrap();
        for name in git(dir, &home, &["ls-tree", "--name-only", "refs/bolt/index"]).lines() {
            let mut raw = git_raw(dir, &home, &["cat-file", "blob", &format!("refs/bolt/index:{name}")]).stdout;
            raw[4] = 2;
            fs::write(files.join(name), raw).unwrap();
        }
        let (git_dir, work_tree) = (format!("--git-dir={}", dir.display()), format!("--work-tree={}", files.display()));
        git(dir, &home, &[&git_dir, &work_tree, "add", "-A"]);
        let tree = git(dir, &home, &["write-tree"]);
        fs::remove_file(dir.join("index")).unwrap();
        fs::remove_dir_all(&files).unwrap();
        let old = git(dir, &home, &["-c", "user.name=git-bolt", "-c", "user.email=x@y", "commit-tree", "-m", "git-bolt index v2", tree.trim()]);
        git(dir, &home, &["update-ref", "refs/bolt/index", old.trim()]);
    }

    let has_the_new_index = |dir: &std::path::Path, revs: &[&str]| {
        assert!(git(dir, &home, &["log", "-1", "--format=%s", "refs/bolt/index"]).starts_with("git-bolt index v3"));
        let mut repo = GitRepo::open(Some(dir)).unwrap();
        for rev in revs {
            let oid = repo.rev_parse(rev).unwrap();
            let digest = Digest::new(Verifier::new(&mut repo, false).digest(&oid, Scope::Commit, Format::B31).unwrap());
            assert_eq!(git_bolt::index::lookup(&mut repo, &digest.text().parse().unwrap()).unwrap(), oid, "{rev}");
        }
    };
    // `sync` replaces the index even if there is nothing else to do, and translates only what is new. (Here with copies of the pair.)
    write_and_commit(&seed, &home, "a.txt", "third\n", "third");
    for (name, new, revs) in [("nothing-new", 0, &["main", "main~1"][..]), ("one-commit", 1, &["main", "main~1", "main~2"])] {
        let copies = [&srv1, &srv2].map(|dir| {
            let copy = td.path().join(name).join(dir.file_name().unwrap());
            fs::create_dir_all(copy.parent().unwrap()).unwrap();
            git(td.path(), &home, &["clone", "-q", "--mirror", dir.to_str().unwrap(), copy.to_str().unwrap()]);
            copy
        });
        if new == 1 {
            git(&seed, &home, &["push", "-q", copies[0].to_str().unwrap(), "main"]);
        }
        let said = bridge_ok(&home, &["sync", copies[0].to_str().unwrap(), copies[1].to_str().unwrap(), "--all"]);
        assert!(said.contains(&format!("synced {new} updated, 0 deleted ({new} commits, ")), "{said}");
        for copy in &copies {
            has_the_new_index(copy, revs);
        }
    }

    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main"]);
    assert!(git(&srv2, &home, &["rev-list", "refs/heads/main"]).ends_with(&before), "the earlier commits have the same IDs");
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    for dir in [&srv1, &srv2] {
        has_the_new_index(dir, &["main", "main~1", "main~2"]);
    }
}

#[test]
fn windows_verbatim_unc_prefix_is_stripped_for_git_dir() {
    assert_eq!(bolt_bridge::strip_windows_verbatim_prefix(r"\\?\C:\Users\runner\repo.git").as_ref(), r"C:\Users\runner\repo.git");
    assert_eq!(bolt_bridge::strip_windows_verbatim_prefix("/tmp/repo.git").as_ref(), "/tmp/repo.git");
}
