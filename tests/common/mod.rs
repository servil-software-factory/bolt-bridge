//! Shared isolated test sandbox & Git/bolt-bridge command helpers for integration tests.
#![allow(dead_code)]

use git_bolt::git::resolve_real_git;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const NULL_CFG: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };
static SEQ: AtomicU64 = AtomicU64::new(0);

pub struct TestDir(PathBuf);

impl TestDir {
    pub fn create(label: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("bolt-bridge-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join("home")).unwrap();
        Self(p)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn home(&self) -> PathBuf {
        self.0.join("home")
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn scrub(cmd: &mut Command, home: &Path) {
    for (k, _) in std::env::vars_os() {
        if let Some(ks) = k.to_str()
            && ks.to_ascii_uppercase().starts_with("GIT_")
        {
            cmd.env_remove(&k);
        }
    }
    cmd.env("HOME", home)
        .env("GIT_CONFIG_GLOBAL", NULL_CFG)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_BOLT_SKIP_HOOK", "1")
        .env("GIT_AUTHOR_NAME", "Bridge Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.invalid")
        .env("GIT_COMMITTER_NAME", "Bridge Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.invalid");
}

pub fn git_raw_in(dir: &Path, home: &Path, args: &[&str], input: Option<&[u8]>) -> Output {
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

pub fn git_raw(dir: &Path, home: &Path, args: &[&str]) -> Output {
    git_raw_in(dir, home, args, None)
}

pub fn git(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = git_raw_in(dir, home, args, None);
    assert!(out.status.success(), "git {args:?} failed in {}: {}", dir.display(), String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub fn git_in(dir: &Path, home: &Path, args: &[&str], input: &[u8]) -> String {
    let out = git_raw_in(dir, home, args, Some(input));
    assert!(out.status.success(), "git {args:?} failed in {}: {}", dir.display(), String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub fn bridge(home: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bolt-bridge"));
    cmd.args(args).stdin(Stdio::null());
    scrub(&mut cmd, home);
    cmd.output().unwrap()
}

pub fn bridge_ok(home: &Path, args: &[&str]) -> String {
    let out = bridge(home, args);
    assert!(out.status.success(), "bolt-bridge {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub fn write_and_commit(wt: &Path, home: &Path, rel: &str, body: &str, msg: &str) -> String {
    let p = wt.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&p, body).unwrap();
    git(wt, home, &["add", rel]);
    git(wt, home, &["commit", "-q", "-m", msg]);
    git(wt, home, &["rev-parse", "HEAD"]).trim().to_owned()
}
