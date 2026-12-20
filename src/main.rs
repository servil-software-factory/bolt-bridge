#![forbid(unsafe_code)]

use bolt_bridge::{BridgeError, RefSpec, current_git_dir, init_pair, migrate, post_receive, pre_receive, status, sync, verify_parity};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn resolve_real_git() -> PathBuf {
    if let Some(p) = std::env::var_os("BOLT_BRIDGE_REAL_GIT")
        && !p.is_empty()
    {
        return PathBuf::from(p);
    }
    PathBuf::from("git")
}

fn usage() -> &'static str {
    "bolt-bridge — linearizable bidirectional SHA-1 <-> SHA-256 Git bridge (verified by git-bolt 5.0)\n\
\n\
USAGE:\n\
  bolt-bridge init-pair <repo-a.git> <repo-b.git> [--lock <lockfile>] [--force]\n\
  bolt-bridge migrate   <src.git> <dst.git> (--all | --ref <src-ref>[:<dst-ref>])... [--lock <lockfile>]\n\
  bolt-bridge sync      <src.git> <dst.git> (--all [--prune] | --ref <refname>...) [--lock <lockfile>]\n\
  bolt-bridge verify    <repo-a.git> <repo-b.git>\n\
  bolt-bridge status    <repo-a.git> <repo-b.git> [--json]\n\
  bolt-bridge hook      pre-receive  --peer <peer.git> [--lock <lockfile>]\n\
  bolt-bridge hook      post-receive --peer <peer.git> [--lock <lockfile>]\n\
\n\
DEFAULTS:\n\
  --lock defaults deterministically to <sha1-repo>/bolt-bridge.lock\n\
\n\
EXIT CODES:\n\
  0  Success\n\
  1  Usage, Git I/O, or unsupported construct (e.g. submodule gitlink)\n\
  2  Canonical 256-bit BLAKE3 parity mismatch\n\
  3  Corrupt or symlinked local reverse store / index shard\n\
  4  Linearizable CAS / concurrent push conflict\n"
}

fn next_val(flag: &str, it: &mut std::slice::Iter<'_, String>) -> Result<String, BridgeError> {
    it.next().cloned().ok_or_else(|| BridgeError::general(format!("missing value for {flag}")))
}

fn run() -> Result<(), BridgeError> {
    let args: Vec<String> =
        std::env::args_os().skip(1).map(|a| a.into_string().map_err(|_| BridgeError::general("non-UTF-8 command-line argument"))).collect::<Result<_, _>>()?;
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{}", usage());
        return Ok(());
    }
    if matches!(args[0].as_str(), "-V" | "--version" | "version") {
        println!("bolt-bridge {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let real_git = resolve_real_git();
    let sub = args[0].as_str();
    let rest = &args[1..];
    if rest.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", usage());
        return Ok(());
    }

    match sub {
        "init-pair" => {
            let mut pos: Vec<PathBuf> = Vec::new();
            let mut lock: Option<PathBuf> = None;
            let mut force = false;
            let mut it = rest.iter();
            while let Some(arg) = it.next() {
                match arg.as_str() {
                    "--lock" => lock = Some(PathBuf::from(next_val("--lock", &mut it)?)),
                    "--force" => force = true,
                    s if s.starts_with('-') => return Err(BridgeError::general(format!("unknown flag for init-pair: {s}"))),
                    s => pos.push(PathBuf::from(s)),
                }
            }
            if pos.len() != 2 {
                return Err(BridgeError::general("usage: bolt-bridge init-pair <repo-a.git> <repo-b.git> [--lock <lockfile>] [--force]"));
            }
            let bin = std::env::current_exe().map_err(|e| BridgeError::general(format!("current_exe: {e}")))?;
            let (s1, s2) = init_pair(&real_git, &pos[0], &pos[1], lock.as_deref(), &bin, force)?;
            let eff_lock = lock.unwrap_or_else(|| s1.join("bolt-bridge.lock"));
            println!(
                "initialized bridged pair:\n  sha1:   {}\n  sha256: {}\n  lock:   {}\n  hooks:  pre-receive + post-receive installed on both repos",
                s1.display(),
                s2.display(),
                eff_lock.display()
            );
            Ok(())
        }
        "migrate" => {
            let mut pos: Vec<PathBuf> = Vec::new();
            let mut refs: Vec<RefSpec> = Vec::new();
            let mut all = false;
            let mut lock: Option<PathBuf> = None;
            let mut it = rest.iter();
            while let Some(arg) = it.next() {
                match arg.as_str() {
                    "--all" => all = true,
                    "--ref" => refs.push(RefSpec::parse(&next_val("--ref", &mut it)?)?),
                    "--lock" => lock = Some(PathBuf::from(next_val("--lock", &mut it)?)),
                    s if s.starts_with('-') => return Err(BridgeError::general(format!("unknown flag for migrate: {s}"))),
                    s => pos.push(PathBuf::from(s)),
                }
            }
            if pos.len() != 2 {
                return Err(BridgeError::general("usage: bolt-bridge migrate <src.git> <dst.git> (--all | --ref <src>[:<dst>])... [--lock <lockfile>]"));
            }
            let st = migrate(&real_git, &pos[0], &pos[1], &refs, all, lock.as_deref())?;
            println!(
                "migrated {} refs ({} commits, {} trees, {} blobs, {} tags) with canonical BLAKE3 parity verified",
                st.refs_migrated, st.commits_migrated, st.trees_migrated, st.blobs_migrated, st.tags_migrated
            );
            Ok(())
        }
        "sync" => {
            let mut pos: Vec<PathBuf> = Vec::new();
            let mut refs: Vec<String> = Vec::new();
            let mut all = false;
            let mut prune = false;
            let mut lock: Option<PathBuf> = None;
            let mut it = rest.iter();
            while let Some(arg) = it.next() {
                match arg.as_str() {
                    "--all" => all = true,
                    "--prune" => prune = true,
                    "--ref" => refs.push(next_val("--ref", &mut it)?),
                    "--lock" => lock = Some(PathBuf::from(next_val("--lock", &mut it)?)),
                    s if s.starts_with('-') => return Err(BridgeError::general(format!("unknown flag for sync: {s}"))),
                    s => pos.push(PathBuf::from(s)),
                }
            }
            if pos.len() != 2 {
                return Err(BridgeError::general("usage: bolt-bridge sync <src.git> <dst.git> (--all [--prune] | --ref <refname>...) [--lock <lockfile>]"));
            }
            if !all && refs.is_empty() {
                return Err(BridgeError::general("sync requires --all or at least one --ref <refname>"));
            }
            let st = sync(&real_git, &pos[0], &pos[1], &refs, all, prune, lock.as_deref())?;
            println!(
                "synced {} updated, {} deleted ({} commits, {} trees, {} blobs, {} tags)",
                st.refs_updated, st.refs_deleted, st.commits_translated, st.trees_translated, st.blobs_translated, st.tags_translated
            );
            Ok(())
        }
        "verify" => {
            if rest.len() != 2 {
                return Err(BridgeError::general("usage: bolt-bridge verify <repo-a.git> <repo-b.git>"));
            }
            let st = verify_parity(&real_git, Path::new(&rest[0]), Path::new(&rest[1]))?;
            println!("VERIFIED: {} refs match 100% canonical 256-bit BLAKE3 across SHA-1 and SHA-256", st.refs_checked);
            Ok(())
        }
        "status" => {
            let mut pos: Vec<PathBuf> = Vec::new();
            let mut json = false;
            for arg in rest {
                match arg.as_str() {
                    "--json" => json = true,
                    s if s.starts_with('-') => return Err(BridgeError::general(format!("unknown flag for status: {s}"))),
                    s => pos.push(PathBuf::from(s)),
                }
            }
            if pos.len() != 2 {
                return Err(BridgeError::general("usage: bolt-bridge status <repo-a.git> <repo-b.git> [--json]"));
            }
            let (a, b) = status(&real_git, &pos[0], &pos[1])?;
            if json {
                let fmt_side = |r: &bolt_bridge::RepoStatus| {
                    format!(
                        "{{\"path\":{},\"format\":{},\"branches\":{},\"tags\":{},\"has_index\":{},\"rev_shards\":{},\"rev_entries\":{},\"obj_b3_shards\":{},\"obj_b3_entries\":{},\"pre_receive\":{},\"post_receive\":{}}}",
                        json_str(&r.path),
                        json_str(&r.format),
                        r.branch_count,
                        r.tag_count,
                        r.has_index,
                        r.rev_shards,
                        r.rev_entries,
                        r.obj_b3_shards,
                        r.obj_b3_entries,
                        r.has_pre_receive,
                        r.has_post_receive,
                    )
                };
                println!("{{\"repo_a\":{},\"repo_b\":{}}}", fmt_side(&a), fmt_side(&b));
            } else {
                for r in [&a, &b] {
                    println!(
                        "{} [{}]: {} branches, {} tags, index={}, bolt-rev={} ({} shards), bolt-obj-b3={} ({} shards), hooks={}/{}",
                        r.path,
                        r.format,
                        r.branch_count,
                        r.tag_count,
                        if r.has_index { "ok" } else { "missing" },
                        r.rev_entries,
                        r.rev_shards,
                        r.obj_b3_entries,
                        r.obj_b3_shards,
                        if r.has_pre_receive { "pre" } else { "-" },
                        if r.has_post_receive { "post" } else { "-" },
                    );
                }
            }
            Ok(())
        }
        "hook" => {
            if rest.is_empty() {
                return Err(BridgeError::general("usage: bolt-bridge hook <pre-receive|post-receive> --peer <peer.git> [--lock <lockfile>]"));
            }
            let kind = rest[0].as_str();
            let mut peer: Option<PathBuf> = None;
            let mut lock: Option<PathBuf> = None;
            let mut it = rest[1..].iter();
            while let Some(arg) = it.next() {
                match arg.as_str() {
                    "--peer" => peer = Some(PathBuf::from(next_val("--peer", &mut it)?)),
                    "--lock" => lock = Some(PathBuf::from(next_val("--lock", &mut it)?)),
                    s => return Err(BridgeError::general(format!("unknown flag for hook {kind}: {s}"))),
                }
            }
            let peer = peer.ok_or_else(|| BridgeError::general("hook requires --peer <peer.git>"))?;
            let src_dir = current_git_dir(&real_git)?;
            let mut stdin_text = String::new();
            std::io::stdin().read_to_string(&mut stdin_text).map_err(|e| BridgeError::general(format!("read hook stdin: {e}")))?;
            match kind {
                "pre-receive" => {
                    let _ = pre_receive(&real_git, &src_dir, &peer, lock.as_deref(), &stdin_text)?;
                    Ok(())
                }
                "post-receive" => {
                    let _ = post_receive(&real_git, &src_dir, &peer, lock.as_deref(), &stdin_text)?;
                    Ok(())
                }
                other => Err(BridgeError::general(format!("unknown hook {other:?} (expected pre-receive or post-receive)"))),
            }
        }
        other => Err(BridgeError::general(format!("unknown subcommand {other:?}\n\n{}", usage()))),
    }
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("bolt-bridge: error: {e}");
            ExitCode::from(e.exit_code() as u8)
        }
    }
}
