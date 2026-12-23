#![forbid(unsafe_code)]

use bolt_bridge::{BridgeError, RefSelection, current_git_dir, init_pair, post_receive, pre_receive, status, sync, verify_parity};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn resolve_real_git() -> PathBuf {
    if let Some(p) = std::env::var_os("BOLT_BRIDGE_REAL_GIT")
        && !p.is_empty()
    {
        return PathBuf::from(p);
    }
    git_bolt::git::resolve_real_git().unwrap_or_else(|_| PathBuf::from("git"))
}

fn usage() -> &'static str {
    "bolt-bridge — linearizable bidirectional SHA-1 <-> SHA-256 Git bridge (verified by git-bolt 6)\n\
\n\
USAGE:\n\
  bolt-bridge init-pair <repo-a.git> <repo-b.git> [--force]\n\
  bolt-bridge sync      <src.git> <dst.git> [--all | --ref <refname> [--ref <refname>]...] [--prune] [--force]\n\
  bolt-bridge verify    <repo-a.git> <repo-b.git>\n\
  bolt-bridge status    <repo-a.git> <repo-b.git> [--json]\n\
  bolt-bridge hook      pre-receive  --peer <peer.git>\n\
  bolt-bridge hook      post-receive --peer <peer.git>\n\
\n\
NOTES:\n\
  sync defaults to --all when neither --all nor --ref is passed, auto-creates a missing\n\
  opposite-format bare destination, uses Packfile v2 on cold peers and incremental delta\n\
  translation on warm peers, and refuses non-fast-forward overwrites without --force.\n\
  Pair locking always uses <sha1-repo>/bolt-bridge.lock.\n\
\n\
EXIT CODES:\n\
  0  Success\n\
  1  Usage, Git I/O, or unsupported construct (e.g. submodule gitlink)\n\
  2  Canonical 256-bit BLAKE3 parity mismatch\n\
  3  Corrupt or symlinked local digest store / index shard\n\
  4  Linearizable CAS / non-fast-forward conflict\n"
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

    match sub {
        "init-pair" => {
            let mut pos: Vec<PathBuf> = Vec::new();
            let mut force = false;
            for arg in rest {
                match arg.as_str() {
                    "-h" | "--help" => {
                        print!("{}", usage());
                        return Ok(());
                    }
                    "--force" => force = true,
                    s if s.starts_with('-') => return Err(BridgeError::general(format!("unknown flag for init-pair: {s}"))),
                    s => pos.push(PathBuf::from(s)),
                }
            }
            if pos.len() != 2 {
                return Err(BridgeError::general("usage: bolt-bridge init-pair <repo-a.git> <repo-b.git> [--force]"));
            }
            let bin = std::env::current_exe().map_err(|e| BridgeError::general(format!("current_exe: {e}")))?;
            let (s1, s2) = init_pair(&real_git, &pos[0], &pos[1], &bin, force)?;
            println!(
                "initialized bridged pair:\n  sha1:   {}\n  sha256: {}\n  lock:   {}\n  hooks:  pre-receive + post-receive installed on both repos",
                s1.display(),
                s2.display(),
                s1.join("bolt-bridge.lock").display()
            );
            Ok(())
        }
        "sync" => {
            let mut pos: Vec<PathBuf> = Vec::new();
            let mut refs: Vec<String> = Vec::new();
            let mut all = false;
            let mut prune = false;
            let mut force = false;
            let mut it = rest.iter();
            while let Some(arg) = it.next() {
                match arg.as_str() {
                    "-h" | "--help" => {
                        print!("{}", usage());
                        return Ok(());
                    }
                    "--all" => all = true,
                    "--prune" => prune = true,
                    "--force" => force = true,
                    "--ref" => refs.push(next_val("--ref", &mut it)?),
                    s if s.starts_with('-') => return Err(BridgeError::general(format!("unknown flag for sync: {s}"))),
                    s => pos.push(PathBuf::from(s)),
                }
            }
            if pos.len() != 2 {
                return Err(BridgeError::general(
                    "usage: bolt-bridge sync <src.git> <dst.git> [--all | --ref <refname> [--ref <refname>]...] [--prune] [--force]",
                ));
            }
            let selection = match (all, refs.is_empty(), prune) {
                (true, false, _) => return Err(BridgeError::general("--all and --ref are mutually exclusive")),
                (false, false, true) => return Err(BridgeError::general("--prune requires --all (or default all-refs mode)")),
                (false, false, false) => RefSelection::Named(refs),
                (_, true, _) => RefSelection::All { prune },
            };
            let st = sync(&real_git, &pos[0], &pos[1], selection, force)?;
            println!(
                "synced {} updated, {} deleted ({} commits, {} trees, {} blobs, {} tags)",
                st.refs_updated, st.refs_deleted, st.commits_translated, st.trees_translated, st.blobs_translated, st.tags_translated
            );
            Ok(())
        }
        "verify" => {
            if rest.first().is_some_and(|a| a == "-h" || a == "--help") {
                print!("{}", usage());
                return Ok(());
            }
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
                    "-h" | "--help" => {
                        print!("{}", usage());
                        return Ok(());
                    }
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
                        "{{\"path\":{},\"format\":{},\"branches\":{},\"tags\":{},\"has_index\":{},\"digest_shards\":{},\"digest_entries\":{},\"pre_receive\":{},\"post_receive\":{}}}",
                        json_str(&r.path),
                        json_str(&r.format),
                        r.branch_count,
                        r.tag_count,
                        r.has_index,
                        r.digest_shards,
                        r.digest_entries,
                        json_str(r.pre_receive.as_str()),
                        json_str(r.post_receive.as_str()),
                    )
                };
                println!("{{\"repo_a\":{},\"repo_b\":{}}}", fmt_side(&a), fmt_side(&b));
            } else {
                for r in [&a, &b] {
                    println!(
                        "{} [{}]: {} branches, {} tags, index={}, bolt-b3={} ({} shards), hooks={}/{}",
                        r.path,
                        r.format,
                        r.branch_count,
                        r.tag_count,
                        if r.has_index { "ok" } else { "missing" },
                        r.digest_entries,
                        r.digest_shards,
                        r.pre_receive.as_str(),
                        r.post_receive.as_str(),
                    );
                }
            }
            Ok(())
        }
        "hook" => {
            if rest.is_empty() {
                return Err(BridgeError::general("usage: bolt-bridge hook <pre-receive|post-receive> --peer <peer.git>"));
            }
            let kind = rest[0].as_str();
            let mut peer: Option<PathBuf> = None;
            let mut it = rest[1..].iter();
            while let Some(arg) = it.next() {
                match arg.as_str() {
                    "--peer" => peer = Some(PathBuf::from(next_val("--peer", &mut it)?)),
                    s => return Err(BridgeError::general(format!("unknown flag for hook {kind}: {s}"))),
                }
            }
            let peer = peer.ok_or_else(|| BridgeError::general("hook requires --peer <peer.git>"))?;
            let src_dir = current_git_dir(&real_git)?;
            let mut stdin_text = String::new();
            std::io::stdin().read_to_string(&mut stdin_text).map_err(|e| BridgeError::general(format!("read hook stdin: {e}")))?;
            match kind {
                "pre-receive" => {
                    let _ = pre_receive(&real_git, &src_dir, &peer, &stdin_text)?;
                    Ok(())
                }
                "post-receive" => {
                    let _ = post_receive(&real_git, &src_dir, &peer, &stdin_text)?;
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
