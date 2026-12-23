//! `bolt-bridge` — linearizable bidirectional SHA-1 <-> SHA-256 Git bridge and sync tool
//! verified by canonical 256-bit BLAKE3 (`git-bolt` 6).
//!
//! Public entry points map 1-to-1 to the CLI commands:
//! - [`init_pair`] — initialize missing opposite-format bare peer, sync existing history, & install hooks
//! - [`sync`] — unified idempotent sync (auto-selects Packfile v2 bulk engine on cold peers, delta engine on warm peers)
//! - [`verify_parity`] — strictly uncached independent cross-format BLAKE3 verification
//! - [`status`] — inspect bridge health, refs, v3 index, checksummed `bolt-b3` store, and hooks
//! - [`pre_receive`] / [`post_receive`] — Git server hook handlers

#![forbid(unsafe_code)]

pub(crate) mod bridge;
pub mod error;
pub(crate) mod git;
pub(crate) mod migrate;
pub(crate) mod store;
pub(crate) mod translate;

pub use bridge::{
    BridgeStats, HookState, RefSelection, RefUpdate, RepoStatus, VerifyStats, cmd_init_pair as init_pair, cmd_post_receive as post_receive,
    cmd_pre_receive as pre_receive, cmd_status as status, cmd_sync as sync, cmd_verify_parity as verify_parity, parse_hook_lines,
};
pub use error::{BridgeError, ErrorKind};
pub use git::{Repo, RepoPair, current_git_dir};
