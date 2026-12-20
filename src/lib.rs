//! `bolt-bridge` — linearizable bidirectional SHA-1 <-> SHA-256 Git bridge and migration tool
//! verified by canonical 256-bit BLAKE3 (`git-bolt` 5.0).
//!
//! Public entry points map 1-to-1 to the CLI commands:
//! - [`init_pair`] — initialize missing opposite-format bare peer & install hooks
//! - [`migrate`] — wave-parallel Packfile v2 full-history migration
//! - [`sync`] — incremental atomic ref sync
//! - [`verify_parity`] — strictly uncached independent cross-format BLAKE3 verification
//! - [`status`] — inspect bridge health, refs, indexes, checksummed reverse stores, and hooks
//! - [`pre_receive`] / [`post_receive`] — Git server hook handlers

#![forbid(unsafe_code)]

pub(crate) mod bridge;
pub mod error;
pub(crate) mod git;
pub(crate) mod migrate;
pub(crate) mod store;
pub(crate) mod translate;

pub use bridge::{
    BridgeStats, RefUpdate, RepoStatus, VerifyStats, cmd_init_pair as init_pair, cmd_post_receive as post_receive, cmd_pre_receive as pre_receive,
    cmd_status as status, cmd_sync as sync, cmd_verify_parity as verify_parity, parse_hook_lines,
};
pub use error::{BridgeError, ErrorKind};
pub use git::{Repo, RepoPair, current_git_dir, strip_windows_verbatim_prefix};
pub use migrate::{MigrateStats, RefSpec, cmd_migrate as migrate};
