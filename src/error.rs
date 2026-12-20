//! Typed error hierarchy and deterministic exit codes for `bolt-bridge`.

use std::fmt;

/// Semantic failure categories mapped to deterministic process exit codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    /// Usage, configuration, Git I/O, or unsupported construct (e.g., unmapped submodule).
    General,
    /// Cryptographic canonical 256-bit BLAKE3 parity mismatch across object formats.
    Verification,
    /// Corrupted, symlinked, or unreadable local reverse store or index shard.
    CorruptStore,
    /// Linearizable CAS / concurrent push conflict on the peer repository.
    Conflict,
}

impl ErrorKind {
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::General => 1,
            Self::Verification => 2,
            Self::CorruptStore => 3,
            Self::Conflict => 4,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BridgeError {
    kind: ErrorKind,
    message: String,
}

impl BridgeError {
    pub fn general(msg: impl Into<String>) -> Self {
        Self { kind: ErrorKind::General, message: msg.into() }
    }

    pub fn verification(msg: impl Into<String>) -> Self {
        Self { kind: ErrorKind::Verification, message: msg.into() }
    }

    pub fn corrupt_store(msg: impl Into<String>) -> Self {
        Self { kind: ErrorKind::CorruptStore, message: msg.into() }
    }

    pub fn conflict(msg: impl Into<String>) -> Self {
        Self { kind: ErrorKind::Conflict, message: msg.into() }
    }

    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub const fn exit_code(&self) -> i32 {
        self.kind.exit_code()
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for BridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for BridgeError {}

impl From<String> for BridgeError {
    fn from(message: String) -> Self {
        Self::general(message)
    }
}

impl From<&str> for BridgeError {
    fn from(message: &str) -> Self {
        Self::general(message)
    }
}

impl From<git_bolt::error::BoltError> for BridgeError {
    fn from(err: git_bolt::error::BoltError) -> Self {
        Self::general(err.to_string())
    }
}
