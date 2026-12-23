//! Fast, pure-Rust Android `super.img` unpacker.
//!
//! Parses Android sparse images and Logical Partition (LP) metadata directly
//! without materializing an intermediate raw `super.img`, then extracts
//! logical partitions in parallel.

pub mod extract;
pub mod lp;
pub mod sparse;

use std::fmt;
use std::io;

/// Unified error type for `opreker` operations.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    InvalidFormat(String),
    PartitionNotFound(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "io error: {err}"),
            Self::InvalidFormat(msg) => write!(f, "invalid format: {msg}"),
            Self::PartitionNotFound(name) => write!(f, "partition not found: {name}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::InvalidFormat(_) | Self::PartitionNotFound(_) => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Convenience result alias for `opreker`.
pub type Result<T> = std::result::Result<T, Error>;
