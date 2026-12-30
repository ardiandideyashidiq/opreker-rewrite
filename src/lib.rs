//! Fast, pure-Rust Android `super.img` and EROFS image unpacker/repacker.

pub mod abx;
pub mod adb;
pub mod apk_align;
pub mod apk_meta;
pub mod apk_sign;
pub mod compare;
pub mod debloat;
pub mod dex;
pub mod diag;
pub mod erofs;
pub mod erofs_fsck;
pub mod erofs_writer;
pub mod erofs_zmap;
pub mod ext4;
pub mod extract;
pub mod fastboot;
pub mod fs_utils;
pub mod json;
pub mod logo;
pub mod lp;
pub mod lp_writer;
pub mod lz4hc;
pub mod merge;
pub mod patch_apk;
pub mod progress;
pub mod prop;
pub mod repack;
pub mod scan;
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

/// Locate an executable by name in `PATH` without spawning `which`.
pub fn find_in_path(tool: &str) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(tool);
        if let Ok(meta) = std::fs::metadata(&cand)
            && meta.is_file()
            && meta.permissions().mode() & 0o111 != 0
        {
            return Some(cand);
        }
    }
    None
}
