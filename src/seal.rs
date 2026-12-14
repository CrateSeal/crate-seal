//! Sealing a directory into a password-protected `.seal` file.

use crate::crypto::encrypt;
use crate::format::{
    archive_to_bytes, validate_rel_path, Archive, ArchiveEntry, ScryptCost, DEFAULT_SCYPT,
};
use crate::{CrateSealError::Archive as ArchiveErr, CrateSealError::Container, Result};
use flate2::write::GzEncoder;
use flate2::Compression;
use std::fs;
use std::io::Write;
use std::path::Path;

/// Options for [`seal`].
#[derive(Default)]
pub struct SealOptions {
    /// The password used to derive the encryption key.
    pub password: Option<String>,
    /// scrypt cost. Defaults to [`DEFAULT_SCYPT`] when `None`.
    pub scrypt: Option<ScryptCost>,
}

/// Walk `source_dir` and return its regular files as an [`Archive`].
///
/// Symbolic links are skipped, empty directories are not stored, and paths are
/// normalized to use `/` separators. Files are returned in sorted order so the
/// archive is deterministic for a given directory.
pub fn pack_directory(source_dir: &Path) -> Result<Archive> {
    let root = fs::canonicalize(source_dir)?;
    if !root.is_dir() {
        return Err(ArchiveErr(format!("not a directory: {}", root.display())));
    }

    let mut files: Vec<ArchiveEntry> = Vec::new();
    walk(&root, &root, &mut files)?;
    files.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(Archive { entries: files })
}

fn walk(root: &Path, current: &Path, files: &mut Vec<ArchiveEntry>) -> Result<()> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let full = entry.path();
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            walk(root, &full, files)?;
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let rel = full
            .strip_prefix(root)
            .map_err(|e| ArchiveErr(format!("path strip failed: {e}")))?
            .to_string_lossy()
            .replace('\\', "/");
        validate_rel_path(&rel).map_err(ArchiveErr)?;
        let data = fs::read(&full)?;
        let mode = mode_bits(&full);
        files.push(ArchiveEntry { rel, data, mode });
    }
    Ok(())
}

fn mode_bits(path: &Path) -> u16 {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(_) => return 0,
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() as u16 & 0o777
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0o644
    }
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).expect("gzip write");
    enc.finish().expect("gzip finish")
}

/// Seal an in-memory archive into `.seal` bytes (no files touched).
pub fn seal_bytes(archive: &Archive, password: &[u8], cost: &ScryptCost) -> Result<Vec<u8>> {
    let packed = archive_to_bytes(archive);
    let compressed = gzip(&packed);
    encrypt(&compressed, password, cost)
}

/// Seal a directory into a password-protected `.seal` file.
///
/// Returns the number of bytes written. The destination parent directory is
/// created if missing. The write is atomic: a temporary file is written first
/// and renamed into place only after success.
pub fn seal(from: &Path, to: &Path, options: SealOptions) -> Result<usize> {
    let password = options
        .password
        .map(|p| p.into_bytes())
        .ok_or_else(|| Container("no password provided".into()))?;
    let cost = options.scrypt.unwrap_or(DEFAULT_SCYPT);

    let archive = pack_directory(from)?;
    let sealed = seal_bytes(&archive, &password, &cost)?;

    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = to.with_extension("seal.partial");
    fs::write(&tmp, &sealed)?;
    let n = sealed.len();
    fs::rename(&tmp, to)?;
    Ok(n)
}
