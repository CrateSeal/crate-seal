//! Unsealing a `.seal` file back into a directory.

use crate::crypto::decrypt;
use crate::format::{archive_from_bytes, validate_rel_path, Archive};
use crate::CrateSealError::Archive as ArchiveErr;
use crate::CrateSealError::Container;
use flate2::read::GzDecoder;
use std::fs;
use std::io::Read;
use std::path::Path;

/// Options for [`unseal`].
#[derive(Default)]
pub struct UnsealOptions {
    /// The password.
    pub password: Option<String>,
    /// When `true`, replace `into` if it already contains files.
    pub force: bool,
}

/// Peek at a `.seal` file: decrypt and return the file list without writing
/// anything to disk.
pub fn peek(file: &Path, password: &str) -> Result<Vec<String>, crate::CrateSealError> {
    let bytes = fs::read(file).map_err(crate::CrateSealError::Io)?;
    let compressed = decrypt(&bytes, password.as_bytes())?;
    let packed = gunzip(&compressed);
    let archive = archive_from_bytes(&packed).map_err(ArchiveErr)?;
    Ok(archive.entries.into_iter().map(|e| e.rel).collect())
}

/// Unseal a `.seal` file into a destination directory.
///
/// By default a non-empty destination is rejected; pass `force: true` to
/// replace it. Extraction is atomic: a temporary directory is populated first
/// and renamed into place only after every file is written.
pub fn unseal(
    file: &Path,
    into: &Path,
    options: UnsealOptions,
) -> Result<usize, crate::CrateSealError> {
    let password = options
        .password
        .map(|p| p.into_bytes())
        .ok_or_else(|| Container("no password provided".into()))?;

    if !options.force && into.exists() && dir_occupied(into)? {
        return Err(Container(format!(
            "\"{}\" already has files. Pass force: true to replace them.",
            into.display()
        )));
    }

    let bytes = fs::read(file).map_err(crate::CrateSealError::Io)?;
    let compressed = decrypt(&bytes, &password)?;
    let packed = gunzip(&compressed);
    let archive = archive_from_bytes(&packed).map_err(ArchiveErr)?;

    let parent = into.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
    fs::create_dir_all(&parent)?;
    let tmp = parent.join(format!(".{}.partial-{:x}", into.file_name().and_then(|n| n.to_str()).unwrap_or("seal"), std::process::id()));
    fs::create_dir_all(&tmp)?;

    let n = extract(&archive, &tmp);
    match n {
        Ok(count) => {
            if into.exists() {
                fs::remove_dir_all(into)?;
            }
            fs::rename(&tmp, into)?;
            Ok(count)
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            Err(e)
        }
    }
}

/// Unseal `.seal` bytes into an in-memory [`Archive`] (no files touched).
pub fn unseal_bytes(container: &[u8], password: &str) -> Result<Archive, crate::CrateSealError> {
    let compressed = decrypt(container, password.as_bytes())?;
    let packed = gunzip(&compressed);
    archive_from_bytes(&packed).map_err(ArchiveErr)
}

fn extract(archive: &Archive, dest: &Path) -> Result<usize, crate::CrateSealError> {
    let mut count = 0;
    for e in &archive.entries {
        validate_rel_path(&e.rel).map_err(ArchiveErr)?;
        let target = dest.join(&e.rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&target, &e.data)?;
        apply_mode(&target, e.mode);
        count += 1;
    }
    Ok(count)
}

fn apply_mode(path: &Path, mode: u16) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perm = fs::Permissions::from_mode((mode as u32) | 0o600);
        let _ = fs::set_permissions(path, perm);
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

fn gunzip(data: &[u8]) -> Vec<u8> {
    let mut dec = GzDecoder::new(data);
    let mut out = Vec::new();
    dec.read_to_end(&mut out).expect("gunzip read");
    out
}

fn dir_occupied(dir: &Path) -> Result<bool, crate::CrateSealError> {
    let mut rd = fs::read_dir(dir)?;
    Ok(rd.next().is_some())
}
