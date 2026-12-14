//! crate-seal
//!
//! Seal a directory into one password-protected binary file, then unseal it
//! back into a directory later. The file is safe to store on disk, in an
//! artifact store, or to ship with a release.
//!
//! Anyone who has the file and the password can read the source. It does not
//! hide code from someone you have already given the password to.
//!
//! # How it works
//!
//! 1. The source directory is walked and packed into a small binary archive.
//! 2. The archive is gzip-compressed.
//! 3. A 256-bit key is derived from the password with scrypt.
//! 4. The compressed archive is encrypted with AES-256-GCM.
//! 5. Header + salt + IV + auth tag + ciphertext are written to the file.
//!
//! The password is never stored in the file. Because the salt and IV are
//! random, sealing the same directory twice produces different bytes.
//!
//! # Library
//!
//! ```no_run
//! use crate_seal::{seal, unseal, SealOptions, UnsealOptions};
//! use std::path::Path;
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//!
//! seal(
//!     Path::new("./my-lib"),
//!     Path::new("./my-lib.seal"),
//!     SealOptions {
//!         password: Some("open-sesame".into()),
//!         scrypt: None, // default cost
//!     },
//! )?;
//!
//! unseal(
//!     Path::new("./my-lib.seal"),
//!     Path::new("./restored"),
//!     UnsealOptions {
//!         password: Some("open-sesame".into()),
//!         force: false,
//!     },
//! )?;
//! # Ok(())
//! # }
//! ```
//!
//! # CLI
//!
//! ```bash
//! crate-seal seal ./my-lib -o my-lib.seal
//! crate-seal unseal my-lib.seal -o ./restored
//! ```

mod crypto;
mod format;
mod kdf;
mod open;
mod seal;

pub use format::{
    validate_rel_path, Archive, ArchiveEntry, ScryptCost, CONTAINER_MAGIC, CONTAINER_VERSION,
    DEFAULT_SCYPT,
};
pub use kdf::derive_key;
pub use open::{peek, unseal, unseal_bytes, UnsealOptions};
pub use seal::{pack_directory, seal, seal_bytes, SealOptions};

/// The `crate-seal` error type.
#[derive(Debug, thiserror::Error)]
pub enum CrateSealError {
    /// A file on disk could not be read or written.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    /// A `.seal` file is malformed (bad magic, version, or length).
    #[error("{0}")]
    Container(String),

    /// The inner archive is malformed (bad path, bad length, etc.).
    #[error("{0}")]
    Archive(String),

    /// AES-GCM authentication failed (wrong password or corrupted file).
    #[error("authentication failed — wrong password or corrupted file")]
    AuthFailed,

    /// A scrypt parameter was out of range.
    #[error("{0}")]
    Scrypt(String),
}

/// A `Result` alias that uses [`CrateSealError`].
pub type Result<T> = std::result::Result<T, CrateSealError>;
