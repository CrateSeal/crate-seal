//! Binary formats for `crate-seal`.
//!
//! A `.seal` file is a *container*: a header describing the KDF, a random
//! salt, a random IV, an authentication tag, and the AES-256-GCM ciphertext.
//! Decrypted, the ciphertext is a gzip-compressed *archive* of files.

/// Magic bytes identifying a `crate-seal` container.
pub const CONTAINER_MAGIC: [u8; 4] = *b"CSL1";
/// Container format version.
pub const CONTAINER_VERSION: u8 = 1;
/// KDF identifier: 1 = scrypt.
pub const KDF_SCRYPT: u8 = 1;

/// Magic bytes identifying the inner archive.
pub const ARCHIVE_MAGIC: [u8; 4] = *b"CSA1";
/// Archive format version.
pub const ARCHIVE_VERSION: u8 = 1;

/// Length of the scrypt salt, in bytes.
pub const SALT_LEN: usize = 16;
/// Length of the AES-GCM IV, in bytes.
pub const IV_LEN: usize = 12;
/// Length of the AES-GCM authentication tag, in bytes.
pub const TAG_LEN: usize = 16;
/// Length of the derived AES-256 key, in bytes.
pub const KEY_LEN: usize = 32;

/// scrypt cost parameters. `N` must be a power of two in `1024..=1048576`,
/// `r` in `1..=32`, `p` in `1..=16`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScryptCost {
    /// The scrypt `N` (CPU/memory cost).
    pub n: u32,
    /// The scrypt `r` (block size).
    pub r: u32,
    /// The scrypt `p` (parallelism).
    pub p: u32,
}

/// The default scrypt cost: `{ n: 16384, r: 8, p: 1 }`.
pub const DEFAULT_SCYPT: ScryptCost = ScryptCost {
    n: 16384,
    r: 8,
    p: 1,
};

impl ScryptCost {
    /// Validate the parameters, returning an error message if they are out of
    /// range. `N` must be a power of two in `1024..=1048576`, `r` in
    /// `1..=32`, `p` in `1..=16`.
    pub fn validate(&self) -> std::result::Result<(), String> {
        let is_pow2 = |x: u32| x != 0 && (x & (x - 1)) == 0;
        if !(1024..=1048576).contains(&self.n) || !is_pow2(self.n) {
            return Err("scrypt N must be a power of two from 1024 through 1048576".into());
        }
        if !(1..=32).contains(&self.r) {
            return Err("scrypt r must be an integer from 1 through 32".into());
        }
        if !(1..=16).contains(&self.p) {
            return Err("scrypt p must be an integer from 1 through 16".into());
        }
        Ok(())
    }
}

/// A single file entry inside the archive.
#[derive(Debug, Clone)]
pub struct ArchiveEntry {
    /// Path relative to the source directory, using `/` separators.
    pub rel: String,
    /// File contents.
    pub data: Vec<u8>,
    /// Unix permission bits (low 9 bits), or 0 if unknown.
    pub mode: u16,
}

/// The decrypted archive: a header plus an ordered list of entries.
#[derive(Debug, Clone)]
pub struct Archive {
    /// The files in the archive.
    pub entries: Vec<ArchiveEntry>,
}

// --- byte readers / writers ------------------------------------------------

struct Reader<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, at: 0 }
    }
    fn take(&mut self, n: usize, what: &str) -> std::result::Result<&'a [u8], String> {
        if self.buf.len() - self.at < n {
            return Err(format!("truncated: missing {what}"));
        }
        let start = self.at;
        self.at += n;
        Ok(&self.buf[start..start + n])
    }
    fn magic4(&mut self, what: &str) -> std::result::Result<[u8; 4], String> {
        let b = self.take(4, what)?;
        Ok([b[0], b[1], b[2], b[3]])
    }
    fn u8(&mut self, what: &str) -> std::result::Result<u8, String> {
        let b = self.take(1, what)?;
        Ok(b[0])
    }
    fn u16(&mut self, what: &str) -> std::result::Result<u16, String> {
        let b = self.take(2, what)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self, what: &str) -> std::result::Result<u32, String> {
        let b = self.take(4, what)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn bytes(&mut self, n: usize, what: &str) -> std::result::Result<&'a [u8], String> {
        self.take(n, what)
    }
    fn rest(&self) -> &'a [u8] {
        &self.buf[self.at..]
    }
    fn at_eof(&self) -> bool {
        self.at == self.buf.len()
    }
}

/// Serialize an archive into its on-disk byte form.
pub fn archive_to_bytes(archive: &Archive) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&ARCHIVE_MAGIC);
    out.push(ARCHIVE_VERSION);
    out.extend_from_slice(&(archive.entries.len() as u32).to_le_bytes());

    for e in &archive.entries {
        let path = e.rel.as_bytes();
        if path.len() > u16::MAX as usize {
            // Caller should have caught this; truncate the length field.
            panic!("path too long to archive: {}", e.rel);
        }
        out.extend_from_slice(&(path.len() as u16).to_le_bytes());
        out.extend_from_slice(path);
        out.extend_from_slice(&e.mode.to_le_bytes());
        out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&e.data);
    }
    out
}

/// Parse an archive from its on-disk byte form, validating every path.
pub fn archive_from_bytes(buf: &[u8]) -> std::result::Result<Archive, String> {
    let mut r = Reader::new(buf);
    let magic = r.magic4("archive magic").map_err(|e| format!("invalid archive: {e}"))?;
    if magic != ARCHIVE_MAGIC {
        return Err("invalid archive: bad magic".into());
    }
    let version = r.u8("archive version")?;
    if version != ARCHIVE_VERSION {
        return Err(format!("unsupported archive version: {version}"));
    }
    let count = r.u32("file count")? as usize;

    let mut entries = Vec::with_capacity(count.min(65536));
    for _ in 0..count {
        let path_len = r.u16("path length")? as usize;
        let path = r.bytes(path_len, "path")?.to_vec();
        let path = String::from_utf8(path).map_err(|_| "archive path is not UTF-8".to_string())?;
        let mode = r.u16("mode")?;
        let size = r.u32("size")? as usize;
        let data = r.bytes(size, "contents")?.to_vec();
        validate_rel_path(&path)?;
        entries.push(ArchiveEntry { rel: path, data, mode });
    }

    if !r.at_eof() {
        return Err("archive has trailing bytes".into());
    }
    Ok(Archive { entries })
}

/// Serialize the container header (everything before the salt) into bytes.
pub fn container_header_bytes(cost: &ScryptCost, salt: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(19 + salt.len());
    out.extend_from_slice(&CONTAINER_MAGIC);
    out.push(CONTAINER_VERSION);
    out.push(KDF_SCRYPT);
    out.extend_from_slice(&cost.n.to_le_bytes());
    out.extend_from_slice(&cost.r.to_le_bytes());
    out.extend_from_slice(&cost.p.to_le_bytes());
    out.push(salt.len() as u8);
    out.extend_from_slice(salt);
    out
}

/// Parse a container header, returning the cost, salt, IV, tag and ciphertext.
pub fn container_parse(
    buf: &[u8],
) -> std::result::Result<(ScryptCost, Box<[u8]>, Box<[u8]>, Box<[u8]>, &[u8]), String> {
    if buf.len() < 19 + SALT_LEN + IV_LEN + TAG_LEN {
        return Err("not a crate-seal file (too short)".into());
    }
    let mut r = Reader::new(buf);
    let magic = r.magic4("container magic")?;
    if magic != CONTAINER_MAGIC {
        return Err("not a crate-seal file: bad magic".into());
    }
    let version = r.u8("container version")?;
    if version != CONTAINER_VERSION {
        return Err(format!("unsupported container version: {version}"));
    }
    let kdf = r.u8("kdf id")?;
    if kdf != KDF_SCRYPT {
        return Err(format!("unsupported key derivation: {kdf}"));
    }
    let n = r.u32("scrypt N")?;
    let r_param = r.u32("scrypt r")?;
    let p = r.u32("scrypt p")?;
    let cost = ScryptCost { n, r: r_param, p };
    cost.validate().map_err(|e| format!("invalid scrypt cost: {e}"))?;

    let salt_len = r.u8("salt length")? as usize;
    if !(8..=64).contains(&salt_len) {
        return Err(format!("invalid salt length: {salt_len}"));
    }
    let salt = r.bytes(salt_len, "salt")?.to_vec().into_boxed_slice();
    let iv = r.bytes(IV_LEN, "iv")?.to_vec().into_boxed_slice();
    let tag = r.bytes(TAG_LEN, "tag")?.to_vec().into_boxed_slice();
    let ciphertext = r.rest();
    Ok((cost, salt, iv, tag, ciphertext))
}

/// Validate that a relative path is safe to extract into a destination.
pub fn validate_rel_path(rel: &str) -> std::result::Result<(), String> {
    if rel.is_empty() || rel.contains('\0') {
        return Err(format!("archive entry has an invalid path: {rel:?}"));
    }
    if rel.starts_with('/') || rel.starts_with("\\") {
        return Err(format!("unsafe archive path: {rel}"));
    }
    for part in rel.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(format!("unsafe archive path: {rel}"));
        }
    }
    Ok(())
}
