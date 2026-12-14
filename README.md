# crate-seal

Seal a directory into one password-protected `.seal` file. Later, unseal that
file back into a directory — or peek at its file list without writing anything.

`crate-seal` keeps a crate (any folder of source files) encrypted on disk or
in an artifact store. Anyone who has the file and the password can read the
source. It does not hide code from someone you have already given the password
to.

- **Pure Rust** — no `unsafe`, no C toolchain.
- **No runtime dependencies beyond the crypto core** — scrypt + AES-256-GCM +
  gzip, all from crates.io.
- **Self-describing file format** — the `.seal` file records the scrypt cost,
  a random salt, a random IV, the auth tag, and the ciphertext. Sealing the
  same directory twice produces different bytes.

Source: <https://github.com/CrateSeal/crate-seal> · Published as
[`crate-seal`](https://crates.io/crates/crate-seal).

## Install

```bash
cargo add crate-seal
```

or, for the CLI:

```bash
cargo install crate-seal
```

## Library

```rust
use crate_seal::{seal, unseal, peek, SealOptions, UnsealOptions};
use std::path::Path;

// Seal a directory into one file.
seal(
    Path::new("./my-lib"),
    Path::new("./my-lib.seal"),
    SealOptions {
        password: Some("open-sesame".into()),
        scrypt: None, // use the default cost
    },
)?;

// Peek at the file list (decrypts, does not write).
let names = peek(Path::new("./my-lib.seal"), "open-sesame")?;

// Unseal back into a directory.
unseal(
    Path::new("./my-lib.seal"),
    Path::new("./restored"),
    UnsealOptions {
        password: Some("open-sesame".into()),
        force: true, // replace if the destination already has files
    },
)?;
```

## CLI

```bash
# Seal a directory into a .seal file
crate-seal seal ./my-lib -o my-lib.seal -p "open-sesame"

# List the files inside a .seal file (does not write)
crate-seal peek my-lib.seal -p "open-sesame"

# Unseal back into a directory
crate-seal unseal my-lib.seal -o ./restored -p "open-sesame" --force
```

Password lookup order (CLI):

1. The `-p` / `--password` flag.
2. The `CRATE_SEAL_PASSWORD` environment variable.

The CLI never reads the password from stdin; pass it as a flag or set the
environment variable.

## File format

A `.seal` file is a container:

```
+------------------------------------+
|  4 bytes  magic "CSL1"             |
|  1 byte   container version        |
|  1 byte   KDF id (1 = scrypt)      |
|  4 bytes  scrypt N (LE)            |
|  4 bytes  scrypt r (LE)            |
|  4 bytes  scrypt p (LE)            |
|  1 byte   salt length (8..=64)     |
|  N bytes  salt                     |
|  12 bytes IV                       |
|  16 bytes auth tag                 |
|  M bytes ciphertext (AES-256-GCM)  |
+------------------------------------+
```

The ciphertext is a gzip-compressed **archive**:

```
+------------------------------------+
|  4 bytes  magic "CSA1"             |
|  1 byte   archive version          |
|  4 bytes  file count (LE)          |
|  for each file:                    |
|    2 bytes  path length (LE)       |
|    N bytes  path (UTF-8, "/")      |
|    2 bytes  unix mode bits (LE)    |
|    4 bytes  data length (LE)       |
|    M bytes  file contents          |
+------------------------------------+
```

Symbolic links are skipped, empty directories are not stored, and every path
is validated to stay inside the destination directory.

## Security

- The key is derived with scrypt (memory-hard, resists brute force).
- The default cost is `{ N: 16384, r: 8, p: 1 }`. Adjust with `ScryptCost`
  (or `--scrypt N,r,p`) to change the work factor.
- AES-256-GCM provides authenticated encryption: a wrong password or a
  truncated file is detected, not silently mis-decrypted.
- The password is never written to the file.

## License

MIT OR Apache-2.0. See `LICENSE-MIT` and `LICENSE-APACHE`.
