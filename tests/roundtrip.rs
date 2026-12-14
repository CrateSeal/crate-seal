//! Round-trip and edge-case tests for `crate-seal`.

use crate_seal::{pack_directory, peek, seal, seal_bytes, unseal, unseal_bytes, SealOptions, ScryptCost, UnsealOptions, DEFAULT_SCYPT};
use std::fs;
use std::path::Path;

fn test_dir() -> tempfile::TempDir {
    tempfile::tempdir().expect("tempdir")
}

fn write_sample(dir: &Path) {
    fs::write(dir.join("hello.txt"), b"Hello, crate-seal!").unwrap();
    let sub = dir.join("src");
    fs::create_dir_all(&sub).unwrap();
    fs::write(sub.join("main.rs"), b"fn main() {}\n").unwrap();
    fs::write(sub.join("util.js"), b"console.log(1)\n").unwrap();
}

#[test]
fn seal_and_unseal_roundtrip() {
    let src = test_dir();
    let out = test_dir();
    write_sample(src.path());

    let seal_file = out.path().join("lib.seal");
    seal(
        src.path(),
        &seal_file,
        SealOptions {
            password: Some("open-sesame".into()),
            scrypt: None,
        },
    )
    .unwrap();
    assert!(seal_file.exists());

    let restored = out.path().join("restored");
    let n = unseal(
        &seal_file,
        &restored,
        UnsealOptions {
            password: Some("open-sesame".into()),
            force: false,
        },
    )
    .unwrap();
    assert_eq!(n, 3);

    assert_eq!(fs::read(restored.join("hello.txt")).unwrap(), b"Hello, crate-seal!");
    assert_eq!(fs::read(restored.join("src/main.rs")).unwrap(), b"fn main() {}\n");
    assert_eq!(fs::read(restored.join("src/util.js")).unwrap(), b"console.log(1)\n");
}

#[test]
fn peek_lists_files() {
    let src = test_dir();
    let out = test_dir();
    write_sample(src.path());
    let seal_file = out.path().join("lib.seal");
    seal(
        src.path(),
        &seal_file,
        SealOptions { password: Some("pw".into()), scrypt: None },
    )
    .unwrap();

    let names = peek(&seal_file, "pw").unwrap();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(sorted, vec!["hello.txt", "src/main.rs", "src/util.js"]);
}

#[test]
fn wrong_password_fails_auth() {
    let src = test_dir();
    let out = test_dir();
    write_sample(src.path());
    let seal_file = out.path().join("lib.seal");
    seal(
        src.path(),
        &seal_file,
        SealOptions { password: Some("correct".into()), scrypt: None },
    )
    .unwrap();

    let err = unseal(
        &seal_file,
        &out.path().join("x"),
        UnsealOptions { password: Some("wrong".into()), force: false },
    )
    .unwrap_err();
    assert!(matches!(err, crate_seal::CrateSealError::AuthFailed), "got: {err}");
}

#[test]
fn non_empty_dest_requires_force() {
    let src = test_dir();
    let out = test_dir();
    write_sample(src.path());
    let seal_file = out.path().join("lib.seal");
    seal(
        src.path(),
        &seal_file,
        SealOptions { password: Some("pw".into()), scrypt: None },
    )
    .unwrap();

    let dest = out.path().join("dest");
    fs::create_dir_all(&dest).unwrap();
    fs::write(dest.join("existing.txt"), b"here").unwrap();

    let err = unseal(
        &seal_file,
        &dest,
        UnsealOptions { password: Some("pw".into()), force: false },
    )
    .unwrap_err();
    assert!(matches!(err, crate_seal::CrateSealError::Container(_)), "got: {err}");

    // With force it succeeds.
    unseal(
        &seal_file,
        &dest,
        UnsealOptions { password: Some("pw".into()), force: true },
    )
    .unwrap();
    assert!(dest.join("hello.txt").exists());
}

#[test]
fn unseal_bytes_matches_files() {
    let src = test_dir();
    write_sample(src.path());
    let sealed = seal_bytes(
        &pack_directory(src.path()).unwrap(),
        b"pw",
        &DEFAULT_SCYPT,
    )
    .unwrap();
    let _ = sealed;
    let archive = unseal_bytes(&sealed, "pw").unwrap();
    let mut rels: Vec<&str> = archive.entries.iter().map(|e| e.rel.as_str()).collect();
    rels.sort();
    assert_eq!(rels, vec!["hello.txt", "src/main.rs", "src/util.js"]);
}

#[test]
fn scrypt_cost_validation() {
    assert!(ScryptCost { n: 16384, r: 8, p: 1 }.validate().is_ok());
    assert!(ScryptCost { n: 1000, r: 8, p: 1 }.validate().is_err()); // not power of two
    assert!(ScryptCost { n: 16384, r: 33, p: 1 }.validate().is_err()); // r too big
    assert!(ScryptCost { n: 16384, r: 8, p: 17 }.validate().is_err()); // p too big
    assert!(ScryptCost { n: 512, r: 8, p: 1 }.validate().is_err()); // N too small
}

#[test]
fn seal_produces_different_bytes_each_time() {
    let src = test_dir();
    write_sample(src.path());
    let a = seal_bytes(&pack_directory(src.path()).unwrap(), b"pw", &DEFAULT_SCYPT).unwrap();
    let b = seal_bytes(&pack_directory(src.path()).unwrap(), b"pw", &DEFAULT_SCYPT).unwrap();
    assert_ne!(a, b, "random salt/iv should make each seal differ");
}

#[test]
fn not_a_seal_file_errors() {
    let out = test_dir();
    let f = out.path().join("junk.seal");
    fs::write(&f, b"this is not a seal file at all........").unwrap();
    let err = peek(&f, "pw").unwrap_err();
    assert!(matches!(err, crate_seal::CrateSealError::Container(_)), "got: {err}");
}
