//! Unit tests for `create.rs`'s private `ensure_empty_directory`.

use super::*;

#[test]
fn ensure_empty_directory_rejects_nonexistent_path() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("does-not-exist");
    let err = ensure_empty_directory(&missing).expect_err("missing dir must error");
    assert!(matches!(err, VaultError::Io { .. }));
}

#[test]
fn ensure_empty_directory_rejects_nonempty_path() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("junk"), b"hi").unwrap();
    let err = ensure_empty_directory(dir.path()).expect_err("nonempty dir must error");
    assert!(matches!(err, VaultError::Io { context, .. } if context.contains("not empty")));
}

#[test]
fn ensure_empty_directory_rejects_file_path() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("a-regular-file");
    std::fs::write(&file, b"x").unwrap();
    let err = ensure_empty_directory(&file).expect_err("file path must error");
    assert!(matches!(err, VaultError::Io { context, .. } if context.contains("not a directory")));
}

#[test]
fn ensure_empty_directory_accepts_empty_tempdir() {
    let dir = tempfile::tempdir().unwrap();
    ensure_empty_directory(dir.path()).expect("empty tempdir must succeed");
}
