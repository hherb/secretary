//! Crate-internal unit tests for `format_uuid_hyphenated`,
//! `verify_block_fingerprints` and the `Unlocker::DeviceSecret` open
//! path; the filesystem tests run against a tempdir copy of
//! `golden_vault_001`.

use std::path::{Path, PathBuf};

use crate::crypto::secret::SecretBytes;
use crate::vault::{Manifest, VaultError};

use super::*;

#[test]
fn format_uuid_hyphenated_zero() {
    let uuid = [0u8; 16];
    assert_eq!(
        format_uuid_hyphenated(&uuid),
        "00000000-0000-0000-0000-000000000000"
    );
}

#[test]
fn format_uuid_hyphenated_known_pattern() {
    // 0x1f 0x3a 0x4b 0x2c | 0x9d 0x8e | 0x4f 0x7a |
    // 0xb6 0xc5 | 0x1a 0x2b 0x3c 0x4d 0x5e 0x6f
    let uuid = [
        0x1f, 0x3a, 0x4b, 0x2c, 0x9d, 0x8e, 0x4f, 0x7a, 0xb6, 0xc5, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e,
        0x6f,
    ];
    assert_eq!(
        format_uuid_hyphenated(&uuid),
        "1f3a4b2c-9d8e-4f7a-b6c5-1a2b3c4d5e6f"
    );
}

// ------------------------------------------------------------------
// verify_block_fingerprints — C.1.1b D6 (Task 4 of the merge plan)
// ------------------------------------------------------------------
//
// These tests exercise the read-time fingerprint check that
// `open_vault` runs (through `session_state`) to detect
// partial-commit corruption. We materialise the `golden_vault_001`
// fixture into a tempdir per test so the corruption test can mutate
// block files without affecting the on-disk reference vector.

/// Materialise `core/tests/data/golden_vault_001` into a tempdir,
/// open it, and return `(folder, _tmp_guard, manifest)`.
///
/// Inline (rather than reusing `core/tests/fixtures/mod.rs`) so
/// lib-internal tests can exercise `pub(crate)` helpers without
/// crossing the integration-test boundary.
fn open_golden_vault_manifest_inline() -> (PathBuf, tempfile::TempDir, Manifest) {
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join("golden_vault_001");
    let tmp = secretary_test_utils::copy_dir_to_tempdir(&src);
    let dest = tmp.path().to_path_buf();

    let password = SecretBytes::new(read_golden_vault_001_password());
    let open = open_vault(&dest, Unlocker::Password(&password), None)
        .expect("open_vault must succeed on the golden fixture");
    (dest, tmp, open.manifest)
}

/// Read the master password from
/// `core/tests/data/golden_vault_001_inputs.json`. Mirrors the
/// integration-test fixture in `core/tests/fixtures/mod.rs` but
/// lives in-crate so the lib-internal tests do not depend on the
/// integration-test target.
fn read_golden_vault_001_password() -> Vec<u8> {
    #[derive(serde::Deserialize)]
    struct Inputs {
        password: String,
    }
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join("golden_vault_001_inputs.json");
    let raw =
        std::fs::read_to_string(&path).expect("golden_vault_001_inputs.json must be readable");
    let inputs: Inputs =
        serde_json::from_str(&raw).expect("golden_vault_001_inputs.json must be valid JSON");
    inputs.password.into_bytes()
}

#[test]
fn verify_block_fingerprints_ok_on_consistent_vault() {
    let (folder, _tmp, manifest) = open_golden_vault_manifest_inline();
    verify_block_fingerprints(&folder, &manifest, |_| false).expect("consistent vault must verify");
}

#[test]
fn verify_block_fingerprints_detects_corrupted_block() {
    let (folder, _tmp, manifest) = open_golden_vault_manifest_inline();
    let block_uuid = manifest.blocks[0].block_uuid;
    let block_path = folder.join(BLOCKS_SUBDIR).join(format!(
        "{}{}",
        format_uuid_hyphenated(&block_uuid),
        BLOCK_FILE_EXTENSION
    ));

    // Flip the final byte — the AEAD tag tail of the on-disk block
    // file. This always changes the BLAKE3 fingerprint regardless of
    // file size, which is what the manifest check is supposed to
    // notice.
    let mut bytes = std::fs::read(&block_path).expect("read block");
    *bytes
        .last_mut()
        .expect("golden block file must be non-empty") ^= 0xFF;
    std::fs::write(&block_path, &bytes).expect("write corrupted block");

    let err = verify_block_fingerprints(&folder, &manifest, |_| false)
        .expect_err("corrupted block must surface a typed mismatch");
    match err {
        VaultError::BlockFingerprintMismatch {
            block_uuid: got_uuid,
            expected,
            got,
        } => {
            assert_eq!(
                got_uuid, block_uuid,
                "uuid in error must match corrupted block"
            );
            assert_eq!(
                expected, manifest.blocks[0].fingerprint,
                "expected = manifest's recorded fingerprint"
            );
            assert_ne!(
                expected, got,
                "got must differ from expected on a corrupted block"
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

/// #350/#88: a missing block file surfaces as the UUID-tagged
/// `BlockFileMissing`, not an anonymous `Io(NotFound)`. Other I/O
/// failures (permissions, etc.) still surface as `VaultError::Io`.
#[test]
fn verify_block_fingerprints_missing_block_is_typed() {
    let (folder, _tmp, manifest) = open_golden_vault_manifest_inline();
    let block_uuid = manifest.blocks[0].block_uuid;
    let block_path = folder.join(BLOCKS_SUBDIR).join(format!(
        "{}{}",
        format_uuid_hyphenated(&block_uuid),
        BLOCK_FILE_EXTENSION
    ));
    std::fs::remove_file(&block_path).expect("remove block file");

    let err = verify_block_fingerprints(&folder, &manifest, |_| false)
        .expect_err("missing block file must surface an error");
    match err {
        VaultError::BlockFileMissing { block_uuid: got } => {
            assert_eq!(got, block_uuid, "error must carry the failing uuid");
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

// ------------------------------------------------------------------
// Unlocker::DeviceSecret — B.2 Task 1
// ------------------------------------------------------------------

/// Build a complete on-disk vault in a fresh tempdir from the
/// `golden_vault_001` fixture (copy to tempdir so mutations don't
/// affect the tracked KAT), open it via password to confirm the
/// baseline, then enrol a device and assert that
/// `Unlocker::DeviceSecret` recovers the same IBK, user_uuid, and
/// vector_clock as `Unlocker::Password`.
#[test]
fn open_vault_with_device_secret_matches_password_open() {
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join("golden_vault_001");
    let tmp = secretary_test_utils::copy_dir_to_tempdir(&src);
    let dest = tmp.path().to_path_buf();

    let password = SecretBytes::new(read_golden_vault_001_password());

    // Baseline: open via password to collect reference values.
    let pw_open = open_vault(&dest, Unlocker::Password(&password), None)
        .expect("password open must succeed on golden fixture");

    // Enrol a device using a seeded RNG for determinism.
    let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
    let enrolled = crate::vault::device_slot::add_device_slot(&dest, &password, &mut rng)
        .expect("add_device_slot must succeed with the correct password");

    // Open via the new DeviceSecret path.
    let ds_open = open_vault(
        &dest,
        Unlocker::DeviceSecret {
            device_uuid: &enrolled.device_uuid,
            secret: &enrolled.device_secret,
        },
        None,
    )
    .expect("open_vault via DeviceSecret must succeed");

    // All three observable outputs must be equal to the password-open.
    assert_eq!(
        ds_open.identity_block_key.expose(),
        pw_open.identity_block_key.expose(),
        "IBK from DeviceSecret open must equal IBK from password open"
    );
    assert_eq!(
        ds_open.identity.user_uuid, pw_open.identity.user_uuid,
        "user_uuid must be preserved across unlock paths"
    );
    assert_eq!(
        ds_open.manifest.vector_clock, pw_open.manifest.vector_clock,
        "vector_clock must be the same regardless of unlock path"
    );
}

/// Build a vault on disk with no enrolled device, then call
/// `open_vault` with `Unlocker::DeviceSecret` for an arbitrary
/// device_uuid that was never enrolled.  Expect the typed
/// `VaultError::DeviceSlotNotFound` — not a generic I/O error.
#[test]
fn open_vault_with_device_secret_absent_slot_is_device_slot_not_found() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join("golden_vault_001");
    let tmp = secretary_test_utils::copy_dir_to_tempdir(&src);
    let dest = tmp.path().to_path_buf();

    // No device has been enrolled — devices/ directory is absent.
    let absent_uuid = [0xABu8; 16];
    let dummy_secret = SecretBytes::new(vec![0u8; 32]);

    let err = open_vault(
        &dest,
        Unlocker::DeviceSecret {
            device_uuid: &absent_uuid,
            secret: &dummy_secret,
        },
        None,
    )
    .expect_err("absent device slot must return an error");

    assert!(
        matches!(err, VaultError::DeviceSlotNotFound),
        "expected VaultError::DeviceSlotNotFound, got {err:?}"
    );
}
