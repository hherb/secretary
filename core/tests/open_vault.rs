//! Integration tests for `secretary_core::vault::open_vault` —
//! Task 11 of PR-B. Each test creates a vault first via the shared
//! fast-KDF helper (`fast_vault`), then exercises the full
//! `open_vault` orchestrator: read on-disk metadata → unlock →
//! verify-then-decrypt manifest → optional §10 rollback check.
//!
//! The fast-KDF helper bypasses the v1 Argon2id floor enforced by
//! the public `create_vault` entry point, so the round-trip cost
//! is dominated by ML-DSA-65 sign/verify (a few ms) rather than
//! Argon2id (seconds at the v1 floor). All tests are deterministic
//! by construction: a seeded `ChaCha20Rng` drives the orchestrator,
//! the password / mnemonic are fixed, and the on-disk byte shape
//! matches the production `create_vault`.

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use secretary_test_utils::copy_dir_recursive;

use secretary_core::crypto::secret::SecretBytes;
use secretary_core::unlock;
use secretary_core::vault::{
    open_vault, ManifestError, OpenVault, Unlocker, VaultError, VectorClockEntry, BLOCKS_SUBDIR,
    BLOCK_FILE_EXTENSION,
};

mod fast_vault;
mod fixtures;

use fast_vault::make_fast_vault;

// ---------------------------------------------------------------------------
// Fixture helpers. The vault comes from the shared `fast_vault` builder.
// ---------------------------------------------------------------------------

/// Read the user_uuid out of the unlocked identity bundle without
/// replaying an open. Tests that assert "the round-trip preserved the
/// owner UUID" use this against a fresh password unlock done outside
/// `open_vault` so the assertion is independent of the orchestrator
/// under test.
fn read_owner_uuid_via_password(folder: &Path, password: &SecretBytes) -> [u8; 16] {
    let vt_bytes = fs::read(folder.join("vault.toml")).unwrap();
    let bundle_bytes = fs::read(folder.join("identity.bundle.enc")).unwrap();
    let opened = unlock::open_with_password(&vt_bytes, &bundle_bytes, password).unwrap();
    opened.identity.user_uuid
}

// ---------------------------------------------------------------------------
// 1. Round-trip via password unlocker
// ---------------------------------------------------------------------------

#[test]
fn open_vault_password_round_trip() {
    let (dir, _mnemonic, pw) = make_fast_vault(1, b"hunter2", "Alice");

    let expected_owner_uuid = read_owner_uuid_via_password(dir.path(), &pw);

    let opened: OpenVault =
        open_vault(dir.path(), Unlocker::Password(&pw), None).expect("open_vault");

    assert_eq!(opened.identity.user_uuid, expected_owner_uuid);
    assert_eq!(opened.owner_card.contact_uuid, expected_owner_uuid);
    assert_eq!(opened.manifest.owner_user_uuid, expected_owner_uuid);
    assert_eq!(opened.manifest.manifest_version, 1);
    assert!(
        opened.manifest.blocks.is_empty(),
        "fresh vault has no blocks"
    );
    assert!(
        opened.manifest.trash.is_empty(),
        "fresh vault has empty trash"
    );
    assert!(
        opened.manifest.vector_clock.is_empty(),
        "fresh vault has empty vector_clock"
    );
    assert!(
        opened.manifest.unknown.is_empty(),
        "no forward-compat unknowns yet"
    );

    // The IBK returned by open_vault must equal the one a separate
    // unlock pass produces — invariant of the orchestrator.
    let vt_bytes = fs::read(dir.path().join("vault.toml")).unwrap();
    let bundle_bytes = fs::read(dir.path().join("identity.bundle.enc")).unwrap();
    let direct = unlock::open_with_password(&vt_bytes, &bundle_bytes, &pw).unwrap();
    assert_eq!(
        opened.identity_block_key.expose(),
        direct.identity_block_key.expose(),
        "IBK from open_vault must match the IBK from a direct unlock"
    );
}

// ---------------------------------------------------------------------------
// 2. Round-trip via recovery-mnemonic unlocker
// ---------------------------------------------------------------------------

#[test]
fn open_vault_recovery_round_trip() {
    let (dir, mnemonic, pw) = make_fast_vault(2, b"hunter2", "Alice");

    let expected_owner_uuid = read_owner_uuid_via_password(dir.path(), &pw);
    let phrase = mnemonic.phrase().to_string();

    let opened = open_vault(dir.path(), Unlocker::Recovery(&phrase), None).expect("open_vault");

    assert_eq!(opened.identity.user_uuid, expected_owner_uuid);
    assert_eq!(opened.owner_card.contact_uuid, expected_owner_uuid);
    assert_eq!(opened.manifest.owner_user_uuid, expected_owner_uuid);
    assert!(opened.manifest.blocks.is_empty());
    assert!(opened.manifest.trash.is_empty());

    // The IBK derived via the recovery path must equal the IBK derived
    // via the password path — both unlock paths recover the same key.
    let vt_bytes = fs::read(dir.path().join("vault.toml")).unwrap();
    let bundle_bytes = fs::read(dir.path().join("identity.bundle.enc")).unwrap();
    let direct = unlock::open_with_password(&vt_bytes, &bundle_bytes, &pw).unwrap();
    assert_eq!(
        opened.identity_block_key.expose(),
        direct.identity_block_key.expose(),
    );
}

// ---------------------------------------------------------------------------
// 3. Wrong password is rejected with the wrapped unlock error
// ---------------------------------------------------------------------------

#[test]
fn open_vault_wrong_password_rejected() {
    let (dir, _mnemonic, _pw) = make_fast_vault(3, b"hunter2", "Alice");

    let bad = SecretBytes::new(b"definitely-not-the-password".to_vec());
    let err = open_vault(dir.path(), Unlocker::Password(&bad), None)
        .expect_err("wrong password must reject");

    assert!(
        matches!(
            err,
            VaultError::Unlock(unlock::UnlockError::WrongPasswordOrCorrupt)
        ),
        "expected Unlock(WrongPasswordOrCorrupt), got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// 4. Wrong recovery mnemonic is rejected with the wrapped unlock error
// ---------------------------------------------------------------------------

#[test]
fn open_vault_wrong_recovery_words_rejected() {
    let (dir, _mnemonic, _pw) = make_fast_vault(4, b"hunter2", "Alice");

    // A valid-checksum mnemonic that does not belong to this vault.
    let mut other_rng = ChaCha20Rng::from_seed([99u8; 32]);
    let other = unlock::mnemonic::generate(&mut other_rng);
    let phrase = other.phrase().to_string();

    let err = open_vault(dir.path(), Unlocker::Recovery(&phrase), None)
        .expect_err("wrong mnemonic must reject");

    assert!(
        matches!(
            err,
            VaultError::Unlock(unlock::UnlockError::WrongMnemonicOrCorrupt)
        ),
        "expected Unlock(WrongMnemonicOrCorrupt), got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// 5. Tampered manifest signature suffix → manifest signature failure
// ---------------------------------------------------------------------------

#[test]
fn open_vault_tampered_manifest_signature_rejected() {
    let (dir, _mnemonic, pw) = make_fast_vault(5, b"hunter2", "Alice");

    let manifest_path = dir.path().join("manifest.cbor.enc");
    let mut bytes = fs::read(&manifest_path).unwrap();
    // Flip the last byte — that lives inside the §4.1 sig_pq tail.
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    fs::write(&manifest_path, &bytes).unwrap();

    let err = open_vault(dir.path(), Unlocker::Password(&pw), None)
        .expect_err("tampered signature must reject");

    // Either Ed25519 or ML-DSA-65 half can surface depending on which
    // byte was flipped; both are valid outcomes for "verify-before-
    // decrypt rejected the envelope".
    assert!(
        matches!(
            err,
            VaultError::Manifest(ManifestError::Ed25519SignatureInvalid)
                | VaultError::Manifest(ManifestError::MlDsa65SignatureInvalid)
        ),
        "expected manifest signature failure, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// 6. Tampered AEAD ciphertext → manifest signature failure
//    (the signature covers magic..aead_tag, so a flipped ct byte
//    breaks the signature first — verify-before-decrypt discipline.)
// ---------------------------------------------------------------------------

#[test]
fn open_vault_tampered_aead_rejected() {
    let (dir, _mnemonic, pw) = make_fast_vault(6, b"hunter2", "Alice");

    // Decode the on-disk envelope to find the absolute byte offset of
    // the first ciphertext byte. §4.1 layout up to and including
    // aead_ct_len: header(42) + aead_nonce(24) + aead_ct_len(4) = 70.
    // Flip the byte at offset 70 — that is the first byte of aead_ct.
    let manifest_path = dir.path().join("manifest.cbor.enc");
    let mut bytes = fs::read(&manifest_path).unwrap();
    bytes[70] ^= 0x01;
    fs::write(&manifest_path, &bytes).unwrap();

    let err = open_vault(dir.path(), Unlocker::Password(&pw), None)
        .expect_err("tampered ciphertext must reject");

    // The signature covers magic..aead_tag inclusive, so a tampered
    // aead_ct byte breaks the signature *before* AEAD ever sees the
    // body — that's the verify-before-decrypt invariant. Either half
    // can fire depending on which signature subsystem hits its
    // mismatch first; both are correct outcomes.
    assert!(
        matches!(
            err,
            VaultError::Manifest(ManifestError::Ed25519SignatureInvalid)
                | VaultError::Manifest(ManifestError::MlDsa65SignatureInvalid)
        ),
        "expected manifest signature failure, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// 7. Missing manifest.cbor.enc → VaultError::Io
// ---------------------------------------------------------------------------

#[test]
fn open_vault_missing_manifest_file_rejected() {
    let (dir, _mnemonic, pw) = make_fast_vault(7, b"hunter2", "Alice");

    fs::remove_file(dir.path().join("manifest.cbor.enc")).unwrap();

    let err = open_vault(dir.path(), Unlocker::Password(&pw), None)
        .expect_err("missing manifest must reject");

    assert!(
        matches!(err, VaultError::Io { context, .. } if context.contains("manifest.cbor.enc")),
        "expected Io for missing manifest, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// 8. Rollback rejection — local clock dominates the (empty) incoming clock.
// ---------------------------------------------------------------------------

#[test]
fn open_vault_rollback_rejected() {
    let (dir, _mnemonic, pw) = make_fast_vault(8, b"hunter2", "Alice");

    // The fresh manifest has an empty vector_clock. Any local clock
    // with a positive counter strictly dominates the empty incoming
    // clock per §10's `is_rollback`.
    let local: Vec<VectorClockEntry> = vec![VectorClockEntry {
        device_uuid: [0xab; 16],
        counter: 1,
    }];

    let err = open_vault(dir.path(), Unlocker::Password(&pw), Some(&local))
        .expect_err("local-dominates-incoming must trigger rollback");

    match err {
        VaultError::Rollback {
            local_clock,
            incoming_clock,
        } => {
            assert_eq!(local_clock, local);
            assert!(
                incoming_clock.is_empty(),
                "fresh vault's incoming_clock must be empty, got {incoming_clock:?}"
            );
        }
        other => panic!("expected VaultError::Rollback, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 9. Rollback skipped when local_highest_clock is None.
// ---------------------------------------------------------------------------

#[test]
fn open_vault_rollback_skipped_when_local_clock_none() {
    let (dir, _mnemonic, pw) = make_fast_vault(9, b"hunter2", "Alice");

    // Same fresh vault as the rollback test, but with `None` for the
    // local highest-seen clock. The orchestrator must not run the
    // rollback check, so the open succeeds.
    let opened = open_vault(dir.path(), Unlocker::Password(&pw), None)
        .expect("open succeeds when local_highest_clock is None");
    assert!(opened.manifest.vector_clock.is_empty());
}

// ---------------------------------------------------------------------------
// 10. C.1.1b D6 — block fingerprint mismatch surfaces as a typed error.
// ---------------------------------------------------------------------------
//
// Uses the `#[doc(hidden)] pub` `BLOCKS_SUBDIR` / `BLOCK_FILE_EXTENSION`
// re-exports from `secretary_core::vault` (imported at the top of this
// file) so the on-disk filename convention is single-sourced from the
// production constants the orchestrators write block files with.

/// Wires `verify_block_fingerprints` into the `open_vault` read path
/// (closing C.1.1b D6 — the partial-commit visibility gap).
///
/// Copies `tests/data/golden_vault_001/` to a fresh tempdir, flips
/// the last byte of the first on-disk block file, and asserts that
/// `open_vault` now refuses to return an `OpenVault` and instead
/// surfaces a typed [`VaultError::BlockFingerprintMismatch`]. Without
/// the wiring `open_vault` would succeed (manifest signature is still
/// valid; the corruption only changes the per-block bytes), masking
/// the partial commit until a downstream caller hits the AEAD failure.
#[test]
fn open_vault_rejects_corrupted_block_file() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dest = tmp.path().to_path_buf();
    copy_dir_recursive(std::path::Path::new("tests/data/golden_vault_001"), &dest);

    // Pick the first `<uuid>.cbor.enc` block file under the blocks
    // subdir by enumerating directly — open_vault would normally
    // surface the UUID via the manifest, but we need to corrupt
    // before opening. Sort to make the choice deterministic across
    // platforms with non-deterministic readdir ordering.
    let blocks_dir = dest.join(BLOCKS_SUBDIR);
    let mut block_files: Vec<_> = fs::read_dir(&blocks_dir)
        .expect("read_dir blocks")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.ends_with(BLOCK_FILE_EXTENSION))
                .unwrap_or(false)
        })
        .collect();
    block_files.sort();
    let target = block_files
        .first()
        .expect("golden_vault_001 must have at least one block file");

    let mut bytes = fs::read(target).expect("read block");
    // Defensive idiom (cheaper to read than `bytes.len() - 1`); the
    // golden block file is non-empty by construction.
    *bytes
        .last_mut()
        .expect("golden block file must be non-empty") ^= 0xFF;
    fs::write(target, &bytes).expect("write corrupted block");

    let password = fixtures::golden_vault_001_password();
    let err = open_vault(&dest, Unlocker::Password(&password), None)
        .expect_err("expected BlockFingerprintMismatch on corrupted block");

    match err {
        VaultError::BlockFingerprintMismatch {
            block_uuid: _,
            expected,
            got,
        } => {
            assert_ne!(
                expected, got,
                "expected and got fingerprints must differ on a real mismatch",
            );
        }
        other => panic!("expected BlockFingerprintMismatch, got {other:?}"),
    }
}
