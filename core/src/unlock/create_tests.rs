//! Create/open round-trip tests for `unlock` (#811 moved them out of
//! `unlock/mod.rs`; the module keeps its old name, so test names are
//! unchanged).

use super::*;
use crate::crypto::kdf::Argon2idParams;
use crate::crypto::secret::SecretBytes;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

#[test]
fn create_then_open_with_password_roundtrips() {
    let mut rng = ChaCha20Rng::from_seed([7u8; 32]);
    let password = SecretBytes::new(b"hunter2".to_vec());
    let params = Argon2idParams::new(8, 1, 1);
    let v = create_vault_unchecked(&password, "Alice", 0, params, &mut rng).unwrap();

    let opened =
        open_with_password(&v.vault_toml_bytes, &v.identity_bundle_bytes, &password).expect("open");
    assert_eq!(
        opened.identity_block_key.expose(),
        v.identity_block_key.expose()
    );
    assert_eq!(opened.identity.user_uuid, v.identity.user_uuid);
    assert_eq!(opened.identity.display_name, v.identity.display_name);
    assert_eq!(
        opened.identity.x25519_sk.expose(),
        v.identity.x25519_sk.expose()
    );
}

#[test]
fn open_with_wrong_password_returns_wrong_password_or_corrupt() {
    let mut rng = ChaCha20Rng::from_seed([8u8; 32]);
    let password = SecretBytes::new(b"hunter2".to_vec());
    let params = Argon2idParams::new(8, 1, 1);
    let v = create_vault_unchecked(&password, "Alice", 0, params, &mut rng).unwrap();

    let bad = SecretBytes::new(b"hunter3".to_vec());
    let err = open_with_password(&v.vault_toml_bytes, &v.identity_bundle_bytes, &bad).unwrap_err();
    assert!(matches!(err, UnlockError::WrongPasswordOrCorrupt));
}

#[test]
fn create_vault_rejects_sub_floor_argon2_params() {
    // The safe create_vault entry point must refuse params below the
    // §1.2 v1 floor; only create_vault_unchecked permits sub-floor use.
    let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
    let password = SecretBytes::new(b"hunter2".to_vec());
    let weak = Argon2idParams::new(8, 1, 1);
    let err = create_vault(&password, "Alice", 0, weak, &mut rng).unwrap_err();
    assert!(matches!(
        err,
        UnlockError::WeakKdfParams { memory_kib: 8, min_memory_kib }
            if min_memory_kib == Argon2idParams::V1_MIN_MEMORY_KIB
    ));
}

#[test]
fn create_vault_produces_well_formed_artifacts() {
    let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
    let password = SecretBytes::new(b"correct horse battery staple".to_vec());
    // Use minimal Argon2id params for test speed; create_vault_unchecked
    // bypasses the v1 floor enforced by create_vault.
    let params = Argon2idParams::new(8, 1, 1);
    let v = create_vault_unchecked(&password, "Alice", 1_714_060_800_000, params, &mut rng)
        .expect("create_vault");
    assert!(!v.vault_toml_bytes.is_empty());
    assert!(!v.identity_bundle_bytes.is_empty());
    assert_eq!(v.recovery_mnemonic.phrase().split_whitespace().count(), 24);
    assert_eq!(v.identity.display_name, "Alice");

    // Confirm vault_toml_bytes parses back to valid TOML with our kdf params.
    let parsed_vt =
        vault_toml::decode(std::str::from_utf8(&v.vault_toml_bytes).expect("vault_toml is utf-8"))
            .expect("vault_toml decode");
    assert_eq!(parsed_vt.kdf.memory_kib, 8);
    assert_eq!(parsed_vt.kdf.iterations, 1);
    assert_eq!(parsed_vt.kdf.parallelism, 1);
    assert_eq!(parsed_vt.format_version, 1);
    assert_eq!(parsed_vt.suite_id, 1);
}

#[test]
fn create_then_open_with_recovery_roundtrips() {
    let mut rng = ChaCha20Rng::from_seed([9u8; 32]);
    let password = SecretBytes::new(b"hunter2".to_vec());
    let params = Argon2idParams::new(8, 1, 1);
    let v = create_vault_unchecked(&password, "Alice", 0, params, &mut rng).unwrap();

    let words = v.recovery_mnemonic.phrase().to_string();
    let opened =
        open_with_recovery(&v.vault_toml_bytes, &v.identity_bundle_bytes, &words).expect("open");
    assert_eq!(
        opened.identity_block_key.expose(),
        v.identity_block_key.expose()
    );
    assert_eq!(opened.identity.user_uuid, v.identity.user_uuid);
    assert_eq!(opened.identity.display_name, v.identity.display_name);
    assert_eq!(
        opened.identity.x25519_sk.expose(),
        v.identity.x25519_sk.expose()
    );
}

#[test]
fn open_with_wrong_mnemonic_returns_wrong_mnemonic_or_corrupt() {
    let mut rng = ChaCha20Rng::from_seed([10u8; 32]);
    let password = SecretBytes::new(b"hunter2".to_vec());
    let params = Argon2idParams::new(8, 1, 1);
    let v = create_vault_unchecked(&password, "Alice", 0, params, &mut rng).unwrap();

    // A different fresh mnemonic — valid checksum, just not this vault's.
    let mut other_rng = ChaCha20Rng::from_seed([99u8; 32]);
    let other = mnemonic::generate(&mut other_rng);
    let err = open_with_recovery(
        &v.vault_toml_bytes,
        &v.identity_bundle_bytes,
        other.phrase(),
    )
    .unwrap_err();
    assert!(matches!(err, UnlockError::WrongMnemonicOrCorrupt));
}

#[test]
fn open_with_invalid_mnemonic_returns_invalid_mnemonic() {
    let mut rng = ChaCha20Rng::from_seed([11u8; 32]);
    let v = create_vault_unchecked(
        &SecretBytes::new(b"x".to_vec()),
        "Alice",
        0,
        Argon2idParams::new(8, 1, 1),
        &mut rng,
    )
    .unwrap();
    let err = open_with_recovery(
        &v.vault_toml_bytes,
        &v.identity_bundle_bytes,
        "abandon abandon",
    )
    .unwrap_err();
    assert!(matches!(
        err,
        UnlockError::InvalidMnemonic(mnemonic::MnemonicError::WrongLength { .. })
    ));
}

#[test]
fn both_unlock_paths_yield_same_identity_block_key() {
    let mut rng = ChaCha20Rng::from_seed([12u8; 32]);
    let password = SecretBytes::new(b"hunter2".to_vec());
    let v = create_vault_unchecked(
        &password,
        "Alice",
        0,
        Argon2idParams::new(8, 1, 1),
        &mut rng,
    )
    .unwrap();

    let by_pw =
        open_with_password(&v.vault_toml_bytes, &v.identity_bundle_bytes, &password).unwrap();
    let by_rec = open_with_recovery(
        &v.vault_toml_bytes,
        &v.identity_bundle_bytes,
        v.recovery_mnemonic.phrase(),
    )
    .unwrap();
    assert_eq!(
        by_pw.identity_block_key.expose(),
        by_rec.identity_block_key.expose()
    );
}
