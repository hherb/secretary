//! Integration tests for `secretary_core::vault::create_vault` —
//! Task 10 of PR-B. Exercises the full four-file initial layout:
//! `vault.toml`, `identity.bundle.enc`, `manifest.cbor.enc`, and the
//! owner's signed contact card under `contacts/`.
//!
//! Tests are deterministic by construction: a seeded
//! [`ChaCha20Rng`] drives [`unlock::create_vault_unchecked`] inside
//! the orchestrator, the password is fixed, and the KDF parameters
//! are the test-only sub-floor (8 KiB / 1 iteration / 1 lane) so
//! Argon2id runs in milliseconds rather than the v1-floor seconds.
//!
//! `create_vault` itself enforces the v1 floor; tests that want fast
//! KDF use the shared `fast_vault` builder, which goes through
//! `unlock::create_vault_unchecked` instead.

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

use secretary_core::crypto::aead::AEAD_TAG_LEN;
use secretary_core::crypto::kdf::Argon2idParams;
use secretary_core::crypto::secret::SecretBytes;
use secretary_core::crypto::sig::MlDsa65Public;
use secretary_core::identity::card::ContactCard;
use secretary_core::identity::fingerprint;
use secretary_core::unlock::{self, bundle_file, open_with_password, vault_toml};
use secretary_core::vault::{
    create_vault, decode_manifest_file, decrypt_manifest_body, verify_manifest, VaultError,
};

// ---------------------------------------------------------------------------
// Fixture helpers
// ---------------------------------------------------------------------------

// `create_vault` routes through `unlock::create_vault`, which rejects
// sub-floor KDF params (`unlock::UnlockError::WeakKdfParams`).
// `create_vault_rejects_sub_floor_kdf` confirms that contract. The
// round-trip tests use the shared `fast_vault` builder instead: it
// replicates the orchestrator's four-file layout against
// `unlock::create_vault_unchecked`, so they run in milliseconds. The
// bytes-on-disk shape is identical.
mod fast_vault;
use fast_vault::{fast_kdf, make_fast_vault};

/// Locate `contacts/<owner-uuid>.card` inside a vault folder by
/// scanning the directory; the test does not need to know the UUID
/// up-front. Returns the file path of the (sole) `.card` file.
fn find_owner_card(folder: &Path) -> std::path::PathBuf {
    let mut hits: Vec<_> = fs::read_dir(folder.join("contacts"))
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("card"))
        .collect();
    assert_eq!(
        hits.len(),
        1,
        "expected exactly one .card file in contacts/, got {hits:?}"
    );
    hits.remove(0)
}

// ---------------------------------------------------------------------------
// 1. Files exist and are non-empty
// ---------------------------------------------------------------------------

#[test]
fn create_vault_writes_four_canonical_files() {
    let (dir, _mnemonic, _pw) = make_fast_vault(7, b"hunter2", "Alice");

    let vault_toml_path = dir.path().join("vault.toml");
    let bundle_path = dir.path().join("identity.bundle.enc");
    let manifest_path = dir.path().join("manifest.cbor.enc");
    let contacts_dir = dir.path().join("contacts");

    for p in [&vault_toml_path, &bundle_path, &manifest_path] {
        assert!(p.is_file(), "expected file at {p:?}");
        let n = fs::metadata(p).unwrap().len();
        assert!(n > 0, "{p:?} must be non-empty (got {n} bytes)");
    }
    assert!(contacts_dir.is_dir(), "contacts/ subdir missing");
    let card_path = find_owner_card(dir.path());
    assert!(card_path.is_file(), "owner card missing");
    assert!(fs::metadata(&card_path).unwrap().len() > 0);
}

// ---------------------------------------------------------------------------
// 2. All four files round-trip through the existing decoders
// ---------------------------------------------------------------------------

#[test]
fn create_vault_files_parse() {
    let (dir, _mnemonic, _pw) = make_fast_vault(8, b"hunter2", "Alice");

    let vt_bytes = fs::read(dir.path().join("vault.toml")).unwrap();
    let bundle_bytes = fs::read(dir.path().join("identity.bundle.enc")).unwrap();
    let manifest_bytes = fs::read(dir.path().join("manifest.cbor.enc")).unwrap();
    let card_bytes = fs::read(find_owner_card(dir.path())).unwrap();

    let vt =
        vault_toml::decode(std::str::from_utf8(&vt_bytes).unwrap()).expect("vault.toml decodes");
    let bf = bundle_file::decode(&bundle_bytes).expect("identity.bundle.enc decodes");
    let mf = decode_manifest_file(&manifest_bytes).expect("manifest.cbor.enc decodes");
    let card = ContactCard::from_canonical_cbor(&card_bytes).expect("contact card decodes");

    // Cross-checks that tie the four files into one coherent vault.
    assert_eq!(bf.vault_uuid, vt.vault_uuid);
    assert_eq!(bf.created_at_ms, vt.created_at_ms);
    assert_eq!(mf.header.vault_uuid, vt.vault_uuid);
    assert_eq!(card.contact_uuid.len(), 16);
    assert_eq!(card.display_name, "Alice");
    // The card must self-verify (signature was minted on the way out).
    card.verify_self().expect("card self-signature verifies");
}

// ---------------------------------------------------------------------------
// 3. Manifest signature verifies under the owner card's keys
// ---------------------------------------------------------------------------

#[test]
fn create_vault_manifest_signature_verifies() {
    let (dir, _mnemonic, _pw) = make_fast_vault(9, b"hunter2", "Alice");

    let manifest_bytes = fs::read(dir.path().join("manifest.cbor.enc")).unwrap();
    let mf = decode_manifest_file(&manifest_bytes).expect("decode");

    let card_bytes = fs::read(find_owner_card(dir.path())).unwrap();
    let card = ContactCard::from_canonical_cbor(&card_bytes).expect("decode card");

    let pq_pk = MlDsa65Public::from_bytes(&card.ml_dsa_65_pk).expect("pq pk");
    verify_manifest(&mf, &card.ed25519_pk, &pq_pk)
        .expect("manifest hybrid signature verifies under owner card keys");

    // Sanity: the manifest's author_fingerprint matches the card's
    // computed fingerprint. Without this check the verify above could
    // technically pass against an unrelated card whose keys happened
    // to match.
    let expected_fp = fingerprint::fingerprint(&card_bytes);
    assert_eq!(mf.author_fingerprint, expected_fp);
}

// ---------------------------------------------------------------------------
// 4. Manifest body decrypts under the password-derived IBK and yields
//    an empty Manifest with the right invariants.
// ---------------------------------------------------------------------------

#[test]
fn create_vault_manifest_decrypts() {
    let pw = b"hunter2";
    let (dir, _mnemonic, _pw) = make_fast_vault(10, pw, "Alice");

    let vt_bytes = fs::read(dir.path().join("vault.toml")).unwrap();
    let bundle_bytes = fs::read(dir.path().join("identity.bundle.enc")).unwrap();
    let manifest_bytes = fs::read(dir.path().join("manifest.cbor.enc")).unwrap();

    // Re-derive the IBK via the low-level password unlock path rather than
    // the `open_vault` orchestrator, so the manifest envelope below is
    // decrypted by hand.
    let opened = open_with_password(&vt_bytes, &bundle_bytes, &SecretBytes::new(pw.to_vec()))
        .expect("password unlock");
    let mf = decode_manifest_file(&manifest_bytes).expect("decode");

    // Reassemble ct_with_tag from the split aead_ct + aead_tag fields
    // — that's the wire shape decrypt_manifest_body expects.
    let mut ct_with_tag = Vec::with_capacity(mf.aead_ct.len() + AEAD_TAG_LEN);
    ct_with_tag.extend_from_slice(&mf.aead_ct);
    ct_with_tag.extend_from_slice(&mf.aead_tag);

    let m = decrypt_manifest_body(
        &mf.header,
        &ct_with_tag,
        &opened.identity_block_key,
        &mf.aead_nonce,
    )
    .expect("manifest body decrypts");

    assert_eq!(m.manifest_version, 1);
    assert_eq!(m.owner_user_uuid, opened.identity.user_uuid);
    assert!(
        m.vector_clock.is_empty(),
        "fresh vault has empty vector_clock"
    );
    assert!(m.blocks.is_empty(), "fresh vault has no blocks");
    assert!(m.trash.is_empty(), "fresh vault has empty trash");
    assert!(m.unknown.is_empty(), "no forward-compat unknowns yet");
}

// ---------------------------------------------------------------------------
// 5. Reject non-empty target directory
// ---------------------------------------------------------------------------

#[test]
fn create_vault_rejects_nonempty_directory() {
    // The public create_vault path is exercised here (instead of the
    // fast helper) because folder validation runs before any KDF
    // work and is not affected by Argon2id parameters. We use the v1
    // floor to avoid the `WeakKdfParams` precondition kicking in
    // ahead of the folder check.
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("clutter.txt"), b"hi").unwrap();

    let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
    let err = create_vault(
        dir.path(),
        &SecretBytes::new(b"pw".to_vec()),
        "Alice",
        // Sub-floor params would error before the folder check runs;
        // the v1 default is the path under test here.
        Argon2idParams::V1_DEFAULT,
        1_714_060_800_000,
        &mut rng,
    )
    .expect_err("non-empty folder must be rejected");

    assert!(
        matches!(err, VaultError::Io { context, .. } if context.contains("not empty")),
        "expected VaultError::Io 'not empty', got {err:?}"
    );

    // Confirm the orchestrator did not create any of its own files
    // alongside the clutter (atomic-failure guarantee — fail before
    // touching disk).
    let leftovers: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(leftovers, vec!["clutter.txt".to_string()]);
}

// ---------------------------------------------------------------------------
// 6. Reject missing target directory
// ---------------------------------------------------------------------------

#[test]
fn create_vault_rejects_missing_directory() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("does-not-exist");

    let mut rng = ChaCha20Rng::from_seed([2u8; 32]);
    let err = create_vault(
        &missing,
        &SecretBytes::new(b"pw".to_vec()),
        "Alice",
        Argon2idParams::V1_DEFAULT,
        1_714_060_800_000,
        &mut rng,
    )
    .expect_err("missing folder must be rejected");

    assert!(
        matches!(err, VaultError::Io { .. }),
        "expected VaultError::Io, got {err:?}"
    );
    // Belt-and-braces: the missing path was not silently created.
    assert!(!missing.exists());
}

// ---------------------------------------------------------------------------
// 7. (Bonus) The public `create_vault` rejects sub-floor KDF params.
// ---------------------------------------------------------------------------
//
// This is not in the task list as a numbered case, but it is the
// only way to confirm the orchestrator routes weak params through
// `unlock::create_vault` (the v1-floor entry) rather than the
// unchecked variant. Cheap and high-signal.

#[test]
fn create_vault_rejects_sub_floor_kdf() {
    let dir = tempfile::tempdir().unwrap();
    let mut rng = ChaCha20Rng::from_seed([3u8; 32]);
    let err = create_vault(
        dir.path(),
        &SecretBytes::new(b"pw".to_vec()),
        "Alice",
        fast_kdf(), // 8 KiB — well below the 64 MiB v1 floor
        1_714_060_800_000,
        &mut rng,
    )
    .expect_err("sub-floor params must be rejected");

    assert!(
        matches!(
            err,
            VaultError::Unlock(unlock::UnlockError::WeakKdfParams { .. })
        ),
        "expected Unlock(WeakKdfParams), got {err:?}"
    );
    // The folder should still be empty — KDF rejection happens before
    // any I/O.
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}
