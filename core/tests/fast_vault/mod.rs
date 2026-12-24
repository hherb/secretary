#![forbid(unsafe_code)]

//! The one fast-KDF vault builder for the `core/tests` integration tests
//! (#824). It replaced a hand-copied `fast_kdf` / `make_fast_vault` pair in
//! each of thirteen test files.
//!
//! `vault::create_vault` enforces the v1 Argon2id floor (64 MiB), which costs
//! seconds per vault. [`write_fast_vault`] lays out the same four files
//! through `unlock::create_vault_unchecked` with [`fast_kdf`], so a test
//! vault costs milliseconds. Only the KDF strength differs from the
//! production layout.
//!
//! It also holds the small block/card fixture helpers those files shared
//! as hand copies until #953: [`make_signed_card`], [`mint_external_card`]
//! and [`make_simple_plaintext`]. For a uuid's folder form, import
//! `secretary_core::vault::format_uuid_hyphenated`; never hand-roll it.
//!
//! Each `tests/*.rs` file is its own crate; pull this in with
//! `mod fast_vault;`. The `fast_vault/mod.rs` layout keeps Cargo from
//! building it as a test target of its own. A helper that is itself a
//! submodule (`convergence_helpers/baseline.rs`) includes it by `#[path]`.

#![allow(dead_code)] // not every test binary uses every helper.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use rand_core::RngCore;

use secretary_core::crypto::kdf::Argon2idParams;
use secretary_core::crypto::secret::SecretBytes;
use secretary_core::crypto::sig::{MlDsa65Secret, ED25519_SIG_LEN, ML_DSA_65_SIG_LEN};
use secretary_core::identity::card::{ContactCard, CARD_VERSION_V1};
use secretary_core::identity::fingerprint::fingerprint;
use secretary_core::unlock::{
    bundle::IdentityBundle, create_vault_unchecked, mnemonic::Mnemonic, vault_toml,
};
use secretary_core::vault::{
    encode_manifest_file, format_uuid_hyphenated, sign_manifest, BlockPlaintext, KdfParamsRef,
    Manifest, ManifestHeader,
};
use secretary_core::version::{FORMAT_VERSION, SUITE_ID};

/// The `created_at_ms` every fast vault carries, in the identity, the owner
/// card and the manifest header.
pub const CREATED_AT_MS: u64 = 1_714_060_800_000;

/// Argon2id parameters far below the v1 floor (8 KiB, 1 iteration, 1 lane).
/// `vault::create_vault` rejects them; the unchecked unlock path does not.
pub fn fast_kdf() -> Argon2idParams {
    Argon2idParams::new(8, 1, 1)
}

/// Write a complete, empty four-file vault into `dir`: `vault.toml`,
/// `identity.bundle.enc`, the owner's self-signed `contacts/<uuid>.card` and
/// a signed empty `manifest.cbor.enc`. Returns the recovery mnemonic.
///
/// The bytes on disk have the shape `vault::create_vault` produces; only the
/// KDF strength differs.
///
/// `rng` is drawn from in a fixed order: `create_vault_unchecked` first, then
/// the 24-byte manifest nonce. `revoke_kat.rs`'s generator threads one seeded
/// RNG through this call and commits bytes derived from what follows, so a
/// reordered or added draw changes that fixture.
pub fn write_fast_vault(
    dir: &Path,
    rng: &mut ChaCha20Rng,
    password: &SecretBytes,
    display_name: &str,
) -> Mnemonic {
    let created = create_vault_unchecked(password, display_name, CREATED_AT_MS, fast_kdf(), rng)
        .expect("unlock::create_vault_unchecked");

    // Re-parse vault.toml to recover vault_uuid + salt, as create_vault does.
    let vt = vault_toml::decode(std::str::from_utf8(&created.vault_toml_bytes).unwrap()).unwrap();

    // Owner card (self-signed). Draws nothing from `rng`.
    let card = make_signed_card(&created.identity);
    let pq_sk = MlDsa65Secret::from_bytes(created.identity.ml_dsa_65_sk.expose()).unwrap();
    let owner_card_bytes = card.to_canonical_cbor().unwrap();
    let author_fp = fingerprint(&owner_card_bytes);

    // Empty manifest body.
    let manifest_body = Manifest {
        manifest_version: 1,
        vault_uuid: vt.vault_uuid,
        format_version: FORMAT_VERSION,
        suite_id: SUITE_ID,
        owner_user_uuid: created.identity.user_uuid,
        vector_clock: Vec::new(),
        blocks: Vec::new(),
        trash: Vec::new(),
        kdf_params: KdfParamsRef {
            memory_kib: vt.kdf.memory_kib,
            iterations: vt.kdf.iterations,
            parallelism: vt.kdf.parallelism,
            salt: vt.kdf.salt,
        },
        unknown: BTreeMap::new(),
    };
    let header = ManifestHeader {
        vault_uuid: vt.vault_uuid,
        created_at_ms: CREATED_AT_MS,
        last_mod_ms: CREATED_AT_MS,
    };
    let mut nonce = [0u8; 24];
    rng.fill_bytes(&mut nonce);

    let mf = sign_manifest(
        header,
        &manifest_body,
        &created.identity_block_key,
        &nonce,
        author_fp,
        &created.identity.ed25519_sk,
        &pq_sk,
    )
    .unwrap();
    let mf_bytes = encode_manifest_file(&mf).unwrap();

    // Disk writes.
    let owner_uuid_hex = format_uuid_hyphenated(&created.identity.user_uuid);
    let contacts_dir = dir.join("contacts");
    fs::create_dir_all(&contacts_dir).unwrap();
    fs::write(dir.join("vault.toml"), &created.vault_toml_bytes).unwrap();
    fs::write(
        dir.join("identity.bundle.enc"),
        &created.identity_bundle_bytes,
    )
    .unwrap();
    fs::write(
        contacts_dir.join(format!("{owner_uuid_hex}.card")),
        &owner_card_bytes,
    )
    .unwrap();
    fs::write(dir.join("manifest.cbor.enc"), &mf_bytes).unwrap();

    created.recovery_mnemonic
}

/// A fast vault in a fresh tempdir under a caller-chosen password, with every
/// other byte derived from `seed`. Returns the dir handle (keep it alive for
/// the test's duration), the recovery mnemonic and the password.
pub fn make_fast_vault(
    seed: u8,
    password: &[u8],
    display_name: &str,
) -> (tempfile::TempDir, Mnemonic, SecretBytes) {
    let dir = tempfile::tempdir().unwrap();
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    let pw = SecretBytes::new(password.to_vec());
    let mnemonic = write_fast_vault(dir.path(), &mut rng, &pw, display_name);
    (dir, mnemonic, pw)
}

/// [`make_fast_vault`] with the password drawn from the seeded RNG too: 16
/// bytes, taken before the vault is built. Deterministic per `seed`, and no
/// literal for CodeQL's `rust/hard-coded-cryptographic-value` to flag.
pub fn make_fast_vault_seeded_password(
    seed: u8,
    display_name: &str,
) -> (tempfile::TempDir, Mnemonic, SecretBytes) {
    let dir = tempfile::tempdir().unwrap();
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    let mut pw_bytes = [0u8; 16];
    rng.fill_bytes(&mut pw_bytes);
    let pw = SecretBytes::new(pw_bytes.to_vec());
    let mnemonic = write_fast_vault(dir.path(), &mut rng, &pw, display_name);
    (dir, mnemonic, pw)
}

/// Build the self-signed [`ContactCard`] for `id`. Mirrors the orchestrator's
/// crate-private `build_owner_card_from_bundle`. Draws no randomness from any
/// caller RNG.
pub fn make_signed_card(id: &IdentityBundle) -> ContactCard {
    let pq_sk = MlDsa65Secret::from_bytes(id.ml_dsa_65_sk.expose()).unwrap();
    let mut card = ContactCard {
        card_version: CARD_VERSION_V1,
        contact_uuid: id.user_uuid,
        display_name: id.display_name.clone(),
        x25519_pk: id.x25519_pk,
        ml_kem_768_pk: id.ml_kem_768_pk.clone(),
        ed25519_pk: id.ed25519_pk,
        ml_dsa_65_pk: id.ml_dsa_65_pk.clone(),
        created_at_ms: id.created_at_ms,
        self_sig_ed: [0u8; ED25519_SIG_LEN],
        self_sig_pq: vec![0u8; ML_DSA_65_SIG_LEN],
    };
    card.sign(&id.ed25519_sk, &pq_sk).unwrap();
    card
}

/// Mint an independent self-signed [`ContactCard`] to use as an additional
/// block recipient. No vault is written; only the card is kept. The password
/// (16 bytes) and the identity both come from an RNG seeded with `seed`, so
/// pick a seed distinct from the owner's to keep the keys independent.
pub fn mint_external_card(seed: u8, display_name: &str) -> ContactCard {
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    let mut pw_bytes = [0u8; 16];
    rng.fill_bytes(&mut pw_bytes);
    let pw = SecretBytes::new(pw_bytes.to_vec());
    let created =
        create_vault_unchecked(&pw, display_name, CREATED_AT_MS, fast_kdf(), &mut rng).unwrap();
    make_signed_card(&created.identity)
}

/// A minimal [`BlockPlaintext`] with no records.
pub fn make_simple_plaintext(block_uuid: [u8; 16], block_name: &str) -> BlockPlaintext {
    BlockPlaintext {
        block_version: 1,
        block_uuid,
        block_name: block_name.to_string(),
        schema_version: 1,
        records: Vec::new(),
        unknown: BTreeMap::new(),
    }
}
