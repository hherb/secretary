//! [`create_vault`]: mint a fresh identity and write a new vault into an
//! empty folder, plus its two private helpers.

use std::path::Path;

use rand_core::{CryptoRng, RngCore};

use crate::crypto::aead;
use crate::crypto::kdf::Argon2idParams;
use crate::crypto::secret::SecretBytes;
use crate::crypto::sig::{MlDsa65Secret, ED25519_SIG_LEN, ML_DSA_65_SIG_LEN};
use crate::identity::card::{ContactCard, CARD_VERSION_V1};
use crate::identity::fingerprint::fingerprint;
use crate::unlock::{self, mnemonic::Mnemonic, vault_toml};

use super::*;
use crate::vault::{io, manifest};
use crate::vault::{KdfParamsRef, Manifest, ManifestHeader, VaultError};

/// Validate that `folder` exists, is a directory, and contains no
/// entries — the precondition for [`create_vault`]. Returns the canonical
/// `VaultError::Io` on any check failure.
///
/// The "empty" check protects the user from accidentally aiming
/// [`create_vault`] at a directory that already holds unrelated files
/// (or worse, a different vault). It does NOT examine `..`/`.` —
/// `read_dir` filters those.
fn ensure_empty_directory(folder: &Path) -> Result<(), VaultError> {
    let meta = std::fs::metadata(folder).map_err(|e| VaultError::Io {
        context: "vault folder does not exist or is unreadable",
        source: e,
    })?;
    if !meta.is_dir() {
        return Err(VaultError::Io {
            context: "vault folder path is not a directory",
            source: std::io::Error::new(
                std::io::ErrorKind::NotADirectory,
                "expected an empty directory",
            ),
        });
    }
    let mut entries = std::fs::read_dir(folder).map_err(|e| VaultError::Io {
        context: "failed to read vault folder",
        source: e,
    })?;
    if entries.next().is_some() {
        return Err(VaultError::Io {
            context: "vault folder is not empty",
            source: std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "expected an empty directory",
            ),
        });
    }
    Ok(())
}

/// Build, sign, and canonical-encode the owner's [`ContactCard`] from a
/// freshly-generated [`unlock::bundle::IdentityBundle`].
///
/// The card embeds the four public keys plus the user UUID, display
/// name, and creation timestamp; the §6 self-signature is produced
/// with the bundle's matching secret keys. Returns the canonical-CBOR
/// bytes ready to write to `contacts/<owner-uuid>.card`.
///
/// Pure-ish: takes a `&IdentityBundle`, returns `(card, bytes)`. No
/// I/O. The caller is responsible for placing the bytes on disk.
fn build_owner_card_from_bundle(
    identity: &unlock::bundle::IdentityBundle,
) -> Result<(ContactCard, Vec<u8>), VaultError> {
    // Reconstruct the typed PQ secret-key wrapper from the bundle's
    // raw seed bytes. `MlDsa65Secret::from_bytes` validates the length
    // (32 B for the seed) and surfaces SigError on mismatch — the
    // bundle invariant guarantees the right size, but the typed wrap
    // is what `card.sign` accepts.
    let pq_sk = MlDsa65Secret::from_bytes(identity.ml_dsa_65_sk.expose())?;

    let mut card = ContactCard {
        card_version: CARD_VERSION_V1,
        contact_uuid: identity.user_uuid,
        display_name: identity.display_name.clone(),
        x25519_pk: identity.x25519_pk,
        ml_kem_768_pk: identity.ml_kem_768_pk.clone(),
        ed25519_pk: identity.ed25519_pk,
        ml_dsa_65_pk: identity.ml_dsa_65_pk.clone(),
        created_at_ms: identity.created_at_ms,
        // Placeholders until `card.sign(...)` overwrites them. The
        // pre-sig `signed_bytes()` view does not look at these fields,
        // so the placeholder values are irrelevant to the signed
        // message.
        self_sig_ed: [0u8; ED25519_SIG_LEN],
        self_sig_pq: vec![0u8; ML_DSA_65_SIG_LEN],
    };
    card.sign(&identity.ed25519_sk, &pq_sk)?;
    let bytes = card.to_canonical_cbor()?;
    Ok((card, bytes))
}

/// Create a brand-new vault on disk in `folder`.
///
/// `folder` MUST already exist as an empty directory. The function
/// errors if the directory is missing, is not a directory, or contains
/// any entries. (The empty-directory precondition keeps the
/// orchestrator from clobbering an unrelated folder; the caller is the
/// right layer to choose between "create the directory if it doesn't
/// exist" and "fail loudly".)
///
/// On success, the four canonical files of an empty vault are written
/// atomically (per `docs/vault-format.md` §9):
///
/// - `vault.toml`            — cleartext §2 metadata
/// - `identity.bundle.enc`   — encrypted, dual-wrapped identity (§3)
/// - `manifest.cbor.enc`     — encrypted, signed empty manifest (§4)
/// - `contacts/<owner-uuid-hyphenated>.card` — owner's self-signed
///   contact card (§5)
///
/// The `contacts/` subdirectory is created if it does not exist.
///
/// Returns the freshly-generated 24-word recovery mnemonic. It is the
/// user's only recovery path if the password is lost — the caller is
/// responsible for displaying it to the user once and never persisting
/// it. The mnemonic's [`Drop`] impl zeroes its in-memory phrase when
/// the value is dropped.
///
/// `kdf_params` is checked against the v1 floor by [`unlock::create_vault`]:
/// sub-floor parameters return [`VaultError::Unlock`] wrapping
/// [`unlock::UnlockError::WeakKdfParams`]. Tests that need fast Argon2id
/// can call [`unlock::create_vault_unchecked`] directly through their
/// own ad-hoc orchestrator; this function is the production entry
/// point and refuses weak parameters.
pub fn create_vault(
    folder: &Path,
    password: &SecretBytes,
    display_name: &str,
    kdf_params: Argon2idParams,
    created_at_ms: u64,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<Mnemonic, VaultError> {
    // Step 1: validate the destination folder. Doing this before any
    // crypto means a bad path is rejected without burning an Argon2id
    // run.
    ensure_empty_directory(folder)?;

    // Step 2: run the §3/§4/§5 unlock orchestrator. This generates
    // identifiers, runs Argon2id, derives the IBK, and emits
    // canonical bytes for `vault.toml` and `identity.bundle.enc`. We
    // route through the v1-floor-enforcing entry point on purpose;
    // tests that need fast KDF call `unlock::create_vault_unchecked`
    // by hand.
    let created = unlock::create_vault(password, display_name, created_at_ms, kdf_params, rng)?;

    // Step 3: re-parse vault.toml to recover `vault_uuid` and the
    // 32-byte Argon2id `salt`. Both are needed for the manifest's
    // `kdf_params` mirror (§4.2 line 205) and the manifest header
    // (§4.1). We do not thread these through `CreatedVault`'s API to
    // keep that struct's surface stable across PR-B; parsing the
    // 8-field TOML once is cheap. Any malformed-TOML failure here is
    // a bug in `unlock::create_vault`, not user input — but using the
    // `?` chain through `VaultError::Unlock` keeps the diagnostic
    // path uniform.
    let vt_str = std::str::from_utf8(&created.vault_toml_bytes).map_err(|_| {
        VaultError::Unlock(crate::unlock::UnlockError::MalformedVaultToml(
            crate::unlock::vault_toml::VaultTomlError::MalformedToml(
                "internal: emitted vault.toml is not UTF-8".to_string(),
            ),
        ))
    })?;
    let vt = vault_toml::decode(vt_str).map_err(crate::unlock::UnlockError::from)?;

    // Step 4: build the owner's self-signed contact card and compute
    // its 16-byte fingerprint. The fingerprint is the manifest's
    // `author_fingerprint` field (§4.1) — the manifest signature
    // attests that the owner authored the (empty) initial state.
    let (_owner_card, owner_card_bytes) = build_owner_card_from_bundle(&created.identity)?;
    let author_fingerprint = fingerprint(&owner_card_bytes);

    // Step 5: build an empty Manifest (§4.2). All the per-vault
    // identifiers come from the vault.toml we just emitted; the
    // KdfParamsRef mirrors the Argon2id parameters so the manifest
    // signature attests to them.
    let manifest = Manifest {
        manifest_version: 1,
        vault_uuid: vt.vault_uuid,
        format_version: crate::version::FORMAT_VERSION,
        suite_id: crate::version::SUITE_ID,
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
        unknown: std::collections::BTreeMap::new(),
    };

    // Step 6: build the manifest binary header. `last_mod_ms` equals
    // `created_at_ms` because no edits exist yet — the moment of
    // creation is also the moment of the last (only) modification.
    let manifest_header = ManifestHeader {
        vault_uuid: vt.vault_uuid,
        created_at_ms,
        last_mod_ms: created_at_ms,
    };

    // Step 7: fresh 24-byte AEAD nonce for the manifest body. Drawn
    // from the same RNG `unlock::create_vault` consumed; tests pin
    // determinism via a seeded ChaCha20Rng so this nonce is stable
    // across re-runs of the same seed.
    let aead_nonce = aead::random_nonce(rng);

    // Step 8: reconstruct the typed ML-DSA-65 secret-key wrapper for
    // signing. `card.sign` and `sign_manifest` both consume the
    // typed form rather than raw seed bytes. Length validation is
    // enforced by `from_bytes`.
    let pq_sk = MlDsa65Secret::from_bytes(created.identity.ml_dsa_65_sk.expose())?;

    // Step 9: hybrid-sign the manifest. `sign_manifest` canonical-
    // encodes the body, AEAD-encrypts it under the IBK with the
    // header AAD, and produces both Ed25519 and ML-DSA-65 signatures
    // (§8 step 6).
    let manifest_file = manifest::sign_manifest(
        manifest_header,
        &manifest,
        &created.identity_block_key,
        &aead_nonce,
        author_fingerprint,
        &created.identity.ed25519_sk,
        &pq_sk,
    )?;

    // Step 10: encode the on-disk manifest envelope (§4.1).
    let manifest_file_bytes = manifest::encode_manifest_file(&manifest_file)?;

    // Step 11: ensure `contacts/` exists, then atomically write all
    // four files. Order does not affect correctness (each write is
    // atomic in isolation), but writing the manifest last mirrors the
    // PR-B convention: blocks first, manifest second, so a crash mid-
    // sequence leaves a stale manifest pointing at a fresh block —
    // the recovery direction we want.
    let contacts_dir = folder.join(CONTACTS_SUBDIR);
    std::fs::create_dir_all(&contacts_dir).map_err(|e| VaultError::Io {
        context: "failed to create contacts/ subdirectory",
        source: e,
    })?;
    let owner_uuid_hex = format_uuid_hyphenated(&created.identity.user_uuid);
    let owner_card_path = contacts_dir.join(format!("{owner_uuid_hex}.card"));
    let vault_toml_path = folder.join(VAULT_TOML_FILENAME);
    let identity_bundle_path = folder.join(IDENTITY_BUNDLE_FILENAME);
    let manifest_path = folder.join(MANIFEST_FILENAME);

    io::write_atomic(&vault_toml_path, &created.vault_toml_bytes).map_err(|e| VaultError::Io {
        context: "failed to write vault.toml",
        source: e,
    })?;
    io::write_atomic(&identity_bundle_path, &created.identity_bundle_bytes).map_err(|e| {
        VaultError::Io {
            context: "failed to write identity.bundle.enc",
            source: e,
        }
    })?;
    io::write_atomic(&owner_card_path, &owner_card_bytes).map_err(|e| VaultError::Io {
        context: "failed to write owner contact card",
        source: e,
    })?;
    io::write_atomic(&manifest_path, &manifest_file_bytes).map_err(|e| VaultError::Io {
        context: "failed to write manifest.cbor.enc",
        source: e,
    })?;

    Ok(created.recovery_mnemonic)
}

#[cfg(test)]
mod tests;
