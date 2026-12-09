//! The two passphrase unlock paths (#811 split them out of
//! `unlock/mod.rs`): [`open_with_password`] (§3 Master KEK) and
//! [`open_with_recovery`] (§4 Recovery KEK). The device-secret path lives
//! in `unlock/device.rs`.

use zeroize::Zeroize as _;

use super::{
    bundle_file, compose_aad, decrypt_bundle_to_identity, mnemonic, vault_toml,
    vault_toml_not_utf8, UnlockError, UnlockedIdentity,
};
use crate::crypto::aead::decrypt;
use crate::crypto::kdf::{
    derive_master_kek, derive_recovery_kek, Argon2idParams, TAG_ID_WRAP_PW, TAG_ID_WRAP_REC,
};
use crate::crypto::secret::{SecretBytes, Sensitive};

pub fn open_with_password(
    vault_toml_bytes: &[u8],
    identity_bundle_bytes: &[u8],
    password: &SecretBytes,
) -> Result<UnlockedIdentity, UnlockError> {
    // Step 1: parse vault.toml. Reject non-UTF-8 input cleanly rather than
    // letting it surface as a `MalformedVaultToml(MalformedToml(...))`
    // double-wrap — the underlying VaultTomlError's MalformedToml carries
    // a String, but the codebase uses MissingField / UnsupportedXxx for
    // structured errors, leaving MalformedToml for genuine parse failures.
    // Non-UTF-8 input IS a parse failure, so the inner MalformedToml is
    // appropriate here.
    let vt_str = std::str::from_utf8(vault_toml_bytes).map_err(|_| vault_toml_not_utf8())?;
    let vt = vault_toml::decode(vt_str)?;

    // Step 2: parse identity.bundle.enc; cross-check both `vault_uuid` and
    // `created_at_ms` between the two files. Mismatch on either points at a
    // file swap (a vault.toml from one vault paired with an identity bundle
    // from another) — `vault.toml` is cleartext so it is the more easily
    // tampered side. AEAD tags still protect the IBK and bundle plaintext,
    // but cross-checking both metadata fields here gives a clear, early
    // typed error before any KDF work.
    let bf = bundle_file::decode(identity_bundle_bytes)?;
    if bf.vault_uuid != vt.vault_uuid || bf.created_at_ms != vt.created_at_ms {
        return Err(UnlockError::VaultMismatch);
    }

    // Step 3: derive Master KEK using parameters from vault.toml.
    let kdf_params = Argon2idParams::new(vt.kdf.memory_kib, vt.kdf.iterations, vt.kdf.parallelism);
    let master_kek = derive_master_kek(password, &vt.kdf.salt, &kdf_params)?;

    // Step 4: AEAD-decrypt wrap_pw → IBK bytes. AEAD failure here means
    // wrong password (or vault corruption — indistinguishable on auth-tag
    // failure, which is the design for §5's "wrong key looks like
    // corruption to crypto" property). UI surfaces this as wrong-password.
    let wrap_pw_aad = compose_aad(TAG_ID_WRAP_PW, &vt.vault_uuid);
    let ibk_bytes = decrypt(
        &master_kek,
        &bf.wrap_pw_nonce,
        &wrap_pw_aad,
        &bf.wrap_pw_ct_with_tag,
    )
    .map_err(|_| UnlockError::WrongPasswordOrCorrupt)?;

    // ibk_bytes is SecretBytes wrapping a Vec<u8>. The wrap_pw plaintext
    // is exactly 32 bytes (an IBK). Anything else is a corrupt vault.
    // `try_into` copies the bytes into the stack array `ibk_arr`;
    // `Sensitive::new` then copies it again into the wrapper. Zeroize the
    // stack copy after the move so the secret lives only inside
    // `identity_block_key`. (Length validation runs before the copy, so the
    // copy-then-zeroize is unconditional.)
    let mut ibk_arr: [u8; 32] = ibk_bytes
        .expose()
        .try_into()
        .map_err(|_| UnlockError::CorruptVault)?;
    let identity_block_key = Sensitive::new(ibk_arr);
    ibk_arr.zeroize();

    // Steps 5-6: AEAD-decrypt the bundle plaintext under the IBK and
    // CBOR-decode it. Post-IBK-recovery failure is unequivocally corruption,
    // not user error. Shared with open_with_recovery and open_with_device_secret.
    decrypt_bundle_to_identity(
        identity_block_key,
        &bf.bundle_nonce,
        &bf.bundle_ct_with_tag,
        &vt.vault_uuid,
    )
}

// ---------------------------------------------------------------------------
// open_with_recovery (§4 Recovery KEK unlock path)
// ---------------------------------------------------------------------------

pub fn open_with_recovery(
    vault_toml_bytes: &[u8],
    identity_bundle_bytes: &[u8],
    mnemonic_words: &str,
) -> Result<UnlockedIdentity, UnlockError> {
    // Steps 1-2: vault.toml + bundle file (mirror open_with_password)
    let vt_str = std::str::from_utf8(vault_toml_bytes).map_err(|_| vault_toml_not_utf8())?;
    let vt = vault_toml::decode(vt_str)?;
    let bf = bundle_file::decode(identity_bundle_bytes)?;
    if bf.vault_uuid != vt.vault_uuid || bf.created_at_ms != vt.created_at_ms {
        return Err(UnlockError::VaultMismatch);
    }

    // Step 3: parse mnemonic. Bad word-count / unknown word / bad checksum
    // surfaces as InvalidMnemonic via the From impl — distinct from
    // WrongMnemonicOrCorrupt because the failure mode is "this isn't a
    // valid BIP-39 phrase at all" rather than "valid phrase, wrong vault."
    let parsed_mnemonic = mnemonic::parse(mnemonic_words)?;

    // Step 4: derive Recovery KEK from the parsed entropy.
    let recovery_kek = derive_recovery_kek(parsed_mnemonic.entropy());

    // Step 5: AEAD-decrypt wrap_rec → IBK bytes. AEAD failure here means wrong
    // mnemonic (or vault corruption — indistinguishable on auth-tag failure,
    // matching the §5's "wrong key looks like corruption" property). UI surfaces
    // this as wrong-mnemonic.
    let wrap_rec_aad = compose_aad(TAG_ID_WRAP_REC, &vt.vault_uuid);
    let ibk_bytes = decrypt(
        &recovery_kek,
        &bf.wrap_rec_nonce,
        &wrap_rec_aad,
        &bf.wrap_rec_ct_with_tag,
    )
    .map_err(|_| UnlockError::WrongMnemonicOrCorrupt)?;

    // `try_into` copies the IBK bytes into the stack array `ibk_arr`;
    // `Sensitive::new` then copies it into the wrapper. Zeroize the stack
    // copy after the move. Same pattern as `open_with_password`.
    let mut ibk_arr: [u8; 32] = ibk_bytes
        .expose()
        .try_into()
        .map_err(|_| UnlockError::CorruptVault)?;
    let identity_block_key = Sensitive::new(ibk_arr);
    ibk_arr.zeroize();

    // Steps 6-7: AEAD-decrypt the bundle plaintext under IBK and CBOR-decode
    // it. Post-IBK-recovery failure is unequivocally tampering, not user error.
    // Shared with open_with_password and open_with_device_secret.
    decrypt_bundle_to_identity(
        identity_block_key,
        &bf.bundle_nonce,
        &bf.bundle_ct_with_tag,
        &vt.vault_uuid,
    )
}
