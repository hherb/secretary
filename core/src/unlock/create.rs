//! Vault creation (#811 split it out of `unlock/mod.rs`): the §1.2 floor
//! check in [`create_vault`] and the orchestrator itself,
//! [`create_vault_unchecked`] (§3 Master KEK, §4 Recovery KEK, §5 bundle
//! wrap).

use rand_core::{CryptoRng, RngCore};

use super::{bundle, bundle_file, compose_aad, mnemonic, vault_toml, CreatedVault, UnlockError};
use crate::crypto::aead::{encrypt, random_nonce};
use crate::crypto::kdf::{
    derive_master_kek, derive_recovery_kek, Argon2idParams, TAG_ID_BUNDLE, TAG_ID_WRAP_PW,
    TAG_ID_WRAP_REC,
};
use crate::crypto::secret::{SecretBytes, Sensitive};
use crate::version::{FORMAT_VERSION, SUITE_ID};

/// Create a fresh v1 vault with the §1.2-compliant Argon2id floor enforced.
///
/// Rejects `kdf_params` whose `memory_kib` is below
/// [`Argon2idParams::V1_MIN_MEMORY_KIB`] with [`UnlockError::WeakKdfParams`].
/// Tests that need faster KDF can call [`create_vault_unchecked`] directly,
/// at the cost of producing a vault that is NOT v1-conformance-compliant.
///
/// All other behaviour is identical to [`create_vault_unchecked`].
pub fn create_vault(
    password: &SecretBytes,
    display_name: &str,
    created_at_ms: u64,
    kdf_params: Argon2idParams,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<CreatedVault, UnlockError> {
    if kdf_params.memory_kib < Argon2idParams::V1_MIN_MEMORY_KIB {
        return Err(UnlockError::WeakKdfParams {
            memory_kib: kdf_params.memory_kib,
            min_memory_kib: Argon2idParams::V1_MIN_MEMORY_KIB,
        });
    }
    create_vault_unchecked(password, display_name, created_at_ms, kdf_params, rng)
}

/// Create a vault WITHOUT validating that `kdf_params` meets the §1.2 v1
/// floor. Production code must use [`create_vault`] instead.
///
/// # When to use
///
/// Tests that exercise the full create→open round-trip and are dominated
/// by Argon2id runtime. v1 floor (64 MiB / 3 iter / 1 par) at 256 proptest
/// cases would cost minutes; the unchecked path with `Argon2idParams::new(8, 1, 1)`
/// keeps a property under one second.
///
/// # Compatibility caveat
///
/// A vault produced with sub-floor params is byte-format-compatible with v1
/// (same wire layout) but does NOT satisfy the §1.2 KDF strength contract.
/// It will fail any `golden_vault_001/` cross-language conformance check
/// that re-derives the Master KEK with the v1 floor.
pub fn create_vault_unchecked(
    password: &SecretBytes,
    display_name: &str,
    created_at_ms: u64,
    kdf_params: Argon2idParams,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<CreatedVault, UnlockError> {
    // Step 1: identifiers and salt
    let mut vault_uuid = [0u8; 16];
    rng.fill_bytes(&mut vault_uuid);
    let mut argon2_salt = [0u8; 32];
    rng.fill_bytes(&mut argon2_salt);

    // Step 2: Master KEK
    let master_kek = derive_master_kek(password, &argon2_salt, &kdf_params)?;

    // Step 3: mnemonic + Recovery KEK
    let recovery_mnemonic = mnemonic::generate(rng);
    let recovery_kek = derive_recovery_kek(recovery_mnemonic.entropy());

    // Step 4: Identity Block Key — fresh CSPRNG bytes, wrapped before fill.
    // `Sensitive::build` constructs the wrapper first and fills it in place,
    // so the 32 bytes are `ZeroizeOnDrop`-covered for their entire life —
    // there is no separate stack copy left to wipe (#513).
    let identity_block_key = Sensitive::build([0u8; 32], |slot| rng.fill_bytes(slot));

    // Step 5: generate identity + canonical CBOR
    let identity = bundle::generate(display_name, created_at_ms, rng);
    // `bundle_plaintext` is a cleartext CBOR copy of the entire secret-key set
    // (all four sk's). The `SecretBytes` wrap is now in `to_canonical_cbor`'s
    // return type (#571), not applied here — there is no unwrapped form to
    // forget, so this call site cannot be "simplified" back to a bare
    // `Vec<u8>` without a compile error. It is AEAD-encrypted under the IBK
    // below via `.expose()`; `SecretBytes`' `ZeroizeOnDrop` wipes it on every
    // path — normal return, an early `?`, or an unwinding panic — rather
    // than relying on a trailing `.zeroize()` call that only the happy path
    // reaches (#513). It is then dropped EXPLICITLY the moment step 7 stops
    // needing it, so the two properties compose: `Drop` guarantees the wipe
    // happens, and the explicit drop keeps the dirty window as narrow as the
    // pre-#513 code's was. See #357 for why the cleartext copy must not
    // linger.
    let bundle_plaintext = identity.to_canonical_cbor()?;

    // Step 6: three independent 24-byte AEAD nonces — one per AEAD call below.
    // Each key (IBK, master_kek, recovery_kek) is used exactly once, but
    // independent draws make the "never reuse nonce+key" §13 mandate visible
    // rather than implicit, and survive future refactors that might share keys.
    let nonce_id = random_nonce(rng);
    let nonce_pw = random_nonce(rng);
    let nonce_rec = random_nonce(rng);

    // Step 7: AEAD-encrypt bundle under IBK.
    // identity_block_key: Sensitive<[u8;32]> == AeadKey, pass by reference.
    // .expect() is safe: AEAD encrypt fails only on absurd plaintext sizes
    // (~2^36 bytes); §5 IdentityBundle CBOR is bounded at a few KB.
    let bundle_aad = compose_aad(TAG_ID_BUNDLE, &vault_uuid);
    let bundle_ct_with_tag = encrypt(
        &identity_block_key,
        &nonce_id,
        &bundle_aad,
        bundle_plaintext.expose(),
    )
    .expect("AEAD encrypt of §5 bundle plaintext is structurally infallible");
    // Nothing below reads `bundle_plaintext`, and it is the highest-value
    // blob in this function — cleartext CBOR of all four secret keys. Drop it
    // HERE rather than letting it ride to the end of scope through steps
    // 8-12. `SecretBytes`' `Drop` is the unconditional backstop that #513
    // added; this keeps the eager wipe the pre-#513 trailing `.zeroize()`
    // also gave. Widening a secret's residency is a real cost even when
    // exit-path coverage improves, and the two are not in tension here.
    drop(bundle_plaintext);

    // Step 8: wrap_pw — AEAD-encrypt the IBK bytes under master_kek.
    // identity_block_key.expose() -> &[u8; 32] coerces to &[u8] (plaintext).
    // .expect() safe: encrypt of a fixed 32-byte plaintext cannot fail.
    let wrap_pw_aad = compose_aad(TAG_ID_WRAP_PW, &vault_uuid);
    let wrap_pw_with_tag = encrypt(
        &master_kek,
        &nonce_pw,
        &wrap_pw_aad,
        identity_block_key.expose(),
    )
    .expect("AEAD encrypt of 32-byte IBK is structurally infallible");
    let wrap_pw_arr: [u8; 48] = wrap_pw_with_tag
        .as_slice()
        .try_into()
        .expect("32-byte plaintext + 16-byte tag = 48 bytes");

    // Step 9: wrap_rec — AEAD-encrypt the IBK bytes under recovery_kek.
    let wrap_rec_aad = compose_aad(TAG_ID_WRAP_REC, &vault_uuid);
    let wrap_rec_with_tag = encrypt(
        &recovery_kek,
        &nonce_rec,
        &wrap_rec_aad,
        identity_block_key.expose(),
    )
    .expect("AEAD encrypt of 32-byte IBK is structurally infallible");
    let wrap_rec_arr: [u8; 48] = wrap_rec_with_tag
        .as_slice()
        .try_into()
        .expect("32-byte plaintext + 16-byte tag = 48 bytes");

    // Step 10: pack into BundleFile → identity_bundle_bytes
    let bf = bundle_file::BundleFile {
        vault_uuid,
        created_at_ms,
        wrap_pw_nonce: nonce_pw,
        wrap_pw_ct_with_tag: wrap_pw_arr,
        wrap_rec_nonce: nonce_rec,
        wrap_rec_ct_with_tag: wrap_rec_arr,
        bundle_nonce: nonce_id,
        bundle_ct_with_tag,
    };
    let identity_bundle_bytes = bundle_file::encode(&bf);

    // Step 11: emit vault.toml (§2) — KDF params mirror kdf_params so the
    // vault is portable across devices that open with derive_master_kek (§3).
    let vt = vault_toml::VaultToml {
        format_version: FORMAT_VERSION,
        suite_id: SUITE_ID,
        vault_uuid,
        created_at_ms,
        kdf: vault_toml::KdfSection {
            algorithm: "argon2id".to_string(),
            version: "1.3".to_string(),
            memory_kib: kdf_params.memory_kib,
            iterations: kdf_params.iterations,
            parallelism: kdf_params.parallelism,
            salt: argon2_salt,
        },
    };
    let vault_toml_bytes = vault_toml::encode(&vt)?.into_bytes();

    // master_kek and recovery_kek go out of scope here → Sensitive Drop zeroizes.

    Ok(CreatedVault {
        vault_toml_bytes,
        identity_bundle_bytes,
        recovery_mnemonic,
        identity_block_key,
        identity,
    })
}
