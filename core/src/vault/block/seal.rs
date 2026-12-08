//! The §6.4 / §6.5 orchestrators: [`encrypt_block`], [`decrypt_block`], and
//! [`verify_block_signature`] for callers that only need authentication.

use rand_core::{CryptoRng, RngCore};

use crate::crypto::aead::{self, AeadKey, AeadNonce, AEAD_TAG_LEN};
use crate::crypto::kem;
use crate::crypto::secret::Sensitive;
use crate::crypto::sig::{
    self, Ed25519Public, Ed25519Secret, MlDsa65Public, MlDsa65Secret, SigRole,
};
use crate::identity::fingerprint::Fingerprint;
use zeroize::Zeroize as _;

use super::*;

/// Verify the §8 hybrid Ed25519 ∧ ML-DSA-65 signature on a
/// [`BlockFile`] without decapsulating any recipient or AEAD-decrypting
/// the body. Useful for callers that only need authentication
/// (conflict-copy ingest in [`crate::sync::ingest`]) and don't have or
/// don't need the recipient/reader keys.
///
/// Returns `Ok(())` only if BOTH signature halves verify — there is no
/// OR-short-circuit. A failure of either Ed25519 or ML-DSA-65 yields
/// [`BlockError::Sig`] (or its inner variants), matching the
/// same enforcement as [`decrypt_block`] step 2.
pub fn verify_block_signature(
    block: &BlockFile,
    sender_ed_pk: &Ed25519Public,
    sender_pq_pk: &MlDsa65Public,
) -> Result<(), BlockError> {
    let m = signed_message_bytes(
        &block.header,
        &block.recipients,
        &block.aead_nonce,
        &block.aead_ct,
        &block.aead_tag,
    )?;
    sig::verify(SigRole::Block, &m, &block.sig, sender_ed_pk, sender_pq_pk)?;
    Ok(())
}

/// Build the AEAD AAD for the block body: the on-disk bytes from `magic`
/// through end of `recipient_entries` (§6.1). Computed by re-encoding the
/// header and recipient table — the same bytes the writer just emitted,
/// or that the reader just parsed. Wraps both in one buffer so both
/// encrypt and decrypt sides feed the AEAD identical AAD.
fn build_body_aad(
    header: &BlockHeader,
    recipients: &[RecipientWrap],
) -> Result<Vec<u8>, BlockError> {
    let header_bytes = encode_header(header)?;
    let recipient_bytes = encode_recipient_table(recipients)?;
    let mut aad = Vec::with_capacity(header_bytes.len() + recipient_bytes.len());
    aad.extend_from_slice(&header_bytes);
    aad.extend_from_slice(&recipient_bytes);
    Ok(aad)
}

/// Build the signed-message bytes for the §6.1 / §8 block hybrid
/// signature: the on-disk bytes from `magic` through `aead_tag`
/// inclusive — i.e. everything before the signature suffix starts.
/// Mirrors [`build_body_aad`] in shape: re-encode the header and
/// recipient table, then concatenate the AEAD section.
///
/// Critical: do NOT prepend [`crate::crypto::kdf::TAG_BLOCK_SIG`] here.
/// [`crate::crypto::sig::sign`] / [`crate::crypto::sig::verify`] add the
/// role-tag prefix internally (see [`SigRole::tag`]). Doing it again
/// here would double-tag and break round-trip verification.
fn signed_message_bytes(
    header: &BlockHeader,
    recipients: &[RecipientWrap],
    aead_nonce: &[u8; 24],
    aead_ct: &[u8],
    aead_tag: &[u8; AEAD_TAG_LEN],
) -> Result<Vec<u8>, BlockError> {
    let header_bytes = encode_header(header)?;
    let recipient_bytes = encode_recipient_table(recipients)?;
    let ct_len_u32 = u32::try_from(aead_ct.len()).map_err(|_| BlockError::IntegerOverflow {
        field: "aead_ct_len",
    })?;
    let mut out = Vec::with_capacity(
        header_bytes.len() + recipient_bytes.len() + 24 + 4 + aead_ct.len() + AEAD_TAG_LEN,
    );
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&recipient_bytes);
    out.extend_from_slice(aead_nonce);
    out.extend_from_slice(&ct_len_u32.to_be_bytes());
    out.extend_from_slice(aead_ct);
    out.extend_from_slice(aead_tag);
    Ok(out)
}

/// Build a complete on-disk [`BlockFile`] from a header, a plaintext, and
/// the recipient list (§6.5).
///
/// Steps (mirroring §6.5 1–7):
///
/// 1. Generate a fresh 32-byte Block Content Key from `rng`.
/// 2. For each recipient, [`crate::crypto::kem::encap`] wraps the BCK against
///    the recipient's public-key bundle, producing one [`RecipientWrap`].
/// 3. Sort the recipient table ascending by fingerprint (handled inside
///    [`encode_recipient_table`], which re-runs at AAD-build time).
/// 4. Generate a fresh 24-byte AEAD nonce from `rng`.
/// 5. Canonical-CBOR-encode the plaintext (§6.3).
/// 6. AEAD-encrypt the plaintext under the BCK, with AAD = bytes
///    `magic..end_of_recipient_entries`. The returned `ct || tag` is
///    split into the wire-form `aead_ct` (variable-length) and `aead_tag`
///    (fixed 16 bytes).
/// 7. Compute the §8 hybrid signature over the bytes from `magic`
///    through `aead_tag` inclusive (the role-tag prefix is added by
///    [`crate::crypto::sig::sign`]). The author of the block is the
///    sender, so [`BlockFile::author_fingerprint`] = `sender_card_fingerprint`.
///
/// `rng` is consumed for the BCK, every per-recipient encap, and the
/// body AEAD nonce — in production pass `rand_core::OsRng`. Hybrid
/// signing is deterministic (RFC 8032 Ed25519 + ML-DSA hedged-deterministic),
/// so no extra RNG draws happen at the sign step.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_block<R: RngCore + CryptoRng>(
    rng: &mut R,
    header: &BlockHeader,
    plaintext: &BlockPlaintext,
    sender_card_fingerprint: &Fingerprint,
    sender_pk_bundle: &[u8],
    sender_ed_sk: &Ed25519Secret,
    sender_pq_sk: &MlDsa65Secret,
    recipients: &[RecipientPublicKeys<'_>],
) -> Result<BlockFile, BlockError> {
    if recipients.is_empty() {
        // Catch the empty case here too — `encode_recipient_table` would
        // also catch it, but reporting before doing per-recipient work
        // makes the diagnostic match the §6.2 invariant directly.
        return Err(BlockError::EmptyRecipientList);
    }

    // Step 1: fresh BCK.
    let mut bck_bytes = [0u8; kem::BLOCK_CONTENT_KEY_LEN];
    rng.fill_bytes(&mut bck_bytes);
    let bck = Sensitive::new(bck_bytes);
    // The original stack copy still holds the BCK; zero it before frame
    // reuse so the secret only lives inside `bck`. Same pattern as
    // `crypto::kem::derive_wrap_key`.
    bck_bytes.zeroize();

    // Step 2: per-recipient encap.
    let mut wraps: Vec<RecipientWrap> = Vec::with_capacity(recipients.len());
    for r in recipients {
        let wrap = kem::encap(
            rng,
            sender_card_fingerprint,
            &r.fingerprint,
            sender_pk_bundle,
            r.pk_bundle,
            r.x25519_pk,
            r.ml_kem_768_pk,
            &header.block_uuid,
            &bck,
        )?;
        wraps.push(RecipientWrap {
            recipient_fingerprint: r.fingerprint,
            wrap,
        });
    }

    // Step 3: sort + dedup are handled inside encode_recipient_table.
    // We sort `wraps` here too so that the recipient list inside the
    // returned BlockFile matches what would be emitted on disk byte-
    // for-byte, and so the AAD computed below matches.
    wraps.sort_by_key(|w| w.recipient_fingerprint);
    for w in wraps.windows(2) {
        if w[0].recipient_fingerprint == w[1].recipient_fingerprint {
            return Err(BlockError::DuplicateRecipient {
                fingerprint: w[0].recipient_fingerprint,
            });
        }
    }

    // Step 4: fresh AEAD nonce.
    let aead_nonce: AeadNonce = aead::random_nonce(rng);

    // Step 5: canonical-CBOR plaintext. `pt_bytes` is a cleartext CBOR copy
    // of every record in the block — every password, note and TOTP seed —
    // so it must be wiped on every exit path (normal return, an early `?`,
    // or an unwinding panic), the same PROPERTY the `bundle_plaintext`
    // pattern in `unlock::create_vault_unchecked` establishes (#513, #357)
    // — and, as of #571, by the same MECHANISM. `encode_plaintext` returns
    // `SecretBytes` directly (#558, #565): the wrap is structural, part of
    // the function's return type, rather than a separate
    // `SecretBytes::new(..)` call here that a future edit could silently
    // drop. Until #571 this comment contrasted the two, `bundle_plaintext`
    // then being the last caller-side
    // `SecretBytes::new(identity.to_canonical_cbor()?)` of the #558 class;
    // `bundle::to_canonical_cbor` has since made the same move, so the
    // sites now match rather than contrast.
    let pt_bytes = encode_plaintext(plaintext)?;

    // Step 6: AAD = bytes magic..end_of_recipient_entries; AEAD-encrypt.
    let aad = build_body_aad(header, &wraps)?;
    let mut bck_key_bytes = *bck.expose();
    let bck_key: AeadKey = Sensitive::new(bck_key_bytes);
    bck_key_bytes.zeroize();
    let ct_with_tag = aead::encrypt(&bck_key, &aead_nonce, &aad, pt_bytes.expose())?;
    debug_assert_eq!(ct_with_tag.len(), pt_bytes.expose().len() + AEAD_TAG_LEN);

    // Split (ct || tag) into aead_ct (variable) and aead_tag (16).
    let split_at = ct_with_tag.len() - AEAD_TAG_LEN;
    let aead_ct = ct_with_tag[..split_at].to_vec();
    let mut aead_tag = [0u8; AEAD_TAG_LEN];
    aead_tag.copy_from_slice(&ct_with_tag[split_at..]);

    // Step 7 (§6.5 step 7): hybrid-sign the bytes from `magic` through
    // `aead_tag` inclusive. crypto::sig::sign prepends TAG_BLOCK_SIG
    // internally — passing it here would double-tag.
    let m = signed_message_bytes(header, &wraps, &aead_nonce, &aead_ct, &aead_tag)?;
    let sig = sig::sign(SigRole::Block, &m, sender_ed_sk, sender_pq_sk)?;

    Ok(BlockFile {
        header: header.clone(),
        recipients: wraps,
        aead_nonce,
        aead_ct,
        aead_tag,
        author_fingerprint: *sender_card_fingerprint,
        sig,
    })
}

/// Open a [`BlockFile`] and return the decrypted [`BlockPlaintext`]
/// (§6.4).
///
/// Steps (§6.4 1–9):
///
/// 1. Cross-check `block.author_fingerprint == sender_card_fingerprint`
///    (§6.4 step 6 — "look up author_fingerprint to obtain verification
///    keys"). Mismatch → [`BlockError::AuthorFingerprintMismatch`].
/// 2. Hybrid-verify the §8 signature over the bytes from `magic`
///    through `aead_tag` inclusive (§6.4 step 7). Failure →
///    [`BlockError::Sig`]. Verify happens BEFORE hybrid-decap so a
///    forged file is rejected before any secret-key operation runs.
/// 3. Locate the reader's entry by `reader_card_fingerprint` lookup
///    against the recipient table. Missing → [`BlockError::NotARecipient`].
/// 4. Hybrid-decap that entry to recover the BCK
///    ([`crate::crypto::kem::decap`]).
/// 5. Compute AAD = bytes from `magic` through end of `recipient_entries`.
/// 6. AEAD-decrypt `aead_ct || aead_tag` under the BCK with that AAD.
///    Failure surfaces as [`BlockError::Aead`] (position-specific to
///    the block body).
/// 7. Parse the plaintext as canonical CBOR ([`decode_plaintext`]).
/// 8. Cross-check `plaintext.block_uuid == header.block_uuid`
///    ([`BlockError::BlockUuidMismatch`]).
#[allow(clippy::too_many_arguments)]
pub fn decrypt_block(
    block: &BlockFile,
    sender_card_fingerprint: &Fingerprint,
    sender_pk_bundle: &[u8],
    sender_ed_pk: &Ed25519Public,
    sender_pq_pk: &MlDsa65Public,
    reader_card_fingerprint: &Fingerprint,
    reader_pk_bundle: &[u8],
    reader_x_sk: &kem::X25519Secret,
    reader_pq_sk: &kem::MlKem768Secret,
) -> Result<BlockPlaintext, BlockError> {
    // Step 1: author fingerprint cross-check (§6.4 step 6). Reject
    // before any signature- or KEM-related work to make the diagnostic
    // point at the actual problem (wrong sender, not bad signature).
    if &block.author_fingerprint != sender_card_fingerprint {
        return Err(BlockError::AuthorFingerprintMismatch {
            expected: *sender_card_fingerprint,
            found: block.author_fingerprint,
        });
    }

    // Step 2: hybrid-verify the §8 block signature. Done BEFORE
    // hybrid-decap so a tampered/forged file never causes a private-key
    // operation to run. crypto::sig::verify prepends TAG_BLOCK_SIG
    // internally — passing it here would double-tag and break verify.
    let m = signed_message_bytes(
        &block.header,
        &block.recipients,
        &block.aead_nonce,
        &block.aead_ct,
        &block.aead_tag,
    )?;
    sig::verify(SigRole::Block, &m, &block.sig, sender_ed_pk, sender_pq_pk)?;

    // Step 3: locate the reader's entry. Linear scan is fine — the
    // recipient list is small (typical: handful, hard cap u16::MAX) and
    // this avoids materialising a HashMap for one lookup.
    let entry = block
        .recipients
        .iter()
        .find(|r| &r.recipient_fingerprint == reader_card_fingerprint)
        .ok_or(BlockError::NotARecipient {
            fingerprint: *reader_card_fingerprint,
        })?;

    // Step 4: hybrid-decap to recover the BCK.
    let bck = kem::decap(
        &entry.wrap,
        sender_card_fingerprint,
        reader_card_fingerprint,
        sender_pk_bundle,
        reader_pk_bundle,
        reader_x_sk,
        reader_pq_sk,
        &block.header.block_uuid,
    )?;

    // Step 5: AAD from the on-disk bytes magic..end_of_recipient_entries.
    let aad = build_body_aad(&block.header, &block.recipients)?;

    // Step 6: re-concatenate (aead_ct || aead_tag) for the AEAD API.
    let mut ct_with_tag = Vec::with_capacity(block.aead_ct.len() + AEAD_TAG_LEN);
    ct_with_tag.extend_from_slice(&block.aead_ct);
    ct_with_tag.extend_from_slice(&block.aead_tag);
    let mut bck_key_bytes = *bck.expose();
    let bck_key: AeadKey = Sensitive::new(bck_key_bytes);
    bck_key_bytes.zeroize();
    let pt_secret = aead::decrypt(&bck_key, &block.aead_nonce, &aad, &ct_with_tag)?;

    // Step 7: parse the canonical-CBOR plaintext. SecretBytes derefs to
    // a byte slice via `expose`; the resulting `BlockPlaintext` itself
    // contains record fields whose `value` may carry secret material —
    // the surrounding caller is responsible for handling it accordingly.
    let plaintext = decode_plaintext(pt_secret.expose())?;

    // Step 8: §6.4 step 9 cross-check.
    if plaintext.block_uuid != block.header.block_uuid {
        return Err(BlockError::BlockUuidMismatch {
            header: block.header.block_uuid,
            plaintext: plaintext.block_uuid,
        });
    }

    Ok(plaintext)
}

#[cfg(test)]
mod tests;
