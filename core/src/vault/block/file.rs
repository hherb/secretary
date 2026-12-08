//! The §6.1 AEAD body section and trailing signature suffix, and the
//! whole-[`BlockFile`] wire codec.

use crate::crypto::aead::AEAD_TAG_LEN;
use crate::crypto::sig::{HybridSig, MlDsa65Sig, ED25519_SIG_LEN};
use crate::identity::fingerprint::Fingerprint;

use super::header::{read_array, read_u16_be, read_u32_be};
use super::*;

/// Serialize the AEAD body section (§6.1, bytes from `aead_nonce`
/// through `aead_tag` inclusive). The `plaintext_len` length prefix is
/// the *plaintext* length — the AEAD ciphertext (without the tag) — not
/// `aead_ct.len() + AEAD_TAG_LEN`. See [`BlockFile::aead_ct`] for the
/// split rationale.
fn encode_aead_section(block: &BlockFile) -> Result<Vec<u8>, BlockError> {
    let ct_len_u32 =
        u32::try_from(block.aead_ct.len()).map_err(|_| BlockError::IntegerOverflow {
            field: "aead_ct_len",
        })?;
    let mut out = Vec::with_capacity(24 + 4 + block.aead_ct.len() + AEAD_TAG_LEN);
    out.extend_from_slice(&block.aead_nonce);
    out.extend_from_slice(&ct_len_u32.to_be_bytes());
    out.extend_from_slice(&block.aead_ct);
    out.extend_from_slice(&block.aead_tag);
    Ok(out)
}

/// Parsed §6.1 AEAD section: nonce, ciphertext, and tag, plus the
/// trailing byte slice. Internal-use struct for [`decode_aead_section`];
/// the public surface returns these fields as part of [`BlockFile`].
struct AeadSection<'a> {
    aead_nonce: [u8; 24],
    aead_ct: Vec<u8>,
    aead_tag: [u8; AEAD_TAG_LEN],
    rest: &'a [u8],
}

/// Parse the AEAD body section from `bytes`, returning the parsed
/// fields plus the trailing slice.
///
/// Strict on lengths: a declared `aead_ct_len` larger than the
/// remaining input surfaces as [`BlockError::Truncated`], not as a
/// later AEAD-decrypt failure (so the diagnostic points at the actual
/// problem).
fn decode_aead_section(bytes: &[u8]) -> Result<AeadSection<'_>, BlockError> {
    let mut pos = 0;
    let aead_nonce = read_array::<24>(bytes, &mut pos)?;
    let aead_ct_len = read_u32_be(bytes, &mut pos)? as usize;

    let available = bytes.len().saturating_sub(pos);
    let needed = aead_ct_len
        .checked_add(AEAD_TAG_LEN)
        .ok_or(BlockError::IntegerOverflow {
            field: "aead_ct_len",
        })?;
    if available < needed {
        return Err(BlockError::Truncated {
            needed,
            got: available,
        });
    }

    let aead_ct = bytes[pos..pos + aead_ct_len].to_vec();
    pos += aead_ct_len;
    let aead_tag = read_array::<AEAD_TAG_LEN>(bytes, &mut pos)?;
    Ok(AeadSection {
        aead_nonce,
        aead_ct,
        aead_tag,
        rest: &bytes[pos..],
    })
}

/// Serialize the §6.1 trailing hybrid-signature suffix:
/// `author_fingerprint (16) || sig_ed_len (u16 BE) || sig_ed (64) ||
/// sig_pq_len (u16 BE) || sig_pq`.
///
/// `sig_ed_len` is hard-validated against [`ED25519_SIG_LEN`] (64). The
/// type alias [`Ed25519Sig`](crate::crypto::sig::Ed25519Sig) is
/// `[u8; 64]` so a [`HybridSig`] always carries a 64-byte `sig_ed`, but
/// the check belongs here for future-proofing if the alias ever changes
/// shape. `sig_pq_len` is bounded by `u16::MAX`; the spec does not pin
/// the PQ signature length on the wire (only [`ED25519_SIG_LEN`] is
/// fixed), so we only enforce the length-prefix's u16 ceiling rather
/// than [`crate::crypto::sig::ML_DSA_65_SIG_LEN`].
fn encode_signature_suffix(author: &Fingerprint, sig: &HybridSig) -> Result<Vec<u8>, BlockError> {
    if sig.sig_ed.len() != ED25519_SIG_LEN {
        return Err(BlockError::SigEdWrongLength {
            found: sig.sig_ed.len(),
        });
    }
    let sig_pq_bytes = sig.sig_pq.as_bytes();
    if sig_pq_bytes.len() > u16::MAX as usize {
        return Err(BlockError::SigPqTooLong {
            found: sig_pq_bytes.len(),
        });
    }
    // Length narrowings safe — both bounds-checked above.
    let sig_ed_len_u16 = sig.sig_ed.len() as u16;
    let sig_pq_len_u16 = sig_pq_bytes.len() as u16;

    let mut out = Vec::with_capacity(16 + 2 + sig.sig_ed.len() + 2 + sig_pq_bytes.len());
    out.extend_from_slice(author);
    out.extend_from_slice(&sig_ed_len_u16.to_be_bytes());
    out.extend_from_slice(&sig.sig_ed);
    out.extend_from_slice(&sig_pq_len_u16.to_be_bytes());
    out.extend_from_slice(sig_pq_bytes);
    Ok(out)
}

/// Parse the §6.1 trailing hybrid-signature suffix from `bytes`,
/// returning `(author_fingerprint, sig, &remaining)` where `&remaining`
/// is the slice after the suffix. End-of-file in v1 leaves `remaining`
/// empty; [`decode_block_file`] enforces that with
/// [`BlockError::TrailingBytes`].
///
/// Validates `sig_ed_len == ED25519_SIG_LEN` strictly and rejects
/// truncated input at every field boundary.
fn decode_signature_suffix(bytes: &[u8]) -> Result<(Fingerprint, HybridSig, &[u8]), BlockError> {
    let mut pos = 0;
    let author = read_array::<16>(bytes, &mut pos)?;
    let sig_ed_len = read_u16_be(bytes, &mut pos)? as usize;
    if sig_ed_len != ED25519_SIG_LEN {
        return Err(BlockError::SigEdWrongLength { found: sig_ed_len });
    }
    let sig_ed = read_array::<ED25519_SIG_LEN>(bytes, &mut pos)?;

    let sig_pq_len = read_u16_be(bytes, &mut pos)? as usize;
    // §6.1 / §14 pin sig_pq at ML_DSA_65_SIG_LEN (3309) under suite
    // secretary-v1-pq-hybrid. Reject a wire-format length mismatch
    // before reading the bytes, as a parse error — same shape as the
    // SigEdWrongLength check above. Letting MlDsa65Sig::from_bytes
    // surface this as SigError::InvalidSignatureLength via the Sig
    // variant would conflate parse errors with sign / verify failures
    // and break symmetry with SigEdWrongLength (PR #1 review-fix
    // 97af857 / Task 4 fix 7fa9a7b discipline).
    if sig_pq_len != crate::crypto::sig::ML_DSA_65_SIG_LEN {
        return Err(BlockError::SigPqWrongLength { found: sig_pq_len });
    }
    let available = bytes.len().saturating_sub(pos);
    if available < sig_pq_len {
        return Err(BlockError::Truncated {
            needed: sig_pq_len,
            got: available,
        });
    }
    let sig_pq_bytes = bytes[pos..pos + sig_pq_len].to_vec();
    pos += sig_pq_len;

    // MlDsa65Sig::from_bytes hard-pins length at ML_DSA_65_SIG_LEN; the
    // earlier wire-format check makes this defensive (cannot fire today)
    // but it stays as the construction path for the typed wrapper.
    let sig_pq = MlDsa65Sig::from_bytes(&sig_pq_bytes)?;

    Ok((author, HybridSig { sig_ed, sig_pq }, &bytes[pos..]))
}

/// Serialize a [`BlockFile`] to its complete §6.1 wire form (bytes from
/// `magic` through `sig_pq` inclusive — header, recipient table, AEAD
/// body, and the trailing hybrid-signature suffix).
pub fn encode_block_file(block: &BlockFile) -> Result<Vec<u8>, BlockError> {
    let header_bytes = encode_header(&block.header)?;
    let recipient_bytes = encode_recipient_table(&block.recipients)?;
    let aead_bytes = encode_aead_section(block)?;
    let sig_bytes = encode_signature_suffix(&block.author_fingerprint, &block.sig)?;

    let mut out = Vec::with_capacity(
        header_bytes.len() + recipient_bytes.len() + aead_bytes.len() + sig_bytes.len(),
    );
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&recipient_bytes);
    out.extend_from_slice(&aead_bytes);
    out.extend_from_slice(&sig_bytes);
    Ok(out)
}

/// Parse a complete [`BlockFile`] from `bytes` (header, recipient table,
/// AEAD body, signature suffix). Rejects any trailing bytes after the
/// signature suffix with [`BlockError::TrailingBytes`] — the §6.1 file
/// format is fixed-length-suffix and v1 defines no forward-compat
/// trailing fields.
pub fn decode_block_file(bytes: &[u8]) -> Result<BlockFile, BlockError> {
    let (header, rest) = decode_header(bytes)?;
    let (recipients, rest) = decode_recipient_table(rest)?;
    let aead = decode_aead_section(rest)?;
    let (author_fingerprint, sig, rest) = decode_signature_suffix(aead.rest)?;
    if !rest.is_empty() {
        return Err(BlockError::TrailingBytes { count: rest.len() });
    }
    Ok(BlockFile {
        header,
        recipients,
        aead_nonce: aead.aead_nonce,
        aead_ct: aead.aead_ct,
        aead_tag: aead.aead_tag,
        author_fingerprint,
        sig,
    })
}
