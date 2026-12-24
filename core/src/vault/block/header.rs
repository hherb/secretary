//! The §6.1 binary header and §6.2 recipient table codecs, and the
//! big-endian byte readers, three of them shared with `file.rs`.

use crate::crypto::kem::HybridWrap;
use crate::version::{FORMAT_VERSION, MAGIC, SUITE_ID};

use super::*;

/// Encode a [`BlockHeader`] to its `vault-format.md` §6.1 binary form
/// (bytes from `magic` through the end of `vector_clock_entries`).
///
/// Vector clock entries are sorted ascending by `device_uuid` before
/// emission (§6.1). Duplicate `device_uuid`s are rejected here rather
/// than silently coalesced — a duplicate is structurally invalid and
/// likely indicates a caller bug.
pub fn encode_header(header: &BlockHeader) -> Result<Vec<u8>, BlockError> {
    let mut sorted: Vec<VectorClockEntry> = header.vector_clock.clone();
    sorted.sort_by_key(|e| e.device_uuid);
    // Detect duplicates after sorting — adjacent equal device_uuids.
    for w in sorted.windows(2) {
        if w[0].device_uuid == w[1].device_uuid {
            return Err(BlockError::VectorClockDuplicateDevice);
        }
    }
    let count = u16::try_from(sorted.len()).map_err(|_| BlockError::IntegerOverflow {
        field: "vector_clock_count",
    })?;

    let mut out = Vec::with_capacity(HEADER_PREFIX_LEN + 2 + sorted.len() * VECTOR_CLOCK_ENTRY_LEN);
    out.extend_from_slice(&header.magic.to_be_bytes());
    out.extend_from_slice(&header.format_version.to_be_bytes());
    out.extend_from_slice(&header.suite_id.to_be_bytes());
    out.extend_from_slice(&header.file_kind.to_be_bytes());
    out.extend_from_slice(&header.vault_uuid);
    out.extend_from_slice(&header.block_uuid);
    out.extend_from_slice(&header.created_at_ms.to_be_bytes());
    out.extend_from_slice(&header.last_mod_ms.to_be_bytes());

    out.extend_from_slice(&count.to_be_bytes());
    for entry in &sorted {
        out.extend_from_slice(&entry.device_uuid);
        out.extend_from_slice(&entry.counter.to_be_bytes());
    }
    Ok(out)
}

/// Decode a [`BlockHeader`] from `bytes`, returning the parsed header
/// alongside the trailing byte slice (which `decode_block_file` hands to
/// `decode_recipient_table` and the sections after it).
///
/// Validates:
///
/// 1. `magic == MAGIC`, `format_version == FORMAT_VERSION`,
///    `suite_id == SUITE_ID`, `file_kind == FILE_KIND_BLOCK`.
/// 2. Sufficient input length at every field boundary
///    ([`BlockError::Truncated`]).
/// 3. Vector clock entries sorted ascending by `device_uuid`
///    ([`BlockError::VectorClockNotSorted`]).
/// 4. No duplicate `device_uuid`s ([`BlockError::VectorClockDuplicateDevice`]).
/// 5. The declared `vector_clock_count` matches the actual entry count
///    consumed ([`BlockError::VectorClockCountMismatch`] — a structural
///    invariant that pairs with the truncation check).
///
/// Does not validate cross-references to plaintext (e.g. the §6.4 step 9
/// `block_uuid` check), which require decryption.
pub fn decode_header(bytes: &[u8]) -> Result<(BlockHeader, &[u8]), BlockError> {
    let mut pos = 0;

    let magic = read_u32_be(bytes, &mut pos)?;
    if magic != MAGIC {
        return Err(BlockError::BadMagic { found: magic });
    }
    let format_version = read_u16_be(bytes, &mut pos)?;
    if format_version != FORMAT_VERSION {
        return Err(BlockError::UnsupportedFormatVersion {
            found: format_version,
        });
    }
    let suite_id = read_u16_be(bytes, &mut pos)?;
    if suite_id != SUITE_ID {
        return Err(BlockError::UnsupportedSuiteId { found: suite_id });
    }
    let file_kind = read_u16_be(bytes, &mut pos)?;
    if file_kind != FILE_KIND_BLOCK {
        return Err(BlockError::WrongFileKind {
            found: file_kind,
            expected: FILE_KIND_BLOCK,
        });
    }
    let vault_uuid = read_array::<16>(bytes, &mut pos)?;
    let block_uuid = read_array::<16>(bytes, &mut pos)?;
    let created_at_ms = read_u64_be(bytes, &mut pos)?;
    let last_mod_ms = read_u64_be(bytes, &mut pos)?;

    let vector_clock_count = read_u16_be(bytes, &mut pos)?;
    let count_usize = vector_clock_count as usize;
    let needed =
        count_usize
            .checked_mul(VECTOR_CLOCK_ENTRY_LEN)
            .ok_or(BlockError::IntegerOverflow {
                field: "vector_clock_entries",
            })?;
    let available = bytes.len().saturating_sub(pos);
    if available < needed {
        return Err(BlockError::Truncated {
            needed,
            got: available,
        });
    }

    let mut vector_clock: Vec<VectorClockEntry> = Vec::with_capacity(count_usize);
    for _ in 0..count_usize {
        let device_uuid = read_array::<16>(bytes, &mut pos)?;
        let counter = read_u64_be(bytes, &mut pos)?;
        vector_clock.push(VectorClockEntry {
            device_uuid,
            counter,
        });
    }

    // Defence-in-depth: the loop bound was the declared count, so this
    // can only mismatch if a future edit drifts the loop body. Cheap
    // check, kept for spec-conformance assertions.
    if vector_clock.len() != count_usize {
        return Err(BlockError::VectorClockCountMismatch {
            declared: vector_clock_count,
            actual: vector_clock.len(),
        });
    }

    // Spec requires sorted ascending; reject unsorted rather than
    // silently re-sorting (matches `bundle_file::decode`'s strict-mode
    // posture).
    for w in vector_clock.windows(2) {
        match w[0].device_uuid.cmp(&w[1].device_uuid) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(BlockError::VectorClockDuplicateDevice);
            }
            std::cmp::Ordering::Greater => {
                return Err(BlockError::VectorClockNotSorted);
            }
        }
    }

    let header = BlockHeader {
        magic,
        format_version,
        suite_id,
        file_kind,
        vault_uuid,
        block_uuid,
        created_at_ms,
        last_mod_ms,
        vector_clock,
    };
    Ok((header, &bytes[pos..]))
}

pub(super) fn read_u16_be(bytes: &[u8], pos: &mut usize) -> Result<u16, BlockError> {
    let arr = read_array::<2>(bytes, pos)?;
    Ok(u16::from_be_bytes(arr))
}

pub(super) fn read_u32_be(bytes: &[u8], pos: &mut usize) -> Result<u32, BlockError> {
    let arr = read_array::<4>(bytes, pos)?;
    Ok(u32::from_be_bytes(arr))
}

fn read_u64_be(bytes: &[u8], pos: &mut usize) -> Result<u64, BlockError> {
    let arr = read_array::<8>(bytes, pos)?;
    Ok(u64::from_be_bytes(arr))
}

pub(super) fn read_array<const N: usize>(
    bytes: &[u8],
    pos: &mut usize,
) -> Result<[u8; N], BlockError> {
    let available = bytes.len().saturating_sub(*pos);
    if available < N {
        return Err(BlockError::Truncated {
            needed: N,
            got: available,
        });
    }
    let out: [u8; N] = bytes[*pos..*pos + N]
        .try_into()
        .expect("bounds check above guarantees N bytes");
    *pos += N;
    Ok(out)
}

/// Serialize one [`RecipientWrap`] to its [`RECIPIENT_ENTRY_LEN`] (1208)
/// byte wire form per §6.2. Rejects a wrap whose `ct_pq` is not exactly
/// [`ML_KEM_768_CT_LEN`] (1088) bytes or whose `ct_w` is not exactly
/// `BCK length + AEAD_TAG_LEN` (32 + 16 = 48) bytes — both of those are
/// invariants of [`HybridWrap`] from a well-formed [`crate::crypto::kem::encap`]
/// call, but a hand-constructed wrap could violate them, so we check.
fn encode_recipient(r: &RecipientWrap) -> Result<Vec<u8>, BlockError> {
    if r.wrap.ct_pq.len() != ML_KEM_768_CT_LEN {
        return Err(BlockError::RecipientCtPqWrongLength {
            found: r.wrap.ct_pq.len(),
        });
    }
    // ct_w = wrap_ct (32 bytes BCK ciphertext) || wrap_tag (16 bytes
    // Poly1305). Reject any other length so the on-disk split is
    // unambiguous. Position-specific error: this is a recipient-table
    // wire-format violation, not a body-AEAD failure, so it gets its
    // own variant rather than abusing BlockError::Aead.
    if r.wrap.ct_w.len() != kem::BLOCK_CONTENT_KEY_LEN + AEAD_TAG_LEN {
        return Err(BlockError::RecipientCtWrongLength {
            found: r.wrap.ct_w.len(),
        });
    }

    let mut out = Vec::with_capacity(RECIPIENT_ENTRY_LEN);
    out.extend_from_slice(&r.recipient_fingerprint);
    out.extend_from_slice(&r.wrap.ct_x);
    out.extend_from_slice(&r.wrap.ct_pq);
    out.extend_from_slice(&r.wrap.nonce_w);
    // ct_w is already (wrap_ct || wrap_tag); the on-disk split is purely
    // a wire-format presentation, the two are concatenated again on
    // read for AEAD-decrypt. Here we just emit the same bytes.
    out.extend_from_slice(&r.wrap.ct_w);
    debug_assert_eq!(out.len(), RECIPIENT_ENTRY_LEN);
    Ok(out)
}

/// Parse one §6.2 recipient entry from a [`RECIPIENT_ENTRY_LEN`]-byte
/// slice. Strict length check; the caller (`decode_recipient_table`) is
/// responsible for slicing the table into the correct chunks first.
fn decode_recipient(bytes: &[u8]) -> Result<RecipientWrap, BlockError> {
    if bytes.len() != RECIPIENT_ENTRY_LEN {
        return Err(BlockError::Truncated {
            needed: RECIPIENT_ENTRY_LEN,
            got: bytes.len(),
        });
    }
    let mut pos = 0;
    let recipient_fingerprint = read_array::<16>(bytes, &mut pos)?;
    let ct_x = read_array::<X25519_PK_LEN>(bytes, &mut pos)?;
    let ct_pq = bytes[pos..pos + ML_KEM_768_CT_LEN].to_vec();
    pos += ML_KEM_768_CT_LEN;
    let nonce_w = read_array::<24>(bytes, &mut pos)?;
    // wrap_ct (32) || wrap_tag (16) = 48 bytes ct_w as kem.rs holds it.
    let ct_w = bytes[pos..pos + kem::BLOCK_CONTENT_KEY_LEN + AEAD_TAG_LEN].to_vec();
    pos += kem::BLOCK_CONTENT_KEY_LEN + AEAD_TAG_LEN;
    debug_assert_eq!(pos, RECIPIENT_ENTRY_LEN);

    Ok(RecipientWrap {
        recipient_fingerprint,
        wrap: HybridWrap {
            ct_x,
            ct_pq,
            nonce_w,
            ct_w,
        },
    })
}

/// Serialize the recipient table to its §6.1 / §6.2 wire form:
/// `recipient_count` (u16 BE) followed by `recipient_count × 1208` bytes
/// of entries.
///
/// Sorts entries ascending by `recipient_fingerprint` before emission
/// (defensive — don't trust caller order). Rejects the empty list
/// ([`BlockError::EmptyRecipientList`]: §6.2 requires the owner is
/// always a recipient), duplicate fingerprints
/// ([`BlockError::DuplicateRecipient`]), and counts beyond
/// [`u16::MAX`] ([`BlockError::TooManyRecipients`]: the wire-format
/// length prefix is u16).
pub fn encode_recipient_table(recipients: &[RecipientWrap]) -> Result<Vec<u8>, BlockError> {
    if recipients.is_empty() {
        return Err(BlockError::EmptyRecipientList);
    }
    if recipients.len() > u16::MAX as usize {
        return Err(BlockError::TooManyRecipients {
            count: recipients.len(),
        });
    }

    let mut sorted: Vec<RecipientWrap> = recipients.to_vec();
    sorted.sort_by_key(|w| w.recipient_fingerprint);
    for w in sorted.windows(2) {
        if w[0].recipient_fingerprint == w[1].recipient_fingerprint {
            return Err(BlockError::DuplicateRecipient {
                fingerprint: w[0].recipient_fingerprint,
            });
        }
    }

    // Length narrowing safe: bounds-checked above.
    let count = sorted.len() as u16;
    let mut out = Vec::with_capacity(2 + sorted.len() * RECIPIENT_ENTRY_LEN);
    out.extend_from_slice(&count.to_be_bytes());
    for r in &sorted {
        out.extend_from_slice(&encode_recipient(r)?);
    }
    Ok(out)
}

/// Parse the §6.2 recipient table from `bytes`, returning the parsed
/// [`Vec<RecipientWrap>`] alongside the trailing byte slice (which the
/// AEAD-body decoder then consumes).
///
/// Validates:
///
/// 1. Sufficient input length at the count prefix and the entry array
///    ([`BlockError::Truncated`]).
/// 2. Each entry parses as a well-formed [`RecipientWrap`].
/// 3. Entries arrive sorted ascending by `recipient_fingerprint`
///    ([`BlockError::RecipientsNotSorted`] — strict, mirrors the vector
///    clock posture).
/// 4. No duplicate fingerprints
///    ([`BlockError::DuplicateRecipient`]).
/// 5. Non-empty table ([`BlockError::EmptyRecipientList`]).
pub fn decode_recipient_table(bytes: &[u8]) -> Result<(Vec<RecipientWrap>, &[u8]), BlockError> {
    let mut pos = 0;
    let count = read_u16_be(bytes, &mut pos)?;
    let count_usize = count as usize;
    if count_usize == 0 {
        return Err(BlockError::EmptyRecipientList);
    }
    let needed = count_usize
        .checked_mul(RECIPIENT_ENTRY_LEN)
        .ok_or(BlockError::TooManyRecipients { count: count_usize })?;
    let available = bytes.len().saturating_sub(pos);
    if available < needed {
        return Err(BlockError::Truncated {
            needed,
            got: available,
        });
    }

    let mut recipients: Vec<RecipientWrap> = Vec::with_capacity(count_usize);
    for _ in 0..count_usize {
        let entry_bytes = &bytes[pos..pos + RECIPIENT_ENTRY_LEN];
        recipients.push(decode_recipient(entry_bytes)?);
        pos += RECIPIENT_ENTRY_LEN;
    }

    // Strict-mode: must be sorted ascending and unique.
    for w in recipients.windows(2) {
        match w[0].recipient_fingerprint.cmp(&w[1].recipient_fingerprint) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(BlockError::DuplicateRecipient {
                    fingerprint: w[0].recipient_fingerprint,
                });
            }
            std::cmp::Ordering::Greater => {
                return Err(BlockError::RecipientsNotSorted);
            }
        }
    }

    Ok((recipients, &bytes[pos..]))
}

#[cfg(test)]
mod tests;
