//! §4.2's repeated-value rules, expressed once for both directions.
//!
//! `docs/vault-format.md` §4.2 constrains four of the manifest's five
//! sorted arrays to hold no repeated value:
//!
//! | Array | Unique by |
//! |---|---|
//! | `vector_clock` | `device_uuid` |
//! | each block's `vector_clock_summary` | `device_uuid` |
//! | `blocks` | `block_uuid` |
//! | `trash` | `block_uuid` |
//!
//! `recipients` is the **explicit exception** — a repeated `contact_uuid`
//! denotes no additional grant, so it is accepted and round-trips. Do not
//! "tidy up" that asymmetry into a fifth rule: it would narrow a v1-frozen
//! decoder, and both
//! `encode::tests::uniqueness::encode_manifest_accepts_a_duplicate_contact_uuid_in_recipients`
//! (plain backticks, not an intra-doc link: it is a `#[cfg(test)]` item, so
//! the link would never resolve — and this module is private, so the #92
//! rustdoc gate would never say so) and the
//! `recipients__duplicate_contact_uuid` row of
//! `core/tests/data/manifest_uniqueness_kat.json` exist to red when
//! someone tries.
//!
//! ## Why this is a module rather than four inline scans
//!
//! **Sortedness and distinctness are independent**, which is what makes
//! these rules need their own enforcement at all: `[x, x]` *is* sorted, so
//! neither the encoder's sort nor the decoder's §4.3 step-4
//! re-encode-and-compare can see a repeat. A body carrying one re-encodes
//! to itself byte for byte.
//!
//! The rule was written out three times in `decode/entries.rs` and,
//! after #600, needed four more on the encode side. Seven hand-copies of
//! one sentence from a frozen spec is how the two directions drift — and
//! they had already drifted, which is the whole of #600: the reader
//! enforced all four rules and the writer enforced none, so
//! `encode_manifest` could emit, and `sign_manifest` sign, a body
//! `decode_manifest` refuses to open. Both directions now call
//! [`first_repeat_index`], directly or through [`has_repeat`], so
//! deleting it reds both.

use std::collections::BTreeSet;

use super::{Manifest, ManifestError};
use crate::vault::block::VectorClockEntry;

/// The position, in the order given, of the first entry of `ids` whose
/// value already appeared at an earlier position; `None` if all are
/// distinct (#903).
///
/// CALLER order, not sorted order, so the encode-side errors can name the
/// entry as the caller built it — the convention #611 set for
/// [`ManifestError::EncodeVectorClockDuplicateDevice`]'s `block_index`.
/// An ordered set rather than a sort-and-scan because a sort discards the
/// positions this function exists to report. `O(n log n)`, as before.
pub(super) fn first_repeat_index<T: Ord>(ids: impl IntoIterator<Item = T>) -> Option<usize> {
    let mut seen = BTreeSet::new();
    ids.into_iter().position(|id| !seen.insert(id))
}

/// Whether `ids` holds the same value twice: [`first_repeat_index`] for
/// callers whose variant carries no element position — the decoder's
/// three scans and the encoder's two vector-clock checks.
pub(super) fn has_repeat<T: Ord>(ids: impl IntoIterator<Item = T>) -> bool {
    first_repeat_index(ids).is_some()
}

/// The `device_uuid` of every entry in one vector-clock array.
///
/// Shared by the two arrays §4.2 constrains by `device_uuid` — the
/// vault-level `vector_clock` and each block's `vector_clock_summary` —
/// which is also why the read side gives them one shared error variant.
pub(super) fn device_uuids(entries: &[VectorClockEntry]) -> Vec<[u8; super::UUID_LEN]> {
    entries.iter().map(|e| e.device_uuid).collect()
}

/// Reject a [`Manifest`] that violates any of §4.2's four repeated-value
/// rules, BEFORE it is encoded (#600).
///
/// The writer half of a rule whose reader half `decode_manifest` has
/// enforced since v1. Order of the checks is not observable — a manifest
/// violating two rules is rejected either way — so they run cheapest
/// first: the three flat top-level arrays before the per-block walk.
///
/// **It is also on the DECODE path, and cannot fire there.** §4.3 step 4
/// re-encodes the parsed manifest through `encode_manifest` (not through
/// a lower-level helper — deliberately, so the bytes step 4 compares
/// against are the bytes a writer would actually emit), so this function
/// runs on every vault open too. `parse_manifest_map` has already
/// rejected all four repeat shapes by then, with the DECODE-side
/// variants, so what reaches here is repeat-free by construction and the
/// cost is a second scan of four short arrays.
///
/// That ordering is load-bearing rather than incidental: if it ever
/// reversed, a corrupt file would surface as `EncodeDuplicateBlockUuid`
/// from `decode_manifest` — an error saying the caller asked to encode
/// something, about a body the caller only asked to read.
/// `decode::entries::tests::distinct_values`'s three `rejects_duplicate_*`
/// tests pin the direction, since each asserts the decode-side variant
/// specifically.
pub(super) fn check_no_repeated_array_values(m: &Manifest) -> Result<(), ManifestError> {
    if has_repeat(device_uuids(&m.vector_clock)) {
        return Err(ManifestError::EncodeVectorClockDuplicateDevice { block_index: None });
    }
    if let Some(index) = first_repeat_index(m.blocks.iter().map(|b| b.block_uuid)) {
        return Err(ManifestError::EncodeDuplicateBlockUuid { index });
    }
    if let Some(index) = first_repeat_index(m.trash.iter().map(|t| t.block_uuid)) {
        return Err(ManifestError::EncodeDuplicateTrashUuid { index });
    }
    // §4.2 constrains "**each** block's" summary, not merely the first: a
    // writer checking only `blocks[0]` is a divergence the corpus's
    // `vector_clock_summary__duplicate_device_uuid` row plants in
    // `blocks[1]` precisely to catch.
    for (i, block) in m.blocks.iter().enumerate() {
        if has_repeat(device_uuids(&block.vector_clock_summary)) {
            return Err(ManifestError::EncodeVectorClockDuplicateDevice {
                block_index: Some(i),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
