//! The corpus table: one [`Case`] per §4.2 repeated-value rule, plus the
//! all-distinct control and the documented `recipients` exception.

use ciborium::Value;
use secretary_core::vault::manifest::{Manifest, ManifestError};

use super::surgery::{copy_element, copy_field, Array};

/// One array-level uniqueness case: a mutation applied to the
/// all-distinct baseline, plus the verdict §4.2 assigns it.
pub struct Case {
    pub label: &'static str,
    /// Applied to a fresh [`base_manifest`]. A no-op for the control.
    ///
    /// Since #600 this no longer builds the fixture bytes — [`plant`]
    /// does. It drives the WRITER-side assertion instead: what
    /// `encode_manifest` must do when handed this manifest. Keeping
    /// both is what makes §4.2's two halves executable from one table.
    ///
    /// [`base_manifest`]: super::build::base_manifest
    /// [`plant`]: Self::plant
    pub mutate: fn(&mut Manifest),
    /// Applied to the PARSED baseline body, and the sole source of
    /// this row's fixture bytes.
    ///
    /// Expresses the same edit as [`mutate`] one layer down, on CBOR
    /// rather than on the typed struct, because `encode_manifest` now
    /// refuses to emit four of the six (#600). The two cannot be
    /// cross-checked on a REJECT row — the encoder produces nothing to
    /// compare against — so each `plant` is written to mirror its
    /// `mutate` and the ACCEPT rows carry the cross-check for the
    /// mechanism.
    ///
    /// [`mutate`]: Self::mutate
    pub plant: fn(&mut Value),
    /// What BOTH directions MUST do — the specification, not an
    /// observed value. See `generate_manifest_uniqueness_kat`'s doc.
    pub verdict: Verdict,
}

/// §4.2's verdict for one row, in both directions at once.
///
/// **An enum rather than the `bool` + two `Option`s this replaced
/// (#608 review), because that shape made two invalid states
/// representable and both were silent.** A REJECT row written
/// `expect_accept: false, expect_err: None, expect_encode_err: None`
/// compiled, and `manifest_uniqueness_kat_replays` PASSED it —
/// degrading the row to "rejected somehow", which is precisely the
/// vacuity that test's own doc records #599 as having removed. And the
/// surgery-vs-encoder byte cross-check keyed on
/// `expect_encode_err.is_none()` rather than on acceptance, so setting
/// that one field on an ACCEPT row silently disabled the corpus's ONLY
/// defence against `plant` drifting from `mutate`.
///
/// Both are now unrepresentable: a `Reject` cannot omit either
/// predicate, and the cross-check matches on `Accept`, which is what
/// it actually means.
pub enum Verdict {
    /// §4.2 requires both directions to accept. These rows carry the
    /// byte-for-byte `plant`-vs-`encode_manifest` cross-check, which
    /// is possible only here: on a REJECT row the encoder produces
    /// nothing to compare against.
    Accept,
    /// §4.2 requires both directions to reject — each with its OWN
    /// [`ManifestError`] variant, because the two genuinely differ:
    /// the encoder reports `EncodeDuplicateBlockUuid` where the
    /// decoder reports `DuplicateBlockUuid`. Asserting the encode
    /// verdict against the DECODE variant would pass only if the two
    /// were collapsed, which is the design this codebase deliberately
    /// rejected.
    ///
    /// Predicates rather than values because `ManifestError` has no
    /// `PartialEq` (deliberately — several variants carry `CborFault`
    /// payloads). Without them, `is_ok() == false` is the whole
    /// assertion, so a row could be rejected for an entirely
    /// unrelated reason — a malformed body, a missing field — and the
    /// corpus would still report the uniqueness rule as pinned.
    Reject {
        decode: fn(&ManifestError) -> bool,
        encode: fn(&ManifestError) -> bool,
    },
}

impl Verdict {
    /// Whether §4.2 requires this row to be accepted.
    ///
    /// The fixture records this as a `bool`, and
    /// `manifest_uniqueness_kat_replays` compares the two — so it is
    /// DERIVED here rather than stored alongside the predicates,
    /// which is what stops it disagreeing with them.
    pub fn accepts(&self) -> bool {
        matches!(self, Verdict::Accept)
    }
}

/// Where in its array each case plants its repeat, and in which block.
///
/// **Both axes are deliberately varied across the table**, because a
/// corpus that plants every repeat at the same coordinates pins less
/// than it appears to. Two specific weaknesses are closed by spreading
/// them, and both were live until #599's review measured them:
///
/// - **Position within the array.** Every array here holds THREE
///   distinct entries, and the repeat lands on the FIRST adjacent pair
///   in some rows and the LAST in others. With a two-element array (the
///   first version of this corpus) a full adjacent scan and a
///   `ids[0] == ids[1]` check are indistinguishable; with three and only
///   one position exercised, a first-pair-only or last-pair-only reader
///   still passes. Three entries with both positions used is the
///   smallest corpus that separates all three implementations.
/// - **Which block.** The nested `vector_clock_summary` and
///   `recipients` rows plant into `blocks[1]`, not `blocks[0]`. §4.2
///   constrains "**each** block's" summary, and a reader that checks
///   only the first block was conformant against the `blocks[0]`
///   version of this corpus — demonstrated by execution: wrapping the
///   Python check in `if i == 0:` left the whole suite green.
pub const CASES: &[Case] = &[
    Case {
        // The baseline, unmutated: every array distinct and ascending.
        // Without it a decoder that rejected every input would satisfy
        // the four reject rows below and prove nothing.
        label: "control__all_distinct",
        mutate: |_m| {},
        plant: |_v| {},
        verdict: Verdict::Accept,
    },
    Case {
        // Two `blocks[]` entries claiming the same block with DIFFERENT
        // names — the ambiguity §4.2 forbids, not a byte-identical
        // repeat: two conformant readers could resolve it first-wins or
        // last-wins and disagree about the vault's contents.
        //
        // Repeat on the LAST adjacent pair (indices 1,2).
        label: "blocks__duplicate_block_uuid",
        mutate: |m| m.blocks[2].block_uuid = m.blocks[1].block_uuid,
        plant: |v| copy_field(v, Array::Top("blocks"), 1, 2, "block_uuid"),
        verdict: Verdict::Reject {
            decode: |e| matches!(e, ManifestError::DuplicateBlockUuid),
            encode: |e| matches!(e, ManifestError::EncodeDuplicateBlockUuid { index: 2 }),
        },
    },
    Case {
        // §7 tracks only the most-recent tombstone per block, so two
        // trash entries for one `block_uuid` have no defined meaning.
        //
        // Repeat on the FIRST adjacent pair (indices 0,1).
        label: "trash__duplicate_block_uuid",
        mutate: |m| m.trash[1].block_uuid = m.trash[0].block_uuid,
        plant: |v| copy_field(v, Array::Top("trash"), 0, 1, "block_uuid"),
        verdict: Verdict::Reject {
            decode: |e| matches!(e, ManifestError::DuplicateTrashUuid),
            encode: |e| matches!(e, ManifestError::EncodeDuplicateTrashUuid { index: 1 }),
        },
    },
    Case {
        // A vector clock is per-device: two counters for one device is
        // nonsensical, and which one wins would decide a rollback check.
        //
        // Repeat on the LAST adjacent pair (indices 1,2).
        label: "vector_clock__duplicate_device_uuid",
        mutate: |m| m.vector_clock[2].device_uuid = m.vector_clock[1].device_uuid,
        plant: |v| copy_field(v, Array::Top("vector_clock"), 1, 2, "device_uuid"),
        verdict: Verdict::Reject {
            decode: |e| matches!(e, ManifestError::VectorClockDuplicateDevice),
            encode: |e| {
                matches!(
                    e,
                    ManifestError::EncodeVectorClockDuplicateDevice { block_index: None }
                )
            },
        },
    },
    Case {
        // The same rule one level down, and in the SECOND block. That
        // index is the point of the row: `parse_vector_clock` serves
        // both arrays, so this and the row above share the
        // `VectorClockDuplicateDevice` variant, and a reader checking
        // only `blocks[0]` is a divergence no other row detects.
        //
        // Repeat on the FIRST adjacent pair (indices 0,1).
        label: "vector_clock_summary__duplicate_device_uuid",
        mutate: |m| {
            let first = m.blocks[1].vector_clock_summary[0].device_uuid;
            m.blocks[1].vector_clock_summary[1].device_uuid = first;
        },
        plant: |v| {
            copy_field(
                v,
                Array::InBlock(1, "vector_clock_summary"),
                0,
                1,
                "device_uuid",
            )
        },
        verdict: Verdict::Reject {
            decode: |e| matches!(e, ManifestError::VectorClockDuplicateDevice),
            encode: |e| {
                matches!(
                    e,
                    ManifestError::EncodeVectorClockDuplicateDevice {
                        block_index: Some(1)
                    }
                )
            },
        },
    },
    Case {
        // THE DOCUMENTED EXCEPTION (§4.2). A repeated `contact_uuid`
        // denotes no additional grant, so it is accepted and
        // round-trips. `parse_recipients` deliberately has no
        // uniqueness check. This row is what stops a reader from
        // "tidying up" the asymmetry into a fifth rejection, which
        // would narrow a v1-frozen decoder.
        //
        // In `blocks[1]`, on the LAST adjacent pair (indices 1,2), for
        // the same two reasons the reject rows spread their positions.
        label: "recipients__duplicate_contact_uuid",
        mutate: |m| {
            let second = m.blocks[1].recipients[1];
            m.blocks[1].recipients[2] = second;
        },
        plant: |v| copy_element(v, Array::InBlock(1, "recipients"), 1, 2),
        verdict: Verdict::Accept,
    },
];
