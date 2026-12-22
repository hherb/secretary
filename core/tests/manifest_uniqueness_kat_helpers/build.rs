//! The all-distinct baseline manifest, and the single implementation
//! that turns a [`Case`] into the body bytes the fixture commits.

use std::collections::BTreeMap;

use ciborium::Value;
use secretary_core::vault::manifest::{
    encode_manifest, BlockEntry, KdfParamsRef, Manifest, TrashEntry, VectorClockEntry,
};

use super::cases::Case;

/// One `BlockEntry` carrying THREE recipients and THREE
/// `vector_clock_summary` entries, all distinct and ascending.
///
/// Three, not two: see [`CASES`]'s doc. Two is the minimum that can
/// carry a repeat at all, but it cannot distinguish an adjacent scan
/// from a `ids[0] == ids[1]` check, because those are the same
/// question on a two-element list.
///
/// [`CASES`]: super::cases::CASES
fn block_entry(uuid_byte: u8, name: &str) -> BlockEntry {
    BlockEntry {
        block_uuid: [uuid_byte; 16],
        block_name: name.to_string(),
        fingerprint: [0xFF; 32],
        recipients: vec![[0x31; 16], [0x32; 16], [0x33; 16]],
        vector_clock_summary: vec![
            VectorClockEntry {
                device_uuid: [0x41; 16],
                counter: 7,
            },
            VectorClockEntry {
                device_uuid: [0x42; 16],
                counter: 9,
            },
            VectorClockEntry {
                device_uuid: [0x43; 16],
                counter: 11,
            },
        ],
        suite_id: secretary_core::version::SUITE_ID,
        created_at_ms: 1_700_000_000_000,
        last_mod_ms: 1_700_000_000_000,
        unknown: BTreeMap::new(),
    }
}

fn trash_entry(uuid_byte: u8) -> TrashEntry {
    TrashEntry {
        block_uuid: [uuid_byte; 16],
        tombstoned_at_ms: 1_700_000_000_000,
        tombstoned_by: [0xAA; 16],
        fingerprint: None,
        purged_at_ms: None,
        unknown: BTreeMap::new(),
    }
}

/// A structurally complete manifest with **three distinct entries in
/// all five §4.2 arrays**.
///
/// Two would be the minimum that can carry a repeat, so a baseline
/// with fewer would make every case here vacuous — the same vacuity
/// the sibling corpus was found to have in the PR #595 review, where
/// three arrays were empty and two held one element. Three is what
/// separates a full adjacent scan from a fixed-pair check; [`CASES`]'s
/// doc states why, and spends the extra element by planting repeats at
/// both ends across the table. Carrying no `unknown` bag at any level
/// is deliberate: these rules are about the known arrays, and an
/// unknown subtree would only add a variable the verdicts do not
/// depend on.
///
/// [`CASES`]: super::cases::CASES
pub fn base_manifest() -> Manifest {
    Manifest {
        manifest_version: 1,
        vault_uuid: [0x01; 16],
        format_version: secretary_core::version::FORMAT_VERSION,
        suite_id: secretary_core::version::SUITE_ID,
        owner_user_uuid: [0x02; 16],
        vector_clock: vec![
            VectorClockEntry {
                device_uuid: [0x21; 16],
                counter: 3,
            },
            VectorClockEntry {
                device_uuid: [0x22; 16],
                counter: 5,
            },
            VectorClockEntry {
                device_uuid: [0x23; 16],
                counter: 7,
            },
        ],
        blocks: vec![
            block_entry(0xB1, "corpus-block"),
            block_entry(0xB2, "corpus-block-2"),
            block_entry(0xB3, "corpus-block-3"),
        ],
        trash: vec![trash_entry(0xDE), trash_entry(0xDF), trash_entry(0xE0)],
        kdf_params: KdfParamsRef {
            memory_kib: 262_144,
            iterations: 3,
            parallelism: 1,
            salt: [0x11; 32],
        },
        unknown: BTreeMap::new(),
    }
}

/// The canonical body for one case: the all-distinct baseline,
/// encoded, then edited in the bytes.
///
/// Shared by the generator and by `manifest_uniqueness_kat_replays`'s
/// rebuild-and-compare, so the fixture the corpus replays and the
/// bytes the table describes cannot drift apart.
///
/// **The baseline goes through `encode_manifest`; the repeat does
/// not** (#600). Four of the six rows carry a body the encoder now
/// refuses to emit, which is the whole of #600 — so the repeat is
/// planted in the CBOR afterwards. Two properties make that
/// substitution byte-exact rather than merely plausible:
///
/// 1. `ciborium`'s parse/re-encode is the identity on a canonical
///    body (it normalises on parse and keeps map entries as an
///    ordered `Vec`), so the control row — whose `plant` is a no-op —
///    reproduces `encode_manifest`'s bytes exactly, and
///    `manifest_uniqueness_kat_replays` compares it against the
///    frozen fixture.
/// 2. Every `plant` overwrites one fixed-width field with another
///    element's value of the same field, and the §4.2 sorts are
///    STABLE, so the mutated manifest would have sorted into the same
///    positions the baseline did. That is why the fixture did not
///    change when the bodies stopped coming from the encoder.
pub fn encode_case(case: &Case) -> Vec<u8> {
    let baseline = encode_manifest(&base_manifest())
        .expect("the all-distinct baseline must encode")
        .expose()
        .to_vec();
    let mut v: Value = ciborium::de::from_reader(&baseline[..]).expect("parse baseline");
    (case.plant)(&mut v);
    let mut out = Vec::new();
    ciborium::ser::into_writer(&v, &mut out).expect("re-encode");
    out
}
