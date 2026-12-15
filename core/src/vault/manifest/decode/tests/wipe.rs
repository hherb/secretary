//! `decode_manifest` wipes its parsed tree and the parser scratch buffer (#547).

use super::*;

// ---- Decode wipes its parsed tree (#547 Task 7b) ----------------------
//
// Both also drive `encode_manifest` to build their input; the wipe
// counts they assert are `decode_manifest`'s. `encode_manifest` runs
// BEFORE each test's `wipe_calls()` baseline is taken, so it does not
// enter either delta — which is why deleting `unknown_value_inner` (a
// `from_secret_reader` call on the encode side, #569 path 2) left both
// counts at 2. Re-derived, not assumed: see each assertion's comment.

/// THE test #547 Task 7b's brief asks for: drive an early-return path
/// through `decode_manifest` and prove `SecretValueTree::drop` actually
/// fires, mirroring `record::decode`'s
/// `decode_wipes_its_parsed_tree_on_an_early_return` and
/// `block::decode_plaintext`'s
/// `decode_plaintext_wipes_its_parsed_tree_on_an_early_return`.
///
/// That second citation was FALSE when first written and is corrected
/// rather than dropped: no such block test existed, `block.rs` had zero
/// `wipe_calls()` assertions of any kind, and open issue #557 said so
/// outright — so this comment told a reader the opposite of the tracker.
/// The block test was written during the #560 review; the claim is true
/// now because the code changed, not because the wording softened.
///
/// `manifest_version` is corrupted to the wrong CBOR type and placed
/// FIRST in the map, so `parse_manifest_map`'s very first
/// `take_u8(KEY_MANIFEST_VERSION)` call fails and the `?` propagates
/// all the way back to `decode_manifest` before the `blocks` array
/// entry — carrying a structurally valid `block_name` ("logins"), the
/// user-visible plaintext this whole task exists to cover — is ever
/// examined. `parse_manifest_map` dispatches in map ORDER, so the
/// position is what makes that claim true; wiping here proves
/// not-yet-examined content is covered too, not just already-consumed
/// content.
///
/// **The reorder is explicit as of #569 path 2**, and the change is
/// worth naming rather than absorbing. This test used to serialise the
/// raw, UNSORTED `Vec<(Value, Value)>` that the deleted
/// `manifest_to_entries` returned, where `manifest_version` happened to
/// be the entry pushed first. Its replacement `manifest_to_canonical`
/// returns a borrowing `CanonicalMap` with no mutable entry list to
/// corrupt, so the input is now built by re-parsing `encode_manifest`'s
/// canonical output — and under RFC 8949 §4.2.1 key order
/// ("(length, bytes)") `manifest_version` (16 bytes) sorts LAST and
/// `blocks` (6) second. Leaving it there would have silently inverted
/// the property above: `blocks` would be parsed BEFORE the early
/// return, and the test would no longer pin what its name and doc say
/// it pins. Rotating the corrupted entry to the front restores it.
/// The resulting map is deliberately NON-canonical in key order. As of
/// #572 `decode_manifest` DOES check that — but only after
/// `parse_manifest_map` returns, and this input never gets that far: the
/// wrong-typed `manifest_version` is entry 0, so the `WrongType` `?`
/// fires first and the canonicality check is never reached. The
/// assertion below still pins `WrongType`, unchanged. (This paragraph
/// read "which `decode_manifest` does not check" until #572 added it.)
///
/// **Updated to `before + 2` by Task 2 (#561), and re-tightened to an
/// exact count in review.** `decode_manifest` now parses through
/// `crate::cbor::from_secret_reader` instead of plain
/// `ciborium::de::from_reader`; that call's own `CborScratch` wipes
/// unconditionally when it drops at the end of `from_secret_reader`,
/// before `parse_manifest_map` even runs — so a first pass at this
/// update left the assertion as `> before`, which the added scratch
/// wipe alone satisfies regardless of whether the early-return path
/// wipes anything. Proven by mutation: wrapping
/// `SecretValueTree::new(parsed)` in `ManuallyDrop` inside
/// `decode_manifest` (killing that `Drop`) left the `> before` form of
/// this test PASSING — only the happy-path exact-count test below
/// failed. `before + 2` is exact: 1 scratch wipe (`from_secret_reader`,
/// unconditional) + 1 `SecretValueTree::drop` on the early return this
/// test exists to pin — the second of the two is what the mutation
/// above proved this assertion was no longer covering.
#[test]
fn decode_manifest_wipes_its_parsed_tree_on_an_early_return() {
    let m = populated_manifest();
    let encoded = encode_manifest(&m).expect("encode");
    let mut entries = parse_to_value_map(encoded.expose());
    let version_idx = entries
        .iter()
        .position(|(k, _)| matches!(k, Value::Text(s) if s == KEY_MANIFEST_VERSION))
        .expect("manifest_version entry present");
    entries[version_idx].1 = Value::Text("not-a-u8".to_string());
    // Front-load it — see this test's doc comment for why the position
    // is load-bearing and why it is now set explicitly.
    let corrupted = entries.remove(version_idx);
    entries.insert(0, corrupted);

    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries), &mut bytes).expect("serialize");

    let before = crate::cbor::wipe_calls();
    let err = decode_manifest(&bytes).expect_err("wrong-typed manifest_version must be rejected");
    assert!(
        matches!(
            err,
            ManifestError::WrongType {
                field: KEY_MANIFEST_VERSION,
                expected: "unsigned integer",
            }
        ),
        "expected WrongType {{ field: manifest_version, expected: unsigned integer }}, got {err:?}"
    );
    assert_eq!(
        crate::cbor::wipe_calls(),
        before + 2,
        "expected exactly 2 wipes (from_secret_reader's scratch wipe, \
         plus SecretValueTree::drop on the early return out of \
         parse_manifest_map) — decode_manifest's wrap is gone, or no \
         longer covers this path (#561)"
    );
}

/// `decode_manifest` must parse through `cbor::from_secret_reader`,
/// whose scratch buffer holds a copy of every decrypted plaintext value
/// in the input — including every `block_name` (#561). Pinning the
/// COMPOSITION on the HAPPY path, complementing the early-return test
/// above: `scratch.rs`'s own tests prove the wipe fires, this one
/// proves this path uses it.
#[test]
fn decode_manifest_wipes_the_parser_scratch_buffer() {
    let m = populated_manifest();
    let bytes = encode_manifest(&m).expect("encode");

    let before = crate::cbor::wipe_calls();
    let decoded = decode_manifest(bytes.expose()).expect("decode");
    let after = crate::cbor::wipe_calls();

    assert_eq!(decoded.vault_uuid, m.vault_uuid);
    // Two wipes: one scratch wipe from `from_secret_reader`'s own
    // `CborScratch::drop` (fires unconditionally at the end of that
    // call), and one tree wipe from `SecretValueTree::drop` at the end
    // of `decode_manifest`. `populated_manifest()` deliberately carries
    // NO forward-compat `unknown` entries at any level (manifest,
    // block-entry, or trash-entry — all three are `BTreeMap::new()`),
    // so `parse_manifest_map`'s `value_to_unknown` — which, like
    // `block.rs`'s function of the same name, re-encodes and re-parses
    // through `UnknownValue::from_canonical_cbor`, itself now routed
    // through `from_secret_reader` — is never called on this fixture.
    // `block::decode_plaintext_wipes_the_parser_scratch_buffer`'s own
    // comment documents what happens when it IS: one extra wipe per
    // unknown value. Do not copy this fixture's "2" onto a manifest
    // that carries any `unknown` entry without re-deriving the count.
    //
    // DERIVED from the fixture rather than hardcoded (#575 review) —
    // same reasoning as `block::decode_plaintext_wipes_the_parser_
    // scratch_buffer`. `populated_manifest()` carries no `unknown`
    // entries at any of the three levels today; if one is ever added,
    // `value_to_unknown` re-parses it and this count follows
    // automatically instead of redding a security test for an
    // unrelated fixture change.
    let expected = 2 + m.unknown.len();
    assert_eq!(
        m.unknown.len(),
        0,
        "fixture guard: populated_manifest() is expected to carry no \
         top-level unknowns; `expected` tracks it if that changes"
    );
    assert_eq!(
        after - before,
        expected,
        "expected exactly {expected} wipes on the decode_manifest path"
    );
}
