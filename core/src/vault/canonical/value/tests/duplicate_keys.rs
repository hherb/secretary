//! #586's duplicate-map-key rejection in `to_canonical_vec`, plus the two
//! buffer-allocation pins beside it. Moved verbatim out of
//! `value/tests.rs` (#813), which keeps its proptest so the proptest's
//! regression-file path (derived from its source file) does not move.

use super::*;

// -----------------------------------------------------------------
// #586 — duplicate map keys
// -----------------------------------------------------------------

/// The core rejection: a map carrying the same key twice never reaches
/// the encoder, so it can never reach a signature.
#[test]
fn to_canonical_vec_rejects_a_duplicate_key() {
    let mut map = CanonicalMap::with_capacity(3);
    map.push("a", CanonicalValue::Uint(1));
    map.push("b", CanonicalValue::Uint(2));
    map.push("a", CanonicalValue::Uint(3));

    match to_canonical_vec(&map) {
        Err(CanonicalError::DuplicateKey { index }) => {
            // Canonical order is a, a, b — the second "a" sits at 1.
            assert_eq!(index, 1, "the ordinal must name the SECOND occurrence");
        }
        other => panic!("expected DuplicateKey, got {other:?}"),
    }
}

/// The duplicate need not be adjacent in PUSH order — the check sorts
/// first, which is the only reason a single adjacent-pair sweep is
/// exhaustive. A checker that compared consecutive pushed entries would
/// pass this.
#[test]
fn a_duplicate_separated_in_push_order_is_still_caught() {
    let mut map = CanonicalMap::with_capacity(4);
    map.push("zz", CanonicalValue::Uint(1));
    map.push("a", CanonicalValue::Uint(2));
    map.push("yy", CanonicalValue::Uint(3));
    map.push("a", CanonicalValue::Uint(4));

    match to_canonical_vec(&map) {
        // Canonical order is a, a, yy, zz — the second "a" sits at 1.
        // Asserted rather than `{ .. }`-waved so a checker that reported
        // a PUSH-order ordinal (3) reds here.
        Err(CanonicalError::DuplicateKey { index }) => assert_eq!(index, 1),
        other => panic!("expected DuplicateKey, got {other:?}"),
    }
}

/// **The ordinal is a real position, not the constant `1`.** Every
/// other `DuplicateKey` fixture in this file sorts its duplicate to
/// position 0, so `assert_eq!(index, 1)` is satisfied by a hardcoded
/// `1` — including `the_nested_ordinal_is_scoped_to_its_own_map` below,
/// whose doc says "Nothing else in this file distinguishes the two" but
/// which also expects 1. Measured during the #602 review: replacing
/// `index: position + 1` with `index: 1` in BOTH this file and
/// `dedupe.rs` left the entire 99-binary workspace green.
///
/// Canonical order here is `a`, `bb`, `bb` — `(len, bytes)` puts the
/// one-byte key first — so the second `bb` sits at 2. `dedupe.rs`'s
/// `the_ordinal_is_a_real_position_not_the_constant_one` is the twin,
/// with the same fixture: that agreement is what makes the shared
/// "second occurrence, canonical order" contract checkable rather than
/// merely asserted in two doc comments.
#[test]
fn the_ordinal_is_a_real_position_not_the_constant_one() {
    let mut map = CanonicalMap::with_capacity(3);
    map.push("a", CanonicalValue::Uint(1));
    map.push("bb", CanonicalValue::Uint(2));
    map.push("bb", CanonicalValue::Uint(3));

    match to_canonical_vec(&map) {
        Err(CanonicalError::DuplicateKey { index }) => assert_eq!(index, 2),
        other => panic!("expected DuplicateKey, got {other:?}"),
    }
}

/// The walk recurses through `Map`, so a duplicate one level down is
/// caught too — a top-level-only check would encode this happily.
#[test]
fn a_duplicate_in_a_nested_map_is_caught() {
    let mut inner = CanonicalMap::with_capacity(2);
    inner.push("k", CanonicalValue::Uint(1));
    inner.push("k", CanonicalValue::Uint(2));

    let mut outer = CanonicalMap::with_capacity(1);
    outer.push("outer", CanonicalValue::Map(inner));

    match to_canonical_vec(&outer) {
        // The ordinal is scoped to the map it was FOUND in, per
        // `CanonicalError::DuplicateKey`'s doc — not a running count
        // across the walk. The inner map's canonical order is k, k, z,
        // so the answer is 1 whatever the outer map contains.
        Err(CanonicalError::DuplicateKey { index }) => assert_eq!(index, 1),
        other => panic!("expected DuplicateKey, got {other:?}"),
    }
}

/// The ordinal must not accumulate across the walk. A global counter
/// would report 3 here (two outer entries visited first); a per-map one
/// reports 1. Nothing else in this file distinguishes the two.
#[test]
fn the_nested_ordinal_is_scoped_to_its_own_map() {
    let mut inner = CanonicalMap::with_capacity(3);
    inner.push("z", CanonicalValue::Uint(0));
    inner.push("k", CanonicalValue::Uint(1));
    inner.push("k", CanonicalValue::Uint(2));

    let mut outer = CanonicalMap::with_capacity(3);
    outer.push("aa", CanonicalValue::Uint(1));
    outer.push("bb", CanonicalValue::Uint(2));
    outer.push("cc", CanonicalValue::Map(inner));

    match to_canonical_vec(&outer) {
        Err(CanonicalError::DuplicateKey { index }) => assert_eq!(
            index, 1,
            "the ordinal must be the inner map's, not a global count"
        ),
        other => panic!("expected DuplicateKey, got {other:?}"),
    }
}

/// ...and through `Array`, which is how every `blocks` / `trash` /
/// `records` entry is reached.
#[test]
fn a_duplicate_in_a_map_inside_an_array_is_caught() {
    let mut entry = CanonicalMap::with_capacity(2);
    entry.push("k", CanonicalValue::Uint(1));
    entry.push("k", CanonicalValue::Uint(2));

    let mut outer = CanonicalMap::with_capacity(1);
    outer.push(
        "items",
        CanonicalValue::Array(vec![CanonicalValue::Map(entry)]),
    );

    match to_canonical_vec(&outer) {
        Err(CanonicalError::DuplicateKey { index }) => assert_eq!(index, 1),
        other => panic!("expected DuplicateKey, got {other:?}"),
    }
}

/// **The load-bearing negative.** A duplicate key inside a
/// forward-compat `Borrowed` subtree must still ENCODE: that is the
/// documented v1 residual (crypto-design §6.2 rules 1 and 5 are scoped
/// to material the reader interprets), and the
/// `*__rule5_duplicate_key` corpus rows assert v1 accepts exactly this.
/// A walk that recursed into `Borrowed` would narrow a frozen decoder
/// and red those rows — this test fails first, and says why.
#[test]
fn a_duplicate_inside_a_borrowed_unknown_subtree_is_deliberately_allowed() {
    let subtree = Value::Map(vec![
        (Value::Text("k".into()), Value::Integer(1.into())),
        (Value::Text("k".into()), Value::Integer(2.into())),
    ]);

    let mut map = CanonicalMap::with_capacity(1);
    map.push("ext", CanonicalValue::Borrowed(&subtree));

    to_canonical_vec(&map).expect("a duplicate inside a forward-compat subtree must round-trip");
}

/// The check must not reject a map whose keys merely SORT adjacently.
/// Without the equality test — comparing by sort position alone — every
/// map of two or more keys would fail.
#[test]
fn distinct_keys_that_sort_adjacently_still_encode() {
    let mut map = CanonicalMap::with_capacity(3);
    map.push("a", CanonicalValue::Uint(1));
    map.push("b", CanonicalValue::Uint(2));
    map.push("c", CanonicalValue::Uint(3));

    to_canonical_vec(&map).expect("distinct keys must encode");
}

/// An empty map and a one-entry map have no pair to compare; the
/// `windows(2)` sweep must handle both without panicking.
#[test]
fn maps_too_small_to_hold_a_duplicate_encode() {
    to_canonical_vec(&CanonicalMap::with_capacity(0)).expect("empty map");

    let mut one = CanonicalMap::with_capacity(1);
    one.push("only", CanonicalValue::Uint(1));
    to_canonical_vec(&one).expect("one-entry map");
}

/// `to_canonical_vec` must not grow its output buffer. A realloc copies
/// to a new block and frees the old one unwiped — the hazard this
/// function's pre-reservation exists to prevent (see
/// `legacy::encode_canonical_map_does_not_realloc`, which pins the same
/// property for the `Value`-based encoder this type mirrors).
#[test]
fn to_canonical_vec_does_not_realloc() {
    let names: Vec<String> = (0..40).map(|i| format!("k{i:03}")).collect();
    let values: Vec<Vec<u8>> = (0..40).map(|i| vec![0xCDu8; 100 + i]).collect();

    let mut map = CanonicalMap::with_capacity(names.len());
    for (name, bytes) in names.iter().zip(values.iter()) {
        map.push(name, CanonicalValue::Bytes(bytes));
    }

    let out = to_canonical_vec(&map).expect("encode");
    let bound = map.size_bound();
    assert_eq!(
        out.capacity(),
        bound,
        "capacity changed from the reserved bound — into_writer grew the \
         buffer, freeing an unwiped block"
    );
}

/// `to_canonical_vec`'s output matches directly serialising the same
/// `CanonicalMap` — i.e. the pre-reservation wrapper changes nothing
/// about the emitted bytes, only how the buffer is allocated.
#[test]
fn to_canonical_vec_matches_direct_serialize() {
    let mut map = CanonicalMap::with_capacity(2);
    map.push("b", CanonicalValue::Uint(2));
    map.push("a", CanonicalValue::Uint(1));

    let via_helper = to_canonical_vec(&map).expect("encode via helper");

    let mut direct = Vec::new();
    ciborium::ser::into_writer(&map, &mut direct).expect("encode directly");

    assert_eq!(via_helper.expose(), direct.as_slice());
}
