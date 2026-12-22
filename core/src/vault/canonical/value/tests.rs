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

// -----------------------------------------------------------------
// Byte-identity equivalence: CanonicalValue/CanonicalMap vs. ciborium::Value
// -----------------------------------------------------------------
//
// The load-bearing byte-identity claim of #547: a hand-written
// `Serialize` over borrowed data emits CBOR byte-identical to the
// equivalent owned `ciborium::Value` tree, across every CBOR
// head-length boundary.
//
// If this ever fails, the on-disk format has moved and the vault is
// unreadable by every client written before the change. It used to live
// in `core/tests/canonical_value_equivalence.rs` as an integration
// test, on the belief that a `#[cfg(test)]` unit test would be invisible
// to that kind of check; that belief was wrong (see this file's module
// doc). Moved here so `CanonicalMap`/`CanonicalValue` can go back to
// `pub(crate)` — every test below runs on every `cargo test`, exactly
// as it did as an integration test.

fn enc<T: serde::Serialize>(v: &T) -> Vec<u8> {
    let mut b = Vec::new();
    ciborium::ser::into_writer(v, &mut b).expect("encode");
    b
}

/// Every CBOR head-length boundary: the argument is inline (<24), then
/// 1, 2, 4 and 8 additional bytes (RFC 8949 §3).
const LEN_BOUNDARIES: &[usize] = &[0, 1, 23, 24, 255, 256, 65535, 65536];

#[test]
fn uint_is_byte_identical_across_every_head_boundary() {
    for u in [
        0u64,
        1,
        23,
        24,
        255,
        256,
        65535,
        65536,
        4294967295,
        4294967296,
        u64::MAX,
    ] {
        assert_eq!(
            enc(&Value::Integer(u.into())),
            enc(&CanonicalValue::Uint(u)),
            "uint {u}"
        );
    }
}

#[test]
fn text_is_byte_identical_across_every_head_boundary() {
    for &n in LEN_BOUNDARIES {
        let s = "a".repeat(n);
        assert_eq!(
            enc(&Value::Text(s.clone())),
            enc(&CanonicalValue::Text(&s)),
            "text len {n}"
        );
    }
}

#[test]
fn bytes_are_byte_identical_across_every_head_boundary() {
    for &n in LEN_BOUNDARIES {
        let b = vec![0xABu8; n];
        assert_eq!(
            enc(&Value::Bytes(b.clone())),
            enc(&CanonicalValue::Bytes(&b)),
            "bytes len {n}"
        );
    }
}

#[test]
fn bool_is_byte_identical() {
    for b in [true, false] {
        assert_eq!(
            enc(&Value::Bool(b)),
            enc(&CanonicalValue::Bool(b)),
            "bool {b}"
        );
    }
}

#[test]
fn array_is_byte_identical_across_every_head_boundary() {
    // Uses the shared `LEN_BOUNDARIES` (#560 review). This test and its
    // map twin below previously stopped at 300, i.e. inside the 2-byte
    // head class — so the `0x99` -> `0x9A` transition at 65536, where a
    // CBOR container head grows from a 2-byte to a 4-byte argument, was
    // the one head-length boundary the byte-identity proof never
    // crossed for a CONTAINER. The scalar arms (uint / text / bytes)
    // already swept the full list. Divergence is unlikely, since both
    // sides route through the same ciborium head writer — but "unlikely"
    // is not the bar for a format frozen for decades.
    for &n in LEN_BOUNDARIES {
        let owned = Value::Array((0..n).map(|i| Value::Integer((i as u64).into())).collect());
        let borrowed =
            CanonicalValue::Array((0..n).map(|i| CanonicalValue::Uint(i as u64)).collect());
        assert_eq!(enc(&owned), enc(&borrowed), "array len {n}");
    }
}

/// The map arm additionally proves the SORT: keys are pushed in an order
/// that is not canonical, and the emitted bytes must match the literal
/// CBOR encoding of the canonically-sorted map.
///
/// The oracle here is a hardcoded expected byte vector, not a second
/// invocation of "encode each key then sort the encodings" — that
/// would-be oracle used to be exactly the algorithm this test is
/// supposed to be checking `CanonicalMap` *against*, so it proved only
/// that two implementations of the same idea agree with each other, not
/// that either agrees with real CBOR. That distinction became
/// load-bearing once `CanonicalMap`'s own comparator stopped encoding
/// keys at all (review round 1 of #547 Task 2) and switched to
/// comparing `(byte length, bytes)` directly — a hand-derived byte
/// vector is independent of both.
#[test]
fn map_is_byte_identical_and_sorts_its_own_keys() {
    // "z" (1 byte) sorts BEFORE "ab" (2 bytes) in canonical CBOR, and
    // AFTER it in plain string order. Pushing in string order proves
    // the encoder re-sorts rather than emitting insertion order.
    let keys = ["ab", "z", "aaa", "b"];
    let mut borrowed = CanonicalMap::with_capacity(keys.len());
    for (i, k) in keys.iter().enumerate() {
        borrowed.push(k, CanonicalValue::Uint(i as u64));
    }

    // Canonical order (length-then-bytewise) is "b" < "z" < "ab" <
    // "aaa", carrying values 3, 1, 0, 2 respectively (the index each
    // key was pushed at above). Derived by hand from RFC 8949 §4.2.1,
    // not computed by any sort call:
    //   0xA4                   -- map(4)
    //   0x61 'b'   0x03        -- "b": 3
    //   0x61 'z'   0x01        -- "z": 1
    //   0x62 'a''b' 0x00       -- "ab": 0
    //   0x63 'a''a''a' 0x02    -- "aaa": 2
    let expected: Vec<u8> = vec![
        0xA4, 0x61, b'b', 3, 0x61, b'z', 1, 0x62, b'a', b'b', 0, 0x63, b'a', b'a', b'a', 2,
    ];

    assert_eq!(enc(&borrowed), expected);
}

/// The sort comparator's own head-length-class boundary, distinct from
/// [`map_is_byte_identical_across_every_head_boundary`]'s MAP-length
/// boundary below: that test's keys are all the same fixed width
/// (`k00000`..`k00299`), so it never exercises a KEY crossing a CBOR
/// text-head length class, and the four-key sort test above uses keys
/// of 1-3 bytes, all within the single-byte-head class (0-23). This
/// test pushes a 23-byte key (single-byte head `0x77`) and a 24-byte
/// key (two-byte head `0x78 0x18`) — RFC 8949's exact head-length
/// transition — plus a pair chosen so that sorting by CHAR count
/// instead of BYTE length would put them in the wrong order: "ab" is 2
/// bytes/2 chars, "日" is 3 bytes/1 char, so a char-count comparator
/// would rank "日" before "ab" while the correct byte-length comparator
/// ranks "ab" first. All four are pushed in scrambled order.
#[test]
fn map_key_sort_crosses_head_length_boundary_and_uses_byte_not_char_length() {
    let short = "ab";
    let multibyte = "\u{65e5}"; // "日": 1 char, 3 bytes (U+65E5)
    let boundary_23 = "c".repeat(23);
    let boundary_24 = "d".repeat(24);
    assert_eq!(boundary_23.len(), 23);
    assert_eq!(boundary_24.len(), 24);
    assert_eq!(multibyte.chars().count(), 1);
    assert_eq!(multibyte.len(), 3);

    let mut borrowed = CanonicalMap::with_capacity(4);
    borrowed.push(&boundary_24, CanonicalValue::Uint(3));
    borrowed.push(short, CanonicalValue::Uint(0));
    borrowed.push(&boundary_23, CanonicalValue::Uint(2));
    borrowed.push(multibyte, CanonicalValue::Uint(1));

    // Canonical order is ascending BYTE length: short(2) < multibyte(3)
    // < boundary_23(23) < boundary_24(24). Listed here already in that
    // order — this is a hand-asserted expectation, not a sort call, so
    // it does not restate the algorithm under test.
    let owned = Value::Map(vec![
        (Value::Text(short.into()), Value::Integer(0u64.into())),
        (Value::Text(multibyte.into()), Value::Integer(1u64.into())),
        (
            Value::Text(boundary_23.clone()),
            Value::Integer(2u64.into()),
        ),
        (
            Value::Text(boundary_24.clone()),
            Value::Integer(3u64.into()),
        ),
    ]);

    assert_eq!(enc(&owned), enc(&borrowed));
}

#[test]
fn map_is_byte_identical_across_every_head_boundary() {
    // Full `LEN_BOUNDARIES` sweep (#560 review) — see the array twin
    // above for why stopping at 300 left the 65536 container-head
    // transition unproven. The `{i:05}` width keeps every key 6 bytes
    // even at n = 65536 (max index 65535, 5 digits), so the sort stays
    // a pure bytewise comparison at every n and this test keeps
    // measuring the HEAD, not the comparator — which
    // `map_key_sort_crosses_head_length_boundary_and_uses_byte_not_char_length`
    // covers separately.
    for &n in LEN_BOUNDARIES {
        let names: Vec<String> = (0..n).map(|i| format!("k{i:05}")).collect();
        let mut borrowed = CanonicalMap::with_capacity(n);
        for (i, name) in names.iter().enumerate() {
            borrowed.push(name, CanonicalValue::Uint(i as u64));
        }
        let owned = Value::Map(
            names
                .iter()
                .enumerate()
                .map(|(i, k)| (Value::Text(k.clone()), Value::Integer((i as u64).into())))
                .collect(),
        );
        assert_eq!(enc(&owned), enc(&borrowed), "map len {n}");
    }
}

/// The exact shape the record path emits: an outer map holding an array
/// of per-record maps, each holding a per-field map with a text secret,
/// an integer clock and a byte uuid.
#[test]
fn nested_record_in_block_shape_is_byte_identical() {
    let secret = "hunter2";
    let device_uuid = [7u8; 16];

    // `ciborium::Value::Map`'s `Serialize` emits entries in Vec order —
    // it does NOT sort them (`size.rs`'s module doc and `CanonicalMap`'s
    // own doc both say so). So this "equivalent owned tree" must
    // already be listed in canonical order (length-then-bytewise:
    // "value" (5) < "last_mod" (8) < "device_uuid" (11)) for the
    // comparison below to be meaningful — `CanonicalMap` sorts at
    // serialise time regardless of push order, so it would reach the
    // same bytes from any push order.
    let owned_field = Value::Map(vec![
        (Value::Text("value".into()), Value::Text(secret.into())),
        (
            Value::Text("last_mod".into()),
            Value::Integer(1_234_567_890u64.into()),
        ),
        (
            Value::Text("device_uuid".into()),
            Value::Bytes(device_uuid.to_vec()),
        ),
    ]);
    let owned = Value::Map(vec![
        (Value::Text("n".into()), Value::Integer(24u64.into())),
        (
            Value::Text("records".into()),
            Value::Array(vec![owned_field]),
        ),
    ]);

    // Pushed OUT of canonical order (8-byte key before the 5-byte key)
    // so the nested `Map` arm's own sort is load-bearing for this
    // test: with the earlier in-order push, this test would pass even
    // if `Serialize` for a nested `CanonicalMap` silently emitted push
    // order instead of sorting — "nested maps sort themselves" is the
    // type's headline claim and this is what actually pins it.
    let mut field = CanonicalMap::with_capacity(3);
    field.push("last_mod", CanonicalValue::Uint(1_234_567_890));
    field.push("value", CanonicalValue::Text(secret));
    field.push("device_uuid", CanonicalValue::Bytes(&device_uuid));
    let mut outer = CanonicalMap::with_capacity(2);
    outer.push(
        "records",
        CanonicalValue::Array(vec![CanonicalValue::Map(field)]),
    );
    outer.push("n", CanonicalValue::Uint(24));

    assert_eq!(enc(&owned), enc(&outer));
}

/// Forward-compat unknown values pass through verbatim as a borrow.
#[test]
fn borrowed_unknown_passes_through_verbatim() {
    let unk = Value::Array(vec![Value::Text("x".into()), Value::Bytes(vec![1, 2, 3])]);
    assert_eq!(enc(&unk), enc(&CanonicalValue::Borrowed(&unk)));
}

/// `enc_text` is written locally on purpose. Reusing the production
/// encoder would make the test circular.
fn enc_text(s: &str) -> Vec<u8> {
    let n = s.len();
    let mut out = Vec::with_capacity(n + 9);
    // RFC 8949 §3: major type 3 (text string) is 0b011_xxxxx.
    const MAJOR_TEXT: u8 = 0x60;
    match n {
        0..=23 => out.push(MAJOR_TEXT | n as u8),
        24..=0xFF => {
            out.push(MAJOR_TEXT | 24);
            out.push(n as u8);
        }
        0x100..=0xFFFF => {
            out.push(MAJOR_TEXT | 25);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        0x1_0000..=0xFFFF_FFFF => {
            out.push(MAJOR_TEXT | 26);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
        _ => {
            out.push(MAJOR_TEXT | 27);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(s.as_bytes());
    out
}

proptest::proptest! {
    /// The `(byte length, bytes)` comparator `CanonicalMap::serialize`
    /// uses must be *exactly* RFC 8949 §4.2.1 order — i.e. identical to
    /// ordering on each key's full CBOR encoding.
    ///
    /// This is the property that lets the sort read straight through
    /// the borrowed `&str`s and materialise no key buffer, which is
    /// the whole security point: record field names are decrypted
    /// plaintext. If it ever breaks, the on-disk format moves
    /// silently.
    ///
    /// It has been checked twice by exhaustive sweep (184,041 pairwise
    /// comparisons; 400,000 in an independent reproduction) and
    /// neither sweep was committed — both lived in prose (#567). This
    /// makes it permanent. `golden_vault_001` cannot cover it: every
    /// key there is ASCII, so a byte-length -> char-count regression
    /// yields byte-identical output for that vault (#562).
    ///
    /// **It drives `CanonicalMap::serialize`, and the first version of
    /// it did not** (#575 review). That version compared
    /// `(a.len(), a.as_bytes()).cmp(..)` — an expression written in
    /// this test — against `enc_text`, so it proved a mathematical
    /// fact about RFC 8949 and touched no production code: mutating
    /// the real comparator to `chars().count()` left it GREEN. The
    /// second half below closes that by pushing both keys into a real
    /// `CanonicalMap` and asserting the SERIALIZED key order, which is
    /// the only thing that makes this a pin rather than a proof.
    /// Verified by mutation in both directions.
    ///
    /// Counterexamples from this test ARE committed — the one exception to
    /// the project's "do not commit proptest regressions" policy, carved out
    /// in `.gitignore` (#577). The reason is the paragraph above: this is a
    /// format-freezing property whose only other anchors are ASCII-only
    /// fixtures (#562), so a CI failure here must yield a replayable seed
    /// rather than a message.
    ///
    /// **The carve-out is keyed on the MODULE FILE, not on this test.**
    /// `proptest` names its regression file after the module path, so the
    /// negation re-includes `core/proptest-regressions/vault/canonical/
    /// value.txt` — every proptest in THIS file, not just this one. There
    /// is exactly one today. A second proptest added here would have its
    /// counterexamples become committable with no signal, so either keep
    /// this file to one proptest or widen `.gitignore` deliberately.
    #[test]
    fn len_then_bytes_matches_full_cbor_encoding_order(a: String, b: String) {
        let by_parts = (a.len(), a.as_bytes()).cmp(&(b.len(), b.as_bytes()));
        let by_encoding = enc_text(&a).cmp(&enc_text(&b));
        proptest::prop_assert_eq!(
            by_parts,
            by_encoding,
            "comparator diverged from RFC 8949 4.2.1 for {:?} vs {:?}",
            a,
            b
        );

        // ...and the PRODUCTION comparator must agree with that same
        // ordering. Two distinct keys only: `CanonicalMap` does not
        // deduplicate, and a duplicate key would make "which came
        // first" meaningless rather than wrong.
        if a != b {
            let mut m = CanonicalMap::with_capacity(2);
            // Pushed in the order the comparator must REVERSE whenever
            // `b` sorts first, so a comparator that ignored its input
            // entirely (e.g. a stable no-op sort) would fail half the
            // generated cases rather than passing by luck.
            m.push(&a, CanonicalValue::Uint(0));
            m.push(&b, CanonicalValue::Uint(1));

            let expected_first = if by_encoding == std::cmp::Ordering::Less { &a } else { &b };
            let owned_first = Value::Text(expected_first.clone());

            let parsed: Value = ciborium::de::from_reader(enc(&m).as_slice())
                .expect("CanonicalMap must serialize to parseable CBOR");
            let Value::Map(entries) = parsed else {
                return Err(proptest::test_runner::TestCaseError::fail(
                    "CanonicalMap must serialize to a CBOR map",
                ));
            };
            proptest::prop_assert_eq!(
                &entries[0].0,
                &owned_first,
                "CanonicalMap::serialize emitted the wrong key first for {:?} vs {:?}",
                a,
                b
            );
        }
    }
}

/// `proptest`'s default `String` strategy is heavily ASCII-weighted,
/// so the property above would rarely exercise the multi-byte case
/// that a char-count regression breaks. Pin it explicitly.
#[test]
fn byte_length_not_char_count_decides_order() {
    // "日" is 1 char but 3 UTF-8 bytes; "ab" is 2 chars and 2 bytes.
    // Under (byte length, bytes) "ab" sorts first. Under a char count
    // it would not — that is the regression this pins.
    assert_eq!(
        ("ab".len(), "ab".as_bytes()).cmp(&("日".len(), "日".as_bytes())),
        std::cmp::Ordering::Less
    );
    assert_eq!(
        enc_text("ab").cmp(&enc_text("日")),
        std::cmp::Ordering::Less
    );
    assert!("ab".chars().count() > "日".chars().count());

    // Direct production-path check: push both keys into a real
    // CanonicalMap (pushed out of canonical order) and confirm
    // `CanonicalMap::serialize`'s own comparator — not just `enc_text`
    // above, which is test-local — places "ab" before "日". Without
    // this, a regression in the production comparator alone (leaving
    // `enc_text` untouched) would not fail this test, only the
    // pre-existing `map_key_sort_crosses_head_length_boundary_and_uses_byte_not_char_length`
    // above; mutation-checked (#567 task brief step 3) against a
    // `chars().count()` regression in `CanonicalMap::serialize` to
    // confirm this assertion, not that sibling test, is what catches
    // it.
    let mut m = CanonicalMap::with_capacity(2);
    m.push("日", CanonicalValue::Uint(1));
    m.push("ab", CanonicalValue::Uint(0));
    let owned = Value::Map(vec![
        (Value::Text("ab".into()), Value::Integer(0u64.into())),
        (Value::Text("日".into()), Value::Integer(1u64.into())),
    ]);
    assert_eq!(enc(&owned), enc(&m));
}
