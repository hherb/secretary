//! The #572 re-encode-and-compare canonicality check and the cause it
//! reports (#590): rejection, cause choice, trailing bytes, precedence
//! against duplicate keys, and forward-compat acceptance.

use super::*;

// ---- #572: re-encode-and-compare canonicality check -------------------
//
// `decode_manifest` re-encodes the parsed `Manifest` and requires the
// bytes back. The three tests below pin, in order: that a non-canonical
// body is rejected at all; that #573's precise nested `DuplicateKey`
// still wins the race against this generic check; and that the check
// rejects nothing a forward-compat v2 manifest legitimately carries.

/// Re-serialise a manifest body's top-level map with its entries in
/// REVERSE order.
///
/// Every key is still present exactly once and still well-typed, so
/// `parse_manifest_map` — which dispatches on key TEXT, not position —
/// accepts it unchanged and no earlier check can fire. Key order is the
/// only thing that differs from the input, which makes the canonicality
/// re-check the sole possible source of a rejection.
fn reorder_top_level_keys(canonical: &[u8]) -> Vec<u8> {
    let mut entries = parse_to_value_map(canonical);
    entries.reverse();
    let mut out = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries), &mut out).expect("serialize reordered map");
    out
}

/// #572: `decode_manifest` must re-encode the parsed struct and compare,
/// exactly as `record::decode` and `block::decode_plaintext` do. Without
/// it the hybrid signature (Ed25519 AND ML-DSA-65) was the ONLY
/// decoder-level defence against a non-canonical manifest body — there
/// was no second check, which is what #568's implementation established
/// by execution and what #575's design spec had asserted the opposite of.
#[test]
fn decode_manifest_rejects_a_non_canonical_body() {
    let m = populated_manifest();
    let canonical = encode_manifest(&m).expect("encode");
    let scrambled = reorder_top_level_keys(canonical.expose());
    assert_ne!(
        scrambled,
        canonical.expose(),
        "the fixture must actually differ, or this test is vacuous"
    );
    // The scrambled bytes must still be ACCEPTED by everything else, or
    // the test would pass for the wrong reason. Proven positively rather
    // than assumed: the only difference is key order, and the canonical
    // form decodes fine (`decode_manifest_wipes_the_parser_scratch_buffer`
    // above drives exactly that).
    // Reordering KNOWN keys leaves every §4.2 array sorted and puts an
    // ordinary text-string head at the divergence, so #590's classifier has
    // nothing to prove a cause from. `Unclassified` is the correct, honest
    // answer here — asserted rather than waved through with `{ .. }` so a
    // future classifier that starts GUESSING a cause for this shape reds.
    match decode_manifest(&scrambled) {
        Err(ManifestError::NonCanonicalEncoding { cause, at }) => {
            assert_eq!(cause, NonCanonicalCause::Unclassified);
            assert!(at.is_some(), "a byte locator must be reported");
        }
        other => panic!("expected NonCanonicalEncoding, got {}", unexpected(&other)),
    }
}

/// **#590 round 2 — a peer must not be able to choose the reported cause.**
///
/// The first version of the classifier read the CBOR head at the first
/// differing byte. `Manifest::unknown` keys are wire data, so a peer that
/// picked two equal-length extension keys differing at `_` (`0x5F`, an
/// indefinite-length byte-string head) made a v1 client print
/// "an indefinite-length item" for a body containing none — while the
/// message #590 replaced had at least listed "key disorder" among its
/// candidates.
///
/// The two keys are the same length so canonical order is decided by their
/// bytes alone, which puts the divergence squarely inside a key's UTF-8
/// payload rather than on any head. `Unclassified` is the only honest
/// answer, and this test reds if the scan ever goes back to reading a byte
/// at a position it cannot prove is an item boundary.
#[test]
fn a_peer_cannot_choose_the_reported_cause_through_unknown_key_names() {
    let mut m = populated_manifest();
    m.unknown.insert(
        "aaaXb".to_string(),
        UnknownValue::from_canonical_cbor(&[0x01]).expect("canonical uint 1"),
    );
    m.unknown.insert(
        "aaa_b".to_string(),
        UnknownValue::from_canonical_cbor(&[0x02]).expect("canonical uint 2"),
    );

    let canonical = encode_manifest(&m).expect("encode");
    let mut entries = parse_to_value_map(canonical.expose());

    // Swap the two adjacent unknown keys out of canonical order. Nothing
    // else about the body changes.
    let x = entries
        .iter()
        .position(|(k, _)| matches!(k, Value::Text(t) if t == "aaaXb"))
        .expect("aaaXb present");
    let u = entries
        .iter()
        .position(|(k, _)| matches!(k, Value::Text(t) if t == "aaa_b"))
        .expect("aaa_b present");
    entries.swap(x, u);

    let mut reordered = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries), &mut reordered).expect("serialize");
    assert_ne!(
        reordered,
        canonical.expose(),
        "the swap must actually change the bytes, or this test is vacuous"
    );

    match decode_manifest(&reordered) {
        Err(ManifestError::NonCanonicalEncoding { cause, at }) => {
            let at = at.expect("a byte locator must be reported");
            assert_eq!(
                reordered[at], 0x5F,
                "the divergence must land on the `_` byte, or the case no \
                 longer exercises the regression"
            );
            assert_eq!(
                cause,
                NonCanonicalCause::Unclassified,
                "a payload byte must never be read as a CBOR head"
            );
        }
        other => panic!("expected NonCanonicalEncoding, got {}", unexpected(&other)),
    }
}

/// **The `at: None` arm, end to end.** `ciborium::de::from_reader` does not
/// require EOF, so a body carrying trailing bytes parses; the re-encoding is
/// then a strict PREFIX of the input, `zip` finds no differing pair, and the
/// locator is legitimately absent. `OffsetSuffix` must then contribute
/// nothing to the message rather than rendering `None`.
///
/// Unit-tested at `classify::tests::a_prefix_relationship_is_unclassified_with_no_offset`;
/// this is the reachable path that produces it on a real vault body.
#[test]
fn trailing_bytes_yield_a_rejection_with_no_locator() {
    let m = populated_manifest();
    let canonical = encode_manifest(&m).expect("encode");

    let mut trailing = canonical.expose().to_vec();
    trailing.push(0x00);

    match decode_manifest(&trailing) {
        Err(ManifestError::NonCanonicalEncoding { cause, at }) => {
            assert_eq!(at, None, "a strict prefix has no differing byte pair");
            assert_eq!(cause, NonCanonicalCause::Unclassified);
            let rendered = ManifestError::NonCanonicalEncoding { cause, at }.to_string();
            assert!(
                !rendered.contains("offset") && !rendered.contains("None"),
                "an absent locator must contribute nothing: {rendered}"
            );
        }
        other => panic!("expected NonCanonicalEncoding, got {}", unexpected(&other)),
    }
}

/// A manifest whose `vector_clock` holds ONE entry map with `device_uuid`
/// written twice.
///
/// Hand-built rather than routed through `build_manifest_map_with_
/// overrides`, which always emits an EMPTY `vector_clock` and so has no
/// entry map to inject a duplicate key into (its own signature is
/// `(Option<u8>, bool)`). Modelled on `decode::entries::tests`'s
/// `vector_clock_entry_value_with_duplicate`, which builds the same
/// entry map — but that test hands it straight to
/// `parse_vector_clock_entry`, so it never reaches `decode_manifest` and
/// cannot pin anything about ordering against a whole-body check.
fn manifest_bytes_with_duplicate_nested_key() -> Vec<u8> {
    let dup_entry = Value::Map(vec![
        (
            Value::Text(KEY_DEVICE_UUID.into()),
            Value::Bytes([0x33; UUID_LEN].to_vec()),
        ),
        (Value::Text(KEY_COUNTER.into()), Value::Integer(7u64.into())),
        // The repeat. RFC 8949 §5.4 leaves this to the application;
        // #573 made every nested manifest parser reject it.
        (
            Value::Text(KEY_DEVICE_UUID.into()),
            Value::Bytes([0x33; UUID_LEN].to_vec()),
        ),
    ]);
    let entries: Vec<(Value, Value)> = vec![
        (
            Value::Text(KEY_MANIFEST_VERSION.into()),
            Value::Integer(u64::from(MANIFEST_VERSION_V1).into()),
        ),
        (
            Value::Text(KEY_VAULT_UUID.into()),
            Value::Bytes([0x01; UUID_LEN].to_vec()),
        ),
        (
            Value::Text(KEY_FORMAT_VERSION.into()),
            Value::Integer(u64::from(FORMAT_VERSION_V1).into()),
        ),
        (
            Value::Text(KEY_SUITE_ID.into()),
            Value::Integer(u64::from(SUITE_ID_V1).into()),
        ),
        (
            Value::Text(KEY_OWNER_USER_UUID.into()),
            Value::Bytes([0x02; UUID_LEN].to_vec()),
        ),
        (
            Value::Text(KEY_VECTOR_CLOCK.into()),
            Value::Array(vec![dup_entry]),
        ),
        (Value::Text(KEY_BLOCKS.into()), Value::Array(Vec::new())),
        (Value::Text(KEY_TRASH.into()), Value::Array(Vec::new())),
        (Value::Text(KEY_KDF_PARAMS.into()), dummy_kdf_params_value()),
    ];
    // NOT `encode_canonical_map`: since #602 that function rejects a
    // repeated map key at any depth, and the repeat above is exactly what
    // these bytes exist to carry. A sanctioned encoder being unable to
    // build a hostile fixture is the point, not an obstacle — see
    // `vault::canonical::dedupe::encode_map_allowing_duplicates`.
    encode_map_allowing_duplicates(&entries)
}

/// #573's precise duplicate-key errors must fire BEFORE #572's generic
/// check, or every nested duplicate diagnostic silently coarsens to
/// `NonCanonicalEncoding`.
///
/// These bytes trip BOTH: the repeated `device_uuid` is a `DuplicateKey`
/// for `parse_vector_clock_entry`, and — because a manifest re-encoded
/// from the parsed struct emits that key ONCE — they are also
/// non-canonical, so whichever check runs first decides the diagnostic.
/// The race is real, not hypothetical, and it is why this test exists.
///
/// **Mutation-verified in the direction that matters.** Deleting
/// `parse_vector_clock_entry`'s `KEY_DEVICE_UUID` duplicate arm (i.e.
/// letting the parse silently last-win, as it did before #573) makes
/// this exact input return `NonCanonicalEncoding` instead — the
/// coarsening this test exists to detect, observed rather than argued.
/// Note what could NOT be mutated: the check cannot literally be "moved
/// before `parse_manifest_map`", because it re-encodes that function's
/// own return value. Removing the precise check is the expressible form
/// of the same race, and it is the one that was run.
#[test]
fn duplicate_key_wins_over_non_canonical_encoding() {
    let bytes = manifest_bytes_with_duplicate_nested_key();
    match decode_manifest(&bytes) {
        Err(ManifestError::DuplicateKey {
            field: KEY_DEVICE_UUID,
            ..
        }) => {}
        other => panic!(
            "DuplicateKey must precede NonCanonicalEncoding, got {}",
            unexpected(&other)
        ),
    }
}

/// A manifest carrying a forward-compat unknown key at all three levels
/// that have an `unknown` bag: top level, one `blocks` entry, and the
/// `trash` entry.
///
/// Each unknown value is [`UNKNOWN_MAP_NONCANONICAL`] — a sub-map whose
/// own key order is NOT RFC 8949 §4.2.1 canonical. That is the load-
/// bearing part: a v2 client's key ORDER survives a v1 client's
/// re-encode, so the check tolerates it. A fixture with a
/// canonically-ordered subtree could not tell that apart from
/// "re-sorted on the way out".
///
/// Note the exact scope, because the neighbouring overclaim is what
/// #572's review had to correct: key order survives, and so does a
/// duplicate key — but NOT an indefinite-length or non-shortest-form
/// encoding anywhere inside the subtree, which is rejected.
/// `unknown_subtree_tolerates_key_order_and_duplicates_but_not_encoding`
/// below pins both halves; this test pins only the tolerated half, at
/// all three levels that have an `unknown` bag.
///
/// The bytes come from this crate's own `encode_manifest` — there is no
/// foreign v2 encoder in-tree — so what this fixture pins is that the
/// check accepts everything the encoder emits for a manifest carrying
/// unknowns, INCLUDING a subtree key order this version would never
/// choose. It does not simulate an arbitrary third-party encoder.
fn manifest_bytes_with_unknowns_at_top_level_block_and_trash() -> Vec<u8> {
    let mut m = populated_manifest();
    assert!(
        !m.blocks.is_empty() && !m.trash.is_empty(),
        "fixture guard: populated_manifest() must carry at least one block \
         and one trash entry for this fixture to reach all three levels"
    );
    // A DISTINCT subtree per level — see `UNKNOWN_MAP_NONCANONICAL_BLOCK`'s
    // doc for why one shared constant made the byte scan below unable to
    // distinguish the three levels.
    let unknown = |bytes: &[u8]| UnknownValue::from_canonical_cbor(bytes).expect("UnknownValue");
    m.unknown
        .insert("future_field".into(), unknown(UNKNOWN_MAP_NONCANONICAL));
    m.blocks[0].unknown.insert(
        "future_block_field".into(),
        unknown(UNKNOWN_MAP_NONCANONICAL_BLOCK),
    );
    m.trash[0].unknown.insert(
        "future_trash_field".into(),
        unknown(UNKNOWN_MAP_NONCANONICAL_TRASH),
    );
    encode_manifest(&m)
        .expect("encode with unknowns")
        .expose()
        .to_vec()
}

/// #572's check must reject nothing that is valid today. A v2 manifest
/// carrying unknown keys at all three levels that have an `unknown` bag
/// must still decode — this is the forward-compatibility hazard the
/// design checked against all four nested parsers before the check was
/// written:
///
/// - `parse_vector_clock_entry` and `parse_kdf_params` REJECT an unknown
///   key outright (`WrongType`), so nothing is silently dropped there and
///   there is no shape they accept but cannot reproduce.
/// - `Manifest`, `BlockEntry` and `TrashEntry` each carry an
///   `unknown: BTreeMap<String, UnknownValue>` that round-trips verbatim.
///
/// So every manifest the decoder ACCEPTS is fully representable, and the
/// re-encode is byte-identical. A counterexample would be a decoder bug
/// to surface, not a reason to weaken the check.
#[test]
fn forward_compat_unknown_keys_survive_the_canonicality_check() {
    let bytes = manifest_bytes_with_unknowns_at_top_level_block_and_trash();
    let m = decode_manifest(&bytes).expect("a forward-compat manifest must still decode");
    assert!(!m.unknown.is_empty(), "top-level unknown preserved");
    assert!(
        m.blocks.iter().any(|b| !b.unknown.is_empty()),
        "block-entry unknown preserved"
    );
    assert!(
        m.trash.iter().any(|t| !t.unknown.is_empty()),
        "trash-entry unknown preserved"
    );
    // Each subtree reached the wire in its own non-canonical key order and
    // came back unchanged — the property the check had to tolerate. Scanned
    // PER LEVEL: a single shared needle would be satisfied by any one of the
    // three, so a block- or trash-level splice that re-sorted its subtree
    // would pass. The `decode_manifest` call above cannot catch that either
    // — `bytes` is the encoder's own output, so #572's re-encode compares
    // like with like whatever the encoder did (#584 review).
    for (label, needle) in [
        ("top-level", UNKNOWN_MAP_NONCANONICAL),
        ("block-entry", UNKNOWN_MAP_NONCANONICAL_BLOCK),
        ("trash-entry", UNKNOWN_MAP_NONCANONICAL_TRASH),
    ] {
        assert!(
            bytes.windows(needle.len()).any(|w| w == needle),
            "{label} subtree must reach the wire in its own non-canonical key \
             order, or this test does not exercise the tolerance it claims to"
        );
    }
}
