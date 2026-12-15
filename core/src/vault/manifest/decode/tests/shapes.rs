//! Per-shape non-canonical rejection, the five §4.2 array sort
//! disciplines, and what an `unknown` subtree does and does not tolerate.

use super::*;

/// Three of the FOUR shapes [`ManifestError::NonCanonicalEncoding`]'s doc
/// claims to catch, pinned by execution rather than by argument. The
/// fourth — map keys out of RFC 8949 §4.2.1 order — is
/// [`decode_manifest_rejects_a_non_canonical_body`] above, and is not
/// repeated here.
///
/// Two of the three below (non-shortest-form integer, indefinite-length
/// item) are shapes `record::decode` and `block::decode_plaintext` catch
/// too. The THIRD — an array not in its §4.2 sort order — is specific to
/// this layer, because `encode_manifest` sorts `vector_clock`, every
/// `vector_clock_summary`, `blocks`, `trash` and every block's
/// `recipients` on output. That makes this check strictly stronger here
/// than "canonical CBOR" in the bare RFC 8949 sense, which is a claim
/// worth a test rather than a comment.
///
/// Every case starts from `encode_manifest`'s own canonical output and
/// perturbs exactly one thing, so nothing else can be what fires.
#[test]
fn non_canonical_shapes_are_each_rejected() {
    let m = populated_manifest();
    let canonical = encode_manifest(&m).expect("encode");
    // Re-serialise once through `ciborium` so the byte offsets below are
    // over a buffer this test built, not over `encode_manifest`'s
    // internals.
    let body = {
        let mut b = Vec::new();
        ciborium::ser::into_writer(&Value::Map(parse_to_value_map(canonical.expose())), &mut b)
            .expect("serialize");
        b
    };
    assert_eq!(
        body,
        canonical.expose(),
        "the ciborium round-trip must be a no-op on canonical input, or \
         every offset below is measured against the wrong buffer"
    );

    // (1) Non-shortest-form integer: `manifest_version`'s value `1`,
    //     written as `0x18 0x01` (uint8 head) instead of the shortest
    //     `0x01`. `ciborium` PARSES this — it does not reject it — so
    //     the re-encode is the only signal.
    const MANIFEST_VERSION_KEY_ON_THE_WIRE: &[u8] = b"\x70manifest_version";
    let key_at = body
        .windows(MANIFEST_VERSION_KEY_ON_THE_WIRE.len())
        .position(|w| w == MANIFEST_VERSION_KEY_ON_THE_WIRE)
        .expect("manifest_version key present on the wire");
    let value_at = key_at + MANIFEST_VERSION_KEY_ON_THE_WIRE.len();
    assert_eq!(
        body[value_at], MANIFEST_VERSION_V1,
        "the byte after the key must be the shortest-form value 1"
    );
    let mut non_shortest = body.clone();
    non_shortest.splice(value_at..value_at + 1, [0x18u8, MANIFEST_VERSION_V1]);
    match decode_manifest(&non_shortest) {
        Err(ManifestError::NonCanonicalEncoding { cause, at }) => {
            assert_eq!(cause, NonCanonicalCause::NonShortestForm);
            assert_eq!(
                at,
                Some(value_at),
                "the locator must name the spliced head, not some later byte"
            );
        }
        other => panic!(
            "non-shortest-form integer: expected NonCanonicalEncoding, got {}",
            unexpected(&other)
        ),
    }

    // (2) Indefinite-length top-level map: `0xBF … 0xFF` in place of the
    //     definite `0xA9` head.
    let mut indefinite = vec![0xBFu8];
    indefinite.extend_from_slice(&body[1..]);
    indefinite.push(0xFF);
    match decode_manifest(&indefinite) {
        Err(ManifestError::NonCanonicalEncoding { cause, at }) => {
            assert_eq!(cause, NonCanonicalCause::IndefiniteLength);
            assert_eq!(at, Some(0), "the 0xBF head is byte 0");
        }
        other => panic!(
            "indefinite-length map: expected NonCanonicalEncoding, got {}",
            unexpected(&other)
        ),
    }

    // (3) An array out of its §4.2 sort order. `populated_manifest()`'s
    //     two `vector_clock` entries have distinct `device_uuid`s, so
    //     reversing them changes nothing except the order — no duplicate
    //     for `parse_vector_clock`'s own sweep to catch first.
    let mut entries = parse_to_value_map(&body);
    let vc = entries
        .iter_mut()
        .find(|(k, _)| matches!(k, Value::Text(s) if s == KEY_VECTOR_CLOCK))
        .expect("vector_clock present");
    match &mut vc.1 {
        Value::Array(items) => {
            assert_eq!(
                items.len(),
                2,
                "fixture guard: populated_manifest() is expected to emit two \
                 vector_clock entries, or reversing them is a no-op"
            );
            items.reverse();
        }
        other => panic!("vector_clock is not an array: {other:?}"),
    }
    let mut unsorted = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries), &mut unsorted).expect("serialize");
    assert_ne!(
        unsorted, body,
        "the reversal must actually change the bytes"
    );
    match decode_manifest(&unsorted) {
        Err(ManifestError::NonCanonicalEncoding { cause, .. }) => {
            assert_eq!(cause, NonCanonicalCause::ArraySortOrder);
        }
        other => panic!(
            "unsorted vector_clock: expected NonCanonicalEncoding, got {}",
            unexpected(&other)
        ),
    }
}

/// vault-format §4.2 makes all FIVE array sort disciplines a reader MUST,
/// and #572's re-encode-and-compare is the entire mechanism: `encode_manifest`
/// sorts all five on output, so an array that arrived in any other order
/// re-encodes to different bytes and is rejected.
///
/// [`non_canonical_shapes_are_each_rejected`] above drives that for
/// `vector_clock`. The other four had **no decode-side test at all** until
/// the #584 review. Be precise about what was already covered, because the
/// two claims are easy to conflate: the ENCODER's five sorts are pinned by
/// `manifest_props::manifest_roundtrip` in `core/tests/proptest.rs`, whose
/// strategies generate genuinely unsorted arrays — deleting the `recipients`
/// sort or the `trash` sort fails it, verified by mutation. "The reader
/// REJECTS an unsorted input" is a different claim, it is the one the spec
/// now states normatively, and it is what this test pins.
///
/// `trash` needs a second entry to have an order at all, so it perturbs a
/// locally-extended manifest rather than `populated_manifest()` itself —
/// changing the shared fixture would re-derive the `entries.len() == 9` and
/// `items.len() == 2` guards several tests above depend on.
#[test]
fn every_array_sort_discipline_is_rejected_out_of_order_on_decode() {
    fn reserialize(entries: Vec<(Value, Value)>) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(&Value::Map(entries), &mut out).expect("serialize");
        out
    }

    fn array_at<'a>(map: &'a mut [(Value, Value)], key: &str) -> &'a mut Vec<Value> {
        let slot = map
            .iter_mut()
            .find(|(k, _)| matches!(k, Value::Text(s) if s == key))
            .unwrap_or_else(|| panic!("{key} must be present"));
        match &mut slot.1 {
            Value::Array(items) => items,
            other => panic!("{key} is not an array: {other:?}"),
        }
    }

    fn expect_rejected(label: &str, canonical: &[u8], perturbed: &[u8]) {
        assert_ne!(
            perturbed, canonical,
            "{label}: reversing must actually change the bytes, or the case is vacuous"
        );
        // Every caller of this helper reverses exactly one §4.2 array, so
        // the cause is determinate — which makes this the broadest pin on
        // #590's `ArraySortOrder` arm: one assertion covering all five
        // disciplines. A classifier that fell through to the byte head
        // would report `Unclassified` here and red every case.
        match decode_manifest(perturbed) {
            Err(ManifestError::NonCanonicalEncoding { cause, .. }) => {
                assert_eq!(
                    cause,
                    NonCanonicalCause::ArraySortOrder,
                    "{label}: wrong cause for an out-of-order array"
                );
            }
            other => panic!(
                "{label}: expected NonCanonicalEncoding, got {}",
                unexpected(&other)
            ),
        }
    }

    let canonical = encode_manifest(&populated_manifest()).expect("encode");
    let canonical = canonical.expose().to_vec();

    // (1) `blocks`, ascending by block_uuid.
    let mut entries = parse_to_value_map(&canonical);
    let blocks = array_at(&mut entries, KEY_BLOCKS);
    assert_eq!(
        blocks.len(),
        2,
        "fixture guard: two blocks, or reversing is a no-op"
    );
    blocks.reverse();
    expect_rejected("blocks", &canonical, &reserialize(entries));

    // (2) each block's `recipients`, and (3) each block's
    //     `vector_clock_summary` — both reversed inside block 0 only, so
    //     each case perturbs exactly one array.
    for (label, key) in [
        ("recipients", KEY_RECIPIENTS),
        ("vector_clock_summary", KEY_VECTOR_CLOCK_SUMMARY),
    ] {
        let mut entries = parse_to_value_map(&canonical);
        let blocks = array_at(&mut entries, KEY_BLOCKS);
        let Value::Map(block) = &mut blocks[0] else {
            panic!("block entry is not a map");
        };
        let inner = array_at(block, key);
        assert_eq!(
            inner.len(),
            2,
            "fixture guard: block 0 must carry two {label}, or reversing is a no-op"
        );
        inner.reverse();
        expect_rejected(label, &canonical, &reserialize(entries));
    }

    // (4) `trash`, ascending by block_uuid. `populated_manifest()` has one
    //     entry, so extend a local copy rather than the shared fixture.
    let mut m = populated_manifest();
    let mut second = m.trash[0].clone();
    second.block_uuid = [0x11; UUID_LEN];
    second.fingerprint = None;
    m.trash.push(second);
    let two_trash = encode_manifest(&m).expect("encode two-trash manifest");
    let two_trash = two_trash.expose().to_vec();
    decode_manifest(&two_trash).expect("the two-trash fixture must itself be valid");
    let mut entries = parse_to_value_map(&two_trash);
    let trash = array_at(&mut entries, KEY_TRASH);
    assert_eq!(trash.len(), 2, "fixture guard: two trash entries");
    trash.reverse();
    expect_rejected("trash", &two_trash, &reserialize(entries));
}

/// What is and is NOT tolerated inside a forward-compat `unknown`
/// subtree, measured rather than asserted.
///
/// This test exists because the claim it pins shipped WRONG for one
/// commit. `decode/mod.rs` and `ManifestError::NonCanonicalEncoding`
/// both said the check misses "a duplicate key — or any other
/// non-canonical shape" inside such a subtree, "no matter what is
/// inside them". Only the first half is true, and nothing pinned
/// either half, so the overclaim was invisible to the suite.
///
/// The mechanism is `ciborium`'s `Value` reader, which collapses
/// indefinite lengths and non-shortest-form heads **on parse** — so by
/// the time any subtree is examined it is already the normalisation of
/// the wire bytes, and re-encoding emits that. Only properties
/// `ciborium::Value` can still represent survive — and `Value::Map` is
/// an ordered `Vec` of pairs, so entry order and repeats do, while
/// encoding-level choices do not.
///
/// It is NOT `extract::value_to_unknown`'s re-serialise/re-parse hop,
/// which the first fix for this blamed: that hop is an identity on an
/// already-parsed `Value`, and `record::decode` — which has no such hop
/// — behaves identically on every row below.
///
/// **Forward-compat consequence, and the reason this is worth a test
/// rather than a comment**: any indefinite-length or non-shortest-form
/// item inside an unknown subtree makes the vault unopenable by a v1
/// client. Unknown subtrees must stay inside the deterministic profile
/// (crypto-design §6.2) like the rest of the body. vault-format §4.2's
/// forward-compat exemption is for array ORDER, not for encoding.
#[test]
fn unknown_subtree_tolerates_key_order_and_duplicates_but_not_encoding() {
    // `{"a": 1}` — the subtree spliced over, and short enough to be
    // unambiguous in the encoded manifest.
    const BASE: &[u8] = &[0xA1, 0x61, b'a', 0x01];

    let mut m = minimal_manifest();
    // A 10-byte key sorts after all nine known keys (RFC 8949 §4.2.1 is
    // length-first), so the subtree lands near the end of the body.
    m.unknown.insert(
        "zzz_future".into(),
        UnknownValue::from_canonical_cbor(BASE).expect("UnknownValue"),
    );
    let encoded = encode_manifest(&m).expect("encode");
    let bytes = encoded.expose().to_vec();
    decode_manifest(&bytes).expect("baseline: the unspliced fixture must decode");

    let at = {
        let hits: Vec<usize> = bytes
            .windows(BASE.len())
            .enumerate()
            .filter(|(_, w)| *w == BASE)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(
            hits.len(),
            1,
            "the subtree must occur exactly once, or the splice below is \
             overwriting something else"
        );
        hits[0]
    };
    let splice = |repl: &[u8]| -> Vec<u8> {
        let mut v = bytes.clone();
        v.splice(at..at + BASE.len(), repl.iter().copied());
        v
    };

    // REJECTED: every encoding-level departure from the deterministic
    // profile, at any CBOR major type the subtree can hold.
    //
    // Each row also names the cause #590 must report for it. That third
    // column is what turns this table from "all six reject identically"
    // into a per-shape pin: the two families differ only in the head byte
    // at the divergence, which is exactly what `classify_head` reads.
    for (what, repl, expected) in [
        (
            "indefinite-length map",
            &[0xBFu8, 0x61, b'a', 0x01, 0xFF][..],
            NonCanonicalCause::IndefiniteLength,
        ),
        (
            "non-shortest-form integer",
            &[0xA1u8, 0x61, b'a', 0x18, 0x01][..],
            NonCanonicalCause::NonShortestForm,
        ),
        (
            "indefinite-length text string",
            &[0xA1u8, 0x61, b'a', 0x7F, 0x61, b'x', 0xFF][..],
            NonCanonicalCause::IndefiniteLength,
        ),
        (
            "indefinite-length byte string",
            &[0xA1u8, 0x61, b'a', 0x5F, 0x41, 0xAA, 0xFF][..],
            NonCanonicalCause::IndefiniteLength,
        ),
        (
            "indefinite-length array",
            &[0xA1u8, 0x61, b'a', 0x9F, 0x01, 0xFF][..],
            NonCanonicalCause::IndefiniteLength,
        ),
        // A non-shortest LENGTH prefix, as distinct from a non-shortest
        // integer VALUE above: `B8 01` is a 1-entry map written with a
        // uint8 count header where `A1` suffices.
        (
            "non-shortest-form map length",
            &[0xB8u8, 0x01, 0x61, b'a', 0x01][..],
            NonCanonicalCause::NonShortestForm,
        ),
    ] {
        match decode_manifest(&splice(repl)) {
            Err(ManifestError::NonCanonicalEncoding { cause, at }) => {
                assert_eq!(cause, expected, "{what} inside an unknown subtree");
                assert!(at.is_some(), "{what}: a byte locator must be reported");
            }
            other => panic!(
                "{what} inside an unknown subtree: expected NonCanonicalEncoding, got {}",
                unexpected(&other)
            ),
        }
    }

    // ACCEPTED: the two order-carrying shapes, which are exactly the
    // residual #573 documents. `Value::Map` is an ordered `Vec` of
    // pairs, so both survive the PARSE that normalises everything above
    // — see this test's doc for why the filter is `ciborium`'s reader
    // and not `value_to_unknown`'s hop — and re-encode byte-identically.
    for (what, repl) in [
        (
            "duplicate key",
            &[0xA2u8, 0x61, b'a', 0x01, 0x61, b'a', 0x02][..],
        ),
        (
            "keys out of canonical order",
            &[0xA2u8, 0x62, b'z', b'z', 0x01, 0x61, b'a', 0x02][..],
        ),
    ] {
        decode_manifest(&splice(repl)).unwrap_or_else(|e| {
            panic!("{what} inside an unknown subtree must still decode, got {e:?}")
        });
    }
}
