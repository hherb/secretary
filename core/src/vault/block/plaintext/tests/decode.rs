//! Plaintext decode tests: strict canonical-input rejection, the
//! duplicate-key index, and the decode-path wipe checks.

use ciborium::Value;

use super::*;

/// Encode a list of `(key, value)` entries as a definite-length CBOR
/// map *without* canonical sorting. Length prefix uses ciborium's
/// shortest-form rules (so the only non-canonical aspect is key
/// order). For maps with up to 23 entries this produces `0xa0 + n`
/// followed by entries in the order given.
///
/// Mirrors `record.rs`'s private test helper of the same name (no
/// shared test-utils home for this one-liner; both modules keep
/// their own copy rather than promoting a cross-module dependency
/// for a single `ciborium::ser::into_writer` call).
fn cbor_map_bytes_unsorted(entries: &[(Value, Value)]) -> Vec<u8> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries.to_vec()), &mut buf)
        .expect("ciborium encode of unsorted map");
    buf
}

/// Navigate a parsed block-plaintext `Value` tree to the `Value` for
/// the first entry of its `records` array. Shared by the two tamper
/// helpers below: both need to reach the same nested-record subtree,
/// one to mutate it in place, one to read its own canonical bytes.
fn first_record_value_mut(value: &mut Value) -> &mut Value {
    let Value::Map(top) = value else {
        panic!("block plaintext top level must be a map");
    };
    let records_value = top
        .iter_mut()
        .find_map(|(k, v)| match k {
            Value::Text(s) if s == KEY_RECORDS => Some(v),
            _ => None,
        })
        .expect("records key present");
    let Value::Array(records) = records_value else {
        panic!("records value must be an array");
    };
    records.first_mut().expect("at least one record")
}

/// Read-only twin of [`first_record_value_mut`].
fn first_record_value(value: &Value) -> &Value {
    let Value::Map(top) = value else {
        panic!("block plaintext top level must be a map");
    };
    let records_value = top
        .iter()
        .find_map(|(k, v)| match k {
            Value::Text(s) if s == KEY_RECORDS => Some(v),
            _ => None,
        })
        .expect("records key present");
    let Value::Array(records) = records_value else {
        panic!("records value must be an array");
    };
    records.first().expect("at least one record")
}

/// Reorder the first nested record's own map entries into a
/// non-canonical (reversed) order and re-emit the WHOLE tree with plain
/// `ciborium::ser::into_writer` — bypassing `to_canonical_vec` entirely,
/// so the only thing that makes the output non-canonical is this one
/// map's key order. Everything else in the tree round-trips
/// byte-identically through `ciborium::Value` because `good` was
/// already canonical (shortest-form, definite-length) when it was
/// parsed — the same equivalence Task 5's review established between
/// `CanonicalMap`'s serializer and plain `ciborium::Value` serialize.
fn reorder_first_nested_record_keys_for_test(good: &[u8]) -> Vec<u8> {
    let mut value: Value =
        ciborium::de::from_reader(good).expect("parse canonical block plaintext");

    // Structural check that "only the reorder differs" is a property
    // of this parse/re-emit round-trip, not an inferred assumption:
    // re-emit the UNMUTATED tree first and require it to reproduce
    // `good` byte-for-byte, before touching anything.
    let mut baseline = Vec::new();
    ciborium::ser::into_writer(&value, &mut baseline)
        .expect("ciborium encode of the unmutated parsed tree");
    assert_eq!(
        baseline, good,
        "plain ciborium re-emit of the unmutated tree must reproduce \
         `good` byte-for-byte, or the tampered output below could \
         differ from `good` for some reason other than the reorder"
    );

    let Value::Map(entries) = first_record_value_mut(&mut value) else {
        panic!("record must be a map");
    };
    assert!(
        entries.len() > 1,
        "need more than one key for a reorder to be observable"
    );
    entries.reverse();

    let mut buf = Vec::new();
    ciborium::ser::into_writer(&value, &mut buf)
        .expect("ciborium encode of tampered tree (reversed nested record keys)");
    buf
}

/// Rewrite the first nested record's own map wrapper from
/// definite-length to indefinite-length CBOR around the SAME entry
/// bytes — content-identical, but a shape `ciborium::Value` reads and
/// always re-emits definite. The same normalisation `record.rs`'s
/// `reject_indefinite_length_map` test exercises at the top level; this
/// is the identical splice, one level deeper (the record's own map
/// header, `0xa5` for its 5 always-present top-level keys, becomes
/// `0xbf ... 0xff`).
///
/// Locates the record's byte range by re-encoding it in isolation
/// (`record_bytes`) and finding that exact run inside `good` — long
/// enough (record #0 has 5 keys and no fields, from
/// `random_record_with_empty_fields_for_test`) that a spurious match
/// against the fixture's random `block_uuid` / unknown-value bytes is
/// not a realistic concern, and the uniqueness assertion below makes
/// that structural rather than assumed.
fn indefinite_length_in_first_record_for_test(good: &[u8]) -> Vec<u8> {
    let value: Value = ciborium::de::from_reader(good).expect("parse canonical block plaintext");
    let record = first_record_value(&value);

    let mut record_bytes = Vec::new();
    ciborium::ser::into_writer(record, &mut record_bytes)
        .expect("ciborium encode of the nested record");
    assert_eq!(
        record_bytes[0], 0xa5,
        "expected the first record's 5 always-present top-level keys \
         (record_uuid, record_type, fields, created_at_ms, \
         last_mod_ms) to produce a single-byte definite-length map \
         header — did the fixture shape change?"
    );

    let hits: Vec<usize> = good
        .windows(record_bytes.len())
        .enumerate()
        .filter(|(_, w)| *w == record_bytes.as_slice())
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        hits.len(),
        1,
        "expected the record's canonical bytes to appear exactly once \
         in the block plaintext"
    );
    let at = hits[0];

    let mut out = Vec::with_capacity(good.len() + 2);
    out.extend_from_slice(&good[..at]);
    out.push(0xbf); // indefinite-length map start
    out.extend_from_slice(&record_bytes[1..]); // same entries, header dropped
    out.push(0xff); // break -> closes the indefinite map
    out.extend_from_slice(&good[at + record_bytes.len()..]);
    out
}

/// The one validation-semantics change in #547. `take_records` used to
/// re-serialise each record `Value` into a plaintext buffer and hand it
/// to `record::decode`, which byte-compared its own re-encode. Removing
/// that buffer removes the PER-RECORD check; this proves the
/// BLOCK-level re-encode still rejects the same inputs.
///
/// Two independent non-canonical shapes, because they fail differently:
/// out-of-order keys (a sort violation) and an indefinite-length item
/// (a `ciborium` normalisation that `Value` reads but re-emits
/// definite).
#[test]
fn a_non_canonical_nested_record_is_still_rejected() {
    let mut rng = rand_core::OsRng;
    let plaintext = random_block_plaintext(&mut rng, 1);
    let good = encode_plaintext(&plaintext).expect("encode");
    assert!(
        decode_plaintext(good.expose()).is_ok(),
        "fixture must decode clean"
    );

    // (a) Out-of-order keys inside the nested record map.
    let tampered = reorder_first_nested_record_keys_for_test(good.expose());
    assert_ne!(
        tampered.as_slice(),
        good.expose(),
        "tamper helper did not change the bytes"
    );
    assert!(
        matches!(
            decode_plaintext(&tampered),
            Err(BlockError::NonCanonicalEncoding)
        ),
        "block-level re-encode did not reject out-of-order nested record keys"
    );

    // (b) An indefinite-length nested record map.
    let tampered = indefinite_length_in_first_record_for_test(good.expose());
    assert_ne!(
        tampered.as_slice(),
        good.expose(),
        "tamper helper did not change the bytes"
    );
    assert!(
        matches!(
            decode_plaintext(&tampered),
            Err(BlockError::NonCanonicalEncoding)
        ),
        "block-level re-encode did not reject an indefinite-length nested item"
    );
}

/// The #474 sibling the issue does not name: `plaintext.rs`'s
/// `parse_plaintext_map` reads a map key from decrypted block plaintext.
/// Unlike `record.rs`'s `<record>`-level test, this fixture is a bare
/// 2-entry map (not a full canonical-sorted entry list with a duplicate
/// appended), so there is no sort to reason about:
/// `cbor_map_bytes_unsorted` serialises the two entries in the exact order
/// given and `parse_plaintext_map` decodes them in that same order.
/// Entry 0 (`block_name` = "payroll") is the first sighting of the key and
/// inserts cleanly; entry 1 (`block_name` = "payroll-dup") is the
/// duplicate and is where the error fires, landing at index 1.
#[test]
fn duplicate_key_in_block_plaintext_reports_index_not_the_key() {
    let entries: Vec<(Value, Value)> = vec![
        (
            Value::Text(KEY_BLOCK_NAME.into()),
            Value::Text("payroll".into()),
        ),
        (
            Value::Text(KEY_BLOCK_NAME.into()),
            Value::Text("payroll-dup".into()),
        ),
    ];
    let bytes = cbor_map_bytes_unsorted(&entries);

    let err = decode_plaintext(&bytes).expect_err("duplicate key must be rejected");

    assert!(
        matches!(
            err,
            BlockError::DuplicateKey { field: "<block>", index } if index == 1
        ),
        "expected DuplicateKey {{ field: \"<block>\", index: 1 }}, got {err:?}"
    );
    assert!(
        !format!("{err}").contains(KEY_BLOCK_NAME),
        "the map key leaked into the message: {err}"
    );
}

/// #557 — `decode_plaintext`'s `SecretValueTree` wrap must be pinned.
///
/// Until this test, deleting `SecretValueTree::new` at the top of
/// `decode_plaintext` left the ENTIRE suite green: `block.rs` had zero
/// `wipe_calls()` assertions, so the highest-volume of the four
/// production roots — this one owns a copy of every record in the
/// block, i.e. more decrypted plaintext than the other three combined
/// — was the only one whose wrap nothing observed. `record::decode`
/// (`decode_wipes_its_parsed_tree_on_an_early_return`) and both
/// `manifest` roots already had theirs.
///
/// A duplicate `block_name` is the trigger because it fails inside
/// `parse_plaintext_map`, i.e. AFTER the wrap and BEFORE the function's
/// normal exit — which is exactly the early-`?` window `Drop` exists to
/// cover and a trailing wipe statement would miss. The block-name value
/// is deliberately non-trivial text so the tree being wiped actually
/// holds a payload.
///
/// **Exact count, not `> before`**, matching the discipline
/// `unlock::bundle`'s two G1 tests arrived at: the delta on this path
/// was MEASURED at exactly 1, and 1 is the whole mechanism — the single
/// `SecretValueTree::drop`. Nothing else on this path ticks the shared
/// counter (`block.rs` constructs no `SecretEntries` and calls
/// `wipe_leaked_value` nowhere), so `== before + 1` says precisely "the
/// wrap exists and its `Drop` fired here", where `> before` would also
/// accept a future interior wrap arriving while this one silently went
/// away.
///
/// That the counter TICKED is not proof that anything was overwritten —
/// `SecretValueTree::wipe` increments before it walks. The effect half
/// lives in `cbor::secret_tree::tests` (`wipe_reaches_every_depth_and_
/// every_container_arm`), which is where the recursive walk is pinned
/// for all three of its entry points.
///
/// **Updated to `before + 2` by Task 2 (#561).** `decode_plaintext` now
/// parses through `crate::cbor::from_secret_reader` instead of plain
/// `ciborium::de::from_reader`; that call's own `CborScratch` wipes
/// unconditionally when it drops at the end of `from_secret_reader`,
/// before `parse_plaintext_map` even runs — the duplicate `block_name`
/// is a semantic failure the CBOR parse itself does not hit, so the
/// scratch wipe fires on every call to this function regardless of
/// this test's own error path. The `SecretValueTree::drop` this test
/// was written to pin is the SECOND of the two.
#[test]
fn decode_plaintext_wipes_its_parsed_tree_on_an_early_return() {
    let entries: Vec<(Value, Value)> = vec![
        (
            Value::Text(KEY_BLOCK_NAME.into()),
            Value::Text("quarterly-payroll-secrets".into()),
        ),
        (
            Value::Text(KEY_BLOCK_NAME.into()),
            Value::Text("quarterly-payroll-secrets-dup".into()),
        ),
    ];
    let bytes = cbor_map_bytes_unsorted(&entries);

    let before = crate::cbor::wipe_calls();
    let err = decode_plaintext(&bytes).expect_err("duplicate key must be rejected");
    assert!(
        matches!(err, BlockError::DuplicateKey { .. }),
        "expected DuplicateKey, got {err:?}"
    );
    assert_eq!(
        crate::cbor::wipe_calls(),
        before + 2,
        "expected exactly 2 wipes (from_secret_reader's scratch wipe, \
         plus SecretValueTree::drop on the early return out of \
         parse_plaintext_map) — decode_plaintext's wrap is gone, or no \
         longer covers this path (#557, #561)"
    );
}

/// `decode_plaintext` must parse through `cbor::from_secret_reader`,
/// whose scratch buffer holds a copy of every record's decrypted
/// plaintext in the input (#561). Pinning the COMPOSITION on the
/// HAPPY path, complementing the early-return test above: `scratch.rs`'s
/// own tests prove the wipe fires, this one proves this path uses it.
#[test]
fn decode_plaintext_wipes_the_parser_scratch_buffer() {
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

    let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
    let plaintext = random_block_plaintext(&mut rng, 2);
    let bytes = encode_plaintext(&plaintext).expect("encode");

    let before = crate::cbor::wipe_calls();
    let decoded = decode_plaintext(bytes.expose()).expect("decode");
    let after = crate::cbor::wipe_calls();

    assert_eq!(decoded.block_uuid, plaintext.block_uuid);
    // Five wipes on the happy path — NOT the 2 a first guess (one
    // scratch wipe + one `SecretValueTree::drop`) would predict; this
    // was measured by running the test, not assumed, and the extra 3
    // are a real architectural difference from `record::decode`, worth
    // recording rather than normalising away:
    //
    // 1. `from_secret_reader`'s own `CborScratch::drop`, fires
    //    unconditionally at the end of that call.
    // 2. `SecretValueTree::drop` at the end of `decode_plaintext`.
    // 3-5. ONE PER BLOCK-LEVEL UNKNOWN VALUE. `random_block_plaintext`
    //    unconditionally inserts exactly 3 block-level unknown entries
    //    ("ab", "日", "r"-repeat-24) regardless of `n`. Unlike
    //    `record.rs`, which folds an unknown field straight into
    //    `UnknownValue(v.clone())` (record/decode.rs:222, :347 — a
    //    clone of the already-parsed `Value`, no re-parse), `block.rs`'s
    //    `value_to_unknown` (used by `parse_plaintext_map` for every
    //    block-level unknown key) re-ENCODES the subtree back to bytes
    //    and calls `UnknownValue::from_canonical_cbor` on it — which,
    //    after this task, is itself routed through
    //    `from_secret_reader`. So each block-level unknown value gets
    //    its own independent scratch-buffer wipe, on top of the two
    //    above. `record::decode_value` (called per-record via
    //    `take_records`) does not re-parse — it decodes an
    //    already-parsed subtree — and `encode_plaintext`'s
    //    re-encode-and-compare check re-encodes rather than
    //    re-parsing, so records contribute no further wipes here.
    //
    // The expectation is DERIVED from the fixture, not hardcoded as
    // `5` (#575 review). The exactness is load-bearing — a `> before`
    // form is satisfied by the unconditional scratch wipe alone, which
    // is the vacuity this branch's own review caught twice — but the
    // number itself was hostage to `random_block_plaintext` inserting
    // exactly 3 unknowns. Adding a fourth for a reason having nothing
    // to do with wiping would have redded a security test with
    // "expected exactly 5 wipes". Deriving keeps both properties.
    let expected = 2 + plaintext.unknown.len();
    assert_eq!(
        plaintext.unknown.len(),
        3,
        "fixture guard: random_block_plaintext is expected to insert 3 \
         block-level unknowns; if that changed deliberately, `expected` \
         below tracks it automatically and this guard is what tells you"
    );
    assert_eq!(
        after - before,
        expected,
        "expected exactly {expected} wipes on the decode_plaintext path \
         (1 top-level scratch wipe + 1 SecretValueTree::drop + 1 per \
         block-level unknown value, of which this fixture has {})",
        plaintext.unknown.len()
    );
}
