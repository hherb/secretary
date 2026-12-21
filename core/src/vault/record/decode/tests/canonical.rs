//! Decoder tests: strict canonical-input rejection and the decode-path wipe
//! checks.

use crate::vault::record::test_support::*;
use crate::vault::record::*;
use crate::vault::test_support::cbor_map_bytes_unsorted;

// ---- Strict canonical-input rejection --------------------------------

#[test]
fn reject_float_in_known_field() {
    // Replace `created_at_ms`'s u64 with a float. The float walker at
    // the top of decode() catches it before parse_record_map runs.
    let r = dummy_record();
    let mut entries = record_entries_canonical(&r);
    for (k, v) in entries.iter_mut() {
        if let Value::Text(s) = k {
            if s == KEY_CREATED_AT_MS {
                *v = Value::Float(1.0);
            }
        }
    }
    let bytes = encode_entries_canonical(&entries);
    let err = decode(&bytes).expect_err("float in known field must be rejected");
    assert!(
        matches!(err, RecordError::FloatRejected { field: "<root>" }),
        "expected FloatRejected {{ field: \"<root>\" }}, got {err:?}"
    );
}

#[test]
fn reject_float_inside_unknown_value() {
    // Unknown key whose value is a map that contains a float deeper
    // in the tree. The float walker recurses into unknown subtrees.
    let inner = vec![(
        Value::Text("nested".into()),
        Value::Array(vec![Value::Float(2.5)]),
    )];
    let r = dummy_record();
    let mut entries = record_entries_canonical(&r);
    entries.push((Value::Text("future_struct".into()), Value::Map(inner)));
    let bytes = encode_entries_canonical(&entries);
    let err = decode(&bytes).expect_err("float inside unknown must be rejected");
    assert!(
        matches!(err, RecordError::FloatRejected { field: "<root>" }),
        "expected FloatRejected {{ field: \"<root>\" }} (decode walker uses a single coarse hint), got {err:?}"
    );
}

#[test]
fn reject_cbor_tag_anywhere() {
    // A tagged value (tag 0 = RFC 3339 datetime) appears as the value
    // of an unknown key. The tag walker catches it.
    let tagged = Value::Tag(0, Box::new(Value::Text("2024-04-25T00:00:00Z".into())));
    let r = dummy_record();
    let mut entries = record_entries_canonical(&r);
    entries.push((Value::Text("future_when".into()), tagged));
    let bytes = encode_entries_canonical(&entries);
    let err = decode(&bytes).expect_err("CBOR tag must be rejected");
    assert!(
        matches!(err, RecordError::TagRejected),
        "expected TagRejected, got {err:?}"
    );
}

#[test]
fn reject_indefinite_length_map() {
    // Hand-craft an indefinite-length CBOR map containing one entry
    // (`record_uuid` → 16 zero bytes). Initial byte 0xBF starts the
    // indefinite map; 0xFF closes it. The whole thing is shaped like
    // a (very incomplete) record map; ciborium's Value reader accepts
    // the indefinite form, parse_record_map will fail with
    // MissingField, BUT the decode pipeline's first failure is the
    // re-encode-and-compare step *only if* parse_record_map succeeds.
    // To exercise NonCanonicalEncoding specifically, build a map
    // whose KNOWN-field set is complete, just wrapped in an
    // indefinite-length frame.
    let mut buf: Vec<u8> = Vec::new();
    buf.push(0xbf); // indefinite-length map start
                    // Build the entries by hand: take a canonical record's map bytes,
                    // strip the leading map-header byte, and append before our 0xFF.
    let r = dummy_record();
    let canonical = encode(&r).expect("baseline encode");
    let canonical = canonical.expose();
    // The first byte of the canonical map is 0xa0 + n (n entries
    // since dummy_record encodes 5 keys: record_uuid, record_type,
    // fields, created_at_ms, last_mod_ms). Sanity-check then strip.
    assert_eq!(
        canonical[0], 0xa5,
        "dummy_record encodes to a 5-entry definite-length map"
    );
    buf.extend_from_slice(&canonical[1..]);
    buf.push(0xff); // break -> closes the indefinite map

    let err = decode(&buf).expect_err("indefinite-length map must be rejected");
    assert!(
        matches!(err, RecordError::NonCanonicalEncoding),
        "expected NonCanonicalEncoding, got {err:?}"
    );
}

#[test]
fn reject_indefinite_length_array() {
    // Build a record whose `tags` is an indefinite-length array. The
    // canonical-input gate rejects on re-encode mismatch.
    let mut r = dummy_record();
    r.tags = vec!["work".into()];
    let canonical = encode(&r).expect("baseline encode");
    let canonical = canonical.expose();

    // ciborium parses the canonical bytes back to a Value tree, then
    // we substitute the tags array with a hand-crafted indefinite
    // array and emit by hand.
    // Strategy: take the canonical bytes, locate the `tags` key
    // sequence, and rewrite the array prefix from definite (0x81 for
    // 1-element array) to indefinite (0x9f ... 0xff).
    // The `tags` value is encoded as: 0x81 0x64 'w' 'o' 'r' 'k'.
    // Replace with: 0x9f 0x64 'w' 'o' 'r' 'k' 0xff. The new bytes
    // are 1 byte longer, so the surrounding map header byte (0xa? +
    // n) is unchanged (entry count same), but we must emit a fresh
    // wrapper.
    //
    // Easier: build the whole thing from scratch by emitting each
    // entry by hand. Use ciborium for everything except the tags
    // value, which we splice in raw.
    //
    // Take the canonical map and extract its (k, v) entries via
    // ciborium, then re-emit the map header followed by the entries,
    // substituting the tags entry's value with raw indefinite-array
    // bytes.
    let value: Value = ciborium::de::from_reader(canonical).expect("parse canonical record");
    let entries = match value {
        Value::Map(e) => e,
        _ => panic!("not a map"),
    };
    let n = entries.len();
    assert!(n < 24, "test assumes single-byte map header");
    let mut buf: Vec<u8> = Vec::new();
    buf.push(0xa0 + (n as u8)); // definite-length map header
    for (k, v) in &entries {
        buf.extend_from_slice(&cbor_value_bytes(k));
        if let Value::Text(s) = k {
            if s == "tags" {
                // Indefinite-length array containing one tstr "work"
                buf.push(0x9f); // indefinite array start
                buf.push(0x64); // tstr length 4
                buf.extend_from_slice(b"work");
                buf.push(0xff); // break
                continue;
            }
        }
        buf.extend_from_slice(&cbor_value_bytes(v));
    }

    let err = decode(&buf).expect_err("indefinite-length array must be rejected");
    assert!(
        matches!(err, RecordError::NonCanonicalEncoding),
        "expected NonCanonicalEncoding, got {err:?}"
    );
}

#[test]
fn reject_non_canonical_key_order() {
    // Emit a record map with the spec's listing order (NOT canonical
    // length-then-bytewise order) and verify the canonical-input
    // gate catches it.
    //
    // Listing order from §6.3:
    //   record_uuid, record_type, fields, created_at_ms, last_mod_ms
    //
    // Canonical order (length-then-bytewise):
    //   fields (6), record_type (11), record_uuid (11),
    //   created_at_ms (13), last_mod_ms (11)
    // Length-sorted: fields, last_mod_ms, record_type, record_uuid,
    // created_at_ms. So the listing order differs.
    let r = dummy_record();
    let entries: Vec<(Value, Value)> = vec![
        (
            Value::Text(KEY_RECORD_UUID.into()),
            Value::Bytes(r.record_uuid.to_vec()),
        ),
        (
            Value::Text(KEY_RECORD_TYPE.into()),
            Value::Text(r.record_type.clone()),
        ),
        (Value::Text(KEY_FIELDS.into()), Value::Map(Vec::new())),
        (
            Value::Text(KEY_CREATED_AT_MS.into()),
            Value::Integer(r.created_at_ms.into()),
        ),
        (
            Value::Text(KEY_LAST_MOD_MS.into()),
            Value::Integer(r.last_mod_ms.into()),
        ),
    ];
    let bytes = cbor_map_bytes_unsorted(&entries);

    let err = decode(&bytes).expect_err("non-canonical key order must be rejected");
    assert!(
        matches!(err, RecordError::NonCanonicalEncoding),
        "expected NonCanonicalEncoding, got {err:?}"
    );
}

#[test]
fn reject_non_shortest_length_prefix() {
    // Take a canonical record whose `record_type` is "login" (5
    // bytes, encoded as `0x65` + the 5 ASCII bytes — a single
    // initial byte with the length packed inline). Replace that
    // prefix with the non-shortest 1-byte form: `0x78 0x05` + same
    // payload.
    let r = dummy_record();
    let canonical = encode(&r).expect("baseline encode");
    let canonical = canonical.expose();

    // Locate the byte sequence: 0x65 'l' 'o' 'g' 'i' 'n'
    let needle: [u8; 6] = [0x65, b'l', b'o', b'g', b'i', b'n'];
    let pos = canonical
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("login tstr present in canonical encoding");

    // Build new bytes with the non-shortest length prefix.
    let mut mutated: Vec<u8> = Vec::with_capacity(canonical.len() + 1);
    mutated.extend_from_slice(&canonical[..pos]);
    mutated.push(0x78); // tstr, 1-byte length follows
    mutated.push(0x05); // length = 5 (non-shortest: should be inline)
    mutated.extend_from_slice(b"login");
    mutated.extend_from_slice(&canonical[pos + needle.len()..]);

    let err = decode(&mutated).expect_err("non-shortest length must be rejected");
    assert!(
        matches!(err, RecordError::NonCanonicalEncoding),
        "expected NonCanonicalEncoding, got {err:?}"
    );
}

#[test]
fn reject_duplicate_keys() {
    // Two entries with the same text key. ciborium accepts this on
    // encode; parse_record_map's seen_keys check catches it before
    // the canonical-input gate runs.
    let r = dummy_record();
    let mut entries = record_entries_canonical(&r);
    // Append a second copy of "record_type". (We don't need to keep
    // canonical sort because the duplicate-key check fires inside
    // parse_record_map, before the re-encode-and-compare step.)
    entries.push((
        Value::Text(KEY_RECORD_TYPE.into()),
        Value::Text("imposter".into()),
    ));
    let bytes = cbor_map_bytes_unsorted(&entries);

    // `record_entries_canonical` returns the 5 mandatory dummy-record
    // entries already canonically sorted by key: fields (len 6),
    // last_mod_ms / record_type / record_uuid (len 11, lexicographic:
    // 'l' < 'r', then "record_type" < "record_uuid" at the 't'/'u'
    // byte), created_at_ms (len 13). That's indices 0..4; the
    // appended duplicate "record_type" copy above lands at index 5,
    // which is where the second (matching) key is observed and the
    // error fires — not index 1, which is where the FIRST, legitimate
    // "record_type" entry sits in the sorted prefix.
    let err = decode(&bytes).expect_err("duplicate key must be rejected");
    assert!(
        matches!(
            err,
            RecordError::DuplicateKey { field: "<record>", index } if index == 5
        ),
        "expected DuplicateKey {{ field: \"<record>\", index: 5 }}, got {err:?}"
    );
    // The decrypted key name must not survive into the message.
    assert!(
        !format!("{err}").contains(KEY_RECORD_TYPE),
        "the map key leaked into the message: {err}"
    );
}

/// Composition check, added alongside #548's read-side fix in
/// `unlock::bundle`: `SecretValueTree`'s Drop mechanism is pinned by
/// `cbor::secret_tree::tests`, and `decode` is pinned to CONSTRUCT one by
/// type, but nothing previously proved a PRODUCTION decode path actually
/// invokes the wipe at runtime. Reuses the exact fixture above —
/// `decode`'s `RecordError::DuplicateKey` early return fires AFTER
/// `SecretValueTree::new(parsed)` inside `decode` (see that function),
/// so this drives the same early-`?` path `reject_duplicate_keys` pins
/// the error variant for, and additionally asserts the parsed tree was
/// wiped.
///
/// **Updated to `before + 2` by Task 2 (#561), and re-tightened to an
/// exact count in review.** `decode` now parses through
/// `crate::cbor::from_secret_reader` instead of plain
/// `ciborium::de::from_reader`; that call's own `CborScratch` wipes
/// unconditionally when it drops at the end of `from_secret_reader`,
/// before `parse_record_map` even runs — so a first pass at this
/// update left the assertion as `> before`, which the added scratch
/// wipe alone satisfies regardless of whether the early-return path
/// wipes anything. Proven by mutation: wrapping
/// `SecretValueTree::new(parsed)` in `ManuallyDrop` inside `decode`
/// (killing that `Drop`) left the `> before` form of this test
/// PASSING — only the happy-path exact-count test below failed.
/// `before + 2` is exact: 1 scratch wipe (`from_secret_reader`,
/// unconditional) + 1 `SecretValueTree::drop` on the early return this
/// test exists to pin — the second of the two is what the mutation
/// above proved this assertion was no longer covering.
#[test]
fn decode_wipes_its_parsed_tree_on_an_early_return() {
    let r = dummy_record();
    let mut entries = record_entries_canonical(&r);
    entries.push((
        Value::Text(KEY_RECORD_TYPE.into()),
        Value::Text("imposter".into()),
    ));
    let bytes = cbor_map_bytes_unsorted(&entries);

    let before = crate::cbor::wipe_calls();
    let err = decode(&bytes).expect_err("duplicate key must be rejected");
    assert!(
        matches!(err, RecordError::DuplicateKey { .. }),
        "expected DuplicateKey, got {err:?}"
    );
    assert_eq!(
        crate::cbor::wipe_calls(),
        before + 2,
        "expected exactly 2 wipes (from_secret_reader's scratch wipe, \
         plus SecretValueTree::drop on the early return out of \
         parse_record_map) — decode's wrap is gone, or no longer \
         covers this path (#561)"
    );
}

/// `decode` must parse through `cbor::from_secret_reader`, whose scratch
/// buffer holds a copy of every decrypted field value in the input
/// (#561). Pinning the COMPOSITION, not just the mechanism: `scratch.rs`'s
/// own tests prove the wipe fires, this one proves this path uses it.
#[test]
fn decode_wipes_the_parser_scratch_buffer() {
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

    let mut rng = ChaCha20Rng::from_seed([41u8; 32]);
    let record = random_record(&mut rng, true, TombstoneState::Live);
    let bytes = encode(&record).expect("encode");

    let before = crate::cbor::wipe_calls();
    let decoded = decode(bytes.expose()).expect("decode");
    let after = crate::cbor::wipe_calls();

    assert_eq!(decoded.record_uuid, record.record_uuid);
    // Two wipes on the happy path: one scratch wipe from
    // `from_secret_reader`'s own `CborScratch::drop` (fires
    // unconditionally at the end of that call, success or not), and one
    // tree wipe from `SecretValueTree::drop` at the end of `decode`.
    // `decode` does not re-parse its input anywhere on the success
    // path — the canonical-form check re-ENCODES `parsed` and compares
    // bytes, it does not decode a second time — so there is no third
    // wipe to account for here.
    assert_eq!(
        after - before,
        2,
        "expected exactly 2 wipes on the decode path"
    );
}
