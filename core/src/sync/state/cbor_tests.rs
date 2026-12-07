//! CBOR codec tests for `SyncState` (moved verbatim from `state.rs`, #626).

use super::*;

fn entry(b: u8, counter: u64) -> VectorClockEntry {
    VectorClockEntry {
        device_uuid: [b; 16],
        counter,
    }
}

#[test]
fn empty_state_round_trip() {
    let original = SyncState::empty([0xABu8; 16]);
    let bytes = original.to_canonical_cbor().unwrap();
    let decoded = SyncState::from_canonical_cbor(&bytes).unwrap();
    assert_eq!(decoded, original);
}

#[test]
fn three_entry_state_round_trip() {
    let original = SyncState::new(
        [0x42u8; 16],
        vec![entry(1, 5), entry(2, 17), entry(0xAA, 1)],
    )
    .unwrap();
    let bytes = original.to_canonical_cbor().unwrap();
    let decoded = SyncState::from_canonical_cbor(&bytes).unwrap();
    assert_eq!(decoded, original);
}

#[test]
fn malformed_cbor_rejects_with_typed_error() {
    let bytes = b"not actually cbor at all";
    let err = SyncState::from_canonical_cbor(bytes).unwrap_err();
    assert!(matches!(err, SyncError::StateDecodeFailed { .. }));
}

#[test]
fn decoder_rejects_unsorted_clock_entries() {
    // Hand-craft a CBOR payload with entries in DESCENDING order.
    // The encoder always emits canonical sorted order, so we have
    // to bypass it. Construct via ciborium directly.
    use ciborium::value::Value;
    let bad_entries = vec![
        Value::Map(vec![
            (
                Value::Text(VECTOR_CLOCK_ENTRY_KEY_DEVICE_UUID.into()),
                Value::Bytes(vec![0x02u8; 16]),
            ),
            (
                Value::Text(VECTOR_CLOCK_ENTRY_KEY_COUNTER.into()),
                Value::Integer(1i64.into()),
            ),
        ]),
        Value::Map(vec![
            (
                Value::Text(VECTOR_CLOCK_ENTRY_KEY_DEVICE_UUID.into()),
                Value::Bytes(vec![0x01u8; 16]),
            ),
            (
                Value::Text(VECTOR_CLOCK_ENTRY_KEY_COUNTER.into()),
                Value::Integer(1i64.into()),
            ),
        ]),
    ];
    let root = Value::Map(vec![
        (
            Value::Text(SYNC_STATE_KEY_VAULT_UUID.into()),
            Value::Bytes(vec![0u8; 16]),
        ),
        (
            Value::Text(SYNC_STATE_KEY_HIGHEST_VECTOR_CLOCK_SEEN.into()),
            Value::Array(bad_entries),
        ),
    ]);
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&root, &mut bytes).unwrap();

    let err = SyncState::from_canonical_cbor(&bytes).unwrap_err();
    assert!(matches!(err, SyncError::InvalidArgument { .. }));
    assert!(format!("{err}").contains("not sorted ascending"));
}

#[test]
fn decoder_rejects_duplicate_device_uuid() {
    use ciborium::value::Value;
    let dup_entries = vec![
        Value::Map(vec![
            (
                Value::Text(VECTOR_CLOCK_ENTRY_KEY_DEVICE_UUID.into()),
                Value::Bytes(vec![0xCC; 16]),
            ),
            (
                Value::Text(VECTOR_CLOCK_ENTRY_KEY_COUNTER.into()),
                Value::Integer(1i64.into()),
            ),
        ]),
        Value::Map(vec![
            (
                Value::Text(VECTOR_CLOCK_ENTRY_KEY_DEVICE_UUID.into()),
                Value::Bytes(vec![0xCC; 16]),
            ),
            (
                Value::Text(VECTOR_CLOCK_ENTRY_KEY_COUNTER.into()),
                Value::Integer(2i64.into()),
            ),
        ]),
    ];
    let root = Value::Map(vec![
        (
            Value::Text(SYNC_STATE_KEY_VAULT_UUID.into()),
            Value::Bytes(vec![0u8; 16]),
        ),
        (
            Value::Text(SYNC_STATE_KEY_HIGHEST_VECTOR_CLOCK_SEEN.into()),
            Value::Array(dup_entries),
        ),
    ]);
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&root, &mut bytes).unwrap();

    let err = SyncState::from_canonical_cbor(&bytes).unwrap_err();
    assert!(matches!(err, SyncError::InvalidArgument { .. }));
    assert!(format!("{err}").contains("duplicate device_uuid"));
}

#[test]
fn decoder_rejects_missing_vault_uuid() {
    use ciborium::value::Value;
    let root = Value::Map(vec![(
        Value::Text(SYNC_STATE_KEY_HIGHEST_VECTOR_CLOCK_SEEN.into()),
        Value::Array(vec![]),
    )]);
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&root, &mut bytes).unwrap();

    let err = SyncState::from_canonical_cbor(&bytes).unwrap_err();
    assert!(matches!(err, SyncError::StateDecodeFailed { .. }));
    assert!(format!("{err}").contains("missing vault_uuid"));
}

/// The ciborium message must not be interpolated into the detail string.
/// Everything else in this enum is a fixed literal; this was the one
/// producer carrying third-party text (#474).
///
/// Input choice: a lone CBOR "break" code (0xFF) with no preceding
/// indefinite-length item. `&[0xA2]` (a truncated 2-entry map header,
/// suggested as the first candidate) classifies as `ciborium::de::Error::Io`
/// (`UnexpectedEof`), whose Debug text contains none of the tokens this
/// test checks for — that input was tried first and confirmed vacuous
/// (see task-7 report). `0xFF` instead provokes `Error::Semantic(None,
/// "invalid type: break, expected non-break")`, so the assertion actually
/// exercises the passthrough this fix removes.
#[test]
fn state_decode_does_not_interpolate_raw_ciborium_text() {
    let lone_break: &[u8] = &[0xFF];

    let err = SyncState::from_canonical_cbor(lone_break)
        .expect_err("a lone CBOR break code must be rejected");

    let rendered = format!("{err}");
    assert!(
        rendered.contains("CBOR"),
        "the message should still say what failed: {rendered}"
    );
    // ciborium's Display is its Debug form, so a passthrough renders the
    // upstream variant name. Its absence is what proves the fix.
    assert!(
        !rendered.contains("Semantic")
            && !rendered.contains("Syntax(")
            && !rendered.contains("RecursionLimitExceeded"),
        "raw ciborium Debug text survived into the detail: {rendered}"
    );
}

#[test]
fn decoder_ignores_unknown_keys_for_forward_compat() {
    use ciborium::value::Value;
    let root = Value::Map(vec![
        (
            Value::Text(SYNC_STATE_KEY_VAULT_UUID.into()),
            Value::Bytes(vec![0x11u8; 16]),
        ),
        (
            Value::Text(SYNC_STATE_KEY_HIGHEST_VECTOR_CLOCK_SEEN.into()),
            Value::Array(vec![]),
        ),
        (
            Value::Text("future_c1_1_field".into()),
            Value::Integer(42i64.into()),
        ),
    ]);
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&root, &mut bytes).unwrap();

    let decoded = SyncState::from_canonical_cbor(&bytes).unwrap();
    assert_eq!(decoded.vault_uuid, [0x11u8; 16]);
    assert!(decoded.highest_vector_clock_seen.is_empty());
}
