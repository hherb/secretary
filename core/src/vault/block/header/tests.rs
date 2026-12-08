//! Header and plaintext round-trip smoke test.

use crate::vault::block::*;
use crate::vault::record::{Record, RecordField, RecordFieldValue};
use crate::version::{FORMAT_VERSION, MAGIC, SUITE_ID};

/// Smoke test: build a minimal [`BlockHeader`] and a minimal
/// [`BlockPlaintext`] (one record), encode and decode each, assert
/// equality, and manually cross-check `header.block_uuid ==
/// plaintext.block_uuid` (the §6.4 step 9 invariant that is the
/// caller's responsibility, not the encoder/decoder's).
///
/// Comprehensive tests for negative paths (bad magic, truncation,
/// unsorted vector clock, non-canonical CBOR, forward-compat unknown
/// preservation, etc.) ship in the build-sequence step that adds the
/// full test corpus.
#[test]
fn smoke_block_header_and_plaintext_roundtrip() {
    let block_uuid: [u8; BLOCK_UUID_LEN] = [0x42; BLOCK_UUID_LEN];

    // ---- Header --------------------------------------------------
    let header = BlockHeader {
        magic: MAGIC,
        format_version: FORMAT_VERSION,
        suite_id: SUITE_ID,
        file_kind: FILE_KIND_BLOCK,
        vault_uuid: [0x11; 16],
        block_uuid,
        created_at_ms: 1_714_060_800_000,
        last_mod_ms: 1_714_060_800_500,
        vector_clock: vec![
            VectorClockEntry {
                device_uuid: [0xaa; 16],
                counter: 7,
            },
            VectorClockEntry {
                device_uuid: [0x33; 16],
                counter: 1,
            },
        ],
    };
    let header_bytes = encode_header(&header).expect("encode_header");
    let (decoded_header, rest) = decode_header(&header_bytes).expect("decode_header");
    assert!(rest.is_empty(), "decode_header must consume all bytes");

    // The encoder sorts vector_clock, so the decoded form has the
    // sorted order. Build the expected post-sort header for the
    // equality check.
    let mut expected_header = header.clone();
    expected_header.vector_clock.sort_by_key(|a| a.device_uuid);
    assert_eq!(decoded_header, expected_header);

    // ---- Plaintext ----------------------------------------------
    let mut fields = BTreeMap::new();
    fields.insert(
        "username".to_string(),
        RecordField {
            value: RecordFieldValue::Text("alice".into()),
            last_mod: 1_714_060_800_000,
            device_uuid: [0xaa; RECORD_UUID_LEN],
            unknown: BTreeMap::new(),
        },
    );
    let one_record = Record {
        record_uuid: [0xcd; RECORD_UUID_LEN],
        record_type: "login".to_string(),
        fields,
        tags: Vec::new(),
        created_at_ms: 1_714_060_800_000,
        last_mod_ms: 1_714_060_800_001,
        tombstone: false,
        tombstoned_at_ms: 0,
        unknown: BTreeMap::new(),
    };

    let plaintext = BlockPlaintext {
        block_version: 1,
        block_uuid,
        block_name: "personal".to_string(),
        schema_version: 1,
        records: vec![one_record],
        unknown: BTreeMap::new(),
    };
    let plaintext_bytes = encode_plaintext(&plaintext).expect("encode_plaintext");
    let decoded_plaintext = decode_plaintext(plaintext_bytes.expose()).expect("decode_plaintext");
    assert_eq!(decoded_plaintext, plaintext);

    // ---- Cross-check --------------------------------------------
    // §6.4 step 9: the caller must verify these match. Encoder and
    // decoder do not do it on their own (the check straddles the
    // header/AEAD boundary). Mirror the caller's responsibility here.
    assert_eq!(decoded_header.block_uuid, decoded_plaintext.block_uuid);
}
