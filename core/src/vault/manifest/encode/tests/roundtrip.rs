//! `encode_manifest`'s determinism and canonical output order, including
//! the §4.2 array sort disciplines applied on output.

use super::*;

// ---- Round-trip ------------------------------------------------------
//
// Primary subject: `encode_manifest`'s determinism and canonical output
// order. Also covers `decode::decode_manifest`, which supplies the return
// leg of each round trip.

#[test]
fn roundtrip_minimal_manifest() {
    let m = minimal_manifest();
    let bytes = encode_manifest(&m).expect("encode minimal");
    let parsed = decode_manifest(bytes.expose()).expect("decode minimal");
    assert_eq!(parsed, m);
    let bytes_again = encode_manifest(&parsed).expect("re-encode minimal");
    assert_eq!(bytes, bytes_again, "encode is deterministic");
}

#[test]
fn roundtrip_populated_manifest() {
    let m = populated_manifest();
    let bytes = encode_manifest(&m).expect("encode populated");
    let parsed = decode_manifest(bytes.expose()).expect("decode populated");
    // We can't compare `parsed == m` directly because the input
    // vector_clock and recipients arrays were built in non-canonical
    // order. After encode-then-decode they come back sorted. So we
    // sort `m`'s arrays the same way before comparing.
    let mut m_sorted = m.clone();
    m_sorted.vector_clock.sort_by_key(|a| a.device_uuid);
    m_sorted.blocks.sort_by_key(|a| a.block_uuid);
    for blk in &mut m_sorted.blocks {
        blk.recipients.sort();
        blk.vector_clock_summary.sort_by_key(|a| a.device_uuid);
    }
    m_sorted.trash.sort_by_key(|a| a.block_uuid);
    assert_eq!(parsed, m_sorted);

    let bytes_again = encode_manifest(&parsed).expect("re-encode populated");
    assert_eq!(bytes, bytes_again, "round-trip is bit-identical");
}

// ---- Encoding sorts arrays on output ---------------------------------

#[test]
fn encoding_sorts_arrays_on_output() {
    let m = populated_manifest();
    let bytes = encode_manifest(&m).expect("encode");
    let map = parse_to_value_map(bytes.expose());

    // vector_clock sorted ascending by device_uuid.
    let vc = find_array(&map, KEY_VECTOR_CLOCK);
    let device_ids: Vec<Vec<u8>> = vc
        .iter()
        .map(|e| entry_bytes_field(e, KEY_DEVICE_UUID))
        .collect();
    assert_eq!(
        device_ids,
        vec![vec![0x55; UUID_LEN], vec![0xaa; UUID_LEN]],
        "vector_clock sorted by device_uuid lex"
    );

    // blocks sorted ascending by block_uuid.
    let blocks = find_array(&map, KEY_BLOCKS);
    let block_ids: Vec<Vec<u8>> = blocks
        .iter()
        .map(|b| entry_bytes_field(b, KEY_BLOCK_UUID))
        .collect();
    assert_eq!(
        block_ids,
        vec![vec![0xa2; UUID_LEN], vec![0xb1; UUID_LEN]],
        "blocks sorted by block_uuid lex"
    );

    // Inner vector_clock_summary on each block is also sorted.
    for blk in blocks {
        let inner_vc = match blk {
            Value::Map(entries) => entries
                .iter()
                .find_map(|(k, v)| match k {
                    Value::Text(s) if s == KEY_VECTOR_CLOCK_SUMMARY => match v {
                        Value::Array(a) => Some(a.as_slice()),
                        _ => None,
                    },
                    _ => None,
                })
                .expect("vector_clock_summary present"),
            _ => panic!("block entry not a map"),
        };
        let ids: Vec<Vec<u8>> = inner_vc
            .iter()
            .map(|e| entry_bytes_field(e, KEY_DEVICE_UUID))
            .collect();
        let mut sorted = ids.clone();
        sorted.sort();
        assert_eq!(ids, sorted, "vector_clock_summary sorted on output");
    }

    // trash array — only one entry, but check the key is present.
    let trash = find_array(&map, KEY_TRASH);
    assert_eq!(trash.len(), 1, "trash has one entry");
}
