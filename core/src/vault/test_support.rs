//! `#[cfg(test)]` helpers shared by more than one `vault::*` test module
//! (#483). A helper only one module uses stays in that module's own
//! `test_support`.

use ciborium::Value;

/// Encode a list of `(key, value)` entries as a definite-length CBOR
/// map *without* canonical sorting. Length prefix uses ciborium's
/// shortest-form rules (so the only non-canonical aspect is key
/// order). For maps with up to 23 entries this produces `0xa0 + n`
/// followed by entries in the order given.
pub(crate) fn cbor_map_bytes_unsorted(entries: &[(Value, Value)]) -> Vec<u8> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries.to_vec()), &mut buf)
        .expect("ciborium encode of unsorted map");
    buf
}
