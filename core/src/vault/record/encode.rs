//! Canonical CBOR encoding of a record (§6.3).

use crate::crypto::secret::SecretBytes;
use crate::vault::canonical::{to_canonical_vec, CanonicalMap, CanonicalValue};

use super::{
    Record, RecordError, RecordField, RecordFieldValue, KEY_CREATED_AT_MS, KEY_DEVICE_UUID,
    KEY_FIELDS, KEY_LAST_MOD, KEY_LAST_MOD_MS, KEY_RECORD_TYPE, KEY_RECORD_UUID, KEY_TAGS,
    KEY_TOMBSTONE, KEY_TOMBSTONED_AT_MS, KEY_VALUE,
};

/// Canonical CBOR encoding of a record (§6.3 + canonical-CBOR rules from
/// §6.2). Output is deterministic: `encode(r)` produces the same bytes on
/// every call, and any conformant RFC 8949 §4.2.1 encoder produces the
/// same bytes.
///
/// Empty `tags` and `tombstone == false` are omitted from the CBOR map
/// per §6.3's "absent on the wire" rules. Forward-compat unknown keys
/// (§6.3.2) are spliced in alongside known keys; the canonical-key sort
/// imposes the deterministic ordering.
///
/// Cannot fail on the borrow side — `record_to_canonical` has no fallible
/// step — so the only error source left is the crate-internal canonical
/// encoder's own CBOR-encode / capacity-bound checks, lifted to
/// [`RecordError::CborEncode`] / [`RecordError::CanonicalSizeBoundExceeded`]
/// by the `From<CanonicalError>` impl in `error.rs`.
///
/// Returns [`SecretBytes`], not `Vec<u8>`: the output is the decrypted
/// canonical form of a record — every field value it holds. Returning the
/// wrapper rather than leaving a caller to apply one means the wrap
/// cannot be deleted without a compile error — a stronger guarantee than a
/// caller-side `SecretBytes::new(..)` call, which is deletable with the
/// whole suite still green (verified by execution, #558/#565). That
/// contrast describes `block.rs`'s `encrypt_block` and
/// `manifest/file/sign.rs`'s `sign_manifest` (in `manifest.rs` until #564
/// split it), which used to apply exactly that caller-side wrap, and
/// `unlock::create_vault_unchecked`, which did so until #571; this
/// function never had one to begin with — `re_encoded`'s comparison
/// (in `decode.rs`) was the only call site, and it never wrapped the result either.
/// The property this signature buys is the same regardless of which
/// pre-state a given call site came from: nothing calling `encode` can
/// forget to wrap its output, because there is no unwrapped form to forget.
pub fn encode(record: &Record) -> Result<SecretBytes, RecordError> {
    Ok(SecretBytes::new(to_canonical_vec(&record_to_canonical(
        record,
    ))?))
}

/// Build the borrowed canonical map for a record (§6.3).
///
/// Every value BORROWS: a [`RecordFieldValue::Text`] serialises straight out
/// of its [`SecretString`](crate::crypto::secret::SecretString), where the previous path did
/// `s.expose().to_owned()` and then deep-cloned that copy two more times on
/// the way to the wire, once per `canonical_sort_entries` call
/// (inner field-map sort, then outer record-map sort) (#547).
///
/// Key push order is irrelevant here — [`CanonicalMap`]'s `Serialize` imposes
/// the RFC 8949 §4.2.1 order, recursively, at serialise time.
pub(crate) fn record_to_canonical(record: &Record) -> CanonicalMap<'_> {
    // 5 always-pushed keys + up to 3 conditional ones (`tags`, `tombstone`,
    // `tombstoned_at_ms`) + one slot per forward-compat unknown. `push`
    // handles any mismatch correctly either way — this is a size hint, not
    // an invariant.
    let mut map = CanonicalMap::with_capacity(8 + record.unknown.len());

    map.push(KEY_RECORD_UUID, CanonicalValue::Bytes(&record.record_uuid));
    map.push(KEY_RECORD_TYPE, CanonicalValue::Text(&record.record_type));

    let mut fields = CanonicalMap::with_capacity(record.fields.len());
    for (name, f) in &record.fields {
        fields.push(name, CanonicalValue::Map(field_to_canonical(f)));
    }
    map.push(KEY_FIELDS, CanonicalValue::Map(fields));

    // §6.3: empty `tags` is absent on the wire.
    if !record.tags.is_empty() {
        map.push(
            KEY_TAGS,
            CanonicalValue::Array(
                record
                    .tags
                    .iter()
                    .map(|t| CanonicalValue::Text(t))
                    .collect(),
            ),
        );
    }
    map.push(
        KEY_CREATED_AT_MS,
        CanonicalValue::Uint(record.created_at_ms),
    );
    map.push(KEY_LAST_MOD_MS, CanonicalValue::Uint(record.last_mod_ms));
    // §6.3: `tombstone == false` is absent on the wire.
    if record.tombstone {
        map.push(KEY_TOMBSTONE, CanonicalValue::Bool(true));
    }
    // §11.3: the never-tombstoned default (0) is absent on the wire.
    if record.tombstoned_at_ms != 0 {
        map.push(
            KEY_TOMBSTONED_AT_MS,
            CanonicalValue::Uint(record.tombstoned_at_ms),
        );
    }

    // Forward-compat (§6.3.2): splice unknowns alongside known keys. Emitted
    // verbatim as a BORROW — the previous path cloned the subtree, which for
    // a v1 client holding a v2 record could be secret content this version
    // cannot recognise.
    for (k, v) in &record.unknown {
        map.push(k, CanonicalValue::Borrowed(v.as_value()));
    }

    map
}

/// Build the borrowed canonical map for one field (§6.3.2).
fn field_to_canonical(field: &RecordField) -> CanonicalMap<'_> {
    let mut map = CanonicalMap::with_capacity(3 + field.unknown.len());
    let value = match &field.value {
        // The whole point of #547: a borrow where there was a copy.
        RecordFieldValue::Text(s) => CanonicalValue::Text(s.expose()),
        RecordFieldValue::Bytes(b) => CanonicalValue::Bytes(b.expose()),
    };
    map.push(KEY_VALUE, value);
    map.push(KEY_LAST_MOD, CanonicalValue::Uint(field.last_mod));
    map.push(KEY_DEVICE_UUID, CanonicalValue::Bytes(&field.device_uuid));
    for (k, v) in &field.unknown {
        map.push(k, CanonicalValue::Borrowed(v.as_value()));
    }
    map
}

// `to_canonical_vec` and `CanonicalMap`/`CanonicalValue` live in
// [`crate::vault::canonical`] so block / record / manifest can share one
// borrowing-encoder implementation as each migrates onto it. The shared
// [`CanonicalError`] is lifted to the existing record-layer variants by the
// `From<CanonicalError> for RecordError` impl in `error.rs`, so the public surface
// stays unchanged.
//
// The pre-#547 owned encoder this function replaces (`record_to_entries` +
// `fields_to_value` + `field_to_entries`) is kept, `#[cfg(test)]`, as
// `owned_record_entries_for_test` in `test_support` — both as the
// differential byte-identity oracle for
// `record_to_canonical_matches_the_owned_encoder_byte_for_byte` and as the
// entries-list builder the pre-existing negative-path decode tests already
// depended on before this rewrite. Do not delete it as dead code.

#[cfg(test)]
mod tests;
