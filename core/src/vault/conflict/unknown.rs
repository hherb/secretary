//! The forward-compat `unknown` map merge, shared by the record and block
//! merges.

use std::collections::{BTreeMap, BTreeSet};

use super::super::record::UnknownValue;

/// Per-key forward-compat unknown merge per §11.1 (record-level) and
/// §11.2 (block-level — same rule). A key present in only one side is
/// kept verbatim. A key present in both with differing values takes
/// the lex-larger canonical-CBOR-encoded value bytes.
///
/// The `to_canonical_cbor()` calls on the collision branch use
/// [`Result::expect`] because the chain is structurally infallible:
///
/// 1. Every [`UnknownValue`] is constructed via
///    [`UnknownValue::from_canonical_cbor`], which calls
///    `reject_floats_and_tags` — so `UnknownValue.0` is a
///    [`ciborium::Value`] drawn from the `{Bytes, Bool, Text, Null,
///    Integer, Array, Map}` subset, recursively float-and-tag-free.
/// 2. ciborium 0.2's `Serialize` impl on `Value` only synthesises an
///    `Error::Value("expected tag")` while encoding `Value::Tag`,
///    which (1) excludes by construction. The other variants delegate
///    to typed `serialize_*` methods that propagate writer errors only.
/// 3. The writer is `&mut Vec<u8>`. With ciborium-io's std-feature
///    blanket impl, its `write_all` is `<Vec<u8> as
///    std::io::Write>::write_all`, which calls `extend_from_slice` and
///    always returns `Ok(())` (Vec growth panics on OOM, never
///    `Err`s).
/// 4. `to_canonical_cbor`'s post-fill `CanonicalSizeBoundExceeded`
///    tripwire (#591) fires only if `cbor_size_bound` under-reserves,
///    and it over-estimates every variant of the subset in (1), which
///    `vault/canonical/size.rs`'s tests pin. The tripwire exists for a
///    future `#[non_exhaustive]` ciborium variant, which (1) cannot hold.
///
/// Combined: serialising a v1-canonical [`UnknownValue`] to a `Vec<u8>`
/// has no reachable error path, so `.expect()` here cannot fire on any
/// value [`merge_unknown_map`] is called with.
pub(crate) fn merge_unknown_map(
    l: &BTreeMap<String, UnknownValue>,
    r: &BTreeMap<String, UnknownValue>,
) -> BTreeMap<String, UnknownValue> {
    let mut out: BTreeMap<String, UnknownValue> = BTreeMap::new();
    let all_keys: BTreeSet<&String> = l.keys().chain(r.keys()).collect();
    for key in all_keys {
        match (l.get(key), r.get(key)) {
            (Some(lv), Some(rv)) => {
                if lv == rv {
                    out.insert(key.clone(), lv.clone());
                } else {
                    // See module-level rationale above: serialising a
                    // v1-canonical UnknownValue to Vec<u8> has no
                    // reachable error path (Value subset is float/tag-
                    // free; Vec<u8> writer never errs; the size-bound
                    // tripwire cannot fire on that subset).
                    let l_bytes = lv
                        .to_canonical_cbor()
                        .expect("UnknownValue is float/tag-free; Vec<u8> writer is infallible; size bound covers it");
                    let r_bytes = rv
                        .to_canonical_cbor()
                        .expect("UnknownValue is float/tag-free; Vec<u8> writer is infallible; size bound covers it");
                    // Both encodings are `SecretBytes` (#900), wiped on drop.
                    if l_bytes.expose() >= r_bytes.expose() {
                        out.insert(key.clone(), lv.clone());
                    } else {
                        out.insert(key.clone(), rv.clone());
                    }
                }
            }
            (Some(lv), None) => {
                out.insert(key.clone(), lv.clone());
            }
            (None, Some(rv)) => {
                out.insert(key.clone(), rv.clone());
            }
            (None, None) => unreachable!("BTreeSet union excludes the absent-from-both case"),
        }
    }
    out
}
