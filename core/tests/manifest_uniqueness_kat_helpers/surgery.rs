//! Body surgery: plant a repeated value into an encoded manifest body.
//!
//! **Manifest body surgery is duplicated across corpora, deliberately.**
//! `core/src/vault/manifest/test_support/surgery.rs` does the same job
//! for the manifest module's own unit tests, and sibling corpora carry
//! their own (`manifest_canonicality_kat_helpers/build.rs`'s
//! `reverse_array`, `manifest_precedence_kat_helpers/build.rs`'s
//! repeated-key plant). The duplication is a crate-boundary consequence,
//! not an oversight: an integration test sees only `secretary_core`'s
//! PUBLIC API and cannot reach a `#[cfg(test)]` module, and promoting
//! test-only manifest surgery onto the shipped surface to spare thirty
//! lines here would be the worse trade.

use ciborium::Value;

/// Which array inside a manifest body a plant targets.
pub enum Array {
    /// A top-level array key — `vector_clock`, `blocks` or `trash`.
    Top(&'static str),
    /// An array inside one `blocks` entry — `recipients` or
    /// `vector_clock_summary`. The index is into `blocks` AS ENCODED,
    /// i.e. after the §4.2 ascending-`block_uuid` sort.
    InBlock(usize, &'static str),
}

/// Copy `field` from element `from` onto element `to`, planting a
/// repeated value in a `map`-element array.
pub fn copy_field(v: &mut Value, array: Array, from: usize, to: usize, field: &str) {
    let items = array_mut(v, array);
    let source = entry_field(&items[from], field).clone();
    assert_ne!(
        &source,
        entry_field(&items[to], field),
        "elements {from} and {to} already share {field:?} -- the case would be vacuous"
    );
    *entry_field_mut(&mut items[to], field) = source;
}

/// Copy a whole element from `from` onto `to`, for an array whose
/// elements are scalars rather than maps (`recipients`).
pub fn copy_element(v: &mut Value, array: Array, from: usize, to: usize) {
    let items = array_mut(v, array);
    let source = items[from].clone();
    assert_ne!(
        &source, &items[to],
        "elements {from} and {to} are already equal -- the case would be vacuous"
    );
    items[to] = source;
}

fn array_mut(v: &mut Value, array: Array) -> &mut Vec<Value> {
    match array {
        Array::Top(key) => key_array_mut(v, key),
        Array::InBlock(index, key) => {
            let block = key_array_mut(v, "blocks")
                .get_mut(index)
                .unwrap_or_else(|| panic!("blocks[{index}] does not exist"));
            key_array_mut(block, key)
        }
    }
}

fn key_array_mut<'a>(v: &'a mut Value, key: &str) -> &'a mut Vec<Value> {
    let entries = match v {
        Value::Map(m) => m,
        other => panic!("expected a map, got {other:?}"),
    };
    let slot = entries
        .iter_mut()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, val)| val)
        .unwrap_or_else(|| panic!("key {key:?} not found"));
    match slot {
        Value::Array(a) => a,
        other => panic!("key {key:?} is not an array: {other:?}"),
    }
}

fn entry_field<'a>(entry: &'a Value, field: &str) -> &'a Value {
    match entry {
        Value::Map(m) => m
            .iter()
            .find(|(k, _)| k.as_text() == Some(field))
            .map(|(_, val)| val)
            .unwrap_or_else(|| panic!("entry has no field {field:?}")),
        other => panic!("array element is not a map: {other:?}"),
    }
}

fn entry_field_mut<'a>(entry: &'a mut Value, field: &str) -> &'a mut Value {
    match entry {
        Value::Map(m) => m
            .iter_mut()
            .find(|(k, _)| k.as_text() == Some(field))
            .map(|(_, val)| val)
            .unwrap_or_else(|| panic!("entry has no field {field:?}")),
        other => panic!("array element is not a map: {other:?}"),
    }
}
