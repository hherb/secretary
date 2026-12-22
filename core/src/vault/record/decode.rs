//! Strict canonical-CBOR decoding of a record (§6.3).

use std::collections::{BTreeMap, BTreeSet};

use ciborium::Value;

use crate::cbor::SecretValueTree;
use crate::crypto::secret::{SecretBytes, SecretString};
use crate::vault::canonical::reject_floats_and_tags;

use super::{
    encode, Record, RecordError, RecordField, RecordFieldValue, UnknownValue, KEY_CREATED_AT_MS,
    KEY_DEVICE_UUID, KEY_FIELDS, KEY_LAST_MOD, KEY_LAST_MOD_MS, KEY_RECORD_TYPE, KEY_RECORD_UUID,
    KEY_TAGS, KEY_TOMBSTONE, KEY_TOMBSTONED_AT_MS, KEY_VALUE, RECORD_UUID_LEN,
};

/// Strict canonical-CBOR decoder for a record (§6.3).
///
/// Validates:
///
/// 1. The FIRST CBOR item in the bytes is well-formed, nests no deeper than
///    crypto-design §6.2 rule 6 allows, and carries no tag or float, checked
///    on the raw bytes before any parse (#641, #667). Bytes after that item
///    are not examined here; rule 8's re-encode comparison rejects them.
/// 2. Top-level item is a map.
/// 3. All map keys are text strings.
/// 4. No floats anywhere in the tree (canonical CBOR rule).
/// 5. No CBOR tags anywhere in the tree (canonical CBOR rule).
/// 6. No duplicate map keys at any level the decoder interprets.
/// 7. All required §6.3 fields are present with their spec types.
/// 8. The bytes are themselves canonical (re-encode-and-compare): rejects
///    indefinite-length items and non-shortest length / integer prefixes
///    anywhere, and non-canonical key order outside unknown subtrees.
///
/// Forward-compat unknown keys are preserved into [`Record::unknown`]
/// and [`RecordField::unknown`] as parsed values — structure, entry order
/// and repeated keys survive, the input encoding does not (rule 8 rejects
/// any departure from it). See the module doc's "Forward compatibility".
pub fn decode(bytes: &[u8]) -> Result<Record, RecordError> {
    // Byte-level well-formedness, then crypto-design §6.2 rule 4, BEFORE
    // ciborium (#641). ciborium reads `undefined` and the two-byte simple forms
    // as ordinary simple values, turns a bignum that fits 64 bits into an
    // integer and accepts nested indefinite chunks; `cbor/well_formed.rs`'s
    // module doc names the rule each breaks. Every such input is
    // still rejected below, by the re-encode at the latest, so this changes
    // which error is reported, never whether a record is accepted —
    // `record_walk_tests` checks that. The projection onto `RecordError` now
    // lives in `canonical::walk` (#666), shared with the manifest and block
    // decoders; its rule-4 arms land on the same variants the deleted
    // `walk_fault_to_record_error` named because `From<CanonicalError> for
    // RecordError` (`error.rs`) already maps them there.
    crate::vault::canonical::walk_first_item_checked(bytes, RecordError::CborDecode)?;
    // `from_secret_reader`, not `from_reader` (#561): this input is
    // decrypted record field plaintext.
    let parsed: Value = crate::cbor::from_secret_reader(bytes).map_err(RecordError::CborDecode)?;
    // The parsed tree owns a copy of every decrypted field value in
    // `bytes`. Wrapping it means `Drop` wipes that copy on every exit from
    // this function — including the `?` early returns below and an
    // unwinding panic (#547) — where the pre-#547 code left it unwiped on
    // every one of those paths. The tree is BORROWED from here on;
    // nothing moves out of it.
    let parsed = SecretValueTree::new(parsed);

    // Walk the tree to enforce the no-float and no-tag rules everywhere
    // (including inside forward-compat unknown values). Doing this once
    // up front means the per-field decoders don't need to re-check.
    // Since #641 the byte walk above answers first for every tag and float
    // ciborium would still represent; this stays as defence in depth.
    reject_floats_and_tags(parsed.as_value(), "<root>")?;

    let record = decode_value(parsed.as_value())?;

    // Strict canonical-input check: re-encode the parsed representation
    // and require byte-identical match. Same pattern as
    // `unlock::bundle::IdentityBundle::from_canonical_cbor`. This catches
    // indefinite-length items (which `ciborium::Value` reads but
    // normalises on re-emit), non-canonical map key order, and non-
    // shortest length prefixes.
    //
    // `re_encoded` is a full re-encoding of the decrypted content and was
    // previously freed intact on every successful open (#565). `encode`
    // now returns `SecretBytes`, so this buffer is wrapped BY CONSTRUCTION
    // — there is no separate `SecretBytes::new` call here for a future edit
    // to drop.
    let re_encoded = encode(&record)?;
    if re_encoded.expose() != bytes {
        return Err(RecordError::NonCanonicalEncoding);
    }

    Ok(record)
}

// `reject_floats_and_tags` lives in [`crate::vault::canonical`]; see the
// `From<CanonicalError> for RecordError` impl in `error.rs` for how its
// `FloatRejected` / `TagRejected` errors map back to the record-layer
// variants without changing the public surface. The byte-walk projection
// (formerly the `record` module's private `walk_fault_to_record_error`) now lives
// in `canonical::walk::walk_first_item_checked`, which routes through the
// same `From` impl — see `decode`'s call site above.

/// Decode a record from an already-parsed CBOR value.
///
/// `pub(crate)` for [`crate::vault::block`], which holds each record as a subtree
/// of the block's own parsed plaintext. Going through this instead of
/// re-serialising that subtree and calling [`decode`] removes a plaintext
/// `Vec<u8>` per record per block open (#547).
///
/// Does NOT perform the byte-level canonicality re-check [`decode`] does —
/// there are no bytes at this level to compare against. For the nested case
/// that check is subsumed by the block's own re-encode-and-compare over the
/// whole plaintext, which covers the nested record bytes; `block.rs`'s test
/// `a_non_canonical_nested_record_is_still_rejected` is what discharges that
/// claim.
pub(crate) fn decode_value(value: &Value) -> Result<Record, RecordError> {
    let Value::Map(entries) = value else {
        return Err(RecordError::NotAMap);
    };
    parse_record_map(entries)
}

/// Parse a top-level CBOR map (already extracted from `Value::Map`) into
/// a [`Record`]. Unknown record-level keys land in [`Record::unknown`].
///
/// Takes `&[(Value, Value)]` rather than owning the entry list: [`decode`]
/// borrows from a [`SecretValueTree`] it holds, and [`decode_value`]
/// borrows a record subtree that in the nested case belongs to a BLOCK's
/// own `SecretValueTree` — neither caller can hand this function ownership
/// without first cloning the whole entry list, which would reintroduce the
/// unwiped copy this design removes (#547 Task 6).
///
/// **The unavoidable cost of borrowing, stated as a class rather than a
/// count** (an earlier version of this comment named "the two conversion
/// sites below", which was wrong — a fix-round-1 review found five more it
/// missed, and a wrong count is worse than none): every `take_*` helper
/// this function and [`parse_field_map`] call — `take_uuid`, `take_text`,
/// `take_tags`, `take_u64`, `take_bool` — plus the inline `Value::Map` key
/// match in this function, in [`parse_field_map`], and in
/// `take_fields_map`, copies its scalar out of the borrowed `Value`
/// (`.clone()` where the pre-#547 code moved). Exactly ONE of those
/// destinations is zeroizing: `parse_field_map`'s `KEY_VALUE` arm, which
/// lands in a `SecretString`/`SecretBytes` (documented at that call site).
/// Every other destination is a plain, non-zeroizing `String` / `bool` /
/// `u64` / `[u8; N]` — including `take_fields_map`'s field-NAME copy,
/// which is decrypted plaintext in exactly the class CLAUDE.md's #474
/// section describes (`RecordError::DuplicateKey` once leaked one by
/// formatting it into an error message). None of these plain copies is
/// NEW residue relative to before this task: the pre-#547 code held the
/// identical owned value at the identical point in the identical
/// non-zeroizing container (a `BTreeMap<String, _>` key, a local
/// `String`/`Vec<String>`/`bool`/`u64`) — it was moved there instead of
/// cloned. Borrowing changed how the value arrives, not whether its
/// destination zeroizes.
fn parse_record_map(map: &[(Value, Value)]) -> Result<Record, RecordError> {
    let mut record_uuid: Option<[u8; RECORD_UUID_LEN]> = None;
    let mut record_type: Option<String> = None;
    let mut fields: Option<BTreeMap<String, RecordField>> = None;
    let mut tags: Option<Vec<String>> = None;
    let mut created_at_ms: Option<u64> = None;
    let mut last_mod_ms: Option<u64> = None;
    let mut tombstone: Option<bool> = None;
    let mut tombstoned_at_ms: Option<u64> = None;
    let mut unknown: BTreeMap<String, UnknownValue> = BTreeMap::new();
    // `seen_keys` tracks every textual key we have observed at this map
    // level so duplicates (RFC 8949 §5.4) are caught even when both
    // copies fall into the unknown bucket.
    let mut seen_keys: BTreeSet<String> = BTreeSet::new();

    for (index, (k, v)) in map.iter().enumerate() {
        let key = match k {
            Value::Text(s) => s.clone(),
            _ => return Err(RecordError::NonTextKey),
        };
        if !seen_keys.insert(key.clone()) {
            return Err(RecordError::DuplicateKey {
                field: "<record>",
                index,
            });
        }
        match key.as_str() {
            KEY_RECORD_UUID => {
                record_uuid = Some(take_uuid(v, KEY_RECORD_UUID)?);
            }
            KEY_RECORD_TYPE => {
                record_type = Some(take_text(v, KEY_RECORD_TYPE)?);
            }
            KEY_FIELDS => {
                fields = Some(take_fields_map(v)?);
            }
            KEY_TAGS => {
                tags = Some(take_tags(v)?);
            }
            KEY_CREATED_AT_MS => {
                created_at_ms = Some(take_u64(v, KEY_CREATED_AT_MS)?);
            }
            KEY_LAST_MOD_MS => {
                last_mod_ms = Some(take_u64(v, KEY_LAST_MOD_MS)?);
            }
            KEY_TOMBSTONE => {
                tombstone = Some(take_bool(v, KEY_TOMBSTONE)?);
            }
            KEY_TOMBSTONED_AT_MS => {
                tombstoned_at_ms = Some(take_u64(v, KEY_TOMBSTONED_AT_MS)?);
            }
            _ => {
                // Forward-compat: any other key is preserved as its parsed
                // value (not its input bytes; the module doc's "Forward
                // compatibility"). The float/tag walker at the top of decode() has
                // already vetted v's subtree.
                //
                // `v.clone()` is a real added copy relative to the
                // pre-#547 owning path, which moved `v` straight into the
                // `UnknownValue` with zero copies. Borrowing forces this
                // clone because `v` belongs to the caller's
                // `SecretValueTree` and cannot be moved out (#547 Task 6).
                // The SOURCE is now covered (the enclosing
                // `SecretValueTree`'s `Drop` wipes it), where the pre-#547
                // single buffer was uncovered on any `?` earlier in this
                // loop. This CLONE is not additionally wiped —
                // `UnknownValue` has no `Zeroize` impl, unchanged by this
                // task — so it is exactly as covered as the pre-#547
                // buffer was once it reached `Record::unknown`: no
                // regression, but also not the "both sides covered"
                // property the `KEY_VALUE` arm in `parse_field_map` gets
                // from landing in a `SecretString`/`SecretBytes`.
                unknown.insert(key, UnknownValue(v.clone()));
            }
        }
    }

    Ok(Record {
        record_uuid: record_uuid.ok_or(RecordError::MissingField {
            field: KEY_RECORD_UUID,
        })?,
        record_type: record_type.ok_or(RecordError::MissingField {
            field: KEY_RECORD_TYPE,
        })?,
        fields: fields.ok_or(RecordError::MissingField { field: KEY_FIELDS })?,
        tags: tags.unwrap_or_default(),
        created_at_ms: created_at_ms.ok_or(RecordError::MissingField {
            field: KEY_CREATED_AT_MS,
        })?,
        last_mod_ms: last_mod_ms.ok_or(RecordError::MissingField {
            field: KEY_LAST_MOD_MS,
        })?,
        tombstone: tombstone.unwrap_or(false),
        tombstoned_at_ms: tombstoned_at_ms.unwrap_or(0),
        unknown,
    })
}

fn take_fields_map(v: &Value) -> Result<BTreeMap<String, RecordField>, RecordError> {
    let entries = match v {
        Value::Map(m) => m,
        _ => {
            return Err(RecordError::WrongType {
                field: KEY_FIELDS,
                expected: "map",
            })
        }
    };
    let mut out: BTreeMap<String, RecordField> = BTreeMap::new();
    for (index, (k, val)) in entries.iter().enumerate() {
        // `fname` is a decrypted, user-authored field NAME — the same
        // content class #474 names (`RecordError::DuplicateKey` used to
        // leak one by formatting it). This clone lands in a plain,
        // non-zeroizing `BTreeMap<String, _>` key, identical to the
        // pre-#547 code's destination for the same moved value — see
        // `parse_record_map`'s doc comment for the full class-level
        // statement this site is called out from.
        let fname = match k {
            Value::Text(s) => s.clone(),
            _ => return Err(RecordError::NonTextKey),
        };
        if out.contains_key(&fname) {
            return Err(RecordError::DuplicateKey {
                field: "fields",
                index,
            });
        }
        let field = parse_field_map(val)?;
        out.insert(fname, field);
    }
    Ok(out)
}

fn parse_field_map(v: &Value) -> Result<RecordField, RecordError> {
    let entries = match v {
        Value::Map(m) => m,
        _ => {
            return Err(RecordError::WrongType {
                field: KEY_FIELDS,
                expected: "map (field value)",
            })
        }
    };

    let mut value: Option<RecordFieldValue> = None;
    let mut last_mod: Option<u64> = None;
    let mut device_uuid: Option<[u8; RECORD_UUID_LEN]> = None;
    let mut unknown: BTreeMap<String, UnknownValue> = BTreeMap::new();
    let mut seen_keys: BTreeSet<String> = BTreeSet::new();

    for (index, (k, val)) in entries.iter().enumerate() {
        let key = match k {
            Value::Text(s) => s.clone(),
            _ => return Err(RecordError::NonTextKey),
        };
        if !seen_keys.insert(key.clone()) {
            return Err(RecordError::DuplicateKey {
                field: "<field>",
                index,
            });
        }
        match key.as_str() {
            KEY_VALUE => {
                // The whole point of #547 Task 6's accepted trade-off
                // (controller ruling R1): `val` is borrowed from the
                // caller's `SecretValueTree` and cannot be moved out, so
                // `.clone()` is unavoidable here — but the clone lands
                // straight in a `SecretString`/`SecretBytes`, a genuinely
                // zeroizing destination, which is exactly the copy we
                // WANT: both the source (wiped by the enclosing
                // `SecretValueTree`) and this destination (wiped on its
                // own `Drop`) end up covered, where the pre-#547 single
                // owned buffer was uncovered on any `?` earlier in this
                // loop.
                value = Some(match val {
                    Value::Text(s) => RecordFieldValue::Text(SecretString::new(s.clone())),
                    Value::Bytes(b) => RecordFieldValue::Bytes(SecretBytes::new(b.clone())),
                    _ => {
                        return Err(RecordError::WrongType {
                            field: KEY_VALUE,
                            expected: "text or byte string",
                        })
                    }
                });
            }
            KEY_LAST_MOD => {
                last_mod = Some(take_u64(val, KEY_LAST_MOD)?);
            }
            KEY_DEVICE_UUID => {
                device_uuid = Some(take_uuid(val, KEY_DEVICE_UUID)?);
            }
            _ => {
                // Same trade-off as `parse_record_map`'s forward-compat
                // arm: the source is covered by `SecretValueTree`, this
                // clone is exactly as (un)covered as the pre-#547 buffer
                // was, since `UnknownValue` has no `Zeroize` impl either
                // before or after this task.
                unknown.insert(key, UnknownValue(val.clone()));
            }
        }
    }

    Ok(RecordField {
        value: value.ok_or(RecordError::MissingField { field: KEY_VALUE })?,
        last_mod: last_mod.ok_or(RecordError::MissingField {
            field: KEY_LAST_MOD,
        })?,
        device_uuid: device_uuid.ok_or(RecordError::MissingField {
            field: KEY_DEVICE_UUID,
        })?,
        unknown,
    })
}

fn take_tags(v: &Value) -> Result<Vec<String>, RecordError> {
    let items = match v {
        Value::Array(a) => a,
        _ => {
            return Err(RecordError::WrongType {
                field: KEY_TAGS,
                expected: "array",
            })
        }
    };
    items
        .iter()
        .map(|item| match item {
            Value::Text(s) => Ok(s.clone()),
            _ => Err(RecordError::WrongType {
                field: KEY_TAGS,
                expected: "array of text strings",
            }),
        })
        .collect()
}

fn take_text(v: &Value, field: &'static str) -> Result<String, RecordError> {
    match v {
        Value::Text(s) => Ok(s.clone()),
        _ => Err(RecordError::WrongType {
            field,
            expected: "text string",
        }),
    }
}

fn take_u64(v: &Value, field: &'static str) -> Result<u64, RecordError> {
    let i = match v {
        Value::Integer(i) => *i,
        _ => {
            return Err(RecordError::WrongType {
                field,
                expected: "unsigned integer",
            })
        }
    };
    i.try_into()
        .map_err(|_| RecordError::IntegerOverflow { field })
}

fn take_bool(v: &Value, field: &'static str) -> Result<bool, RecordError> {
    match v {
        Value::Bool(b) => Ok(*b),
        _ => Err(RecordError::WrongType {
            field,
            expected: "boolean",
        }),
    }
}

fn take_uuid(v: &Value, field: &'static str) -> Result<[u8; RECORD_UUID_LEN], RecordError> {
    let bytes = match v {
        Value::Bytes(b) => b,
        _ => {
            return Err(RecordError::WrongType {
                field,
                expected: "byte string",
            })
        }
    };
    let length = bytes.len();
    <[u8; RECORD_UUID_LEN]>::try_from(bytes.as_slice())
        .map_err(|_: std::array::TryFromSliceError| RecordError::InvalidUuid { field, length })
}

#[cfg(test)]
mod tests;
