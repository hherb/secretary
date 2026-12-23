//! Canonical-CBOR encoding and strict decoding of a block plaintext (§6.3).

use std::collections::{BTreeMap, BTreeSet};

use ciborium::Value;

use crate::cbor::{classify_ser, SecretValueTree};
use crate::crypto::secret::SecretBytes;
use crate::vault::canonical::{
    cbor_size_bound, reject_floats_and_tags, to_canonical_vec, CanonicalMap, CanonicalValue,
};
use crate::vault::record::{self, Record, UnknownValue};

use super::*;

/// Canonical CBOR encoding of a [`BlockPlaintext`] (§6.3 + canonical-CBOR
/// rules from §6.2). Output is deterministic: `encode_plaintext(p)`
/// produces the same bytes on every call.
///
/// Each record's canonical map is embedded directly via
/// `record::record_to_canonical` — this calls the very function
/// `record::encode` itself calls, rather than serialising each record and
/// re-parsing the bytes back into a `Value` tree purely to nest it here
/// (#547). The only error source left is the crate-internal canonical
/// encoder's own CBOR-encode / capacity-bound checks, lifted to
/// [`BlockError::CborEncode`] / [`BlockError::CanonicalSizeBoundExceeded`]
/// by the `From<CanonicalError>` impl in `error.rs`.
///
/// Returns [`SecretBytes`], not `Vec<u8>`: the output is the decrypted
/// canonical form of a block — every record and field value it holds.
/// Returning the wrapper rather than leaving each caller to apply one means
/// the wrap cannot be deleted without a compile error, which is the
/// difference between this and the deletable `SecretBytes::new(..)` call
/// site #558 and #565 record.
pub fn encode_plaintext(plaintext: &BlockPlaintext) -> Result<SecretBytes, BlockError> {
    Ok(to_canonical_vec(&plaintext_to_canonical(plaintext))?)
}

/// Build the borrowed canonical map for a block plaintext (§6.3).
///
/// The `records` entry embeds each record's canonical map INLINE via
/// [`crate::vault::record::record_to_canonical`]. The previous path called
/// `record::encode` to get canonical bytes and then re-parsed them with
/// `from_reader` purely to obtain a `Value` to nest — materialising a full
/// plaintext `Value` tree plus a plaintext `Vec<u8>` per record, per save
/// (#547 copies 5 and 6).
///
/// This STRENGTHENS the invariant the old round-trip existed to protect
/// ("`record::encode` is the sole authority on record CBOR shape"): block
/// now calls the very function `record::encode` calls, instead of
/// re-parsing its output. It also retires the performance hook the old
/// `records_to_value`'s doc recorded for exactly this round-trip — see
/// that function's `#[cfg(test)]`-retained copy in `plaintext/tests.rs`.
fn plaintext_to_canonical(plaintext: &BlockPlaintext) -> CanonicalMap<'_> {
    let mut map = CanonicalMap::with_capacity(5 + plaintext.unknown.len());

    map.push(
        KEY_BLOCK_VERSION,
        CanonicalValue::Uint(u64::from(plaintext.block_version)),
    );
    map.push(KEY_BLOCK_UUID, CanonicalValue::Bytes(&plaintext.block_uuid));
    map.push(KEY_BLOCK_NAME, CanonicalValue::Text(&plaintext.block_name));
    map.push(
        KEY_SCHEMA_VERSION,
        CanonicalValue::Uint(u64::from(plaintext.schema_version)),
    );
    map.push(
        KEY_RECORDS,
        CanonicalValue::Array(
            plaintext
                .records
                .iter()
                .map(|r| CanonicalValue::Map(record::record_to_canonical(r)))
                .collect(),
        ),
    );

    // Forward-compat: splice unknowns alongside known keys, borrowed via
    // `UnknownValue::as_value` (never cloned — the same discipline
    // `record::record_to_canonical` uses for its own unknowns). Push order
    // is irrelevant: `CanonicalMap`'s `Serialize` impl sorts every key —
    // known and unknown alike — into canonical order at serialise time.
    for (k, v) in &plaintext.unknown {
        map.push(k, CanonicalValue::Borrowed(v.as_value()));
    }

    map
}

// `to_canonical_vec` (used by `plaintext_to_canonical` / `encode_plaintext`
// above) and `encode_canonical_map` (NOT called by this file any more as of
// #547 Task 5, but still with real production callers elsewhere in the
// crate — not enumerated here, since a cached caller list goes stale; read
// the callers directly rather than trusting a list) both live in
// [`crate::vault::canonical`], so every canonical-CBOR layer shares one
// implementation rather than each hand-rolling its own sort + encode. Both
// return a [`CanonicalError`];
// the `From<CanonicalError> for BlockError` impl in `error.rs` lifts it to the
// existing block-layer variants so the public error surface stays
// unchanged.

/// Strict canonical-CBOR decoder for a block plaintext (§6.3).
///
/// Validates rules 1-6 and 8 below as [`crate::vault::record::decode`] validates
/// the same properties, with two differences. Rule 7 is called out where it
/// stops matching. Since #666 this decoder also runs the same byte-level
/// well-formedness walk `record::decode` (#641) and `decode_manifest` (#666)
/// run, before ciborium parses the body — see the pre-pass comment at the
/// top of [`decode_plaintext`] for what that closes: without it, ciborium's
/// leniencies (`undefined` and the two-byte simple forms read as simple
/// values, a bignum that fits 64 bits read as an integer, nested
/// indefinite-length chunks accepted) reached the parsed-tree checks here
/// unreported, as they did on this path before #666.
///
/// 1. Top-level item is a map.
/// 2. All map keys are text strings.
/// 3. No floats anywhere in the tree.
/// 4. No CBOR tags anywhere in the tree.
/// 5. No duplicate map keys at any level.
/// 6. All required §6.3 block fields are present with their spec types.
/// 7. Each entry of `records` has the required §6.3 record fields with
///    their spec types (delegates to `record::decode_value`, the same
///    map-parsing core [`crate::vault::record::decode`] uses). Unlike
///    `record::decode`, this does NOT re-encode-and-byte-compare each
///    record in isolation — #547 Task 6 removed that per-record check when
///    it removed the per-record re-serialise buffer it depended on.
/// 8. The bytes are themselves canonical (re-encode-and-compare) — over
///    the WHOLE plaintext, which is what makes rule 7's per-record check
///    unnecessary: a non-canonical nested record changes what this
///    whole-document re-encode produces, so it still gets caught here. See
///    `a_non_canonical_nested_record_is_still_rejected` in
///    `plaintext/tests/decode.rs` for the test that discharges this claim
///    rather than just arguing it.
///
/// Forward-compat unknown keys are preserved into [`BlockPlaintext::unknown`].
/// Cross-checking the plaintext's `block_uuid` against a sibling header
/// (§6.4 step 9) is the *caller's* responsibility — see
/// [`BlockError::BlockUuidMismatch`].
pub fn decode_plaintext(bytes: &[u8]) -> Result<BlockPlaintext, BlockError> {
    // Byte-level well-formedness, then crypto-design §6.2 rule 4, BEFORE
    // ciborium (#666) — the same pre-pass `record::decode` and
    // `decode_manifest` already run. Without it, ciborium's leniencies
    // (`undefined` and the two-byte simple forms read as simple values, a
    // bignum that fits 64 bits read as an integer, nested indefinite-length
    // chunks accepted) reach the parsed-tree checks below unreported, as
    // they did on this path before #666. The `?` discards the returned end
    // offset; trailing bytes are judged by the re-encode comparison below,
    // as they always have been.
    //
    // No differential-replay target reaches this decoder — `block_file`
    // is the envelope, decoded by `decode_block_file` and never decrypted
    // by the replay — so these unit tests are its only cover, unlike the
    // manifest and record paths, which also have committed cross-language
    // seeds.
    crate::vault::canonical::walk_first_item_checked(bytes, BlockError::CborDecode)?;
    // `from_secret_reader`, not `from_reader` (#561): this input is the
    // entire decrypted block plaintext, including every record it holds.
    let parsed: Value = crate::cbor::from_secret_reader(bytes).map_err(BlockError::CborDecode)?;
    // Owns a copy of every record's decrypted plaintext, plus every
    // block-level forward-compat unknown. See `record::decode`'s matching
    // comment: wrapping means `Drop` wipes it on every exit from this
    // function, including the `?` early returns below (record-level `?`s
    // included, via `take_records` -> `record::decode_value`) and an
    // unwinding panic (#547). The tree is BORROWED from here on.
    let parsed = SecretValueTree::new(parsed);

    // Walk the tree to enforce no-float / no-tag everywhere (including
    // forward-compat unknowns and inside record maps). Doing this once
    // up front means the per-field decoders don't re-check. Since #666 the
    // byte walk above answers first for every tag and float ciborium would
    // still represent; this stays as defence in depth, exactly as
    // `record.rs` and `decode_manifest` word the same relationship for
    // their own tree-wide calls.
    //
    // **It is therefore PERMANENTLY VACUOUS on this path, and no test can
    // tell it from deletion** (PR #689 review). A tag or float in the bytes
    // is caught by the walk, and `from_secret_reader` cannot synthesise one
    // that was not there. Kept deliberately — it is the layer that would
    // answer if the walk were ever removed or narrowed — but do not read a
    // green suite as evidence this call does anything.
    reject_floats_and_tags(parsed.as_value(), "<root>")?;

    let Value::Map(entries) = parsed.as_value() else {
        return Err(BlockError::NotAMap);
    };
    let plaintext = parse_plaintext_map(entries)?;

    // Strict canonical-input check: re-encode and compare. Mirrors
    // `record::decode`. Catches indefinite-length items, non-canonical
    // map key order, and non-shortest length / integer prefixes — for
    // NESTED records too, now that `take_records` below no longer runs
    // `record::decode`'s own per-record byte check (#547 Task 6): see
    // `a_non_canonical_nested_record_is_still_rejected` in
    // `plaintext/tests/decode.rs`, which proves this whole-plaintext check
    // subsumes it.
    //
    // `re_encoded` is a full re-encoding of the decrypted block plaintext —
    // every record and field value it holds — and was previously freed
    // intact on every successful open (#565). `encode_plaintext` now
    // returns `SecretBytes`, so this buffer is wrapped BY CONSTRUCTION —
    // there is no separate `SecretBytes::new` call here for a future edit
    // to drop.
    let re_encoded = encode_plaintext(&plaintext)?;
    if re_encoded.expose() != bytes {
        return Err(BlockError::NonCanonicalEncoding);
    }

    Ok(plaintext)
}

// `reject_floats_and_tags` lives in [`crate::vault::canonical`]; see the
// `From<CanonicalError> for BlockError` impl in `error.rs` for how its
// `FloatRejected` / `TagRejected` errors map back to the block-layer
// variants without changing the public surface.

/// Parse a top-level CBOR map (already extracted from `Value::Map`) into a
/// [`BlockPlaintext`]. Unknown block-level keys land in
/// [`BlockPlaintext::unknown`].
///
/// Takes `&[(Value, Value)]` rather than owning the entry list, for the
/// same reason `record::parse_record_map` does: the caller borrows from a
/// [`SecretValueTree`] it holds and cannot hand over ownership without
/// first cloning the whole list, which would reintroduce the unwiped copy
/// this design removes (#547 Task 6).
fn parse_plaintext_map(map: &[(Value, Value)]) -> Result<BlockPlaintext, BlockError> {
    let mut block_version: Option<u32> = None;
    let mut block_uuid: Option<[u8; BLOCK_UUID_LEN]> = None;
    let mut block_name: Option<String> = None;
    let mut schema_version: Option<u32> = None;
    let mut records: Option<Vec<Record>> = None;
    let mut unknown: BTreeMap<String, UnknownValue> = BTreeMap::new();
    let mut seen_keys: BTreeSet<String> = BTreeSet::new();

    for (index, (k, v)) in map.iter().enumerate() {
        let key = match k {
            Value::Text(s) => s.clone(),
            _ => return Err(BlockError::NonTextKey),
        };
        if !seen_keys.insert(key.clone()) {
            return Err(BlockError::DuplicateKey {
                field: "<block>",
                index,
            });
        }
        match key.as_str() {
            KEY_BLOCK_VERSION => {
                block_version = Some(take_u32(v, KEY_BLOCK_VERSION)?);
            }
            KEY_BLOCK_UUID => {
                block_uuid = Some(take_uuid(v, KEY_BLOCK_UUID)?);
            }
            KEY_BLOCK_NAME => {
                block_name = Some(take_text(v, KEY_BLOCK_NAME)?);
            }
            KEY_SCHEMA_VERSION => {
                schema_version = Some(take_u32(v, KEY_SCHEMA_VERSION)?);
            }
            KEY_RECORDS => {
                records = Some(take_records(v)?);
            }
            _ => {
                // Forward-compat: any other key is preserved as its parsed
                // value, not its input bytes (§6.3.2).
                // The float/tag walker at the top of decode_plaintext()
                // has already vetted v's subtree. `value_to_unknown`
                // re-serialises `v` to canonical bytes regardless (see its
                // own doc), so borrowing costs nothing extra here — unlike
                // the record-layer forward-compat arms, there is no second
                // "clone straight into a zeroizing wrapper" path available
                // (`UnknownValue::from_canonical_cbor` only takes bytes).
                unknown.insert(key, value_to_unknown(v)?);
            }
        }
    }

    Ok(BlockPlaintext {
        block_version: block_version.ok_or(BlockError::MissingField {
            field: KEY_BLOCK_VERSION,
        })?,
        block_uuid: block_uuid.ok_or(BlockError::MissingField {
            field: KEY_BLOCK_UUID,
        })?,
        block_name: block_name.ok_or(BlockError::MissingField {
            field: KEY_BLOCK_NAME,
        })?,
        schema_version: schema_version.ok_or(BlockError::MissingField {
            field: KEY_SCHEMA_VERSION,
        })?,
        records: records.ok_or(BlockError::MissingField { field: KEY_RECORDS })?,
        unknown,
    })
}

/// Decode each `records` array entry straight from the already-parsed
/// subtree via [`crate::vault::record::decode_value`].
///
/// The previous path re-serialised each record `Value` into a plaintext
/// `Vec<u8>` and called [`crate::vault::record::decode`] on it — an unwiped
/// buffer per record per block open (#547 Task 6), and, since
/// `record::decode` byte-compares its own re-encode, a PER-RECORD
/// canonicality check this function no longer gets for free.
/// [`decode_plaintext`]'s own whole-plaintext re-encode-and-compare (which
/// covers every record subtree, because a record's canonical bytes are
/// embedded inline in the block's canonical bytes) subsumes it; see
/// `a_non_canonical_nested_record_is_still_rejected` in
/// `plaintext/tests/decode.rs` for the proof.
fn take_records(v: &Value) -> Result<Vec<Record>, BlockError> {
    let items = match v {
        Value::Array(a) => a,
        _ => {
            return Err(BlockError::WrongType {
                field: KEY_RECORDS,
                expected: "array",
            })
        }
    };
    let mut out: Vec<Record> = Vec::with_capacity(items.len());
    for item in items {
        out.push(record::decode_value(item)?);
    }
    Ok(out)
}

/// Convert an unknown `Value` subtree back into an [`UnknownValue`]. We
/// don't have a public `UnknownValue::from_value(Value)` constructor by
/// design (UnknownValue's wrapped field is private), so we round-trip
/// through canonical CBOR — which also re-validates no-float / no-tag.
///
/// Pre-reserved (#560 review), for the same reason
/// `UnknownValue::to_canonical_cbor` is: a bare `Vec::new()` grows by
/// doubling and each realloc frees a partial copy of this forward-compat
/// subtree unwiped. `v` here borrows from the block's `SecretValueTree`,
/// i.e. decrypted block plaintext.
/// `buf` is wrapped in [`SecretBytes`], not left a bare `Vec<u8>` (#575
/// review) — see `manifest.rs`'s function of the same name for the full
/// reasoning. Pre-reserving stops it REALLOCATING; it does nothing about
/// the final buffer, which is a complete CBOR re-encoding of a decrypted
/// block-level forward-compat subtree.
///
/// Since #591 it takes the manifest twin's shape: wrapped before the fill
/// (`try_build`), then the post-fill `CapacityBoundExceeded` tripwire
/// `to_canonical_vec` carries — a real runtime check, which DETECTS an
/// under-reserve after the realloc it cannot prevent.
fn value_to_unknown(v: &Value) -> Result<UnknownValue, BlockError> {
    let bound = cbor_size_bound(v);
    let buf = SecretBytes::try_build(Vec::with_capacity(bound), |buf| {
        ciborium::ser::into_writer(v, &mut *buf)
            .map_err(|e| BlockError::CborEncode(classify_ser(&e)))?;
        if buf.len() > bound {
            return Err(BlockError::CanonicalSizeBoundExceeded {
                actual: buf.len(),
                bound,
            });
        }
        Ok(())
    })?;
    let u = UnknownValue::from_canonical_cbor(buf.expose())?;
    Ok(u)
}

fn take_text(v: &Value, field: &'static str) -> Result<String, BlockError> {
    match v {
        Value::Text(s) => Ok(s.clone()),
        _ => Err(BlockError::WrongType {
            field,
            expected: "text string",
        }),
    }
}

fn take_u32(v: &Value, field: &'static str) -> Result<u32, BlockError> {
    let i = match v {
        Value::Integer(i) => *i,
        _ => {
            return Err(BlockError::WrongType {
                field,
                expected: "unsigned integer",
            })
        }
    };
    let as_u64: u64 = i
        .try_into()
        .map_err(|_| BlockError::IntegerOverflow { field })?;
    u32::try_from(as_u64).map_err(|_| BlockError::IntegerOverflow { field })
}

fn take_uuid(v: &Value, field: &'static str) -> Result<[u8; BLOCK_UUID_LEN], BlockError> {
    let bytes = match v {
        Value::Bytes(b) => b,
        _ => {
            return Err(BlockError::WrongType {
                field,
                expected: "byte string",
            })
        }
    };
    let length = bytes.len();
    <[u8; BLOCK_UUID_LEN]>::try_from(bytes.as_slice())
        .map_err(|_: std::array::TryFromSliceError| BlockError::InvalidUuid { field, length })
}

#[cfg(test)]
mod tests;
