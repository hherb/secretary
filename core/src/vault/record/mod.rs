//! Record / RecordField in-memory types and canonical CBOR codec
//! (`docs/vault-format.md` §6.3).
//!
//! A block's plaintext (the content of `aead_ct` in §6.1) is a CBOR map
//! whose `"records"` array is a list of records in the shape defined in
//! §6.3:
//!
//! ```cbor
//! {
//!   "record_uuid":     <bstr 16>,
//!   "record_type":     <tstr>,                ; §6.3.1 standard or custom
//!   "fields":          { <fname>: { "value": <text or bstr>,
//!                                    "last_mod": <u64>,
//!                                    "device_uuid": <bstr 16> }, ... },
//!   "tags":            [<tstr>, ...],         ; optional
//!   "created_at_ms":   <u64>,
//!   "last_mod_ms":     <u64>,
//!   "tombstone":       <bool, optional>       ; absent or false = live
//! }
//! ```
//!
//! ## Canonical CBOR
//!
//! All bytes flowing in and out of [`encode`](fn@encode) /
//! [`decode`](fn@decode) follow the deterministic encoding profile of RFC
//! 8949 §4.2.1 (also pinned in `docs/crypto-design.md` §6.2):
//!
//! 1. Map keys sorted bytewise lexicographically by their canonical
//!    encoded form. For all-tstr keys this reduces to: shorter key first;
//!    among equal-length keys, bytewise UTF-8 compare. The §6.3 listing
//!    order is descriptive, **not** normative for byte order.
//! 2. Definite-length encoding for every map, array, and byte/text string.
//! 3. Shortest-form integer and length prefixes (the default for
//!    `ciborium::Value`).
//! 4. **No tags, no floats, no indefinite-length items** anywhere in v1
//!    records. The decoder rejects any of these — including inside
//!    forward-compat unknown values (§6.3.2).
//! 5. Duplicate map keys are forbidden (RFC 8949 §5.4); the decoder
//!    rejects them in every map it interprets. Rules 1 and 5 are scoped to
//!    interpreted material (crypto-design §6.2), so inside a forward-compat
//!    unknown value key order and repeated keys are NOT checked.
//!
//! ## Forward compatibility (§6.3.2)
//!
//! Decoders preserve unknown record-level and field-level keys into
//! [`Record::unknown`] / [`RecordField::unknown`]. "Preserve" means the
//! parsed *value* — its structure, entry order and any repeated keys — not
//! the input bytes. `decode` parses the whole body through `ciborium`
//! before it can tell known keys from unknown ones, and that parse
//! normalises the encoding, so an indefinite-length item or a
//! non-shortest-form integer or length prefix inside an unknown subtree no
//! longer re-encodes to its input and the whole record is rejected as
//! [`RecordError::NonCanonicalEncoding`] (vault-format §6.3.2). A v2 client
//! must therefore emit its own subtrees in the deterministic profile, or a
//! v1 client cannot decode the record at all. Both halves (six rejected
//! encodings, two tolerated orderings) are pinned at both levels by
//! `tests/forward_compat.rs`'s
//! `unknown_subtree_tolerates_key_order_and_duplicates_but_not_encoding_at_both_levels`.
//!
//! For any input `decode` accepts, the `decode → encode` round-trip is
//! bit-identical, because:
//!
//! - We collect every unrecognised key into the `unknown` map.
//! - On re-encode, `record_to_canonical` splices unknown entries (borrowed
//!   via `UnknownValue::as_value`, never cloned) into the same
//!   `CanonicalMap` as the known entries; its `Serialize` impl sorts every
//!   key — known and unknown alike — into canonical order at serialise
//!   time. Since that sort is total, deterministic, and depends only on the
//!   key bytes, the resulting byte layout matches the input exactly when
//!   the input was itself canonical.
//!
//! The decoder's strict canonical-input check (re-encode the parsed
//! representation and compare to the input bytes) makes the round-trip
//! property a runtime invariant: if the check passes, a subsequent
//! `encode(decode(bytes)?)?` is guaranteed to equal `bytes`.
//!
//! ## Pure-function API
//!
//! [`encode`](fn@encode) and [`decode`](fn@decode) are free functions, not
//! methods on [`Record`]. The module follows the codebase convention of pure
//! functions in reusable modules: I/O lives at the edges, structs hold state
//! but do not own their own serialisation.
//!
//! ## Layout (#556)
//!
//! - `error.rs` — [`RecordError`] and its `From<CanonicalError>` lift.
//! - `encode.rs` — [`encode`](fn@encode) and the borrowing canonical-map
//!   builders.
//! - `decode.rs` — [`decode`](fn@decode), the nested-record `decode_value`
//!   entry and the `take_*` helpers.
//! - `test_support/` (`#[cfg(test)]`) — shared fixtures, including the
//!   retained #547 owned-encoder oracle.

mod decode;
mod encode;
mod error;
pub use decode::decode;
pub(crate) use decode::decode_value;
pub use encode::encode;
pub(crate) use encode::record_to_canonical;
pub use error::RecordError;

use std::collections::BTreeMap;

use ciborium::Value;

use crate::cbor::classify_ser;
use crate::crypto::secret::{SecretBytes, SecretString};

use super::canonical::{cbor_size_bound, reject_floats_and_tags};

// ---------------------------------------------------------------------------
// Constants — record-level CBOR keys (§6.3)
// ---------------------------------------------------------------------------

const KEY_RECORD_UUID: &str = "record_uuid";
const KEY_RECORD_TYPE: &str = "record_type";
const KEY_FIELDS: &str = "fields";
const KEY_TAGS: &str = "tags";
const KEY_CREATED_AT_MS: &str = "created_at_ms";
const KEY_LAST_MOD_MS: &str = "last_mod_ms";
const KEY_TOMBSTONE: &str = "tombstone";
const KEY_TOMBSTONED_AT_MS: &str = "tombstoned_at_ms";

// ---------------------------------------------------------------------------
// Constants — field-level CBOR keys (§6.3)
// ---------------------------------------------------------------------------

const KEY_VALUE: &str = "value";
const KEY_LAST_MOD: &str = "last_mod";
const KEY_DEVICE_UUID: &str = "device_uuid";

/// UUID byte length (§6.3 — both `record_uuid` and per-field `device_uuid`).
pub const RECORD_UUID_LEN: usize = 16;

// ---------------------------------------------------------------------------
// In-memory types
// ---------------------------------------------------------------------------

/// Opaque container for forward-compat CBOR values from unknown
/// record-level or field-level keys (§6.3.2).
///
/// Wraps [`ciborium::Value`] so that `ciborium` is not part of this crate's
/// public API. Consumers that just round-trip values through
/// [`encode`](fn@encode) / [`decode`](fn@decode) never need to construct or
/// inspect an `UnknownValue` directly; consumers that need to *construct*
/// unknown entries (e.g., tests, FFI clients) can use
/// [`UnknownValue::from_canonical_cbor`] and
/// [`UnknownValue::to_canonical_cbor`].
///
/// The [`PartialEq`] impl compares the wrapped CBOR values structurally,
/// which is enough for round-trip equality checks because
/// [`decode`](fn@decode) rejects floats — the only `Value` variant that
/// breaks `Eq`.
#[derive(Debug, Clone, PartialEq)]
pub struct UnknownValue(Value);

impl UnknownValue {
    /// Parse `bytes` as a single canonical CBOR item, rejecting floats
    /// and tags per §6.2 / §6.3.2.
    ///
    /// Note: this does not enforce the byte-identical re-encode check that
    /// [`decode`](fn@decode) applies at the record level. The full canonical
    /// invariant on a record is dispositive at the record boundary;
    /// individual unknown values constructed in isolation are validated only
    /// for the no-float / no-tag rules.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, RecordError> {
        // `from_secret_reader`, not `from_reader` (#561): this input is a
        // forward-compat unknown subtree carried inside a decrypted record —
        // plaintext this version cannot interpret but must still not leave
        // staged in `ciborium`'s own frame.
        let mut parsed: Value =
            crate::cbor::from_secret_reader(bytes).map_err(RecordError::CborDecode)?;
        // The `reject_floats_and_tags` REJECT path drops `parsed` — a full
        // parsed tree of this decrypted subtree — and `UnknownValue` has no
        // `Zeroize` impl of its own, so an ordinary drop leaves every
        // `Bytes` / `Text` payload in it intact (#575 review). Every sibling
        // decode wraps its tree in `SecretValueTree` for exactly this
        // reason; this function cannot, because on the ACCEPT path the tree
        // is the return value. `wipe_leaked_value` is the tool the parent
        // module exports for precisely this shape — a caller that folds a
        // value into NOTHING on an early return.
        //
        // In-crate this path is unreachable (`block`/`manifest` pre-check
        // floats and tags tree-wide before any unknown is built), but
        // `from_canonical_cbor` is `pub`: an FFI client or a fuzz target can
        // hand in a float- or tag-bearing subtree directly.
        if let Err(e) = reject_floats_and_tags(&parsed, "<unknown>") {
            crate::cbor::wipe_leaked_value(&mut parsed);
            return Err(e.into());
        }
        Ok(UnknownValue(parsed))
    }

    /// Serialise back to canonical CBOR.
    ///
    /// Pre-reserved (#560 review). A bare `Vec::new()` here grows by
    /// doubling — `ciborium` writes into a `Vec<u8>` via `extend_from_slice`
    /// — and every realloc frees the old buffer UNWIPED. That buffer holds
    /// a forward-compat unknown subtree, which is decrypted content this
    /// version simply cannot interpret: `record_to_canonical`'s own comment
    /// makes the point that a v1 client holding a v2 record may be carrying
    /// secret content in exactly these keys. It is the same hazard
    /// `to_canonical_vec` and `encode_canonical_map` each pre-reserve
    /// against, and this was one of three sibling sites the pass that added
    /// those missed.
    ///
    /// The reserve is backed by the same post-fill `CapacityBoundExceeded`
    /// tripwire those two siblings carry (#591): a real runtime check, not
    /// `debug_assert!`, since this crate's only `debug-assertions = true` is
    /// `core/fuzz`, excluded from the workspace. It DETECTS an under-reserve
    /// after the fact; the realloc it catches has already happened.
    ///
    /// Returns [`SecretBytes`] (#900): the output is always decrypted
    /// content, so the wrapper is in the return type rather than left to
    /// callers, and `try_build` wipes a partly written buffer on BOTH error
    /// paths (`into_writer` failing, and the tripwire).
    pub fn to_canonical_cbor(&self) -> Result<SecretBytes, RecordError> {
        let bound = cbor_size_bound(&self.0);
        SecretBytes::try_build(Vec::with_capacity(bound), |buf| {
            ciborium::ser::into_writer(&self.0, &mut *buf)
                .map_err(|e| RecordError::CborEncode(classify_ser(&e)))?;
            if buf.len() > bound {
                return Err(RecordError::CanonicalSizeBoundExceeded {
                    actual: buf.len(),
                    bound,
                });
            }
            Ok(())
        })
    }

    /// Borrow the wrapped CBOR value.
    ///
    /// `pub(crate)` deliberately: the wrapped `ciborium::Value` is a private
    /// implementation detail of the public API (that is why `UnknownValue`
    /// exists at all), and this accessor is only for the canonical encoder,
    /// which needs to emit the subtree verbatim WITHOUT cloning it. The
    /// previous encode path did `v.0.clone()`, a deep clone of a forward-compat
    /// subtree that could carry a future version's secret content (#547).
    pub(crate) fn as_value(&self) -> &Value {
        &self.0
    }
}

/// Per-field value: human-readable text or opaque bytes (§6.3).
///
/// §6.3 says: "A field's `value` is `tstr` for human-readable values and
/// `bstr` for binary values (e.g., a parsed TOTP seed)."
///
/// Both variants wrap zeroize-on-drop secret types: this is the user's
/// actual passwords, secret notes, API keys and TOTP seeds — the most
/// sensitive data in the system. Equality is constant-time. Cloning is
/// supported (conflict resolution and proptest shrinking need it) and
/// produces an independently-zeroized allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordFieldValue {
    /// `tstr` value — UTF-8 string, e.g. a username or password.
    Text(SecretString),
    /// `bstr` value — opaque bytes, e.g. a parsed TOTP seed.
    Bytes(SecretBytes),
}

/// One field within a record (§6.3 — value of an entry in `fields`).
///
/// The CRDT-relevant metadata (`last_mod`, `device_uuid`) lives on each
/// field rather than only on the record so per-field merge can detect
/// concurrent edits to different fields without false conflict.
///
/// Only [`PartialEq`] (not [`Eq`]) is implemented: the [`UnknownValue`]
/// payload wraps a [`ciborium::Value`] which does not implement [`Eq`]
/// because it can carry `f64` floats. Records reject floats on decode (see
/// [`RecordError::FloatRejected`]) so any `RecordField` produced by
/// [`decode`](fn@decode) is float-free in practice; the type contract is the
/// conservative one.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordField {
    /// The field's payload.
    pub value: RecordFieldValue,
    /// Per-field last-mod timestamp, Unix milliseconds.
    pub last_mod: u64,
    /// 16-byte UUID of the device that performed the last modification.
    pub device_uuid: [u8; RECORD_UUID_LEN],
    /// Unknown field-level keys, preserved as parsed values per §6.3.2
    /// forward compatibility. A v1 client that receives a v2 field with
    /// extra per-field keys round-trips them bit-identically, provided the
    /// v2 subtree uses definite lengths and shortest-form heads: such an
    /// encoding-level departure inside it is rejected on decode, while key
    /// order and repeated keys there survive (see the module doc).
    ///
    /// Stored in a [`BTreeMap`] keyed by the unknown key's text so the
    /// re-encode path produces a deterministic ordering before the
    /// canonical-CBOR sort (which is then dispositive). Values are
    /// wrapped in [`UnknownValue`] so any v2 shape — sub-maps, arrays,
    /// nested bytes — survives untouched without leaking the underlying
    /// CBOR library type into this crate's public API.
    pub unknown: BTreeMap<String, UnknownValue>,
}

/// One record within a block (§6.3).
///
/// `tombstone` defaults to `false` and is encoded as absent on the wire
/// when `false` (§6.3: "absent or false = live; true = deleted"). The
/// in-memory representation is always present for ergonomic field
/// access.
///
/// `tags` is always present in-memory but encoded as absent when empty
/// (§6.3: "optional cross-cutting labels"). Decoding an absent `tags`
/// field yields `Vec::new()`.
///
/// Only [`PartialEq`] (not [`Eq`]) is implemented for the same reason
/// as [`RecordField`]: the [`UnknownValue`] payload in `unknown` wraps
/// a [`ciborium::Value`] which cannot be `Eq`.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    /// 16-byte record UUID. Stable across edits and across devices.
    pub record_uuid: [u8; RECORD_UUID_LEN],
    /// Open-ended record-type discriminator. Standard values listed in
    /// §6.3.1; any string is permitted (custom types render as
    /// generic key/value lists).
    pub record_type: String,
    /// Field name → field. [`BTreeMap`] for in-memory iteration
    /// determinism only; the wire ordering is decided by `CanonicalMap`'s
    /// `Serialize` impl, which compares keys directly as `(byte length,
    /// bytes)` — an ALLOCATION-FREE comparison, deliberately: a field name
    /// here is user-authored, decrypted plaintext (the same class of data
    /// `RecordError::DuplicateKey` used to leak by formatting one, #474), so
    /// the encoder must never materialise a key into an owned,
    /// CBOR-encoded sort buffer. Do not "restore" a materialise-then-sort
    /// step to make this doc's old wording true again — that would reopen
    /// the leak this ordering exists to close (see `canonical/value.rs`'s
    /// module doc for the full rationale). This ordering differs from
    /// `BTreeMap`'s `String` ordering for keys of differing UTF-8 byte
    /// lengths (e.g. `"z"` sorts before `"ab"` in canonical CBOR but after
    /// it in `BTreeMap<String, _>`); the two orders coincide only for keys
    /// of equal byte length. (`IndexMap` would preserve insertion order,
    /// which is the wrong invariant for a canonical encoder.)
    pub fields: BTreeMap<String, RecordField>,
    /// Cross-cutting tags. Empty `Vec` = absent on the wire.
    pub tags: Vec<String>,
    /// Record creation timestamp, Unix milliseconds.
    pub created_at_ms: u64,
    /// Last-mod timestamp at the record level, Unix milliseconds. Distinct
    /// from per-field `last_mod` so a record-level rename or whole-record
    /// edit has its own merge clock.
    pub last_mod_ms: u64,
    /// `false` = live (or wire-absent); `true` = deleted (`fields` may be
    /// cleared but the record's presence prevents resurrection on merge,
    /// per §7).
    pub tombstone: bool,
    /// Death clock — the high-water mark of every tombstone observation
    /// on this record (`docs/crypto-design.md` §11.3). Encoded as
    /// absent on the wire when zero (the never-tombstoned default).
    ///
    /// Invariants on well-formed records:
    /// - `tombstoned_at_ms ≤ last_mod_ms` always.
    /// - `tombstone == true ⇒ tombstoned_at_ms == last_mod_ms`
    ///   (a currently-tombstoned record was tombstoned at its most
    ///   recent edit).
    /// - On resurrection (live edit at `T_r > tombstoned_at_ms`):
    ///   `tombstone = false`, `last_mod_ms = T_r`,
    ///   `tombstoned_at_ms` is preserved unchanged.
    ///
    /// On merge: `merged.tombstoned_at_ms = max(local, remote)`. Drives
    /// the staleness filter that drops fields with
    /// `field.last_mod ≤ merged.tombstoned_at_ms`, making the merge
    /// associative across arbitrary tombstone histories (§11.3).
    pub tombstoned_at_ms: u64,
    /// Unknown record-level keys, preserved as parsed values per §6.3.2
    /// forward compatibility. See [`RecordField::unknown`] for the storage
    /// rationale and the encoding proviso.
    pub unknown: BTreeMap<String, UnknownValue>,
}

// `test_support` is a private module (`mod tests` held these until #556),
// so `random_record` / `TombstoneState` being `pub(crate)` inside it is not,
// by itself, enough for another file's own `#[cfg(test)] mod tests` to name
// them — module privacy in Rust is not retroactively widened by an inner
// item's visibility; the PATH SEGMENT `test_support` must itself be
// reachable from the caller, which it is not (it has no `pub` of its own).
// This re-export solves that at the `record` module's own scope, which
// sibling modules (`block`, under the same `vault` parent) CAN see.
// `#[cfg(test)]`-gated to match `mod test_support` itself: the re-export
// only needs to exist, and only compiles, when `mod test_support` does —
// i.e. only in `cargo test` builds of THIS crate. That is the whole
// mechanism (#547 Task 5 fix round 1, review finding E2): same-crate
// `#[cfg(test)]` visibility works across sibling modules once re-exported at
// a mutually visible scope; it is cross-CRATE test-only visibility
// (`core/tests/*.rs`, an external crate from `secretary-core`'s point of
// view) that needs the different `#[doc(hidden)] pub` mechanism — see
// `crate::vault::format_uuid_hyphenated` for a live example. `vault::mod` used to
// carry a second example of that mechanism, `canonical_test_api`, for
// `CanonicalMap`/`CanonicalValue`; the final whole-branch review of #547
// retired it (those types' byte-identity tests moved into an in-file
// `#[cfg(test)] mod tests` instead, and the types dropped back to
// `pub(crate)` — see `canonical/value.rs`'s module doc), so it is no longer
// an example to point to here.
//
// Placement no longer matters: `clippy::items_after_test_module` (which put
// this above an inline `mod tests { … }` in #547 fix round 1) fires only on
// an inline test module, and `mod tests;` is out of line since #556.
#[cfg(test)]
pub(crate) use test_support::{random_record, TombstoneState};

#[cfg(test)]
mod test_support;

#[cfg(test)]
mod tests;
