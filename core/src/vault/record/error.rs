//! [`RecordError`] and its lift from the shared [`CanonicalError`].

use crate::cbor::CborFault;

use crate::vault::canonical::CanonicalError;

use super::RECORD_UUID_LEN;

/// Errors from record CBOR encode and decode.
#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    /// `ciborium` returned an I/O or serialisation error during encode.
    ///
    /// Carries a classified [`CborFault`] rather than the upstream message:
    /// `ciborium`'s `Display` is its `Debug` form, so stringifying it copies
    /// `ser::Error::Value(String)` verbatim — a `serde` custom message that can
    /// embed the offending value (#474). The generic-source problem that
    /// originally forced a `String` (`ciborium::ser::Error<E>` is generic over
    /// the writer's I/O error, so `#[from]` does not apply) is solved by
    /// [`crate::cbor::classify_ser`] projecting to a non-generic type.
    #[error("CBOR encode error: {0}")]
    CborEncode(CborFault),

    /// `ciborium` returned a parse error during decode (e.g. truncated
    /// input, type mismatch at the byte level). Carries a classified
    /// [`CborFault`] for the same reason as [`Self::CborEncode`].
    #[error("CBOR decode error: {0}")]
    CborDecode(CborFault),

    /// Top-level CBOR item was not a map. Records and field values are
    /// always maps in §6.3.
    #[error("expected top-level CBOR map")]
    NotAMap,

    /// A map key was not a text string. §6.3 maps use `tstr` keys
    /// throughout.
    #[error("non-string CBOR map key")]
    NonTextKey,

    /// A required field was absent from the parsed CBOR map. The payload
    /// is the §6.3 CBOR key name (e.g. `"record_uuid"`, `"fields"`) so
    /// errors stay machine-readable.
    #[error("missing required field: {field}")]
    MissingField { field: &'static str },

    /// A field had the wrong CBOR type. `expected` describes the spec
    /// shape (e.g. `"text string"`, `"unsigned integer"`, `"array"`).
    #[error("wrong type for field {field}: expected {expected}")]
    WrongType {
        field: &'static str,
        expected: &'static str,
    },

    /// A 16-byte UUID field arrived with the wrong length. `field` is the
    /// §6.3 CBOR key name; `length` is the byte count actually seen on
    /// the wire.
    #[error("invalid UUID for {field}: expected {RECORD_UUID_LEN} bytes, got {length}")]
    InvalidUuid { field: &'static str, length: usize },

    /// An integer field's value did not fit a `u64`. §6.3 timestamps and
    /// counters are all unsigned 64-bit.
    #[error("integer for field {field} does not fit u64")]
    IntegerOverflow { field: &'static str },

    /// A duplicate map key appeared. RFC 8949 §5.4 forbids duplicates in
    /// canonical input.
    ///
    /// This said the codebase "enforces this on every CBOR map we parse"
    /// until the #575 review, which is false in two ways. Enforcement
    /// covers the levels a decoder parses STRUCTURALLY — three here
    /// (`<record>`, `fields`, `<field>`), one in `block.rs`, and, as of
    /// #568, the manifest's top level — while four nested manifest
    /// parsers still silently last-win (#573). And NO decoder looks
    /// inside a forward-compat `unknown` subtree, which is an
    /// arbitrary-depth CBOR map stored as its parsed value: the checks that
    /// reach a decoded unknown subtree are `decode`'s whole-body
    /// well-formedness walk (#641), `reject_floats_and_tags` and the
    /// record-level re-encode-and-compare, and that comparison catches an
    /// encoding-level departure there but not a repeated key, because
    /// `ciborium::Value::Map` is an ordered `Vec` of pairs: no sorting or
    /// de-duplication happens on the way in or out, so a repeated key
    /// survives the round trip in its arrival order and re-encodes
    /// byte-identically. (An earlier version of this sentence said
    /// duplicate keys "sort adjacently", which describes a sort that does
    /// not occur; the ordered-`Vec` property is the real mechanism, and is
    /// the one `manifest/decode/mod.rs` and `manifest/decode/tests/shapes.rs`
    /// state.)
    ///
    /// Carries the map LEVEL and the offending entry's ordinal, never the
    /// key itself: at the `"fields"` level the key is a decrypted user field
    /// name, which must never reach a log, a crash reporter, or a platform
    /// UI (#474). Same discipline as
    /// [`crate::unlock::mnemonic::MnemonicError::UnknownWord`], which
    /// carries a word index rather than the word.
    ///
    /// `field` identifies which map raised it — `"<record>"` (record-level
    /// map), `"fields"` (the record's field map), or `"<field>"` (a single
    /// field's map) — following the coarse entry-point-hint convention
    /// already used by [`Self::FloatRejected`]. `index` is 0-based and
    /// rendered 1-based.
    #[error("duplicate map key at entry #{} of {field}", .index + 1)]
    DuplicateKey {
        /// Which map level raised the error. A compile-time constant.
        field: &'static str,
        /// 0-based ordinal of the duplicate entry within that map.
        index: usize,
    },

    /// Floats are forbidden in v1 records (canonical CBOR rule, §6.2 #4).
    /// `field` is `"<root>"` for floats found inside a record decoded via
    /// [`decode`](fn@super::decode), or `"<unknown>"` for floats found inside
    /// a value parsed via
    /// [`UnknownValue::from_canonical_cbor`](super::UnknownValue::from_canonical_cbor).
    /// The walker does not thread per-key hints into nested subtrees, so
    /// the field hint is coarse-grained: it identifies which entry-point
    /// caught the violation, not which §6.3 key's subtree contained it.
    #[error("float values are not permitted in v1 records (in field {field})")]
    FloatRejected { field: &'static str },

    /// CBOR tags are forbidden in v1 records (canonical CBOR rule,
    /// §6.2 #4). All v1 byte / text strings are untagged.
    #[error("CBOR tags are not permitted in v1 records")]
    TagRejected,

    /// The decoded byte stream was not in canonical form: re-encoding the
    /// parsed representation produced different bytes. Most commonly
    /// caused by:
    ///
    /// - Indefinite-length maps, arrays, byte strings or text strings
    ///   (§6.2 rule 4 — `ciborium`'s `Value` reader normalises these to
    ///   definite-length on parse, so the only signal is the re-encode
    ///   diverging from the input).
    /// - Map keys not in canonical bytewise lexicographic order.
    /// - Non-shortest-form integer or length prefixes.
    ///
    /// The variant name highlights the most common cause; the doc above
    /// covers the full set.
    #[error("non-canonical CBOR encoding (e.g. indefinite-length item, key disorder, or non-shortest length)")]
    NonCanonicalEncoding,

    /// `crate::vault::canonical::to_canonical_vec`'s pre-reserved output
    /// buffer (sized from `CanonicalMap::size_bound`, not
    /// `encode_canonical_map`'s `cbor_size_bound` — the two are different
    /// formulas over different input shapes) needed more bytes than
    /// expected (lifted from `CanonicalError::CapacityBoundExceeded`, an
    /// internal `pub(crate)` type not reachable from public docs). This is
    /// a post-hoc tripwire for a future `ciborium::Value` variant the size
    /// bound cannot name, not a routine error path.
    #[error("canonical CBOR encode exceeded its reserved size bound ({actual} > {bound})")]
    CanonicalSizeBoundExceeded { actual: usize, bound: usize },

    /// The in-memory value handed to `to_canonical_vec` carried the same
    /// CBOR map key twice, so encoding it would have produced an
    /// **ambiguous** body (#586). Lifted from
    /// `CanonicalError::DuplicateKey`, which lives in a `pub(crate)` module
    /// and so is not reachable from public docs. (The type itself is
    /// declared `pub`; it is the MODULE that is crate-private. The
    /// neighbouring `CanonicalSizeBoundExceeded` doc has the same slip,
    /// pre-dating this variant.)
    ///
    /// Distinct from [`Self::DuplicateKey`], which is the DECODE-side
    /// condition — "the bytes you gave me repeat a key". This one says
    /// "the value you asked me to encode repeats one", which is a caller
    /// bug rather than a corrupt input, and reaching it means a signature
    /// over an ambiguous body was prevented rather than produced.
    ///
    /// `index` is the duplicate's ordinal in canonical sort order within
    /// its own map; the key itself is never carried, because record field names are
    /// decrypted plaintext (#474).
    #[error("canonical CBOR encode rejected a duplicate map key at entry {index}")]
    CanonicalDuplicateKey { index: usize },
}

/// Lift a `CanonicalError` from the shared
/// `crate::vault::canonical` helpers into the record-layer error
/// surface, preserving the pre-extraction variant shape verbatim. The
/// public [`RecordError`] surface stays bit-identical to its
/// pre-refactor shape so that existing pattern-matches on
/// [`RecordError::FloatRejected`] / [`RecordError::TagRejected`] /
/// [`RecordError::CborEncode`] keep matching after the helpers were
/// pulled out into the shared module. The `field` hint on
/// `CanonicalError::TagRejected` is intentionally discarded here because
/// the original `RecordError::TagRejected` did not carry one — the
/// `From` is a behaviour-preserving bridge, not a surface enrichment.
///
/// That "bit-identical" claim is no longer exactly true, and deliberately
/// so: the surface has since gained exactly one variant beyond the
/// pre-refactor shape, [`RecordError::CanonicalSizeBoundExceeded`],
/// because `CanonicalError::CapacityBoundExceeded` did not exist before
/// this module did (see its doc). `RecordError` is not `#[non_exhaustive]`,
/// so this is a real, compiler-checked surface change, not a documentation
/// gap: `manifest/decode/extract.rs`'s `record_error_to_cbor_fault` (in
/// `manifest.rs` until #564) — an exhaustive match
/// over every `RecordError` variant with no wildcard, by design — needed
/// (and got) a matching arm added in the same commit that added this
/// variant.
impl From<CanonicalError> for RecordError {
    fn from(e: CanonicalError) -> Self {
        match e {
            CanonicalError::CborEncode(fault) => RecordError::CborEncode(fault),
            CanonicalError::FloatRejected { field } => RecordError::FloatRejected { field },
            CanonicalError::TagRejected { .. } => RecordError::TagRejected,
            CanonicalError::CapacityBoundExceeded { actual, bound } => {
                RecordError::CanonicalSizeBoundExceeded { actual, bound }
            }
            CanonicalError::DuplicateKey { index } => RecordError::CanonicalDuplicateKey { index },
        }
    }
}
