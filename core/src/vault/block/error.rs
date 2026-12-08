//! [`BlockError`] and its lift from the shared [`CanonicalError`].

use crate::cbor::CborFault;
use crate::crypto::aead::AeadError;
use crate::crypto::kem::KemError;
use crate::crypto::sig::SigError;
use crate::vault::canonical::CanonicalError;
use crate::vault::record::RecordError;

use super::*;

/// Errors from block header and plaintext encode / decode.
///
/// Contains both binary-header errors (e.g. [`Self::BadMagic`],
/// [`Self::Truncated`]) and CBOR-plaintext errors (e.g. [`Self::FloatRejected`],
/// [`Self::NonCanonicalEncoding`]). The two share an enum because they
/// share a typical caller (block encode / decode flows touch both halves
/// in sequence) and because keeping them split would force callers to
/// match on two enums for one logical operation.
#[derive(Debug, thiserror::Error)]
pub enum BlockError {
    /// Record-level CBOR error bubbled up from `record::decode_value`, via
    /// `take_records` (block plaintext decode). Block delegates record
    /// deserialisation to that module rather than reimplementing it; any
    /// error from that layer surfaces here unchanged. `decode_value` reads
    /// the already-parsed subtree directly rather than re-serialising it
    /// and calling [`crate::vault::record::decode`] (#547 Task 6) — same error
    /// type either way, since `decode_value` is `decode`'s own map-parsing
    /// core.
    ///
    /// DECODE-ONLY as of #547 Task 5: `crate::vault::record::encode` has no
    /// production caller in this module any more (`plaintext_to_canonical`
    /// calls the infallible `record_to_canonical` directly), so
    /// [`encode_plaintext`] can no longer return this variant — its only
    /// error sources are now the `CanonicalError`-derived variants (see the
    /// `From<CanonicalError>` impl below). Kept as one variant covering
    /// both directions anyway, matching this enum's own stated rationale
    /// (one typical caller touches both halves in sequence).
    #[error("record CBOR error: {0}")]
    Record(#[from] RecordError),

    /// `ciborium` returned an I/O or serialisation error during plaintext
    /// encode.
    ///
    /// Carries a classified [`CborFault`] rather than the upstream message:
    /// `ciborium`'s `Display` is its `Debug` form, so stringifying it copies
    /// `ser::Error::Value(String)` verbatim — a `serde` custom message that can
    /// embed the offending value (#474). The generic-source problem that
    /// originally forced a `String` (`ciborium::ser::Error<E>` is generic over
    /// the writer's I/O error, so `#[from]` does not apply) is solved by
    /// [`crate::cbor::classify_ser`] projecting to a non-generic type. Same
    /// justification as [`RecordError::CborEncode`].
    #[error("CBOR encode error: {0}")]
    CborEncode(CborFault),

    /// `ciborium` returned a parse error during plaintext decode. Carries a
    /// classified [`CborFault`] for the same reason as [`Self::CborEncode`].
    #[error("CBOR decode error: {0}")]
    CborDecode(CborFault),

    /// File magic did not match `MAGIC` (`"SECR"` big-endian, see
    /// [`crate::version::MAGIC`]).
    #[error("bad magic: expected SECR, got {found:#010x}")]
    BadMagic { found: u32 },

    /// `format_version` did not match [`crate::version::FORMAT_VERSION`].
    /// v1 readers reject foreign versions outright (no forward-compat at
    /// the binary-header layer).
    #[error("unsupported format version: {found}")]
    UnsupportedFormatVersion { found: u16 },

    /// `suite_id` did not match [`crate::version::SUITE_ID`]. Distinct
    /// from format-version mismatch because `suite_id` is per-block and a
    /// future suite (§13) might appear in a v1 vault.
    #[error("unsupported suite id: {found}")]
    UnsupportedSuiteId { found: u16 },

    /// `file_kind` did not match [`FILE_KIND_BLOCK`]. Catches mistaken
    /// attempts to parse a manifest or identity bundle as a block.
    #[error("wrong file kind: expected {expected:#06x}, got {found:#06x}")]
    WrongFileKind { found: u16, expected: u16 },

    /// Decoder ran out of input bytes mid-field. `needed` is the next
    /// chunk's expected size; `got` is the bytes remaining when the read
    /// was attempted.
    #[error("truncated input: needed {needed} bytes, got {got}")]
    Truncated { needed: usize, got: usize },

    /// Vector clock entries were not in ascending lex order by
    /// `device_uuid`. §6.1 requires sorted order on disk so the file
    /// hashes deterministically; the encoder sorts before writing and
    /// the decoder rejects unsorted input rather than silently
    /// re-sorting it.
    #[error("vector clock entries not sorted ascending by device_uuid")]
    VectorClockNotSorted,

    /// Two vector clock entries shared the same `device_uuid`. The vector
    /// clock is a per-device counter map and duplicate keys are
    /// structurally invalid (which device's counter wins?).
    #[error("vector clock contains duplicate device_uuid")]
    VectorClockDuplicateDevice,

    /// `vector_clock_count` (the u16 length prefix) did not match the
    /// number of entries that followed. A truncated input typically
    /// surfaces as [`Self::Truncated`] first; this variant catches
    /// declared lengths that the rest of the file disagrees with — a
    /// signal of intentional tampering or a buggy producer.
    #[error("vector clock count mismatch: declared {declared}, actual {actual}")]
    VectorClockCountMismatch { declared: u16, actual: usize },

    /// Cross-check between the binary header's `block_uuid` and the
    /// plaintext's `block_uuid` (§6.4 step 9) failed. Emitted by
    /// [`decrypt_block`] after a successful AEAD-decrypt and CBOR parse.
    #[error("block UUID mismatch between header and plaintext")]
    BlockUuidMismatch {
        header: [u8; BLOCK_UUID_LEN],
        plaintext: [u8; BLOCK_UUID_LEN],
    },

    /// Recipient table contained two entries with the same
    /// `recipient_fingerprint`. Per §6.2 every recipient appears exactly
    /// once. Strict reject on both encode (defensive — caller bug) and
    /// decode (tampering or buggy producer).
    #[error("duplicate recipient fingerprint in recipient table")]
    DuplicateRecipient { fingerprint: Fingerprint },

    /// Recipient table was empty. §6.2 requires the owner to always be a
    /// recipient, so a zero-recipient block is structurally invalid.
    #[error("empty recipient list (every block must have at least one recipient)")]
    EmptyRecipientList,

    /// Recipient count exceeded the u16 length-prefix limit imposed by
    /// the §6.1 wire format. `count` is the caller-supplied recipient
    /// list length.
    #[error("too many recipients: {count} (max u16::MAX)")]
    TooManyRecipients { count: usize },

    /// Recipient table arrived with entries not sorted ascending by
    /// `recipient_fingerprint`. §6.2 fixes the on-disk order; the encoder
    /// sorts before writing and the decoder rejects unsorted input rather
    /// than silently re-sorting it (mirrors the vector-clock posture).
    #[error("recipient entries not sorted ascending by recipient_fingerprint")]
    RecipientsNotSorted,

    /// A recipient entry's `hybrid_kem_ct_pq` field was not exactly
    /// [`crate::crypto::kem::ML_KEM_768_CT_LEN`] (1088) bytes. The on-disk wire
    /// form pins this length per §6.2; the in-memory [`HybridWrap`] uses
    /// `Vec<u8>` so producers can in principle build a wrong-length one
    /// in memory. Encode rejects so the wire stays well-formed.
    #[error("ML-KEM-768 ciphertext wrong length: expected {ML_KEM_768_CT_LEN}, got {found}")]
    RecipientCtPqWrongLength { found: usize },

    /// A recipient entry's `wrap_ct` (the AEAD-wrapped Block Content Key,
    /// 32-byte ciphertext + 16-byte Poly1305 tag = 48 bytes) was not
    /// exactly 48 bytes. Same shape as [`Self::RecipientCtPqWrongLength`]:
    /// the wire pins the length per §6.2 but the in-memory
    /// [`HybridWrap::ct_w`] is `Vec<u8>` so a hand-built recipient could
    /// in principle be wrong-shaped. Encode rejects so the wire stays
    /// well-formed and the §6.2 split between `wrap_ct` and `wrap_tag`
    /// is unambiguous.
    #[error("recipient wrap_ct wrong length: expected 48, got {found}")]
    RecipientCtWrongLength { found: usize },

    /// The reading user's fingerprint was not present in the block's
    /// recipient table. Per §6.4 this is a distinct UI condition ("this
    /// block is not shared with you") from corruption.
    #[error("not a recipient of this block")]
    NotARecipient { fingerprint: Fingerprint },

    /// AEAD-decrypt of the block body failed (§6.1 / §6.4 step 4–5).
    /// Position-specific: this variant is reserved for the *block body*
    /// AEAD operation. Other AEAD positions (e.g. recipient-wrap unwrap
    /// inside [`crate::crypto::kem::decap`], future manifest decrypts) get their
    /// own variants per the PR #1 review discipline — there is no
    /// blanket `From<AeadError>` impl beyond this one.
    #[error("block body AEAD failure: {0}")]
    Aead(#[from] AeadError),

    /// Hybrid-KEM encap or decap (§7) failed during [`encrypt_block`] or
    /// [`decrypt_block`]. Surfaces every §7.1 failure mode (wrong key,
    /// tampered wrap, tampered pk-bundle, wrong block UUID) as the same
    /// generic error — same discipline as [`crate::crypto::kem::KemError`].
    #[error("hybrid-KEM error: {0}")]
    Kem(#[from] KemError),

    /// Top-level plaintext CBOR item was not a map. §6.3 mandates a map
    /// at the root.
    #[error("expected top-level CBOR map for block plaintext")]
    NotAMap,

    /// A plaintext map key was not a text string. §6.3 maps use `tstr`
    /// keys throughout.
    #[error("non-string CBOR map key in block plaintext")]
    NonTextKey,

    /// A required plaintext field was absent. The payload is the §6.3
    /// CBOR key name.
    #[error("missing required field in block plaintext: {field}")]
    MissingField { field: &'static str },

    /// A plaintext field had the wrong CBOR type. `expected` describes
    /// the spec shape (e.g. `"text string"`, `"array"`).
    #[error("wrong type for block plaintext field {field}: expected {expected}")]
    WrongType {
        field: &'static str,
        expected: &'static str,
    },

    /// A 16-byte UUID field arrived with the wrong length. Currently
    /// only `block_uuid` triggers this in plaintext.
    #[error("invalid UUID for block plaintext field {field}: expected {BLOCK_UUID_LEN} bytes, got {length}")]
    InvalidUuid { field: &'static str, length: usize },

    /// An integer plaintext field's value did not fit a `u64` (or `u32`
    /// for `block_version` / `schema_version`). All numeric §6.3 block
    /// fields are unsigned.
    #[error("integer for block plaintext field {field} does not fit its declared width")]
    IntegerOverflow { field: &'static str },

    /// A plaintext map had a duplicate key. RFC 8949 §5.4 forbids
    /// duplicates; the decoder rejects them.
    ///
    /// Carries the map level and the offending entry's ordinal, never the
    /// key: this map is DECRYPTED block plaintext, so the key is user
    /// content (#474). Mirrors [`crate::vault::record::RecordError::DuplicateKey`].
    #[error("duplicate map key at entry #{} of {field}", .index + 1)]
    DuplicateKey {
        /// Which map level raised the error. A compile-time constant.
        field: &'static str,
        /// 0-based ordinal of the duplicate entry within that map.
        index: usize,
    },

    /// Floats are forbidden in v1 block plaintext (canonical CBOR rule,
    /// `docs/crypto-design.md` §6.2 #4). `field` carries the entry-point
    /// hint analogous to [`RecordError::FloatRejected`]: `"<root>"` for
    /// floats found by the top-level walker, finer-grained where the
    /// caller knows more.
    #[error("float values are not permitted in v1 block plaintext (in field {field})")]
    FloatRejected { field: &'static str },

    /// CBOR tags are forbidden in v1 block plaintext (canonical CBOR
    /// rule, `docs/crypto-design.md` §6.2 #4).
    #[error("CBOR tags are not permitted in v1 block plaintext")]
    TagRejected,

    /// The decoded plaintext byte stream was not in canonical form:
    /// re-encoding the parsed representation produced different bytes.
    /// Same set of root causes as [`RecordError::NonCanonicalEncoding`]
    /// (indefinite-length items, key disorder, non-shortest length
    /// prefixes).
    #[error("non-canonical CBOR encoding in block plaintext (e.g. indefinite-length item, key disorder, or non-shortest length)")]
    NonCanonicalEncoding,

    /// Hybrid signature sign or verify failed — for the *block-hybrid-sig
    /// position only*. §6.1 places exactly one hybrid signature on a
    /// block file (`sig_ed` + `sig_pq` immediately after `aead_tag`); this
    /// variant represents that one position. Other future signature
    /// positions (manifest sig per §10, contact-card self-sig per §6)
    /// will get their own variants per the PR #1 review-fix `97af857`
    /// discipline — there is no blanket `From<SigError>` impl beyond the
    /// `#[from]` here, which only fires inside this module.
    #[error("block signature error: {0}")]
    Sig(#[from] SigError),

    /// On-disk `sig_ed_len` (the u16 BE length prefix immediately before
    /// the Ed25519 signature bytes) was not [`ED25519_SIG_LEN`] (64).
    /// §6.1 / §14 fix the Ed25519 signature length; this variant catches
    /// both decode-side wire-format violations and (defensively) any
    /// encode-side mismatch should the upstream type alias ever change.
    #[error("sig_ed wrong length: expected {ED25519_SIG_LEN}, got {found}")]
    SigEdWrongLength { found: usize },
    /// `sig_pq_len` would not fit a u16 on encode. The §6.1 wire-format
    /// `sig_pq_len` field is u16 BE, capping the on-disk PQ signature at
    /// `u16::MAX`. ML-DSA-65 signatures are 3309 bytes so this is a
    /// defensive bound; a future suite migration to a PQ scheme with a
    /// larger signature would need a wider length field and a suite bump.
    #[error("sig_pq too long for u16 length prefix: {found}")]
    SigPqTooLong { found: usize },

    /// On-disk `sig_pq_len` was not [`crate::crypto::sig::ML_DSA_65_SIG_LEN`]
    /// (3309). §6.1 / §14 fix the ML-DSA-65 signature length under suite
    /// `secretary-v1-pq-hybrid`. Mirrors [`Self::SigEdWrongLength`]: a
    /// wire-format length violation is a parse error, not a sign / verify
    /// failure, and gets its own variant rather than being collapsed into
    /// [`Self::Sig`] (same discipline as the Task 4 fix `7fa9a7b` that
    /// introduced [`Self::RecipientCtWrongLength`] rather than reusing
    /// [`Self::Aead`]).
    #[error(
        "sig_pq wrong length: expected {}, got {found}",
        crate::crypto::sig::ML_DSA_65_SIG_LEN
    )]
    SigPqWrongLength { found: usize },

    /// On-disk `author_fingerprint` did not match the expected sender's
    /// fingerprint passed to [`decrypt_block`] (§6.4 step 6). Distinct
    /// from corruption and from signature-verify failure: this means the
    /// block claims a different author than the caller is expecting,
    /// which the UI should surface as "wrong sender" rather than as
    /// "tampered file".
    #[error("author fingerprint mismatch: expected {expected:02x?}, found {found:02x?}")]
    AuthorFingerprintMismatch {
        expected: Fingerprint,
        found: Fingerprint,
    },

    /// [`decode_block_file`] found bytes after the trailing signature
    /// suffix. The §6.1 file format has a fixed-length suffix; any bytes
    /// after `sig_pq` are corruption (or wire-format extension by a
    /// future suite that the v1 reader does not understand). Strict
    /// reject — the v1 spec defines no forward-compat trailing fields.
    #[error("trailing bytes after signature suffix: {count}")]
    TrailingBytes { count: usize },

    /// `crate::vault::canonical::to_canonical_vec`'s pre-reserved output
    /// buffer (sized from `CanonicalMap::size_bound`, not
    /// `encode_canonical_map`'s `cbor_size_bound` — the two are different
    /// formulas over different input shapes; block's own plaintext encode
    /// uses `to_canonical_vec` as of #547 Task 5) needed more bytes than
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
    /// its own map; the key itself is never carried, because block-level keys are
    /// decrypted plaintext (#474).
    #[error("canonical CBOR encode rejected a duplicate map key at entry {index}")]
    CanonicalDuplicateKey { index: usize },
}

/// Lift a `CanonicalError` from the shared
/// `crate::vault::canonical` helpers into the block-layer error
/// surface, preserving the pre-extraction variant shape verbatim. The
/// public [`BlockError`] surface stays bit-identical to its
/// pre-refactor shape so existing pattern-matches on
/// [`BlockError::FloatRejected`] / [`BlockError::TagRejected`] /
/// [`BlockError::CborEncode`] keep matching after the helpers were
/// pulled out into the shared module. The `field` hint on
/// `CanonicalError::TagRejected` is intentionally discarded here because
/// the original `BlockError::TagRejected` did not carry one — the
/// `From` is a behaviour-preserving bridge, not a surface enrichment.
///
/// That "bit-identical" claim is no longer exactly true, and deliberately
/// so: the surface has since gained exactly one variant beyond the
/// pre-refactor shape, [`BlockError::CanonicalSizeBoundExceeded`], because
/// `CanonicalError::CapacityBoundExceeded` did not exist before this
/// module did (see its doc). `BlockError` is not `#[non_exhaustive]`, so
/// this is a real, compiler-checked surface change, not a documentation
/// gap — unlike [`RecordError`]'s sibling impl in `record.rs`, nothing
/// elsewhere in the crate matches `BlockError`'s variants
/// exhaustively (`VaultError::Block` wraps the whole enum via `#[from]`),
/// so no other call site needed updating; a full `cargo build --release
/// --workspace --tests` after adding the variant confirms it.
impl From<CanonicalError> for BlockError {
    fn from(e: CanonicalError) -> Self {
        match e {
            CanonicalError::CborEncode(fault) => BlockError::CborEncode(fault),
            CanonicalError::FloatRejected { field } => BlockError::FloatRejected { field },
            CanonicalError::TagRejected { .. } => BlockError::TagRejected,
            CanonicalError::CapacityBoundExceeded { actual, bound } => {
                BlockError::CanonicalSizeBoundExceeded { actual, bound }
            }
            CanonicalError::DuplicateKey { index } => BlockError::CanonicalDuplicateKey { index },
        }
    }
}

#[cfg(test)]
mod tests;
