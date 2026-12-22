//! Block file format: binary header (`docs/vault-format.md` §6.1),
//! recipient table (§6.2), AEAD body (§6.1 + §6.3), trailing hybrid
//! signature suffix (§6.1 / §8), and the on-disk [`BlockFile`] composite.
//!
//! This module ships these pieces:
//!
//! 1. [`BlockHeader`] / [`encode_header`] / [`decode_header`] — the
//!    fixed-format big-endian byte layout at the start of a block file
//!    (bytes from `magic` through the end of `vector_clock_entries`).
//!    [`decode_header`] returns the unconsumed bytes after the vector
//!    clock so the recipient-table decoder can pick up from there.
//!
//! 2. [`RecipientWrap`] / [`encode_recipient_table`] /
//!    [`decode_recipient_table`] — the §6.2 recipient table (1208 bytes
//!    per entry) wrapping a per-recipient hybrid-KEM ciphertext over the
//!    Block Content Key. Recipients are sorted ascending by fingerprint
//!    on encode and rejected if unsorted on decode (mirroring the vector
//!    clock invariant).
//!
//! 3. [`BlockPlaintext`] / [`encode_plaintext`] / [`decode_plaintext`] —
//!    the canonical-CBOR document that lives inside `aead_ct` (§6.3).
//!    Record CBOR shape is delegated to `super::record` — its
//!    `record_to_canonical` on encode (embedded inline, #547 Task 5), and
//!    `record::decode_value` on decode (reads the already-parsed subtree
//!    directly, #547 Task 6; the byte-level canonicality re-check
//!    [`crate::vault::record::decode`] itself performs is instead subsumed by this
//!    module's own whole-plaintext re-encode-and-compare); this module only
//!    owns the block-level framing (`block_version`, `block_uuid`,
//!    `block_name`, `schema_version`, the records array, and forward-compat
//!    unknowns).
//!
//! 4. [`BlockFile`] / [`encode_block_file`] / [`decode_block_file`] /
//!    [`encrypt_block`] / [`decrypt_block`] — the on-disk composite
//!    type (header + recipients + AEAD body + trailing hybrid signature
//!    suffix) and the high-level encrypt and decrypt orchestrators.
//!    The signature suffix is `author_fingerprint (16) || sig_ed_len (u16
//!    BE) || sig_ed (64) || sig_pq_len (u16 BE) || sig_pq` per §6.1.
//!    The signed message is the bytes from `magic` through `aead_tag`
//!    inclusive, with the role-tag prefix [`crate::crypto::kdf::TAG_BLOCK_SIG`]
//!    added by [`crate::crypto::sig::sign`] (and stripped by
//!    [`crate::crypto::sig::verify`]).
//!
//! The §6.4 step 9 cross-check (`plaintext.block_uuid == header.block_uuid`)
//! is enforced by [`decrypt_block`]. [`BlockError::BlockUuidMismatch`]
//! surfaces a header-vs-plaintext mismatch as a typed error distinct from
//! corruption. Likewise [`BlockError::AuthorFingerprintMismatch`]
//! surfaces a §6.4 step 6 cross-check between the on-disk
//! `author_fingerprint` and the expected sender's fingerprint.
//!
//! ## Canonical CBOR (plaintext only)
//!
//! [`encode_plaintext`] and [`decode_plaintext`] follow the same
//! deterministic encoding profile as [`super::record`]: RFC 8949 §4.2.1
//! with no floats, no tags, no indefinite-length items, no duplicate map
//! keys, and a strict re-encode-and-compare canonical-input gate. See
//! `docs/crypto-design.md` §6.2 for the rule set and [`super::record`]'s
//! module documentation for the rationale of each rule.
//!
//! Forward compatibility (§6.3.2) preserves unknown top-level keys
//! verbatim into [`BlockPlaintext::unknown`]. Unknown keys *inside* a
//! record are handled by [`super::record`].
//!
//! ## Binary header (no forward-compat mechanism)
//!
//! [`BlockHeader`]'s byte layout is rigid per §6.1; it has no
//! forward-compat extension bytes. Length-prefixed fields are limited to
//! what §6.1 spells out (currently just the vector clock). Any change to
//! the header shape requires a `format_version` bump, which v1 readers
//! reject (see [`BlockError::UnsupportedFormatVersion`]).
//!
//! ## Layout (#563)
//!
//! - `error.rs` — [`BlockError`] and its `From<CanonicalError>` lift.
//! - `header.rs` — the §6.1 binary header and §6.2 recipient table codecs,
//!   plus the big-endian byte readers, three of them shared with `file.rs`.
//! - `plaintext.rs` — the §6.3 canonical-CBOR plaintext codec.
//! - `file.rs` — the AEAD body section, the signature suffix, and the
//!   whole-[`BlockFile`] wire codec.
//! - `seal.rs` — [`encrypt_block`], [`decrypt_block`] and
//!   [`verify_block_signature`].

mod error;
mod file;
mod header;
mod plaintext;
mod seal;
pub use error::BlockError;
pub use file::{decode_block_file, encode_block_file};
pub use header::{decode_header, decode_recipient_table, encode_header, encode_recipient_table};
pub use plaintext::{decode_plaintext, encode_plaintext};
pub use seal::{decrypt_block, encrypt_block, verify_block_signature};

use std::collections::BTreeMap;

use crate::crypto::aead::AEAD_TAG_LEN;
use crate::crypto::kem::{self, HybridWrap, ML_KEM_768_CT_LEN, X25519_PK_LEN};
use crate::crypto::sig::{HybridSig, ED25519_SIG_LEN};
use crate::identity::fingerprint::Fingerprint;

use super::record::{Record, UnknownValue, RECORD_UUID_LEN};

/// File-kind identifier for block files (`docs/vault-format.md` §6.1 line
/// 264; `docs/crypto-design.md` §14 lists the per-file-type kind table).
pub const FILE_KIND_BLOCK: u16 = 0x0003;

/// Vector clock entry on-the-wire size: 16-byte device UUID + u64 counter.
const VECTOR_CLOCK_ENTRY_LEN: usize = 16 + 8;

/// Fixed prefix size of [`BlockHeader`] up to and including `last_mod_ms`.
/// `magic` (4) + `format_version` (2) + `suite_id` (2) + `file_kind` (2) +
/// `vault_uuid` (16) + `block_uuid` (16) + `created_at_ms` (8) +
/// `last_mod_ms` (8) = 58 bytes.
const HEADER_PREFIX_LEN: usize = 4 + 2 + 2 + 2 + 16 + 16 + 8 + 8;

const KEY_BLOCK_VERSION: &str = "block_version";
const KEY_BLOCK_UUID: &str = "block_uuid";
const KEY_BLOCK_NAME: &str = "block_name";
const KEY_SCHEMA_VERSION: &str = "schema_version";
const KEY_RECORDS: &str = "records";

/// UUID byte length. Same value as [`super::record::RECORD_UUID_LEN`]; re-exported
/// here so callers don't have to reach into `record` for the block UUID.
pub const BLOCK_UUID_LEN: usize = RECORD_UUID_LEN;

/// One vector clock entry: a per-device monotonic counter (`docs/vault-format.md`
/// §6.1, `docs/crypto-design.md` §10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VectorClockEntry {
    /// 16-byte device UUID. Stable per device across vault lifetime.
    pub device_uuid: [u8; 16],
    /// Monotonically increasing per-device write counter.
    pub counter: u64,
}

/// Block file binary header (`docs/vault-format.md` §6.1, partial — bytes
/// from `magic` through the end of `vector_clock_entries`).
///
/// Fields after the vector clock (`recipient_count`, `recipient_entries`,
/// `aead_nonce`, `aead_ct_len`, `aead_ct`, `aead_tag`, `author_fingerprint`,
/// signature suffix) are modelled by [`BlockFile`] which wraps this header
/// alongside the recipient table, AEAD body, and the trailing hybrid
/// signature suffix.
///
/// All multi-byte integers are big-endian on disk per §6.1 / §14.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeader {
    /// File magic — must equal [`crate::version::MAGIC`].
    pub magic: u32,
    /// Format version — must equal [`crate::version::FORMAT_VERSION`].
    pub format_version: u16,
    /// Cipher-suite id — must equal [`crate::version::SUITE_ID`] for
    /// `secretary-v1-pq-hybrid`.
    pub suite_id: u16,
    /// File kind — must equal [`FILE_KIND_BLOCK`].
    pub file_kind: u16,
    /// 16-byte vault UUID; identifies the source vault for sharing
    /// exports (§6.1 line 265).
    pub vault_uuid: [u8; 16],
    /// 16-byte block UUID; cross-checked against
    /// [`BlockPlaintext::block_uuid`] on read (§6.4 step 9).
    pub block_uuid: [u8; 16],
    /// Block creation timestamp, Unix milliseconds.
    pub created_at_ms: u64,
    /// Last-modification timestamp at the block level, Unix milliseconds.
    pub last_mod_ms: u64,
    /// Per-device vector clock for this block. Encoded sorted ascending
    /// by `device_uuid`; the encoder sorts before writing, the decoder
    /// rejects unsorted input.
    pub vector_clock: Vec<VectorClockEntry>,
}

/// Block plaintext — the canonical CBOR document inside `aead_ct`
/// (`docs/vault-format.md` §6.3).
///
/// Numeric widths chosen per §14 / §6.3:
///
/// - `block_version`: u32. §6.3 specifies the value `1`; v1 fits in any
///   width and §14 does not pin a wider type. u32 mirrors `schema_version`
///   for symmetry.
/// - `schema_version`: u32, same rationale.
///
/// Records are not stored as raw CBOR `Value`s here; they are typed
/// [`Record`]s built by `record::decode_value` on the decode side — it
/// reads the record subtree directly out of this block's own parsed tree
/// rather than re-serialising it and calling [`crate::vault::record::decode`]
/// (#547 Task 6), the same "no per-record byte round-trip" property the
/// next paragraph describes for the encode direction. On encode, each
/// record's canonical map is embedded directly via
/// `record_to_canonical` — the same borrowing helper
/// [`crate::vault::record::encode`] itself calls — nested straight into this
/// block's own canonical map (`plaintext_to_canonical`); there is no
/// per-record byte serialise-then-reparse step (#547 Task 5). Note that
/// this calls `record_to_canonical` directly, **not**
/// `super::record::encode`: a future validation or wipe step added inside
/// `record::encode` itself (as opposed to inside `record_to_canonical`,
/// which both paths share) would NOT run on the block save path. (We
/// can't hand `Record` directly to ciborium because `Record` has its own
/// canonical-encoding rules that ciborium's generic serde path would not
/// respect — that's why a typed-to-canonical conversion step exists at
/// all, on both the block and record layers.)
#[derive(Debug, Clone, PartialEq)]
pub struct BlockPlaintext {
    /// Reserved for future incompatible block-body changes (§6.3 line
    /// 319). v1 emits `1`.
    pub block_version: u32,
    /// 16-byte block UUID; cross-checked against
    /// [`BlockHeader::block_uuid`] (§6.4 step 9).
    pub block_uuid: [u8; BLOCK_UUID_LEN],
    /// User-visible block label (§6.3 line 321). Empty string is
    /// permitted; the spec sets no length cap for v1.
    pub block_name: String,
    /// Record schema version (§6.3 line 322). v1 emits `1`.
    pub schema_version: u32,
    /// Records contained in this block. Encoded order matches in-memory
    /// order (the §6.3 schema models `records` as an ordered array).
    pub records: Vec<Record>,
    /// Forward-compat: top-level CBOR keys not recognised by this version
    /// are preserved as parsed values and re-emitted unchanged (§6.3.2):
    /// structure, entry order and repeated keys survive, while an
    /// encoding-level departure inside a subtree is rejected on decode.
    /// Stored in a [`BTreeMap`] for deterministic iteration; the
    /// canonical-CBOR sort decides the wire order.
    pub unknown: BTreeMap<String, UnknownValue>,
}

/// Per-recipient hybrid-KEM wrap as it appears in the §6.2 recipient
/// table.
///
/// Pairs the 16-byte [`Fingerprint`] (the recipient's contact-card short
/// id, used to look up the right entry on read) with the four-field
/// [`HybridWrap`] produced by [`crate::crypto::kem::encap`].
///
/// Wire form is [`RECIPIENT_ENTRY_LEN`] (1208) bytes per §6.2:
///
/// ```text
/// recipient_fingerprint (16)
/// hybrid_kem_ct_x       (32)         ; wrap.ct_x
/// hybrid_kem_ct_pq      (1088)       ; wrap.ct_pq (must be exactly 1088)
/// wrap_nonce            (24)         ; wrap.nonce_w
/// wrap_ct               (32)         ; first 32 bytes of wrap.ct_w
/// wrap_tag              (16)         ; trailing 16 bytes of wrap.ct_w
/// ```
///
/// In memory we keep `wrap.ct_w` as one 48-byte buffer (matching
/// [`HybridWrap`]); the wire layout is only assembled at encode time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientWrap {
    /// 16-byte recipient contact-card fingerprint (§6.1).
    pub recipient_fingerprint: Fingerprint,
    /// The four-field hybrid-KEM wrap (§7) produced by
    /// [`crate::crypto::kem::encap`].
    pub wrap: HybridWrap,
}

/// Recipient public-key handle for [`encrypt_block`].
///
/// Borrows from the caller (no copies of the 1184-byte ML-KEM-768 public
/// key) and mirrors the parameter shape of [`crate::crypto::kem::encap`]: the
/// canonical `pk_bundle` bytes plus the parsed X25519 / ML-KEM-768 public
/// keys. The [`Fingerprint`] is the recipient's contact-card short id —
/// the same value that lands in [`RecipientWrap::recipient_fingerprint`]
/// on the wire.
#[derive(Debug)]
pub struct RecipientPublicKeys<'a> {
    /// 16-byte recipient contact-card fingerprint (§6.1).
    pub fingerprint: Fingerprint,
    /// Canonical CBOR pk-bundle bytes for the recipient's contact card,
    /// fed into the §7 HKDF combiner.
    pub pk_bundle: &'a [u8],
    /// Recipient's X25519 public key.
    pub x25519_pk: &'a kem::X25519Public,
    /// Recipient's ML-KEM-768 public (encapsulation) key.
    pub ml_kem_768_pk: &'a kem::MlKem768Public,
}

/// On-disk block file representation (`docs/vault-format.md` §6.1).
///
/// Wraps the header (§6.1), recipient table (§6.2), AEAD body section
/// (§6.1, `aead_nonce` / `aead_ct` / `aead_tag`), and the trailing hybrid
/// signature suffix (§6.1, `author_fingerprint` plus the
/// length-prefixed `sig_ed` / `sig_pq` pair).
///
/// [`BlockPlaintext`] is the *opened* (decrypted) form of the body;
/// [`BlockFile`] is the on-disk form. They are intentionally distinct
/// types: a [`BlockFile`] never holds plaintext, and [`encrypt_block`] /
/// [`decrypt_block`] are the only conversion paths between the two.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockFile {
    /// Binary header (§6.1, bytes from `magic` through end of
    /// `vector_clock_entries`).
    pub header: BlockHeader,
    /// Recipient table (§6.2). Stored sorted ascending by
    /// `recipient_fingerprint` (the encode/decode roundtrip enforces this).
    pub recipients: Vec<RecipientWrap>,
    /// 24-byte XChaCha20 nonce for the body AEAD.
    pub aead_nonce: [u8; 24],
    /// AEAD ciphertext of the canonical-CBOR plaintext (§6.3), *without*
    /// the trailing 16-byte Poly1305 tag. The tag is held separately
    /// because §6.1 splits them on the wire (`aead_ct` is variable-length,
    /// `aead_tag` is a fixed 16-byte field). Length equals the plaintext
    /// length.
    pub aead_ct: Vec<u8>,
    /// 16-byte Poly1305 authentication tag for the body AEAD.
    pub aead_tag: [u8; AEAD_TAG_LEN],
    /// 16-byte fingerprint of the block author's contact card (§6.1).
    /// Cross-checked against the expected sender on read
    /// ([`BlockError::AuthorFingerprintMismatch`]).
    pub author_fingerprint: Fingerprint,
    /// Hybrid (Ed25519 + ML-DSA-65) signature over the bytes from `magic`
    /// through `aead_tag` inclusive, with the [`crate::crypto::sig::SigRole::Block`] role tag
    /// prepended internally by [`crate::crypto::sig::sign`] (§8 / §6.5
    /// step 7). Verified before hybrid-decap on read (§6.4 step 6–7).
    pub sig: HybridSig,
}

/// Wire-form byte length of one recipient table entry (§6.2): exactly
/// 16 + 32 + 1088 + 24 + 32 + 16 = 1208.
pub const RECIPIENT_ENTRY_LEN: usize =
    16 + X25519_PK_LEN + ML_KEM_768_CT_LEN + 24 + 32 + AEAD_TAG_LEN;

const _: () = {
    // Spec-conformance assertion: §6.2 fixes 1208 bytes per entry. Any
    // change to one of the size constants this expression sums must be
    // matched by a §6.2 spec amendment.
    assert!(RECIPIENT_ENTRY_LEN == 1208);
};

const _: () = {
    // Spec-conformance assertion: §6.1 / §14 pin the Ed25519 signature
    // length at 64 bytes; the wire `sig_ed_len` field declares the same
    // value. Any future widening of [`ED25519_SIG_LEN`] in
    // `crypto::sig` would invalidate the §6.1 wire format and must
    // surface as a loud compile failure here, mirroring the
    // `RECIPIENT_ENTRY_LEN` assertion.
    assert!(ED25519_SIG_LEN == 64);
};

const _: () = {
    // Spec-conformance assertion: §6.1 / §14 pin the ML-DSA-65 signature
    // length at 3309 bytes under suite v1 (`secretary-v1-pq-hybrid`,
    // §1.3 / FIPS 204). decode_signature_suffix length-checks the wire
    // sig_pq_len against this constant; if the upstream value ever
    // shifts, this assertion catches it before runtime.
    assert!(crate::crypto::sig::ML_DSA_65_SIG_LEN == 3309);
};

const _: () = {
    // Spec-conformance assertion: §6.1 vector_clock entry layout is
    // (device_uuid: 16) || (counter: u64 = 8) = 24 bytes. The encoder
    // writes per-entry length unconditionally; pinning it here guards
    // against an inadvertent shape change.
    assert!(VECTOR_CLOCK_ENTRY_LEN == 24);
};

const _: () = {
    // Spec-conformance assertion: §6.1 fixed-size header prefix is
    // magic(4) + format_version(2) + suite_id(2) + file_kind(2) +
    // vault_uuid(16) + block_uuid(16) + created_at_ms(8) +
    // last_mod_ms(8) = 58 bytes, before the variable vector_clock
    // section begins. Encoder pre-allocates against this; pinning here
    // guards against silent header growth.
    assert!(HEADER_PREFIX_LEN == 58);
};
