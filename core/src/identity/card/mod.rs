//! Contact Card (`docs/crypto-design.md` §6).
//!
//! A Contact Card is the public, self-signed CBOR record a user shares to
//! identify themselves to others. It carries the four public keys (X25519,
//! ML-KEM-768, Ed25519, ML-DSA-65) plus a contact UUID, display name, and a
//! creation timestamp; the two self-signature fields commit the rest of the
//! card under §8's hybrid-signature construction with role
//! [`crate::crypto::sig::SigRole::Card`].
//!
//! ## Canonical CBOR encoding
//!
//! §6 specifies the wire form as a CBOR map. Both the self-signature
//! ([`ContactCard::signed_bytes`]) and the fingerprint
//! ([`super::fingerprint::fingerprint`]) commit to *bytes*, not to a logical
//! record, so the encoding has to be deterministic: the same logical card
//! must always produce the same bytes across implementations. The rules are
//! the deterministic-encoding profile of **RFC 8949 §4.2.1** (also restated
//! as `docs/crypto-design.md` §6.2):
//!
//! 1. **Map shape** — the card is encoded as a CBOR map with text-string
//!    keys, never an array. (This is the §6 wire form.)
//! 2. **Map keys sorted bytewise lexicographically by their canonical
//!    encoded form.** For the all-tstr keys in this spec, that reduces to:
//!    shorter keys first; among keys of equal length, bytewise UTF-8
//!    compare. A consumer passing `canonical=True` to a conformant CBOR
//!    encoder (e.g., Python `cbor2`) produces bit-identical bytes — which
//!    is what `canonical_cbor_byte_kat` cross-verifies. The §6 spec listing
//!    order is descriptive of *which* fields exist, not normative for byte
//!    order.
//! 3. **Shortest-form lengths and integers.** Every length prefix and every
//!    integer is encoded in CBOR's shortest valid form. `ciborium`'s default
//!    `Value` serializer already enforces this for both.
//! 4. **Definite-length, no tags, no floats, no indefinite-length items.**
//! 5. **Duplicate keys** — rejected on parse (RFC 8949 §5.4).
//!
//! ## Strict canonical-input rule
//!
//! [`ContactCard::from_canonical_cbor`] rejects any input that is not in the
//! RFC 8949 §4.2.1 canonical form (key order, shortest-form lengths,
//! definite-length items, no tags/floats). The §6.1 fingerprint commits to
//! bytes — accepting non-canonical input would silently desynchronize a
//! peer's published fingerprint from a locally-recomputed one (parse →
//! re-canonicalize → fingerprint differs). Producers must canonicalize on
//! the way out; consumers must re-canonicalize on the way in only by
//! refusing input that wasn't already canonical.
//!
//! ## Field naming
//!
//! The Rust struct field `created_at_ms` carries `u64` Unix-millisecond
//! timestamps; the CBOR map key in §6 is `"created_at"`. The struct name
//! is more descriptive of the unit; the CBOR key follows the spec.

use crate::cbor::CborFault;
use crate::crypto::sig::{
    self, Ed25519Public, Ed25519Secret, Ed25519Sig, HybridSig, MlDsa65Public, MlDsa65Secret,
    MlDsa65Sig, SigError, SigRole,
};
use crate::vault::canonical::CanonicalError;

mod decode;
mod encode;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Current Contact Card schema version. v1 vaults pin this to 1.
pub const CARD_VERSION_V1: u8 = 1;

/// X25519 public-key length, in bytes (§14). Re-exported here for the card
/// struct's invariants — keeps callers from importing across module
/// boundaries when they only need the card.
pub const X25519_PK_LEN: usize = 32;

/// ML-KEM-768 public-key length, in bytes (§14).
pub const ML_KEM_768_PK_LEN: usize = 1184;

/// Contact UUID length, in bytes (§14).
pub const CONTACT_UUID_LEN: usize = 16;

/// Cap on `display_name` byte length, enforced symmetrically on both
/// encode and decode. The DoS motivation lives on the decode side — the
/// card arrives via `contacts/{uuid}.card` files that may originate from
/// an untrusted peer over sync, and a multi-GB `display_name` would OOM
/// the recipient before any signature check runs. The encode-side check
/// is defense-in-depth: it stops local code from persisting a card that
/// no peer (and not even the writer on next read) could ever decode. The
/// cap is generous (4 KiB of UTF-8 fits any realistic personal or
/// organisation name in any script); UI / vault-config callers may apply
/// tighter caps for display purposes.
pub const MAX_DISPLAY_NAME_BYTES: usize = 4096;

// CBOR map keys (§6). String literals only used here; centralised so a typo
// becomes a compile-time fix rather than a silent encoding drift.
const KEY_CARD_VERSION: &str = "card_version";
const KEY_CONTACT_UUID: &str = "contact_uuid";
const KEY_DISPLAY_NAME: &str = "display_name";
const KEY_X25519_PK: &str = "x25519_pk";
const KEY_ML_KEM_768_PK: &str = "ml_kem_768_pk";
const KEY_ED25519_PK: &str = "ed25519_pk";
const KEY_ML_DSA_65_PK: &str = "ml_dsa_65_pk";
const KEY_CREATED_AT: &str = "created_at";
const KEY_SELF_SIG_ED: &str = "self_sig_ed";
const KEY_SELF_SIG_PQ: &str = "self_sig_pq";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors from card encode, parse, sign, and verify.
#[derive(Debug, thiserror::Error)]
pub enum CardError {
    /// `ciborium` failed to serialise the card. Carries a classified fault,
    /// never the upstream message (#474 — see [`crate::cbor`]).
    #[error("CBOR encode error: {0}")]
    CborEncode(CborFault),

    /// `ciborium` failed to parse the input as CBOR at the byte level.
    #[error("CBOR decode error: {0}")]
    CborDecode(CborFault),

    /// The bytes parsed as CBOR but did not match the §6 card shape — wrong
    /// CBOR major type in a known position, a non-text map key, an integer
    /// outside range. The payload is a fixed structural description chosen
    /// from a closed set of literals in `decode.rs`; it is `&'static str`
    /// so it provably cannot carry card content.
    #[error("malformed contact card: {0}")]
    Malformed(&'static str),

    /// A float appeared anywhere in the card body. crypto-design §6.2
    /// rule 4, which §6.2's opening sentence binds the §6 self-signed
    /// message and §6.1 fingerprint input by.
    ///
    /// Its own variant rather than a [`Self::Malformed`] literal because
    /// `rule_token()` must name rule 4 where `conformance.py` names it
    /// (#641). `field` is a `&'static str` hint from
    /// `CanonicalError::FloatRejected`, never card content.
    #[error("float values are not permitted in canonical CBOR (in field {field})")]
    FloatRejected {
        /// A fixed structural hint, e.g. `"<root>"`.
        field: &'static str,
    },

    /// A CBOR tag appeared anywhere in the card body — §6.2 rule 4.
    ///
    /// Fieldless, mirroring [`crate::vault::record::RecordError::TagRejected`]:
    /// `CanonicalError::TagRejected`'s hint is dropped because no caller
    /// distinguishes tag positions and the token does not either.
    #[error("CBOR tags are not permitted in canonical CBOR")]
    TagRejected,

    /// The canonical encoder was handed a value repeating a CBOR map key,
    /// which would encode to an **ambiguous** body — one two conformant
    /// readers may resolve differently while both accepting the §8
    /// signature (#586/#602).
    ///
    /// A dedicated variant, mirroring
    /// [`crate::vault::record::RecordError::CanonicalDuplicateKey`], rather
    /// than the `Malformed` catch-all it used to fold into. Both are now
    /// read cross-language as a RULE NAME by the differential replay, and
    /// `Malformed` maps to `wrong_type` — so an encoder-side duplicate key
    /// was reported to `conformance.py` as a wire-format type fault (#698
    /// review). `index` is the duplicate's ordinal in canonical sort order
    /// within its own map, certified data-free by
    /// `CanonicalError::DuplicateKey`; the key itself is never carried.
    #[error("canonical CBOR encode rejected a duplicate map key at entry {index}")]
    CanonicalDuplicateKey {
        /// The duplicate's ordinal in canonical sort order within its map.
        index: usize,
    },

    /// The canonical encoder exceeded its reserved size bound — a post-hoc
    /// tripwire for a future `ciborium::Value` variant the bound cannot
    /// name, not a routine error path.
    ///
    /// Mirrors
    /// [`crate::vault::record::RecordError::CanonicalSizeBoundExceeded`].
    /// Separated from `Malformed` for the same reason as the variant above:
    /// an INTERNAL failure reported to a cross-language harness as a
    /// wire-format `wrong_type` verdict is a category error.
    #[error("canonical CBOR encode exceeded its reserved size bound ({actual} > {bound})")]
    CanonicalSizeBoundExceeded {
        /// The size the encoder actually needed.
        actual: usize,
        /// The bound it had reserved.
        bound: usize,
    },

    /// A required §6 field was absent. `field` is the spec CBOR key name, a
    /// compile-time constant.
    #[error("missing required card field: {field}")]
    MissingField {
        /// The §6 CBOR key name.
        field: &'static str,
    },

    /// A known §6 field appeared more than once. `field` is a spec key name:
    /// this is raised from `set_once`, reached only after the unknown-key arm
    /// has rejected anything not in the §6 set.
    ///
    /// Here `field` is the key NAME. In
    /// [`crate::vault::record::RecordError::DuplicateKey`] and its block
    /// twin it is a map-LEVEL hint instead, because those keys are decrypted
    /// plaintext (#474). `BundleError::DuplicateField` carries the same name
    /// as a tuple variant; each enum matches its own `MissingField`, so the
    /// two shapes are left unaligned on purpose (#484).
    #[error("duplicate card field: {field}")]
    DuplicateField {
        /// The §6 CBOR key name.
        field: &'static str,
    },

    /// A map key was present that the §6 card schema does not define.
    ///
    /// Carries the entry's 0-based ordinal, never the key. A Contact Card is
    /// public by design, so this is not vault plaintext — but the key is
    /// arbitrary text from an untrusted party, and formatting untrusted text
    /// into a diagnostic that reaches a log is its own hazard (#474).
    #[error("unknown card field at entry #{}", .index + 1)]
    UnknownField {
        /// 0-based ordinal of the offending entry.
        index: usize,
    },

    /// Input parsed but was not in the RFC 8949 §4.2.1 canonical form (e.g.
    /// keys not in bytewise lexicographic order, non-shortest length
    /// prefixes, indefinite-length items). The §6.1 fingerprint contract is
    /// over canonical bytes, so non-canonical input is rejected to keep
    /// peer-to-peer fingerprints in sync.
    #[error("CBOR is not in RFC 8949 §4.2.1 canonical form")]
    NonCanonicalCbor,

    /// `card_version` was not 1. v1 implementations reject any other value;
    /// future suites may relax this on a per-suite basis.
    #[error("invalid card version (expected {CARD_VERSION_V1})")]
    InvalidVersion,

    /// A fixed-size field arrived with an unexpected length.
    ///
    /// LENGTH ONLY. Every raise site is a width check
    /// (`take_fixed_bytes::<N>`, `take_u8`'s range), which is what makes
    /// [`crate::vault::manifest::RuleToken::WrongType`] the right token for
    /// it. This doc also claimed the variant covered "a required field was
    /// missing, duplicated, or had the wrong CBOR type" — three domains
    /// belonging to [`CardError::MissingField`], [`CardError::DuplicateField`]
    /// and [`CardError::Malformed`], none of which raises this (#698
    /// review). The claim predated the token mapping and contradicted it.
    #[error("invalid field length")]
    InvalidFieldLength,

    /// `display_name` exceeded the parse-layer cap [`MAX_DISPLAY_NAME_BYTES`].
    /// Distinct from [`Self::InvalidFieldLength`] because the latter is for
    /// fixed-size fields; `display_name` is variable-length, and signalling
    /// "too long" specifically lets a future UI layer surface the diagnostic
    /// (e.g. "this card's display name is too long to import").
    #[error("display_name exceeds the {MAX_DISPLAY_NAME_BYTES}-byte parse-layer cap")]
    DisplayNameTooLong,

    /// A signature on the card did not verify. Variants of [`SigError`] —
    /// [`SigError::Ed25519VerifyFailed`] and [`SigError::MlDsa65VerifyFailed`]
    /// — distinguish which half rejected.
    #[error("signature verification failed")]
    SigVerifyFailed(#[from] SigError),
}

// ---------------------------------------------------------------------------
// Card
// ---------------------------------------------------------------------------

/// Contact Card. The CBOR shape and field order are normative — see
/// `docs/crypto-design.md` §6.
///
/// All fields are public material plus signatures; nothing in this struct is
/// secret. `Debug` is therefore derived normally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactCard {
    /// Schema version. v1 == [`CARD_VERSION_V1`]; other values reject on
    /// parse.
    pub card_version: u8,
    /// 128-bit owner UUID, the same bytes as `user_uuid` in the Identity
    /// Bundle (§5).
    pub contact_uuid: [u8; CONTACT_UUID_LEN],
    /// User-facing label. UTF-8. Bounded symmetrically on encode and
    /// decode by [`MAX_DISPLAY_NAME_BYTES`] (peer-supplied DoS surface on
    /// the decode side; defense-in-depth on the encode side); callers may
    /// apply tighter UI-layer caps.
    pub display_name: String,
    /// X25519 public key, 32 bytes.
    pub x25519_pk: [u8; X25519_PK_LEN],
    /// ML-KEM-768 public (encapsulation) key, 1184 bytes (FIPS 203).
    pub ml_kem_768_pk: Vec<u8>,
    /// Ed25519 public key, 32 bytes.
    pub ed25519_pk: Ed25519Public,
    /// ML-DSA-65 public key, 1952 bytes (FIPS 204).
    pub ml_dsa_65_pk: Vec<u8>,
    /// Creation timestamp, Unix milliseconds. Encoded under the §6 CBOR key
    /// `"created_at"`; the struct name is more descriptive of the unit.
    pub created_at_ms: u64,
    /// Ed25519 self-signature over [`Self::signed_bytes`]. 64 bytes.
    pub self_sig_ed: Ed25519Sig,
    /// ML-DSA-65 self-signature over [`Self::signed_bytes`]. 3309 bytes.
    pub self_sig_pq: Vec<u8>,
}

impl ContactCard {
    /// Self-sign: build [`Self::signed_bytes`], hand to
    /// [`crate::crypto::sig::sign`] with [`SigRole::Card`], and stash the
    /// resulting two signatures into [`Self::self_sig_ed`] and
    /// [`Self::self_sig_pq`].
    ///
    /// The `pk_*` fields on `self` must already match the keypairs whose
    /// secret halves are passed here — the card commits to the embedded
    /// public keys, so a mismatch goes undetected by `sign` but is caught
    /// by [`Self::verify_self`].
    pub fn sign(&mut self, ed_sk: &Ed25519Secret, pq_sk: &MlDsa65Secret) -> Result<(), CardError> {
        let m = self.signed_bytes()?;
        let HybridSig { sig_ed, sig_pq } = sig::sign(SigRole::Card, &m, ed_sk, pq_sk)?;
        self.self_sig_ed = sig_ed;
        self.self_sig_pq = sig_pq.as_bytes().to_vec();
        Ok(())
    }

    /// Verify both self-signatures against the card's *own* embedded public
    /// keys. Returns `Ok(())` only if both Ed25519 and ML-DSA-65 verify.
    ///
    /// On failure, the variant of [`SigError`] inside the returned
    /// [`CardError::SigVerifyFailed`] identifies which half rejected.
    pub fn verify_self(&self) -> Result<(), CardError> {
        let m = self.signed_bytes()?;
        let pq_pk = MlDsa65Public::from_bytes(&self.ml_dsa_65_pk)?;
        let pq_sig = MlDsa65Sig::from_bytes(&self.self_sig_pq)?;
        let sig = HybridSig {
            sig_ed: self.self_sig_ed,
            sig_pq: pq_sig,
        };
        sig::verify(SigRole::Card, &m, &sig, &self.ed25519_pk, &pq_pk)?;
        Ok(())
    }

    /// Check the variable-length-field caps that both encoder paths share
    /// ([`Self::signed_bytes`] and [`Self::to_canonical_cbor`]). Keeps the cap
    /// symmetric with [`Self::from_canonical_cbor`]: a card the decoder would
    /// reject must not be possible to serialize either, otherwise local
    /// code could persist a card that no peer (and not even the writer
    /// on next read) could ever decode. Currently checks `display_name`
    /// only; future variable-length invariants land here.
    fn validate_invariants(&self) -> Result<(), CardError> {
        if self.display_name.len() > MAX_DISPLAY_NAME_BYTES {
            return Err(CardError::DisplayNameTooLong);
        }
        Ok(())
    }
}

/// Convert a [`CanonicalError`] (from `crate::vault::canonical`) into a
/// [`CardError`]. Since #602 **all three** card encode paths route through
/// `encode_map`, hence through `encode_canonical_map`, so this mapping is
/// applied in exactly one place rather than once per call site.
///
/// [`CanonicalError::FloatRejected`] / [`CanonicalError::TagRejected`] stay
/// structurally unreachable **from `encode_map`, this function's original
/// caller**: every `Value` a card hands in there is a `Value::Bytes` /
/// `Value::Text` / `Value::Integer` built from an already-validated field.
/// That scoping is no longer the whole story: this function now also backs
/// `impl From<CanonicalError> for CardError` below, whose entire purpose is
/// to make those two variants reachable on the DECODE path once a caller
/// there drives untrusted bytes through it (#641).
///
/// [`CanonicalError::DuplicateKey`] is a different case now, and the
/// distinction is worth keeping. Before #602 it was unreachable because no
/// card path called a *deduplicating* encoder at all. It is now raised by
/// the encoder the card actually uses — so the arm is live code on a live
/// path, and merely not reachable from `ContactCard`'s **public API**,
/// because `push_pre_sig_entries` and `pk_bundle_bytes` build their keys
/// from fixed `KEY_*` literals. That is the point of the change: the
/// guarantee moved from a property of today's call sites to a property of
/// the encoder. `card_encode_path_rejects_a_duplicate_key` drives it
/// through `encode_map` directly.
///
/// The match is still exhaustive (no `_ =>`) so a change to
/// [`CanonicalError`]'s variant set forces a conscious decision at this call
/// site rather than silently falling through a wildcard.
fn canonical_error_to_card_error(e: CanonicalError) -> CardError {
    match e {
        CanonicalError::CborEncode(fault) => CardError::CborEncode(fault),
        CanonicalError::FloatRejected { field } => CardError::FloatRejected { field },
        // #586/#602: the value handed in repeats a CBOR map key, which
        // would encode to an ambiguous body — one two conformant readers
        // may resolve differently while both accepting the §8 signature.
        // Live since #602 (see this function's doc). `index` is carried
        // through: `CanonicalError::DuplicateKey`'s own doc certifies it as
        // data-free by construction, so it is not a #474 plaintext concern.
        CanonicalError::DuplicateKey { index } => CardError::CanonicalDuplicateKey { index },
        CanonicalError::TagRejected { .. } => CardError::TagRejected,
        // Post-hoc tripwire for a future `ciborium::Value` variant the size
        // bound in `crate::vault::canonical` cannot name — see
        // `CanonicalError::CapacityBoundExceeded`. `actual`/`bound` are
        // threaded through (two sizes, never content). This arm is not
        // expected to fire on any input this crate constructs today.
        CanonicalError::CapacityBoundExceeded { actual, bound } => {
            CardError::CanonicalSizeBoundExceeded { actual, bound }
        }
    }
}

/// Required by `crate::vault::canonical::walk_first_item_checked`, whose
/// bound is `E: From<CanonicalError>` (#641).
///
/// Delegates rather than re-deciding: the mapping stays written in exactly one
/// place, which is the property `canonical_error_to_card_error` exists for.
impl From<CanonicalError> for CardError {
    fn from(e: CanonicalError) -> Self {
        canonical_error_to_card_error(e)
    }
}

#[cfg(test)]
mod test_support;

#[cfg(test)]
mod tests;
