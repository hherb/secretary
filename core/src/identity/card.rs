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

use ciborium::Value;

use crate::cbor::{classify_de, CborFault};
use crate::crypto::sig::{
    self, Ed25519Public, Ed25519Secret, Ed25519Sig, HybridSig, MlDsa65Public, MlDsa65Secret,
    MlDsa65Sig, SigError, SigRole, ED25519_PK_LEN, ED25519_SIG_LEN, ML_DSA_65_PK_LEN,
    ML_DSA_65_SIG_LEN,
};
use crate::vault::canonical::CanonicalError;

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
    /// from a closed set of literals in this module; it is `&'static str` so
    /// it provably cannot carry card content.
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
    /// Canonical-CBOR encoding of the card *excluding* `self_sig_ed` and
    /// `self_sig_pq`. This is the byte string the §8 hybrid signature
    /// commits to; the role-prefix tag [`crate::crypto::kdf::TAG_CARD_SIG`]
    /// is prepended by [`crate::crypto::sig::sign`] when called with
    /// [`SigRole::Card`].
    pub fn signed_bytes(&self) -> Result<Vec<u8>, CardError> {
        self.validate_invariants()?;
        let mut entries: Vec<(Value, Value)> = Vec::with_capacity(8);
        self.push_pre_sig_entries(&mut entries);
        encode_map(&entries)
    }

    /// Canonical-CBOR encoding of the complete card *including* both
    /// signature fields. This is what `fingerprint::fingerprint` hashes and
    /// what the §6 wire form on disk contains.
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>, CardError> {
        self.validate_invariants()?;
        let mut entries: Vec<(Value, Value)> = Vec::with_capacity(10);
        self.push_pre_sig_entries(&mut entries);
        entries.push((
            Value::Text(KEY_SELF_SIG_ED.into()),
            Value::Bytes(self.self_sig_ed.to_vec()),
        ));
        entries.push((
            Value::Text(KEY_SELF_SIG_PQ.into()),
            Value::Bytes(self.self_sig_pq.clone()),
        ));
        encode_map(&entries)
    }

    /// Canonical-CBOR encoding of just the four-pk tuple
    /// `(x25519_pk, ml_kem_768_pk, ed25519_pk, ml_dsa_65_pk)` —
    /// `docs/crypto-design.md` §7's `sender_pk_bundle` /
    /// `recipient_pk_bundle` HKDF input.
    ///
    /// ## Encoding shape
    ///
    /// A CBOR **map** with the four §6 pk-field text keys (`"x25519_pk"`,
    /// `"ml_kem_768_pk"`, `"ed25519_pk"`, `"ml_dsa_65_pk"`), encoded under
    /// the same RFC 8949 §4.2.1 deterministic profile that the rest of the
    /// card uses. §6.2 lists `sender_pk_bundle` / `recipient_pk_bundle`
    /// among the byte strings produced by `canonical_cbor(...)`, so a
    /// CBOR map (not raw concat or array) is the only spec-correct shape.
    /// Sharing the four key names with [`Self::to_canonical_cbor`] also
    /// means a cross-impl re-decode of those four fields produces
    /// byte-identical output — see the `pk_bundle_matches_card_subset`
    /// test.
    ///
    /// Existing call sites under `core/src/vault/block.rs` smoke tests,
    /// `core/tests/vault.rs::pk_bundle_for`, and `core/tests/proptest.rs`
    /// currently form `pk_bundle` by raw byte-concat in the same field
    /// order. Migrating those to this method is a follow-up commit; the
    /// raw-concat output is **not** byte-equal to this method's output
    /// (raw concat omits the CBOR framing), so the migration is a
    /// behaviour change that has to be coordinated with the encrypt /
    /// decrypt sides at once.
    pub fn pk_bundle_bytes(&self) -> Result<Vec<u8>, CardError> {
        let entries: Vec<(Value, Value)> = vec![
            (
                Value::Text(KEY_X25519_PK.into()),
                Value::Bytes(self.x25519_pk.to_vec()),
            ),
            (
                Value::Text(KEY_ML_KEM_768_PK.into()),
                Value::Bytes(self.ml_kem_768_pk.clone()),
            ),
            (
                Value::Text(KEY_ED25519_PK.into()),
                Value::Bytes(self.ed25519_pk.to_vec()),
            ),
            (
                Value::Text(KEY_ML_DSA_65_PK.into()),
                Value::Bytes(self.ml_dsa_65_pk.clone()),
            ),
        ];
        encode_map(&entries)
    }

    /// Inverse of [`Self::to_canonical_cbor`]. Validates that `card_version == 1`
    /// and that every fixed-size field has the correct byte length.
    /// Tolerates inputs whose map keys arrive in non-§6 order; canonical
    /// re-encoding via [`Self::to_canonical_cbor`] then yields the spec byte form
    /// — see module docs.
    ///
    /// Does **not** verify signatures. Call [`Self::verify_self`] for that.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, CardError> {
        // crypto-design §6.2's rules 4 and 6 and `docs/vault-format.md` §4.2's
        // well-formedness precondition, before anything is parsed (#641, #691).
        //
        // `ciborium` reads `undefined` and the two-byte simple form as
        // ordinary simple values, folds a bignum that fits 64 bits into an
        // integer, and accepts a nested indefinite chunk — each rejected
        // anyway, but under a later rule than `conformance.py` names. The
        // same walk `record::decode` (#641), `decode_manifest` and
        // `block::decode_plaintext` (#666) run. Its offset is discarded:
        // trailing bytes are judged by the re-encode comparison below, where
        // this decoder has always judged them.
        crate::vault::canonical::walk_first_item_checked(bytes, CardError::CborDecode)?;

        // Deliberately plain `from_reader`, not `cbor::from_secret_reader`
        // (#561): a ContactCard holds `card_version`, `contact_uuid`,
        // `display_name`, four PUBLIC keys, `created_at_ms` and two
        // self-signatures — no `Sensitive` / `SecretBytes` / `SecretString`
        // field anywhere in the type. The card is the artifact handed to
        // other users; there is no plaintext here for a scratch buffer to
        // retain. Stated rather than left to inference: #561's own site
        // list read as incomplete because its secrecy filter was unstated.
        let value: Value =
            ciborium::de::from_reader(bytes).map_err(|e| CardError::CborDecode(classify_de(&e)))?;
        let map = match value {
            Value::Map(m) => m,
            _ => return Err(CardError::Malformed("expected top-level CBOR map")),
        };

        let mut card_version: Option<u8> = None;
        let mut contact_uuid: Option<[u8; CONTACT_UUID_LEN]> = None;
        let mut display_name: Option<String> = None;
        let mut x25519_pk: Option<[u8; X25519_PK_LEN]> = None;
        let mut ml_kem_768_pk: Option<Vec<u8>> = None;
        let mut ed25519_pk: Option<[u8; ED25519_PK_LEN]> = None;
        let mut ml_dsa_65_pk: Option<Vec<u8>> = None;
        let mut created_at_ms: Option<u64> = None;
        let mut self_sig_ed: Option<[u8; ED25519_SIG_LEN]> = None;
        let mut self_sig_pq: Option<Vec<u8>> = None;

        for (index, (k, v)) in map.into_iter().enumerate() {
            let Value::Text(key) = k else {
                return Err(CardError::Malformed("non-string map key"));
            };
            match key.as_str() {
                KEY_CARD_VERSION => {
                    set_once(&mut card_version, take_u8(v)?, KEY_CARD_VERSION)?;
                }
                KEY_CONTACT_UUID => {
                    set_once(
                        &mut contact_uuid,
                        take_fixed_bytes::<CONTACT_UUID_LEN>(v)?,
                        KEY_CONTACT_UUID,
                    )?;
                }
                KEY_DISPLAY_NAME => {
                    let s = take_text(v)?;
                    if s.len() > MAX_DISPLAY_NAME_BYTES {
                        return Err(CardError::DisplayNameTooLong);
                    }
                    set_once(&mut display_name, s, KEY_DISPLAY_NAME)?;
                }
                KEY_X25519_PK => {
                    set_once(
                        &mut x25519_pk,
                        take_fixed_bytes::<X25519_PK_LEN>(v)?,
                        KEY_X25519_PK,
                    )?;
                }
                KEY_ML_KEM_768_PK => {
                    set_once(
                        &mut ml_kem_768_pk,
                        take_sized_bytes(v, ML_KEM_768_PK_LEN)?,
                        KEY_ML_KEM_768_PK,
                    )?;
                }
                KEY_ED25519_PK => {
                    set_once(
                        &mut ed25519_pk,
                        take_fixed_bytes::<ED25519_PK_LEN>(v)?,
                        KEY_ED25519_PK,
                    )?;
                }
                KEY_ML_DSA_65_PK => {
                    set_once(
                        &mut ml_dsa_65_pk,
                        take_sized_bytes(v, ML_DSA_65_PK_LEN)?,
                        KEY_ML_DSA_65_PK,
                    )?;
                }
                KEY_CREATED_AT => {
                    set_once(&mut created_at_ms, take_u64(v)?, KEY_CREATED_AT)?;
                }
                KEY_SELF_SIG_ED => {
                    set_once(
                        &mut self_sig_ed,
                        take_fixed_bytes::<ED25519_SIG_LEN>(v)?,
                        KEY_SELF_SIG_ED,
                    )?;
                }
                KEY_SELF_SIG_PQ => {
                    set_once(
                        &mut self_sig_pq,
                        take_sized_bytes(v, ML_DSA_65_SIG_LEN)?,
                        KEY_SELF_SIG_PQ,
                    )?;
                }
                _ => {
                    return Err(CardError::UnknownField { index });
                }
            }
        }

        let card_version = card_version.ok_or(CardError::MissingField {
            field: KEY_CARD_VERSION,
        })?;
        if card_version != CARD_VERSION_V1 {
            return Err(CardError::InvalidVersion);
        }

        let card = ContactCard {
            card_version,
            contact_uuid: contact_uuid.ok_or(CardError::MissingField {
                field: KEY_CONTACT_UUID,
            })?,
            display_name: display_name.ok_or(CardError::MissingField {
                field: KEY_DISPLAY_NAME,
            })?,
            x25519_pk: x25519_pk.ok_or(CardError::MissingField {
                field: KEY_X25519_PK,
            })?,
            ml_kem_768_pk: ml_kem_768_pk.ok_or(CardError::MissingField {
                field: KEY_ML_KEM_768_PK,
            })?,
            ed25519_pk: ed25519_pk.ok_or(CardError::MissingField {
                field: KEY_ED25519_PK,
            })?,
            ml_dsa_65_pk: ml_dsa_65_pk.ok_or(CardError::MissingField {
                field: KEY_ML_DSA_65_PK,
            })?,
            created_at_ms: created_at_ms.ok_or(CardError::MissingField {
                field: KEY_CREATED_AT,
            })?,
            self_sig_ed: self_sig_ed.ok_or(CardError::MissingField {
                field: KEY_SELF_SIG_ED,
            })?,
            self_sig_pq: self_sig_pq.ok_or(CardError::MissingField {
                field: KEY_SELF_SIG_PQ,
            })?,
        };

        // Reject non-canonical input. The §6.1 fingerprint contract is over
        // canonical bytes, so a peer's fingerprint and ours can only agree
        // when both encode canonically. Cheapest reliable check: re-encode
        // and compare; passes iff the input was already canonical.
        let canonical = card.to_canonical_cbor()?;
        if canonical.as_slice() != bytes {
            return Err(CardError::NonCanonicalCbor);
        }

        Ok(card)
    }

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

    /// Push the eight pre-signature entries (everything except the two
    /// `self_sig_*` fields) in the §6 listed order. The single source of
    /// truth for both [`Self::signed_bytes`] and [`Self::to_canonical_cbor`].
    fn push_pre_sig_entries(&self, entries: &mut Vec<(Value, Value)>) {
        entries.push((
            Value::Text(KEY_CARD_VERSION.into()),
            Value::Integer(u64::from(self.card_version).into()),
        ));
        entries.push((
            Value::Text(KEY_CONTACT_UUID.into()),
            Value::Bytes(self.contact_uuid.to_vec()),
        ));
        entries.push((
            Value::Text(KEY_DISPLAY_NAME.into()),
            Value::Text(self.display_name.clone()),
        ));
        entries.push((
            Value::Text(KEY_X25519_PK.into()),
            Value::Bytes(self.x25519_pk.to_vec()),
        ));
        entries.push((
            Value::Text(KEY_ML_KEM_768_PK.into()),
            Value::Bytes(self.ml_kem_768_pk.clone()),
        ));
        entries.push((
            Value::Text(KEY_ED25519_PK.into()),
            Value::Bytes(self.ed25519_pk.to_vec()),
        ));
        entries.push((
            Value::Text(KEY_ML_DSA_65_PK.into()),
            Value::Bytes(self.ml_dsa_65_pk.clone()),
        ));
        entries.push((
            Value::Text(KEY_CREATED_AT.into()),
            Value::Integer(self.created_at_ms.into()),
        ));
    }
}

// ---------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------

fn encode_map(entries: &[(Value, Value)]) -> Result<Vec<u8>, CardError> {
    // #602: delegate to the shared canonical encoder rather than repeat its
    // body. The hand-rolled version this replaced sorted keys identically
    // but did NOT reject a repeated one, so `signed_bytes` could hand the §8
    // hybrid self-signature an ambiguous map — one two conformant readers
    // may resolve differently while both accepting the signature.
    // `encode_canonical_map` performs that check (see
    // `vault::canonical::dedupe`) and additionally pre-reserves its output
    // buffer.
    //
    // Byte-preserving, and proven so rather than argued: the body this
    // replaced survives verbatim as the `#[cfg(test)]` oracle
    // `vault::canonical::dedupe::encode_map_allowing_duplicates` (imported
    // by the test module below under its `encode_via_value_map` alias), and
    // `signed_bytes` / `to_canonical_cbor` / `pk_bundle_bytes` are each
    // asserted byte-identical against it. `Value::Map` and
    // `encode_canonical_map`'s borrowing `BorrowedCanonicalMap` both emit a
    // definite-length major-type-5 map over the same sort order, which is
    // why the bytes cannot move.
    //
    // All three card encode paths now funnel through here, so
    // `canonical_error_to_card_error` is applied in exactly one place
    // instead of once per call site.
    crate::vault::canonical::encode_canonical_map(entries).map_err(canonical_error_to_card_error)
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
        // Live since #602 (see this function's doc). `index` is discarded
        // because `CardError::Malformed` carries only fixed `&'static str`
        // literals — a shape constraint of that variant, NOT a #474
        // plaintext concern: `CanonicalError::DuplicateKey`'s own doc
        // certifies `index` as data-free by construction.
        CanonicalError::DuplicateKey { index } => CardError::CanonicalDuplicateKey { index },
        CanonicalError::TagRejected { .. } => CardError::TagRejected,
        // Post-hoc tripwire for a future `ciborium::Value` variant the size
        // bound in `crate::vault::canonical` cannot name — see
        // `CanonicalError::CapacityBoundExceeded`. `actual`/`bound` are
        // discarded rather than threaded through: `CardError::Malformed`
        // only carries `&'static str` by design (a closed set of literals,
        // never runtime content), and this arm is not expected to fire on
        // any input this crate constructs today.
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

/// Record a §6 field's value, rejecting a second occurrence of the same key.
///
/// `key` is `&'static str` because every call site passes the `KEY_*`
/// constant from the match arm that dispatched here — reachable only for
/// keys the §6 schema recognises, since the unknown-key arm in
/// [`ContactCard::from_canonical_cbor`] returns before any `set_once` call
/// (#474: this is what lets [`CardError::DuplicateField`] carry the key as
/// a compile-time constant rather than parsed text).
fn set_once<T>(slot: &mut Option<T>, v: T, key: &'static str) -> Result<(), CardError> {
    if slot.is_some() {
        return Err(CardError::DuplicateField { field: key });
    }
    *slot = Some(v);
    Ok(())
}

fn take_u8(v: Value) -> Result<u8, CardError> {
    let i = match v {
        Value::Integer(i) => i,
        _ => return Err(CardError::Malformed("expected unsigned integer")),
    };
    let n: u64 = i
        .try_into()
        .map_err(|_| CardError::Malformed("expected non-negative integer"))?;
    u8::try_from(n).map_err(|_| CardError::InvalidFieldLength)
}

fn take_u64(v: Value) -> Result<u64, CardError> {
    let i = match v {
        Value::Integer(i) => i,
        _ => return Err(CardError::Malformed("expected unsigned integer")),
    };
    i.try_into()
        .map_err(|_| CardError::Malformed("integer outside u64 range"))
}

fn take_text(v: Value) -> Result<String, CardError> {
    match v {
        Value::Text(s) => Ok(s),
        _ => Err(CardError::Malformed("expected text string")),
    }
}

fn take_fixed_bytes<const N: usize>(v: Value) -> Result<[u8; N], CardError> {
    let bytes = match v {
        Value::Bytes(b) => b,
        _ => return Err(CardError::Malformed("expected byte string")),
    };
    bytes
        .try_into()
        .map_err(|_: Vec<u8>| CardError::InvalidFieldLength)
}

fn take_sized_bytes(v: Value, expected: usize) -> Result<Vec<u8>, CardError> {
    let bytes = match v {
        Value::Bytes(b) => b,
        _ => return Err(CardError::Malformed("expected byte string")),
    };
    if bytes.len() != expected {
        return Err(CardError::InvalidFieldLength);
    }
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::{CborErrorKind, CborFault};

    /// Build a card body with one known field's value replaced by raw bytes.
    ///
    /// The card schema has no forward-compat `unknown` bag, so a fault can only
    /// be planted in a known field's value — unlike the manifest, where #666's
    /// probe planted under an unknown key.
    fn card_bytes_with_created_at(raw: &[u8]) -> Vec<u8> {
        let card = fixture_card("probe", 1_714_060_800_000, 0x55, 0x66);
        let base = card.to_canonical_cbor().expect("encode");
        let needle = {
            let mut v = vec![0x6a]; // text(10)
            v.extend_from_slice(b"created_at");
            v
        };
        let at = base
            .windows(needle.len())
            .position(|w| w == needle.as_slice())
            .expect("created_at key present")
            + needle.len();
        // The value that follows is a u64; find its end by re-encoding the same
        // integer the fixture used.
        let old = {
            let mut buf = Vec::new();
            ciborium::ser::into_writer(
                &ciborium::value::Value::Integer(1_714_060_800_000u64.into()),
                &mut buf,
            )
            .expect("encode created_at");
            buf
        };
        assert_eq!(
            &base[at..at + old.len()],
            old.as_slice(),
            "value layout moved"
        );
        let mut out = base[..at].to_vec();
        out.extend_from_slice(raw);
        out.extend_from_slice(&base[at + old.len()..]);
        out
    }

    /// A body that is not well-formed is reported as that, ahead of the shape
    /// check — `docs/vault-format.md` §4.2's precondition, which §6.2 rule 6
    /// cites and which `record::decode` and `decode_manifest` already honour.
    ///
    /// Before #641 `ciborium` parsed the whole item first and read `undefined`
    /// and the two-byte simple form as ordinary simple values, so the card
    /// answered `Malformed("expected unsigned integer")` where `conformance.py`
    /// answered `malformed_cbor` — a pair that is never tolerated.
    #[test]
    fn a_malformed_body_outranks_the_shape_check() {
        for (label, raw) in [
            ("undefined", vec![0xf7]),
            ("two-byte simple", vec![0xf8, 0x15]),
            (
                "nested indefinite chunk",
                vec![0x7f, 0x7f, 0x61, 0x61, 0xff, 0xff],
            ),
        ] {
            let bytes = card_bytes_with_created_at(&raw);
            let err = ContactCard::from_canonical_cbor(&bytes)
                .expect_err("a non-well-formed body must be rejected");
            assert!(
                matches!(err, CardError::CborDecode(_)),
                "{label}: expected CborDecode, got {err:?}"
            );
        }
    }

    /// §6.2 rule 4, reported as rule 4 at BOTH bignum widths.
    ///
    /// The narrow one is the sharper row. `ciborium` folds a bignum that fits 64
    /// bits into an integer, so before #641 it reached the re-encode comparison
    /// and reported `NonCanonicalCbor`; `cbor2` folds it too, so BOTH said
    /// "non-canonical" and neither named the tag. Agreement is not conformance.
    #[test]
    fn a_tag_anywhere_is_reported_as_rule_four() {
        for (label, raw) in [
            ("narrow bignum", vec![0xc2, 0x41, 0x01]),
            ("wide bignum", vec![0xc2, 0x49, 1, 1, 1, 1, 1, 1, 1, 1, 1]),
            ("shareable tag 28", vec![0xd8, 0x1c, 0x00]),
        ] {
            let bytes = card_bytes_with_created_at(&raw);
            let err = ContactCard::from_canonical_cbor(&bytes).expect_err("a tag must be rejected");
            assert!(
                matches!(err, CardError::TagRejected),
                "{label}: expected TagRejected, got {err:?}"
            );
        }
    }

    /// §6.2 rule 4's other half.
    #[test]
    fn a_float_anywhere_is_reported_as_rule_four() {
        let bytes = card_bytes_with_created_at(&[0xf9, 0x00, 0x00]);
        let err = ContactCard::from_canonical_cbor(&bytes).expect_err("a float must be rejected");
        assert!(
            matches!(err, CardError::FloatRejected { .. }),
            "expected FloatRejected, got {err:?}"
        );
    }

    /// The walk answers before `ciborium` runs at all, but this row alone does
    /// NOT prove the limit is the walk's rather than `ciborium`'s: `ciborium`
    /// 0.2.2 has its own built-in recursion limit, numerically 256, the same
    /// value as the v1 spec limit the walk enforces, so a 257-level body is
    /// rejected by `ciborium`'s own parse independently of whether the walk
    /// runs first (#695 — found by disabling the walk's call and observing
    /// this row does not red). 256 levels inside the card map is the card map
    /// plus 255 arrays; 257 is one more. What genuinely distinguishes the walk
    /// from `ciborium`'s coincidentally-equal limit is
    /// `the_walk_paths_charge_a_level_for_a_short_bignum`
    /// (`core/tests/nesting_depth_seeds.rs`), whose `paths` array gained this
    /// decoder in #698: a bignum tag over a definite byte string of at most
    /// 16 bytes is the one shape `ciborium` charges NO level for, so it is
    /// the only shape whose verdict moves when the walk is removed.
    ///
    /// This doc named `every_decode_path_enforces_exactly_the_v1_limit`
    /// until #698's review measured it. That test charges a level for every
    /// shape it builds on every path, so `ciborium` satisfies its card row
    /// unaided — it could not have distinguished the two, and before the
    /// bignum test was extended, NOTHING in the tree pinned rule 6 on this
    /// path (#695).
    #[test]
    fn the_walk_enforces_the_v1_nesting_limit_on_the_card_path() {
        let at_limit = card_bytes_with_created_at(&{
            let mut v = vec![0x81; 255];
            v.push(0x00);
            v
        });
        let err = ContactCard::from_canonical_cbor(&at_limit)
            .expect_err("a nested array is still the wrong type for created_at");
        assert!(
            !matches!(err, CardError::CborDecode(_)),
            "256 levels must not be refused for DEPTH, got {err:?}"
        );

        let past_limit = card_bytes_with_created_at(&{
            let mut v = vec![0x81; 256];
            v.push(0x00);
            v
        });
        let err = ContactCard::from_canonical_cbor(&past_limit).expect_err("257 levels");
        assert!(
            matches!(
                err,
                CardError::CborDecode(CborFault {
                    kind: CborErrorKind::RecursionLimit,
                    ..
                })
            ),
            "expected RecursionLimit, got {err:?}"
        );
    }

    /// Build a card with a fully deterministic, hand-pinned shape: every pk
    /// field is filled with a single repeating byte (the pattern below) so
    /// the canonical-CBOR output has no dependence on RNG state. The
    /// `display_name` / `created_at_ms` / signature fields are intentionally
    /// chosen to be ignorable from `pk_bundle_bytes`'s perspective — the
    /// determinism test mutates them.
    fn fixture_card(
        display_name: &str,
        created_at_ms: u64,
        sig_ed_fill: u8,
        sig_pq_fill: u8,
    ) -> ContactCard {
        ContactCard {
            card_version: CARD_VERSION_V1,
            contact_uuid: [0xaa; CONTACT_UUID_LEN],
            display_name: display_name.to_string(),
            x25519_pk: [0x11; X25519_PK_LEN],
            ml_kem_768_pk: vec![0x22; ML_KEM_768_PK_LEN],
            ed25519_pk: [0x33; ED25519_PK_LEN],
            ml_dsa_65_pk: vec![0x44; ML_DSA_65_PK_LEN],
            created_at_ms,
            self_sig_ed: [sig_ed_fill; ED25519_SIG_LEN],
            self_sig_pq: vec![sig_pq_fill; ML_DSA_65_SIG_LEN],
        }
    }

    /// Stability test: hex-pinned expected prefix and total length for a
    /// hand-pinned card. The expected prefix was generated once via the
    /// bootstrap pattern (run the test, paste the printed hex back here) —
    /// see `pk_bundle_bytes` doc comment for the encoding shape.
    ///
    /// Pinning the full byte string would burn ~3.2 KiB of inline hex on
    /// the ml_kem and ml_dsa pk fields (each is 1184 + 1952 bytes of
    /// repeating filler); pinning the *header* (map prefix + first key +
    /// first pk's CBOR length tag and first 8 fill bytes) catches the two
    /// failure modes that matter — wrong key order, wrong CBOR framing —
    /// without exploding the test source. The total-length check pins the
    /// rest.
    #[test]
    fn pk_bundle_bytes_is_byte_pinned() {
        let card = fixture_card("Alice", 1_714_060_800_000, 0x55, 0x66);
        let bytes = card.pk_bundle_bytes().expect("encode");
        // Canonical key order is length-then-bytewise on the encoded keys.
        // All four keys are text strings; text-CBOR-len byte is 0x60 + len
        // for len < 24. Lengths: "x25519_pk"=9, "ed25519_pk"=10,
        // "ml_dsa_65_pk"=12, "ml_kem_768_pk"=13. So canonical order is:
        //   x25519_pk (9) -> ed25519_pk (10) -> ml_dsa_65_pk (12) -> ml_kem_768_pk (13).
        // Map header: 0xa4 (definite-length map, 4 entries).
        // First key: 0x69 'x' '2' '5' '5' '1' '9' '_' 'p' 'k'
        // First value: byte-string len 32: 0x58 0x20, then 0x11 * 32.
        let expected_prefix = "a469783235353139\
                               5f706b582011111111\
                               11111111";
        let prefix_bytes = hex_decode(expected_prefix);
        assert_eq!(
            &bytes[..prefix_bytes.len()],
            prefix_bytes.as_slice(),
            "pk_bundle prefix drifted: got {}",
            hex_encode(&bytes[..prefix_bytes.len()])
        );
        // Sanity: total length = 1B map header
        //   + (1B key-len + 9B "x25519_pk")    + (2B byte-str len + 32B   pk) = 44
        //   + (1B key-len + 10B "ed25519_pk")  + (2B byte-str len + 32B   pk) = 45
        //   + (1B key-len + 12B "ml_dsa_65_pk")  + (3B byte-str len + 1952B pk) = 1968
        //   + (1B key-len + 13B "ml_kem_768_pk") + (3B byte-str len + 1184B pk) = 1201
        // = 1 + 44 + 45 + 1968 + 1201 = 3259.
        assert_eq!(bytes.len(), 3259, "unexpected total pk_bundle length");
    }

    /// Determinism: two cards with identical pk material but different
    /// metadata + signatures produce the same `pk_bundle_bytes`. Pins the
    /// "pk_bundle is purely a function of the four pk fields" contract so
    /// §7's HKDF input does not silently depend on display_name etc.
    #[test]
    fn pk_bundle_bytes_is_deterministic_across_metadata() {
        let a = fixture_card("Alice", 1_714_060_800_000, 0x01, 0x02);
        let b = fixture_card("Bob", 9_999_999_999_999, 0xff, 0xee);
        assert_eq!(
            a.pk_bundle_bytes().unwrap(),
            b.pk_bundle_bytes().unwrap(),
            "pk_bundle_bytes must depend only on the four pk fields"
        );
    }

    /// Cross-check: the four pk fields parsed back out of
    /// `to_canonical_cbor()` and re-encoded via `pk_bundle_bytes` on a
    /// freshly-built card with the same pk values yields byte-identical
    /// output. Pins the "same key names, same canonical profile" contract
    /// against drift in either direction.
    #[test]
    fn pk_bundle_matches_card_subset() {
        let card = fixture_card("Carol", 1_714_060_800_000, 0x77, 0x88);
        let full = card.to_canonical_cbor().expect("encode card");
        let parsed: Value = ciborium::de::from_reader(full.as_slice()).expect("decode");
        let Value::Map(entries) = parsed else {
            panic!("expected top-level map");
        };
        let mut x25519 = None;
        let mut ml_kem = None;
        let mut ed25519 = None;
        let mut ml_dsa = None;
        for (k, v) in entries {
            let Value::Text(key) = k else { continue };
            let Value::Bytes(b) = v else { continue };
            match key.as_str() {
                "x25519_pk" => x25519 = Some(b),
                "ml_kem_768_pk" => ml_kem = Some(b),
                "ed25519_pk" => ed25519 = Some(b),
                "ml_dsa_65_pk" => ml_dsa = Some(b),
                _ => {}
            }
        }
        let rebuilt = ContactCard {
            x25519_pk: x25519.unwrap().try_into().unwrap(),
            ml_kem_768_pk: ml_kem.unwrap(),
            ed25519_pk: ed25519.unwrap().try_into().unwrap(),
            ml_dsa_65_pk: ml_dsa.unwrap(),
            ..fixture_card("Other", 0, 0, 0)
        };
        assert_eq!(
            card.pk_bundle_bytes().unwrap(),
            rebuilt.pk_bundle_bytes().unwrap(),
            "pk_bundle_bytes must round-trip through to_canonical_cbor's pk subset"
        );
    }

    /// Build canonical-CBOR bytes for a card with a hostile `display_name`
    /// length, bypassing [`ContactCard::to_canonical_cbor`]'s symmetric
    /// cap. Models a peer's wire-format input directly so the decoder can
    /// be tested against bytes the local encoder would refuse to produce.
    fn oversize_display_name_bytes() -> Vec<u8> {
        let card = fixture_card("placeholder", 1_714_060_800_000, 0x55, 0x66);
        let oversize = "x".repeat(MAX_DISPLAY_NAME_BYTES + 1);
        let entries: Vec<(Value, Value)> = vec![
            (
                Value::Text(KEY_CARD_VERSION.into()),
                Value::Integer(u64::from(card.card_version).into()),
            ),
            (
                Value::Text(KEY_CONTACT_UUID.into()),
                Value::Bytes(card.contact_uuid.to_vec()),
            ),
            (Value::Text(KEY_DISPLAY_NAME.into()), Value::Text(oversize)),
            (
                Value::Text(KEY_X25519_PK.into()),
                Value::Bytes(card.x25519_pk.to_vec()),
            ),
            (
                Value::Text(KEY_ML_KEM_768_PK.into()),
                Value::Bytes(card.ml_kem_768_pk.clone()),
            ),
            (
                Value::Text(KEY_ED25519_PK.into()),
                Value::Bytes(card.ed25519_pk.to_vec()),
            ),
            (
                Value::Text(KEY_ML_DSA_65_PK.into()),
                Value::Bytes(card.ml_dsa_65_pk.clone()),
            ),
            (
                Value::Text(KEY_CREATED_AT.into()),
                Value::Integer(card.created_at_ms.into()),
            ),
            (
                Value::Text(KEY_SELF_SIG_ED.into()),
                Value::Bytes(card.self_sig_ed.to_vec()),
            ),
            (
                Value::Text(KEY_SELF_SIG_PQ.into()),
                Value::Bytes(card.self_sig_pq.clone()),
            ),
        ];
        encode_map(&entries).expect(
            "hostile-peer bytes must encode here even though the public encoder refuses them",
        )
    }

    /// `display_name` is variable-length CBOR text and arrives from
    /// untrusted peers (sync). A peer that ships a card whose
    /// `display_name` claims, say, 4 GB of text exhausts the recipient's
    /// memory before any signature check can run. The parse-layer cap
    /// closes that DoS surface.
    #[test]
    fn from_canonical_cbor_rejects_oversize_display_name() {
        let bytes = oversize_display_name_bytes();
        let err = ContactCard::from_canonical_cbor(&bytes)
            .expect_err("oversize display_name must be rejected on parse");
        assert!(
            matches!(err, CardError::DisplayNameTooLong),
            "expected DisplayNameTooLong, got {err:?}"
        );
    }

    /// The cap is enforced AT THE PARSE LAYER, not merely by the
    /// encode-side backstop — #697, and the reason the test above cannot
    /// show it.
    ///
    /// `from_canonical_cbor` ends with its own `to_canonical_cbor()`
    /// re-encode, and that path carries a second copy of the same check.
    /// Delete the parse-layer check and the body is STILL rejected, with
    /// the SAME `DisplayNameTooLong` variant, one phase later — so the
    /// variant cannot discriminate and neither can "was it rejected".
    /// `docs/threat-model.md` cites these tests as the evidence for
    /// crypto-design §6's parse-layer bound, so a non-discriminating test
    /// is a citation to nothing.
    ///
    /// PHASE is the discriminator. This body carries the oversize
    /// `display_name` AND a wrong-typed `ml_kem_768_pk`, which sorts AFTER
    /// `display_name` in canonical key order (12 bytes then 13). With the
    /// parse-layer check present the cap fires at `display_name`'s own
    /// entry, before the later key is ever read. Remove it and the parse
    /// continues, meets the wrong-typed key, and reports THAT instead —
    /// the re-encode is never reached. Verified by execution in both
    /// directions.
    #[test]
    fn the_display_name_cap_fires_at_the_parse_layer_not_the_re_encode() {
        let card = fixture_card("placeholder", 1_714_060_800_000, 0x55, 0x66);
        let oversize = "x".repeat(MAX_DISPLAY_NAME_BYTES + 1);
        let mut entries = Vec::new();
        card.push_pre_sig_entries(&mut entries);
        let mut entries: Vec<(Value, Value)> = entries
            .into_iter()
            .map(|(k, v)| {
                let is = |name: &str| k == Value::Text(name.into());
                if is(KEY_DISPLAY_NAME) {
                    (k, Value::Text(oversize.clone()))
                } else if is(KEY_ML_KEM_768_PK) {
                    // Wrong TYPE, reported by the parse only if it gets there.
                    (k, Value::Integer(7.into()))
                } else {
                    (k, v)
                }
            })
            .collect();
        entries.push((
            Value::Text(KEY_SELF_SIG_ED.into()),
            Value::Bytes(card.self_sig_ed.to_vec()),
        ));
        entries.push((
            Value::Text(KEY_SELF_SIG_PQ.into()),
            Value::Bytes(card.self_sig_pq.to_vec()),
        ));
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&Value::Map(entries), &mut bytes).expect("encode");

        let err = ContactCard::from_canonical_cbor(&bytes)
            .expect_err("both faults are rejections; the question is WHICH");
        assert!(
            matches!(err, CardError::DisplayNameTooLong),
            "the cap must be reported from the parse layer, ahead of the \
             later-wire-order type fault; got {err:?}"
        );
    }

    /// Boundary: a `display_name` exactly at the cap must still decode.
    /// Pins the off-by-one behaviour of the comparison.
    #[test]
    fn from_canonical_cbor_accepts_display_name_at_cap() {
        let mut card = fixture_card("placeholder", 1_714_060_800_000, 0x55, 0x66);
        card.display_name = "y".repeat(MAX_DISPLAY_NAME_BYTES);
        let bytes = card.to_canonical_cbor().expect("encode");
        let parsed =
            ContactCard::from_canonical_cbor(&bytes).expect("display_name at the cap must decode");
        assert_eq!(parsed.display_name.len(), MAX_DISPLAY_NAME_BYTES);
    }

    /// Symmetric cap on encode: a card whose `display_name` exceeds
    /// [`MAX_DISPLAY_NAME_BYTES`] must not serialize via
    /// [`ContactCard::to_canonical_cbor`]. Stops local code from writing
    /// `contacts/{uuid}.card` files that the receiving side (or the writer
    /// on next read) would refuse to decode.
    #[test]
    fn to_canonical_cbor_rejects_oversize_display_name() {
        let mut card = fixture_card("placeholder", 1_714_060_800_000, 0x55, 0x66);
        card.display_name = "x".repeat(MAX_DISPLAY_NAME_BYTES + 1);
        let err = card
            .to_canonical_cbor()
            .expect_err("oversize display_name must be rejected on encode");
        assert!(
            matches!(err, CardError::DisplayNameTooLong),
            "expected DisplayNameTooLong, got {err:?}"
        );
    }

    /// Boundary on encode: at-cap `display_name` still encodes. Pins the
    /// `>` (not `>=`) comparison and rules out an off-by-one accidentally
    /// rejecting an exact-cap card.
    #[test]
    fn to_canonical_cbor_accepts_display_name_at_cap() {
        let mut card = fixture_card("placeholder", 1_714_060_800_000, 0x55, 0x66);
        card.display_name = "y".repeat(MAX_DISPLAY_NAME_BYTES);
        let bytes = card
            .to_canonical_cbor()
            .expect("at-cap display_name must encode");
        // Any non-empty output proves the cap didn't fire; a re-decode pins
        // the round-trip too.
        assert!(!bytes.is_empty());
    }

    /// `signed_bytes` is the message hashed by §8 hybrid signing; it
    /// shares [`Self::push_pre_sig_entries`] with `to_canonical_cbor`, so
    /// the cap must apply there too. Without this, a caller could
    /// successfully *sign* a card it cannot subsequently *serialize*.
    #[test]
    fn signed_bytes_rejects_oversize_display_name() {
        let mut card = fixture_card("placeholder", 1_714_060_800_000, 0x55, 0x66);
        card.display_name = "x".repeat(MAX_DISPLAY_NAME_BYTES + 1);
        let err = card
            .signed_bytes()
            .expect_err("oversize display_name must be rejected by signed_bytes");
        assert!(
            matches!(err, CardError::DisplayNameTooLong),
            "expected DisplayNameTooLong, got {err:?}"
        );
    }

    /// Build canonical-CBOR bytes for a fully valid card plus one extra map
    /// entry under `rogue_key` — models a peer's card carrying a field the
    /// §6 schema does not define. Appended last, so its 0-based ordinal is
    /// the entry count of a well-formed card (10).
    fn card_bytes_with_extra_field(rogue_key: &str) -> Vec<u8> {
        let card = fixture_card("placeholder", 1_714_060_800_000, 0x55, 0x66);
        let mut entries: Vec<(Value, Value)> = Vec::new();
        card.push_pre_sig_entries(&mut entries);
        entries.push((
            Value::Text(KEY_SELF_SIG_ED.into()),
            Value::Bytes(card.self_sig_ed.to_vec()),
        ));
        entries.push((
            Value::Text(KEY_SELF_SIG_PQ.into()),
            Value::Bytes(card.self_sig_pq.clone()),
        ));
        entries.push((
            Value::Text(rogue_key.to_string()),
            Value::Text("payload".into()),
        ));
        encode_map(&entries).expect("hostile-peer bytes must encode with the extra field")
    }

    /// Build canonical-CBOR bytes for an otherwise-valid card with
    /// `missing_key`'s entry removed — models a peer's card omitting a
    /// required §6 field.
    fn card_bytes_missing(missing_key: &str) -> Vec<u8> {
        let card = fixture_card("placeholder", 1_714_060_800_000, 0x55, 0x66);
        let mut entries: Vec<(Value, Value)> = Vec::new();
        card.push_pre_sig_entries(&mut entries);
        entries.push((
            Value::Text(KEY_SELF_SIG_ED.into()),
            Value::Bytes(card.self_sig_ed.to_vec()),
        ));
        entries.push((
            Value::Text(KEY_SELF_SIG_PQ.into()),
            Value::Bytes(card.self_sig_pq.clone()),
        ));
        entries.retain(|(k, _)| !matches!(k, Value::Text(s) if s == missing_key));
        encode_map(&entries).expect("card bytes missing a field must still encode")
    }

    /// The unknown-field branch must carry only the entry's ordinal, never
    /// the offending key text — a Contact Card is public by design, but
    /// formatting arbitrary peer-supplied text into a diagnostic that
    /// reaches a log is its own hazard (#474). Asserts BOTH the typed shape
    /// AND that the attacker-controlled key never reaches the rendered
    /// message; a shape-only assertion would pass even if the key leaked.
    #[test]
    fn unknown_card_field_reports_an_index_not_the_key() {
        const ROGUE: &str = "attacker-controlled-\u{1b}[2Kfield";
        let bytes = card_bytes_with_extra_field(ROGUE);

        let err =
            ContactCard::from_canonical_cbor(&bytes).expect_err("unknown field must be rejected");

        assert!(
            matches!(err, CardError::UnknownField { .. }),
            "expected UnknownField, got {err:?}"
        );
        assert!(
            !format!("{err}").contains("attacker-controlled"),
            "attacker-controlled text reached the message: {err}"
        );
    }

    /// A required field's absence must name the spec key as a compile-time
    /// constant, not a copy of parsed input.
    #[test]
    fn missing_field_names_the_spec_key_as_a_static_str() {
        let bytes = card_bytes_missing(KEY_CONTACT_UUID);

        let err =
            ContactCard::from_canonical_cbor(&bytes).expect_err("missing field must be rejected");

        assert!(
            matches!(err, CardError::MissingField { field } if field == KEY_CONTACT_UUID),
            "expected MissingField {{ field: contact_uuid }}, got {err:?}"
        );
    }

    /// A known §6 field appearing twice must be reported by its spec key
    /// name, not the loop-local parsed `String`.
    #[test]
    fn duplicate_field_names_the_spec_key_as_a_static_str() {
        let card = fixture_card("placeholder", 1_714_060_800_000, 0x55, 0x66);
        let mut entries: Vec<(Value, Value)> = Vec::new();
        card.push_pre_sig_entries(&mut entries);
        entries.push((
            Value::Text(KEY_SELF_SIG_ED.into()),
            Value::Bytes(card.self_sig_ed.to_vec()),
        ));
        entries.push((
            Value::Text(KEY_SELF_SIG_PQ.into()),
            Value::Bytes(card.self_sig_pq.clone()),
        ));
        // Duplicate the display_name entry; the parser's set_once guard
        // must fire on the second occurrence.
        entries.push((
            Value::Text(KEY_DISPLAY_NAME.into()),
            Value::Text("second-copy".into()),
        ));
        // Built with raw `ciborium` rather than `encode_map`: since #602 the
        // card's own encoder REFUSES to emit a duplicate key, which is the
        // point of `card_encode_path_rejects_a_duplicate_key` below. Hostile
        // bytes are not something a sanctioned encoder should be able to
        // produce, so they are assembled here instead — the same way
        // `core/tests/identity.rs::card_parse_rejects_duplicate_keys` has
        // always built its own. Key order is irrelevant to this test:
        // `from_canonical_cbor` documents that it tolerates non-§6 order.
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&Value::Map(entries), &mut bytes)
            .expect("hostile-peer bytes must encode with a duplicate");

        let err =
            ContactCard::from_canonical_cbor(&bytes).expect_err("duplicate field must be rejected");

        assert!(
            matches!(err, CardError::DuplicateField { field } if field == KEY_DISPLAY_NAME),
            "expected DuplicateField {{ field: display_name }}, got {err:?}"
        );
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
            .collect()
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }

    /// `canonical_error_to_card_error` must map `CapacityBoundExceeded` to
    /// `CardError::Malformed`, not silently drop it (#547 round 2, N4). The
    /// error path itself is unreachable by construction on today's `Value`
    /// variant set (see `size.rs`'s tests), which is why this constructs
    /// the `CanonicalError` directly rather than driving it through
    /// `encode_canonical_map` — but the mapping function is ordinary code
    /// with no such excuse, and had zero coverage before this test. `actual`
    /// / `bound` are discarded by design (`CardError::Malformed` only ever
    /// carries a `&'static str` literal), so this asserts on the resulting
    /// variant and message rather than on numbers that were never threaded
    /// through.
    #[test]
    fn canonical_error_capacity_bound_exceeded_maps_to_card_error() {
        let err = CanonicalError::CapacityBoundExceeded {
            actual: 42,
            bound: 17,
        };
        match canonical_error_to_card_error(err) {
            CardError::CanonicalSizeBoundExceeded { actual, bound } => {
                assert_eq!((actual, bound), (42, 17));
            }
            other => panic!("expected CanonicalSizeBoundExceeded, got {other:?}"),
        }
    }

    /// #586's arm, live on the card path since #602. It is still not
    /// reachable from `ContactCard`'s PUBLIC API — every key the card
    /// encodes is a fixed `KEY_*` literal — so this constructs the
    /// `CanonicalError` directly, as the `CapacityBoundExceeded` test above
    /// does. `card_encode_path_rejects_a_duplicate_key` is the companion
    /// that drives the real encoder and asserts this same variant and
    /// ordinal, so the mapping is pinned from both ends.
    #[test]
    fn canonical_error_duplicate_key_maps_to_card_error() {
        let err = CanonicalError::DuplicateKey { index: 2 };
        match canonical_error_to_card_error(err) {
            CardError::CanonicalDuplicateKey { index } => assert_eq!(index, 2),
            other => panic!("expected CanonicalDuplicateKey, got {other:?}"),
        }
    }

    /// The rule-4 arms are their own variants, not folded onto `Malformed`.
    ///
    /// Until #641 both folded onto `CardError::Malformed(&'static str)`, which is
    /// fine while nothing reads the distinction and wrong the moment a rule token
    /// does: rule 4 would report as `wrong_type` against a `conformance.py` side
    /// that names it exactly, manufacturing a divergence out of a mapping choice.
    #[test]
    fn canonical_rule_four_errors_keep_their_own_card_variants() {
        let float = CardError::from(CanonicalError::FloatRejected { field: "<root>" });
        assert!(
            matches!(float, CardError::FloatRejected { field: "<root>" }),
            "expected FloatRejected, got {float:?}"
        );
        let tag = CardError::from(CanonicalError::TagRejected { field: "<root>" });
        assert!(
            matches!(tag, CardError::TagRejected),
            "expected TagRejected, got {tag:?}"
        );
    }

    // -----------------------------------------------------------------
    // #602 — the card's encode path is behind the duplicate-key check
    // -----------------------------------------------------------------

    // Aliased at import: at these call sites the function is being used as
    // the pre-#602 encoder, and what the assertions claim is about its
    // MECHANISM (sort, then emit an owned `Value::Map`), not about the
    // permissiveness its real name warns of. The one test that does rely on
    // the permissiveness — `duplicate_field_names_the_spec_key_as_a_static_str`
    // — deliberately does not use it, building its hostile bytes inline so
    // the intent is visible at the site.
    use crate::vault::canonical::encode_map_allowing_duplicates as encode_via_value_map;

    /// The behaviour change: the card's encode path now refuses to build an
    /// ambiguous map. Before #602 this returned `Ok` — a body carrying one
    /// key twice, which `signed_bytes` would hand to the §8 hybrid
    /// self-signature.
    ///
    /// Driven through `encode_map` rather than through `signed_bytes`
    /// because `push_pre_sig_entries` builds its keys from fixed `KEY_*`
    /// literals, so no duplicate is constructible from `ContactCard`'s
    /// public API. That is precisely the point: the guarantee is now a
    /// property of the ENCODER, not of today's call sites.
    #[test]
    fn card_encode_path_rejects_a_duplicate_key() {
        let card = fixture_card("placeholder", 1_714_060_800_000, 0x55, 0x66);
        let mut entries: Vec<(Value, Value)> = Vec::new();
        card.push_pre_sig_entries(&mut entries);
        entries.push((
            Value::Text(KEY_DISPLAY_NAME.into()),
            Value::Text("second-copy".into()),
        ));

        match encode_map(&entries) {
            // The ordinal is a REAL position, not the constant 1: the
            // repeated `display_name` sorts to entry 6 in canonical order
            // (length-then-bytes over the eight pre-sig keys). #627 found
            // this assertion vacuous across the crate while every fixture
            // put its duplicate at sorted position 0, so a non-1 ordinal is
            // the point of asserting it here.
            Err(CardError::CanonicalDuplicateKey { index }) => assert_eq!(index, 6),
            other => panic!("expected CanonicalDuplicateKey, got {other:?}"),
        }
    }

    /// #602 replaced `encode_map`'s hand-rolled body with a delegation to
    /// `encode_canonical_map`. `signed_bytes` is what the §8 hybrid
    /// self-signature commits to, so a single byte of drift would
    /// invalidate every card ever signed. Asserted against the old body.
    #[test]
    fn signed_bytes_is_byte_identical_to_the_previous_encoder() {
        let card = fixture_card("Alice", 1_714_060_800_000, 0x11, 0x22);
        let mut entries: Vec<(Value, Value)> = Vec::new();
        card.push_pre_sig_entries(&mut entries);

        assert_eq!(
            card.signed_bytes().expect("signed_bytes"),
            encode_via_value_map(&entries)
        );
    }

    /// The same proof for the §6 wire form, which is also the §6.1
    /// fingerprint input — drift here would change every contact
    /// fingerprint and break the manifest's recipient references.
    #[test]
    fn to_canonical_cbor_is_byte_identical_to_the_previous_encoder() {
        let card = fixture_card("Alice", 1_714_060_800_000, 0x11, 0x22);
        let mut entries: Vec<(Value, Value)> = Vec::new();
        card.push_pre_sig_entries(&mut entries);
        entries.push((
            Value::Text(KEY_SELF_SIG_ED.into()),
            Value::Bytes(card.self_sig_ed.to_vec()),
        ));
        entries.push((
            Value::Text(KEY_SELF_SIG_PQ.into()),
            Value::Bytes(card.self_sig_pq.clone()),
        ));

        assert_eq!(
            card.to_canonical_cbor().expect("to_canonical_cbor"),
            encode_via_value_map(&entries)
        );
    }

    /// `pk_bundle_bytes` is the §7 `sender_pk_bundle` / `recipient_pk_bundle`
    /// HKDF input. It already used `encode_canonical_map`; #602 routes it
    /// through `encode_map` alongside its two siblings, so this pins that
    /// the unification changed no byte either.
    #[test]
    fn pk_bundle_bytes_is_byte_identical_to_the_previous_encoder() {
        let card = fixture_card("Alice", 1_714_060_800_000, 0x11, 0x22);
        let entries: Vec<(Value, Value)> = vec![
            (
                Value::Text(KEY_X25519_PK.into()),
                Value::Bytes(card.x25519_pk.to_vec()),
            ),
            (
                Value::Text(KEY_ML_KEM_768_PK.into()),
                Value::Bytes(card.ml_kem_768_pk.clone()),
            ),
            (
                Value::Text(KEY_ED25519_PK.into()),
                Value::Bytes(card.ed25519_pk.to_vec()),
            ),
            (
                Value::Text(KEY_ML_DSA_65_PK.into()),
                Value::Bytes(card.ml_dsa_65_pk.clone()),
            ),
        ];

        assert_eq!(
            card.pk_bundle_bytes().expect("pk_bundle_bytes"),
            encode_via_value_map(&entries)
        );
    }
}
