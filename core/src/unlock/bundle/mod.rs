//! IdentityBundle plaintext (`docs/crypto-design.md` §5).
//!
//! The §5 record carries the four `(sk, pk)` pairs that constitute a user's
//! cryptographic identity, plus a 16-byte UUID, a display name, and a
//! creation timestamp (Unix milliseconds). The wire form is canonical CBOR
//! per §6.2 (RFC 8949 §4.2.1 deterministic encoding).
//!
//! ## Canonical CBOR
//!
//! Mirrors the rules also documented in [`crate::identity::card`]:
//!
//! 1. Map shape with text-string keys.
//! 2. Map keys sorted bytewise lexicographically by their canonical encoded
//!    form. For all-tstr keys this reduces to: shorter key first; among
//!    equal-length keys, bytewise UTF-8 compare. The §5 listing order is
//!    descriptive, not normative for byte order.
//! 3. Shortest-form lengths and integers (default for `ciborium`'s `Value`
//!    serializer).
//! 4. Definite-length, no tags, no floats, no indefinite-length items.
//! 5. Duplicate keys rejected on parse.
//!
//! ## Strict canonical-input rule
//!
//! [`IdentityBundle::from_canonical_cbor`] rejects any input that is not in
//! RFC 8949 §4.2.1 canonical form. Unlike the contact-card case, the bundle
//! plaintext is never directly fingerprinted; the strictness is about
//! defending against suite drift. Anything other than the exact §5 byte
//! shape signals either an out-of-spec encoder or a deliberately malformed
//! file, and is rejected so a future suite migration can rely on the v1
//! reader recognising v1 inputs only.
//!
//! ## ML-DSA-65 secret-key representation (deviation from §5)
//!
//! The §5 listing pins `ml_dsa_65_sk` at 4032 bytes, the FIPS 204 expanded
//! signing-key encoding. We instead store the 32-byte FIPS 204 seed (`xi` in
//! KeyGen_internal), matching what [`crate::crypto::sig`] returns from
//! [`crate::crypto::sig::generate_ml_dsa_65`] (and what the upstream
//! `ml-dsa` 0.1.0-rc.8 crate now considers canonical — the 4032-byte
//! encoding is `#[deprecated]` there). The two representations are
//! information-equivalent: the expanded form is a deterministic function of
//! the seed. See `crate::crypto::sig` module docs. This is a deliberate
//! departure from `docs/crypto-design.md` §5 wording; the §5 spec
//! antedates the upstream crate's seed-only direction. The on-disk byte
//! length for the `ml_dsa_65_sk` CBOR field is therefore 32 in this
//! implementation.
//!
//! ## Layout
//!
//! Split by role (#543); every `crate::unlock::bundle::*` path is unchanged.
//!
//! - this file: the §14 constants, the §5 CBOR key names, [`BundleError`],
//!   [`IdentityBundle`] with its redacting `Debug`, and [`generate`].
//! - `encode.rs`: [`IdentityBundle::to_canonical_cbor`] and the
//!   `CanonicalError` to `BundleError` mapping.
//! - `decode.rs`: [`IdentityBundle::from_canonical_cbor`], the strict decoder.
//! - `take.rs`: `set_once` and the `take_*` value extractors the decoder
//!   calls, each of which wipes a value it rejects.

use core::fmt;

use rand_core::{CryptoRng, RngCore};

use crate::cbor::CborFault;
use crate::crypto::kem::{generate_ml_kem_768, generate_x25519, X25519_PK_LEN, X25519_SK_LEN};
use crate::crypto::secret::Sensitive;
use crate::crypto::sig::{
    generate_ed25519, generate_ml_dsa_65, ED25519_PK_LEN, ED25519_SK_LEN, ML_DSA_65_SEED_LEN,
};

mod decode;
mod encode;
mod take;
#[cfg(test)]
mod tests;

/// User UUID length, in bytes (§5).
pub const USER_UUID_LEN: usize = 16;

// BUNDLE_ML_DSA_65_SK_LEN intentionally re-exposes the seed-length constant under a bundle-prefixed name to make the spec/seed semantic explicit at the bundle layer.
/// ML-DSA-65 secret-key length as stored in the bundle, in bytes.
///
/// This is the FIPS 204 seed length (32), not the §5 spec's 4032-byte
/// expanded encoding. The bundle-prefixed name makes the seed-vs-expanded
/// distinction explicit at the bundle layer, where the on-disk encoding
/// is fixed at 32 B regardless of any future renaming in `crypto::sig`.
/// See module docs for the full rationale.
pub const BUNDLE_ML_DSA_65_SK_LEN: usize = ML_DSA_65_SEED_LEN;

// CBOR map keys (§5). Used only within `unlock::bundle`; centralised so a typo
// becomes a compile-time fix rather than a silent encoding drift.
const KEY_USER_UUID: &str = "user_uuid";
const KEY_DISPLAY_NAME: &str = "display_name";
const KEY_X25519_SK: &str = "x25519_sk";
const KEY_X25519_PK: &str = "x25519_pk";
const KEY_ML_KEM_768_SK: &str = "ml_kem_768_sk";
const KEY_ML_KEM_768_PK: &str = "ml_kem_768_pk";
const KEY_ED25519_SK: &str = "ed25519_sk";
const KEY_ED25519_PK: &str = "ed25519_pk";
const KEY_ML_DSA_65_SK: &str = "ml_dsa_65_sk";
const KEY_ML_DSA_65_PK: &str = "ml_dsa_65_pk";
const KEY_CREATED_AT: &str = "created_at";

/// Number of entries in the §5 identity-bundle CBOR map. A capacity hint
/// for `CanonicalMap::with_capacity`, not an invariant — `push` is correct
/// at any capacity.
const BUNDLE_FIELD_COUNT: usize = 11;

/// Errors from bundle CBOR encode and decode.
#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    /// `ciborium` failed at the byte level. Carries a classified fault, never
    /// the upstream message (#474 — see [`crate::cbor`]).
    #[error("CBOR error: {0}")]
    CborFault(CborFault),

    /// The bytes parsed as CBOR but did not match the §5 bundle shape.
    /// A fixed structural description from a closed set of literals.
    #[error("malformed identity bundle: {0}")]
    Malformed(&'static str),

    /// Input parsed but was not in RFC 8949 §4.2.1 canonical form (e.g. keys
    /// not in bytewise lexicographic order, non-shortest length prefixes,
    /// indefinite-length items). Strictness defends against suite drift —
    /// the v1 bundle plaintext is fully specified, and any deviation in
    /// shape signals an out-of-spec writer or tampering.
    #[error("input was not in canonical CBOR form")]
    NonCanonicalCbor,

    /// A map key was present that the v1 spec does not define. The bundle is
    /// fully-specified; an unknown field signals suite drift and is rejected.
    ///
    /// Carries the entry's 0-based ordinal, never the key: this map is the
    /// DECRYPTED identity bundle, so an unrecognised key is unreviewed
    /// plaintext (#474).
    #[error("unknown bundle field at entry #{}", .index + 1)]
    UnknownField {
        /// 0-based ordinal of the offending entry.
        index: usize,
    },

    /// A known §5 field appeared more than once. RFC 8949 §5.4 forbids
    /// duplicates in canonical input. `field` is a spec key name — this is
    /// raised from `set_once`, reached only after the unknown-key arm has
    /// rejected anything not in the §5 set.
    ///
    /// A tuple variant like [`Self::MissingField`] beside it, where
    /// `CardError::DuplicateField` is a struct variant like its own
    /// `MissingField`. The two enums are left unaligned on purpose (#484).
    #[error("duplicate bundle field: {0}")]
    DuplicateField(&'static str),

    /// A required field was absent from the parsed top-level CBOR map. The
    /// payload is the §5 CBOR key name (e.g. "user_uuid", "x25519_pk") to keep
    /// errors machine-readable; sibling errors include `UnknownField` and
    /// `WrongKeySize` for the same field-shape concerns.
    #[error("missing required field: {0}")]
    MissingField(&'static str),

    /// A fixed-size byte string field arrived with an unexpected length.
    #[error("wrong key size for {field}: expected {expected}, got {got}")]
    WrongKeySize {
        /// The §5 CBOR key whose value had the wrong length.
        field: &'static str,
        /// Expected byte length per §5 (see `crypto::kem` / `crypto::sig`
        /// length constants and [`BUNDLE_ML_DSA_65_SK_LEN`]).
        expected: usize,
        /// Actual byte length seen on the wire.
        got: usize,
    },

    /// A §5 key-material field held a CBOR value that is not a byte string
    /// (#552). Raised by the three byte-string extractors only; a wrong type
    /// under `display_name` or `created_at` is still [`Self::Malformed`], and
    /// under `user_uuid` [`Self::InvalidUuid`]. Both payloads are
    /// compile-time literals, never wire data.
    #[error("wrong value type for {field}: expected {expected}")]
    WrongValueType {
        /// The §5 CBOR key whose value had the wrong type.
        field: &'static str,
        /// The CBOR type §5 requires there, e.g. "byte string".
        expected: &'static str,
    },

    /// `user_uuid` was present but not the required 16 bytes.
    #[error("invalid UUID")]
    InvalidUuid,

    /// `created_at` was present but did not fit a `u64` Unix-millisecond
    /// timestamp.
    #[error("invalid timestamp")]
    InvalidTimestamp,
}

/// IdentityBundle plaintext per `docs/crypto-design.md` §5.
///
/// Carries the four `(sk, pk)` pairs of the v1 hybrid suite, plus the
/// 16-byte user UUID, a display name, and a creation timestamp.
///
/// Secret-key fields are wrapped in [`Sensitive`] (or
/// [`SecretBytes`](crate::crypto::secret::SecretBytes) for
/// runtime-sized PQC keys) so they zeroize on drop. The bundle does not
/// derive `Clone`, `Debug`, or `PartialEq`: cloning would silently
/// duplicate secret material; a derived `Debug` would leak it; equality is
/// only ever asked of test code, which compares exposed contents
/// field-by-field.
pub struct IdentityBundle {
    /// 128-bit user UUID, the same bytes as `contact_uuid` on the §6
    /// Contact Card.
    pub user_uuid: [u8; USER_UUID_LEN],
    /// User-facing label. UTF-8; no length cap enforced here.
    pub display_name: String,
    /// X25519 secret key, 32 bytes.
    pub x25519_sk: Sensitive<[u8; X25519_SK_LEN]>,
    /// X25519 public key, 32 bytes.
    pub x25519_pk: [u8; X25519_PK_LEN],
    /// ML-KEM-768 secret (decapsulation) key, 2400 bytes (FIPS 203). Stored
    /// as `Sensitive<Vec<u8>>` because the upstream `ml-kem` type is
    /// runtime-sized via const generics.
    pub ml_kem_768_sk: Sensitive<Vec<u8>>,
    /// ML-KEM-768 public (encapsulation) key, 1184 bytes (FIPS 203).
    pub ml_kem_768_pk: Vec<u8>,
    /// Ed25519 secret key, 32 bytes.
    pub ed25519_sk: Sensitive<[u8; ED25519_SK_LEN]>,
    /// Ed25519 public key, 32 bytes.
    pub ed25519_pk: [u8; ED25519_PK_LEN],
    /// ML-DSA-65 signing-key seed, 32 bytes (FIPS 204 `xi`). Stored as
    /// `Sensitive<Vec<u8>>` for symmetry with [`Self::ml_kem_768_sk`] —
    /// the future suite-migration path will replace this with a different
    /// PQC scheme whose seed length may differ. See module docs for the
    /// deviation from §5's 4032-byte expanded encoding.
    pub ml_dsa_65_sk: Sensitive<Vec<u8>>,
    /// ML-DSA-65 public key, 1952 bytes (FIPS 204).
    pub ml_dsa_65_pk: Vec<u8>,
    /// Creation timestamp, Unix milliseconds. Encoded under the §5 CBOR key
    /// `"created_at"`; the struct field name is more descriptive of the unit.
    pub created_at_ms: u64,
}

/// Redacted debug representation. The four secret-key fields are sensitive;
/// the only externally observable structure is the public-key shapes,
/// metadata fields, and a `<redacted>` placeholder for each secret. Mirrors
/// the policy on [`crate::unlock::mnemonic::Mnemonic`] — a derived `Debug`
/// would defeat the zeroize-on-drop discipline by leaking through
/// formatting.
impl fmt::Debug for IdentityBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityBundle")
            .field("user_uuid", &self.user_uuid)
            .field("display_name", &self.display_name)
            .field("x25519_sk", &"<redacted>")
            .field("x25519_pk", &self.x25519_pk)
            .field("ml_kem_768_sk", &"<redacted>")
            .field("ml_kem_768_pk_len", &self.ml_kem_768_pk.len())
            .field("ed25519_sk", &"<redacted>")
            .field("ed25519_pk", &self.ed25519_pk)
            .field("ml_dsa_65_sk", &"<redacted>")
            .field("ml_dsa_65_pk_len", &self.ml_dsa_65_pk.len())
            .field("created_at_ms", &self.created_at_ms)
            .finish()
    }
}

/// Generate a fresh IdentityBundle using the provided CSPRNG.
///
/// Draws a fresh `user_uuid` and four keypairs (X25519, ML-KEM-768,
/// Ed25519, ML-DSA-65). The caller supplies `display_name` and
/// `created_at_ms`; both are cleartext public material in the §5 record.
///
/// In production, `rng` is `rand_core::OsRng` (per
/// `docs/crypto-design.md` §13). Tests pin determinism by passing a seeded
/// `ChaCha20Rng` instead.
pub fn generate(
    display_name: &str,
    created_at_ms: u64,
    rng: &mut (impl RngCore + CryptoRng),
) -> IdentityBundle {
    let mut user_uuid = [0u8; USER_UUID_LEN];
    rng.fill_bytes(&mut user_uuid);

    let (x25519_sk, x25519_pk) = generate_x25519(rng);
    let (ml_kem_768_sk_owned, ml_kem_768_pk_owned) = generate_ml_kem_768(rng);
    let (ed25519_sk, ed25519_pk) = generate_ed25519(rng);
    let (ml_dsa_65_sk_owned, ml_dsa_65_pk_owned) = generate_ml_dsa_65(rng);

    // The kem/sig modules wrap their PQC secrets in module-private newtypes
    // (`MlKem768Secret`, `MlDsa65Secret`) that own a `SecretBytes`. The
    // bundle stores a `Sensitive<Vec<u8>>` so callers see one uniform
    // expose-style accessor across all four secret keys. We copy the bytes
    // through `expose()` (the only public read accessor) — this is one
    // visible secret read at construction time, and the original wrapper is
    // dropped (and its `SecretBytes` zeroized) at the end of this function.
    let ml_kem_768_sk = Sensitive::new(ml_kem_768_sk_owned.expose().to_vec());
    let ml_dsa_65_sk = Sensitive::new(ml_dsa_65_sk_owned.expose().to_vec());

    IdentityBundle {
        user_uuid,
        display_name: display_name.to_string(),
        x25519_sk,
        x25519_pk,
        ml_kem_768_sk,
        ml_kem_768_pk: ml_kem_768_pk_owned.as_bytes().to_vec(),
        ed25519_sk,
        ed25519_pk,
        ml_dsa_65_sk,
        ml_dsa_65_pk: ml_dsa_65_pk_owned.as_bytes().to_vec(),
        created_at_ms,
    }
}
