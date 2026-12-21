//! [`IdentityBundle::to_canonical_cbor`] and the mapping from the shared
//! canonical encoder's errors onto [`BundleError`].

#[cfg(test)]
use ciborium::Value;

use super::{
    BundleError, IdentityBundle, BUNDLE_FIELD_COUNT, KEY_CREATED_AT, KEY_DISPLAY_NAME,
    KEY_ED25519_PK, KEY_ED25519_SK, KEY_ML_DSA_65_PK, KEY_ML_DSA_65_SK, KEY_ML_KEM_768_PK,
    KEY_ML_KEM_768_SK, KEY_USER_UUID, KEY_X25519_PK, KEY_X25519_SK,
};
use crate::crypto::secret::SecretBytes;
use crate::vault::canonical::{to_canonical_vec, CanonicalError, CanonicalMap, CanonicalValue};

impl IdentityBundle {
    /// Canonical CBOR encoding of the §5 plaintext map. Output is
    /// deterministic: encoding twice produces identical bytes, and any
    /// conformant RFC 8949 §4.2.1 encoder produces the same output.
    ///
    /// Returns [`SecretBytes`], not `Vec<u8>` (#571): this output is the
    /// highest-value plaintext buffer in the crate — cleartext CBOR of the
    /// X25519 secret key, the 2400-byte ML-KEM-768 decapsulation key, the
    /// Ed25519 secret key and the ML-DSA-65 seed. Returning the wrapper
    /// rather than leaving a caller to apply one means the wrap cannot be
    /// deleted without a compile error — a stronger guarantee than a
    /// caller-side `SecretBytes::new(..)` call, which is deletable with the
    /// whole suite still green (verified by execution, #558). This closes
    /// the last gap in that specific sibling group — `record::encode`,
    /// `block::encode_plaintext` and `encode_manifest` made the same move
    /// under #558/#565, and this was the one still returning `Vec<u8>`.
    /// It is NOT the last `core` encoder of decrypted plaintext to return a
    /// bare `Vec<u8>`: `UnknownValue::to_canonical_cbor`
    /// ([`crate::vault::record`]) also serialises decrypted content and has
    /// no wrapper at any point — untouched by this change, and tracked
    /// separately (the memory-hygiene memo's still-open "`UnknownValue` has
    /// no `Zeroize` impl" gap).
    ///
    /// The guarantee is about the TYPE, not about an observable wipe: freed
    /// heap is not observable from safe Rust, so this signature makes no
    /// claim about what happened to any earlier allocation. What it does
    /// guarantee is that `Drop` runs on THIS buffer on every exit a caller
    /// takes while holding it — a normal return, an early `?`, or an
    /// unwinding panic. The production caller
    /// (`unlock::create_vault_unchecked`) still hands the plaintext to
    /// [`crate::crypto::aead::encrypt`] as `&[u8]`, via `.expose()` — the
    /// AEAD primitive is a general one and does not itself require its
    /// plaintext to be secret.
    pub fn to_canonical_cbor(&self) -> Result<SecretBytes, BundleError> {
        // Every value BORROWS. The four long-term secret keys — X25519,
        // ML-KEM-768 (2400 B), Ed25519 and ML-DSA-65 — used to be cloned out
        // of their `Sensitive` wrappers into owned `Value::Bytes` on EVERY
        // encode, then wiped by `SecretEntries::drop`. Wiping is the fallback
        // mechanism; a copy that never exists needs no wipe and cannot be
        // missed by a future caller (#569). `SecretEntries` remains on the
        // DECODE side (`decode.rs`), where ciborium's parser owns the
        // allocation and elimination is not available.
        //
        // Push order is irrelevant: `CanonicalMap`'s `Serialize` imposes the
        // RFC 8949 4.2.1 order at serialise time.
        let mut map = CanonicalMap::with_capacity(BUNDLE_FIELD_COUNT);
        map.push(KEY_USER_UUID, CanonicalValue::Bytes(&self.user_uuid));
        map.push(KEY_DISPLAY_NAME, CanonicalValue::Text(&self.display_name));
        map.push(
            KEY_X25519_SK,
            CanonicalValue::Bytes(self.x25519_sk.expose()),
        );
        map.push(KEY_X25519_PK, CanonicalValue::Bytes(&self.x25519_pk));
        map.push(
            KEY_ML_KEM_768_SK,
            CanonicalValue::Bytes(self.ml_kem_768_sk.expose()),
        );
        map.push(
            KEY_ML_KEM_768_PK,
            CanonicalValue::Bytes(&self.ml_kem_768_pk),
        );
        map.push(
            KEY_ED25519_SK,
            CanonicalValue::Bytes(self.ed25519_sk.expose()),
        );
        map.push(KEY_ED25519_PK, CanonicalValue::Bytes(&self.ed25519_pk));
        map.push(
            KEY_ML_DSA_65_SK,
            CanonicalValue::Bytes(self.ml_dsa_65_sk.expose()),
        );
        map.push(KEY_ML_DSA_65_PK, CanonicalValue::Bytes(&self.ml_dsa_65_pk));
        map.push(KEY_CREATED_AT, CanonicalValue::Uint(self.created_at_ms));

        to_canonical_vec(&map)
            .map(SecretBytes::new)
            .map_err(canonical_error_to_bundle_error)
    }
}

/// Lift a [`CanonicalError`] from the shared [`crate::vault::canonical`]
/// helpers into the bundle-layer error surface. Same pattern as
/// `identity::card::canonical_error_to_card_error` — a free function rather
/// than a `From` impl, since nothing in this crate matches over `BundleError`
/// exhaustively (unlike `RecordError` / `BlockError`, which gained a
/// dedicated `CanonicalSizeBoundExceeded` variant when they wired in the same
/// module) — so folding every arm into the two variants `BundleError`
/// already had is the smaller surface change.
///
/// `to_canonical_cbor`'s only call into the shared module is
/// [`crate::vault::canonical::to_canonical_vec`] (#569 — previously
/// [`crate::vault::canonical::encode_canonical_map`]), which never itself
/// calls [`crate::vault::canonical::reject_floats_and_tags`] — so
/// `FloatRejected` / `TagRejected` are structurally unreachable from this
/// file's own call site today (`CanonicalValue` has no arm that can carry a
/// float, and `to_canonical_cbor` never uses `CanonicalValue::Borrowed`).
/// They still need a match arm: `CanonicalError` is one type shared across
/// every caller of the module, not scoped per function, so this `match`
/// must stay exhaustive regardless of which arms THIS caller can actually
/// trigger.
fn canonical_error_to_bundle_error(e: CanonicalError) -> BundleError {
    match e {
        CanonicalError::CborEncode(fault) => BundleError::CborFault(fault),
        CanonicalError::FloatRejected { .. } => {
            BundleError::Malformed("float values are not permitted in canonical CBOR")
        }
        // #586: the value handed in repeats a CBOR map key, which would
        // encode to an ambiguous body. Unreachable in practice —
        // `to_canonical_cbor` pushes eleven fixed `KEY_*` literals and this
        // type has no forward-compat `unknown` bag — but the bundle DOES go
        // through `to_canonical_vec`, so this arm is structurally live, as
        // `identity::card`'s twin has been since #602. `index` is discarded
        // because `BundleError::Malformed` carries only fixed `&'static str`
        // literals — a shape constraint of that variant, NOT a #474
        // plaintext concern: `CanonicalError::DuplicateKey`'s own doc
        // certifies `index` as data-free by construction.
        CanonicalError::DuplicateKey { .. } => {
            BundleError::Malformed("duplicate CBOR map key in canonical encoding")
        }
        CanonicalError::TagRejected { .. } => {
            BundleError::Malformed("CBOR tags are not permitted in canonical CBOR")
        }
        // `actual`/`bound` are discarded rather than threaded through:
        // `BundleError::Malformed` only carries a fixed `&'static str`
        // literal (#474 — the bundle plaintext is decrypted content, so no
        // producer here interpolates a runtime value into an error
        // message), and this is a post-hoc tripwire for a future
        // `ciborium::Value` variant the shared module's size bound cannot
        // name, not a routine error path worth a richer payload.
        CanonicalError::CapacityBoundExceeded { .. } => {
            BundleError::Malformed("canonical CBOR encode exceeded its reserved size bound")
        }
    }
}

/// Compute the canonical CBOR sort order for two map keys. Test-only: lets
/// `decode/tests.rs` build deliberately non-canonical maps that are then
/// sorted (or deliberately not sorted) to exercise the strict-decoder
/// branches. Production encode (#569) does the sorting itself inside
/// [`CanonicalMap`](crate::vault::canonical::CanonicalMap)'s `Serialize`
/// impl, and — unlike this test-only comparator, which fully encodes both
/// keys and compares the resulting bytes — that impl materialises no key
/// bytes at all: it orders on `(byte length, bytes)` read straight through
/// the borrowed `&str` keys, which RFC 8949 §4.2.1 canonical order reduces
/// to for text keys. See `vault::canonical::value`'s module doc and
/// `CanonicalMap`'s own `Serialize` impl for why the two orderings agree.
#[cfg(test)]
pub(super) fn canonical_key_cmp(a: &Value, b: &Value) -> std::cmp::Ordering {
    let mut a_buf = Vec::new();
    let mut b_buf = Vec::new();
    let _ = ciborium::ser::into_writer(a, &mut a_buf);
    let _ = ciborium::ser::into_writer(b, &mut b_buf);
    a_buf.cmp(&b_buf)
}

#[cfg(test)]
mod tests;
