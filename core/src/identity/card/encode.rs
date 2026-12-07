//! The three canonical-CBOR encode paths: the §8 signed message, the §6
//! wire form / §6.1 fingerprint input, and the §7 pk bundle.

use ciborium::Value;

use super::{canonical_error_to_card_error, CardError};
use super::{
    ContactCard, KEY_CARD_VERSION, KEY_CONTACT_UUID, KEY_CREATED_AT, KEY_DISPLAY_NAME,
    KEY_ED25519_PK, KEY_ML_DSA_65_PK, KEY_ML_KEM_768_PK, KEY_SELF_SIG_ED, KEY_SELF_SIG_PQ,
    KEY_X25519_PK,
};

impl ContactCard {
    /// Canonical-CBOR encoding of the card *excluding* `self_sig_ed` and
    /// `self_sig_pq`. This is the byte string the §8 hybrid signature
    /// commits to; the role-prefix tag [`crate::crypto::kdf::TAG_CARD_SIG`]
    /// is prepended by [`crate::crypto::sig::sign`] when called with
    /// [`SigRole::Card`](crate::crypto::sig::SigRole::Card).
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

    /// Push the eight pre-signature entries (everything except the two
    /// `self_sig_*` fields) in the §6 listed order. The single source of
    /// truth for both [`Self::signed_bytes`] and [`Self::to_canonical_cbor`].
    pub(super) fn push_pre_sig_entries(&self, entries: &mut Vec<(Value, Value)>) {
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

pub(super) fn encode_map(entries: &[(Value, Value)]) -> Result<Vec<u8>, CardError> {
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

#[cfg(test)]
mod tests;
