//! [`ContactCard::from_canonical_cbor`], the hostile-peer-tolerant §6
//! decoder, and its field readers.

use ciborium::Value;

use super::{
    CardError, ContactCard, CARD_VERSION_V1, CONTACT_UUID_LEN, KEY_CARD_VERSION, KEY_CONTACT_UUID,
    KEY_CREATED_AT, KEY_DISPLAY_NAME, KEY_ED25519_PK, KEY_ML_DSA_65_PK, KEY_ML_KEM_768_PK,
    KEY_SELF_SIG_ED, KEY_SELF_SIG_PQ, KEY_X25519_PK, MAX_DISPLAY_NAME_BYTES, ML_KEM_768_PK_LEN,
    X25519_PK_LEN,
};
use crate::cbor::classify_de;
use crate::crypto::sig::{ED25519_PK_LEN, ED25519_SIG_LEN, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN};

impl ContactCard {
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

#[cfg(test)]
mod tests;
