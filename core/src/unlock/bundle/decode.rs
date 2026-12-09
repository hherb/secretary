//! [`IdentityBundle::from_canonical_cbor`]: the strict §5 decoder.

use ciborium::Value;

use super::take::{
    set_once, take_fixed_bytes_into, take_sized_public, take_sized_secret, take_text, take_u64,
    take_uuid,
};
use super::{
    BundleError, IdentityBundle, KEY_CREATED_AT, KEY_DISPLAY_NAME, KEY_ED25519_PK, KEY_ED25519_SK,
    KEY_ML_DSA_65_PK, KEY_ML_DSA_65_SK, KEY_ML_KEM_768_PK, KEY_ML_KEM_768_SK, KEY_USER_UUID,
    KEY_X25519_PK, KEY_X25519_SK, USER_UUID_LEN,
};
use crate::cbor::SecretEntries;
use crate::crypto::kem::{ML_KEM_768_PK_LEN, ML_KEM_768_SK_LEN, X25519_PK_LEN, X25519_SK_LEN};
use crate::crypto::secret::Sensitive;
use crate::crypto::sig::{ED25519_PK_LEN, ED25519_SK_LEN, ML_DSA_65_PK_LEN, ML_DSA_65_SEED_LEN};

impl IdentityBundle {
    /// Inverse of [`Self::to_canonical_cbor`]. Validates that every required field
    /// is present, fixed-size fields have the correct byte length, no
    /// unknown fields appear, no duplicates appear, and the input was
    /// already in RFC 8949 §4.2.1 canonical form.
    ///
    /// The strict canonical-input rule defends against suite drift: a v1
    /// reader must recognise v1 inputs only, so a future v2 writer (or a
    /// tampered file) is rejected loudly rather than silently accepted.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, BundleError> {
        // `from_secret_reader`, not `from_reader` (#561): this input's
        // payloads include the X25519 secret key, the 2400-byte ML-KEM-768
        // decapsulation key, the Ed25519 secret key and the ML-DSA-65 seed —
        // every long-term secret key the identity bundle holds.
        let value: Value =
            crate::cbor::from_secret_reader(bytes).map_err(BundleError::CborFault)?;
        let Value::Map(m) = value else {
            return Err(BundleError::Malformed("expected top-level CBOR map"));
        };
        // #548: the parsed entry list holds cleartext copies of all four
        // long-term secret keys. The loop below consumes them one at a
        // time via `take_next`, and every `?` inside it — `Malformed` on a
        // non-string key, `DuplicateField` via `set_once`, `WrongKeySize`,
        // `UnknownField` — used to drop the remainder (a bare
        // `Vec<(Value, Value)>`'s `into_iter()`) unwiped. `SecretEntries`'s
        // `Drop` covers every exit: whatever `take_next` has not yet handed
        // out stays owned by `map` until it does.
        let mut map = SecretEntries::new(m);

        let mut user_uuid: Option<[u8; USER_UUID_LEN]> = None;
        let mut display_name: Option<String> = None;
        // #518: all FOUR secret-key slots are wrapped in `Sensitive` at
        // decode time, not held as a plain local and wiped after the fact
        // below. That makes each slot `ZeroizeOnDrop`-covered from the
        // moment the loop populates it — including the
        // `.ok_or(BundleError::MissingField(_))?` early-return paths in the
        // struct construction below, and any earlier `?` return later in
        // this loop (e.g. `UnknownField`, `DuplicateField`). The old plain
        // `Option<[u8; N]>` locals left no such coverage: `Option<[u8; N]>`
        // is `Copy`, so the struct construction below copied rather than
        // moved them out, leaving whichever key was already decoded sitting
        // on the stack when a later field's `?` returned early. (The
        // trailing wipe block this function once had is gone; these
        // wrappers replaced it.)
        //
        // The two `Vec`-typed ML-KEM / ML-DSA slots were missed by #518's
        // first pass and are covered here for the same reason. They are a
        // DIFFERENT defect from the `Copy` one above, which is why the
        // idiom-census grep could not see them: they never had a wipe to
        // find. Being `Vec`, they are moved rather than copied out — but
        // only on the path that REACHES the move. On any earlier `?` they
        // were still `Some(..)`, and a plain `Vec<u8>` frees its heap
        // buffer without zeroizing, so the ML-KEM-768 decapsulation key
        // (2400 bytes) and the ML-DSA-65 secret key were released to the
        // allocator intact.
        let mut x25519_sk_bytes: Option<Sensitive<[u8; X25519_SK_LEN]>> = None;
        let mut x25519_pk: Option<[u8; X25519_PK_LEN]> = None;
        let mut ml_kem_768_sk_bytes: Option<Sensitive<Vec<u8>>> = None;
        let mut ml_kem_768_pk: Option<Vec<u8>> = None;
        // Same rationale as `x25519_sk_bytes` above.
        let mut ed25519_sk_bytes: Option<Sensitive<[u8; ED25519_SK_LEN]>> = None;
        let mut ed25519_pk: Option<[u8; ED25519_PK_LEN]> = None;
        let mut ml_dsa_65_sk_bytes: Option<Sensitive<Vec<u8>>> = None;
        let mut ml_dsa_65_pk: Option<Vec<u8>> = None;
        let mut created_at_ms: Option<u64> = None;

        // `enumerate()`'s index is reconstructed by hand: `take_next` drains
        // the front one entry at a time, in the same order `into_iter()`
        // would have yielded them, so a plain counter reproduces the same
        // 0-based ordinal the pre-#548 code got from `enumerate()` — error
        // messages (`UnknownField`) cite this index, so it must match
        // exactly.
        let mut index = 0usize;
        while let Some((k, mut v)) = map.take_next() {
            // `v` has just left `SecretEntries`' protection (see
            // `SecretEntries::take_next`'s doc) — from this point it is
            // this loop's job to fold it into a zeroizing wrapper via one
            // of the `match` arms below, or wipe it explicitly on any path
            // that returns without doing so. The non-string-key check below
            // is exactly such a path: `k` failing the shape check says
            // nothing about `v`, which may still be a secret-key-shaped
            // `Value::Bytes` (#548 fix-round-1 G1).
            let key = match k {
                Value::Text(key) => key,
                mut other_key => {
                    // BOTH halves of the entry are wiped here, not just `v`.
                    // `wipe_value`'s own doc argues at length that the key
                    // side is not a lower-value recursion to skip, and that
                    // applies with full force on precisely this path: the
                    // check that just failed is "is the key a text string",
                    // so the key reaching this arm is by construction some
                    // OTHER `Value` — a `Value::Bytes` among them. Through
                    // #548 fix-round-1 this arm wiped `v` alone and let `k`
                    // fall to a bare `ciborium::Value` drop, which is the
                    // same residue class the arm exists to close, one field
                    // over.
                    crate::cbor::wipe_leaked_value(&mut other_key);
                    crate::cbor::wipe_leaked_value(&mut v);
                    return Err(BundleError::Malformed("non-string map key"));
                }
            };
            match key.as_str() {
                KEY_USER_UUID => set_once(&mut user_uuid, take_uuid(v)?, KEY_USER_UUID)?,
                KEY_DISPLAY_NAME => set_once(&mut display_name, take_text(v)?, KEY_DISPLAY_NAME)?,
                KEY_X25519_SK => set_once(
                    &mut x25519_sk_bytes,
                    Sensitive::try_build([0u8; X25519_SK_LEN], |slot| {
                        take_fixed_bytes_into(v, KEY_X25519_SK, slot)
                    })?,
                    KEY_X25519_SK,
                )?,
                KEY_X25519_PK => set_once(
                    &mut x25519_pk,
                    {
                        // Bare `[u8; N]`, deliberately: this is a PUBLIC key,
                        // and `IdentityBundle` stores it unwrapped. The
                        // by-value shape is correct here and a visible choice —
                        // see `take_fixed_bytes_into`'s doc on why its absence
                        // for secrets is a nudge rather than a gate.
                        let mut pk = [0u8; X25519_PK_LEN];
                        take_fixed_bytes_into(v, KEY_X25519_PK, &mut pk)?;
                        pk
                    },
                    KEY_X25519_PK,
                )?,
                KEY_ML_KEM_768_SK => set_once(
                    &mut ml_kem_768_sk_bytes,
                    take_sized_secret(v, KEY_ML_KEM_768_SK, ML_KEM_768_SK_LEN)?,
                    KEY_ML_KEM_768_SK,
                )?,
                KEY_ML_KEM_768_PK => set_once(
                    &mut ml_kem_768_pk,
                    take_sized_public(v, KEY_ML_KEM_768_PK, ML_KEM_768_PK_LEN)?,
                    KEY_ML_KEM_768_PK,
                )?,
                KEY_ED25519_SK => set_once(
                    &mut ed25519_sk_bytes,
                    Sensitive::try_build([0u8; ED25519_SK_LEN], |slot| {
                        take_fixed_bytes_into(v, KEY_ED25519_SK, slot)
                    })?,
                    KEY_ED25519_SK,
                )?,
                KEY_ED25519_PK => set_once(
                    &mut ed25519_pk,
                    {
                        // Bare `[u8; N]`, deliberately: this is a PUBLIC key,
                        // and `IdentityBundle` stores it unwrapped. The
                        // by-value shape is correct here and a visible choice —
                        // see `take_fixed_bytes_into`'s doc on why its absence
                        // for secrets is a nudge rather than a gate.
                        let mut pk = [0u8; ED25519_PK_LEN];
                        take_fixed_bytes_into(v, KEY_ED25519_PK, &mut pk)?;
                        pk
                    },
                    KEY_ED25519_PK,
                )?,
                KEY_ML_DSA_65_SK => set_once(
                    &mut ml_dsa_65_sk_bytes,
                    take_sized_secret(v, KEY_ML_DSA_65_SK, ML_DSA_65_SEED_LEN)?,
                    KEY_ML_DSA_65_SK,
                )?,
                KEY_ML_DSA_65_PK => set_once(
                    &mut ml_dsa_65_pk,
                    take_sized_public(v, KEY_ML_DSA_65_PK, ML_DSA_65_PK_LEN)?,
                    KEY_ML_DSA_65_PK,
                )?,
                KEY_CREATED_AT => set_once(&mut created_at_ms, take_u64(v)?, KEY_CREATED_AT)?,
                _ => {
                    // Same seam as the non-string-key check above: an
                    // unrecognised key means `v` is never examined by any
                    // arm above, so it must be wiped explicitly here rather
                    // than falling through to a bare, unwiped `Value` drop
                    // (#548 fix-round-1 G1) — a forward-compatible v2
                    // bundle carrying a new secret-key field, opened by a
                    // v1 reader, is exactly the non-hypothetical case.
                    crate::cbor::wipe_leaked_value(&mut v);
                    return Err(BundleError::UnknownField { index });
                }
            }
            index += 1;
        }

        let bundle = IdentityBundle {
            user_uuid: user_uuid.ok_or(BundleError::MissingField(KEY_USER_UUID))?,
            display_name: display_name.ok_or(BundleError::MissingField(KEY_DISPLAY_NAME))?,
            // Already `Sensitive`-wrapped by the decode loop above (#518) —
            // no `Sensitive::new` needed here, and none of the leak this
            // fixed depended on where in this struct literal these two
            // fields sit.
            //
            // The `x25519_sk_bytes` / `ed25519_sk_bytes` locals are
            // `Option<Sensitive<[u8; N]>>` (see the declarations above), so
            // the `.ok_or(...)?` below MOVES each one — `Sensitive` is not
            // `Copy` — either into the `bundle` field it becomes, or, on an
            // early return from a field further down this struct literal,
            // into a temporary that is then dropped (and zeroized) right
            // there. This is a borrow-checker claim, not a memory one: the
            // move is a memcpy, and the source stack slot still holds the
            // bytes — the compiler only forbids NAMING that slot again
            // (E0382), which is why the old trailing `.zeroize()` call on
            // it had to be deleted rather than kept (#518). That residual
            // slot is not a regression (the pre-#518 code left an
            // equivalent unwiped temporary at the same point) — it is just
            // not a "nothing left to wipe" completeness claim; the
            // wrapper's own `Drop` is what actually reclaims it, on
            // whichever of the two paths above the value ends up on.
            x25519_sk: x25519_sk_bytes.ok_or(BundleError::MissingField(KEY_X25519_SK))?,
            x25519_pk: x25519_pk.ok_or(BundleError::MissingField(KEY_X25519_PK))?,
            // The Vec-typed `ml_kem_768_sk_bytes` / `ml_dsa_65_sk_bytes`
            // locals are moved rather than copied, so on the path that
            // REACHES the move below they need no wipe. That is not the
            // whole story: on any `?` BEFORE their field in this struct
            // literal they were never moved at all, and a plain `Vec<u8>`
            // frees its heap buffer without zeroizing. They are
            // `Sensitive<Vec<u8>>` (see the declarations above), so that
            // path is covered by the wrapper's `Drop` like the other two.
            ml_kem_768_sk: ml_kem_768_sk_bytes
                .ok_or(BundleError::MissingField(KEY_ML_KEM_768_SK))?,
            ml_kem_768_pk: ml_kem_768_pk.ok_or(BundleError::MissingField(KEY_ML_KEM_768_PK))?,
            ed25519_sk: ed25519_sk_bytes.ok_or(BundleError::MissingField(KEY_ED25519_SK))?,
            ed25519_pk: ed25519_pk.ok_or(BundleError::MissingField(KEY_ED25519_PK))?,
            ml_dsa_65_sk: ml_dsa_65_sk_bytes.ok_or(BundleError::MissingField(KEY_ML_DSA_65_SK))?,
            ml_dsa_65_pk: ml_dsa_65_pk.ok_or(BundleError::MissingField(KEY_ML_DSA_65_PK))?,
            created_at_ms: created_at_ms.ok_or(BundleError::MissingField(KEY_CREATED_AT))?,
        };

        // Reject non-canonical input. Cheapest reliable check: re-encode
        // and compare; passes iff the input was already canonical. Same
        // pattern as `identity/card/decode.rs`'s `from_canonical_cbor`.
        // `canonical` is a full cleartext CBOR copy of every secret key; see
        // #357 for why that copy must not linger. `to_canonical_cbor` now
        // returns `SecretBytes` (#571), so `Drop` wipes it on every exit
        // below — no manual `.zeroize()` call needed, unlike the pre-#571
        // version of this check. Only the mechanism changed; the #357
        // rationale is why it still matters.
        let canonical = bundle.to_canonical_cbor()?;
        let is_canonical = canonical.expose() == bytes;
        if !is_canonical {
            // `bundle` (and `canonical`) drop here at scope exit, zeroizing
            // their sensitive contents; the caller never sees the
            // partially-decoded value.
            return Err(BundleError::NonCanonicalCbor);
        }

        Ok(bundle)
    }
}

#[cfg(test)]
mod tests;
