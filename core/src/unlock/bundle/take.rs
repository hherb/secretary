//! The value extractors [`IdentityBundle::from_canonical_cbor`] calls, one per
//! §5 value shape, plus `set_once`, which rejects a repeated field. Every
//! extractor wipes a value it rejects.
//!
//! [`IdentityBundle::from_canonical_cbor`]: super::IdentityBundle::from_canonical_cbor

use ciborium::Value;
use zeroize::Zeroize;

use super::{BundleError, USER_UUID_LEN};
use crate::crypto::secret::{SecretBytes, Sensitive};

/// Write `v` into `slot`, rejecting a second write for the same key.
///
/// `v` is fully evaluated by the caller — `take_text(v)?` has already
/// produced an owned `String`, `take_uuid(v)?` a `[u8; 16]` — so on the
/// duplicate path that decoded copy is live and would otherwise be
/// dropped unwiped (#566).
///
/// **What this closes today is nothing secret, and the #575 review
/// corrected an earlier version of this comment that implied otherwise.**
/// Reading all 11 call sites: the four secret-bearing arms arrive as
/// `Sensitive<…>`, already `ZeroizeOnDrop`, so the explicit call there is
/// a redundant (harmless, idempotent) second wipe. The arms where
/// `set_once` is the ONLY wipe are `display_name` (`String`), `user_uuid`
/// (`[u8; 16]`), the three public keys and `created_at_ms` (`u64`) — all
/// public or non-secret. `display_name` in particular is not "handled" by
/// this: the ACCEPTED copy moves into `IdentityBundle::display_name`, a
/// deliberately non-zeroize-typed field, and lives unwiped for the
/// bundle's whole lifetime by pre-existing design.
///
/// So this is defence in depth for a FUTURE secret-bearing plain-typed
/// field, not a closed live window — and that is what makes the bound
/// worth having. `T: Zeroize` on the signature rather than a `.zeroize()`
/// at each of the 11 call sites means such a field cannot be added
/// without the wipe coming with it. Note the bound is also the only one
/// that compiles: `ZeroizeOnDrop` is a marker trait with no methods, so
/// `v.zeroize()` would not typecheck under it.
pub(super) fn set_once<T: Zeroize>(
    slot: &mut Option<T>,
    mut v: T,
    key: &'static str,
) -> Result<(), BundleError> {
    if slot.is_some() {
        v.zeroize();
        return Err(BundleError::DuplicateField(key));
    }
    *slot = Some(v);
    Ok(())
}

pub(super) fn take_text(v: Value) -> Result<String, BundleError> {
    match v {
        Value::Text(s) => Ok(s),
        // Bound as `mut other` rather than `_` so the rejected value can be
        // wiped. `v` reached this frame through `SecretEntries::take_next`,
        // i.e. it has already left that type's protection, and a bare
        // `_ =>` arm dropped it as an ordinary `ciborium::Value`. What lands
        // here is by construction NOT the expected type, so "this position
        // holds a display name" says nothing about it — a forward-compat or
        // malformed bundle can put a secret-key-shaped `Value::Bytes` under
        // any recognised key. Same shape in all six `take_*` helpers below.
        mut other => {
            crate::cbor::wipe_leaked_value(&mut other);
            Err(BundleError::Malformed("expected text string"))
        }
    }
}

pub(super) fn take_u64(v: Value) -> Result<u64, BundleError> {
    // Mirror the split in `identity/card/decode.rs`'s `take_u64`: a
    // non-integer value is a type error (Malformed), while an integer that
    // doesn't fit `u64` is a value error (InvalidTimestamp — `created_at` is
    // the only u64 field in the §5 record, so the variant name still
    // describes the failure).
    let i = match v {
        Value::Integer(i) => i,
        mut other => {
            crate::cbor::wipe_leaked_value(&mut other);
            return Err(BundleError::Malformed("expected unsigned integer"));
        }
    };
    i.try_into().map_err(|_| BundleError::InvalidTimestamp)
}

pub(super) fn take_uuid(v: Value) -> Result<[u8; USER_UUID_LEN], BundleError> {
    let b = match v {
        Value::Bytes(b) => b,
        mut other => {
            crate::cbor::wipe_leaked_value(&mut other);
            return Err(BundleError::InvalidUuid);
        }
    };
    // Wrapped BEFORE the length check, exactly as `take_fixed_bytes_into`
    // does and for the same reason: the predecessor's
    // `bytes.try_into().map_err(|_: Vec<u8>| ..)` took the `Vec` BY VALUE on
    // the wrong-length path and dropped it unwiped. "UUID position" describes
    // what a well-formed bundle puts here, not what these bytes are.
    let bytes = SecretBytes::new(b);
    bytes
        .expose()
        .try_into()
        .map_err(|_| BundleError::InvalidUuid)
}

/// Write-through fixed-size byte extractor.
///
/// The destination is supplied by the caller — which for every secret-key
/// site is a slot already wrapper-covered by `Sensitive::try_build` — so no
/// unwrapped `[u8; N]` is materialised in THIS frame or returned by value.
/// The by-value predecessor (`take_fixed_bytes`) left one copy here and
/// another in the caller's return temporary (#522); it is deleted rather
/// than kept alongside this, in the spirit of #503's move on both binding
/// crates.
///
/// **That deletion makes the shape ABSENT, not unrepresentable**, and an
/// earlier version of this comment claimed it made the shape "awkward to
/// write". It does not: reconstructing it takes three lines, and the two
/// PUBLIC-key call sites in `from_canonical_cbor` are exactly those three
/// lines (`let mut pk = [0u8; N]; take_fixed_bytes_into(..)?; pk`). That is
/// correct for a public key and clearly commented at both sites — but a
/// contributor copying the nearest neighbour gets the by-value shape for
/// free, so the deletion is a nudge, not a gate. Contrast #503/#500, which
/// this cited: there the unsafe shape stopped TYPECHECKING.
///
/// The source `Vec` is WRAPPED rather than wiped after the fact.
/// `Vec::try_into` reaches its array via `set_len(0)` + `ptr::read` — a COPY,
/// not a move-out — so the CBOR byte string's heap buffer would otherwise be
/// deallocated with the secret key still in it. That is the 2026-07-02
/// audit's finding C-4, and it was its last live sub-item.
/// `SecretBytes::new` MOVES the buffer, so `Drop` covers every exit below,
/// including the wrong-length `return`, with no trailing statement for
/// control flow to skip.
pub(super) fn take_fixed_bytes_into<const N: usize>(
    v: Value,
    field: &'static str,
    out: &mut [u8; N],
) -> Result<(), BundleError> {
    let b = match v {
        Value::Bytes(b) => b,
        mut other => {
            crate::cbor::wipe_leaked_value(&mut other);
            return Err(BundleError::WrongValueType {
                field,
                expected: "byte string",
            });
        }
    };
    let bytes = SecretBytes::new(b);
    let got = bytes.len();
    if got != N {
        return Err(BundleError::WrongKeySize {
            field,
            expected: N,
            got,
        });
    }
    out.copy_from_slice(bytes.expose());
    Ok(())
}

/// Runtime-sized SECRET byte-string extractor.
///
/// Returns the wrapper, not its contents. That is the whole point: the buffer
/// is covered from before the length check — so the reject path cannot free a
/// secret-key-shaped byte string unwiped (audit C-4) — and the success path
/// hands back the SAME wrapper, so the heap buffer is never copied.
///
/// An intermediate version of this function returned `Result<Vec<u8>, _>` via
/// `bytes.expose().to_vec()` while its comment claimed "ownership of the same
/// heap buffer transfers and no copy is made". `expose()` yields `&[u8]` and
/// `to_vec()` allocates, so that was the opposite of what the line did: it
/// added a second live cleartext copy of the 2400-byte ML-KEM-768
/// decapsulation key on every unlock. Returning the wrapper removes both the
/// copy and the need for the claim.
pub(super) fn take_sized_secret(
    v: Value,
    field: &'static str,
    expected: usize,
) -> Result<Sensitive<Vec<u8>>, BundleError> {
    let b = match v {
        Value::Bytes(b) => b,
        mut other => {
            crate::cbor::wipe_leaked_value(&mut other);
            return Err(BundleError::WrongValueType {
                field,
                expected: "byte string",
            });
        }
    };
    // `Sensitive::new` MOVES the `Vec`, so this is a wrap, not a copy.
    let bytes = Sensitive::new(b);
    let got = bytes.expose().len();
    if got != expected {
        return Err(BundleError::WrongKeySize {
            field,
            expected,
            got,
        });
    }
    Ok(bytes)
}

/// Runtime-sized PUBLIC byte-string extractor.
///
/// Deliberately a separate function from [`take_sized_secret`] rather than a
/// flag on it. Public keys need no wrapper, and naming the two apart means
/// reaching for the by-value shape on a secret is a visible choice at the call
/// site instead of the path of least resistance — the same reason the by-value
/// `take_fixed_bytes` was deleted rather than kept beside
/// [`take_fixed_bytes_into`].
pub(super) fn take_sized_public(
    v: Value,
    field: &'static str,
    expected: usize,
) -> Result<Vec<u8>, BundleError> {
    let mut b = match v {
        Value::Bytes(b) => b,
        mut other => {
            crate::cbor::wipe_leaked_value(&mut other);
            return Err(BundleError::WrongValueType {
                field,
                expected: "byte string",
            });
        }
    };
    let got = b.len();
    if got != expected {
        // Wiped in place rather than wrapper-covered, deliberately. This is
        // the "provably adjacent" case CLAUDE.md's zeroize-discipline section
        // keeps the trailing-wipe form for: nothing fallible or panicking
        // sits between the bind above and this statement, so there is no
        // early-exit window for a `Drop` to have to cover. Wrapping instead
        // would cost a full copy back out on the SUCCESS path, because
        // `SecretBytes` has no consuming accessor — only `expose(&self)` —
        // and this function's success value is a public key.
        //
        // It still needs the wipe: "public key position" describes what a
        // WELL-FORMED bundle puts here, not what these bytes are. A
        // 2400-byte ML-KEM-768 SECRET key stored under `ml_kem_768_pk`
        // (which expects 1184) lands on exactly this reject, and the
        // predecessor returned from here with the `Vec` still intact.
        use zeroize::Zeroize as _;
        b.zeroize();
        return Err(BundleError::WrongKeySize {
            field,
            expected,
            got,
        });
    }
    Ok(b)
}

#[cfg(test)]
mod tests;
