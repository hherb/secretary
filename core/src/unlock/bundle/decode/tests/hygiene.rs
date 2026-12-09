//! Wipe-count tests: every exit from `from_canonical_cbor` must wipe the
//! decoded entries it still holds.

use super::*;
use crate::unlock::bundle::generate;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use rand_core::RngCore;

// --- SecretEntries wipe-on-drop (#542 write side, #548 read side) ------
//
// `ZeroizingEntries` (bundle-private) and its own `wipe_calls()` counter
// are gone — both are now `crate::cbor::SecretEntries` /
// `crate::cbor::wipe_calls()`, shared with the record/block decode
// paths. `SecretEntries::wipe` is private to `cbor::secret_tree` (not
// `pub(crate)`), so unlike `ZeroizingEntries` it cannot be called
// directly from here — the effect-based coverage the deleted
// `zeroizing_entries_wipe_clears_every_byte_string` test had now lives
// in `crate::cbor::secret_tree::tests::secret_entries_wipe_reaches_every_entry_including_keys`,
// which has the same access `SecretEntries`'s own module does. What
// stays here, ported onto the shared counter, is the DROP-invokes-wipe
// regression check and the end-to-end production-path check.

fn wipe_fixture() -> SecretEntries {
    SecretEntries::new(vec![
        (
            Value::Text("x25519_sk".into()),
            Value::Bytes(vec![0x42; 32]),
        ),
        (Value::Text("created_at".into()), Value::Integer(7.into())),
        (
            Value::Text("ed25519_sk".into()),
            Value::Bytes(vec![0x99; 64]),
        ),
    ])
}

#[test]
fn secret_entries_drop_runs_wipe() {
    // The security claim (#542/#548) is specifically that `Drop` covers
    // the unwinding and early-return paths a trailing sweep would skip.
    // Ported from `zeroizing_entries_drop_runs_wipe` onto the shared
    // `crate::cbor::wipe_calls()` counter now that the wrapper moved.
    let before = crate::cbor::wipe_calls();
    {
        let _entries = wipe_fixture();
    }
    assert_eq!(
        crate::cbor::wipe_calls(),
        before + 1,
        "scope exit did not call wipe — is `impl Drop for SecretEntries` still there?"
    );
}

/// #548 — the C-4 read side, and the audit's own FIRST-named sub-item.
///
/// `from_canonical_cbor` used to destructure the parsed top level into a
/// bare `Vec<(Value, Value)>` and consume it via `into_iter().enumerate()`.
/// The wipe happened on the HAPPY path only: any early `?` inside the
/// field loop dropped the iterator's remaining entries — including
/// not-yet-consumed `Value::Bytes` secret-key payloads — unwiped.
///
/// The wipe is not observable from safe Rust, so this pins the
/// mechanism: taking an early-return path must still have invoked the
/// wipe. The fixture puts a THIRD entry (`ed25519_sk`) after the
/// duplicate so there is a genuinely not-yet-consumed secret key still
/// inside `SecretEntries` when `DuplicateField` fires and `map` drops —
/// not just a counter increment on an already-empty container.
///
/// **Exact count, not `> before`** (#560 review). This test used the
/// weaker form its two G1 siblings below explicitly reject, and their
/// reasoning applies here too: `> before` cannot distinguish "the
/// remainder was wiped" from "something, anything, ticked the counter".
/// The delta was MEASURED at exactly 1 — one `SecretEntries::drop`,
/// carrying the untouched `ed25519_sk` entry — and no other wipe runs on
/// this path, since the duplicate fires before any `wipe_leaked_value`
/// arm is reachable.
///
/// **Updated to `before + 2` by Task 2 (#561).** `from_canonical_cbor`
/// now parses through `crate::cbor::from_secret_reader` instead of
/// plain `ciborium::de::from_reader`; that call's own `CborScratch`
/// wipes unconditionally when it drops at the end of
/// `from_secret_reader`, before the field loop that raises
/// `DuplicateField` even starts — so the scratch wipe fires on every
/// call to this function regardless of this test's own error path. The
/// `SecretEntries::drop` this test was written to pin is the SECOND of
/// the two.
#[test]
fn an_early_return_inside_the_field_loop_still_wipes() {
    let bytes = duplicate_field_bundle_cbor_for_test();

    let before = crate::cbor::wipe_calls();
    let err =
        IdentityBundle::from_canonical_cbor(&bytes).expect_err("duplicate field must be rejected");
    assert!(
        matches!(err, BundleError::DuplicateField(s) if s == KEY_X25519_SK),
        "expected DuplicateField(\"x25519_sk\"), got {err:?}"
    );
    assert_eq!(
        crate::cbor::wipe_calls(),
        before + 2,
        "expected exactly 2 wipes (from_secret_reader's scratch wipe, \
         plus SecretEntries::drop carrying the not-yet-consumed \
         ed25519_sk entry) — the early-return path did not wipe the \
         remainder (#548, #561)"
    );
}

/// `from_canonical_cbor` must parse through `cbor::from_secret_reader`
/// on the HAPPY path (#561). Its scratch buffer stages the X25519
/// secret key, the 2400-byte ML-KEM-768 decapsulation key, the Ed25519
/// secret key and the ML-DSA-65 seed — every long-term secret key the
/// identity bundle holds, and the highest-value input of the six sites
/// this slice migrated.
///
/// Added in the #575 review, which found this the ONLY one of the six
/// without a dedicated test: `record.rs`, `block.rs` and `manifest.rs`
/// each got one, while the bundle site survived on three pre-existing
/// early-return tests whose expected counts were merely bumped `+1`
/// (`an_early_return_inside_the_field_loop_still_wipes` above,
/// `non_string_map_key_wipes_its_value`, `unknown_field_wipes_its_value`).
/// Every one of those is an ERROR-path test, so relaxing any of them —
/// the exact relaxation this branch's own review caught and fixed twice
/// in `record.rs` / `manifest.rs` — would have silently unpinned this
/// site's composition.
#[test]
fn from_canonical_cbor_wipes_the_parser_scratch_buffer() {
    let mut rng = ChaCha20Rng::from_seed([63u8; 32]);
    let bundle = generate("scratch-check", 1_700_000_000_002, &mut rng);
    let encoded = bundle.to_canonical_cbor().expect("encode");

    let before = crate::cbor::wipe_calls();
    let decoded = IdentityBundle::from_canonical_cbor(encoded.expose()).expect("decode");
    let after = crate::cbor::wipe_calls();

    assert_eq!(decoded.user_uuid, bundle.user_uuid);
    // Two wipes: `from_secret_reader`'s own `CborScratch::drop` (fires
    // unconditionally at the end of that call), and `SecretEntries::drop`
    // at the end of `from_canonical_cbor`. The bundle carries no
    // forward-compat unknown keys, and no field decode re-parses, so
    // there is no third wipe on this path.
    assert_eq!(
        after - before,
        2,
        "expected exactly 2 wipes on the from_canonical_cbor happy path \
         (from_secret_reader's scratch wipe + SecretEntries::drop)"
    );
}

/// A CBOR map whose first entry is a valid `x25519_sk`, whose second
/// entry duplicates the same key (so `set_once` fires `DuplicateField`
/// right after the first secret key has been consumed via `take_next`),
/// and whose third entry (`ed25519_sk`) is never reached — it is still
/// sitting inside `SecretEntries` when the `?` on the duplicate
/// propagates. All three keys use runtime-random bytes, not literals.
fn duplicate_field_bundle_cbor_for_test() -> Vec<u8> {
    let mut rng = ChaCha20Rng::from_seed([77u8; 32]);
    let mut first = [0u8; X25519_SK_LEN];
    rng.fill_bytes(&mut first);
    let mut duplicate = [0u8; X25519_SK_LEN];
    rng.fill_bytes(&mut duplicate);
    let mut third = [0u8; ED25519_SK_LEN];
    rng.fill_bytes(&mut third);

    let entries = vec![
        (
            Value::Text(KEY_X25519_SK.into()),
            Value::Bytes(first.to_vec()),
        ),
        (
            Value::Text(KEY_X25519_SK.into()),
            Value::Bytes(duplicate.to_vec()),
        ),
        (
            Value::Text(KEY_ED25519_SK.into()),
            Value::Bytes(third.to_vec()),
        ),
    ];
    let mut buf = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries), &mut buf).unwrap();
    buf
}

/// #548 fix-round-1 G1 — the non-string-key early return.
///
/// `k` failing the `Value::Text` shape check says nothing about `v`:
/// before the G1 fix, `v` was simply dropped as a bare, unwiped
/// `ciborium::Value` on this path. The value here is deliberately
/// secret-key-shaped (32 runtime-random bytes under a non-string key)
/// to stand in for the failure scenario reviewer G1 named: a
/// forward-compatible v2 bundle field whose KEY encoding a v1 reader
/// cannot even interpret as text.
///
/// **The KEY is `Value::Bytes`, not `Value::Integer`.** An earlier
/// version of this test used `Value::Integer(0)`, which carries no heap
/// payload at all — so it could not detect that this arm wiped `v` and
/// dropped `k` intact, which is precisely the defect it now pins. The
/// key here is therefore ALSO secret-key-shaped: the arm's own shape
/// check guarantees whatever reaches it is not text, and `Value::Bytes`
/// is the interesting member of that set.
///
/// **The assertion must be an EXACT count, not `> before`.** A first
/// draft of this test used `> before` and passed even with
/// `wipe_leaked_value` deleted (verified by mutation): `map`
/// (`SecretEntries`) still drops at function exit either way, and
/// `SecretEntries::wipe` increments the shared counter UNCONDITIONALLY
/// at its top, before it even looks at whether anything remains to
/// wipe. That one tick is a constant here, present with or without the
/// G1 fix, and `> before` cannot tell "map's own drop fired" apart from
/// "map's own drop fired AND `wipe_leaked_value` also ran". Exactly two
/// ticks (`SecretEntries::drop` + the two `wipe_leaked_value` calls) is
/// what the fix actually adds; one entry means one `take_next` call, so
/// nothing else on this path can tick the counter a fourth time.
///
/// That the counter TICKED is not by itself proof that anything was
/// overwritten — `wipe_leaked_value` increments before it walks, so a
/// vacuous body would still satisfy this assertion. The complementary
/// half is `cbor::secret_tree::tests::wipe_leaked_value_overwrites_
/// every_payload_it_is_given`, which is effect-based. Neither test
/// alone pins the property; together they do.
///
/// **Updated to `before + 4` by Task 2 (#561).** `from_canonical_cbor`
/// now parses through `crate::cbor::from_secret_reader` instead of
/// plain `ciborium::de::from_reader`; that call's own `CborScratch`
/// wipes unconditionally when it drops at the end of
/// `from_secret_reader`, before the field loop that rejects the
/// non-string key even starts — so the scratch wipe fires on every call
/// to this function regardless of this test's own error path, on top of
/// the 3 the G1 fix itself accounts for.
#[test]
fn non_string_map_key_wipes_its_value() {
    let mut rng = ChaCha20Rng::from_seed([88u8; 32]);
    let mut secret_shaped = [0u8; X25519_SK_LEN];
    rng.fill_bytes(&mut secret_shaped);
    let mut secret_shaped_key = [0u8; X25519_SK_LEN];
    rng.fill_bytes(&mut secret_shaped_key);

    let entries = vec![(
        Value::Bytes(secret_shaped_key.to_vec()),
        Value::Bytes(secret_shaped.to_vec()),
    )];
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries), &mut bytes).unwrap();

    let before = crate::cbor::wipe_calls();
    let err = IdentityBundle::from_canonical_cbor(&bytes)
        .expect_err("a non-string map key must be rejected");
    assert!(
        matches!(err, BundleError::Malformed("non-string map key")),
        "expected Malformed(\"non-string map key\"), got {err:?}"
    );
    assert_eq!(
        crate::cbor::wipe_calls(),
        before + 4,
        "expected 4 wipes (from_secret_reader's scratch wipe, plus \
         SecretEntries::drop on the now-empty map, plus \
         wipe_leaked_value on BOTH `k` and `v`) — the non-string-key early \
         return must wipe the key as well as the value, since the check it \
         just failed guarantees `k` is some non-text Value and Value::Bytes \
         is in that set (#548 fix-round-1 G1, key half added in review; \
         #561)"
    );
}

/// #548 fix-round-1 G1 — the `UnknownField` early return.
///
/// An unrecognised key means no `match` arm ever examines `v`; before
/// the G1 fix it fell through to a bare, unwiped `ciborium::Value`
/// drop, same as the non-string-key case above. This is the reviewer's
/// own named failure scenario, not a hypothetical: a v2 bundle carrying
/// a new secret-key field, opened by a v1 client, hits exactly this
/// arm with that field's `Value::Bytes` still populated.
///
/// Exact-count assertion for the same reason as the non-string-key test
/// above — see that test's doc for why `> before` does not pin this.
///
/// **Updated to `before + 3` by Task 2 (#561).** Same reasoning as the
/// non-string-key test above: `from_canonical_cbor` now parses through
/// `crate::cbor::from_secret_reader`, whose `CborScratch` wipes
/// unconditionally on drop, before the field loop that rejects the
/// unknown field even starts — one further wipe on top of the 2 the G1
/// fix itself accounts for.
#[test]
fn unknown_field_wipes_its_value() {
    let mut rng = ChaCha20Rng::from_seed([99u8; 32]);
    let mut secret_shaped = [0u8; X25519_SK_LEN];
    rng.fill_bytes(&mut secret_shaped);

    let entries = vec![(
        Value::Text("rogue".into()),
        Value::Bytes(secret_shaped.to_vec()),
    )];
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&Value::Map(entries), &mut bytes).unwrap();

    let before = crate::cbor::wipe_calls();
    let err = IdentityBundle::from_canonical_cbor(&bytes)
        .expect_err("an unrecognised field must be rejected");
    assert!(
        matches!(err, BundleError::UnknownField { index: 0 }),
        "expected UnknownField {{ index: 0 }}, got {err:?}"
    );
    assert_eq!(
        crate::cbor::wipe_calls(),
        before + 3,
        "expected 3 wipes (from_secret_reader's scratch wipe, plus \
         SecretEntries::drop on the now-empty map, plus \
         wipe_leaked_value on `v`) — the UnknownField early return did \
         not wipe its value (#548 fix-round-1 G1, #561)"
    );
}
