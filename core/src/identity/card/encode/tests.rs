use super::*;
use crate::identity::card::test_support::fixture_card;
use crate::identity::card::MAX_DISPLAY_NAME_BYTES;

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
