//! `generate` and encode/decode round-trip tests.

use super::*;
use crate::crypto::kem::{ML_KEM_768_PK_LEN, ML_KEM_768_SK_LEN};
use crate::crypto::sig::ML_DSA_65_PK_LEN;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

#[test]
fn generate_produces_consistent_keypairs() {
    let mut rng = ChaCha20Rng::from_seed([5u8; 32]);
    let b = generate("Alice", 1_714_060_800_000, &mut rng);

    assert_eq!(b.display_name, "Alice");
    assert_eq!(b.created_at_ms, 1_714_060_800_000);
    assert_eq!(b.x25519_sk.expose().len(), X25519_SK_LEN);
    assert_eq!(b.x25519_pk.len(), X25519_PK_LEN);
    assert_eq!(b.ml_kem_768_sk.expose().len(), ML_KEM_768_SK_LEN);
    assert_eq!(b.ml_kem_768_pk.len(), ML_KEM_768_PK_LEN);
    assert_eq!(b.ed25519_sk.expose().len(), ED25519_SK_LEN);
    assert_eq!(b.ed25519_pk.len(), ED25519_PK_LEN);
    // Per module docs: bundle stores the FIPS 204 seed (32 B), not the
    // §5-spec'd 4032-byte expanded encoding.
    assert_eq!(b.ml_dsa_65_sk.expose().len(), ML_DSA_65_SEED_LEN);
    assert_eq!(b.ml_dsa_65_pk.len(), ML_DSA_65_PK_LEN);
}

#[test]
fn canonical_cbor_roundtrip() {
    let mut rng = ChaCha20Rng::from_seed([6u8; 32]);
    let b = generate("Bob", 1_714_060_800_001, &mut rng);
    let bytes = b.to_canonical_cbor().expect("encode");
    let parsed = IdentityBundle::from_canonical_cbor(bytes.expose()).expect("decode");
    // `Sensitive` does not impl PartialEq (see crypto::secret docs), so
    // compare exposed contents explicitly.
    assert_eq!(parsed.user_uuid, b.user_uuid);
    assert_eq!(parsed.display_name, b.display_name);
    assert_eq!(parsed.x25519_sk.expose(), b.x25519_sk.expose());
    assert_eq!(parsed.x25519_pk, b.x25519_pk);
    assert_eq!(parsed.ml_kem_768_sk.expose(), b.ml_kem_768_sk.expose());
    assert_eq!(parsed.ml_kem_768_pk, b.ml_kem_768_pk);
    assert_eq!(parsed.ed25519_sk.expose(), b.ed25519_sk.expose());
    assert_eq!(parsed.ed25519_pk, b.ed25519_pk);
    assert_eq!(parsed.ml_dsa_65_sk.expose(), b.ml_dsa_65_sk.expose());
    assert_eq!(parsed.ml_dsa_65_pk, b.ml_dsa_65_pk);
    assert_eq!(parsed.created_at_ms, b.created_at_ms);
}

#[test]
fn canonical_cbor_is_byte_stable() {
    let mut rng = ChaCha20Rng::from_seed([6u8; 32]);
    let b = generate("Bob", 1_714_060_800_001, &mut rng);
    let bytes_1 = b.to_canonical_cbor().expect("encode");
    let bytes_2 = b.to_canonical_cbor().expect("encode");
    assert_eq!(bytes_1, bytes_2, "canonical encoding must be deterministic");
}
