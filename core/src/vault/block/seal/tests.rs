//! Whole-file round-trip and `decrypt_block` rejection smoke tests.

use crate::crypto::kem;
use crate::crypto::secret::Sensitive;
use crate::crypto::sig::{Ed25519Secret, MlDsa65Public, MlDsa65Secret, SigError};
use crate::vault::block::*;
use crate::vault::record::{Record, RecordField, RecordFieldValue};
use crate::version::{FORMAT_VERSION, MAGIC, SUITE_ID};

/// Smoke test: full [`BlockFile`] round-trip with the sender as the
/// sole recipient (the §6.2 "owner is always a recipient" base case).
///
/// Exercises the encode → decode → encrypt → decrypt path end-to-end:
///
/// - [`encrypt_block`] generates a fresh BCK, encaps for the one
///   recipient, AEAD-encrypts the body.
/// - [`encode_block_file`] serialises and [`decode_block_file`] parses
///   back; the two halves must produce bit-identical bytes
///   ([`BlockFile`] derives `Eq`).
/// - [`decrypt_block`] recovers the BCK via hybrid-decap, AEAD-decrypts,
///   and cross-checks the §6.4 step 9 `block_uuid` invariant.
///
/// Identity is generated via [`crate::unlock::bundle::generate`] from
/// a seeded `ChaCha20Rng` for determinism. The pk-bundle bytes are
/// the canonical-CBOR concatenation of the four public keys (any
/// stable byte string works because [`crate::crypto::kem::encap`]
/// treats the bundle opaquely; both sides just need to agree).
/// Comprehensive multi-recipient and corruption coverage lands in
/// the next build-sequence step.
#[test]
fn smoke_block_file_roundtrip_self_recipient() {
    use crate::unlock::bundle;
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

    // ---- Identity (sender == sole recipient == self) -------------
    let mut id_rng = ChaCha20Rng::from_seed([0x11; 32]);
    let id = bundle::generate("Owner", 1_714_060_800_000, &mut id_rng);

    // pk-bundle bytes: any deterministic byte string works because
    // kem::encap / kem::decap treat it opaquely. Concatenating the
    // four public keys is a clear deterministic choice for this
    // smoke test; the real pk_bundle_bytes() helper on ContactCard
    // will land alongside the contact-card encryption work.
    let mut pk_bundle: Vec<u8> = Vec::with_capacity(
        id.x25519_pk.len() + id.ml_kem_768_pk.len() + id.ed25519_pk.len() + id.ml_dsa_65_pk.len(),
    );
    pk_bundle.extend_from_slice(&id.x25519_pk);
    pk_bundle.extend_from_slice(&id.ml_kem_768_pk);
    pk_bundle.extend_from_slice(&id.ed25519_pk);
    pk_bundle.extend_from_slice(&id.ml_dsa_65_pk);

    // Fingerprint: the §6.1 fingerprint is over the canonical-CBOR
    // *signed* contact card, which doesn't exist in this build step.
    // For this smoke test any deterministic 16-byte handle suffices —
    // the key invariant we exercise is "encrypt_block writes
    // fingerprint X and decrypt_block looks up fingerprint X".
    let card_fp: Fingerprint = [0xab; 16];

    // ---- Reconstitute the kem secret keys for decap --------------
    // bundle.x25519_sk is already a Sensitive<[u8; 32]> typed as
    // X25519Secret; bundle.ml_kem_768_sk is a Sensitive<Vec<u8>>
    // which we wrap into the kem::MlKem768Secret newtype.
    let x_sk: kem::X25519Secret = Sensitive::new(*id.x25519_sk.expose());
    let pq_sk =
        kem::MlKem768Secret::from_bytes(id.ml_kem_768_sk.expose()).expect("ml-kem-768 sk length");
    let pq_pk = kem::MlKem768Public::from_bytes(&id.ml_kem_768_pk).expect("ml-kem-768 pk length");

    // ---- Reconstitute the sig keys for sign / verify -------------
    // bundle.ed25519_sk is already typed Sensitive<[u8;32]> = Ed25519Secret.
    // bundle.ml_dsa_65_sk is Sensitive<Vec<u8>>; rewrap into the
    // MlDsa65Secret newtype for sig::sign. Public side: ed25519_pk
    // is a [u8;32] = Ed25519Public; ml_dsa_65_pk is Vec<u8> that we
    // wrap into MlDsa65Public.
    let ed_sk: Ed25519Secret = Sensitive::new(*id.ed25519_sk.expose());
    let dsa_sk = MlDsa65Secret::from_bytes(id.ml_dsa_65_sk.expose()).expect("ml-dsa-65 sk length");
    let dsa_pk = MlDsa65Public::from_bytes(&id.ml_dsa_65_pk).expect("ml-dsa-65 pk length");

    // ---- Header / plaintext --------------------------------------
    let block_uuid: [u8; BLOCK_UUID_LEN] = [0x42; BLOCK_UUID_LEN];
    let header = BlockHeader {
        magic: MAGIC,
        format_version: FORMAT_VERSION,
        suite_id: SUITE_ID,
        file_kind: FILE_KIND_BLOCK,
        vault_uuid: [0x11; 16],
        block_uuid,
        created_at_ms: 1_714_060_800_000,
        last_mod_ms: 1_714_060_800_500,
        vector_clock: vec![VectorClockEntry {
            device_uuid: [0x33; 16],
            counter: 1,
        }],
    };

    let mut fields = BTreeMap::new();
    fields.insert(
        "username".to_string(),
        RecordField {
            value: RecordFieldValue::Text("alice".into()),
            last_mod: 1_714_060_800_000,
            device_uuid: [0xaa; RECORD_UUID_LEN],
            unknown: BTreeMap::new(),
        },
    );
    let plaintext = BlockPlaintext {
        block_version: 1,
        block_uuid,
        block_name: "personal".to_string(),
        schema_version: 1,
        records: vec![Record {
            record_uuid: [0xcd; RECORD_UUID_LEN],
            record_type: "login".to_string(),
            fields,
            tags: Vec::new(),
            created_at_ms: 1_714_060_800_000,
            last_mod_ms: 1_714_060_800_001,
            tombstone: false,
            tombstoned_at_ms: 0,
            unknown: BTreeMap::new(),
        }],
        unknown: BTreeMap::new(),
    };

    // ---- Encrypt -------------------------------------------------
    let mut enc_rng = ChaCha20Rng::from_seed([0x22; 32]);
    let recipients = [RecipientPublicKeys {
        fingerprint: card_fp,
        pk_bundle: &pk_bundle,
        x25519_pk: &id.x25519_pk,
        ml_kem_768_pk: &pq_pk,
    }];
    let block = encrypt_block(
        &mut enc_rng,
        &header,
        &plaintext,
        &card_fp,
        &pk_bundle,
        &ed_sk,
        &dsa_sk,
        &recipients,
    )
    .expect("encrypt_block");

    // Signature is well-formed: 64-byte Ed25519 + 3309-byte ML-DSA-65.
    assert_eq!(block.sig.sig_ed.len(), ED25519_SIG_LEN);
    assert_eq!(
        block.sig.sig_pq.as_bytes().len(),
        crate::crypto::sig::ML_DSA_65_SIG_LEN
    );
    assert_eq!(block.author_fingerprint, card_fp);

    // ---- encode → decode round-trip -----------------------------
    let bytes = encode_block_file(&block).expect("encode_block_file");
    let decoded = decode_block_file(&bytes).expect("decode_block_file");
    // BlockFile derives Eq — bit-identical bytes ⇒ bit-identical
    // structure. (The encoder sorts the vector clock, so the decoded
    // header's vector_clock is in sorted order; we built `header`
    // already in sorted order so equality holds without re-sort.)
    assert_eq!(decoded, block);

    // ---- Decrypt -------------------------------------------------
    let recovered = decrypt_block(
        &decoded,
        &card_fp,
        &pk_bundle,
        &id.ed25519_pk,
        &dsa_pk,
        &card_fp,
        &pk_bundle,
        &x_sk,
        &pq_sk,
    )
    .expect("decrypt_block");
    assert_eq!(recovered, plaintext);
}

/// Smoke test: a non-recipient's [`decrypt_block`] call surfaces
/// [`BlockError::NotARecipient`] rather than corruption or AEAD
/// failure. Per §6.4 the UI distinguishes "not shared with you" from
/// "block is corrupt"; the typed-error split exists so that
/// distinction can land at the call site.
#[test]
fn smoke_decrypt_block_rejects_non_recipient() {
    use crate::unlock::bundle;
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

    // ---- Two distinct identities --------------------------------
    let mut owner_rng = ChaCha20Rng::from_seed([0x33; 32]);
    let owner = bundle::generate("Owner", 1_714_060_800_000, &mut owner_rng);
    let mut other_rng = ChaCha20Rng::from_seed([0x44; 32]);
    let other = bundle::generate("Other", 1_714_060_800_000, &mut other_rng);

    let make_pk_bundle = |b: &bundle::IdentityBundle| -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&b.x25519_pk);
        v.extend_from_slice(&b.ml_kem_768_pk);
        v.extend_from_slice(&b.ed25519_pk);
        v.extend_from_slice(&b.ml_dsa_65_pk);
        v
    };
    let owner_bundle = make_pk_bundle(&owner);
    let other_bundle = make_pk_bundle(&other);

    let owner_fp: Fingerprint = [0xaa; 16];
    let other_fp: Fingerprint = [0xbb; 16];

    let owner_pq_pk =
        kem::MlKem768Public::from_bytes(&owner.ml_kem_768_pk).expect("ml-kem-768 pk length");

    // Owner sign / verify keys for encrypt_block / decrypt_block.
    let owner_ed_sk: Ed25519Secret = Sensitive::new(*owner.ed25519_sk.expose());
    let owner_dsa_sk =
        MlDsa65Secret::from_bytes(owner.ml_dsa_65_sk.expose()).expect("ml-dsa-65 sk length");
    let owner_dsa_pk = MlDsa65Public::from_bytes(&owner.ml_dsa_65_pk).expect("ml-dsa-65 pk length");

    // ---- Block addressed only to the owner ----------------------
    let block_uuid = [0x42; BLOCK_UUID_LEN];
    let header = BlockHeader {
        magic: MAGIC,
        format_version: FORMAT_VERSION,
        suite_id: SUITE_ID,
        file_kind: FILE_KIND_BLOCK,
        vault_uuid: [0x11; 16],
        block_uuid,
        created_at_ms: 1_714_060_800_000,
        last_mod_ms: 1_714_060_800_500,
        vector_clock: Vec::new(),
    };
    let plaintext = BlockPlaintext {
        block_version: 1,
        block_uuid,
        block_name: "owner-only".to_string(),
        schema_version: 1,
        records: Vec::new(),
        unknown: BTreeMap::new(),
    };
    let mut enc_rng = ChaCha20Rng::from_seed([0x55; 32]);
    let recipients = [RecipientPublicKeys {
        fingerprint: owner_fp,
        pk_bundle: &owner_bundle,
        x25519_pk: &owner.x25519_pk,
        ml_kem_768_pk: &owner_pq_pk,
    }];
    let block = encrypt_block(
        &mut enc_rng,
        &header,
        &plaintext,
        &owner_fp,
        &owner_bundle,
        &owner_ed_sk,
        &owner_dsa_sk,
        &recipients,
    )
    .expect("encrypt_block");

    // ---- The other party tries to read it -----------------------
    let other_x_sk: kem::X25519Secret = Sensitive::new(*other.x25519_sk.expose());
    let other_pq_sk = kem::MlKem768Secret::from_bytes(other.ml_kem_768_sk.expose())
        .expect("ml-kem-768 sk length");
    let err = decrypt_block(
        &block,
        &owner_fp,
        &owner_bundle,
        &owner.ed25519_pk,
        &owner_dsa_pk,
        &other_fp,
        &other_bundle,
        &other_x_sk,
        &other_pq_sk,
    )
    .expect_err("non-recipient must be rejected");
    match err {
        BlockError::NotARecipient { fingerprint } => {
            assert_eq!(fingerprint, other_fp);
        }
        other => panic!("expected NotARecipient, got {other:?}"),
    }
}

/// Smoke test: tamper with the Ed25519 half of the trailing block
/// signature and assert [`decrypt_block`] returns
/// [`BlockError::Sig`] wrapping [`SigError::Ed25519VerifyFailed`].
/// Comprehensive corruption coverage (every byte field flipped)
/// is a separate, broader concern — this test fixes the verify happy +
/// sad path contract on its own.
#[test]
fn smoke_decrypt_block_rejects_tampered_signature() {
    use crate::unlock::bundle;
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

    // ---- Identity (sender == sole recipient == self) -------------
    let mut id_rng = ChaCha20Rng::from_seed([0x66; 32]);
    let id = bundle::generate("Owner", 1_714_060_800_000, &mut id_rng);

    let mut pk_bundle: Vec<u8> = Vec::new();
    pk_bundle.extend_from_slice(&id.x25519_pk);
    pk_bundle.extend_from_slice(&id.ml_kem_768_pk);
    pk_bundle.extend_from_slice(&id.ed25519_pk);
    pk_bundle.extend_from_slice(&id.ml_dsa_65_pk);

    let card_fp: Fingerprint = [0xab; 16];

    let pq_pk = kem::MlKem768Public::from_bytes(&id.ml_kem_768_pk).expect("ml-kem-768 pk length");
    let x_sk: kem::X25519Secret = Sensitive::new(*id.x25519_sk.expose());
    let pq_sk =
        kem::MlKem768Secret::from_bytes(id.ml_kem_768_sk.expose()).expect("ml-kem-768 sk length");
    let ed_sk: Ed25519Secret = Sensitive::new(*id.ed25519_sk.expose());
    let dsa_sk = MlDsa65Secret::from_bytes(id.ml_dsa_65_sk.expose()).expect("ml-dsa-65 sk length");
    let dsa_pk = MlDsa65Public::from_bytes(&id.ml_dsa_65_pk).expect("ml-dsa-65 pk length");

    // ---- Build a valid block ------------------------------------
    let block_uuid = [0x42; BLOCK_UUID_LEN];
    let header = BlockHeader {
        magic: MAGIC,
        format_version: FORMAT_VERSION,
        suite_id: SUITE_ID,
        file_kind: FILE_KIND_BLOCK,
        vault_uuid: [0x11; 16],
        block_uuid,
        created_at_ms: 1_714_060_800_000,
        last_mod_ms: 1_714_060_800_500,
        vector_clock: Vec::new(),
    };
    let plaintext = BlockPlaintext {
        block_version: 1,
        block_uuid,
        block_name: "personal".to_string(),
        schema_version: 1,
        records: Vec::new(),
        unknown: BTreeMap::new(),
    };
    let mut enc_rng = ChaCha20Rng::from_seed([0x77; 32]);
    let recipients = [RecipientPublicKeys {
        fingerprint: card_fp,
        pk_bundle: &pk_bundle,
        x25519_pk: &id.x25519_pk,
        ml_kem_768_pk: &pq_pk,
    }];
    let mut block = encrypt_block(
        &mut enc_rng,
        &header,
        &plaintext,
        &card_fp,
        &pk_bundle,
        &ed_sk,
        &dsa_sk,
        &recipients,
    )
    .expect("encrypt_block");

    // ---- Tamper: flip one bit in the Ed25519 signature ---------
    // sig_ed[0] ^= 0x01 is the simplest single-bit flip; verify
    // must reject it as Ed25519VerifyFailed (the deterministic-
    // signature property guarantees the unmodified half would
    // still pass — only Ed25519 was disturbed).
    block.sig.sig_ed[0] ^= 0x01;

    let err = decrypt_block(
        &block,
        &card_fp,
        &pk_bundle,
        &id.ed25519_pk,
        &dsa_pk,
        &card_fp,
        &pk_bundle,
        &x_sk,
        &pq_sk,
    )
    .expect_err("tampered signature must be rejected");
    match err {
        BlockError::Sig(SigError::Ed25519VerifyFailed) => {}
        other => panic!("expected BlockError::Sig(Ed25519VerifyFailed), got {other:?}"),
    }
}
