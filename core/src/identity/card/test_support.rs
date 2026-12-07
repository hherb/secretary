//! Fixtures shared by the card's per-module test files.

use super::{ContactCard, CARD_VERSION_V1, CONTACT_UUID_LEN, ML_KEM_768_PK_LEN, X25519_PK_LEN};
use crate::crypto::sig::{ED25519_PK_LEN, ED25519_SIG_LEN, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN};

/// Build a card with a fully deterministic, hand-pinned shape: every pk
/// field is filled with a single repeating byte (the pattern below) so
/// the canonical-CBOR output has no dependence on RNG state. The
/// `display_name` / `created_at_ms` / signature fields are intentionally
/// chosen to be ignorable from `pk_bundle_bytes`'s perspective — the
/// determinism test mutates them.
pub(super) fn fixture_card(
    display_name: &str,
    created_at_ms: u64,
    sig_ed_fill: u8,
    sig_pq_fill: u8,
) -> ContactCard {
    ContactCard {
        card_version: CARD_VERSION_V1,
        contact_uuid: [0xaa; CONTACT_UUID_LEN],
        display_name: display_name.to_string(),
        x25519_pk: [0x11; X25519_PK_LEN],
        ml_kem_768_pk: vec![0x22; ML_KEM_768_PK_LEN],
        ed25519_pk: [0x33; ED25519_PK_LEN],
        ml_dsa_65_pk: vec![0x44; ML_DSA_65_PK_LEN],
        created_at_ms,
        self_sig_ed: [sig_ed_fill; ED25519_SIG_LEN],
        self_sig_pq: vec![sig_pq_fill; ML_DSA_65_SIG_LEN],
    }
}
