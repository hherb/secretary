//! Property tests for the trash → restore round-trip.
//!
//! The headline invariant: a `save_block → trash_block → restore_block`
//! sequence leaves the block file's on-disk bytes byte-identical and
//! therefore the manifest's `BlockEntry.fingerprint` (BLAKE3-256 of
//! those bytes) unchanged. This is the sync-correctness property —
//! restore is a continuation, not a fork — and it holds across the
//! input domain because trash renames the file and restore writes its
//! bytes back unchanged.
//!
//! Cases pinned at 16: each case builds and opens a fresh fast-KDF vault
//! (Argon2id m=8 KiB, t=1) plus a save, trash and restore. Measured at #38:
//! 16 cases ≈ 1.4 s, so 64 would be ≈ 5.5 s.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use proptest::prelude::*;
use proptest::test_runner::Config;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

use secretary_core::vault::{
    open_vault, restore_block, save_block, trash_block, BlockPlaintext, Unlocker,
};

// ---------------------------------------------------------------------------
// Fixture: the shared `fast_vault` builder.
// ---------------------------------------------------------------------------

mod fast_vault;
use fast_vault::make_fast_vault;

fn make_simple_plaintext(block_uuid: [u8; 16], block_name: String) -> BlockPlaintext {
    BlockPlaintext {
        block_version: 1,
        block_uuid,
        block_name,
        schema_version: 1,
        records: Vec::new(),
        unknown: BTreeMap::new(),
    }
}

// ---------------------------------------------------------------------------
// proptest body
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(Config::with_cases(16))]

    /// Property: `save → trash → restore` preserves the BlockEntry's
    /// fingerprint over arbitrary block_uuid + block_name inputs. The
    /// fingerprint is BLAKE3-256 of the on-disk file bytes; neither the
    /// trash rename nor the restore copy changes them, so the post-restore fingerprint
    /// matches the post-save fingerprint exactly.
    #[test]
    fn trash_restore_round_trip_preserves_block_fingerprint(
        block_uuid in proptest::array::uniform16(any::<u8>()),
        block_name in "[a-zA-Z0-9_-]{1,16}",
    ) {
        let (dir, _mnemonic, pw) = make_fast_vault(0x42, b"hunter2", "Owner");
        let folder = dir.path();
        let mut rng = ChaCha20Rng::from_seed([0xc0; 32]);
        let mut open = open_vault(folder, Unlocker::Password(&pw), None).unwrap();
        let device_uuid = [0xd0; 16];

        let plaintext = make_simple_plaintext(block_uuid, block_name);
        let recipients = vec![open.owner_card.clone()];
        save_block(folder, &mut open, plaintext, &recipients, device_uuid, 1_000, &mut rng).unwrap();
        let fp_after_save = open
            .manifest
            .blocks
            .iter()
            .find(|b| b.block_uuid == block_uuid)
            .unwrap()
            .fingerprint;

        trash_block(folder, &mut open, block_uuid, device_uuid, 2_000, &mut rng).unwrap();
        restore_block(folder, &mut open, block_uuid, device_uuid, 3_000, &mut rng).unwrap();

        let fp_after_restore = open
            .manifest
            .blocks
            .iter()
            .find(|b| b.block_uuid == block_uuid)
            .unwrap()
            .fingerprint;

        prop_assert_eq!(
            fp_after_save,
            fp_after_restore,
            "block fingerprint must be preserved across trash/restore"
        );
    }
}
