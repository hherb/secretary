//! `save_block` never inserts a block under a uuid the trash list holds
//! (#771): a signed manifest requires `blocks` and `trash` to be disjoint
//! (`docs/crypto-design.md` §11.6).

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

use secretary_core::vault::{
    format_uuid_hyphenated, open_vault, purge_block, restore_block, save_block, trash_block,
    OpenVault, TrashEntry, Unlocker, VaultError,
};

mod fast_vault;
use fast_vault::{make_fast_vault_seeded_password, make_simple_plaintext};

const DEVICE: [u8; 16] = [0xd1; 16];
const BLOCK: [u8; 16] = [0xb1; 16];
/// Trashed around `BLOCK`, so its entry is neither first nor last in the list.
const NEIGHBOURS: [[u8; 16]; 2] = [[0xb0; 16], [0xb2; 16]];

fn save(
    folder: &Path,
    open: &mut OpenVault,
    block: [u8; 16],
    name: &str,
    now_ms: u64,
) -> Result<(), VaultError> {
    let recipients = [open.owner_card.clone()];
    let mut rng = ChaCha20Rng::from_seed([now_ms.to_le_bytes()[0]; 32]);
    save_block(
        folder,
        open,
        make_simple_plaintext(block, name),
        &recipients,
        DEVICE,
        now_ms,
        &mut rng,
    )
}

/// An open vault with no live block and three trashed ones, `BLOCK` in the
/// middle, each saved at 1 and trashed at 2.
fn vault_with_trashed_block(seed: u8) -> (tempfile::TempDir, OpenVault, ChaCha20Rng) {
    let (dir, _mnemonic, pw) = make_fast_vault_seeded_password(seed, "Owner");
    let mut rng = ChaCha20Rng::from_seed([seed ^ 0xff; 32]);
    let mut open = open_vault(dir.path(), Unlocker::Password(&pw), None).unwrap();
    for block in [NEIGHBOURS[0], BLOCK, NEIGHBOURS[1]] {
        save(dir.path(), &mut open, block, "original", 1).unwrap();
        trash_block(dir.path(), &mut open, block, DEVICE, 2, &mut rng).unwrap();
    }
    assert_eq!(open.manifest.trash[1].block_uuid, BLOCK);
    (dir, open, rng)
}

/// Saving at 9 is refused, and neither the disk nor the session moved.
fn assert_save_refused(folder: &Path, open: &mut OpenVault) {
    let manifest_path = folder.join("manifest.cbor.enc");
    let bytes_before = fs::read(&manifest_path).unwrap();
    let manifest_before = open.manifest.clone();

    match save(folder, open, BLOCK, "again", 9) {
        Err(VaultError::BlockUuidInTrash { block_uuid }) => assert_eq!(block_uuid, BLOCK),
        other => panic!("expected BlockUuidInTrash, got {other:?}"),
    }

    assert_eq!(fs::read(&manifest_path).unwrap(), bytes_before);
    assert_eq!(open.manifest, manifest_before);
    let block_file = format!("blocks/{}.cbor.enc", format_uuid_hyphenated(&BLOCK));
    assert!(
        !folder.join(block_file).exists(),
        "a refused save must not write the block file"
    );
}

#[test]
fn save_over_a_trashed_uuid_is_refused_and_writes_nothing() {
    let (dir, mut open, _rng) = vault_with_trashed_block(1);
    assert_save_refused(dir.path(), &mut open);
}

/// A purge is terminal (§11.6 "purge wins"), so its uuid stays unusable.
#[test]
fn save_over_a_purged_uuid_is_refused_and_writes_nothing() {
    let (dir, mut open, mut rng) = vault_with_trashed_block(2);
    purge_block(dir.path(), &mut open, BLOCK, DEVICE, 3, &mut rng).unwrap();
    assert_save_refused(dir.path(), &mut open);
}

#[test]
fn save_after_a_restore_updates_the_restored_block() {
    let (dir, mut open, mut rng) = vault_with_trashed_block(3);
    restore_block(dir.path(), &mut open, BLOCK, DEVICE, 3, &mut rng).unwrap();
    save(dir.path(), &mut open, BLOCK, "edited", 4).unwrap();
    assert_eq!(open.manifest.blocks[0].block_name, "edited");
    assert!(open.manifest.trash.iter().all(|t| t.block_uuid != BLOCK));
}

/// A vault written before the refusal can hold one uuid in both lists. Its
/// live block must stay editable, so only an insert is refused.
#[test]
fn a_block_already_live_and_trashed_can_still_be_saved() {
    let (dir, mut open, mut rng) = vault_with_trashed_block(4);
    let stale: TrashEntry = open.manifest.trash[1].clone();
    restore_block(dir.path(), &mut open, BLOCK, DEVICE, 3, &mut rng).unwrap();
    open.manifest.trash.push(stale);
    save(dir.path(), &mut open, BLOCK, "edited", 4).unwrap();
    assert_eq!(open.manifest.blocks[0].block_name, "edited");
}
