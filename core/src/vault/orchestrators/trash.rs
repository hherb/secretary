//! [`trash_block`] and the `trash/` subdirectory it moves blocks into.

use std::path::Path;

use rand_core::{CryptoRng, RngCore};

use crate::vault::trash_relocation::relocate_and_log;

use super::*;
use crate::vault::session_state::ensure_manifest_unchanged_on_disk;
use crate::vault::{TrashEntry, VaultError};

/// Subdirectory holding tombstoned block files (vault-format.md §7).
/// Created lazily on first `trash_block` call. `pub(crate)` so sibling
/// folder ops (the open-time orphan sweep, #350 Task 4) share the single
/// source rather than re-declaring the literal.
pub(crate) const TRASH_SUBDIR: &str = "trash";

/// Move a live block into trash. `docs/vault-format.md` §7 deletion sequence.
///
/// Sequence (#350: manifest-first — the signed manifest write is the
/// commit point, and the physical rename is best-effort completion below
/// it, not an earlier precondition):
///
/// 1. Find the block in `open.manifest.blocks`; surfaces
///    [`VaultError::BlockNotFound`] if absent. Lookup is by `block_uuid`.
/// 2. Capture the live `BlockEntry.fingerprint` (#293 content commitment)
///    before anything else is touched.
/// 3. Stage the post-trash manifest on a **clone** of `open.manifest`:
///    remove the `BlockEntry`, append a [`TrashEntry`] `{ block_uuid,
///    tombstoned_at_ms: now_ms, tombstoned_by: device_uuid,
///    fingerprint: Some(content_fingerprint) }`, and tick the staged
///    vector clock for `device_uuid`. Nothing observable — in-memory or
///    on-disk — has changed yet.
/// 4. Re-sign the staged manifest with a fresh AEAD nonce; atomic-write
///    per §9. **This write is the commit point.**
/// 5. Only once the write succeeds: swap `open.manifest` /
///    `open.manifest_file` to the staged/new values. From here the trash
///    has happened; nothing below may fail the call.
/// 6. Best-effort: lazily mkdir `trash/`, then
///    `std::fs::rename(blocks/<uuid>.cbor.enc, trash/<uuid>.cbor.enc.<now_ms>)`.
///    The result is discarded — see "Crash consistency" below.
///
/// On `Err`: `open.manifest` and `open.manifest_file` are genuinely NOT
/// modified — every mutation up to and including the manifest write
/// happens on a clone, swapped into `open` only after the write succeeds.
///
/// # Crash consistency (#350)
///
/// The signed manifest write (step 4) is the commit point. A crash
/// between the manifest write and the rename, an `EXDEV` cross-filesystem
/// rename, or a plain permissions failure on step 6 all leave the same
/// harmless residue: the manifest already lists the block as trashed
/// (signed `TrashEntry` present, `BlockEntry` gone), but
/// `blocks/<uuid>.cbor.enc` is still on disk — never removed, since
/// rename is atomic-or-noop. This is not a crash-consistency gap:
/// `open_vault`'s `verify_block_fingerprints` only walks
/// `manifest.blocks`, so the un-listed orphan file is silently ignored
/// and the vault opens cleanly. `restore_block` recognizes the same
/// shape — a signed `TrashEntry` with no matching `trash/` file — and
/// resumes from the orphaned `blocks/` file once its bytes hash to the
/// committed `TrashEntry.fingerprint` (the #351 resume path). A later
/// open-time sweep (#350 Task 4) opportunistically relocates the orphan
/// into `trash/` so it doesn't linger indefinitely, but correctness does
/// not depend on that sweep running. `EXDEV` is therefore no longer a
/// `trash_block` abort condition — it degrades to the same best-effort
/// residue as any other rename failure. Since #376 the failure is no longer
/// silent: `log_relocation` emits a `tracing::warn!` (EXDEV distinguished
/// from other I/O errors) so an operator can observe the lingering-orphan
/// state; the relocation itself stays best-effort.
pub fn trash_block(
    folder: &Path,
    open: &mut OpenVault,
    block_uuid: [u8; 16],
    device_uuid: [u8; 16],
    now_ms: u64,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(), VaultError> {
    ensure_manifest_unchanged_on_disk(folder, &open.manifest_file)?; // #101

    // Step 1: locate the block.
    let entry_idx = open
        .manifest
        .blocks
        .iter()
        .position(|b| b.block_uuid == block_uuid)
        .ok_or(VaultError::BlockNotFound { block_uuid })?;
    // #788: an open may excuse a listed block whose file another device's
    // trash moved away. Trashing it here would sign a newer trash entry that
    // wins the merge yet names no file in trash/, stranding that device's
    // restorable copy, so refuse; a merge by that device trashes it.
    let uuid_hex = format_uuid_hyphenated(&block_uuid);
    let src = folder
        .join(BLOCKS_SUBDIR)
        .join(format!("{uuid_hex}{BLOCK_FILE_EXTENSION}"));
    if let Err(e) = std::fs::metadata(&src) {
        if e.kind() == std::io::ErrorKind::NotFound {
            return Err(VaultError::BlockFileMissing { block_uuid });
        }
    }
    // #293: capture the live content commitment before removing the entry.
    // The file is moved (rename) unchanged into trash/, so this BLAKE3-256
    // (authenticated at the most recent open_vault, whose fingerprint check
    // the file passed) is exactly the hash of the trashed bytes restore will
    // recompute and check.
    let content_fingerprint = open.manifest.blocks[entry_idx].fingerprint;

    // Step 3 (#350 manifest-first): STAGE the post-trash manifest on a
    // clone; nothing observable (in-memory or on-disk) changes until the
    // manifest write below succeeds. The write is the commit point — the
    // physical rename further below is best-effort completion.
    let mut staged = open.manifest.clone();
    staged.blocks.remove(entry_idx);
    // The spec's §7.1 "Restoring" path matches on (block_uuid,
    // tombstoned_at_ms) so older tombstones — surviving as files but not
    // in the manifest — never collide with a fresh trash event for the
    // same UUID.
    staged.trash.push(TrashEntry {
        block_uuid,
        tombstoned_at_ms: now_ms,
        tombstoned_by: device_uuid,
        fingerprint: Some(content_fingerprint),
        purged_at_ms: None,
        unknown: std::collections::BTreeMap::new(),
    });
    // Tick the manifest-level (vault-level) vector clock on the staged
    // copy. The per-block clock is NOT touched — the block's *content*
    // did not change, only its life-cycle state.
    tick_clock(&mut staged.vector_clock, &device_uuid)?;

    // Step 4: refresh manifest header → fresh AEAD nonce → re-sign (over
    // `&staged`, not `&open.manifest`) → atomic-write. **Commit point.**
    // Shared re-sign tail (#377): the helper re-wraps the owner secret keys
    // from `open.identity` and zeroizes the intermediate stack copy.
    let new_manifest_file = resign_and_write_manifest(
        folder,
        &staged,
        &open.identity,
        &open.identity_block_key,
        &open.manifest_file.header,
        now_ms,
        open.manifest_file.author_fingerprint,
        rng,
        "trash_block: failed to write manifest.cbor.enc",
    )?;

    // Step 5: swap the staged state into `open`. From here the trash has
    // happened; nothing below may fail the call.
    open.manifest = staged;
    open.manifest_file = new_manifest_file;

    // Step 6: best-effort physical move blocks/<uuid>.cbor.enc →
    // trash/<uuid>.cbor.enc.<now_ms>. Failure (crash before this line,
    // EXDEV cross-filesystem config, permissions) is swallowed: the
    // signed manifest already says trashed; the leftover blocks/ file is
    // a benign orphan open_vault ignores, restore_block resumes from
    // (#351), and the open-time sweep relocates it (#350 Task 4).
    let dst = folder
        .join(TRASH_SUBDIR)
        .join(format!("{uuid_hex}{BLOCK_FILE_EXTENSION}.{now_ms}"));
    // #376: no longer swallowed silently — relocate_and_log emits a structured
    // warn! on persistent failure (EXDEV cross-mount trash/ distinguished from
    // other I/O errors) and returns the outcome, which we drop. The move stays
    // best-effort; every outcome leaves the vault correct and the block
    // restorable.
    let _ = relocate_and_log(&block_uuid, &folder.join(TRASH_SUBDIR), &src, &dst);

    Ok(())
}
