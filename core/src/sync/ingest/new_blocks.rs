//! Blocks new to the merging device (crypto-design §11.7, #781).
//!
//! A block that a conflict copy lists, and the canonical manifest does not,
//! was created on a device this one has not merged with yet, or is in the
//! merged trash and live won there (§11.6). The merged manifest's clock
//! covers that copy, so dropping the block would lose it for good. It is
//! ingested as a diverging block whose own file stands in for the local side.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::block_files::{canonical_block_path, read_block_envelope, read_sibling_envelopes};
use crate::crypto::sig::{Ed25519Public, MlDsa65Public};
use crate::identity::fingerprint::Fingerprint;
use crate::sync::bundle::{BlockDivergence, ManifestSnapshot, UnusableFile};
use crate::sync::trash_collision::{counted_manifests, trash_removes};
use crate::vault::{Manifest, TrashCollision};

/// Every block a counted copy manifest lists that `canonical` does not,
/// ascending (crypto-design §11.7), unless the merged trash removes it
/// (§11.6: the trash won, or no counted manifest lists it live). A block
/// whose collision cannot be decided yet is refused by `prepare_merge`
/// instead.
#[must_use]
pub(crate) fn blocks_new_to_canonical(
    canonical: &Manifest,
    copies: &[ManifestSnapshot],
    collisions: &BTreeMap<[u8; 16], TrashCollision>,
) -> BTreeSet<[u8; 16]> {
    let known: BTreeSet<[u8; 16]> = canonical.blocks.iter().map(|b| b.block_uuid).collect();
    counted_manifests(canonical, copies)
        .into_iter()
        .flat_map(|m| m.blocks.iter())
        .map(|b| b.block_uuid)
        .filter(|uuid| !known.contains(uuid))
        .filter(|uuid| collisions.get(uuid) != Some(&TrashCollision::TrashedVersionUnavailable))
        .filter(|uuid| !trash_removes(uuid, canonical, copies, collisions))
        .collect()
}

/// Add a [`BlockDivergence`] to `out` for each of `new_blocks` (see
/// [`blocks_new_to_canonical`]): the authenticated file at its own path is
/// the canonical envelope, its authenticated siblings the copies. A block
/// whose own file is unreadable or fails authentication is left out, and
/// `prepare_merge` then refuses the merge until it arrives; the file is
/// recorded in `unusable`. Folder-level I/O errors propagate.
pub(super) fn ingest_new_blocks(
    folder: &Path,
    new_blocks: BTreeSet<[u8; 16]>,
    canonical_owner_fp: Fingerprint,
    owner_ed25519_pk: &Ed25519Public,
    owner_ml_dsa_65_pk: &MlDsa65Public,
    out: &mut BTreeMap<[u8; 16], BlockDivergence>,
    unusable: &mut BTreeMap<[u8; 16], UnusableFile>,
) -> Result<(), std::io::Error> {
    for block_uuid in new_blocks {
        let canonical_envelope = match read_block_envelope(
            canonical_block_path(folder, &block_uuid),
            canonical_owner_fp,
            owner_ed25519_pk,
            owner_ml_dsa_65_pk,
        ) {
            Ok(envelope) => envelope,
            Err(file) => {
                unusable.entry(block_uuid).or_insert(file);
                continue;
            }
        };
        let copy_envelopes = read_sibling_envelopes(
            folder,
            &block_uuid,
            canonical_owner_fp,
            owner_ed25519_pk,
            owner_ml_dsa_65_pk,
            unusable,
        )?;
        out.insert(
            block_uuid,
            BlockDivergence {
                canonical_envelope,
                copy_envelopes,
            },
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::manifest::TrashEntry;
    use crate::vault::{BlockEntry, KdfParamsRef};
    use std::path::PathBuf;

    const BLOCK: [u8; 16] = [0xAA; 16];
    const FP: [u8; 32] = [0x11; 32];

    fn manifest(blocks: Vec<BlockEntry>, trash: Vec<TrashEntry>) -> Manifest {
        Manifest {
            manifest_version: 1,
            vault_uuid: [0; 16],
            format_version: 1,
            suite_id: 1,
            owner_user_uuid: [0; 16],
            vector_clock: vec![crate::vault::block::VectorClockEntry {
                device_uuid: [0x0B; 16],
                counter: 1,
            }],
            blocks,
            trash,
            kdf_params: KdfParamsRef {
                memory_kib: 262_144,
                iterations: 3,
                parallelism: 1,
                salt: [0; 32],
            },
            unknown: BTreeMap::new(),
        }
    }

    fn live(fingerprint: [u8; 32]) -> BlockEntry {
        BlockEntry {
            block_uuid: BLOCK,
            block_name: String::new(),
            fingerprint,
            recipients: vec![],
            vector_clock_summary: vec![],
            suite_id: 1,
            created_at_ms: 0,
            last_mod_ms: 0,
            unknown: BTreeMap::new(),
        }
    }

    fn trashed(fingerprint: Option<[u8; 32]>) -> TrashEntry {
        TrashEntry {
            block_uuid: BLOCK,
            tombstoned_at_ms: 1,
            tombstoned_by: [0; 16],
            fingerprint,
            purged_at_ms: None,
            unknown: BTreeMap::new(),
        }
    }

    /// A copy manifest whose clock names `device` alone, so it is concurrent
    /// with the canonical manifest and every other copy: none is superseded.
    fn snap_from(device: u8, mut m: Manifest) -> ManifestSnapshot {
        m.vector_clock = vec![crate::vault::block::VectorClockEntry {
            device_uuid: [device; 16],
            counter: 1,
        }];
        ManifestSnapshot {
            manifest: m,
            raw_envelope_bytes: vec![],
            source_path: PathBuf::from("/dev/null"),
        }
    }

    fn snap(m: Manifest) -> ManifestSnapshot {
        snap_from(0x0C, m)
    }

    fn new(canonical: &Manifest, copies: &[ManifestSnapshot]) -> Vec<[u8; 16]> {
        let collisions =
            crate::sync::trash_collision::collisions(canonical, copies, &BTreeMap::new());
        blocks_new_to_canonical(canonical, copies, &collisions)
            .into_iter()
            .collect()
    }

    #[test]
    fn a_block_only_a_copy_lists_is_new() {
        let copies = [snap(manifest(vec![live(FP)], vec![]))];
        assert_eq!(new(&manifest(vec![], vec![]), &copies), vec![BLOCK]);
    }

    /// The canonical manifest trashed exactly the version the copy lists, so
    /// the trash wins (§11.6).
    #[test]
    fn a_block_the_canonical_manifest_trashed_is_not_new() {
        let copies = [snap(manifest(vec![live(FP)], vec![]))];
        let canonical = manifest(vec![], vec![trashed(Some(FP))]);
        assert!(new(&canonical, &copies).is_empty());
    }

    /// Another copy trashed exactly that version: the trash wins.
    #[test]
    fn a_version_another_copy_trashed_is_not_new() {
        let copies = [
            snap(manifest(vec![live(FP)], vec![])),
            snap_from(0x0D, manifest(vec![], vec![trashed(Some(FP))])),
        ];
        assert!(new(&manifest(vec![], vec![]), &copies).is_empty());
    }

    /// A legacy entry recording no fingerprint loses to the live copy, so the
    /// block is carried.
    #[test]
    fn a_block_a_legacy_entry_trashed_is_new() {
        let copies = [
            snap(manifest(vec![live(FP)], vec![])),
            snap_from(0x0D, manifest(vec![], vec![trashed(None)])),
        ];
        assert_eq!(new(&manifest(vec![], vec![]), &copies), vec![BLOCK]);
    }

    /// A trash entry for another version needs the trashed file to decide;
    /// without it the block is not carried (`prepare_merge` refuses).
    #[test]
    fn a_block_whose_collision_is_undecided_is_not_new() {
        let copies = [
            snap(manifest(vec![live(FP)], vec![])),
            snap_from(0x0D, manifest(vec![], vec![trashed(Some([0x22; 32]))])),
        ];
        assert!(new(&manifest(vec![], vec![]), &copies).is_empty());
    }

    /// A new block whose own file has not arrived is left out, and that file
    /// recorded (#792).
    #[test]
    fn a_new_block_whose_own_file_is_missing_is_recorded() {
        use crate::sync::bundle::UnusableCause;
        let tmp = tempfile::tempdir().expect("tempdir");
        let pq = MlDsa65Public::from_bytes(&[0u8; 1952]).expect("pq pk length");
        let (mut out, mut unusable) = (BTreeMap::new(), BTreeMap::new());
        ingest_new_blocks(
            tmp.path(),
            [BLOCK].into_iter().collect(),
            [0; 16],
            &[0; 32],
            &pq,
            &mut out,
            &mut unusable,
        )
        .expect("ingest");
        assert!(out.is_empty());
        assert_eq!(
            unusable.get(&BLOCK),
            Some(&UnusableFile {
                path: canonical_block_path(tmp.path(), &BLOCK),
                cause: UnusableCause::Read(std::io::ErrorKind::NotFound),
            })
        );
    }

    /// Live beat the trash: carried, even though the canonical manifest
    /// trashed it.
    #[test]
    fn a_block_live_won_for_is_new() {
        let copies = [snap(manifest(vec![live(FP)], vec![]))];
        let canonical = manifest(vec![], vec![trashed(Some([0x22; 32]))]);
        let collisions = [(BLOCK, TrashCollision::LiveWins)].into_iter().collect();
        assert_eq!(
            blocks_new_to_canonical(&canonical, &copies, &collisions).len(),
            1
        );
    }
}
