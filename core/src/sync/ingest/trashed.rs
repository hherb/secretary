//! The trashed file a live-vs-trash collision needs (crypto-design §11.6).
//!
//! When a folded manifest lists a block live at a version other than the one
//! the merged trash entry records, deciding the collision needs the trashed
//! file's signed header clock, and a live win folds its content. That file is
//! normally `trash/<uuid>.cbor.enc.<tombstoned_at_ms>`; a concurrent restore
//! moves it back to `blocks/`, so the block's own path and its conflict
//! copies are searched too.

use std::collections::BTreeMap;
use std::path::Path;

use super::block_files::{canonical_block_path, read_block_envelope};
use super::enumerate_block_siblings;
use crate::crypto::hash::hash as blake3_hash;
use crate::crypto::sig::{Ed25519Public, MlDsa65Public};
use crate::identity::fingerprint::Fingerprint;
use crate::sync::bundle::{BlockEnvelope, ManifestSnapshot, UnusableFile};
use crate::sync::trash_collision::{live_versions, merged_trash};
use crate::vault::orchestrators::{format_uuid_hyphenated, BLOCK_FILE_EXTENSION, TRASH_SUBDIR};
use crate::vault::{needs_trashed_clock, Manifest};

/// The authenticated trashed file of every collision that needs one, keyed
/// by `block_uuid`: the first candidate whose BLAKE3-256 fingerprint is the
/// one the merged trash entry records. A collision whose file is missing,
/// out of size bounds or fails authentication is absent, and `prepare_merge`
/// refuses the merge until it arrives. For such a collision the first
/// candidate that was unusable is recorded in `unusable`; a candidate that
/// failed before one matched is not, since nothing was refused for it.
/// Folder-level I/O errors propagate.
pub(super) fn ingest_trashed_envelopes(
    folder: &Path,
    canonical: &Manifest,
    copies: &[ManifestSnapshot],
    canonical_owner_fp: Fingerprint,
    owner_ed25519_pk: &Ed25519Public,
    owner_ml_dsa_65_pk: &MlDsa65Public,
    unusable: &mut BTreeMap<[u8; 16], UnusableFile>,
) -> Result<BTreeMap<[u8; 16], BlockEnvelope>, std::io::Error> {
    let mut out = BTreeMap::new();
    for entry in merged_trash(canonical, copies) {
        let live = live_versions(&entry.block_uuid, canonical, copies);
        let Some(fp) = entry.fingerprint else {
            continue;
        };
        if !needs_trashed_clock(&entry, &live) {
            continue;
        }
        let trash_path = folder.join(TRASH_SUBDIR).join(format!(
            "{}{BLOCK_FILE_EXTENSION}.{}",
            format_uuid_hyphenated(&entry.block_uuid),
            entry.tombstoned_at_ms
        ));
        let candidates = [trash_path, canonical_block_path(folder, &entry.block_uuid)]
            .into_iter()
            .chain(enumerate_block_siblings(folder, &entry.block_uuid)?);
        let mut first_unusable = None;
        let found = candidates
            .filter_map(|path| {
                read_block_envelope(
                    path,
                    canonical_owner_fp,
                    owner_ed25519_pk,
                    owner_ml_dsa_65_pk,
                )
                .map_err(|file| {
                    first_unusable.get_or_insert(file);
                })
                .ok()
            })
            .find(|env| *blake3_hash(&env.bytes).as_bytes() == fp);
        match (found, first_unusable) {
            (Some(envelope), _) => {
                out.insert(entry.block_uuid, envelope);
            }
            (None, Some(file)) => {
                unusable.entry(entry.block_uuid).or_insert(file);
            }
            (None, None) => {}
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::bundle::UnusableCause;
    use crate::sync::prepare::parent_block_clock_tests::{block_entry, empty_manifest, snapshot};
    use crate::vault::block::VectorClockEntry;
    use crate::vault::manifest::TrashEntry;

    const BLOCK: [u8; 16] = [0xAA; 16];

    /// Canonical lists `BLOCK` at one version; a concurrent copy trashed
    /// another, so deciding the collision needs the trashed file.
    fn collision() -> (Manifest, Vec<ManifestSnapshot>) {
        let mut canonical = empty_manifest();
        canonical.vector_clock = vec![VectorClockEntry {
            device_uuid: [0x0B; 16],
            counter: 1,
        }];
        canonical.blocks.push(block_entry(
            BLOCK,
            [0x22; 32],
            canonical.vector_clock.clone(),
        ));
        let mut copy = empty_manifest();
        copy.vector_clock = vec![VectorClockEntry {
            device_uuid: [0x0C; 16],
            counter: 1,
        }];
        copy.trash.push(TrashEntry {
            block_uuid: BLOCK,
            tombstoned_at_ms: 7,
            tombstoned_by: [0x0C; 16],
            fingerprint: Some([0x11; 32]),
            purged_at_ms: None,
            unknown: BTreeMap::new(),
        });
        (canonical, vec![snapshot(copy)])
    }

    /// No candidate matched, so the first one tried, the trash path, is
    /// recorded as the reason (#792).
    #[test]
    fn a_missing_trashed_file_records_its_trash_path() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (canonical, copies) = collision();
        let pq = MlDsa65Public::from_bytes(&[0u8; 1952]).expect("pq pk length");
        let mut unusable = BTreeMap::new();
        let got = ingest_trashed_envelopes(
            tmp.path(),
            &canonical,
            &copies,
            [0; 16],
            &[0; 32],
            &pq,
            &mut unusable,
        )
        .expect("ingest");
        assert!(got.is_empty());
        let file = unusable.get(&BLOCK).expect("recorded");
        assert_eq!(
            file.cause,
            UnusableCause::Read(std::io::ErrorKind::NotFound)
        );
        assert_eq!(
            file.path,
            tmp.path().join(TRASH_SUBDIR).join(format!(
                "{}{BLOCK_FILE_EXTENSION}.7",
                format_uuid_hyphenated(&BLOCK)
            ))
        );
    }
}
