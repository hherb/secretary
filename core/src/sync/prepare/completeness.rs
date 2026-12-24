//! Refuse a merge that would cover a copy without reading it (#781).
//!
//! A block diverges because some conflict-copy manifest claims a version of
//! it the canonical one does not cover. The merge's manifest clock covers
//! every copy, so a version the fold never read would be lost for good: the
//! next sync sees an equal clock and reads no sibling, and the copy's own
//! device adopts the merged manifest.

use std::collections::{BTreeMap, BTreeSet};

use crate::crypto::hash::hash as blake3_hash;
use crate::sync::bundle::{BlockEnvelope, ManifestSnapshot, UnusableFile, VaultBundle};
use crate::sync::error::SyncError;
use crate::sync::ingest::{blocks_new_to_canonical, copy_version_is_uncovered};
use crate::sync::outcome::DiffPlan;
use crate::sync::trash_collision::listed_block_needs_merge;
use crate::vault::block::VectorClockEntry;
use crate::vault::{BlockEntry, TrashCollision};

/// Check that every live-vs-trash collision (crypto-design §11.6) could be
/// decided: none needed a trashed file that ingest could not read.
///
/// # Errors
///
/// [`SyncError::BlockCopyUnavailable`] for the first undecided collision.
pub(super) fn ensure_trash_collisions_are_decided(
    collisions: &BTreeMap<[u8; 16], TrashCollision>,
    unusable: &BTreeMap<[u8; 16], UnusableFile>,
) -> Result<(), SyncError> {
    match collisions
        .iter()
        .find(|(_, c)| **c == TrashCollision::TrashedVersionUnavailable)
    {
        Some((block_uuid, _)) => Err(unavailable(*block_uuid, "its trashed block file", unusable)),
        None => Ok(()),
    }
}

/// Check that every block a merge must read is in `plan`: each block new to
/// the canonical manifest (crypto-design §11.7), and each block it lists that
/// a copy's version diverges from, or whose trashed version live carried
/// (§11.6). Both are decided from the bundle and `collisions` alone.
/// Ingest leaves a block out when the file standing in for its local side,
/// `blocks/<uuid>.cbor.enc`, is missing, out of size bounds or fails
/// authentication.
///
/// # Errors
///
/// [`SyncError::BlockCopyUnavailable`] for the first such block not planned.
pub(super) fn ensure_divergent_blocks_are_planned(
    bundle: &VaultBundle,
    collisions: &BTreeMap<[u8; 16], TrashCollision>,
    plan: &DiffPlan,
) -> Result<(), SyncError> {
    let canonical = &bundle.canonical.manifest;
    let listed = canonical
        .blocks
        .iter()
        .filter(|entry| {
            listed_block_needs_merge(
                entry,
                canonical,
                &bundle.copies,
                &bundle.trashed_envelopes,
                collisions,
            )
        })
        .map(|entry| entry.block_uuid);
    match blocks_new_to_canonical(canonical, &bundle.copies, collisions)
        .into_iter()
        .chain(listed)
        .find(|uuid| !plan.diverging_blocks.contains(uuid))
    {
        Some(block_uuid) => Err(unavailable(
            block_uuid,
            "its own block file",
            &bundle.unusable_files,
        )),
        None => Ok(()),
    }
}

/// The refusal, logged at warn so the stuck block is named somewhere: the
/// FFI projection carries no payload, and a file that fails authentication
/// will not clear on retry. The line names the first file ingest found
/// unusable for the block, and why (#792). That is the first one in read
/// order, not necessarily the one holding the needed version: a file that
/// could not be read has no bytes to match against it.
fn unavailable(
    block_uuid: [u8; 16],
    what: &'static str,
    unusable: &BTreeMap<[u8; 16], UnusableFile>,
) -> SyncError {
    tracing::warn!(
        block_uuid = %crate::vault::orchestrators::format_uuid_hyphenated(&block_uuid),
        missing = what,
        first_unusable = %first_unusable(unusable.get(&block_uuid)),
        "merge refused: a version it must read is unavailable"
    );
    SyncError::BlockCopyUnavailable { block_uuid }
}

/// The warn line's `first_unusable`: the file and why, or, when ingest found
/// none unusable, that the needed file has not arrived.
fn first_unusable(file: Option<&UnusableFile>) -> String {
    file.map_or_else(
        || "none: the file holding the needed version has not arrived".to_owned(),
        ToString::to_string,
    )
}

/// Check that every version of `block_uuid` a copy manifest claims is
/// covered by one the fold will read: its clock is equal to or dominated by
/// `canonical_clock`, or by the clock of a version with an envelope in
/// `envelopes` (matched by BLAKE3-256 fingerprint, as `parent_block_clock`
/// pairs them), or by `trashed_clock`, the trashed version live carried
/// (§11.6). Its own envelope counts, so an uncovered version needs one.
///
/// # Errors
///
/// [`SyncError::BlockCopyUnavailable`] for the first uncovered version with
/// no envelope: its sibling file is missing, out of size bounds, or failed
/// authentication at ingest.
pub(super) fn ensure_uncovered_copies_are_readable(
    block_uuid: &[u8; 16],
    canonical_clock: &[VectorClockEntry],
    trashed_clock: Option<&[VectorClockEntry]>,
    copies: &[ManifestSnapshot],
    envelopes: &[BlockEnvelope],
    unusable: &BTreeMap<[u8; 16], UnusableFile>,
) -> Result<(), SyncError> {
    let readable: BTreeSet<_> = envelopes
        .iter()
        .map(|e| *blake3_hash(&e.bytes).as_bytes())
        .collect();
    let versions: Vec<&BlockEntry> = copies
        .iter()
        .flat_map(|c| c.manifest.blocks.iter())
        .filter(|entry| entry.block_uuid == *block_uuid)
        .collect();
    // The clocks of the versions the fold will read: canonical's, the
    // carried trashed version's (§11.6), and every copy version whose file
    // arrived.
    let read_clocks: Vec<&[VectorClockEntry]> = std::iter::once(canonical_clock)
        .chain(trashed_clock)
        .chain(
            versions
                .iter()
                .filter(|e| readable.contains(&e.fingerprint))
                .map(|e| e.vector_clock_summary.as_slice()),
        )
        .collect();
    // A version some read version dominates or equals holds nothing new.
    let all_covered = versions.iter().all(|e| {
        read_clocks
            .iter()
            .any(|c| !copy_version_is_uncovered(c, &e.vector_clock_summary))
    });
    if all_covered {
        Ok(())
    } else {
        Err(unavailable(
            *block_uuid,
            "a conflict copy's block file",
            unusable,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::prepare::parent_block_clock_tests::{block_entry, empty_manifest, snapshot};
    use crate::vault::Manifest;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    const BLOCK: [u8; 16] = [0xAA; 16];
    const CANONICAL_DEVICE: [u8; 16] = [0x01; 16];
    const COPY_DEVICE: [u8; 16] = [0x02; 16];
    const OTHER_COPY_DEVICE: [u8; 16] = [0x03; 16];

    fn vc(device_uuid: [u8; 16], counter: u64) -> VectorClockEntry {
        VectorClockEntry {
            device_uuid,
            counter,
        }
    }

    fn envelope(bytes: &[u8]) -> BlockEnvelope {
        BlockEnvelope {
            bytes: bytes.to_vec(),
            source_path: PathBuf::from("/dev/null"),
        }
    }

    /// A copy manifest holding `BLOCK` at `clock`, its fingerprint `BLAKE3(bytes)`.
    fn copy_holding(bytes: &[u8], clock: Vec<VectorClockEntry>) -> ManifestSnapshot {
        let mut m = empty_manifest();
        m.blocks
            .push(block_entry(BLOCK, *blake3_hash(bytes).as_bytes(), clock));
        snapshot(m)
    }

    fn check(copies: &[ManifestSnapshot], envelopes: &[BlockEnvelope]) -> Result<(), SyncError> {
        ensure_uncovered_copies_are_readable(
            &BLOCK,
            &[vc(CANONICAL_DEVICE, 2)],
            None,
            copies,
            envelopes,
            &BTreeMap::new(),
        )
    }

    #[test]
    fn an_uncovered_version_with_its_envelope_is_accepted() {
        let copies = [copy_holding(b"copy", vec![vc(COPY_DEVICE, 1)])];
        assert!(check(&copies, &[envelope(b"copy")]).is_ok());
    }

    #[test]
    fn an_uncovered_version_without_its_envelope_is_refused() {
        let copies = [copy_holding(b"copy", vec![vc(COPY_DEVICE, 1)])];
        assert!(matches!(
            check(&copies, &[]),
            Err(SyncError::BlockCopyUnavailable { block_uuid }) if block_uuid == BLOCK
        ));
    }

    /// Another copy's envelope does not stand in for a missing version.
    #[test]
    fn one_missing_version_among_two_is_refused() {
        let copies = [
            copy_holding(b"one", vec![vc(COPY_DEVICE, 1)]),
            copy_holding(b"two", vec![vc(OTHER_COPY_DEVICE, 1)]),
        ];
        assert!(check(&copies, &[envelope(b"one")]).is_err());
    }

    /// A copy the canonical version dominates or equals holds nothing new,
    /// so a missing file for it must not hold up the merge.
    #[test]
    fn a_covered_version_needs_no_envelope() {
        let copies = [
            copy_holding(b"older", vec![vc(CANONICAL_DEVICE, 1)]),
            copy_holding(b"same", vec![vc(CANONICAL_DEVICE, 2)]),
        ];
        assert!(check(&copies, &[]).is_ok());
    }

    /// A version another readable copy dominates is subsumed by it, so its
    /// own missing file must not hold up the merge (#781 review).
    #[test]
    fn a_version_a_readable_copy_dominates_needs_no_envelope() {
        let copies = [
            copy_holding(b"newer", vec![vc(COPY_DEVICE, 1), vc(OTHER_COPY_DEVICE, 2)]),
            copy_holding(b"older", vec![vc(OTHER_COPY_DEVICE, 1)]),
        ];
        assert!(check(&copies, &[envelope(b"newer")]).is_ok());
    }

    /// The mirror of the case above: a missing version that dominates the
    /// readable one still holds content no read version has.
    #[test]
    fn a_missing_version_that_dominates_a_readable_one_is_refused() {
        let copies = [
            copy_holding(b"newer", vec![vc(COPY_DEVICE, 1), vc(OTHER_COPY_DEVICE, 2)]),
            copy_holding(b"older", vec![vc(OTHER_COPY_DEVICE, 1)]),
        ];
        assert!(check(&copies, &[envelope(b"older")]).is_err());
    }

    fn bundle(canonical: Manifest, copies: Vec<ManifestSnapshot>) -> VaultBundle {
        VaultBundle {
            canonical: snapshot(canonical),
            copies,
            diverging_blocks: BTreeMap::new(),
            trashed_envelopes: BTreeMap::new(),
            unusable_files: BTreeMap::new(),
        }
    }

    fn planned(blocks: &[[u8; 16]]) -> DiffPlan {
        DiffPlan {
            diverging_blocks: blocks.to_vec(),
        }
    }

    /// Of two blocks new to the canonical manifest, the unplanned one is named.
    #[test]
    fn an_unplanned_new_block_is_named() {
        let other: [u8; 16] = [0xBB; 16];
        let mut copy = empty_manifest();
        // A copy clock concurrent with nothing else folded keeps it counted.
        copy.vector_clock = vec![vc(COPY_DEVICE, 1)];
        copy.blocks
            .push(block_entry(BLOCK, [1; 32], vec![vc(COPY_DEVICE, 1)]));
        copy.blocks
            .push(block_entry(other, [2; 32], vec![vc(COPY_DEVICE, 1)]));
        let b = bundle(empty_manifest(), vec![snapshot(copy)]);
        assert!(ensure_divergent_blocks_are_planned(
            &b,
            &BTreeMap::new(),
            &planned(&[BLOCK, other])
        )
        .is_ok());
        assert!(matches!(
            ensure_divergent_blocks_are_planned(&b, &BTreeMap::new(), &planned(&[BLOCK])),
            Err(SyncError::BlockCopyUnavailable { block_uuid }) if block_uuid == other
        ));
    }

    /// A block the canonical manifest lists, which a copy's version diverges
    /// from, must be planned too: ingest leaves it out when its own file is
    /// unreadable, and the merge would then cover the copy without it.
    #[test]
    fn an_unplanned_diverging_listed_block_is_refused() {
        let mut canonical = empty_manifest();
        canonical
            .blocks
            .push(block_entry(BLOCK, [1; 32], vec![vc(CANONICAL_DEVICE, 2)]));
        let mut copy = empty_manifest();
        copy.blocks
            .push(block_entry(BLOCK, [2; 32], vec![vc(COPY_DEVICE, 1)]));
        let b = bundle(canonical.clone(), vec![snapshot(copy)]);
        assert!(
            ensure_divergent_blocks_are_planned(&b, &BTreeMap::new(), &planned(&[BLOCK])).is_ok()
        );
        assert!(matches!(
            ensure_divergent_blocks_are_planned(&b, &BTreeMap::new(), &planned(&[])),
            Err(SyncError::BlockCopyUnavailable { block_uuid }) if block_uuid == BLOCK
        ));

        // A copy the canonical entry dominates needs no plan.
        let mut older = empty_manifest();
        older
            .blocks
            .push(block_entry(BLOCK, [3; 32], vec![vc(CANONICAL_DEVICE, 1)]));
        let b = bundle(canonical, vec![snapshot(older)]);
        assert!(ensure_divergent_blocks_are_planned(&b, &BTreeMap::new(), &planned(&[])).is_ok());
    }

    /// The trashed version live carried is read, so a copy version it
    /// dominates needs no envelope of its own (§11.6).
    #[test]
    fn a_version_the_carried_trashed_one_dominates_needs_no_envelope() {
        let copies = [copy_holding(b"older", vec![vc(COPY_DEVICE, 1)])];
        let trashed = [vc(COPY_DEVICE, 2)];
        let got = ensure_uncovered_copies_are_readable(
            &BLOCK,
            &[vc(CANONICAL_DEVICE, 2)],
            Some(&trashed),
            &copies,
            &[],
            &BTreeMap::new(),
        );
        assert!(got.is_ok());
    }

    #[test]
    fn an_undecided_collision_is_refused() {
        let collisions = [
            ([0x01; 16], TrashCollision::TrashWins),
            (BLOCK, TrashCollision::TrashedVersionUnavailable),
        ]
        .into_iter()
        .collect();
        assert!(matches!(
            ensure_trash_collisions_are_decided(&collisions, &BTreeMap::new()),
            Err(SyncError::BlockCopyUnavailable { block_uuid }) if block_uuid == BLOCK
        ));
        let decided = [(BLOCK, TrashCollision::LiveWins)].into_iter().collect();
        assert!(ensure_trash_collisions_are_decided(&decided, &BTreeMap::new()).is_ok());
    }

    /// Every `first_unusable` field the warn events inside `f` carry.
    ///
    /// The capture is the process-wide default, installed once, and records
    /// only on a thread inside this function. A scoped `with_default` lost
    /// events (#972): while it is the only dispatcher, a callsite's first
    /// registration takes its interest from the REGISTERING thread's default,
    /// so a test thread with none cached `Interest::never` for everyone.
    fn captured_first_unusable(f: impl FnOnce()) -> Vec<String> {
        use std::cell::RefCell;
        use std::sync::Once;
        use tracing::field::{Field, Visit};
        use tracing::span::{Attributes, Id, Record};

        thread_local! {
            static SEEN: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
        }
        struct Capture;
        struct Fields<'a>(&'a mut Vec<String>);
        impl Visit for Fields<'_> {
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                if field.name() == "first_unusable" {
                    self.0.push(format!("{value:?}"));
                }
            }
        }
        impl tracing::Subscriber for Capture {
            fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &Attributes<'_>) -> Id {
                Id::from_u64(1)
            }
            fn record(&self, _: &Id, _: &Record<'_>) {}
            fn record_follows_from(&self, _: &Id, _: &Id) {}
            fn event(&self, event: &tracing::Event<'_>) {
                SEEN.with_borrow_mut(|seen| {
                    if let Some(seen) = seen {
                        event.record(&mut Fields(seen));
                    }
                });
            }
            fn enter(&self, _: &Id) {}
            fn exit(&self, _: &Id) {}
        }

        static INSTALL: Once = Once::new();
        INSTALL.call_once(|| {
            tracing::subscriber::set_global_default(Capture)
                .expect("nothing else in this test binary installs a global subscriber");
        });
        // shortcut: a thread mid-way through registering a callsite as the
        // global default goes in can still store `never` after this; that
        // window is once per process and nanoseconds wide; if this still
        // flakes, install the capture before any test thread starts.
        tracing::callsite::rebuild_interest_cache();
        SEEN.set(Some(Vec::new()));
        f();
        SEEN.take().expect("captures do not nest")
    }

    /// The refusal's warn line names the refused block's own recorded file,
    /// not another block's (#792).
    #[test]
    fn a_refusal_logs_the_refused_blocks_unusable_file() {
        let file = |name: &str| UnusableFile {
            path: PathBuf::from(name),
            cause: crate::sync::bundle::UnusableCause::BadSignature,
        };
        let unusable = [([0x01; 16], file("/other")), (BLOCK, file("/mine"))]
            .into_iter()
            .collect();
        let collisions = [(BLOCK, TrashCollision::TrashedVersionUnavailable)]
            .into_iter()
            .collect();
        let copies = [copy_holding(b"copy", vec![vc(COPY_DEVICE, 1)])];
        let logged = captured_first_unusable(|| {
            assert!(ensure_trash_collisions_are_decided(&collisions, &unusable).is_err());
            let got = ensure_uncovered_copies_are_readable(
                &BLOCK,
                &[vc(CANONICAL_DEVICE, 2)],
                None,
                &copies,
                &[],
                &unusable,
            );
            assert!(got.is_err());
        });
        let want = "/mine: signature does not verify".to_owned();
        assert_eq!(logged, vec![want.clone(), want]);
    }

    /// A thread with no capture that reaches the warn callsite first, while a
    /// capture is live, must not make the capture miss it (#972). Run alone
    /// (`--exact`) it is the first to register the callsite.
    #[test]
    fn a_capture_survives_another_thread_registering_the_callsite_first() {
        let collisions = [(BLOCK, TrashCollision::TrashedVersionUnavailable)]
            .into_iter()
            .collect();
        let logged = captured_first_unusable(|| {
            std::thread::scope(|s| {
                s.spawn(|| ensure_trash_collisions_are_decided(&collisions, &BTreeMap::new()));
            });
            assert!(ensure_trash_collisions_are_decided(&collisions, &BTreeMap::new()).is_err());
        });
        assert_eq!(logged, vec![first_unusable(None)]);
    }

    /// The warn line names the unusable file and why, not a fixed list of
    /// possible causes (#792).
    #[test]
    fn the_warn_line_names_the_unusable_file() {
        let file = UnusableFile {
            path: PathBuf::from("/v/trash/x.cbor.enc.7"),
            cause: crate::sync::bundle::UnusableCause::Read(std::io::ErrorKind::PermissionDenied),
        };
        assert_eq!(
            first_unusable(Some(&file)),
            format!(
                "/v/trash/x.cbor.enc.7: read failed ({})",
                std::io::ErrorKind::PermissionDenied
            )
        );
        assert_eq!(
            first_unusable(None),
            "none: the file holding the needed version has not arrived"
        );
    }

    #[test]
    fn a_copy_without_the_block_needs_no_envelope() {
        assert!(check(&[snapshot(empty_manifest())], &[]).is_ok());
    }
}
