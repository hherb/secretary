//! `prepare_merge` — turn the C.1.1a [`crate::sync::VaultBundle`] into a
//! [`crate::sync::DraftMerge`] by decrypting each diverging block on
//! demand and composing the existing `merge_block` primitive into an
//! N-way pairwise fold.
//!
//! See `docs/superpowers/specs/2026-05-18-c1-1b-sync-merge-design.md`
//! §"prepare_merge". The module exposes [`prepare_merge`] (the
//! orchestrator entry point, re-exported via [`crate::sync`]). Its
//! helpers live in submodules, among them `veto` (`tombstone_veto_set`,
//! the pure-function veto detector consumed per record), `whole_record`
//! (the fields a beaten deletion would take) and `block_inputs` (reader
//! keys, envelope decryption, copy-clock pairing).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

mod block_inputs;
mod completeness;
mod new_block;
mod veto;
mod whole_record;

use crate::crypto::hash::hash as blake3_hash;
use crate::sync::bundle::{compute_manifest_hash, VaultBundle};
use crate::sync::draft::{
    DraftMerge, MergedBlockMeta, RecordCollisionSummary, RecordId, RecordTombstoneVeto,
};
use crate::sync::error::SyncError;
use crate::sync::outcome::DiffPlan;
use crate::sync::trash_collision;
use crate::unlock::UnlockedIdentity;
use crate::vault::block::{BlockPlaintext, VectorClockEntry};
use crate::vault::conflict::{
    clock_relation, conflict_to_vault_error, merge_block, merge_vector_clocks, tick_for_device,
    ClockRelation, ConflictError,
};
use crate::vault::record::Record;
use block_inputs::{decrypt_block_envelope, derive_block_reader_keys, parent_block_clock};
use veto::tombstone_veto_set;
use whole_record::restore_dropped_fields;

/// Lift a merge-layer error: a clock overflow keeps its typed
/// `VaultError::ClockOverflow`, anything else is a structural bundle error.
fn merge_error(e: ConflictError) -> SyncError {
    match e {
        ConflictError::ClockOverflow { .. } => SyncError::Vault(conflict_to_vault_error(e)),
        e => SyncError::InvalidArgument {
            detail: format!("merge_block: {e}"),
        },
    }
}

/// Turn the C.1.1a [`VaultBundle`] into a [`DraftMerge`]. AEAD-decrypts
/// each diverging block envelope on demand, composes pairwise merges
/// via the existing [`merge_block`] primitive, and surfaces
/// record-level tombstone vetoes via `tombstone_veto_set`.
///
/// # Inputs
///
/// - `vault_folder`: on-disk folder, used only to re-load the owner
///   contact card (Path B per the C.1.1b plan; the bundle does not
///   cache the owner card today).
/// - `identity`: caller's `UnlockedIdentity`, providing the X25519 +
///   ML-KEM-768 secret keys for block decryption.
/// - `bundle`: the C.1.1a ingestion product (authenticated canonical
///   manifest + authenticated conflict-copy manifests + per-block
///   envelopes for blocks whose `vector_clock_summary` diverges).
/// - `plan`: the [`DiffPlan`] produced alongside `bundle` by
///   [`crate::sync::sync_once`]; its `diverging_blocks` field drives
///   the per-block iteration order.
/// - `merging_device`: this device's per-vault device UUID (the one its
///   block writes tick). A diverging block whose merged clock is no
///   single copy's clock gets `+1` for it once, however many copies
///   were folded (crypto-design §11.2 "N-way merge", #751), and it
///   rides on the draft so `commit_with_decisions` ticks the manifest
///   clock for it too (§10, #744).
///
/// # Algorithm
///
/// 1. Derive the owner public-key material + reader secret keys once
///    (see `derive_block_reader_keys`).
/// 2. For each `block_uuid` in `plan.diverging_blocks`, AEAD-decrypt the
///    canonical envelope and every copy envelope (for a block new to this
///    device, crypto-design §11.7, the canonical envelope is the block's
///    own file, its clock is that file's header clock, its entry a copy's,
///    and no veto is raised: there is no local record to protect), then
///    iteratively merge
///    via [`merge_block`]; the accumulator's records advance per fold
///    step, and its block clock is the unticked running max of the copies'
///    clocks, ticked once for `merging_device` after the fold iff that
///    max equals no folded copy's clock. If it equals one, that copy's
///    records, `unknown`, name and versions replace the accumulator and
///    the block's collisions are dropped (#764); otherwise a record whose
///    edit beat a deletion gets the fields the deletion took back
///    (`restore_dropped_fields`, #1028). Run `tombstone_veto_set`
///    across the canonical records vs the per-copy plaintexts for the
///    same `record_uuid` and collect any vetoes, except for a record the
///    merge left live: its tombstone has already lost (#763). Extend the
///    running `merged_records` map (keyed by `record_uuid` — `merge_block`
///    already dedupes per block; this outer map dedupes across blocks).
/// 3. Fold the manifest-level vector clocks: `post_merge_clock =
///    merge_vector_clocks(canonical, copy_0, ..., copy_N)`. Unticked: the
///    commit adds the merging device's `+1` last, after any caller fold.
/// 4. Construct the `DraftMerge`.
///
/// # Per-copy block-clock pairing
///
/// The per-copy block clock is looked up by matching each envelope's
/// BLAKE3-256 fingerprint against [`crate::vault::manifest::BlockEntry`]
/// `::fingerprint` on every copy manifest in `bundle.copies` (see
/// `parent_block_clock`). The 1a ingestion layer does NOT guarantee
/// positional alignment between `bundle.copies[i]` and
/// `divergence.copy_envelopes[i]` — the two slices come from
/// independent filesystem scans (`enumerate_manifest_siblings` vs.
/// `enumerate_block_siblings`) and may diverge whenever a manifest
/// sibling didn't rewrite the block, or a block sibling has no
/// matching manifest sibling. Fingerprint matching is the unambiguous
/// pairing: it returns the manifest that authored the envelope.
///
/// # Errors
///
/// - `SyncError::Vault` wraps any AEAD-decrypt / block-decode failure.
///   A bundle that authenticated through 1a is structurally sound; a
///   decrypt failure here is either a programmer error (wrong
///   identity) or an attacker-supplied corrupted ciphertext.
///   `SyncError::Vault(VaultError::BlockFingerprintMismatch)` fires when
///   a listed block's own file is not the one the canonical manifest's
///   entry commits to (crash residue or a rollback; repair, not retry).
/// - `SyncError::InvalidArgument` fires when the plan references a
///   `block_uuid` not present in `bundle.diverging_blocks` (structural
///   bundle/plan disagreement), when a new block's file header names
///   another block or no copy lists it (see `new_block_seed`), or when a
///   copy block envelope's fingerprint matches no copy manifest's
///   `BlockEntry` (orphan sibling — see `parent_block_clock`).
/// - `SyncError::BlockCopyUnavailable` fires when a version the merge must
///   read is unreadable (missing, out of size bounds, or failing
///   authentication): a block that diverges by its manifests is not in the
///   plan because its own file was unreadable at ingest, or a copy's
///   version is covered by no version the fold reads, or a live-vs-trash
///   collision (crypto-design §11.6) needs the trashed file to be decided.
///   Merging without it would lose that content for good (#781, #783).
///
/// # Purity & cost
///
/// One disk read for the owner card; the rest is in-memory. The
/// returned `DraftMerge` clones every merged record (Records aren't
/// zeroize-typed yet; the `DraftMerge` derives `Zeroize` so the
/// cloned records are wiped on drop via the outer struct).
pub fn prepare_merge(
    vault_folder: &Path,
    identity: &UnlockedIdentity,
    bundle: &VaultBundle,
    plan: &DiffPlan,
    merging_device: [u8; 16],
) -> Result<DraftMerge, SyncError> {
    let trash_outcomes = trash_collision::collisions(
        &bundle.canonical.manifest,
        &bundle.copies,
        &bundle.trashed_envelopes,
    );
    completeness::ensure_trash_collisions_are_decided(&trash_outcomes, &bundle.unusable_files)?;
    completeness::ensure_divergent_blocks_are_planned(bundle, &trash_outcomes, plan)?;
    let keys = derive_block_reader_keys(vault_folder, identity)?;

    let mut merged_records: BTreeMap<[u8; 16], Record> = BTreeMap::new();
    let mut vetoes: Vec<RecordTombstoneVeto> = Vec::new();
    let mut per_block_clocks: BTreeMap<[u8; 16], Vec<VectorClockEntry>> = BTreeMap::new();
    let mut per_block_records: BTreeMap<[u8; 16], Vec<RecordId>> = BTreeMap::new();
    let mut per_block_meta: BTreeMap<[u8; 16], MergedBlockMeta> = BTreeMap::new();
    // Metadata-only field-collision accumulator: record_uuid → sorted,
    // deduped set of colliding field names across each block's fold, for
    // folds that merged (an adopting fold reports none).
    // Projected into `DraftMerge.collisions` at the end — carries no
    // secret values (the `merge_block` step keeps `winner`/`loser`).
    let mut collisions: BTreeMap<[u8; 16], BTreeSet<String>> = BTreeMap::new();

    for block_uuid in &plan.diverging_blocks {
        let divergence =
            bundle
                .diverging_blocks
                .get(block_uuid)
                .ok_or_else(|| SyncError::InvalidArgument {
                    detail: format!(
                    "plan references block_uuid {block_uuid:02x?} not in bundle.diverging_blocks"
                ),
                })?;

        // A block the canonical manifest does not list is new to this device
        // (crypto-design §11.7): the version in its own file stands in for
        // the local side, and a copy's entry is carried into the merge.
        let canonical_entry = bundle
            .canonical
            .manifest
            .blocks
            .iter()
            .find(|b| b.block_uuid == *block_uuid);
        let (canonical_block_clock, added_entry) = match canonical_entry {
            // VL-2: the file read at ingest must be the one the canonical
            // manifest commits to, or a stale owner-signed file would be
            // folded under the manifest's newer clock.
            Some(entry) => {
                let got = *blake3_hash(&divergence.canonical_envelope.bytes).as_bytes();
                if got != entry.fingerprint {
                    return Err(SyncError::Vault(
                        crate::vault::VaultError::BlockFingerprintMismatch {
                            block_uuid: *block_uuid,
                            expected: entry.fingerprint,
                            got,
                        },
                    ));
                }
                (entry.vector_clock_summary.clone(), None)
            }
            None => {
                let (clock, entry) = new_block::new_block_seed(
                    block_uuid,
                    &divergence.canonical_envelope.bytes,
                    &bundle.copies,
                )?;
                (clock, Some(entry))
            }
        };
        // Live beat the trash (§11.6): the trashed version is folded too.
        let trashed = trash_collision::trashed_fold_input(
            block_uuid,
            &bundle.canonical.manifest,
            &bundle.copies,
            &bundle.trashed_envelopes,
            &trash_outcomes,
            divergence,
        );
        completeness::ensure_uncovered_copies_are_readable(
            block_uuid,
            &canonical_block_clock,
            trashed.as_ref().map(|(_, clock)| clock.as_slice()),
            &bundle.copies,
            &divergence.copy_envelopes,
            &bundle.unusable_files,
        )?;
        // Pair each copy envelope with its parent manifest's
        // vector_clock_summary via BLAKE3-256 fingerprint match; positional
        // alignment between `copy_envelopes` and `bundle.copies` is NOT
        // guaranteed by 1a. The trashed version is folded with its own
        // signed header clock, not a manifest pairing, even when it is also
        // one of the copy envelopes.
        let mut copy_inputs: Vec<(&[u8], Vec<VectorClockEntry>)> = divergence
            .copy_envelopes
            .iter()
            .filter(|e| trashed.as_ref().is_none_or(|(t, _)| t.bytes != e.bytes))
            .map(|e| {
                Ok((
                    e.bytes.as_slice(),
                    parent_block_clock(&e.bytes, block_uuid, &bundle.copies)?,
                ))
            })
            .collect::<Result<_, SyncError>>()?;
        copy_inputs.extend(trashed.map(|(e, clock)| (e.bytes.as_slice(), clock)));
        let canonical_pt = decrypt_block_envelope(&divergence.canonical_envelope.bytes, &keys)?;

        let mut acc_records: BTreeMap<[u8; 16], Record> = canonical_pt
            .records
            .iter()
            .cloned()
            .map(|r| (r.record_uuid, r))
            .collect();
        // The running max of the copies folded so far, never ticked inside
        // the loop: an N-way fold is one merge event and gets one tick, after
        // the loop (crypto-design §11.2 "N-way merge", #751). Each step's
        // relation is taken against this unticked max, since no copy has
        // observed the tick. `folded_clocks` decides that tick from the SET
        // of copies, so it cannot depend on fold order.
        let mut folded_clocks = vec![canonical_block_clock.clone()];
        let mut acc_clock = canonical_block_clock;
        let mut acc_unknown = canonical_pt.unknown.clone();
        let mut acc_block_name = canonical_pt.block_name.clone();
        let mut acc_block_version = canonical_pt.block_version;
        let mut acc_schema_version = canonical_pt.schema_version;

        // Per-copy plaintexts retained across the iterative fold for the
        // veto pass (canonical records vs every copy's) and for adopting
        // one copy whole after the fold.
        let mut copy_plaintexts: Vec<BlockPlaintext> =
            Vec::with_capacity(divergence.copy_envelopes.len());
        // This block's collisions, kept only if the fold merged (see below).
        let mut block_collisions: BTreeMap<[u8; 16], BTreeSet<String>> = BTreeMap::new();

        for (copy_bytes, copy_block_clock) in copy_inputs {
            let copy_pt = decrypt_block_envelope(copy_bytes, &keys)?;

            let acc_pt = BlockPlaintext {
                block_version: acc_block_version,
                block_uuid: *block_uuid,
                block_name: acc_block_name.clone(),
                schema_version: acc_schema_version,
                records: acc_records.values().cloned().collect(),
                unknown: acc_unknown.clone(),
            };
            let merged = merge_block(
                &acc_pt,
                &acc_clock,
                &copy_pt,
                &copy_block_clock,
                merging_device,
            )
            .map_err(merge_error)?;

            // Capture metadata-only field collisions BEFORE `merged` is
            // moved into `acc_records`. Projects already-computed LWW
            // collision metadata into `block_collisions`; touches no merge
            // logic and copies only field-name strings, never values.
            for rc in &merged.collisions {
                let entry = block_collisions.entry(rc.record_uuid).or_default();
                for fc in &rc.field_collisions {
                    entry.insert(fc.field_name.clone());
                }
            }

            acc_records = merged
                .merged
                .records
                .into_iter()
                .map(|r| (r.record_uuid, r))
                .collect();
            // `merged.vector_clock` is ticked on a concurrent step; the
            // accumulator takes the unticked max instead (see above).
            acc_clock = merge_vector_clocks(&acc_clock, &copy_block_clock);
            acc_unknown = merged.merged.unknown;
            acc_block_name = merged.merged.block_name;
            acc_block_version = merged.merged.block_version;
            acc_schema_version = merged.merged.schema_version;
            folded_clocks.push(copy_block_clock);
            copy_plaintexts.push(copy_pt);
        }

        // A max equal to one folded copy's clock means that copy dominates
        // or equals every other, so the merge adopts it whole (below) and
        // its clock stands untouched; otherwise some step was concurrent
        // and the merge ticks once. Compared by relation, not `Vec`
        // equality, so a zero-counter entry cannot make two equal clocks
        // look different.
        // shortcut: `merge_block` still ticks (and discards) on a concurrent
        // step, so a merging-device counter at u64::MAX can fail closed with
        // ClockOverflow in one fold order and not another; untick merge_block
        // if counters that high ever become reachable.
        //
        // An adopting fold takes that copy's plaintext whole, not the
        // accumulator: an `Equal` step keeps the accumulator, which after a
        // concurrent step holds merged content, and writing that under the
        // copy's own clock would pair one clock with two plaintexts
        // (vault-format §6.5.1, #764). That block's collisions are dropped
        // for the same reason: they came from steps whose result was not
        // kept, and only some fold orders take such steps.
        let adopted = folded_clocks
            .iter()
            .position(|c| clock_relation(c, &acc_clock) == ClockRelation::Equal);
        let adopted_one_copy = adopted.is_some();
        match adopted {
            // `folded_clocks[0]` is the canonical clock; copy `i` is at `i + 1`.
            Some(i) => {
                let pt = match i {
                    0 => &canonical_pt,
                    _ => &copy_plaintexts[i - 1],
                };
                acc_records = pt
                    .records
                    .iter()
                    .cloned()
                    .map(|r| (r.record_uuid, r))
                    .collect();
                acc_unknown = pt.unknown.clone();
                acc_block_name = pt.block_name.clone();
                acc_block_version = pt.block_version;
                acc_schema_version = pt.schema_version;
            }
            None => {
                acc_clock = tick_for_device(acc_clock, merging_device).map_err(merge_error)?;
                let versions = std::iter::once(&canonical_pt).chain(&copy_plaintexts);
                restore_dropped_fields(&mut acc_records, versions.zip(&folded_clocks));
                for (record_uuid, names) in block_collisions {
                    collisions.entry(record_uuid).or_default().extend(names);
                }
            }
        }

        // Per-record veto pass. Walk the CANONICAL (pre-merge) records
        // here, NOT `acc_records` (the post-merge accumulator). The
        // veto's `local_state` is the canonical record — what
        // `commit::apply_decisions` resurrects the merged record with
        // when the user rejects the peer's tombstone.
        //
        // Why pre-merge and not post-merge: when a peer's tombstone is
        // strictly later than the canonical record's `last_mod_ms`,
        // [`merge_block`]'s §11.3 tombstone-wins-by-clock rule writes
        // a tombstoned record into `acc_records`. Iterating
        // `acc_records` here would see `local_rec.tombstone == true`
        // and `continue` past the very case the veto is meant to
        // surface — making the integration veto branch unreachable
        // under well-formed inputs (proved by C.1.1b's veto tests in
        // `core/tests/sync_merge_vetoes.rs`; the pre-fix behavior produced
        // `vetoes.is_empty()` on a per-block-divergent fixture where
        // the design says exactly one veto must fire).
        //
        // The post-merge record only decides whether there is anything to
        // ask. In a fold of three or more copies a newer live edit can have
        // beaten the tombstone already; both answers would then leave the
        // record live, so no veto is raised (#763). A record the adopted copy
        // dropped altogether still raises one: it is not live.
        //
        // Linear scan: O(canonical_records · copies · records_per_copy).
        // Acceptable at v1 scale (a handful of copies × tens of records);
        // a per-copy `BTreeMap<record_uuid, &Record>` index would be the
        // tighter shape if `sync_merge_proptest.rs` shows this in a hot path.
        // A block new to this device has no local records to protect.
        let local_records = match added_entry {
            None => canonical_pt.records.as_slice(),
            Some(_) => &[],
        };
        for canonical_rec in local_records {
            let merged_is_live = acc_records
                .get(&canonical_rec.record_uuid)
                .is_some_and(|r| !r.tombstone);
            if canonical_rec.tombstone || merged_is_live {
                continue;
            }
            let peers: Vec<&Record> = copy_plaintexts
                .iter()
                .flat_map(|cpt| cpt.records.iter())
                .filter(|r| r.record_uuid == canonical_rec.record_uuid)
                .collect();
            if let Some(v) = tombstone_veto_set(canonical_rec, *block_uuid, &peers) {
                vetoes.push(v);
            }
        }

        // Snapshot the per-block fold output so `commit_with_decisions`
        // can re-encrypt this block without re-running the merge.
        // `acc_records` is keyed by `record_uuid` and BTreeMap iteration
        // yields the sorted ascending order required for canonical
        // re-encrypt; collecting the keys preserves that order.
        per_block_clocks.insert(*block_uuid, acc_clock.clone());
        per_block_records.insert(*block_uuid, acc_records.keys().copied().collect());
        per_block_meta.insert(
            *block_uuid,
            MergedBlockMeta {
                block_name: acc_block_name,
                unknown: acc_unknown,
                block_version: acc_block_version,
                schema_version: acc_schema_version,
                adopted_copy_clock: adopted_one_copy,
                added_entry,
            },
        );

        merged_records.extend(acc_records);
    }

    let mut post_merge_clock = bundle.canonical.manifest.vector_clock.clone();
    for copy in &bundle.copies {
        post_merge_clock = merge_vector_clocks(&post_merge_clock, &copy.manifest.vector_clock);
    }

    // #401: reconcile trash lists across canonical + every conflict copy,
    // the exact analog of the post_merge_clock fold above, without the
    // entries a live block beat (§11.6, #783). Carried on the draft;
    // commit_with_decisions drops every block it still holds from `blocks`.
    let merged_trash = trash_collision::resolved_trash(
        &bundle.canonical.manifest,
        &bundle.copies,
        &trash_outcomes,
    );

    let collisions: Vec<RecordCollisionSummary> = collisions
        .into_iter()
        .map(|(record_id, names)| RecordCollisionSummary {
            record_id,
            field_names: names.into_iter().collect(),
        })
        .collect();

    Ok(DraftMerge {
        vault_uuid: bundle.canonical.manifest.vault_uuid,
        plan: plan.clone(),
        manifest_hash: compute_manifest_hash(&bundle.canonical.raw_envelope_bytes),
        merged_records: merged_records.into_values().collect(),
        vetoes,
        collisions,
        post_merge_clock,
        merging_device,
        per_block_clocks,
        per_block_records,
        per_block_meta,
        merged_trash,
    })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) mod parent_block_clock_tests;
