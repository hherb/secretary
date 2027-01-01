//! Keeping a record whole when its edit beat a deletion (#1028).

use std::collections::BTreeMap;

use crate::sync::draft::RecordId;
use crate::vault::block::{BlockPlaintext, VectorClockEntry};
use crate::vault::conflict::{clock_relation, live_write_clock, merge_record, ClockRelation};
use crate::vault::record::Record;

/// Put back the fields the staleness filter (crypto-design §11.3) dropped
/// from a record whose live edit beat a deletion.
///
/// An edit keeps the clock of every field it does not change, so when it beats
/// a deletion made in between, the filter keeps the changed fields only: a
/// login loses its user name because its password was changed. The filter is
/// what makes the pairwise merge associative, so it stays as it is, and this
/// is a write on top of the merge, as a restore is (`resurrect`, #769).
///
/// `versions` are the folded copies of one block with their clocks. A field
/// comes back only from a copy that no other copy supersedes and that holds
/// the record live, modified after the merged death clock; a copy that lost to
/// the deletion gives nothing back. Two such copies are merged field by field
/// as if the record had never been deleted.
///
/// Accepted limit (#1030): a field only a copy older than the deletion holds is
/// lost with no message when a third copy's edit wins. Giving it back could
/// undo a removal made after a restore, which the merge cannot tell apart.
///
/// A field comes back clocked one past the death clock, keeping its author.
/// That is the lowest clock the filter keeps, so every edit of the field made
/// after the deletion still wins over it, and it depends on the copies alone,
/// so every device that merges them writes the same record.
pub(super) fn restore_dropped_fields<'a>(
    merged: &mut BTreeMap<RecordId, Record>,
    versions: impl Iterator<Item = (&'a BlockPlaintext, &'a Vec<VectorClockEntry>)>,
) {
    let versions: Vec<_> = versions.collect();
    let superseded = |clock: &[VectorClockEntry]| {
        versions
            .iter()
            .any(|(_, other)| clock_relation(clock, other) == ClockRelation::IncomingDominates)
    };
    let current: Vec<&BlockPlaintext> = versions
        .iter()
        .filter(|(_, clock)| !superseded(clock))
        .map(|(plaintext, _)| *plaintext)
        .collect();

    for record in merged.values_mut() {
        let death_clock = record.tombstoned_at_ms;
        if record.tombstone || death_clock == 0 {
            continue;
        }
        let undeleted = current
            .iter()
            .flat_map(|plaintext| &plaintext.records)
            .filter(|r| r.record_uuid == record.record_uuid)
            .filter(|r| !r.tombstone && r.last_mod_ms > death_clock)
            .map(|r| Record {
                tombstoned_at_ms: 0,
                ..r.clone()
            })
            .reduce(|a, b| merge_record(&a, &b).merged);
        for (name, mut field) in undeleted.into_iter().flat_map(|r| r.fields) {
            field.last_mod = live_write_clock(field.last_mod, death_clock);
            record.fields.entry(name).or_insert(field);
        }
    }
}

#[cfg(test)]
mod tests;
