//! Vector-clock CRDT primitives — pure functions, no I/O, no scheduling.
//!
//! This module ships the building blocks for `docs/crypto-design.md` §11's
//! merge algorithm:
//!
//! - [`ClockRelation`] — the four-valued relation between two vector
//!   clocks (`Equal`, `IncomingDominates`, `IncomingDominated`,
//!   `Concurrent`).
//! - [`clock_relation`] — compute the relation from two clocks. Used by
//!   the manifest §10 rollback check (an `IncomingDominated` relation is
//!   the rollback signal) and by the per-block merge primitive
//!   ([`merge_block`]) to decide whether to dispatch a per-record merge
//!   or a no-op pick.
//! - [`merge_vector_clocks`] — component-wise max of two clocks, sorted
//!   ascending by `device_uuid` per §6.1's wire-format invariant. Pure;
//!   does **not** add `+1` for any merging device. The tick is the
//!   caller's: [`merge_block`] and the sync commit apply it through
//!   `tick_for_device`, the vault writers through the orchestrator layer.
//!
//! The record-level ([`merge_record`]) and block-level ([`merge_block`])
//! merge functions compose on top of these primitives.
//!
//! ## Design intent
//!
//! Per the design anchor at
//! `/Users/hherb/.claude/plans/we-are-starting-with-logical-newt.md`
//! (Definition-of-Done item #3), the merge is required to be
//! commutative, associative, and idempotent over random sequences of
//! edits. These vector-clock primitives are the foundational layer:
//!
//! - `merge_vector_clocks` is itself commutative (`max` is symmetric),
//!   associative, and idempotent.
//! - `clock_relation` is *anti-symmetric*: swapping arguments swaps
//!   `IncomingDominates` ↔ `IncomingDominated` and leaves `Equal` /
//!   `Concurrent` fixed.
//!
//! ## Scope boundary
//!
//! These primitives **do not** orchestrate — they don't watch files,
//! schedule merges, talk to a cloud provider, or detect divergence on
//! their own. That layer is Sub-project C in the ROADMAP. See
//! `secretary_next_session.md` Phase A.6 for the line drawn here.
//!
//! ## Layout
//!
//! - `clock.rs`: [`ClockRelation`], [`clock_relation`], [`merge_vector_clocks`]
//!   and the merging device's `tick_for_device`.
//! - `record.rs`: [`merge_record`] with [`FieldCollision`] / [`MergedRecord`];
//!   its child `record/rules.rs` holds the per-attribute rules (field LWW and
//!   the §11.3 staleness filter, `record_type`, `tags`).
//! - `live_write.rs`: the clock rules a live write owes the merge, and
//!   [`resurrect`].
//! - `unknown.rs`: `merge_unknown_map`, shared by the record and block merges.
//! - `block.rs`: [`merge_block`] with [`RecordCollision`] / [`MergedBlock`].
//! - `error.rs`: [`ConflictError`] and its lift into `VaultError`.

mod block;
mod clock;
mod error;
mod live_write;
mod record;
mod unknown;

#[cfg(test)]
mod test_support;

pub use block::{merge_block, MergedBlock, RecordCollision};
pub(crate) use clock::tick_for_device;
pub use clock::{clock_relation, merge_vector_clocks, ClockRelation};
pub(crate) use error::conflict_to_vault_error;
pub use error::ConflictError;
pub use live_write::{alive_under, death_clock_of, live_write_clock, resurrect};
pub(crate) use record::clamp_death_clock;
pub use record::{merge_record, FieldCollision, MergedRecord};
pub(crate) use unknown::merge_unknown_map;
