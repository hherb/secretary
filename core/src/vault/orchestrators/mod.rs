//! The vault orchestrators: create, open, save, share, revoke, trash and
//! restore.
//!
//! These functions compose `unlock::*`, `manifest::*`, `block::*`,
//! `identity::card::*`, and `vault::io::*` into the user-visible vault
//! operations. They are the only place inside the crate where:
//!   1. Multiple lower-layer steps are sequenced under a single error
//!      type ([`VaultError`](super::VaultError)); and
//!   2. Disk I/O happens in support of the format. Unit-level pure
//!      functions never touch the filesystem; orchestrators do.
//!
//! Discipline: each orchestrator is a free function (no hidden state),
//! takes a `&mut (impl RngCore + CryptoRng)` for any randomness it
//! needs, and returns its result by value. Atomic-write semantics are
//! inherited from [`super::io::write_atomic`].
//!
//! Split out of `vault/mod.rs` per the review on PR #5: keeping the
//! orchestrator surface in its own module lets `vault/mod.rs` stay
//! focused on module wiring and the [`VaultError`](super::VaultError)
//! umbrella.
//!
//! ## Layout (#809)
//!
//! This file holds the on-disk names (filenames, subdirectories, the
//! block-file extension; `TRASH_SUBDIR` is in `trash.rs`),
//! [`format_uuid_hyphenated`], and the re-exports. The orchestrators
//! live one per role:
//!
//! - `create.rs`: [`create_vault`].
//! - `open.rs`: [`Unlocker`], [`OpenVault`], [`open_vault`], the
//!   read-only manifest readers, and [`unlock_vault_identity`], which
//!   repair also uses.
//! - `verify.rs`: block fingerprints, manifest verification, the §10
//!   rollback refusal, and the VL-2 `read_verified_block_file`.
//! - `resign.rs`: [`tick_clock`] and [`resign_and_write_manifest`].
//! - `save.rs`: [`save_block`].
//! - `rekey/`: the re-key engine, with [`share_block`] and
//!   [`revoke_block_recipient`] as its two child modules.
//! - `trash.rs` / `restore.rs`: [`trash_block`] and [`restore_block`].
//! - `contacts.rs`: contact-card scans shared by restore and repair.

#![forbid(unsafe_code)]

mod contacts;
mod create;
mod open;
mod rekey;
mod resign;
mod restore;
mod save;
mod trash;
mod verify;

#[cfg(test)]
mod tests;

pub(crate) use contacts::{resolve_recipient_uuids, scan_verified_contact_cards};
pub use create::create_vault;
pub use open::{open_vault, read_vault_manifest, OpenVault, Unlocker};
pub(crate) use open::{read_vault_manifest_full, unlock_vault_identity};
pub use rekey::{revoke_block_recipient, share_block};
pub(crate) use resign::{resign_and_write_manifest, tick_clock};
pub use restore::restore_block;
pub use save::save_block;
pub use trash::trash_block;
pub(crate) use trash::TRASH_SUBDIR;
pub(crate) use verify::{ensure_not_rollback, read_and_verify_manifest, verify_block_fingerprints};

/// Filename of the cleartext metadata file (§2 / vault-format.md §1).
/// `pub(crate)` so sibling folder ops (`device_slot`) share the single source.
pub(crate) const VAULT_TOML_FILENAME: &str = "vault.toml";

/// Filename of the encrypted dual-wrapped identity bundle file
/// (§3 / vault-format.md §1). `pub(crate)` — see [`VAULT_TOML_FILENAME`].
pub(crate) const IDENTITY_BUNDLE_FILENAME: &str = "identity.bundle.enc";

/// Filename of the encrypted, signed manifest (§4 / vault-format.md §1).
/// `pub(crate)` so the sync-orchestration layer
/// (`crate::sync::{ingest, once, commit::write}`) can address the
/// canonical manifest path without re-declaring the literal in three
/// places. `pub(crate)` keeps it invisible to integration tests and
/// external crates — those continue to use the documented filename
/// literal directly.
pub(crate) const MANIFEST_FILENAME: &str = "manifest.cbor.enc";

/// Subdirectory holding imported / owner contact cards
/// (vault-format.md §1, §5).
const CONTACTS_SUBDIR: &str = "contacts";

/// Subdirectory holding encrypted block files
/// (vault-format.md §1, §6.1). `#[doc(hidden)] pub` (re-exported from
/// `vault/mod.rs`) so:
///
/// - The C.1.1a conflict-copy scanner
///   (`crate::sync::ingest::enumerate_block_siblings`) can address
///   the same path without re-declaring the string.
/// - Integration tests in `tests/*.rs` can address the blocks subdir
///   without duplicating a `const` (`pub(crate)` is invisible to
///   integration tests; `#[doc(hidden)] pub` is the established
///   cross-target test-hook pattern — see [`format_uuid_hyphenated`]
///   and `crate::sync::__test_dispatch`).
#[doc(hidden)]
pub const BLOCKS_SUBDIR: &str = "blocks";

/// Filename extension for block envelopes on disk: every block file
/// is `<uuid-hyphenated>.cbor.enc`. `#[doc(hidden)] pub` re-exported
/// from `vault/mod.rs` for the same reason as [`BLOCKS_SUBDIR`].
#[doc(hidden)]
pub const BLOCK_FILE_EXTENSION: &str = ".cbor.enc";

/// Format a 16-byte UUID as canonical lowercase 8-4-4-4-12 hex
/// (`docs/vault-format.md` §1).
///
/// Pure helper; no allocation other than the returned `String`. The
/// dashed grouping is normative for `<contact-uuid>.card` and
/// `<block-uuid>.cbor.enc` filenames.
///
/// `#[doc(hidden)] pub` (re-exported from `vault/mod.rs`) so:
///
/// - The C.1.1a conflict-copy scanner
///   (`crate::sync::ingest::enumerate_block_siblings`) can derive
///   canonical block filenames from a `block_uuid` without
///   re-implementing.
/// - Integration tests in `tests/sync_helpers/` can reuse the
///   same formatter without copying the body (`#[cfg(test)]` items on
///   the lib are invisible to `tests/*.rs`; `#[doc(hidden)] pub` is
///   the established cross-target test-hook pattern — see
///   `__test_dispatch` in `crate::sync::once`).
///
/// Keeps the on-disk filename format pinned to a single source of
/// truth across production code, sync layer, and test helpers.
#[doc(hidden)]
pub fn format_uuid_hyphenated(uuid: &[u8; 16]) -> String {
    let mut s = String::with_capacity(36);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, b) in uuid.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}
