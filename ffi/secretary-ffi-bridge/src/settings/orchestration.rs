//! Vault I/O for the settings record: `read_settings` (find-block → read →
//! parse) and `write_settings` (find, restore or create block → serialize →
//! save). Composed from the bridge's own `read_block` / `restore_block` /
//! `save_block`; no direct core access. Warnings are returned to the (Rust) caller — desktop surfaces them;
//! the FFI wrappers drop them (mobile does not consume them).

use secretary_core::crypto::secret::SecretString;

use super::parse::{parse_settings_fields, serialize_settings, SettingsWarning};
use super::schema::{deterministic_uuid_16, Settings, SETTINGS_BLOCK_NAME, SETTINGS_RECORD_TYPE};
use crate::error::detail;
use crate::error::FfiVaultError;
use crate::identity::UnlockedIdentity;
use crate::restore::restore_block;
use crate::save::{save_block, BlockInput, FieldInput, FieldInputValue, RecordInput};
use crate::vault::OpenVaultManifest;
use crate::{read_block, BlockReadOutput};

/// Look up the settings block UUID by name. Uses the on-disk `block_uuid`
/// (authoritative — a pre-spec vault that minted a random UUID keeps working).
fn find_settings_block_uuid(manifest: &OpenVaultManifest) -> Option<[u8; 16]> {
    manifest
        .block_summaries()
        .into_iter()
        .find(|bs| bs.block_name == SETTINGS_BLOCK_NAME)
        .map(|bs| bs.block_uuid)
}

/// The settings block's uuid after `skipped` earlier ones could not be reused.
/// Deterministic, so two devices that both write after a purge land on one
/// block. Format-frozen, like [`SETTINGS_BLOCK_NAME`].
fn settings_block_uuid(skipped: u32) -> [u8; 16] {
    match skipped {
        0 => deterministic_uuid_16(SETTINGS_BLOCK_NAME),
        n => deterministic_uuid_16(&format!("{SETTINGS_BLOCK_NAME}/{n}")),
    }
}

/// The uuid to save under when no live block has the settings name. No block
/// can be inserted under a trashed uuid (#771), so a trashed settings block is
/// restored first. One that was purged, or whose trash file or recipient card
/// is gone or damaged, cannot be, so its successor uuid is used: the write
/// replaces every setting, so nothing in the old block is needed. The clients
/// hide only the first uuid, so they list a successor (#1019). A trashed block
/// with a pre-spec random uuid is not recognised, so a new one is created.
fn claim_settings_block_uuid(
    identity: &UnlockedIdentity,
    manifest: &OpenVaultManifest,
    device_uuid: [u8; 16],
    now_ms: u64,
) -> Result<[u8; 16], FfiVaultError> {
    // A wiped handle reads as an empty trash; `save_block` then reports it.
    let trash = manifest.manifest_body().map_or(Vec::new(), |m| m.trash);
    let mut skipped = 0;
    loop {
        let uuid = settings_block_uuid(skipped);
        if !trash.iter().any(|t| t.block_uuid == uuid) {
            return Ok(uuid);
        }
        match restore_block(identity, manifest, uuid, device_uuid, now_ms) {
            Ok(()) => return Ok(uuid),
            Err(
                FfiVaultError::BlockPurged { .. }
                | FfiVaultError::BlockNotInTrash { .. }
                | FfiVaultError::CorruptVault { .. }
                | FfiVaultError::MissingRecipientCard { .. },
            ) => skipped += 1,
            Err(e) => return Err(e),
        }
    }
}

/// Read the settings record from an unlocked vault. Returns
/// `(Settings::default(), [])` when no settings block exists (the happy path
/// for a vault whose owner never opened Settings). Lenient on record shape: a
/// non-text or payload-missing field is a warning, not a hard error. Likewise,
/// an unparseable record (unknown version, non-integer/non-bool field text)
/// falls back to `(Settings::default(), [SettingsWarning::Corrupt { .. }])`
/// rather than erroring — a broken settings record must never block vault
/// access.
///
/// # Errors
/// Propagates `read_block`'s errors: `CorruptVault` on a wiped handle,
/// `FolderInvalid` / `SaveCryptoFailure` on read failure.
pub fn read_settings(
    identity: &UnlockedIdentity,
    manifest: &OpenVaultManifest,
) -> Result<(Settings, Vec<SettingsWarning>), FfiVaultError> {
    let Some(block_uuid) = find_settings_block_uuid(manifest) else {
        return Ok((Settings::default(), Vec::new()));
    };

    let block: BlockReadOutput = read_block(identity, manifest, &block_uuid, false)?;

    if block.record_count() != 1 {
        return Ok((
            Settings::default(),
            vec![SettingsWarning::Corrupt {
                detail: detail::counted(
                    "settings block record count (expected 1)",
                    block.record_count(),
                ),
            }],
        ));
    }
    let record = block
        .record_at(0)
        .expect("record_count==1 ⇒ record_at(0) is Some");

    let mut field_pairs: Vec<(String, String)> = Vec::new();
    let mut shape_warnings: Vec<SettingsWarning> = Vec::new();
    for i in 0..record.field_count() {
        let field = record.field_at(i).expect("i < field_count ⇒ Some");
        if !field.is_text() {
            shape_warnings.push(SettingsWarning::Corrupt {
                detail: detail::counted("settings field is not text-typed; field index", i),
            });
            continue;
        }
        let Some(text) = field.expose_text() else {
            shape_warnings.push(SettingsWarning::Corrupt {
                detail: detail::literal("settings field text payload missing"),
            });
            continue;
        };
        field_pairs.push((field.name(), text));
    }

    // Empty record_type maps to v1 (records written before #141); any other
    // value flows to parse, which surfaces UnknownVersion for a future v2.
    let stored = record.record_type();
    let effective = if stored.is_empty() {
        SETTINGS_RECORD_TYPE.to_string()
    } else {
        stored
    };

    match parse_settings_fields(&effective, &field_pairs) {
        Ok((settings, mut parse_warnings)) => {
            let mut warnings = shape_warnings;
            warnings.append(&mut parse_warnings);
            Ok((settings, warnings))
        }
        // A malformed record must not block vault access: fall back to
        // defaults + a corruption warning (mirrors desktop's lenient load).
        Err(e) => Ok((
            Settings::default(),
            vec![SettingsWarning::Corrupt {
                detail: detail::gated_with_context("settings record unparseable", &e),
            }],
        )),
    }
}

/// Persist the settings record. Creates the settings block on first write
/// (lazy creation) under a deterministic uuid, restoring it from the trash if
/// it is there and moving to a successor uuid if it was purged or cannot be
/// restored (#771), and replaces it in-place on subsequent writes (same
/// `block_uuid`). Serializes **all four** fields, so a partial update never
/// drops a field.
///
/// A restore is its own manifest write: if the save after it fails, the old
/// settings are live again, and the next write replaces them.
///
/// Bounds are the CALLER's responsibility (uniffi/pyo3 wrappers and desktop
/// call `validate_save_settings` first); an out-of-range value here clamps on
/// next load and is not a security surface.
///
/// # Errors
/// Propagates `save_block`'s errors (`CorruptVault` on a wiped handle or an
/// existing settings block that cannot be read and verified, `FolderInvalid`
/// on I/O, `SaveCryptoFailure` on crypto/encoding, `VaultChangedOnDisk` on a
/// stale session), and the last three from [`restore_block`] too when the
/// settings block is in the trash.
pub fn write_settings(
    identity: &UnlockedIdentity,
    manifest: &OpenVaultManifest,
    settings: &Settings,
    device_uuid: [u8; 16],
    now_ms: u64,
) -> Result<(), FfiVaultError> {
    let block_uuid = match find_settings_block_uuid(manifest) {
        Some(uuid) => uuid,
        None => claim_settings_block_uuid(identity, manifest, device_uuid, now_ms)?,
    };
    let record_uuid = deterministic_uuid_16(SETTINGS_RECORD_TYPE);

    let fields: Vec<FieldInput> = serialize_settings(settings)
        .into_iter()
        .map(|(name, value_text)| FieldInput {
            name,
            value: FieldInputValue::Text(SecretString::from(value_text)),
        })
        .collect();

    let input = BlockInput {
        block_uuid,
        block_name: SETTINGS_BLOCK_NAME.to_string(),
        records: vec![RecordInput {
            record_uuid,
            record_type: SETTINGS_RECORD_TYPE.to_string(),
            tags: Vec::new(),
            fields,
        }],
    };

    save_block(identity, manifest, input, device_uuid, now_ms)
}
