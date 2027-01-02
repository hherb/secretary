//! Vault I/O for the settings record: `read_settings` (find-block → read →
//! parse) and `write_settings` (find, restore or create block → serialize →
//! replace the one record → save). Composed from the bridge's own `read_block`
//! / `restore_block` and the edit primitives' building blocks. Warnings are
//! returned to the (Rust) caller — desktop surfaces them; the FFI wrappers drop
//! them (mobile does not consume them).

use secretary_core::crypto::secret::SecretString;

use super::parse::{parse_settings_fields, serialize_settings, SettingsWarning};
use super::schema::{
    deterministic_uuid_16, settings_block_uuid, Settings, SETTINGS_BLOCK_NAME, SETTINGS_RECORD_TYPE,
};
use crate::edit::{empty_block_plaintext, rebuild_record, save_plaintext, RecordContent};
use crate::error::detail;
use crate::error::FfiVaultError;
use crate::identity::UnlockedIdentity;
use crate::record::orchestration::decrypt_block_plaintext;
use crate::restore::restore_block;
use crate::save::{FieldInput, FieldInputValue};
use crate::vault::OpenVaultManifest;
use crate::{read_block, BlockReadOutput, Record};

/// Look up the settings block UUID by name. Uses the on-disk `block_uuid`
/// (authoritative — a pre-spec vault that minted a random UUID keeps working).
fn find_settings_block_uuid(manifest: &OpenVaultManifest) -> Option<[u8; 16]> {
    manifest
        .block_summaries()
        .into_iter()
        .find(|bs| bs.block_name == SETTINGS_BLOCK_NAME)
        .map(|bs| bs.block_uuid)
}

/// The uuid to save under when no live block has the settings name. No block
/// can be inserted under a trashed uuid (#771), so a trashed settings block is
/// restored first. One that was purged, or whose trash file or recipient card
/// is gone or damaged, cannot be, so its successor uuid is used: the write
/// replaces every setting, so none is needed from the old block. Any other
/// record in that block stays there (#1037). A trashed block with a pre-spec
/// random uuid is not recognised, so a new one is created.
fn claim_settings_block_uuid(
    identity: &UnlockedIdentity,
    manifest: &OpenVaultManifest,
    device_uuid: [u8; 16],
    now_ms: u64,
) -> Result<[u8; 16], FfiVaultError> {
    // A wiped handle reads as an empty trash; `write_settings` then reports it.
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

/// The settings record among a block's live records: the one under the fixed
/// record uuid. The block can hold others, such as a login an older client
/// moved there (#1012). Without it, a block's only record is taken, so one of
/// an unknown schema version is still reported as such.
fn find_settings_record(block: &BlockReadOutput) -> Option<Record> {
    let record_uuid = deterministic_uuid_16(SETTINGS_RECORD_TYPE);
    let count = block.record_count();
    (0..count)
        .filter_map(|i| block.record_at(i))
        .find(|r| r.record_uuid() == record_uuid)
        .or_else(|| block.record_at(0).filter(|_| count == 1))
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
/// Propagates `read_block`'s errors: `CorruptVault` on a wiped identity or a
/// settings block that is missing, damaged or fails verification,
/// `FolderInvalid` on I/O. A wiped manifest lists no blocks, so it reads as the
/// defaults.
pub fn read_settings(
    identity: &UnlockedIdentity,
    manifest: &OpenVaultManifest,
) -> Result<(Settings, Vec<SettingsWarning>), FfiVaultError> {
    let Some(block_uuid) = find_settings_block_uuid(manifest) else {
        return Ok((Settings::default(), Vec::new()));
    };

    let block: BlockReadOutput = read_block(identity, manifest, &block_uuid, false)?;

    let Some(record) = find_settings_record(&block) else {
        return Ok((
            Settings::default(),
            vec![SettingsWarning::Corrupt {
                detail: detail::counted(
                    "no settings record in the settings block; record count",
                    block.record_count(),
                ),
            }],
        ));
    };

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
/// restored (#771). Later writes replace only the settings record in that block
/// and keep every other record as it is (#1012). Serializes **all four**
/// fields, so a partial update never drops a field.
///
/// A restore is its own manifest write: if the save after it fails, the old
/// settings are live again, and the next write replaces them.
///
/// Bounds are the CALLER's responsibility (uniffi/pyo3 wrappers and desktop
/// call `validate_save_settings` first); an out-of-range value here clamps on
/// next load and is not a security surface.
///
/// # Errors
/// `CorruptVault` on a wiped handle or an existing settings block that cannot
/// be read and verified, `FolderInvalid` on I/O, `SaveCryptoFailure` on
/// crypto/encoding, `VaultChangedOnDisk` on a stale session, and the last three
/// from [`restore_block`] too when the settings block is in the trash.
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

    let fields: Vec<FieldInput> = serialize_settings(settings)
        .into_iter()
        .map(|(name, value_text)| FieldInput {
            name,
            value: FieldInputValue::Text(SecretString::from(value_text)),
        })
        .collect();

    let content = RecordContent {
        record_type: SETTINGS_RECORD_TYPE.to_string(),
        tags: Vec::new(),
        fields,
    };

    // Replace the settings record only. `save_block` would re-clock every
    // record it is sent, and a newer clock on someone's login could beat
    // another device's deletion of it.
    let mut block = match decrypt_block_plaintext(identity, manifest, &block_uuid) {
        Ok(existing) => existing,
        Err(FfiVaultError::BlockNotFound { .. }) => {
            empty_block_plaintext(block_uuid, String::new())
        }
        Err(e) => return Err(e),
    };
    block.block_name = SETTINGS_BLOCK_NAME.to_string();
    let record_uuid = deterministic_uuid_16(SETTINGS_RECORD_TYPE);
    let prior = block.records.iter().find(|r| r.record_uuid == record_uuid);
    let record = rebuild_record(prior, record_uuid, content, device_uuid, now_ms);
    block.records.retain(|r| r.record_uuid != record_uuid);
    block.records.push(record);

    save_plaintext(identity, manifest, block, device_uuid, now_ms)
}
