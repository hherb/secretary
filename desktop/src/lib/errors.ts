// Discriminator strings match the Rust side's
// `#[serde(tag = "code", rename_all = "snake_case")]` wire format.
// Adding a Rust variant without extending the union here breaks
// `userMessageFor`'s exhaustive switch at tsc compile time;
// `userMessageFor` also has a runtime default arm in case a future
// build's wire format precedes the matching TS source update.

// Single source of truth for known AppError discriminator strings. Exported
// so runtime guards (e.g. `ipc.ts::isAppError`) can validate against the
// same set the type union uses. Adding/removing an entry here forces the
// `AppError` union below to be edited in lockstep — both feed
// `userMessageFor`'s exhaustive switch.
export const APP_ERROR_CODES = [
  'vault_path_not_found',
  'vault_path_not_a_vault',
  'path_not_approved',
  'vault_path_locked',
  'wrong_password',
  'kdf_too_weak',
  'vault_corrupt',
  'already_unlocked',
  'not_unlocked',
  'settings_corrupt',
  'settings_unknown_version',
  'settings_out_of_range',
  'io',
  'block_not_found',
  'record_not_found',
  'field_not_found',
  'invalid_field_value',
  'record_save_failed',
  'vault_folder_not_empty',
  'vault_create_failed',
  'block_restore_conflict',
  'trash_entry_not_found',
  'block_purged',
  'not_author',
  'recipient_already_present',
  'missing_recipient_card',
  'contact_already_exists',
  'contact_not_found',
  'cannot_delete_owner_contact',
  'recipient_not_present',
  'cannot_revoke_owner',
  'sync_in_progress',
  'sync_evidence_stale',
  'sync_block_copy_unavailable',
  'sync_state_vault_mismatch',
  'sync_state_corrupt',
  'sync_failed',
  'sync_decisions_incomplete',
  'vault_changed_on_disk',
  'invalid_argument',
  'vault_needs_repair',
  'repair_rejected',
  'rollback_detected',
  'repair_finishing',
  'internal'
] as const;
export type AppErrorCode = (typeof APP_ERROR_CODES)[number];

export const APP_WARNING_CODES = [
  'settings_corrupt',
  'settings_clamped',
  'settings_unknown_version'
] as const;
export type AppWarningCode = (typeof APP_WARNING_CODES)[number];

export type AppError =
  | { code: 'vault_path_not_found'; path: string }
  | { code: 'vault_path_not_a_vault'; path: string }
  | { code: 'path_not_approved'; path: string }
  | { code: 'vault_path_locked'; path: string }
  | { code: 'wrong_password' }
  | { code: 'kdf_too_weak'; current_memory_kib: number; min_memory_kib: number }
  | { code: 'vault_corrupt' }
  | { code: 'already_unlocked' }
  | { code: 'not_unlocked' }
  | { code: 'settings_corrupt' }
  | { code: 'settings_unknown_version' }
  | { code: 'settings_out_of_range'; min: number; max: number }
  | { code: 'io' }
  | { code: 'block_not_found'; block_uuid_hex: string }
  | { code: 'record_not_found'; record_uuid_hex: string }
  | { code: 'field_not_found'; field_name: string }
  | { code: 'invalid_field_value'; field_name: string }
  | { code: 'record_save_failed' }
  | { code: 'invalid_argument' }
  | { code: 'vault_folder_not_empty'; path: string }
  | { code: 'vault_create_failed' }
  | { code: 'block_restore_conflict'; block_uuid_hex: string }
  | { code: 'trash_entry_not_found'; block_uuid_hex: string }
  | { code: 'block_purged'; block_uuid_hex: string }
  | { code: 'not_author' }
  | { code: 'recipient_already_present' }
  | { code: 'missing_recipient_card' }
  | { code: 'contact_already_exists'; contact_uuid_hex: string }
  | { code: 'contact_not_found'; contact_uuid_hex: string }
  | { code: 'cannot_delete_owner_contact' }
  | { code: 'recipient_not_present' }
  | { code: 'cannot_revoke_owner' }
  | { code: 'sync_in_progress' }
  | { code: 'sync_evidence_stale' }
  | { code: 'sync_block_copy_unavailable' }
  | { code: 'sync_state_vault_mismatch' }
  | { code: 'sync_state_corrupt' }
  | { code: 'sync_failed' }
  | { code: 'sync_decisions_incomplete' }
  | { code: 'vault_changed_on_disk' }
  | { code: 'vault_needs_repair'; block_uuid_hex: string }
  | { code: 'repair_rejected'; block_uuid_hex: string; detail: string }
  | { code: 'rollback_detected' }
  | { code: 'repair_finishing' }
  | { code: 'internal' };

export type AppWarning =
  | { code: 'settings_corrupt' }
  | { code: 'settings_clamped'; original_ms: number; clamped_ms: number }
  | { code: 'settings_unknown_version' };

export interface UserMessage {
  title: string;
  detail?: string;
  actionHint?: string;
}

const MS_PER_SECOND = 1_000;

/** Title for a damaged sync record (#753). Shared verbatim with iOS and Android. */
const DAMAGED_RECORD_TITLE = 'The sync record on this device is damaged';

/**
 * The copy for the "Reset and open" confirmation that answers a refused
 * password unlock, or `null` when the reset would not help with this error.
 * The reset replaces this device's record of the newest vault version it has
 * seen, so it is offered when that record is newer than the vault (#746) or
 * cannot be used (#753). Shared verbatim with iOS and Android.
 */
export function resetPromptFor(err: AppError): UserMessage | null {
  switch (err.code) {
    case 'rollback_detected':
      return userMessageFor(err);
    case 'sync_state_corrupt':
    case 'sync_state_vault_mismatch':
      return {
        title: DAMAGED_RECORD_TITLE,
        actionHint:
          'This device keeps a record of the newest version of this vault it has seen. That record cannot be used, so the app cannot tell whether your storage provider is serving an old copy. Only continue if you are sure this copy is current.'
      };
    default:
      return null;
  }
}

/**
 * {@link userMessageFor} for a refused unlock. The one difference is
 * `sync_failed`, which on this screen only "Reset and open" raises: the sync
 * record could not be read or written, so the sync-pass copy would mislead.
 */
export function unlockMessageFor(err: AppError): UserMessage {
  if (err.code !== 'sync_failed') return userMessageFor(err);
  return {
    title: "Couldn't save this device's sync record",
    actionHint:
      'The vault was not opened. Check that this computer has free storage and that you can write to the "secretary/sync" folder in your user data folder, then try again.'
  };
}

export function userMessageFor(err: AppError): UserMessage {
  switch (err.code) {
    case 'vault_path_not_found':
      return {
        title: 'Folder not found',
        detail: err.path,
        actionHint: 'Check the path or choose a different folder.'
      };
    case 'vault_path_not_a_vault':
      return {
        title: 'Not a vault',
        detail: `${err.path} doesn't contain a vault manifest.`,
        actionHint: 'Did you mean to create a new vault here?'
      };
    case 'path_not_approved':
      return {
        title: 'Path not chosen from a dialog',
        detail: err.path,
        actionHint: 'Use the Choose… button to pick the folder or file again.'
      };
    case 'vault_path_locked':
      return {
        title: 'Vault in use',
        detail: 'Another Secretary instance or sync daemon is holding the lock.',
        actionHint: 'Close the other application and try again.'
      };
    case 'wrong_password':
      return {
        title: 'Wrong password',
        actionHint: 'Check Caps Lock and keyboard layout.'
      };
    case 'kdf_too_weak':
      return {
        title: 'Vault is too weakly protected',
        detail: `Uses ${err.current_memory_kib} KiB of KDF memory; minimum is ${err.min_memory_kib} KiB.`,
        actionHint: 'This vault may have been created with an old version. Contact support.'
      };
    case 'vault_corrupt':
      return {
        title: 'Vault appears corrupted',
        actionHint: 'Restore from a recent backup.'
      };
    case 'already_unlocked':
      return { title: 'Vault already unlocked' };
    case 'not_unlocked':
      return { title: 'Vault is locked' };
    case 'settings_corrupt':
      return {
        title: 'Settings malformed',
        detail: 'Using default values.',
        actionHint: 'Change a setting to overwrite the corrupt record.'
      };
    case 'settings_unknown_version':
      return {
        title: 'Settings format newer than this app',
        detail: 'This settings record is from a newer Secretary build. Using defaults.'
      };
    case 'settings_out_of_range':
      return {
        title: 'Value out of range',
        detail: `Auto-lock timeout must be between ${err.min / MS_PER_SECOND}s and ${err.max / MS_PER_SECOND}s.`
      };
    case 'io':
      return {
        title: 'Filesystem error',
        actionHint: 'Check disk space and permissions, then try again.'
      };
    case 'block_not_found':
      return { title: 'Block not found', actionHint: 'It may have been removed — go back and refresh.' };
    case 'record_not_found':
      return { title: 'Record not found', actionHint: 'Go back and reopen the block.' };
    case 'field_not_found':
      return { title: 'Field not found', actionHint: 'Go back and reopen the record.' };
    case 'invalid_field_value':
      return {
        title: 'Invalid field value',
        detail: `The value for "${err.field_name}" isn't valid.`,
        actionHint: 'Check the field (bytes fields must be valid base64) and try again.'
      };
    case 'record_save_failed':
      return {
        title: "Couldn't save the record",
        actionHint: 'Please try again.'
      };
    case 'invalid_argument':
      return {
        title: 'Invalid request',
        actionHint: 'Check the value and try again.'
      };
    case 'vault_folder_not_empty':
      return {
        title: "Folder isn't empty",
        detail: `${err.path} already contains files.`,
        actionHint: 'Choose an empty folder or create a new subfolder.'
      };
    case 'vault_create_failed':
      return {
        title: "Couldn't create the vault",
        actionHint: 'Please try again.'
      };
    case 'block_restore_conflict':
      return {
        title: 'Already restored',
        actionHint: 'A block with this id is already live — it may have been restored elsewhere.'
      };
    case 'trash_entry_not_found':
      return {
        title: 'Not in trash',
        actionHint: 'That trashed block is no longer available.'
      };
    case 'block_purged':
      return {
        title: 'Permanently deleted',
        actionHint: "That block was permanently deleted and can't be restored."
      };
    case 'not_author':
      return { title: "You can't share this block", actionHint: 'Only the block author can share it.' };
    case 'recipient_already_present':
      return { title: 'Already shared', actionHint: 'This block is already shared with that contact.' };
    case 'missing_recipient_card':
      return { title: 'Recipient card missing', actionHint: 'A recipient on this block has no contact card. Re-import it.' };
    case 'contact_already_exists':
      return { title: 'Contact already imported', actionHint: 'That contact is already in your vault.' };
    case 'contact_not_found':
      return { title: 'Contact not found', actionHint: 'That contact is no longer in your vault. Refresh the list.' };
    case 'cannot_delete_owner_contact':
      return {
        title: "That's your own card",
        actionHint: 'You can export your card, but it stays in your vault.'
      };
    case 'recipient_not_present':
      return {
        title: 'No longer a recipient',
        actionHint:
          'That contact already does not receive this block — refresh the list and try again.'
      };
    case 'cannot_revoke_owner':
      return {
        title: "You can't remove yourself",
        actionHint: 'You are the owner of this block.'
      };
    case 'sync_in_progress':
      return {
        title: 'Another sync is in progress',
        actionHint:
          'Wait for it to finish, then try again. If a secretary-sync daemon is running for this vault on this computer, it holds the vault for as long as it runs: stop it first.'
      };
    case 'sync_evidence_stale':
      return {
        title: 'The vault changed during sync',
        actionHint: 'The vault was modified by another process during sync. Try again.'
      };
    case 'sync_block_copy_unavailable':
      return {
        title: 'Some vault files are still syncing',
        actionHint: 'Another device changed this vault and its files have not all arrived yet. Try again once your cloud client has finished syncing.'
      };
    case 'sync_state_vault_mismatch':
    case 'sync_state_corrupt':
      // #753: nothing rebuilds the record by itself. An unlock refused with
      // either code shows `resetPromptFor`'s copy instead.
      return {
        title: DAMAGED_RECORD_TITLE,
        actionHint:
          'To reset it, lock the vault if it is open, then unlock it with your master password.'
      };
    case 'sync_failed':
      return {
        title: "Sync didn't complete",
        actionHint: 'Something went wrong during sync. Try again.'
      };
    case 'sync_decisions_incomplete':
      return {
        title: "Couldn't apply your choices",
        actionHint: 'Some conflicts weren’t resolved — please try syncing again.'
      };
    case 'vault_changed_on_disk':
      return {
        title: 'The vault changed on another device',
        actionHint: 'This vault changed on another device since you opened it. Sync, then try again.'
      };
    case 'vault_needs_repair':
      // Handled as an affordance ("Repair now?") in Unlock.svelte, not a hard
      // error — this arm only covers a caller that renders the generic
      // userMessageFor() path without branching on the code first.
      return {
        title: 'This vault has an interrupted write',
        detail: `Block ${err.block_uuid_hex} was not fully written.`,
        actionHint: 'Repair now to finish the interrupted write.'
      };
    case 'repair_rejected':
      return {
        title: 'Repair was refused',
        detail: err.detail,
        actionHint: 'This needs manual review — there is no automatic fix.'
      };
    case 'rollback_detected':
      // #746: Unlock.svelte renders this copy twice: with "Reset and open" and
      // Cancel while the confirmation is up, then alone after Cancel. Shared
      // verbatim with iOS and Android.
      return {
        title: 'This vault looks older than expected',
        actionHint:
          'This device last saw a newer version of this vault. That can happen after restoring a backup, but it can also mean your storage provider is serving an old copy. Only continue if you restored this vault from a backup or are sure this copy is current.'
      };
    case 'repair_finishing':
      // #989: a repair cancelled by a lock is still finishing; the vault is locked.
      return { title: 'Busy finishing a repair', actionHint: 'Try again in a moment.' };
    case 'internal':
      return {
        title: 'Internal error',
        actionHint: 'This is a bug. Please report it.'
      };
    default:
      return unknownErrorFallback(err);
  }
}

// Runtime fallback for `code` values not in the union — defends against a
// future-Rust variant whose TS counterpart hasn't shipped yet. The compile-
// time exhaustiveness check on the switch above is the primary gate; this
// arm ensures the runtime cost of a miss is a logged "Unknown error" toast,
// not a blank one (toast renderer would deref `.title` of `undefined`).
function unknownErrorFallback(err: AppError): UserMessage {
  console.error('userMessageFor: unknown AppError code', err);
  return {
    title: 'Unknown error',
    detail: `code="${(err as { code: string }).code}"`,
    actionHint: 'This may indicate an outdated app — try updating.'
  };
}

export function userMessageForWarning(w: AppWarning): UserMessage {
  switch (w.code) {
    case 'settings_corrupt':
      return {
        title: 'Settings record malformed',
        detail: 'Using default values until you change a setting.'
      };
    case 'settings_clamped':
      return {
        title: 'Settings value clamped',
        detail: `Auto-lock changed from ${w.original_ms / MS_PER_SECOND}s to ${w.clamped_ms / MS_PER_SECOND}s (within allowed bounds).`
      };
    case 'settings_unknown_version':
      return {
        title: 'Settings format newer than this app',
        detail: 'Schema is from a newer Secretary build — using defaults.'
      };
    default:
      console.error('userMessageForWarning: unknown AppWarning code', w);
      return {
        title: 'Unknown warning',
        detail: `code="${(w as { code: string }).code}"`
      };
  }
}
