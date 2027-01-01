package org.secretary.app

import org.secretary.browse.UnlockCredential
import org.secretary.browse.VaultBrowseError

// Pure derivations for the Unlock screen's chrome — kept free of Compose/Android types so they are
// host-testable in `:app/src/test`. [UnlockScreen] and [AppRoot] consume these; nothing here has side
// effects.

/** Title prefix shared by every unlock target. */
private const val TITLE_PREFIX = "Secretary — "

/** Suffix for the demo (golden) vault — the [CloudVaultTarget]-less path. */
private const val DEMO_VAULT_SUFFIX = "demo vault"

private const val MSG_WRONG_PASSWORD = "Wrong password, or the vault is damaged."
private const val MSG_WRONG_RECOVERY = "Wrong recovery phrase, or the vault is damaged."
private const val MSG_INVALID_PHRASE_PREFIX = "Invalid recovery phrase: "
private const val MSG_GENERIC = "Couldn't open the vault. Please try again."

/**
 * Why an open was refused over this device's sync record, with the reset dialog's copy and the
 * message for an open that cannot offer the reset. [title] and [body] are shared verbatim with
 * desktop and iOS.
 */
enum class ResetPrompt(val title: String, val body: String, val usePasswordMessage: String) {
    /** The record is newer than the vault on disk (#746). */
    OlderVault(
        title = "This vault looks older than expected",
        body = "This device last saw a newer version of this vault. That can happen after restoring a backup, " +
            "but it can also mean your storage provider is serving an old copy. Only continue if you " +
            "restored this vault from a backup or are sure this copy is current.",
        usePasswordMessage =
            "This vault looks older than this device expected. Unlock with your master password to continue.",
    ),

    /** The record itself cannot be used (#753). */
    DamagedRecord(
        title = "The sync record on this device is damaged",
        body = "This device keeps a record of the newest version of this vault it has seen. That record " +
            "cannot be used, so the app cannot tell whether your storage provider is serving an old copy. " +
            "Only continue if you are sure this copy is current.",
        usePasswordMessage =
            "The sync record on this device is damaged. Unlock with your master password to reset it.",
    ),
}

const val RESET_DIALOG_CONFIRM = "Reset and open"
const val RESET_DIALOG_CANCEL = "Cancel"

/** The [ResetPrompt] for an open refused with [error], or null when the reset would not help. */
private fun resetPromptFor(error: Throwable): ResetPrompt? = when (error) {
    is VaultBrowseError.RollbackDetected -> ResetPrompt.OlderVault
    is VaultBrowseError.SyncStateUnusable -> ResetPrompt.DamagedRecord
    else -> null
}

/**
 * The Unlock screen title for [cloudTarget]: the demo-vault title when null (the golden-vault path),
 * otherwise the cloud folder's display name. Lets the user tell which vault they are unlocking (#332).
 */
fun unlockScreenTitle(cloudTarget: CloudVaultTarget?): String =
    TITLE_PREFIX + (cloudTarget?.location?.displayName ?: DEMO_VAULT_SUFFIX)

/**
 * A user-facing message for a failed demo/password open. Maps the typed [VaultBrowseError] arms the
 * open port can raise (wrong password/recovery — conflated with corruption per the threat model §13;
 * malformed recovery phrase — safe to surface verbatim) and folds everything else (IO/SAF/unknown)
 * to a generic message. Total over [Throwable] (#332).
 */
fun unlockFailureMessage(error: Throwable): String = when (error) {
    is VaultBrowseError.WrongPasswordOrCorrupt -> MSG_WRONG_PASSWORD
    is VaultBrowseError.WrongRecoveryOrCorrupt -> MSG_WRONG_RECOVERY
    is VaultBrowseError.InvalidRecoveryPhrase -> MSG_INVALID_PHRASE_PREFIX + error.detail
    else -> resetPromptFor(error)?.usePasswordMessage ?: syncRefusalMessage(error) ?: MSG_GENERIC
}

// Shared verbatim with iOS (#755).
private const val MSG_SYNC_IN_PROGRESS =
    "This vault is busy syncing on this device. Wait for the sync to finish, then try again."
private const val MSG_SYNC_FAILED =
    "Couldn't save this device's sync record for this vault, so it wasn't opened. " +
        "Check that the device has free storage, then try again."

/**
 * The copy for an open refused by this device's sync state (a held per-vault lock, or a state file
 * that could not be written; #755), or null for any other error. Split out because the cloud path
 * keeps its own fallback text: a retry there costs a full Argon2id open and ends the same way.
 */
internal fun syncRefusalMessage(error: Throwable): String? = when (error) {
    is VaultBrowseError.SyncInProgress -> MSG_SYNC_IN_PROGRESS
    is VaultBrowseError.SyncFailed -> MSG_SYNC_FAILED
    else -> null
}

/** How the Unlock screen answers an open refused over this device's sync record (#746, #753). */
internal sealed interface RollbackRefusal {
    val prompt: ResetPrompt

    /** A master-password open: show the reset dialog, which reuses the entered password. The only
     *  state [rollbackResetCredential] issues a reset from. */
    data class OfferReset(override val prompt: ResetPrompt) : RollbackRefusal

    /** A recovery or biometric open: the reset takes the master password, so ask for it. Never
     *  offer the reset from a biometric unlock. */
    data class UnlockWithPassword(override val prompt: ResetPrompt) : RollbackRefusal
}

/** The [RollbackRefusal] for a failed open of [credential], or null when the reset would not help. */
internal fun rollbackRefusal(error: Throwable, credential: UnlockCredential): RollbackRefusal? =
    resetPromptFor(error)?.let {
        if (credential is UnlockCredential.Password) {
            RollbackRefusal.OfferReset(it)
        } else {
            RollbackRefusal.UnlockWithPassword(it)
        }
    }

/**
 * The reset credential for the dialog's confirm, or null when the current route state [rollback] is
 * not offering the reset (#937; iOS's `confirmRollbackReset` guards on the prompt the same way). On
 * null, [password] is zeroized here, since no open will take ownership of it.
 */
internal fun rollbackResetCredential(rollback: RollbackRefusal?, password: ByteArray): UnlockCredential.RollbackReset? =
    if (rollback is RollbackRefusal.OfferReset) {
        UnlockCredential.RollbackReset(password)
    } else {
        password.fill(0)
        null
    }

/**
 * The toast for a failed open, or null when the reset dialog answers it instead. [fallback] is the
 * path's usual failure text, used when the open was not refused over the sync record.
 */
internal fun failedOpenToast(rollback: RollbackRefusal?, fallback: String): String? = when (rollback) {
    is RollbackRefusal.OfferReset -> null
    is RollbackRefusal.UnlockWithPassword -> rollback.prompt.usePasswordMessage
    null -> fallback
}
