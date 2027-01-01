package org.secretary.app

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.secretary.browse.UnlockCredential
import org.secretary.browse.VaultBrowseError
import org.secretary.browse.VaultLocation
import java.io.File

class UnlockMessagesTest {

    private fun cloudTarget(displayName: String): CloudVaultTarget =
        CloudVaultTarget(
            location = VaultLocation(displayName = displayName, treeUri = "content://tree/x"),
            workingDir = File("working"),
            isCreate = false,
        )

    @Test
    fun titleForDemoTargetIsTheDemoVaultTitle() {
        assertEquals("Secretary — demo vault", unlockScreenTitle(null))
    }

    @Test
    fun titleForCloudTargetUsesItsDisplayName() {
        assertEquals("Secretary — Family Drive", unlockScreenTitle(cloudTarget("Family Drive")))
    }

    @Test
    fun wrongPasswordMapsToTheWrongPasswordMessage() {
        assertEquals(
            "Wrong password, or the vault is damaged.",
            unlockFailureMessage(VaultBrowseError.WrongPasswordOrCorrupt),
        )
    }

    @Test
    fun wrongRecoveryMapsToTheWrongRecoveryMessage() {
        assertEquals(
            "Wrong recovery phrase, or the vault is damaged.",
            unlockFailureMessage(VaultBrowseError.WrongRecoveryOrCorrupt),
        )
    }

    @Test
    fun invalidRecoveryPhraseInterpolatesItsDetail() {
        assertEquals(
            "Invalid recovery phrase: word 3 is not in the wordlist",
            unlockFailureMessage(VaultBrowseError.InvalidRecoveryPhrase("word 3 is not in the wordlist")),
        )
    }

    // #755: a "Reset and open" refused by a held sync lock or a failed state write must not read
    // as the generic retry; each retry costs a full Argon2id open. Copy shared verbatim with iOS.
    @Test
    fun syncRefusalsHaveTheirOwnCopyOnBothOpenPaths() {
        val inProgress = "This vault is busy syncing on this device. Wait for the sync to finish, then try again."
        val failed = "Couldn't save this device's sync record for this vault, so it wasn't opened. " +
            "Check that the device has free storage, then try again."
        assertEquals(inProgress, unlockFailureMessage(VaultBrowseError.SyncInProgress))
        assertEquals(failed, unlockFailureMessage(VaultBrowseError.SyncFailed("x")))
        // The cloud path's toast has its own fallback, so it asks for the sync copy alone.
        assertEquals(inProgress, syncRefusalMessage(VaultBrowseError.SyncInProgress))
        assertEquals(failed, syncRefusalMessage(VaultBrowseError.SyncFailed("x")))
        assertNull(syncRefusalMessage(VaultBrowseError.WrongPasswordOrCorrupt))
    }

    @Test
    fun unknownThrowableMapsToTheGenericMessage() {
        assertEquals(
            "Couldn't open the vault. Please try again.",
            unlockFailureMessage(RuntimeException("boom")),
        )
    }

    @Test
    fun otherVaultBrowseErrorArmMapsToTheGenericMessage() {
        assertEquals(
            "Couldn't open the vault. Please try again.",
            unlockFailureMessage(VaultBrowseError.FolderInvalid("nope")),
        )
    }

    // --- #746 rollback refusal ---

    /** Each refusal the reset answers, with the copy it must show. */
    private val resettable = listOf(
        VaultBrowseError.RollbackDetected to ResetPrompt.OlderVault,
        VaultBrowseError.SyncStateUnusable("x") to ResetPrompt.DamagedRecord,
    )

    @Test
    fun aRefusedPasswordOpenOffersTheResetAndNoToast() {
        for ((error, prompt) in resettable) {
            val rollback = rollbackRefusal(error, UnlockCredential.Password(byteArrayOf(1)))
            assertEquals(RollbackRefusal.OfferReset(prompt), rollback)
            assertNull(failedOpenToast(rollback, "fallback"), "the dialog answers it, not a toast")
        }
    }

    @Test
    fun aRefusedBiometricOrRecoveryOpenAsksForThePasswordAndNeverOffersTheReset() {
        for ((error, prompt) in resettable) {
            for (credential in listOf(
                UnlockCredential.DeviceSecret(ByteArray(16), ByteArray(32)),
                UnlockCredential.Recovery(byteArrayOf(1)),
            )) {
                val rollback = rollbackRefusal(error, credential)
                assertEquals(RollbackRefusal.UnlockWithPassword(prompt), rollback)
                assertEquals(prompt.usePasswordMessage, failedOpenToast(rollback, "fallback"))
            }
        }
    }

    @Test
    fun aFailedResetIsSurfacedAsAnOrdinaryOpenFailure() {
        // The reset itself never raises RollbackDetected, so its failure gets no second dialog.
        val reset = UnlockCredential.RollbackReset(byteArrayOf(1))
        val rollback = rollbackRefusal(VaultBrowseError.WrongPasswordOrCorrupt, reset)
        assertNull(rollback)
        assertEquals(
            "Wrong password, or the vault is damaged.",
            failedOpenToast(rollback, unlockFailureMessage(VaultBrowseError.WrongPasswordOrCorrupt)),
        )
    }

    @Test
    fun aResetCredentialIsIssuedOnlyWhileTheResetIsOffered() {
        // #937: the Android twin of iOS's `state == .rollbackResetPrompt` guard.
        for (prompt in ResetPrompt.entries) {
            val issued = rollbackResetCredential(RollbackRefusal.OfferReset(prompt), byteArrayOf(5, 6))
            assertArrayEquals(byteArrayOf(5, 6), issued?.secret, "$prompt")
        }

        for (state in listOf(null) + ResetPrompt.entries.map { RollbackRefusal.UnlockWithPassword(it) }) {
            val password = byteArrayOf(7, 8)
            assertNull(rollbackResetCredential(state, password), "no reset without a refused password open")
            assertArrayEquals(byteArrayOf(0, 0), password, "a refused confirm zeroizes the password")
        }
    }

    @Test
    fun eachSyncRecordRefusalHasItsOwnUnlockFailureMessage() {
        assertEquals(
            "This vault looks older than this device expected. Unlock with your master password to continue.",
            unlockFailureMessage(VaultBrowseError.RollbackDetected),
        )
        assertEquals(
            "The sync record on this device is damaged. Unlock with your master password to reset it.",
            unlockFailureMessage(VaultBrowseError.SyncStateUnusable("x")),
        )
    }

    @Test
    fun theResetDialogCopyMatchesDesktopAndIos() {
        assertEquals("This vault looks older than expected", ResetPrompt.OlderVault.title)
        assertEquals(
            "This device last saw a newer version of this vault. That can happen after restoring a backup, but " +
                "it can also mean your storage provider is serving an old copy. Only continue if you restored " +
                "this vault from a backup or are sure this copy is current.",
            ResetPrompt.OlderVault.body,
        )
        assertEquals("The sync record on this device is damaged", ResetPrompt.DamagedRecord.title)
        assertEquals(
            "This device keeps a record of the newest version of this vault it has seen. That record cannot be " +
                "used, so the app cannot tell whether your storage provider is serving an old copy. Only " +
                "continue if you are sure this copy is current.",
            ResetPrompt.DamagedRecord.body,
        )
        assertEquals("Reset and open", RESET_DIALOG_CONFIRM)
        assertEquals("Cancel", RESET_DIALOG_CANCEL)
    }
}
