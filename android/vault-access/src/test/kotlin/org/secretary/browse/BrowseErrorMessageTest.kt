package org.secretary.browse

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Test

class BrowseErrorMessageTest {
    @Test
    fun reauthFailed_usesAuthorizeCopyWithDetail() {
        assertEquals(
            "Couldn't authorize the change: no match",
            browseErrorMessage(VaultBrowseError.ReauthFailed("no match")),
        )
    }

    @Test
    fun vaultChangedOnDisk_usesTheSharedSyncCopy() {
        assertEquals(VAULT_CHANGED_ON_DISK_MESSAGE, browseErrorMessage(VaultBrowseError.VaultChangedOnDisk))
    }

    @Test
    fun invalidArgument_saysTheChangeWasRefused_notThatAReadFailed() {
        // #1017: a blank block name is a refused write; nothing failed to be read.
        assertEquals(
            INVALID_ARGUMENT_MESSAGE,
            browseErrorMessage(VaultBrowseError.InvalidArgument("block name is empty")),
        )
        assertFalse(INVALID_ARGUMENT_MESSAGE.contains("read the vault", ignoreCase = true))
    }

    @Test
    fun invalidArgument_neverRendersItsDetail() {
        // The detail can interpolate a decrypted field name (RecordEditModel), so this banner omits it.
        val msg = browseErrorMessage(VaultBrowseError.InvalidArgument("duplicate field name: hunter2"))
        assertFalse(msg.contains("hunter2"))
    }

    @Test
    fun anyOtherError_usesTheNeutralCopyWithItsTypeName() {
        assertEquals(
            "Vault operation failed: CorruptVault",
            browseErrorMessage(VaultBrowseError.CorruptVault("boom")),
        )
    }

    @Test
    fun aFailedWrite_isNotCalledAFailedRead_andKeepsItsPayloadOffScreen() {
        // #1017: these reach the banner from a write (save, delete, rename, move), never from a read.
        val failedWrites = listOf(
            VaultBrowseError.SaveCryptoFailure("payload-x"),
            VaultBrowseError.RecordNotFound("payload-x"),
            VaultBrowseError.BlockNotFound("payload-x"),
            VaultBrowseError.Failed("payload-x"),
        )
        for (error in failedWrites) {
            val msg = browseErrorMessage(error)
            assertFalse(msg.contains("read", ignoreCase = true), msg)
            assertFalse(msg.contains("payload-x"), msg)
        }
    }
}
