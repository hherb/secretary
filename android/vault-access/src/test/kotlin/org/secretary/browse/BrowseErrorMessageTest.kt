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
        assertFalse(INVALID_ARGUMENT_MESSAGE.contains("read", ignoreCase = true))
    }

    @Test
    fun invalidArgument_neverRendersItsDetail() {
        // The detail can interpolate a decrypted field name (RecordEditModel), so it stays off screen.
        val msg = browseErrorMessage(VaultBrowseError.InvalidArgument("duplicate field name: hunter2"))
        assertFalse(msg.contains("hunter2"))
    }

    @Test
    fun anyOtherError_keepsTheReadCopyWithItsTypeName() {
        assertEquals(
            "Couldn't read the vault: CorruptVault",
            browseErrorMessage(VaultBrowseError.CorruptVault("boom")),
        )
    }
}
