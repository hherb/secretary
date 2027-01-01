package org.secretary.browse

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import uniffi.secretary.BlockSummary
import uniffi.secretary.VaultException

class BrowseMappingTest {
    @Test
    fun `maps open-relevant arms to their domain counterparts`() {
        assertEquals(VaultBrowseError.WrongPasswordOrCorrupt, mapVaultBrowseError(VaultException.WrongPasswordOrCorrupt()))
        assertEquals(VaultBrowseError.VaultMismatch, mapVaultBrowseError(VaultException.VaultMismatch()))
        assertEquals(VaultBrowseError.CorruptVault("c"), mapVaultBrowseError(VaultException.CorruptVault("c")))
        assertEquals(VaultBrowseError.FolderInvalid("f"), mapVaultBrowseError(VaultException.FolderInvalid("f")))
        assertEquals(VaultBrowseError.BlockNotFound("ab"), mapVaultBrowseError(VaultException.BlockNotFound("ab")))
        assertEquals(VaultBrowseError.InvalidArgument("a"), mapVaultBrowseError(VaultException.InvalidArgument("a")))
    }

    @Test
    fun `maps the write-relevant arms to their domain counterparts`() {
        assertEquals(VaultBrowseError.RecordNotFound("deadbeef"),
            mapVaultBrowseError(VaultException.RecordNotFound("deadbeef")))
        assertEquals(VaultBrowseError.SaveCryptoFailure("io"),
            mapVaultBrowseError(VaultException.SaveCryptoFailure("io")))
    }

    @Test
    fun `maps the recovery-relevant arms to their domain counterparts`() {
        assertEquals(
            VaultBrowseError.WrongRecoveryOrCorrupt,
            mapVaultBrowseError(VaultException.WrongMnemonicOrCorrupt()),
        )
        assertEquals(
            VaultBrowseError.InvalidRecoveryPhrase("bad word"),
            mapVaultBrowseError(VaultException.InvalidMnemonic("bad word")),
        )
    }

    @Test
    fun `folds a still-unmapped arm into Failed carrying the variant name`() {
        val mapped = mapVaultBrowseError(VaultException.RecipientNotPresent())
        assertTrue(mapped is VaultBrowseError.Failed)
        assertTrue((mapped as VaultBrowseError.Failed).detail.contains("RecipientNotPresent"))
    }

    @Test
    fun `#472 regression - the else-fold never launders an unmapped arm's raw content`() {
        // CardDecodeFailure is a real VaultException arm this mapper never names (it is
        // contact-import-relevant, not open/browse-relevant) — proof the else-fold is gated for
        // ANY unmapped arm, not just the no-payload RecipientNotPresent fixture the test above
        // happens to use. Mutation-proved (on SyncFailed, its fixture until #755 mapped that arm;
        // SyncStateCorrupt took its place until #753 mapped that one too): reverting
        // BrowseMapping.kt's else-fold to `e.toString()` makes this fail because the generated
        // `toString()` embeds the raw detail via its `message` override, while
        // `diagnosticDetail` default-denies the unconformed uniffi type.
        val sentinel = "s3cr3t-sentinel-472"
        val mapped = mapVaultBrowseError(VaultException.CardDecodeFailure(sentinel))
        assertTrue(mapped is VaultBrowseError.Failed)
        val detail = (mapped as VaultBrowseError.Failed).detail
        assertFalse(detail.contains(sentinel), detail)
        assertTrue(detail.contains("<undisclosed "), detail)
    }

    @Test
    fun `#755 - a sync lock or state-write refusal stays typed, with a gated payload`() {
        assertEquals(VaultBrowseError.SyncInProgress, mapVaultBrowseError(VaultException.SyncInProgress()))
        val sentinel = "s3cr3t-sentinel-755"
        val mapped = mapVaultBrowseError(VaultException.SyncFailed(sentinel))
        assertTrue(mapped is VaultBrowseError.SyncFailed, "got $mapped")
        val detail = (mapped as VaultBrowseError.SyncFailed).detail
        assertFalse(detail.contains(sentinel), detail)
        assertTrue(detail.contains("<undisclosed "), detail)
    }

    @Test
    fun `maps the #374 repair-signal arms back to CorruptVault, not the generic Failed fold`() {
        // The open path promotes crash residue out of CorruptVault into these
        // two dedicated arms; with no repair UI on Android they must map back
        // to CorruptVault (pre-#374 classification), NOT slide into `Failed`.
        val needsRepair =
            mapVaultBrowseError(VaultException.VaultNeedsRepair("11223344-5566-7788-99aa-bbccddeeff00"))
        assertTrue(needsRepair is VaultBrowseError.CorruptVault)
        assertTrue((needsRepair as VaultBrowseError.CorruptVault).detail.contains("11223344"))

        val rejected =
            mapVaultBrowseError(VaultException.RepairRejected("11223344-5566-7788-99aa-bbccddeeff00", "clock Concurrent"))
        assertTrue(rejected is VaultBrowseError.CorruptVault)
        assertTrue((rejected as VaultBrowseError.CorruptVault).detail.contains("clock Concurrent"))
    }

    @Test
    fun `block summary maps every metadata field`() {
        val uuid = ByteArray(16) { it.toByte() }
        val view = mapBlockSummary(
            BlockSummary(
                blockUuid = uuid, blockName = "Logins", createdAtMs = 5u, lastModifiedMs = 6u,
                recipientUuids = emptyList(), isAppSettingsBlock = true,
            ),
        )
        assertEquals("000102030405060708090a0b0c0d0e0f", view.uuidHex)
        assertEquals("Logins", view.name)
        assertEquals(5uL, view.createdAtMs)
        assertEquals(6uL, view.lastModifiedMs)
        assertTrue(view.isAppSettingsBlock)
    }

    @Test
    fun `maps VaultChangedOnDisk to its domain counterpart`() {
        assertEquals(
            VaultBrowseError.VaultChangedOnDisk,
            mapVaultBrowseError(VaultException.VaultChangedOnDisk()),
        )
        assertEquals(
            "This vault changed on another device since you opened it. Sync, then try again.",
            mapVaultBrowseError(VaultException.VaultChangedOnDisk()).message,
        )
    }

    @Test
    fun `maps both unusable sync-state arms to SyncStateUnusable, so the reset can be offered (#753)`() {
        assertEquals(
            VaultBrowseError.SyncStateUnusable("x"),
            mapVaultBrowseError(VaultException.SyncStateCorrupt("x")),
        )
        assertEquals(
            VaultBrowseError.SyncStateUnusable("for another vault"),
            mapVaultBrowseError(VaultException.SyncStateVaultMismatch()),
        )
    }

    @Test
    fun `maps RollbackDetected to its domain counterpart, not the CorruptVault or Failed fold`() {
        assertEquals(
            VaultBrowseError.RollbackDetected,
            mapVaultBrowseError(VaultException.RollbackDetected()),
        )
    }

    @Test
    fun `maps the device-secret-relevant arms to their domain counterparts`() {
        assertEquals(
            VaultBrowseError.WrongDeviceSecretOrCorrupt,
            mapVaultBrowseError(VaultException.WrongDeviceSecretOrCorrupt()),
        )
        assertEquals(
            VaultBrowseError.DeviceSlotNotFound,
            mapVaultBrowseError(VaultException.DeviceSlotNotFound()),
        )
        assertEquals(
            VaultBrowseError.DeviceUuidMismatch("relabelled"),
            mapVaultBrowseError(VaultException.DeviceUuidMismatch("relabelled")),
        )
    }
}
