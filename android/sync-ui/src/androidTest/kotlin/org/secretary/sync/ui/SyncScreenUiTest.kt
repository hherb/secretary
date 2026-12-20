package org.secretary.sync.ui

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.secretary.sync.FakeSyncMonitorHook
import org.secretary.sync.FakeWallClock
import org.secretary.sync.ScriptedSyncPort
import org.secretary.sync.SyncCollision
import org.secretary.sync.SyncCoordinator
import org.secretary.sync.SyncOutcome
import org.secretary.sync.SyncVeto
import org.secretary.sync.VaultSyncModel
import org.secretary.browse.NoopReauthGate

@RunWith(AndroidJUnit4::class)
class SyncScreenUiTest {
    @get:Rule val composeRule = createComposeRule()

    private fun model(): VaultSyncModel {
        val veto = SyncVeto(
            recordUuidHex = "aabb",
            recordType = "login",
            tags = listOf("work"),
            fieldNames = listOf("password"),
            localLastModMs = 1uL,
            peerTombstonedAtMs = 2uL,
            peerDeviceHex = "deadbeefcafef00d",
        )
        val conflict = SyncOutcome.ConflictsPending(
            vetoes = listOf(veto),
            collisions = listOf(SyncCollision(recordUuidHex = "ccdd", fieldNames = listOf("url"))),
            manifestHash = byteArrayOf(1, 2, 3),
        )
        // First interactive pass surfaces a conflict; the resolve commit comes back clean.
        val port = ScriptedSyncPort(syncOutcome = conflict, commitOutcome = SyncOutcome.MergedClean)
        val coordinator = SyncCoordinator(port, stateDir = "s")
        return VaultSyncModel(coordinator, FakeWallClock(), FakeSyncMonitorHook(), vaultUuid = null, gate = NoopReauthGate)
    }

    /**
     * End-to-end flow: badge tap → conflict sheet appears → Apply resolves clean → conflict sheet
     * closes. Exercises the badge→conflict→resolve→sheet-closed path through a real
     * [VaultSyncViewModel] backed by scripted fakes (no password: session sync, #733).
     *
     * [ModalBottomSheet] has show/hide animations; extra [androidx.compose.ui.test.ComposeContentTestRule.waitForIdle]
     * calls are inserted at each animation boundary so the test does not race the transition.
     */
    @Test
    fun badgeTap_conflict_resolve_endToEnd() {
        composeRule.setContent { SyncScreen(viewModel = VaultSyncViewModel(model())) }

        // Badge starts at "Never synced"; a tap runs the pass. The conflict sheet is a
        // ModalBottomSheet so wait for idle twice — once for the coroutine, once for the animation.
        composeRule.onNodeWithTag(SYNC_BADGE_TAG).performClick()
        composeRule.waitForIdle()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag(CONFLICT_APPLY_TAG).assertExists()   // conflict sheet appeared

        // Conflict sheet appears; Apply resolves clean → sheet closes.
        composeRule.onNodeWithTag(CONFLICT_APPLY_TAG).performClick()
        composeRule.waitForIdle()
        composeRule.waitForIdle()

        // Conflict sheet is gone — assertCountEquals(0) is the BOM-1.8.1-compatible equivalent
        // of assertDoesNotExist(), which does not exist in this Compose version.
        composeRule.onAllNodesWithTag(CONFLICT_APPLY_TAG).assertCountEquals(0)
    }
}
