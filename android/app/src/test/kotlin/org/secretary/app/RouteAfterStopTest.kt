package org.secretary.app

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Test
import org.secretary.browse.NoopReauthGate
import org.secretary.browse.VaultBrowseModel
import org.secretary.browse.VaultLocation
import org.secretary.browse.ui.VaultBrowseViewModel
import org.secretary.sync.ChangeDetectionMonitor
import org.secretary.sync.FolderChangeDetector
import org.secretary.sync.SyncCoordinator
import org.secretary.sync.VaultSyncModel
import org.secretary.sync.ui.VaultSyncViewModel
import java.io.File
import java.lang.reflect.Proxy

/** #843: what backgrounding (ON_STOP) does to each route. */
class RouteAfterStopTest {
    private val cloudTarget = CloudVaultTarget(
        location = VaultLocation("My vault", "content://tree/abc"),
        workingDir = File("/data/working/abc"),
        isCreate = false,
    )

    @Test fun createWizard_keeps_its_route() {
        // The recovery phrase is shown once; the user may leave to fetch pen and paper.
        assertSame(Route.CreateWizard, routeAfterStop(Route.CreateWizard))
    }

    @Test fun cloud_browse_locks_to_unlock_for_the_same_vault() {
        assertEquals(Route.Unlock(cloudTarget), routeAfterStop(browse(cloudTarget)))
    }

    @Test fun demo_browse_locks_to_the_demo_unlock() {
        assertEquals(Route.Unlock(), routeAfterStop(browse(cloudTarget = null)))
    }

    @Test fun selection_goes_to_the_demo_unlock() {
        assertEquals(Route.Unlock(), routeAfterStop(Route.Selection))
    }

    @Test fun unlock_goes_to_the_demo_unlock() {
        val shown = Route.Unlock(cloudTarget, unsyncedCreateWarning = true, rollback = RollbackRefusal.OfferReset(ResetPrompt.OlderVault))
        assertEquals(Route.Unlock(), routeAfterStop(shown))
    }

    /** A Browse route over ports that fail if called: the decision must read the route only. */
    private fun browse(cloudTarget: CloudVaultTarget?) = Route.Browse(
        session = BrowseSession(
            browse = VaultBrowseViewModel(VaultBrowseModel(unused())),
            sync = VaultSyncViewModel(
                VaultSyncModel(SyncCoordinator(unused(), "unused"), unused(), unused(), null, NoopReauthGate),
            ),
            monitor = ChangeDetectionMonitor(FolderChangeDetector(), unused(), unused()) {},
        ),
        folder = File("/data/working/abc"),
        cloudTarget = cloudTarget,
    )

    private inline fun <reified T : Any> unused(): T =
        Proxy.newProxyInstance(T::class.java.classLoader, arrayOf(T::class.java)) { _, method, _ ->
            error("routeAfterStop must not call ${method.name}")
        } as T
}
