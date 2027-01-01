package org.secretary.sync.ui

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Warning
import androidx.compose.ui.graphics.vector.ImageVector
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import org.secretary.sync.SyncBadgeState
import org.secretary.sync.VaultSyncError

// ---------------------------------------------------------------------------
// Named time-bucket constants — no magic numbers in logic below.
// ---------------------------------------------------------------------------

private const val MINUTE_MS = 60_000L
private const val HOUR_MS = 60 * MINUTE_MS
private const val DAY_MS = 24 * HOUR_MS

/** Under this threshold the elapsed time reads as "just now". */
private const val JUST_NOW_CUTOFF_MS = MINUTE_MS

/** How often the badge re-reads the clock: the minute-granularity label is at most 30 s stale. */
private const val SYNC_BADGE_TICK_MS = 30_000L

// ---------------------------------------------------------------------------
// Clock ticker
// ---------------------------------------------------------------------------

/**
 * Emits [clock] immediately, then again every [periodMs]. [SyncScreen] collects it so the
 * relative "synced N ago" label advances while the screen sits idle (#246); without it the
 * label froze at whatever `nowMs` the last unrelated recomposition happened to sample.
 */
fun nowMsTicks(
    periodMs: Long = SYNC_BADGE_TICK_MS,
    clock: () -> ULong = { System.currentTimeMillis().toULong() },
): Flow<ULong> = flow {
    while (true) {
        emit(clock())
        delay(periodMs)
    }
}

// ---------------------------------------------------------------------------
// Label helpers
// ---------------------------------------------------------------------------

/**
 * Returns a human-readable relative-time string for a sync that completed at [sinceMs]
 * epoch millis, evaluated at [nowMs] epoch millis.
 *
 * This function is **pure** — it never reads the real clock. The caller supplies `nowMs`
 * (in the app, the latest [nowMsTicks] value), which makes the output trivially testable
 * on the JVM host without an emulator.
 *
 * A [sinceMs] ahead of [nowMs] (clock skew) clamps to "just now".
 */
fun relativeSyncedLabel(sinceMs: ULong, nowMs: ULong): String {
    if (nowMs < sinceMs) return "just now" // clock skew: sinceMs is in the future
    val deltaMs: Long = (nowMs - sinceMs).toLong()
    return when {
        deltaMs < JUST_NOW_CUTOFF_MS -> "just now"
        deltaMs < HOUR_MS -> "${deltaMs / MINUTE_MS}m ago"
        deltaMs < DAY_MS -> "${deltaMs / HOUR_MS}h ago"
        else -> "${deltaMs / DAY_MS}d ago"
    }
}

/**
 * Returns the display label for a [SyncBadgeState], evaluated at [nowMs] epoch millis.
 *
 * This function is **pure** — it never reads the real clock; the caller supplies [nowMs].
 */
fun badgeLabel(state: SyncBadgeState, nowMs: ULong): String = when (state) {
    SyncBadgeState.NeverSynced -> "Never synced"
    is SyncBadgeState.Synced -> "Synced ${relativeSyncedLabel(state.sinceMs, nowMs)}"
    SyncBadgeState.ChangesDetected -> "Changes detected"
    SyncBadgeState.ReviewNeeded -> "Review needed"
    SyncBadgeState.Syncing -> "Syncing…"
}

// ---------------------------------------------------------------------------
// Icon helper
// ---------------------------------------------------------------------------

/**
 * Returns the [ImageVector] icon for a [SyncBadgeState].
 *
 * All icons are sourced from `material-icons-core` (the default bundled set) to avoid
 * pulling in the ~10 MB `material-icons-extended` artifact for a handful of icons.
 *
 * **Note on the [SyncBadgeState.Syncing] arm:** its icon is never displayed in practice —
 * the badge composable renders an indeterminate spinner for the syncing state instead.
 * It is mapped to [Icons.Default.Refresh] as a reasonable placeholder so that this `when`
 * remains exhaustive and any future refactor that drops the spinner falls back gracefully.
 */
fun badgeIcon(state: SyncBadgeState): ImageVector = when (state) {
    SyncBadgeState.NeverSynced -> Icons.Default.Info
    is SyncBadgeState.Synced -> Icons.Default.CheckCircle
    SyncBadgeState.ChangesDetected -> Icons.Default.Refresh // intentionally the same icon as Syncing below; do not deduplicate
    SyncBadgeState.ReviewNeeded -> Icons.Default.Warning
    SyncBadgeState.Syncing -> Icons.Default.Refresh
}

// ---------------------------------------------------------------------------
// Error label helper
// ---------------------------------------------------------------------------

/** Nothing rebuilds a damaged sync record by itself; the password open offers the reset (#753). */
private const val SYNC_RECORD_RESET_HINT =
    "To reset it, lock the vault, then unlock it with your master password."

/**
 * Returns a pure, user-facing error message for a [VaultSyncError].
 *
 * This function is **pure** and exhaustive over every [VaultSyncError] arm — the `when`
 * has no `else` branch so that adding a new arm is a compile error, not a silent gap.
 * It is used by both the sync screen's error line and the conflict sheet so the wording is consistent.
 *
 * **Intentional conflation:** [VaultSyncError.WrongPasswordOrCorrupt] uses a single message
 * per the threat model's anti-oracle rule (§13). Do NOT split the label.
 */
fun syncErrorLabel(error: VaultSyncError): String = when (error) {
    is VaultSyncError.WrongPasswordOrCorrupt -> "Wrong password, or the vault is corrupt."
    is VaultSyncError.EvidenceStale -> "The vault changed while resolving — please try again."
    is VaultSyncError.BlockCopyUnavailable ->
        "Some vault files are still syncing. Try again once they have arrived."
    is VaultSyncError.DecisionsIncomplete -> "Choose an option for every record."
    is VaultSyncError.InProgress -> "A sync is already running."
    is VaultSyncError.StateVaultMismatch ->
        "This device's sync record belongs to a different vault. $SYNC_RECORD_RESET_HINT"
    is VaultSyncError.StateCorrupt -> "This device's sync record couldn't be read. $SYNC_RECORD_RESET_HINT"
    is VaultSyncError.NoPendingConflict -> "Nothing to resolve."
    is VaultSyncError.InvalidArgument -> "Invalid sync request."
    is VaultSyncError.Failed -> "Sync failed."
    is VaultSyncError.ReauthFailed -> "Couldn't authorize the sync: ${error.detail}."
}
