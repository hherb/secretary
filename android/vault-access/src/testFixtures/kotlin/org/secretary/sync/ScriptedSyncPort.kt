package org.secretary.sync

/**
 * Minimal [VaultSyncPort] for consumer-module tests (`:sync-ui` host + instrumented): returns
 * the same [syncOutcome] from every [sync] and [commitOutcome] from every [commitDecisions], an
 * empty [status], and counts the calls. Use `FakeVaultSyncPort` (this module's src/test) when
 * a test needs per-call scripting (FIFO queues), seeded failures or recorded arguments.
 */
class ScriptedSyncPort(
    private val syncOutcome: SyncOutcome,
    private val commitOutcome: SyncOutcome = syncOutcome,
) : VaultSyncPort {
    var syncCalls: Int = 0
        private set
    var commitCalls: Int = 0
        private set

    override suspend fun status(stateDir: String, vaultUuid: ByteArray): SyncStatus =
        SyncStatus(hasState = false, deviceClocks = emptyList(), lastStateWriteMs = null)

    override suspend fun sync(stateDir: String, nowMs: ULong): SyncOutcome {
        syncCalls++
        return syncOutcome
    }

    override suspend fun commitDecisions(
        stateDir: String,
        decisions: List<SyncVetoDecision>,
        manifestHash: ByteArray,
        nowMs: ULong,
    ): SyncOutcome {
        commitCalls++
        return commitOutcome
    }
}
