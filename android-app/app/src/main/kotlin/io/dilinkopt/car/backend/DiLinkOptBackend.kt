package io.dilinkopt.car.backend

import io.dilinkopt.car.bridge.PlatformEnvSnapshot
import io.dilinkopt.car.ui.model.AuditEntryUi
import io.dilinkopt.car.ui.model.ChangelogReleaseUi
import io.dilinkopt.car.ui.model.LogEntryUi
import io.dilinkopt.car.ui.model.ManagedAppUi
import io.dilinkopt.car.ui.model.MirrorProbeReportUi
import io.dilinkopt.car.ui.model.UpdateSourcePolicy

sealed interface BackendResult<out T> {
    data class Ok<T>(val value: T) : BackendResult<T>
    data object DrivingLockBlocked : BackendResult<Nothing>
    data class Error(val message: String) : BackendResult<Nothing>
}

data class AuditChainVerificationResult(
    val intact: Boolean,
    val checkedEntries: Int,
    val elapsedMs: Long,
    val detail: String,
)

data class ActionReceipt(
    val summaryPlain: String,
    val commandGeek: String,
    val rollbackCommand: String,
    val auditId: String,
    val undoable: Boolean,
)

/**
 * Clean abstraction over the Rust UniFFI engine (`uniffi.dilinkopt_ffi.DiLinkOptEngine`).
 * Phase 3 (`ffi-ndk-builder`) swaps ONLY the internal engine delegate in [NativeDiLinkOptBackend]
 * with a 1-line change to live `uniffi.dilinkopt_ffi.DiLinkOptEngine`.
 */
interface DiLinkOptBackend {
    fun coreVersion(): String
    fun setDrivingLock(locked: Boolean)
    fun isDrivingLocked(): Boolean

    fun loadManagedApps(): List<ManagedAppUi>
    fun executeTierAFreeze(packageName: String, activeUid: Int): BackendResult<ActionReceipt>
    fun executeTierBDebloat(packageName: String, activeUid: Int): BackendResult<ActionReceipt>
    fun restorePackage(packageName: String, activeUid: Int): BackendResult<ActionReceipt>
    fun applyAppOpsQuiet(packageName: String, activeUid: Int): BackendResult<ActionReceipt>
    fun applyScenarioPack(packId: String, activeUid: Int): BackendResult<ActionReceipt>

    fun queryAuditLedger(): List<AuditEntryUi>
    fun verifyAuditChain(): AuditChainVerificationResult
    fun rollbackAuditEntry(auditId: String): BackendResult<ActionReceipt>

    fun queryRingLogs(): List<LogEntryUi>
    fun appendRuntimeLog(level: String, module: String, message: String)
    fun sanitizePiiText(raw: String): Pair<String, Int>

    fun parseOfflineChangelog(jsonText: String): List<ChangelogReleaseUi>
    fun computeWhatsNewReleases(
        allReleases: List<ChangelogReleaseUi>,
        lastSeenVersionCode: Int,
        currentVersionCode: Int,
    ): List<ChangelogReleaseUi>

    fun probeUpdateSources(
        mirrorPrefix: String,
        policy: UpdateSourcePolicy,
        simulateAllFail: Boolean = false,
    ): MirrorProbeReportUi

    fun buildEnvSpecMarkdown(snapshot: PlatformEnvSnapshot): String
    fun buildRollbackScript(activeUid: Int): String
}
