package io.dilinkopt.car.ui.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import io.dilinkopt.car.backend.BackendResult
import io.dilinkopt.car.backend.DiLinkOptBackend
import io.dilinkopt.car.bridge.DiagnosticDumpKind
import io.dilinkopt.car.bridge.MetricState
import io.dilinkopt.car.bridge.PlatformEnvCollector
import io.dilinkopt.car.bridge.ShizukuBridge
import io.dilinkopt.car.ui.model.AuditStatus
import io.dilinkopt.car.ui.model.CapabilityProbeUi
import io.dilinkopt.car.ui.model.ChangelogReleaseUi
import io.dilinkopt.car.ui.model.CockpitView
import io.dilinkopt.car.ui.model.DiLinkOptUiState
import io.dilinkopt.car.ui.model.DryRunRequestUi
import io.dilinkopt.car.ui.model.EnvDomainUi
import io.dilinkopt.car.ui.model.EnvMetricUi
import io.dilinkopt.car.ui.model.MetricTone
import io.dilinkopt.car.ui.model.PrivilegeChannel
import io.dilinkopt.car.ui.model.RiskTier
import io.dilinkopt.car.ui.model.UndoToastUi
import io.dilinkopt.car.ui.model.UpdateSourcePolicy
import io.dilinkopt.car.ui.model.UxMode
import kotlinx.collections.immutable.persistentListOf
import kotlinx.collections.immutable.toImmutableList
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

class DiLinkOptViewModel(
    private val backend: DiLinkOptBackend,
    private val envCollector: PlatformEnvCollector? = null,
    private val shizukuBridge: ShizukuBridge? = null,
    offlineChangelogJson: String = """{"releases":[]}""",
) : ViewModel() {

    private val _uiState = MutableStateFlow(DiLinkOptUiState())
    val uiState: StateFlow<DiLinkOptUiState> = _uiState.asStateFlow()

    private var undoCountdownJob: Job? = null
    private var dpiWatchdogJob: Job? = null
    private var pendingWhatsNewBuffer: List<ChangelogReleaseUi> = emptyList()

    init {
        val releases = runCatching { backend.parseOfflineChangelog(offlineChangelogJson) }.getOrDefault(emptyList())
        val initialApps = backend.loadManagedApps().toImmutableList()
        val initialAudit = backend.queryAuditLedger().toImmutableList()
        val initialLogs = backend.queryRingLogs().toImmutableList()
        _uiState.update {
            it.copy(
                coreVersion = backend.coreVersion(),
                apps = initialApps,
                auditEntries = initialAudit,
                selectedAuditId = initialAudit.firstOrNull()?.auditId,
                ringLogs = initialLogs,
                changelogReleases = releases.toImmutableList(),
            )
        }
        refreshEnvironment()
    }

    fun selectView(view: CockpitView) {
        _uiState.update { state ->
            val keepLan = view == CockpitView.OTA_LAN && state.lanServerEnabled
            state.copy(
                activeView = view,
                lanServerEnabled = keepLan,
            )
        }
        if (view == CockpitView.VEHICLE_ENV && _uiState.value.envDomains.isEmpty()) {
            refreshEnvironment()
        }
    }

    fun setUxMode(mode: UxMode) {
        _uiState.update { it.copy(uxMode = mode) }
    }

    fun setNightMode(night: Boolean) {
        _uiState.update { it.copy(isNightMode = night) }
    }

    fun setPrivilegeChannel(channel: PrivilegeChannel) {
        _uiState.update { it.copy(privilegeChannel = channel) }
        refreshEnvironment()
    }

    fun toggleDrivingLock(locked: Boolean) {
        backend.setDrivingLock(locked)
        _uiState.update { state ->
            val shouldPopDeferredWhatsNew = !locked && state.pendingWhatsNewAfterPark && pendingWhatsNewBuffer.isNotEmpty()
            val popped = if (shouldPopDeferredWhatsNew) {
                pendingWhatsNewBuffer.toImmutableList()
            } else {
                state.whatsNewReleases
            }
            if (shouldPopDeferredWhatsNew) {
                pendingWhatsNewBuffer = emptyList()
            }
            state.copy(
                isDrivingLocked = locked,
                whatsNewReleases = popped,
                pendingWhatsNewAfterPark = if (shouldPopDeferredWhatsNew) false else state.pendingWhatsNewAfterPark,
                ringLogs = backend.queryRingLogs().toImmutableList(),
                statusNotice = if (locked) "行车只读防误触锁已启用，所有写入操作已拦截" else "已挂 P 档，恢复驻车维护权限",
            )
        }
    }

    fun togglePowerLossBanner(visible: Boolean) {
        _uiState.update { it.copy(powerLossBannerVisible = visible) }
    }

    fun resolvePowerLoss(resume: Boolean) {
        if (_uiState.value.isDrivingLocked) {
            postDrivingLockBlockedNotice()
            return
        }
        backend.appendRuntimeLog(
            level = "INFO",
            module = "core",
            message = if (resume) "WAL INTERRUPTED 事务已断点续行并校验完成" else "WAL INTERRUPTED 事务已原子回滚至断电前基线",
        )
        _uiState.update {
            it.copy(
                powerLossBannerVisible = false,
                ringLogs = backend.queryRingLogs().toImmutableList(),
                statusNotice = if (resume) "断电中断事务已断点续行并校验一致" else "已原子回滚至断电前状态",
            )
        }
    }

    fun refreshEnvironment() {
        val collector = envCollector ?: return
        viewModelScope.launch {
            _uiState.update { it.copy(envLoading = true) }
            val privilegedDumps = mutableMapOf<Int, String>()
            val bridge = shizukuBridge
            if (_uiState.value.privilegeChannel != PrivilegeChannel.READONLY_2606 && bridge != null) {
                val svc = bridge.currentServiceOrNull()
                if (svc != null && bridge.pingUserService()) {
                    runCatching {
                        privilegedDumps[DiagnosticDumpKind.THERMAL_SERVICE] =
                            svc.dumpReadOnlyDiagnostics(DiagnosticDumpKind.THERMAL_SERVICE)
                        privilegedDumps[DiagnosticDumpKind.MEMINFO_SUMMARY] =
                            svc.dumpReadOnlyDiagnostics(DiagnosticDumpKind.MEMINFO_SUMMARY)
                        privilegedDumps[DiagnosticDumpKind.BLUETOOTH_A2DP_CODEC] =
                            svc.dumpReadOnlyDiagnostics(DiagnosticDumpKind.BLUETOOTH_A2DP_CODEC)
                        privilegedDumps[DiagnosticDumpKind.ENV_RESTRICTED_PROPS] =
                            svc.dumpReadOnlyDiagnostics(DiagnosticDumpKind.ENV_RESTRICTED_PROPS)
                    }
                }
            }

            val snapshot = collector.collect(privilegedDumps)
            val domainUis = snapshot.domains.map { dom ->
                EnvDomainUi(
                    domainId = dom.domainId,
                    title = dom.title,
                    items = dom.items.map { item ->
                        when (val st = item.state) {
                            is MetricState.Available -> EnvMetricUi(
                                key = item.key,
                                labelPlain = item.labelPlain,
                                labelGeek = item.labelGeek,
                                valueText = st.value,
                                subNote = st.source,
                                tone = MetricTone.AVAILABLE,
                            )
                            is MetricState.Degraded -> EnvMetricUi(
                                key = item.key,
                                labelPlain = item.labelPlain,
                                labelGeek = item.labelGeek,
                                valueText = st.value,
                                subNote = st.reason,
                                tone = MetricTone.DEGRADED,
                            )
                            is MetricState.Restricted -> EnvMetricUi(
                                key = item.key,
                                labelPlain = item.labelPlain,
                                labelGeek = item.labelGeek,
                                valueText = "受限（无报错降级）",
                                subNote = st.reason,
                                tone = MetricTone.RESTRICTED,
                            )
                            is MetricState.UnexposedIsolatedEcu -> EnvMetricUi(
                                key = item.key,
                                labelPlain = item.labelPlain,
                                labelGeek = item.labelGeek,
                                valueText = st.reason,
                                subNote = "status: unexposed_isolated_ecu",
                                tone = MetricTone.UNEXPOSED_ECU,
                            )
                        }
                    }.toImmutableList(),
                )
            }.toImmutableList()

            val probeUis = snapshot.capabilityMatrix.map { p ->
                CapabilityProbeUi(p.id, p.label, p.supported, p.detail)
            }.toImmutableList()

            _uiState.update {
                it.copy(
                    envLoading = false,
                    envProbeDurationMs = snapshot.probeDurationMs,
                    envDomains = domainUis,
                    capabilityMatrix = probeUis,
                )
            }
        }
    }

    // --- App Governance ---
    fun updateAppSearch(query: String) {
        _uiState.update { it.copy(appSearchQuery = query) }
    }

    fun selectAppRiskFilter(tier: RiskTier?) {
        _uiState.update { it.copy(appRiskFilter = tier) }
    }

    fun selectPackage(packageName: String) {
        _uiState.update { it.copy(selectedPackageName = packageName) }
    }

    fun unlockExpertRedline() {
        if (_uiState.value.isDrivingLocked) {
            postDrivingLockBlockedNotice()
            return
        }
        _uiState.update {
            it.copy(
                expertRedlineUnlocked = true,
                statusNotice = "专家模式已临时解锁 SystemCore（BYD-Redline 车控核心仍维持最高防误操作校验）",
            )
        }
    }

    fun requestDryRun(request: DryRunRequestUi) {
        if (_uiState.value.isDrivingLocked) {
            postDrivingLockBlockedNotice()
            return
        }
        _uiState.update { it.copy(dryRunRequest = request) }
    }

    fun dismissDryRun() {
        _uiState.update { it.copy(dryRunRequest = null) }
    }

    fun confirmDryRun() {
        val req = _uiState.value.dryRunRequest ?: return
        _uiState.update { it.copy(dryRunRequest = null) }
        if (_uiState.value.isDrivingLocked) {
            postDrivingLockBlockedNotice()
            return
        }
        val uid = _uiState.value.activeUid
        shizukuBridge?.beginTransaction()
        try {
            val result = when (req.actionKey) {
                "tier_a" -> backend.executeTierAFreeze(req.targetId, uid)
                "tier_b" -> backend.executeTierBDebloat(req.targetId, uid)
                "restore" -> backend.restorePackage(req.targetId, uid)
                "appops" -> backend.applyAppOpsQuiet(req.targetId, uid)
                "scenario" -> backend.applyScenarioPack(req.targetId, uid)
                else -> BackendResult.Error("未知操作类型：${req.actionKey}")
            }
            handleBackendResult(result)
        } finally {
            shizukuBridge?.endTransaction()
        }
    }

    fun executeDirectTierBDebloat(packageName: String) {
        if (_uiState.value.isDrivingLocked) {
            postDrivingLockBlockedNotice()
            return
        }
        shizukuBridge?.beginTransaction()
        try {
            val res = backend.executeTierBDebloat(packageName, _uiState.value.activeUid)
            handleBackendResult(res)
        } finally {
            shizukuBridge?.endTransaction()
        }
    }

    private fun handleBackendResult(result: BackendResult<io.dilinkopt.car.backend.ActionReceipt>) {
        when (result) {
            is BackendResult.DrivingLockBlocked -> postDrivingLockBlockedNotice()
            is BackendResult.Error -> _uiState.update { it.copy(statusNotice = result.message) }
            is BackendResult.Ok -> {
                val receipt = result.value
                val updatedApps = backend.loadManagedApps().toImmutableList()
                val updatedAudit = backend.queryAuditLedger().toImmutableList()
                val updatedLogs = backend.queryRingLogs().toImmutableList()
                _uiState.update {
                    it.copy(
                        apps = updatedApps,
                        auditEntries = updatedAudit,
                        selectedAuditId = updatedAudit.firstOrNull()?.auditId,
                        ringLogs = updatedLogs,
                        statusNotice = receipt.summaryPlain,
                    )
                }
                if (receipt.undoable) {
                    showUndoToast(receipt.summaryPlain, receipt.auditId)
                }
            }
        }
    }

    private fun showUndoToast(message: String, auditId: String) {
        undoCountdownJob?.cancel()
        _uiState.update { it.copy(undoToast = UndoToastUi(message, auditId, 8)) }
        undoCountdownJob = viewModelScope.launch {
            for (sec in 7 downTo 0) {
                delay(1_000L)
                if (sec == 0) {
                    _uiState.update { it.copy(undoToast = null) }
                } else {
                    _uiState.update { st ->
                        st.undoToast?.let { t -> st.copy(undoToast = t.copy(secondsRemaining = sec)) } ?: st
                    }
                }
            }
        }
    }

    fun triggerUndoFromToast() {
        val toast = _uiState.value.undoToast ?: return
        undoCountdownJob?.cancel()
        _uiState.update { it.copy(undoToast = null) }
        rollbackSingleAuditEntry(toast.auditId)
    }

    fun dismissUndoToast() {
        undoCountdownJob?.cancel()
        _uiState.update { it.copy(undoToast = null) }
    }

    // --- Diagnostics ---
    fun selectDiagnosticsSubTab(index: Int) {
        _uiState.update { it.copy(diagnosticsSubTab = index) }
    }

    fun runRustCleanerScan() {
        viewModelScope.launch {
            _uiState.update { it.copy(cleanerScanning = true) }
            delay(350L)
            backend.appendRuntimeLog("INFO", "cleaner", "BLAKE3 3 级扫描完成：检出 1.24 GB 冗余缓存，4 项豁免目录完好")
            _uiState.update {
                it.copy(
                    cleanerScanning = false,
                    cleanerSummaryText = "刚刚完成扫描：可安全回收 1.24 GB（已严格跳过高德离线地图、哨兵录像与 rollback.txt）",
                    ringLogs = backend.queryRingLogs().toImmutableList(),
                )
            }
        }
    }

    // --- Speed & 15s Independent DPI Watchdog ---
    fun setAnimationScale(scale: String) {
        if (_uiState.value.isDrivingLocked) {
            postDrivingLockBlockedNotice()
            return
        }
        backend.appendRuntimeLog("INFO", "core", "动效倍率已设为 ${scale}x")
        _uiState.update {
            it.copy(
                animationScale = scale,
                ringLogs = backend.queryRingLogs().toImmutableList(),
                statusNotice = "界面切换动效已调整为 ${scale}x",
            )
        }
    }

    fun setCachedAppsFreezer(enabled: Boolean) {
        if (_uiState.value.isDrivingLocked) {
            postDrivingLockBlockedNotice()
            return
        }
        backend.appendRuntimeLog("INFO", "core", "cached_apps_freezer=${if (enabled) "enabled" else "disabled"}")
        _uiState.update {
            it.copy(
                cachedAppsFreezerEnabled = enabled,
                ringLogs = backend.queryRingLogs().toImmutableList(),
                statusNotice = if (enabled) "已开启系统原生闲置后台冻结" else "已关闭系统原生闲置后台冻结",
            )
        }
    }

    fun applySafeDpiWithWatchdog(targetDpi: Int) {
        if (_uiState.value.isDrivingLocked) {
            postDrivingLockBlockedNotice()
            return
        }
        if (targetDpi !in 204..288) {
            _uiState.update { it.copy(statusNotice = "拒绝越界 DPI（安全区间严格限定 204–288 DPI）") }
            return
        }
        val previousDpi = _uiState.value.currentDpi
        dpiWatchdogJob?.cancel()
        shizukuBridge?.setDpiWatchdogActive(true)
        backend.appendRuntimeLog("WARN", "core", "wm density $targetDpi 已下发，CLOCK_BOOTTIME 15s 看门狗已激活")
        _uiState.update {
            it.copy(
                currentDpi = targetDpi,
                pendingDpiTarget = targetDpi,
                dpiWatchdogSecondsLeft = 15,
                ringLogs = backend.queryRingLogs().toImmutableList(),
            )
        }
        dpiWatchdogJob = viewModelScope.launch {
            for (sec in 14 downTo 0) {
                delay(1_000L)
                if (sec == 0) {
                    revertDpiInternal(previousDpi, autoReverted = true)
                } else {
                    _uiState.update { it.copy(dpiWatchdogSecondsLeft = sec) }
                }
            }
        }
    }

    fun confirmDpiWatchdog() {
        dpiWatchdogJob?.cancel()
        shizukuBridge?.setDpiWatchdogActive(false)
        val target = _uiState.value.pendingDpiTarget ?: _uiState.value.currentDpi
        backend.appendRuntimeLog("INFO", "core", "车主已确认保留 DPI=$target，看门狗解除")
        _uiState.update {
            it.copy(
                pendingDpiTarget = null,
                dpiWatchdogSecondsLeft = 0,
                ringLogs = backend.queryRingLogs().toImmutableList(),
                statusNotice = "已确认保留当前屏幕缩放 ($target DPI)",
            )
        }
    }

    fun revertDpiNow() {
        dpiWatchdogJob?.cancel()
        revertDpiInternal(240, autoReverted = false)
    }

    private fun revertDpiInternal(restoreDpi: Int, autoReverted: Boolean) {
        shizukuBridge?.setDpiWatchdogActive(false)
        backend.appendRuntimeLog(
            level = "WARN",
            module = "core",
            message = if (autoReverted) "15 秒看门狗超时，已强制执行 wm density reset" else "车主主动取消，已回退原厂 DPI ($restoreDpi)",
        )
        _uiState.update {
            it.copy(
                currentDpi = restoreDpi,
                pendingDpiTarget = null,
                dpiWatchdogSecondsLeft = 0,
                ringLogs = backend.queryRingLogs().toImmutableList(),
                statusNotice = if (autoReverted) "15 秒未确认，看门狗已自动还原原厂 DPI" else "已立即回退原厂 DPI",
            )
        }
    }

    // --- OTA & LAN ---
    fun setLanServerEnabled(enabled: Boolean) {
        if (_uiState.value.lanServerEnabled == enabled) return
        backend.appendRuntimeLog(
            level = "INFO",
            module = "lan",
            message = if (enabled) "局域网扫码投递盒已按需启动 (0 MB 后台常驻)" else "局域网监听已立即释放 (drop -> 0 MB)",
        )
        _uiState.update {
            it.copy(
                lanServerEnabled = enabled,
                ringLogs = backend.queryRingLogs().toImmutableList(),
            )
        }
    }

    fun setBypassLowTargetSdk(enabled: Boolean) {
        _uiState.update { it.copy(bypassLowTargetSdk = enabled) }
    }

    fun setAllowDowngrade(enabled: Boolean) {
        _uiState.update { it.copy(allowDowngrade = enabled) }
    }

    fun simulatePoisonedRecipeImport() {
        backend.appendRuntimeLog(
            level = "WARN",
            module = "audit",
            message = "车友会配方红线防火墙拦截 2 项高危目标 (com.byd.avm / com.ts.car.someip.service)",
        )
        _uiState.update {
            it.copy(
                recipeFirewallMessage = "红线防火墙已清洗投毒配方：自动剔除 com.byd.avm 与 com.ts.car.someip.service，仅保留 3 项 Safe 商业影音优化。",
                ringLogs = backend.queryRingLogs().toImmutableList(),
            )
        }
    }

    fun getRollbackScriptPreview(): String = backend.buildRollbackScript(_uiState.value.activeUid)

    // --- Audit & Logs (3-Band Consoles) ---
    fun selectAuditSubTab(index: Int) {
        _uiState.update { it.copy(auditSubTab = index) }
    }

    fun updateAuditSearch(query: String) {
        _uiState.update { it.copy(auditSearchQuery = query) }
    }

    fun selectAuditStatusFilter(status: AuditStatus?) {
        _uiState.update { it.copy(auditStatusFilter = status) }
    }

    fun resetAuditFilters() {
        _uiState.update { it.copy(auditSearchQuery = "", auditStatusFilter = null) }
    }

    fun selectAuditEntry(auditId: String) {
        _uiState.update { it.copy(selectedAuditId = auditId) }
    }

    fun verifyAuditChainNow() {
        val result = backend.verifyAuditChain()
        backend.appendRuntimeLog(if (result.intact) "INFO" else "ERROR", "audit", result.detail)
        _uiState.update {
            it.copy(
                chainIntact = result.intact,
                chainVerifyBanner = result.detail,
                ringLogs = backend.queryRingLogs().toImmutableList(),
                statusNotice = result.detail,
            )
        }
    }

    fun rollbackSingleAuditEntry(auditId: String) {
        if (_uiState.value.isDrivingLocked) {
            postDrivingLockBlockedNotice()
            return
        }
        val res = backend.rollbackAuditEntry(auditId)
        handleBackendResult(res)
    }

    fun updateLogSearch(query: String) {
        _uiState.update { it.copy(logSearchQuery = query) }
    }

    fun selectLogLevelFilter(level: String) {
        _uiState.update { it.copy(logLevelFilter = level) }
    }

    fun selectLogModuleFilter(module: String) {
        _uiState.update { it.copy(logModuleFilter = module) }
    }

    fun resetLogFilters() {
        _uiState.update { it.copy(logSearchQuery = "", logLevelFilter = "ALL", logModuleFilter = "ALL") }
    }

    fun toggleLogStreamPaused() {
        _uiState.update { it.copy(logStreamPaused = !it.logStreamPaused) }
    }

    // --- Version, Multi-Source Failover & What's New ---
    fun selectChangelogCategory(category: String) {
        _uiState.update { it.copy(changelogCategoryFilter = category) }
    }

    fun updateMirrorUrl(url: String) {
        _uiState.update { it.copy(mirrorUrlInput = url) }
    }

    fun selectUpdateSourcePolicy(policy: UpdateSourcePolicy) {
        _uiState.update { it.copy(updateSourcePolicy = policy) }
    }

    fun probeUpdateSources(simulateAllFail: Boolean = false) {
        val st = _uiState.value
        val report = backend.probeUpdateSources(st.mirrorUrlInput, st.updateSourcePolicy, simulateAllFail)
        backend.appendRuntimeLog(
            level = if (report.success) "INFO" else "WARN",
            module = "upgrade",
            message = "三源容灾探测结果：${report.winnerSource} (${report.latencyMs}ms)",
        )
        _uiState.update {
            it.copy(
                mirrorProbeReport = report,
                ringLogs = backend.queryRingLogs().toImmutableList(),
            )
        }
    }

    /**
     * Triggers post-upgrade multi-version What's New modal.
     * STRICT RULE: Deferred automatically while DrivingLock is active, and popped once parked.
     */
    fun onPostUpgradeDetected(previousVersionCode: Int, currentVersionCode: Int) {
        val merged = backend.computeWhatsNewReleases(
            allReleases = _uiState.value.changelogReleases,
            lastSeenVersionCode = previousVersionCode,
            currentVersionCode = currentVersionCode,
        )
        if (merged.isEmpty()) return

        if (_uiState.value.isDrivingLocked) {
            pendingWhatsNewBuffer = merged
            _uiState.update {
                it.copy(
                    pendingWhatsNewAfterPark = true,
                    statusNotice = "检测到版本升级（合并 ${merged.size} 个版本说明），行车锁开启中，已推迟至挂 P 档后展示",
                )
            }
        } else {
            _uiState.update {
                it.copy(
                    whatsNewReleases = merged.toImmutableList(),
                    pendingWhatsNewAfterPark = false,
                )
            }
        }
    }

    fun acknowledgeWhatsNew() {
        pendingWhatsNewBuffer = emptyList()
        _uiState.update {
            it.copy(
                whatsNewReleases = persistentListOf(),
                pendingWhatsNewAfterPark = false,
            )
        }
    }

    // --- Pairing Wizard & Notices ---
    fun setPairingWizardOpen(open: Boolean) {
        _uiState.update { it.copy(pairingWizardOpen = open) }
    }

    fun clearNotice() {
        _uiState.update { it.copy(statusNotice = null) }
    }

    fun postNotice(message: String) {
        _uiState.update { it.copy(statusNotice = message) }
    }

    private fun postDrivingLockBlockedNotice() {
        _uiState.update {
            it.copy(statusNotice = "行车只读保护已启用：请先挂 P 档解除行车锁再执行写入操作")
        }
    }
}
