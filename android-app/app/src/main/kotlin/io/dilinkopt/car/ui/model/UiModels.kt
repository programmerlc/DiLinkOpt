package io.dilinkopt.car.ui.model

import androidx.compose.runtime.Immutable
import kotlinx.collections.immutable.ImmutableList
import kotlinx.collections.immutable.persistentListOf

enum class CockpitView {
    OVERVIEW,
    VEHICLE_ENV,
    APP_GOVERNANCE,
    DIAGNOSTICS,
    SPEED_DISPLAY,
    OTA_LAN,
    AUDIT_LOGS,
    VERSION_CHANGELOG,
}

enum class UxMode {
    PLAIN,
    GEEK,
}

enum class PrivilegeChannel(val labelPlain: String, val labelGeek: String) {
    SHIZUKU("Shizuku 已连接", "SHIZUKU_UID2000"),
    WIRELESS_ADB("Rust 无线 ADB", "LIBADB_UID2000"),
    READONLY_2606("2606+ 重启只读态", "ZERO_PERM_2606"),
}

enum class RiskTier(val labelPlain: String, val labelGeek: String) {
    SAFE("安全可优化", "Safe"),
    CAUTION("谨慎操作", "Caution"),
    SYSTEM_CORE("系统核心", "SystemCore"),
    BYD_REDLINE("车控红线·已锁定", "BYD-Redline"),
}

enum class AuditStatus(val labelPlain: String) {
    VERIFIED("已核验"),
    FAILED_ISOLATED("单包隔离失败"),
    ROLLED_BACK("已回滚"),
    INTERRUPTED("断电中断"),
}

enum class UpdateSourcePolicy(val label: String) {
    STAGGERED_GITHUB_FIRST("错峰并发（GitHub优先）"),
    MIRROR_FIRST_5G("国内5G（镜像优先）"),
    STRICT_SEQUENTIAL("严格串行"),
}

enum class MetricTone {
    AVAILABLE,
    DEGRADED,
    RESTRICTED,
    UNEXPOSED_ECU,
}

@Immutable
data class EnvMetricUi(
    val key: String,
    val labelPlain: String,
    val labelGeek: String,
    val valueText: String,
    val subNote: String,
    val tone: MetricTone,
)

@Immutable
data class EnvDomainUi(
    val domainId: String,
    val title: String,
    val items: ImmutableList<EnvMetricUi>,
)

@Immutable
data class CapabilityProbeUi(
    val id: String,
    val label: String,
    val supported: Boolean,
    val detail: String,
)

@Immutable
data class ManagedAppUi(
    val packageName: String,
    val displayName: String,
    val riskTier: RiskTier,
    val isSystemApp: Boolean,
    val isUpdatedSystemApp: Boolean,
    val isDisabled: Boolean,
    val isAppOpsQuiet: Boolean,
    val ramMb: Int,
    val updateDeltaMb: Int,
    val cacheMb: Int,
    val signatureSummary: String,
    val reasonPlain: String,
    val reasonGeek: String,
)

@Immutable
data class AuditEntryUi(
    val auditId: String,
    val seqNo: Long,
    val timestampText: String,
    val actionType: String,
    val titlePlain: String,
    val target: String,
    val privilegeChannel: String,
    val activeUid: Int,
    val commandSummary: String,
    val beforePlain: String,
    val afterPlain: String,
    val beforeJson: String,
    val afterJson: String,
    val status: AuditStatus,
    val rollbackCmd: String?,
    val prevHash: String,
    val entryHash: String,
)

@Immutable
data class LogEntryUi(
    val id: String,
    val timestamp: String,
    val level: String,
    val module: String,
    val message: String,
)

@Immutable
data class ChangelogItemUi(
    val category: String,
    val plain: String,
    val geek: String,
)

@Immutable
data class ChangelogReleaseUi(
    val versionCode: Int,
    val versionName: String,
    val releaseDate: String,
    val titlePlain: String,
    val titleGeek: String,
    val items: ImmutableList<ChangelogItemUi>,
)

@Immutable
data class MirrorProbeReportUi(
    val success: Boolean,
    val winnerSource: String,
    val latencyMs: Long,
    val diagnostics: ImmutableList<String>,
)

@Immutable
data class DryRunRequestUi(
    val title: String,
    val summaryPlain: String,
    val commandGeek: String,
    val rollbackCommand: String,
    val actionKey: String,
    val targetId: String,
)

@Immutable
data class UndoToastUi(
    val message: String,
    val auditId: String,
    val secondsRemaining: Int,
)

@Immutable
data class ScoreDimensionUi(
    val id: String,
    val title: String,
    val score: Int,
    val maxScore: Int,
    val findingPlain: String,
)

/**
 * Root @Immutable UI state — strictly ImmutableList collections for 0 Unstable Compose classes.
 */
@Immutable
data class DiLinkOptUiState(
    val activeView: CockpitView = CockpitView.OVERVIEW,
    val uxMode: UxMode = UxMode.PLAIN,
    val isNightMode: Boolean = true,
    val isDrivingLocked: Boolean = false,
    val privilegeChannel: PrivilegeChannel = PrivilegeChannel.SHIZUKU,
    val activeUid: Int = 0,
    val coreVersion: String = "3.2.0",
    val powerLossBannerVisible: Boolean = false,
    val statusNotice: String? = null,

    // Overview scorecard
    val healthScore: Int = 87,
    val scoreDimensions: ImmutableList<ScoreDimensionUi> = persistentListOf(
        ScoreDimensionUi("ram", "流畅与内存", 22, 25, "1 个预装影音可无损停用"),
        ScoreDimensionUi("storage", "存储与残留", 16, 20, "可安全回收 1.24 GB 临时缓存"),
        ScoreDimensionUi("thermal", "温控与热态", 15, 15, "ADPF 热余量健康，无热节流"),
        ScoreDimensionUi("net", "5G 流量与唤醒", 16, 20, "2 个后台应用存在驻车唤醒"),
        ScoreDimensionUi("ota", "OTA 护航基线", 18, 20, "rollback.txt 原子备份完整"),
    ),

    // Vehicle Environment (100% dynamic runtime probe)
    val envLoading: Boolean = false,
    val envProbeDurationMs: Long = 0L,
    val envDomains: ImmutableList<EnvDomainUi> = persistentListOf(),
    val capabilityMatrix: ImmutableList<CapabilityProbeUi> = persistentListOf(),

    // App Governance
    val apps: ImmutableList<ManagedAppUi> = persistentListOf(),
    val appSearchQuery: String = "",
    val appRiskFilter: RiskTier? = null,
    val selectedPackageName: String = "com.qiyi.video.pad",
    val expertRedlineUnlocked: Boolean = false,

    // Diagnostics
    val diagnosticsSubTab: Int = 0,
    val cleanerScanning: Boolean = false,
    val cleanerSummaryText: String = "预计可安全回收 1.24 GB（已永久豁免高德离线地图与哨兵录像）",

    // Speed & Safe DPI Watchdog
    val animationScale: String = "0.5",
    val cachedAppsFreezerEnabled: Boolean = true,
    val currentDpi: Int = 240,
    val dpiWatchdogSecondsLeft: Int = 0,
    val pendingDpiTarget: Int? = null,

    // OTA & LAN Drop-Box
    val lanServerEnabled: Boolean = false,
    val lanPinCode: String = "482 917",
    val bypassLowTargetSdk: Boolean = true,
    val allowDowngrade: Boolean = false,
    val recipeFirewallMessage: String = "本机红线清洗防火墙已就绪：导入外部车友会配方时自动剥离 SystemCore 与 BYD-Redline 目标包。",

    // Operation Audit & Ring-Buffer Logs (3-Band Consoles)
    val auditSubTab: Int = 0, // 0 = Ledger, 1 = Ring Logs
    val auditEntries: ImmutableList<AuditEntryUi> = persistentListOf(),
    val auditSearchQuery: String = "",
    val auditStatusFilter: AuditStatus? = null,
    val selectedAuditId: String? = null,
    val chainVerifyBanner: String = "SHA-256 链完整 · Append-Only 保护中",
    val chainIntact: Boolean = true,

    val ringLogs: ImmutableList<LogEntryUi> = persistentListOf(),
    val logSearchQuery: String = "",
    val logLevelFilter: String = "ALL",
    val logModuleFilter: String = "ALL",
    val logStreamPaused: Boolean = false,

    // Version, Multi-Source Failover & What's New
    val changelogReleases: ImmutableList<ChangelogReleaseUi> = persistentListOf(),
    val changelogCategoryFilter: String = "all",
    val mirrorUrlInput: String = "https://gh-proxy.org/",
    val updateSourcePolicy: UpdateSourcePolicy = UpdateSourcePolicy.STAGGERED_GITHUB_FIRST,
    val mirrorProbeReport: MirrorProbeReportUi? = null,
    val whatsNewReleases: ImmutableList<ChangelogReleaseUi> = persistentListOf(),
    val pendingWhatsNewAfterPark: Boolean = false,

    // Modals & Driver-Near Undo Toast
    val dryRunRequest: DryRunRequestUi? = null,
    val pairingWizardOpen: Boolean = false,
    val undoToast: UndoToastUi? = null,
)
