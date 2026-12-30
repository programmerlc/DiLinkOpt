//! Domain request/response models and Song Ultra EV OSS catalog for `DiLinkOptEngine`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dilinkopt_adb::{ObtainiumAppEntry, ReleaseSourceKind, UpdateSourcePolicy};
use dilinkopt_audit::{RedlineLockSignals, SanitizedClubRecipe};
use dilinkopt_diag::{GfxInfoStats, RedactionCounts};
use dilinkopt_storage::VerifyStatus;
use serde::{Deserialize, Serialize};

use crate::error::EngineError;

/// Monotonic boot-time clock abstraction (allows injecting simulated STR sleep jumps in tests).
pub trait BootClock: Send + Sync + std::fmt::Debug {
    /// Returns monotonic elapsed milliseconds anchored to boot time (`CLOCK_BOOTTIME` semantics).
    fn now_boottime_ms(&self) -> u64;

    /// Returns wall-clock UTC milliseconds for audit/log timestamps.
    fn now_utc_ms(&self) -> i64;
}

/// Default system clock anchored to process start / monotonic `Instant`.
#[derive(Debug)]
pub struct SystemBootClock {
    origin: std::time::Instant,
}

impl Default for SystemBootClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemBootClock {
    /// Creates a new `SystemBootClock`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: std::time::Instant::now(),
        }
    }
}

impl BootClock for SystemBootClock {
    fn now_boottime_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn now_utc_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_millis()).ok())
            .unwrap_or(0)
    }
}

/// Two-tier intuitive freeze strategy (§0.2 & §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FreezeTier {
    /// Tier A: `am force-stop --user <uid> <pkg>` + `pm disable-user --user <uid> <pkg>` (ZERO `pm clear`!).
    LosslessDisable,
    /// Tier B: strictly updated system apps only (`is_system && is_updated_system_app`).
    /// Rolls back `/data/app` updates (`pm uninstall <pkg>`) + cache trim + `force-stop` + `disable-user`.
    DeepSlimUpdatedSystem,
}

/// Verified backup metadata required before Tier B `DeepSlimUpdatedSystem`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupMetadata {
    pub apk_path: String,
    pub sha256_hex: String,
    pub size_bytes: u64,
    pub verified: bool,
}

/// Single package freeze request in a two-tier freeze batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezePackageRequest {
    pub package_name: String,
    pub tier: FreezeTier,
    pub is_system: bool,
    pub is_updated_system_app: bool,
    pub redline_signals: RedlineLockSignals,
    /// Must be explicitly `true` (after expert unlock + 1.5s hold) to touch BYD-Redline packages.
    pub expert_unlocked: bool,
    /// Mandatory verified backup metadata for Tier B.
    pub backup: Option<BackupMetadata>,
}

/// Per-package outcome inside a freeze batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezePackageOutcome {
    pub package_name: String,
    pub tier: FreezeTier,
    pub active_uid: u32,
    pub succeeded: bool,
    pub verify_status: VerifyStatus,
    pub rollback_cmd: Option<String>,
    pub warning_zh: Option<String>,
    pub error: Option<EngineError>,
    pub audit_id: Option<String>,
}

/// Aggregated result of a 2PC two-tier package freeze batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeBatchResult {
    pub batch_id: String,
    pub active_uid: u32,
    pub outcomes: Vec<FreezePackageOutcome>,
    pub rollback_sha256: Option<String>,
}

/// Persisted DPI watchdog deadline state surviving Activity recreate & BYD STR sleep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedDpiWatchdog {
    pub confirm_token: String,
    pub physical_dpi: u32,
    pub target_dpi: u32,
    pub applied_boottime_ms: u64,
    pub deadline_boottime_ms: u64,
}

/// Result of applying DPI with the 15s `CLOCK_BOOTTIME` watchdog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpiApplyResult {
    pub confirm_token: String,
    pub physical_dpi: u32,
    pub target_dpi: u32,
    pub remaining_secs: u64,
    pub deadline_boottime_ms: u64,
}

/// Outcome of reconciling persisted DPI watchdog state (e.g. on STR wake or cold start).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpiReconcileResult {
    pub reverted: bool,
    pub pending_active: bool,
    pub reason: String,
    pub audit_id: Option<String>,
}

/// Discrete ISO 15005 animation scale presets (no continuous slider!).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnimationScalePreset {
    Fast05x,
    Balanced075x,
    Stock10x,
}

impl AnimationScalePreset {
    /// Returns the Android `Settings.Global` string value.
    #[must_use]
    pub const fn as_setting_str(self) -> &'static str {
        match self {
            Self::Fast05x => "0.5",
            Self::Balanced075x => "0.75",
            Self::Stock10x => "1.0",
        }
    }
}

/// Result of snapshotting and applying animation scales.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnimationScaleResult {
    pub before_window: String,
    pub before_transition: String,
    pub before_animator: String,
    pub applied_scale: String,
    pub audit_id: String,
}

/// Android native `cached_apps_freezer` setting value (NEVER `device_config set_sync_disabled_for_tests`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CachedAppsFreezerMode {
    Enabled,
    Default,
}

impl CachedAppsFreezerMode {
    #[must_use]
    pub const fn as_setting_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Default => "default",
        }
    }
}

/// Result of toggling `settings put global cached_apps_freezer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedAppsFreezerResult {
    pub before_value: String,
    pub applied_value: String,
    pub audit_id: String,
}

/// Request for gentle parked power-saving silence (`驻车省电静默`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParkedSilenceRequest {
    pub package_name: String,
    /// Optional session-only standby bucket bonus (`am set-standby-bucket restricted`).
    pub apply_session_standby_bonus: bool,
}

/// Result of applying parked silence (`appops` reboot-persistent + optional session standby bonus).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParkedSilenceResult {
    pub package_name: String,
    pub active_uid: u32,
    pub appops_applied: bool,
    pub standby_bucket_applied: bool,
    pub session_bonus_note_zh: Option<String>,
    pub audit_id: String,
}

/// Thermal-gated AOT `dex2oat` compilation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AotCompileMode {
    SpeedProfile,
    Speed,
    Reset,
}

impl AotCompileMode {
    #[must_use]
    pub const fn as_mode_str(self) -> &'static str {
        match self {
            Self::SpeedProfile => "speed-profile",
            Self::Speed => "speed",
            Self::Reset => "reset",
        }
    }
}

/// Request for thermal-gated AOT compilation (`soc_temp_c < 55.0` & `free_data_pct > 15.0`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AotCompileRequest {
    pub package_name: String,
    pub mode: AotCompileMode,
    pub soc_temp_c: f32,
    pub free_data_pct: f32,
    pub is_charging: bool,
}

/// Result of thermal-gated AOT compilation or `--reset` rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AotCompileResult {
    pub package_name: String,
    pub mode: AotCompileMode,
    pub verified: bool,
    pub audit_id: String,
}

/// Descriptor for one curated 2026 BYD Song Ultra EV open-source cockpit app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OssEcoAppSpec {
    pub name: &'static str,
    pub package_name: &'static str,
    pub author: &'static str,
    pub github_url: &'static str,
    pub gitee_url: Option<&'static str>,
    pub is_music_app: bool,
}

/// Official BYD OEM autostart management component for manual owner verification.
pub const BYD_AUTOSTART_COMPONENT: &str =
    "com.byd.appstartmanagement/.frame.AppStartManagement";

/// Netease Cloud Music IoT package known to conflict with BYD XiaoDi voice routing.
pub const NETEASE_IOT_CONFLICT_PACKAGE: &str = "com.netease.cloudmusic.iot";

/// Curated 8-app Song Ultra EV open-source ecosystem stack (§3.2 ②).
pub const BYD_OSS_ECOSYSTEM_STACK: &[OssEcoAppSpec] = &[
    OssEcoAppSpec {
        name: "DiPlay",
        package_name: "com.byd.diplay",
        author: "diplay-oss",
        github_url: "https://github.com/diplay-oss/DiPlay",
        gitee_url: None,
        is_music_app: false,
    },
    OssEcoAppSpec {
        name: "MusicFree",
        package_name: "fun.upup.musicfree",
        author: "maotoumao",
        github_url: "https://github.com/maotoumao/MusicFree",
        gitee_url: Some("https://gitee.com/maotoumao/MusicFree"),
        is_music_app: true,
    },
    OssEcoAppSpec {
        name: "LX-N-MUSIC-PLUS",
        package_name: "cn.toside.music.mobile",
        author: "lyswhut",
        github_url: "https://github.com/lyswhut/lx-music-mobile",
        gitee_url: None,
        is_music_app: true,
    },
    OssEcoAppSpec {
        name: "PiliPlus",
        package_name: "com.example.piliplus",
        author: "bggRGjQaUbCoE",
        github_url: "https://github.com/bggRGjQaUbCoE/PiliPlus",
        gitee_url: None,
        is_music_app: false,
    },
    OssEcoAppSpec {
        name: "BYDMate",
        package_name: "io.github.bydmate",
        author: "bydmate",
        github_url: "https://github.com/bydmate/BYDMate",
        gitee_url: None,
        is_music_app: false,
    },
    OssEcoAppSpec {
        name: "Home Assistant",
        package_name: "io.homeassistant.companion.android",
        author: "home-assistant",
        github_url: "https://github.com/home-assistant/android",
        gitee_url: None,
        is_music_app: false,
    },
    OssEcoAppSpec {
        name: "LocalSend",
        package_name: "org.localsend.localsend_app",
        author: "localsend",
        github_url: "https://github.com/localsend/localsend",
        gitee_url: None,
        is_music_app: false,
    },
    OssEcoAppSpec {
        name: "Obtainium",
        package_name: "dev.imranr.obtainium",
        author: "ImranR98",
        github_url: "https://github.com/ImranR98/Obtainium",
        gitee_url: None,
        is_music_app: false,
    },
];

/// Health & keep-alive status of a single Song Ultra EV OSS ecosystem app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcoAppHealthStatus {
    pub name: String,
    pub package_name: String,
    pub installed: bool,
    pub doze_whitelisted: bool,
    pub appops_healed: bool,
    pub needs_oem_autostart_check: bool,
}

/// Aggregated BYD OSS Ecosystem Auto-Healer report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcoHealReport {
    pub active_uid: u32,
    pub apps: Vec<EcoAppHealthStatus>,
    pub netease_iot_voice_conflict: bool,
    pub voice_conflict_guidance_zh: Option<String>,
    pub oem_autostart_component: String,
    pub repaired_count: usize,
    pub audit_id: Option<String>,
}

/// Single Before/After Benchmark Lab measurement snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkSnapshot {
    pub label: String,
    pub package_name: String,
    pub cold_start_median_ms: Option<u64>,
    pub cold_start_samples_ms: Vec<u64>,
    pub gfx_info: GfxInfoStats,
    pub mem_available_kib: u64,
    pub mem_total_kib: u64,
    pub animation_scale: Option<String>,
    pub hwui_honest_note_zh: Option<String>,
}

/// Side-by-side Before/After Benchmark Lab delta.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkComparison {
    pub before: BenchmarkSnapshot,
    pub after: BenchmarkSnapshot,
    pub cold_start_delta_ms: Option<i64>,
    pub mem_available_delta_kib: i64,
    pub janky_pct_delta: Option<f32>,
    pub animation_scale_mismatch_warning_zh: Option<String>,
}

/// Exported declarative `.dilinkopt.json` car-club profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClubProfileExportResult {
    pub json: String,
    pub canonical_sha256: String,
    pub action_count: usize,
}

/// Result of importing & sanitizing a `.dilinkopt.json` car-club profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClubProfileImportResult {
    pub sanitized: SanitizedClubRecipe,
    pub applied_count: usize,
    pub audit_id: Option<String>,
}

/// Request for OTA Full Restore (AppManager-style unconditional unfreeze + stock settings).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtaRestoreRequest {
    pub packages_to_unfreeze: Vec<String>,
    pub restore_stock_settings: bool,
    pub reset_dpi: bool,
}

/// Outcome of an OTA Full Restore run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtaRestoreResult {
    pub active_uid: u32,
    pub unfrozen_packages: Vec<String>,
    pub failed_packages: Vec<(String, String)>,
    pub restored_settings: Vec<String>,
    pub audit_id: String,
}

/// Outcome of single-entry audit ledger rollback (`rollback_single_audit_entry`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SingleRollbackResult {
    pub original_audit_id: String,
    pub dry_run: bool,
    pub rollback_command: String,
    pub executed: bool,
    pub rollback_audit_id: Option<String>,
}

/// Export preset matching the 3x3 export matrix (§3.5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExportPreset {
    AuditCsvJson,
    LogsJsonlTxt,
    FullBlackboxZip,
}

/// Delivery channel matching the 3x3 export matrix (§3.5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExportChannel {
    LanQr,
    PublicDownloads,
    ShareCache,
}

/// Filter options for log export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogExportFilter {
    pub level_mask: u8,
    pub module_mask: u16,
    pub keyword: Option<String>,
}

/// Receipt returned after exporting audit ledger, logs, or streaming Black-Box `.zip`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportReceipt {
    pub output_path: String,
    pub size_bytes: u64,
    pub sha256_hex: String,
    pub redaction_counts: RedactionCounts,
    pub channel: ExportChannel,
    pub preset: ExportPreset,
    pub audit_id: Option<String>,
}

/// Receipt returned after exporting dual-format Vehicle Environment MD + JSON specs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VehicleEnvExportReceipt {
    pub json_path: String,
    pub md_path: String,
    pub payload_sha256: String,
    pub redaction_counts: RedactionCounts,
}

/// Zero-trust verification outcome for a downloaded self-upgrade APK (`PK` + pinned cert + SHA-256).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfUpgradeVerifyResult {
    pub apk_path: String,
    pub valid_zip_magic: bool,
    pub file_sha256: String,
    pub signer_cert_sha256s: Vec<String>,
    pub pinned_cert_matched: bool,
    pub file_sha256_matched: bool,
    pub verified: bool,
    pub failure_reason: Option<String>,
}

/// Outcome of cold-start self-upgrade reconciliation (`pending_self_upgrade`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfUpgradeReconcileResult {
    pub reconciled: bool,
    pub upgraded_to_version_code: Option<u32>,
    pub upgraded_to_version_name: Option<String>,
    pub temp_apk_cleaned: bool,
    pub audit_id: Option<String>,
}

/// Outcome of exporting an Obtainium tracking JSON configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObtainiumExportResult {
    pub out_path: Option<String>,
    pub app_count: usize,
    pub json: String,
    pub source_summary: Vec<(String, ReleaseSourceKind)>,
}

/// Default 15-second DPI watchdog duration matching spec §2.3 & §3.1.
pub const DEFAULT_DPI_WATCHDOG_DURATION: Duration = Duration::from_secs(15);

/// Builds default Obtainium app entries for DiLinkOpt + the 8 BYD Song Ultra EV OSS apps.
#[must_use]
pub fn default_song_ultra_obtainium_entries(
    mirror_prefix: Option<&str>,
    policy: UpdateSourcePolicy,
) -> Vec<ObtainiumAppEntry> {
    let winning_kind = match (policy, mirror_prefix) {
        (UpdateSourcePolicy::MirrorFirst5G, Some(_)) => ReleaseSourceKind::UserMirror,
        (_, Some(_)) if policy != UpdateSourcePolicy::StrictSequential => {
            ReleaseSourceKind::UserMirror
        }
        _ => ReleaseSourceKind::GithubOfficial,
    };

    let mut entries = Vec::with_capacity(BYD_OSS_ECOSYSTEM_STACK.len().saturating_add(1));
    entries.push(ObtainiumAppEntry {
        id: "io.dilinkopt.car".to_owned(),
        name: "DiLinkOpt（宋享清风）".to_owned(),
        author: "dilinkopt".to_owned(),
        github_url: "https://github.com/dilinkopt/dilinkopt".to_owned(),
        gitee_url: Some("https://gitee.com/dilinkopt/dilinkopt".to_owned()),
        winning_kind,
        mirror_prefix_used: mirror_prefix.map(str::to_owned),
        apk_filter_regex: Some("arm64-v8a".to_owned()),
    });

    for spec in BYD_OSS_ECOSYSTEM_STACK {
        entries.push(ObtainiumAppEntry {
            id: spec.package_name.to_owned(),
            name: spec.name.to_owned(),
            author: spec.author.to_owned(),
            github_url: spec.github_url.to_owned(),
            gitee_url: spec.gitee_url.map(str::to_owned),
            winning_kind,
            mirror_prefix_used: mirror_prefix.map(str::to_owned),
            apk_filter_regex: Some("arm64-v8a".to_owned()),
        });
    }

    entries
}
