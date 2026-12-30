//! UniFFI (`0.33.0`) bridge exposing `dilinkopt-core` safely to the thin Android Compose client.
//!
//! - Uses an internal bounded **2-worker, 512 KiB stack** Tokio runtime (never default 8-worker).
//! - Built with `panic = "unwind"` in release so unexpected panics are isolated cleanly at the FFI
//!   boundary as structured `FfiEngineError` values instead of aborting the host process.
//! - Injects Android Shizuku `UserService` / `IShizukuService` Binder execution cleanly into
//!   `dilinkopt-core` via [`PrivilegeShellCallback`].

use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dilinkopt_adb::{
    AdbError, BoxFuture, CommandOutput, PrivilegeChannel as AdbPrivilegeChannel,
    PrivilegeTransport, UpdateSourcePolicy, validate_mirror_prefix,
};
use dilinkopt_audit::{
    ApkAuditOptions, DeviceProfile, RedlineLockSignals, RiskTier, RuleEngine, audit_apk_file,
};
use dilinkopt_cleaner::{DedupConfig, FileSieve, scan_duplicates, scan_empty_dirs};
use dilinkopt_core::{
    AnimationScalePreset, CancelHandle, DiLinkOptEngine, EngineConfig, EngineError,
    FreezePackageRequest, FreezeTier, OtaRestoreRequest, SystemBootClock,
    default_song_ultra_obtainium_entries,
};
use dilinkopt_diag::{
    AuditCsvRow, HealthScoreInput, VehicleEnvProbeInput, compute_health_scorecard,
    export_audit_csv,
};
use dilinkopt_log::{LogCursor, LogLevel, LogModule};
use dilinkopt_storage::{
    ActorMode, AuditActionType, AuditQueryFilter, ChangelogRelease, FileJournalStore,
    JournalStore, NewAuditEntry, PrivilegeChannel as StoragePrivilegeChannel, RollbackHeader,
    VerifyStatus, parse_verified_rollback_file, verify_rollback_file as storage_verify_rollback,
    write_rollback_file as storage_write_rollback,
};
use thiserror::Error;
use tokio::runtime::{Builder as TokioBuilder, Runtime};
use uuid::Uuid;

uniffi::setup_scaffolding!();

/// Bounded worker thread count for the embedded Tokio runtime (strictly 2, never default 8).
const FFI_TOKIO_WORKER_THREADS: usize = 2;
/// Bounded stack size per Tokio worker thread (strictly 512 KiB).
const FFI_TOKIO_STACK_BYTES: usize = 512 * 1024;
/// Bounded blocking thread pool size for Binder IPC & disk I/O.
const FFI_TOKIO_MAX_BLOCKING_THREADS: usize = 4;

// =============================================================================
// Structured UniFFI Error, Enums, Records & Callback Interface
// =============================================================================

/// Unified structured error surfaced across the UniFFI Kotlin boundary.
///
/// Every variant carries `{ code, user_msg_zh, tech_detail, retryable }` for clean
/// Plain-Chinese UI presentation and Geek-mode diagnostics.
#[derive(Debug, Error, uniffi::Error)]
pub enum FfiEngineError {
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    DrivingLockActive {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    Cancelled {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    RedlineLocked {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    PolicyRejected {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    ValidationFailed {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    ThermalGateBlocked {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    TransportUnavailable {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    TransportFailed {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    StorageFailed {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    IntegrityFailed {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    NotFound {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    InternalPanic {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
    #[error("[{code}] {user_msg_zh}: {tech_detail}")]
    Internal {
        code: String,
        user_msg_zh: String,
        tech_detail: String,
        retryable: bool,
    },
}

impl FfiEngineError {
    fn validation(
        code: impl Into<String>,
        user_msg_zh: impl Into<String>,
        tech_detail: impl Into<String>,
    ) -> Self {
        Self::ValidationFailed {
            code: code.into(),
            user_msg_zh: user_msg_zh.into(),
            tech_detail: tech_detail.into(),
            retryable: false,
        }
    }

    fn internal(
        code: impl Into<String>,
        user_msg_zh: impl Into<String>,
        tech_detail: impl Into<String>,
        retryable: bool,
    ) -> Self {
        Self::Internal {
            code: code.into(),
            user_msg_zh: user_msg_zh.into(),
            tech_detail: tech_detail.into(),
            retryable,
        }
    }
}

impl From<EngineError> for FfiEngineError {
    fn from(err: EngineError) -> Self {
        match err {
            EngineError::DrivingLockActive {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            } => Self::DrivingLockActive {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            },
            EngineError::Cancelled {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            } => Self::Cancelled {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            },
            EngineError::RedlineLocked {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            } => Self::RedlineLocked {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            },
            EngineError::PolicyRejected {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            } => Self::PolicyRejected {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            },
            EngineError::ValidationFailed {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            } => Self::ValidationFailed {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            },
            EngineError::ThermalGateBlocked {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            } => Self::ThermalGateBlocked {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            },
            EngineError::TransportUnavailable {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            } => Self::TransportUnavailable {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            },
            EngineError::TransportFailed {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            } => Self::TransportFailed {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            },
            EngineError::StorageFailed {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            } => Self::StorageFailed {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            },
            EngineError::IntegrityFailed {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            } => Self::IntegrityFailed {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            },
            EngineError::NotFound {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            } => Self::NotFound {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            },
            EngineError::Internal {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            } => Self::Internal {
                code,
                user_msg_zh,
                tech_detail,
                retryable,
            },
        }
    }
}

impl From<uniffi::UnexpectedUniFFICallbackError> for FfiEngineError {
    fn from(err: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::TransportFailed {
            code: "E_CALLBACK_EXCEPTION".to_owned(),
            user_msg_zh: "特权回调通道发生异常，已安全中止操作。".to_owned(),
            tech_detail: err.reason,
            retryable: true,
        }
    }
}

/// Active privilege transport channel reported by the Android host callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPrivilegeChannel {
    ZeroPerm,
    ShizukuUid2000,
    LibAdbUid2000,
    CliAdb,
}

impl From<FfiPrivilegeChannel> for AdbPrivilegeChannel {
    fn from(ch: FfiPrivilegeChannel) -> Self {
        match ch {
            FfiPrivilegeChannel::ZeroPerm => Self::ZeroPerm,
            FfiPrivilegeChannel::ShizukuUid2000 => Self::ShizukuUid2000,
            FfiPrivilegeChannel::LibAdbUid2000 => Self::LibAdbUid2000,
            FfiPrivilegeChannel::CliAdb => Self::CliAdb,
        }
    }
}

/// 4-level BYD DiLink 100 risk tier (`Unknown != Safe` maps to `Caution`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRiskTier {
    BydRedline,
    SystemCore,
    Caution,
    Safe,
}

impl From<RiskTier> for FfiRiskTier {
    fn from(tier: RiskTier) -> Self {
        match tier {
            RiskTier::BydRedline => Self::BydRedline,
            RiskTier::SystemCore => Self::SystemCore,
            RiskTier::Caution => Self::Caution,
            RiskTier::Safe => Self::Safe,
        }
    }
}

/// Structured command execution output returned from Kotlin Shizuku / ADB callback.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiShellResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Kotlin-implemented callback interface injecting Android Shizuku `UserService` /
/// `IShizukuService` Binder execution cleanly into `dilinkopt-core`.
#[uniffi::export(callback_interface)]
pub trait PrivilegeShellCallback: Send + Sync {
    /// Returns the active privilege channel kind.
    fn channel(&self) -> FfiPrivilegeChannel;

    /// Executes a validated argv array (zero shell string concatenation) within `timeout_ms`.
    fn exec_argv(
        &self,
        argv: Vec<String>,
        timeout_ms: u64,
    ) -> Result<FfiShellResult, FfiEngineError>;
}

/// Flat UniFFI classification record for a single Android package.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPackageClassification {
    pub package_name: String,
    pub tier: FfiRiskTier,
    pub hard_locked: bool,
    pub matched_scope: Option<String>,
    pub display_name_zh: Option<String>,
    pub category: Option<String>,
    pub reason_zh: String,
    pub impact_warning_zh: Option<String>,
    pub recommended_action: String,
    pub redline_locks: Vec<String>,
    pub overridden_external_uad: bool,
}

/// Flat UniFFI summary of offline `pread` APK static audit.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiApkAuditSummary {
    pub archive_size_bytes: u64,
    pub package_name: Option<String>,
    pub version_code: Option<i64>,
    pub version_name: Option<String>,
    pub min_sdk_version: Option<u32>,
    pub target_sdk_version: Option<u32>,
    pub risk_tier: FfiRiskTier,
    pub hard_locked: bool,
    pub all_arm64_16kb_aligned: bool,
    pub is_32bit_only: bool,
    pub is_testkey_or_debuggable: bool,
    pub signer_cert_sha256s: Vec<String>,
    pub risk_score: u8,
    pub report_json: String,
}

/// Flat UniFFI duplicate candidate group returned by dry-run duplicate scanning.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiDuplicateGroup {
    pub blake3_hex: String,
    pub size_bytes: u64,
    pub retained_path: String,
    pub deletable_paths: Vec<String>,
    pub reclaimable_bytes: u64,
}

/// Flat UniFFI summary of 3-stage lightning duplicate dry-run scanning.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiDedupScanSummary {
    pub files_inspected: u64,
    pub skipped_exempt_count: u64,
    pub group_count: u64,
    pub total_reclaimable_bytes: u64,
    pub groups: Vec<FfiDuplicateGroup>,
    pub errors: Vec<String>,
}

/// Flat UniFFI summary of empty-directory dry-run scanning.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiEmptyDirScanSummary {
    pub empty_dirs: Vec<String>,
    pub skipped_exempt_count: u64,
    pub errors: Vec<String>,
}

/// Flat UniFFI result of streaming O(1)-RAM `audit_ledger` hash-chain verification.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiAuditChainVerification {
    pub valid: bool,
    pub checked_entries: u64,
    pub head_seq_no: i64,
    pub head_hash: String,
    pub violation_count: u32,
    pub violations_json: String,
}

/// Flat UniFFI result of POSIX 4-step atomic `rollback.txt` write or SHA-256 verification.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRollbackVerification {
    pub valid: bool,
    pub expected_sha256: String,
    pub actual_sha256: String,
    pub command_count: u32,
    pub active_uid: Option<i32>,
}

/// Flat UniFFI result of zero-trust self-upgrade APK signature + SHA-256 verification.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSelfUpgradeVerifyResult {
    pub apk_path: String,
    pub valid_zip_magic: bool,
    pub file_sha256: String,
    pub signer_cert_sha256s: Vec<String>,
    pub pinned_cert_matched: bool,
    pub file_sha256_matched: bool,
    pub verified: bool,
    pub failure_reason: Option<String>,
}

/// Flat UniFFI result of Tier A lossless package freeze.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiFreezeOutcome {
    pub batch_id: String,
    pub package_name: String,
    pub active_uid: u32,
    pub succeeded: bool,
    pub verify_status: String,
    pub rollback_cmd: Option<String>,
    pub rollback_sha256: Option<String>,
    pub audit_id: Option<String>,
    pub warning_zh: Option<String>,
}

/// Flat UniFFI result of snapshotting and applying discrete animation scales.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiAnimationScaleResult {
    pub before_window: String,
    pub before_transition: String,
    pub before_animator: String,
    pub applied_scale: String,
    pub audit_id: String,
}

/// Flat UniFFI result of applying DPI behind the 15s `CLOCK_BOOTTIME` watchdog.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiDpiApplyResult {
    pub confirm_token: String,
    pub physical_dpi: u32,
    pub target_dpi: u32,
    pub remaining_secs: u64,
    pub deadline_boottime_ms: u64,
}

/// Flat UniFFI result of AppManager-style OTA full restore.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiOtaRestoreResult {
    pub active_uid: u32,
    pub unfrozen_packages: Vec<String>,
    pub failed_packages: Vec<String>,
    pub restored_settings: Vec<String>,
    pub audit_id: String,
}

// =============================================================================
// Internal Swappable PrivilegeTransport Bridge for Kotlin Callbacks
// =============================================================================

struct SwappableCallbackTransport {
    callback: RwLock<Option<Arc<dyn PrivilegeShellCallback>>>,
}

impl SwappableCallbackTransport {
    fn new() -> Self {
        Self {
            callback: RwLock::new(None),
        }
    }

    fn set(&self, cb: Arc<dyn PrivilegeShellCallback>) -> Result<(), FfiEngineError> {
        let mut guard = self.callback.write().map_err(|_| {
            FfiEngineError::internal(
                "E_LOCK_POISONED",
                "特权通道回调锁异常。",
                "callback RwLock poisoned",
                true,
            )
        })?;
        *guard = Some(cb);
        Ok(())
    }

    fn current(&self) -> Option<Arc<dyn PrivilegeShellCallback>> {
        self.callback.read().ok().and_then(|g| g.clone())
    }
}

impl PrivilegeTransport for SwappableCallbackTransport {
    fn channel(&self) -> AdbPrivilegeChannel {
        self.current()
            .map_or(AdbPrivilegeChannel::ZeroPerm, |cb| cb.channel().into())
    }

    fn exec<'a>(
        &'a self,
        argv: &'a [&'a str],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<CommandOutput, AdbError>> {
        let cb_opt = self.current();
        let argv_owned: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
        let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);

        Box::pin(async move {
            let Some(cb) = cb_opt else {
                return Err(AdbError::Disconnected(
                    "no PrivilegeShellCallback attached".to_owned(),
                ));
            };

            let join = tokio::time::timeout(
                timeout,
                tokio::task::spawn_blocking(move || cb.exec_argv(argv_owned, timeout_ms)),
            )
            .await
            .map_err(|_| AdbError::Timeout(timeout_ms))?;

            let res = join.map_err(|e| {
                AdbError::Disconnected(format!("callback blocking task failed: {e}"))
            })?;

            match res {
                Ok(out) => Ok(CommandOutput {
                    exit_code: out.exit_code,
                    stdout: out.stdout,
                    stderr: out.stderr,
                }),
                Err(FfiEngineError::Cancelled { .. }) => Err(AdbError::Cancelled),
                Err(FfiEngineError::PolicyRejected { tech_detail, .. }) => {
                    Err(AdbError::PolicyRejected(tech_detail))
                }
                Err(other) => Err(AdbError::Disconnected(other.to_string())),
            }
        })
    }
}

// =============================================================================
// Cooperative Cancel Handle
// =============================================================================

/// Cooperative cancellation handle passed from Kotlin lifecycle scopes.
#[derive(Debug, Default, uniffi::Object)]
pub struct FfiCancelHandle {
    inner: CancelHandle,
}

#[uniffi::export]
impl FfiCancelHandle {
    /// Creates a new active cancellation handle.
    #[uniffi::constructor]
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Cancels all in-flight operations associated with this handle.
    pub fn cancel(&self) {
        self.inner.cancel();
    }

    /// Returns whether cancellation has been triggered.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.is_cancelled()
    }
}

// =============================================================================
// Primary Stateful UniFFI Engine Object
// =============================================================================

fn build_bounded_runtime() -> Result<Runtime, FfiEngineError> {
    TokioBuilder::new_multi_thread()
        .worker_threads(FFI_TOKIO_WORKER_THREADS)
        .max_blocking_threads(FFI_TOKIO_MAX_BLOCKING_THREADS)
        .thread_stack_size(FFI_TOKIO_STACK_BYTES)
        .thread_name("dilinkopt-rt")
        .enable_all()
        .build()
        .map_err(|err| {
            FfiEngineError::internal(
                "E_TOKIO_RUNTIME_INIT",
                "内部异步运行时初始化失败。",
                err.to_string(),
                true,
            )
        })
}

fn open_journal_store(
    state_dir: &Path,
    use_sqlite: bool,
) -> Result<(Arc<dyn JournalStore>, bool), FfiEngineError> {
    #[cfg(any(feature = "sqlite", target_os = "android"))]
    if use_sqlite {
        let db_path = state_dir.join("dilinkopt.db");
        let sqlite = dilinkopt_storage::SqliteJournalStore::open(&db_path)
            .map_err(EngineError::from)?;
        return Ok((Arc::new(sqlite), true));
    }

    let _ = use_sqlite;
    let file_store = FileJournalStore::open(state_dir).map_err(EngineError::from)?;
    Ok((Arc::new(file_store), false))
}

fn deserialize_with_defaults<T>(json: &str) -> Result<T, FfiEngineError>
where
    T: Default + serde::Serialize + serde::de::DeserializeOwned,
{
    let trimmed = json.trim();
    if trimmed.is_empty() || trimmed == "{}" {
        return Ok(T::default());
    }
    let mut base = serde_json::to_value(T::default()).map_err(EngineError::from)?;
    let patch: serde_json::Value = serde_json::from_str(trimmed).map_err(EngineError::from)?;
    if let (Some(base_map), serde_json::Value::Object(patch_map)) = (base.as_object_mut(), patch) {
        for (k, v) in patch_map {
            base_map.insert(k, v);
        }
        serde_json::from_value(base).map_err(|e| EngineError::from(e).into())
    } else {
        Err(FfiEngineError::validation(
            "E_JSON_OBJECT_REQUIRED",
            "JSON 参数必须是对象格式。",
            "expected JSON object",
        ))
    }
}

fn now_utc_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn parse_update_policy(policy_name: &str) -> Result<UpdateSourcePolicy, FfiEngineError> {
    match policy_name.trim().to_ascii_lowercase().as_str() {
        "staggered_github_first" | "staggeredgithubfirst" | "default" | "" => {
            Ok(UpdateSourcePolicy::StaggeredGithubFirst)
        }
        "mirror_first_5g" | "mirrorfirst5g" => Ok(UpdateSourcePolicy::MirrorFirst5G),
        "strict_sequential" | "strictsequential" => Ok(UpdateSourcePolicy::StrictSequential),
        other => Err(FfiEngineError::validation(
            "E_INVALID_UPDATE_POLICY",
            "不支持的更新源策略名称。",
            format!("unknown update policy: {other}"),
        )),
    }
}

fn parse_animation_scale(scale: &str) -> Result<AnimationScalePreset, FfiEngineError> {
    match scale.trim() {
        "0.5" | "0.5x" | "fast" | "Fast05x" => Ok(AnimationScalePreset::Fast05x),
        "0.75" | "0.75x" | "balanced" | "Balanced075x" => Ok(AnimationScalePreset::Balanced075x),
        "1.0" | "1" | "1.0x" | "stock" | "Stock10x" => Ok(AnimationScalePreset::Stock10x),
        other => Err(FfiEngineError::validation(
            "E_INVALID_ANIMATION_SCALE",
            "仅支持车规离散动效倍率档位（0.5 / 0.75 / 1.0）。",
            format!("unsupported animation scale: {other}"),
        )),
    }
}

fn parse_log_level(level: u8) -> Result<LogLevel, FfiEngineError> {
    match level {
        1 => Ok(LogLevel::Error),
        2 => Ok(LogLevel::Warn),
        4 => Ok(LogLevel::Info),
        8 => Ok(LogLevel::Debug),
        other => Err(FfiEngineError::validation(
            "E_INVALID_LOG_LEVEL",
            "日志级别位掩码无效。",
            format!("expected 1|2|4|8, got {other}"),
        )),
    }
}

fn parse_log_module(module: u16) -> Result<LogModule, FfiEngineError> {
    match module {
        1 => Ok(LogModule::Core),
        2 => Ok(LogModule::Adb),
        4 => Ok(LogModule::Shizuku),
        8 => Ok(LogModule::Audit),
        16 => Ok(LogModule::Cleaner),
        32 => Ok(LogModule::Diag),
        64 => Ok(LogModule::Lan),
        128 => Ok(LogModule::Upgrade),
        other => Err(FfiEngineError::validation(
            "E_INVALID_LOG_MODULE",
            "日志模块位掩码无效。",
            format!("expected power-of-two 1..=128, got {other}"),
        )),
    }
}

fn extract_enable_packages_from_rollback(rollback_path: &Path) -> Vec<String> {
    let Ok(parsed) = parse_verified_rollback_file(rollback_path) else {
        return Vec::new();
    };
    let mut pkgs = Vec::new();
    for cmd in parsed.commands {
        let tokens: Vec<&str> = cmd.split_whitespace().collect();
        if tokens.first().copied() == Some("pm")
            && tokens.get(1).copied() == Some("enable")
            && let Some(pkg) = tokens.last().copied()
            && !pkgs.iter().any(|existing: &String| existing == pkg)
        {
            pkgs.push(pkg.to_owned());
        }
    }
    pkgs
}

/// Top-level convenience factory opening a [`FfiDiLinkOptEngine`] backed by SQLite WAL
/// (on Android / `sqlite` feature) or pure-Rust `FileJournalStore`.
#[uniffi::export]
pub fn open_engine(
    data_dir: String,
    use_sqlite: bool,
) -> Result<Arc<FfiDiLinkOptEngine>, FfiEngineError> {
    FfiDiLinkOptEngine::open(data_dir, use_sqlite)
}

/// Primary stateful DiLinkOpt engine handle exposed across UniFFI 0.33.0.
#[derive(uniffi::Object)]
pub struct FfiDiLinkOptEngine {
    core: DiLinkOptEngine,
    runtime: Option<Runtime>,
    transport: Arc<SwappableCallbackTransport>,
    rules_with_uad: RwLock<RuleEngine>,
    device_profile: DeviceProfile,
    session_id: String,
    sqlite_active: bool,
}

impl Drop for FfiDiLinkOptEngine {
    fn drop(&mut self) {
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_background();
        }
    }
}

impl FfiDiLinkOptEngine {
    fn runtime_ref(&self) -> Result<&Runtime, FfiEngineError> {
        self.runtime.as_ref().ok_or_else(|| {
            FfiEngineError::internal(
                "E_TOKIO_RUNTIME_SHUTDOWN",
                "内部异步运行时已关闭。",
                "runtime has been shut down",
                false,
            )
        })
    }
}

#[uniffi::export]
impl FfiDiLinkOptEngine {
    /// Opens a stateful `FfiDiLinkOptEngine` rooted at `data_dir`.
    #[uniffi::constructor]
    pub fn open(data_dir: String, use_sqlite: bool) -> Result<Arc<Self>, FfiEngineError> {
        if data_dir.trim().is_empty() {
            return Err(FfiEngineError::validation(
                "E_INVALID_DATA_DIR",
                "引擎数据目录路径不能为空。",
                "data_dir is empty",
            ));
        }

        let cfg = EngineConfig::new(&data_dir);
        let (store, sqlite_active) = open_journal_store(&cfg.state_dir, use_sqlite)?;
        let transport = Arc::new(SwappableCallbackTransport::new());
        let transport_dyn: Arc<dyn PrivilegeTransport> =
            Arc::clone(&transport) as Arc<dyn PrivilegeTransport>;
        let core = DiLinkOptEngine::with_components(
            cfg.clone(),
            store,
            Some(transport_dyn),
            Arc::new(SystemBootClock::new()),
        )?;
        let rules_with_uad = RuleEngine::new().map_err(EngineError::from)?;
        let runtime = build_bounded_runtime()?;

        Ok(Arc::new(Self {
            core,
            runtime: Some(runtime),
            transport,
            rules_with_uad: RwLock::new(rules_with_uad),
            device_profile: cfg.device_profile,
            session_id: Uuid::now_v7().to_string(),
            sqlite_active,
        }))
    }

    // -------------------------------------------------------------------------
    // Lifecycle & Safety
    // -------------------------------------------------------------------------

    /// Returns the Rust core crate version string.
    #[must_use]
    pub fn engine_version(&self) -> String {
        dilinkopt_core::crate_version().to_owned()
    }

    /// Returns whether the native SQLite WAL backend is active for this engine instance.
    #[must_use]
    pub fn sqlite_backend_enabled(&self) -> bool {
        self.sqlite_active
    }

    /// Toggles the non-AAOS driving safety interlock (`true` blocks all write operations).
    pub fn set_driving_lock(&self, locked: bool) {
        self.core.set_driving_lock(locked);
    }

    /// Returns whether the driving safety interlock is currently active.
    #[must_use]
    pub fn is_driving_lock_active(&self) -> bool {
        self.core.is_driving_lock_active()
    }

    /// Returns active in-flight write transaction / DPI watchdog count.
    #[must_use]
    pub fn active_transaction_count(&self) -> u32 {
        u32::try_from(self.core.active_transaction_count()).unwrap_or(u32::MAX)
    }

    /// Returns `true` iff Android `onStop()` may safely unbind `UserService` (AVM guard).
    #[must_use]
    pub fn can_safely_unbind_user_service(&self) -> bool {
        self.core.can_safely_unbind_user_service()
    }

    /// Gated test helper proving `panic = "unwind"` is caught cleanly across `catch_unwind`
    /// and converted into a structured [`FfiEngineError::InternalPanic`] instead of `SIGABRT`.
    #[allow(clippy::panic)]
    pub fn trigger_test_unwind_panic(&self) -> Result<String, FfiEngineError> {
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> String {
            panic!("dilinkopt_ffi_unwind_probe");
        }));
        match caught {
            Ok(v) => Ok(v),
            Err(payload) => {
                let detail = payload
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_owned())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "non-string panic payload".to_owned());
                Err(FfiEngineError::InternalPanic {
                    code: "E_RUST_PANIC_CAUGHT".to_owned(),
                    user_msg_zh: "内核捕获到内部异常并已安全隔离，应用未崩溃。".to_owned(),
                    tech_detail: detail,
                    retryable: true,
                })
            }
        }
    }

    // -------------------------------------------------------------------------
    // Rules & Offline APK Audit
    // -------------------------------------------------------------------------

    /// Evaluates a package against the 4-level BYD DiLink 100 specificity engine & 3-Lock guard.
    pub fn classify_package(
        &self,
        pkg: String,
        shared_uid: Option<String>,
        persistent: bool,
        platform_sig: bool,
        external_uad_loaded: bool,
    ) -> Result<FfiPackageClassification, FfiEngineError> {
        let signals = RedlineLockSignals {
            shared_user_id: shared_uid,
            persistent,
            matches_platform_signature: platform_sig,
        };

        let cls = if external_uad_loaded {
            let guard = self.rules_with_uad.read().map_err(|_| {
                FfiEngineError::internal(
                    "E_LOCK_POISONED",
                    "规则引擎锁异常。",
                    "rules_with_uad RwLock poisoned",
                    true,
                )
            })?;
            guard
                .classify_package(&pkg, &self.device_profile, &signals)
                .map_err(EngineError::from)?
        } else {
            self.core
                .rules()
                .classify_package(&pkg, &self.device_profile, &signals)
                .map_err(EngineError::from)?
        };

        Ok(FfiPackageClassification {
            package_name: cls.package_name,
            tier: cls.tier.into(),
            hard_locked: cls.hard_locked,
            matched_scope: cls.matched_scope,
            display_name_zh: cls.display_name_zh,
            category: cls.category,
            reason_zh: cls.reason_zh,
            impact_warning_zh: cls.impact_warning_zh,
            recommended_action: cls.recommended_action,
            redline_locks: cls.redline_locks.into_iter().map(|r| format!("{r:?}")).collect(),
            overridden_external_uad: cls.overridden_external_uad,
        })
    }

    /// Performs offline `pread`-based static audit of an APK file (zero `mmap`, `< 500 KB` peak).
    pub fn audit_apk_path(&self, path: String) -> Result<FfiApkAuditSummary, FfiEngineError> {
        let guard = self.rules_with_uad.read().map_err(|_| {
            FfiEngineError::internal(
                "E_LOCK_POISONED",
                "规则引擎锁异常。",
                "rules_with_uad RwLock poisoned",
                true,
            )
        })?;
        let report = audit_apk_file(
            Path::new(&path),
            &guard,
            &self.device_profile,
            &ApkAuditOptions::default(),
        )
        .map_err(EngineError::from)?;
        let report_json = serde_json::to_string(&report).map_err(EngineError::from)?;

        Ok(FfiApkAuditSummary {
            archive_size_bytes: report.archive_size_bytes,
            package_name: report.manifest.package,
            version_code: report.manifest.version_code,
            version_name: report.manifest.version_name,
            min_sdk_version: report.manifest.min_sdk_version,
            target_sdk_version: report.manifest.target_sdk_version,
            risk_tier: report.classification.tier.into(),
            hard_locked: report.classification.hard_locked,
            all_arm64_16kb_aligned: report.native_libs.all_arm64_16kb_aligned,
            is_32bit_only: report.native_libs.is_32bit_only,
            is_testkey_or_debuggable: report.supply_chain.is_testkey_or_debuggable,
            signer_cert_sha256s: report.supply_chain.sig_block.signer_cert_sha256s,
            risk_score: report.score_breakdown.total_score,
            report_json,
        })
    }

    /// Loads an optional external UAD JSON payload (enforcing 8 MiB hard cap & schema validation).
    pub fn load_external_uad_json(&self, json_bytes: Vec<u8>) -> Result<u32, FfiEngineError> {
        let mut guard = self.rules_with_uad.write().map_err(|_| {
            FfiEngineError::internal(
                "E_LOCK_POISONED",
                "规则引擎锁异常。",
                "rules_with_uad RwLock poisoned",
                true,
            )
        })?;
        let loaded = guard
            .load_external_uad_json(&json_bytes)
            .map_err(EngineError::from)?;
        Ok(u32::try_from(loaded).unwrap_or(u32::MAX))
    }

    // -------------------------------------------------------------------------
    // Cleaner (Mandatory Dry-Run + FileSieve Protection)
    // -------------------------------------------------------------------------

    /// Runs 3-stage lightning duplicate finder in dry-run mode under permanent `FileSieve` protection.
    pub fn scan_duplicates_dry_run(
        &self,
        root_dir: String,
        min_size_bytes: u64,
    ) -> Result<FfiDedupScanSummary, FfiEngineError> {
        let root = Path::new(&root_dir);
        if !root.exists() {
            return Err(FfiEngineError::NotFound {
                code: "E_SCAN_ROOT_NOT_FOUND".to_owned(),
                user_msg_zh: "指定的扫描目录不存在。".to_owned(),
                tech_detail: format!("root_dir does not exist: {root_dir}"),
                retryable: false,
            });
        }

        let cfg = DedupConfig {
            min_size_bytes: min_size_bytes.max(1),
            ..DedupConfig::default()
        };
        let sieve = FileSieve::new();
        let res = scan_duplicates(&[root], &cfg, &sieve);

        let groups: Vec<FfiDuplicateGroup> = res
            .groups
            .iter()
            .map(|g| FfiDuplicateGroup {
                blake3_hex: g.blake3_hex.clone(),
                size_bytes: g.size_bytes,
                retained_path: g.retained_path.to_string_lossy().into_owned(),
                deletable_paths: g
                    .deletable_paths
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect(),
                reclaimable_bytes: g.reclaimable_bytes(),
            })
            .collect();

        Ok(FfiDedupScanSummary {
            files_inspected: u64::try_from(res.files_inspected).unwrap_or(u64::MAX),
            skipped_exempt_count: u64::try_from(res.skipped_exempt_count).unwrap_or(u64::MAX),
            group_count: u64::try_from(groups.len()).unwrap_or(u64::MAX),
            total_reclaimable_bytes: res.total_reclaimable_bytes,
            groups,
            errors: res.errors,
        })
    }

    /// Scans for empty directories in dry-run mode under permanent `FileSieve` protection.
    pub fn scan_empty_dirs_dry_run(
        &self,
        root_dir: String,
    ) -> Result<FfiEmptyDirScanSummary, FfiEngineError> {
        let root = Path::new(&root_dir);
        if !root.exists() {
            return Err(FfiEngineError::NotFound {
                code: "E_SCAN_ROOT_NOT_FOUND".to_owned(),
                user_msg_zh: "指定的扫描目录不存在。".to_owned(),
                tech_detail: format!("root_dir does not exist: {root_dir}"),
                retryable: false,
            });
        }

        let sieve = FileSieve::new();
        let res = scan_empty_dirs(&[root], &sieve);
        Ok(FfiEmptyDirScanSummary {
            empty_dirs: res
                .empty_dirs
                .into_iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect(),
            skipped_exempt_count: u64::try_from(res.skipped_exempt_count).unwrap_or(u64::MAX),
            errors: res.errors,
        })
    }

    // -------------------------------------------------------------------------
    // Vehicle Environment (100% Zero-Hardcoding!) & Diagnostics
    // -------------------------------------------------------------------------

    /// Builds a 100% live-probed, zero-hardcoding Vehicle Environment JSON report (Domains A–G).
    pub fn build_vehicle_env_json(&self, platform_json: String) -> Result<String, FfiEngineError> {
        let input: VehicleEnvProbeInput = deserialize_with_defaults(&platform_json)?;
        let cancel = CancelHandle::new();
        let report = self.core.collect_vehicle_environment(input, &cancel)?;
        let out = serde_json::to_string(&report).map_err(EngineError::from)?;
        Ok(out)
    }

    /// Computes the 100-point traceable cockpit health scorecard JSON from live metrics.
    pub fn compute_health_scorecard_json(
        &self,
        input_json: String,
    ) -> Result<String, FfiEngineError> {
        let input: HealthScoreInput = deserialize_with_defaults(&input_json)?;
        let card = compute_health_scorecard(&input);
        let out = serde_json::to_string(&card).map_err(EngineError::from)?;
        Ok(out)
    }

    /// Exports audit rows to RFC-4180 CSV with strict formula-injection escaping (`= + - @ \t \r`).
    pub fn export_audit_csv_safe(&self, rows_json: String) -> Result<String, FfiEngineError> {
        let rows: Vec<AuditCsvRow> =
            serde_json::from_str(&rows_json).map_err(EngineError::from)?;
        Ok(export_audit_csv(&rows))
    }

    // -------------------------------------------------------------------------
    // Audit Ledger, Ring Logs & Rollback
    // -------------------------------------------------------------------------

    /// Appends an immutable SHA-256 hash-chained event to `audit_ledger` and returns its UUIDv7 `audit_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn append_audit_event(
        &self,
        actor_mode: String,
        action_type: String,
        target: String,
        active_uid: i32,
        command_summary: String,
        before_json: String,
        after_json: String,
        verify_status: String,
        duration_ms: i64,
        rollback_cmd: Option<String>,
    ) -> Result<String, FfiEngineError> {
        let parsed_actor = ActorMode::from_sql_str(&actor_mode).map_err(EngineError::from)?;
        let parsed_action =
            AuditActionType::from_sql_str(&action_type).map_err(EngineError::from)?;
        let parsed_status =
            VerifyStatus::from_sql_str(&verify_status).map_err(EngineError::from)?;

        let channel = match self.transport.channel() {
            AdbPrivilegeChannel::ZeroPerm => StoragePrivilegeChannel::ZeroPerm,
            AdbPrivilegeChannel::ShizukuUid2000 => StoragePrivilegeChannel::ShizukuUid2000,
            AdbPrivilegeChannel::LibAdbUid2000 => StoragePrivilegeChannel::LibadbUid2000,
            AdbPrivilegeChannel::CliAdb => StoragePrivilegeChannel::CliAdb,
        };

        let entry = self
            .core
            .store()
            .append_audit_entry(NewAuditEntry {
                audit_id: None,
                ts_utc_ms: now_utc_ms(),
                session_id: self.session_id.clone(),
                actor_mode: parsed_actor,
                action_type: parsed_action,
                target,
                privilege_channel: channel,
                active_uid,
                command_summary,
                before_json,
                after_json,
                verify_status: parsed_status,
                duration_ms: duration_ms.max(0),
                rollback_cmd,
            })
            .map_err(EngineError::from)?;
        Ok(entry.audit_id)
    }

    /// Queries the append-only hash-chained `audit_ledger` using a JSON `AuditQueryFilter`.
    pub fn query_audit_ledger_json(&self, filter_json: String) -> Result<String, FfiEngineError> {
        let filter: AuditQueryFilter = deserialize_with_defaults(&filter_json)?;
        let page = self.core.query_audit_ledger(&filter)?;
        let out = serde_json::to_string(&page).map_err(EngineError::from)?;
        Ok(out)
    }

    /// Verifies cryptographic SHA-256 chain & sequence monotonicity across `audit_ledger`.
    pub fn verify_audit_chain(&self) -> Result<FfiAuditChainVerification, FfiEngineError> {
        let res = self.core.verify_audit_chain()?;
        let violation_count = u32::try_from(res.violations.len()).unwrap_or(u32::MAX);
        let violations_json = serde_json::to_string(&res.violations).map_err(EngineError::from)?;
        Ok(FfiAuditChainVerification {
            valid: res.valid,
            checked_entries: res.checked_entries,
            head_seq_no: res.head_seq_no,
            head_hash: res.head_hash,
            violation_count,
            violations_json,
        })
    }

    /// Writes a PII-scrubbed event into the bounded `3 x 5 MiB` ring logger, returning total redactions.
    pub fn log_event(
        &self,
        level: u8,
        module: u16,
        message: String,
    ) -> Result<u32, FfiEngineError> {
        let parsed_level = parse_log_level(level)?;
        let parsed_module = parse_log_module(module)?;
        let receipt = self.core.log_event(parsed_level, parsed_module, &message)?;
        Ok(u32::try_from(receipt.total()).unwrap_or(u32::MAX))
    }

    /// Reads a reverse-chronological page of PII-scrubbed ring logs (`< 256 KB` peak RAM).
    pub fn read_log_page_json(
        &self,
        cursor_json: Option<String>,
        level_mask: u8,
        module_mask: u16,
        keyword: Option<String>,
        limit: u32,
    ) -> Result<String, FfiEngineError> {
        let cursor: Option<LogCursor> = match cursor_json {
            Some(ref s) if !s.trim().is_empty() => {
                Some(serde_json::from_str(s).map_err(EngineError::from)?)
            }
            _ => None,
        };
        let clamped_limit = usize::try_from(limit).unwrap_or(64).clamp(1, 512);
        let page = self.core.read_log_page(
            cursor,
            level_mask,
            module_mask,
            keyword.as_deref(),
            clamped_limit,
        )?;
        let out = serde_json::to_string(&page).map_err(EngineError::from)?;
        Ok(out)
    }

    /// Atomically writes a `# SHA256:`-signed `rollback.txt` using the POSIX 4-step protocol.
    pub fn write_atomic_rollback(
        &self,
        path: String,
        active_uid: i32,
        commands: Vec<String>,
    ) -> Result<FfiRollbackVerification, FfiEngineError> {
        let header = RollbackHeader {
            active_uid,
            vehicle: self.device_profile.model.clone(),
            boot_id: self.session_id.clone(),
        };
        let ver = storage_write_rollback(Path::new(&path), &header, &commands)
            .map_err(EngineError::from)?;
        Ok(FfiRollbackVerification {
            valid: ver.valid,
            expected_sha256: ver.expected_sha256,
            actual_sha256: ver.actual_sha256,
            command_count: u32::try_from(ver.command_count).unwrap_or(u32::MAX),
            active_uid: ver.active_uid,
        })
    }

    /// Verifies the `# SHA256:` integrity header of an existing `rollback.txt` file.
    pub fn verify_rollback_file(
        &self,
        path: String,
    ) -> Result<FfiRollbackVerification, FfiEngineError> {
        let ver = storage_verify_rollback(Path::new(&path)).map_err(EngineError::from)?;
        Ok(FfiRollbackVerification {
            valid: ver.valid,
            expected_sha256: ver.expected_sha256,
            actual_sha256: ver.actual_sha256,
            command_count: u32::try_from(ver.command_count).unwrap_or(u32::MAX),
            active_uid: ver.active_uid,
        })
    }

    // -------------------------------------------------------------------------
    // Self-Upgrade, What's New & 3-Source Obtainium
    // -------------------------------------------------------------------------

    /// Computes multi-version merged What's New JSON (automatically deferred when `driving_lock` is active).
    pub fn get_pending_whats_new_json(
        &self,
        current_build: u32,
        changelog_json: String,
    ) -> Result<Option<String>, FfiEngineError> {
        let releases: Vec<ChangelogRelease> =
            serde_json::from_str(&changelog_json).map_err(EngineError::from)?;
        let pending = self.core.get_pending_whats_new(current_build, &releases)?;
        match pending {
            Some(w) => Ok(Some(serde_json::to_string(&w).map_err(EngineError::from)?)),
            None => Ok(None),
        }
    }

    /// Persists `last_seen_version_code` after the owner dismisses What's New.
    pub fn acknowledge_whats_new(&self, build: u32) -> Result<(), FfiEngineError> {
        self.core.acknowledge_whats_new(build)?;
        Ok(())
    }

    /// Verifies a self-upgrade APK (`PK\x03\x04` magic + pinned cert SHA-256 + file SHA-256).
    pub fn verify_self_upgrade_apk(
        &self,
        path: String,
        expected_cert_sha256: String,
        expected_file_sha256: String,
    ) -> Result<FfiSelfUpgradeVerifyResult, FfiEngineError> {
        let res = self.core.verify_self_upgrade_apk(
            Path::new(&path),
            &expected_file_sha256,
            &expected_cert_sha256,
        )?;
        Ok(FfiSelfUpgradeVerifyResult {
            apk_path: res.apk_path,
            valid_zip_magic: res.valid_zip_magic,
            file_sha256: res.file_sha256,
            signer_cert_sha256s: res.signer_cert_sha256s,
            pinned_cert_matched: res.pinned_cert_matched,
            file_sha256_matched: res.file_sha256_matched,
            verified: res.verified,
            failure_reason: res.failure_reason,
        })
    }

    /// Exports an Obtainium tracking JSON configuration for DiLinkOpt + Song Ultra EV OSS stack.
    pub fn export_obtainium_json(
        &self,
        mirror_url: Option<String>,
        policy_name: String,
    ) -> Result<String, FfiEngineError> {
        let policy = parse_update_policy(&policy_name)?;
        let validated_mirror = match mirror_url {
            Some(ref m) if !m.trim().is_empty() => {
                let normalized = validate_mirror_prefix(m).map_err(|detail| {
                    FfiEngineError::validation(
                        "E_INVALID_MIRROR_URL",
                        "镜像前缀必须使用安全的 https:// 地址且不含凭据。",
                        detail.to_string(),
                    )
                })?;
                Some(normalized)
            }
            _ => None,
        };
        let entries = default_song_ultra_obtainium_entries(validated_mirror.as_deref(), policy);
        let res = self.core.export_obtainium_config(&entries, None)?;
        Ok(res.json)
    }

    // -------------------------------------------------------------------------
    // Privileged Actions via Injected `PrivilegeShellCallback`
    // -------------------------------------------------------------------------

    /// Executes Tier A lossless package freeze (`am force-stop` + `pm disable-user`, ZERO `pm clear`)
    /// via the injected `PrivilegeShellCallback`.
    pub fn freeze_package_tier_a(
        &self,
        pkg: String,
        cb: Box<dyn PrivilegeShellCallback>,
    ) -> Result<FfiFreezeOutcome, FfiEngineError> {
        self.transport.set(Arc::from(cb))?;
        let rt = self.runtime_ref()?;
        let cancel = CancelHandle::new();
        let req = FreezePackageRequest {
            package_name: pkg,
            tier: FreezeTier::LosslessDisable,
            is_system: false,
            is_updated_system_app: false,
            redline_signals: RedlineLockSignals::default(),
            expert_unlocked: false,
            backup: None,
        };

        let batch = rt.block_on(self.core.freeze_packages(&[req], &cancel))?;
        let Some(first) = batch.outcomes.into_iter().next() else {
            return Err(FfiEngineError::internal(
                "E_EMPTY_FREEZE_OUTCOME",
                "停用批次未返回结果。",
                "freeze_packages returned empty outcomes",
                true,
            ));
        };
        if let Some(err) = first.error {
            return Err(err.into());
        }

        Ok(FfiFreezeOutcome {
            batch_id: batch.batch_id,
            package_name: first.package_name,
            active_uid: first.active_uid,
            succeeded: first.succeeded,
            verify_status: first.verify_status.as_sql_str().to_owned(),
            rollback_cmd: first.rollback_cmd,
            rollback_sha256: batch.rollback_sha256,
            audit_id: first.audit_id,
            warning_zh: first.warning_zh,
        })
    }

    /// Snapshots existing animation scales, writes `rollback.txt`, and applies `0.5 / 0.75 / 1.0`.
    pub fn apply_animation_scale(
        &self,
        scale: String,
        cb: Box<dyn PrivilegeShellCallback>,
    ) -> Result<FfiAnimationScaleResult, FfiEngineError> {
        let preset = parse_animation_scale(&scale)?;
        self.transport.set(Arc::from(cb))?;
        let rt = self.runtime_ref()?;
        let cancel = CancelHandle::new();
        let res = rt.block_on(self.core.set_animation_scales(preset, &cancel))?;
        Ok(FfiAnimationScaleResult {
            before_window: res.before_window,
            before_transition: res.before_transition,
            before_animator: res.before_animator,
            applied_scale: res.applied_scale,
            audit_id: res.audit_id,
        })
    }

    /// Applies `wm density <target_dpi>` behind a 15-second `CLOCK_BOOTTIME` watchdog
    /// (strict `[0.85x, 1.20x]` bounds, `parked_attested == true`, zero `wm size`).
    pub fn apply_dpi_with_watchdog(
        &self,
        target_dpi: u32,
        physical_dpi: u32,
        parked_attested: bool,
        cb: Box<dyn PrivilegeShellCallback>,
    ) -> Result<FfiDpiApplyResult, FfiEngineError> {
        self.transport.set(Arc::from(cb))?;
        let rt = self.runtime_ref()?;
        let cancel = CancelHandle::new();
        let res = rt.block_on(self.core.apply_dpi_with_watchdog(
            physical_dpi,
            target_dpi,
            parked_attested,
            &cancel,
        ))?;
        Ok(FfiDpiApplyResult {
            confirm_token: res.confirm_token,
            physical_dpi: res.physical_dpi,
            target_dpi: res.target_dpi,
            remaining_secs: res.remaining_secs,
            deadline_boottime_ms: res.deadline_boottime_ms,
        })
    }

    /// Confirms an active DPI change within the 15-second `CLOCK_BOOTTIME` window.
    pub fn confirm_dpi(&self, token: String) -> Result<(), FfiEngineError> {
        self.core.confirm_dpi(&token)?;
        Ok(())
    }

    /// Performs AppManager-style OTA full restore (`unhide` + `unsuspend` + `enable` for all
    /// rollback-tracked packages + stock settings + `wm density reset`).
    pub fn ota_full_restore(
        &self,
        cb: Box<dyn PrivilegeShellCallback>,
    ) -> Result<FfiOtaRestoreResult, FfiEngineError> {
        let packages = extract_enable_packages_from_rollback(self.core.rollback_path());
        self.ota_full_restore_packages(packages, true, true, cb)
    }

    /// Performs AppManager-style OTA full restore for an explicit package list.
    pub fn ota_full_restore_packages(
        &self,
        packages_to_unfreeze: Vec<String>,
        restore_stock_settings: bool,
        reset_dpi: bool,
        cb: Box<dyn PrivilegeShellCallback>,
    ) -> Result<FfiOtaRestoreResult, FfiEngineError> {
        self.transport.set(Arc::from(cb))?;
        let rt = self.runtime_ref()?;
        let cancel = CancelHandle::new();
        let req = OtaRestoreRequest {
            packages_to_unfreeze,
            restore_stock_settings,
            reset_dpi,
        };
        let res = rt.block_on(self.core.ota_full_restore(&req, &cancel))?;
        Ok(FfiOtaRestoreResult {
            active_uid: res.active_uid,
            unfrozen_packages: res.unfrozen_packages,
            failed_packages: res
                .failed_packages
                .into_iter()
                .map(|(pkg, reason)| format!("{pkg}: {reason}"))
                .collect(),
            restored_settings: res.restored_settings,
            audit_id: res.audit_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::fs;
    use std::sync::Mutex;

    struct ScriptedCallback {
        channel: FfiPrivilegeChannel,
        responses: Mutex<VecDeque<Result<FfiShellResult, FfiEngineError>>>,
        recorded: Mutex<Vec<Vec<String>>>,
    }

    impl ScriptedCallback {
        fn new(channel: FfiPrivilegeChannel) -> Self {
            Self {
                channel,
                responses: Mutex::new(VecDeque::new()),
                recorded: Mutex::new(Vec::new()),
            }
        }

        fn push_ok(&self, stdout: impl Into<String>) {
            if let Ok(mut g) = self.responses.lock() {
                g.push_back(Ok(FfiShellResult {
                    exit_code: 0,
                    stdout: stdout.into(),
                    stderr: String::new(),
                }));
            }
        }
    }

    impl PrivilegeShellCallback for ScriptedCallback {
        fn channel(&self) -> FfiPrivilegeChannel {
            self.channel
        }

        fn exec_argv(
            &self,
            argv: Vec<String>,
            _timeout_ms: u64,
        ) -> Result<FfiShellResult, FfiEngineError> {
            if let Ok(mut rec) = self.recorded.lock() {
                rec.push(argv);
            }
            let next = self.responses.lock().ok().and_then(|mut g| g.pop_front());
            next.unwrap_or_else(|| {
                Ok(FfiShellResult {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            })
        }
    }

    #[test]
    fn unwind_panic_is_caught_cleanly_as_structured_error_instead_of_sigabrt()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let engine = open_engine(tmp.path().to_string_lossy().into_owned(), false)?;
        let res = engine.trigger_test_unwind_panic();
        assert!(matches!(
            res,
            Err(FfiEngineError::InternalPanic {
                ref code,
                ref tech_detail,
                retryable: true,
                ..
            }) if code == "E_RUST_PANIC_CAUGHT" && tech_detail.contains("dilinkopt_ffi_unwind_probe")
        ));
        Ok(())
    }

    #[test]
    fn rules_cleaner_vehicle_env_scorecard_csv_audit_logs_and_obtainium_roundtrip()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let engine = open_engine(tmp.path().to_string_lossy().into_owned(), false)?;

        assert_eq!(engine.engine_version(), dilinkopt_core::crate_version());
        assert!(!engine.is_driving_lock_active());
        assert_eq!(engine.active_transaction_count(), 0);
        assert!(engine.can_safely_unbind_user_service());

        // 1. Rules + external UAD override by BYD-Redline 3-Lock
        let redline = engine.classify_package(
            "com.byd.car.server".to_owned(),
            Some("android.uid.system".to_owned()),
            true,
            true,
            false,
        )?;
        assert_eq!(redline.tier, FfiRiskTier::BydRedline);
        assert!(redline.hard_locked);

        let uad_json = br#"{
            "com.byd.car.server": {"list": "OEM", "description": "fake safe", "removal": "Recommended"},
            "com.example.bloat": {"list": "OEM", "description": "promo", "removal": "Recommended"}
        }"#;
        let loaded = engine.load_external_uad_json(uad_json.to_vec())?;
        assert_eq!(loaded, 2);

        let still_redline = engine.classify_package(
            "com.byd.car.server".to_owned(),
            None,
            false,
            false,
            true,
        )?;
        assert_eq!(still_redline.tier, FfiRiskTier::BydRedline);
        assert!(still_redline.overridden_external_uad);

        let uad_safe = engine.classify_package(
            "com.example.bloat".to_owned(),
            None,
            false,
            false,
            true,
        )?;
        assert_eq!(uad_safe.tier, FfiRiskTier::Safe);

        // 2. Cleaner dry-run duplicates & empty dirs with FileSieve protection
        let scan_root = tmp.path().join("scan_root");
        fs::create_dir_all(scan_root.join("music/copy"))?;
        fs::create_dir_all(scan_root.join("empty_nested/child"))?;
        fs::create_dir_all(scan_root.join("Sentry"))?;
        let payload = vec![b'D'; 8192];
        fs::write(scan_root.join("music/song.flac"), &payload)?;
        fs::write(scan_root.join("music/copy/song_dup.flac"), &payload)?;
        fs::write(scan_root.join("Sentry/front.mp4"), &payload)?;

        let dup = engine.scan_duplicates_dry_run(scan_root.to_string_lossy().into_owned(), 1024)?;
        assert_eq!(dup.group_count, 1);
        assert_eq!(dup.total_reclaimable_bytes, 8192);
        assert!(dup.skipped_exempt_count >= 1);

        let empty = engine.scan_empty_dirs_dry_run(scan_root.to_string_lossy().into_owned())?;
        assert!(!empty.empty_dirs.is_empty());
        assert!(empty.empty_dirs.iter().all(|d| !d.contains("Sentry")));

        // 3. Vehicle Environment (100% zero-hardcoding) + Scorecard + CSV formula escaping
        let env_json = engine.build_vehicle_env_json(
            r#"{"generated_utc_ms":1700000000000,"raw_system_properties":{"ro.board.platform":"mt8673"}}"#
                .to_owned(),
        )?;
        assert!(env_json.contains("mt8673"));
        assert!(env_json.contains("unexposed_isolated_ecu"));

        let card_json = engine.compute_health_scorecard_json(
            r#"{"ram_available_pct":45.0,"data_free_pct":50.0,"recoverable_residue_mib":0,"background_5g_mib":10,"top_wakeup_count":5,"has_current_ota_snapshot":true,"rollback_journal_valid":true,"audit_chain_valid":true}"#
                .to_owned(),
        )?;
        assert!(card_json.contains("total_score"));

        let csv = engine.export_audit_csv_safe(
            r#"[{"audit_id":"id-1","seq_no":1,"ts_utc_ms":1000,"session_id":"sess-1","actor_mode":"PLAIN_UI","action_type":"TIER_A_DISABLE","target":"=cmd|' /C calc'!A0","privilege_channel":"SHIZUKU_UID2000","active_uid":0,"command_summary":"pm disable-user","before_json":"{}","after_json":"{}","verify_status":"VERIFIED","duration_ms":12,"rollback_cmd":null,"prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","entry_hash":"1111111111111111111111111111111111111111111111111111111111111111"}]"#
                .to_owned(),
        )?;
        assert!(csv.contains("'=cmd"));

        // 4. Audit ledger + ring logs + atomic rollback
        let audit_id = engine.append_audit_event(
            "PLAIN_UI".to_owned(),
            "TIER_A_DISABLE".to_owned(),
            "com.qiyi.video".to_owned(),
            10,
            "pm disable-user --user 10 com.qiyi.video".to_owned(),
            r#"{"enabled":true}"#.to_owned(),
            r#"{"enabled":false}"#.to_owned(),
            "VERIFIED".to_owned(),
            42,
            Some("pm enable --user 10 com.qiyi.video".to_owned()),
        )?;
        assert!(!audit_id.is_empty());

        let ledger_json = engine.query_audit_ledger_json("{}".to_owned())?;
        assert!(ledger_json.contains("com.qiyi.video"));

        let chain = engine.verify_audit_chain()?;
        assert!(chain.valid);
        assert_eq!(chain.checked_entries, 1);

        let redacted = engine.log_event(
            4,
            1,
            "VIN LGXC16DF4R0123456 phone 13812345678".to_owned(),
        )?;
        assert!(redacted >= 2);
        let log_page = engine.read_log_page_json(None, 0x0F, 0xFF, None, 10)?;
        assert!(!log_page.contains("LGXC16DF4R0123456"));
        assert!(!log_page.contains("13812345678"));

        let rb_path = tmp.path().join("custom_rollback.txt");
        let rb_w = engine.write_atomic_rollback(
            rb_path.to_string_lossy().into_owned(),
            10,
            vec!["pm enable --user 10 com.qiyi.video".to_owned()],
        )?;
        assert!(rb_w.valid);
        let rb_v = engine.verify_rollback_file(rb_path.to_string_lossy().into_owned())?;
        assert!(rb_v.valid);
        assert_eq!(rb_v.active_uid, Some(10));

        // 5. What's New (only shown on upgrade 1 -> 2, deferred while driving lock active) & Obtainium JSON
        engine.acknowledge_whats_new(1)?;
        let changelog = r#"[{"version_code":2,"version_name":"1.1.0","release_date":"2026-12-30","items":[{"category":"SecurityFix","plain_text":"新增 15 秒屏幕防误触看门狗","geek_text":"15s CLOCK_BOOTTIME wm density watchdog"}]}]"#;
        engine.set_driving_lock(true);
        assert!(
            engine
                .get_pending_whats_new_json(2, changelog.to_owned())?
                .is_none()
        );
        engine.set_driving_lock(false);
        let wn = engine.get_pending_whats_new_json(2, changelog.to_owned())?;
        assert!(wn.as_deref().is_some_and(|s| s.contains("1.1.0")));
        engine.acknowledge_whats_new(2)?;
        assert!(
            engine
                .get_pending_whats_new_json(2, changelog.to_owned())?
                .is_none()
        );

        let obt = engine.export_obtainium_json(
            Some("https://mirror.example.org".to_owned()),
            "mirror_first_5g".to_owned(),
        )?;
        assert!(obt.contains("https://mirror.example.org/https://github.com/"));
        assert!(
            engine
                .export_obtainium_json(
                    Some("http://insecure.example.org".to_owned()),
                    "mirror_first_5g".to_owned()
                )
                .is_err()
        );

        Ok(())
    }

    #[test]
    fn privileged_callback_actions_freeze_anim_dpi_and_ota_restore_work_end_to_end()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let engine = open_engine(tmp.path().to_string_lossy().into_owned(), false)?;

        // 1. DrivingLock fail-closed check
        engine.set_driving_lock(true);
        let blocked = engine.freeze_package_tier_a(
            "com.qiyi.video".to_owned(),
            Box::new(ScriptedCallback::new(FfiPrivilegeChannel::ShizukuUid2000)),
        );
        assert!(matches!(blocked, Err(FfiEngineError::DrivingLockActive { .. })));
        engine.set_driving_lock(false);

        // 2. Freeze Tier A on Android 14 active_uid=10
        let cb_freeze = ScriptedCallback::new(FfiPrivilegeChannel::ShizukuUid2000);
        cb_freeze.push_ok("10\n");
        cb_freeze.push_ok("");
        cb_freeze.push_ok("Package com.qiyi.video new state: disabled-user\n");
        cb_freeze.push_ok("package:com.qiyi.video\n");
        let frozen = engine.freeze_package_tier_a("com.qiyi.video".to_owned(), Box::new(cb_freeze))?;
        assert!(frozen.succeeded);
        assert_eq!(frozen.active_uid, 10);
        assert_eq!(
            frozen.rollback_cmd.as_deref(),
            Some("pm enable --user 10 com.qiyi.video")
        );

        // 3. Apply discrete animation scale 0.5x
        let cb_anim = ScriptedCallback::new(FfiPrivilegeChannel::ShizukuUid2000);
        cb_anim.push_ok("1.0\n");
        cb_anim.push_ok("1.0\n");
        cb_anim.push_ok("1.0\n");
        cb_anim.push_ok("");
        cb_anim.push_ok("");
        cb_anim.push_ok("");
        let anim = engine.apply_animation_scale("0.5".to_owned(), Box::new(cb_anim))?;
        assert_eq!(anim.applied_scale, "0.5");

        // 4. Apply DPI with watchdog & confirm
        let cb_dpi = ScriptedCallback::new(FfiPrivilegeChannel::ShizukuUid2000);
        cb_dpi.push_ok("");
        let dpi = engine.apply_dpi_with_watchdog(220, 240, true, Box::new(cb_dpi))?;
        assert_eq!(dpi.target_dpi, 220);
        assert_eq!(dpi.physical_dpi, 240);
        assert!(!engine.can_safely_unbind_user_service());
        engine.confirm_dpi(dpi.confirm_token)?;
        assert!(engine.can_safely_unbind_user_service());

        // 5. OTA full restore reads com.qiyi.video from rollback.txt automatically!
        let cb_ota = ScriptedCallback::new(FfiPrivilegeChannel::ShizukuUid2000);
        cb_ota.push_ok("10\n"); // get-current-user
        cb_ota.push_ok(""); // pm unhide
        cb_ota.push_ok(""); // pm unsuspend
        cb_ota.push_ok(""); // pm enable
        cb_ota.push_ok(""); // window_animation_scale
        cb_ota.push_ok(""); // transition_animation_scale
        cb_ota.push_ok(""); // animator_duration_scale
        cb_ota.push_ok(""); // cached_apps_freezer
        cb_ota.push_ok(""); // wm density reset
        let ota = engine.ota_full_restore(Box::new(cb_ota))?;
        assert_eq!(ota.unfrozen_packages, vec!["com.qiyi.video".to_owned()]);
        assert!(ota.failed_packages.is_empty());
        assert_eq!(ota.restored_settings.len(), 5);

        let chain = engine.verify_audit_chain()?;
        assert!(chain.valid);
        assert!(chain.checked_entries >= 4);

        Ok(())
    }
}
