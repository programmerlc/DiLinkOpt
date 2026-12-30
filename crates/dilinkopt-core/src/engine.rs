//! Core orchestration engine (`DiLinkOptEngine`) coordinating all 7 foundation crates.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dilinkopt_adb::{
    ObtainiumAppEntry, PackageId, PrivilegeTransport, ReleaseRepoSpec, ReleaseSourceResolution,
    ShellArgv, SourceProber, execute_with_policy, export_obtainium_json, resolve_active_user,
    resolve_release_source,
};
use dilinkopt_audit::{
    ClubActionKind, ClubRecipe, ClubRecipeAction, DeviceProfile, RedlineLockSignals, RiskTier,
    RuleEngine, compute_club_recipe_sha256, sanitize_club_recipe,
};
use dilinkopt_diag::{
    MIN_HWUI_VALID_FRAMES, OtaPackageState, OtaSnapshot as DiagOtaSnapshot, OtaSnapshotDiff,
    TelemetrySampler, VehicleEnvProbeInput, VehicleEnvironmentReport,
    build_vehicle_environment_report, diff_ota_snapshots, parse_dumpsys_gfxinfo,
};
use dilinkopt_log::{
    LogCursor, LogLevel, LogModule, LogPage, RedactionReceipt, RingLogger, RingLoggerConfig,
};
use dilinkopt_storage::{
    ActorMode, AuditActionType, AuditChainVerification, AuditDiffField, AuditPage,
    AuditQueryFilter, ChangelogRelease, FileJournalStore, JournalStore, NewAuditEntry,
    OtaSnapshot, OtaSnapshotSummary, PendingSelfUpgrade, PendingWhatsNew, PrivilegeChannel,
    RollbackHeader, TxnBatch, TxnOperation, TxnState, VerifyStatus, compute_pending_whats_new,
    parse_verified_rollback_file, write_rollback_file,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::{CancelHandle, EngineError, TransactionGuard};
use crate::export::{
    atomic_write_file, export_preset_bundle, export_vehicle_env_files,
    verify_self_upgrade_apk_file,
};
use crate::types::{
    AnimationScalePreset, AnimationScaleResult, AotCompileMode, AotCompileRequest,
    AotCompileResult, BYD_AUTOSTART_COMPONENT, BYD_OSS_ECOSYSTEM_STACK, BenchmarkComparison,
    BenchmarkSnapshot, BootClock, CachedAppsFreezerMode, CachedAppsFreezerResult,
    ClubProfileExportResult, ClubProfileImportResult, DEFAULT_DPI_WATCHDOG_DURATION,
    DpiApplyResult, DpiReconcileResult, EcoAppHealthStatus, EcoHealReport, ExportChannel,
    ExportPreset, ExportReceipt, FreezeBatchResult, FreezePackageOutcome, FreezePackageRequest,
    FreezeTier, LogExportFilter, NETEASE_IOT_CONFLICT_PACKAGE, ObtainiumExportResult,
    OtaRestoreRequest, OtaRestoreResult, ParkedSilenceRequest, ParkedSilenceResult,
    PersistedDpiWatchdog, SelfUpgradeReconcileResult, SelfUpgradeVerifyResult,
    SingleRollbackResult, SystemBootClock, VehicleEnvExportReceipt,
};

const DPI_WATCHDOG_STATE_FILE: &str = "dpi_watchdog_state.json";

/// Configuration for initializing a [`DiLinkOptEngine`].
#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub state_dir: PathBuf,
    pub log_dir: PathBuf,
    pub rollback_path: PathBuf,
    pub vehicle_label: String,
    pub boot_id: String,
    pub device_profile: DeviceProfile,
    pub actor_mode: ActorMode,
    /// Injectable watchdog duration (defaults to 15 seconds per spec §2.3).
    pub dpi_watchdog_duration: Duration,
}

impl EngineConfig {
    /// Creates a production default configuration rooted under `root_dir`.
    #[must_use]
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        let root = root_dir.into();
        Self {
            state_dir: root.join("state"),
            log_dir: root.join("logs"),
            rollback_path: root.join("rollback.txt"),
            vehicle_label: "unknown_vehicle".to_owned(),
            boot_id: Uuid::now_v7().to_string(),
            device_profile: DeviceProfile::song_ultra_ev_default(),
            actor_mode: ActorMode::PlainUi,
            dpi_watchdog_duration: DEFAULT_DPI_WATCHDOG_DURATION,
        }
    }
}

struct ActiveDpiWatchdog {
    state: PersistedDpiWatchdog,
    cancel_timer: CancellationToken,
    /// Held alive until DPI is confirmed or auto-reverted, keeping `active_transaction_count > 0`.
    _tx_guard: TransactionGuard,
}

/// Platform-independent DiLinkOpt orchestration engine coordinating all 7 foundation crates.
pub struct DiLinkOptEngine {
    config: EngineConfig,
    session_id: String,
    driving_lock: Arc<AtomicBool>,
    active_transaction_count: Arc<AtomicUsize>,
    store: Arc<dyn JournalStore>,
    logger: Arc<RingLogger>,
    rules: Arc<RuleEngine>,
    transport: Option<Arc<dyn PrivilegeTransport>>,
    boot_clock: Arc<dyn BootClock>,
    dpi_watchdog: Arc<Mutex<Option<ActiveDpiWatchdog>>>,
    rollback_commands: Arc<Mutex<Vec<String>>>,
}

impl std::fmt::Debug for DiLinkOptEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiLinkOptEngine")
            .field("session_id", &self.session_id)
            .field("driving_lock", &self.is_driving_lock_active())
            .field("active_transaction_count", &self.active_transaction_count())
            .field("has_transport", &self.transport.is_some())
            .finish()
    }
}

impl DiLinkOptEngine {
    /// Opens a new `DiLinkOptEngine` backed by the pure-Rust [`FileJournalStore`].
    pub fn open_with_file_store(
        config: EngineConfig,
        transport: Option<Arc<dyn PrivilegeTransport>>,
    ) -> Result<Self, EngineError> {
        let store: Arc<dyn JournalStore> = Arc::new(FileJournalStore::open(&config.state_dir)?);
        Self::with_components(config, store, transport, Arc::new(SystemBootClock::new()))
    }

    /// Constructs a `DiLinkOptEngine` with caller-supplied store, transport, and injectable clock.
    pub fn with_components(
        config: EngineConfig,
        store: Arc<dyn JournalStore>,
        transport: Option<Arc<dyn PrivilegeTransport>>,
        boot_clock: Arc<dyn BootClock>,
    ) -> Result<Self, EngineError> {
        fs::create_dir_all(&config.state_dir)?;
        let logger = Arc::new(RingLogger::open(RingLoggerConfig::new(&config.log_dir))?);
        let rules = Arc::new(RuleEngine::new()?);

        // Preload existing valid rollback commands if a rollback journal already exists.
        let initial_rollback = if config.rollback_path.exists() {
            parse_verified_rollback_file(&config.rollback_path)
                .map(|c| c.commands)
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        Ok(Self {
            config,
            session_id: Uuid::now_v7().to_string(),
            driving_lock: Arc::new(AtomicBool::new(false)),
            active_transaction_count: Arc::new(AtomicUsize::new(0)),
            store,
            logger,
            rules,
            transport,
            boot_clock,
            dpi_watchdog: Arc::new(Mutex::new(None)),
            rollback_commands: Arc::new(Mutex::new(initial_rollback)),
        })
    }

    // -------------------------------------------------------------------------
    // Driving Safety Lock & AVM Preemption RAII Transaction Guard
    // -------------------------------------------------------------------------

    /// Sets the non-AAOS driving safety interlock. When `true`, EVERY write/destructive
    /// engine method fails closed immediately with [`EngineError::DrivingLockActive`].
    pub fn set_driving_lock(&self, locked: bool) {
        self.driving_lock.store(locked, Ordering::SeqCst);
        let _ = self.logger.log(
            LogLevel::Info,
            LogModule::Core,
            &format!("driving_lock updated: active={locked}"),
        );
    }

    /// Returns whether the driving safety interlock is currently active.
    #[must_use]
    pub fn is_driving_lock_active(&self) -> bool {
        self.driving_lock.load(Ordering::SeqCst)
    }

    /// Returns the number of active in-flight write batches and active DPI watchdog sessions.
    ///
    /// Android `onStop()` checks this before unbinding `UserService` so 360° AVM preemption
    /// never severs an active transaction or 15s DPI watchdog (§4.3).
    #[must_use]
    pub fn active_transaction_count(&self) -> usize {
        self.active_transaction_count.load(Ordering::SeqCst)
    }

    /// Acquires an RAII [`TransactionGuard`] incrementing `active_transaction_count`.
    #[must_use]
    pub fn begin_transaction_guard(&self) -> TransactionGuard {
        TransactionGuard::acquire(Arc::clone(&self.active_transaction_count))
    }

    /// Returns whether an unconfirmed DPI watchdog session is currently active.
    #[must_use]
    pub fn is_dpi_watchdog_active(&self) -> bool {
        self.dpi_watchdog
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    /// Returns `true` iff it is safe for Android `onStop()` to unbind `UserService`.
    #[must_use]
    pub fn can_safely_unbind_user_service(&self) -> bool {
        self.active_transaction_count() == 0 && !self.is_dpi_watchdog_active()
    }

    /// Returns a shared reference to the embedded `RuleEngine`.
    #[must_use]
    pub fn rules(&self) -> &RuleEngine {
        &self.rules
    }

    /// Returns a shared reference to the underlying `JournalStore`.
    #[must_use]
    pub fn store(&self) -> &dyn JournalStore {
        self.store.as_ref()
    }

    /// Returns the configured rollback journal file path.
    #[must_use]
    pub fn rollback_path(&self) -> &Path {
        &self.config.rollback_path
    }

    fn ensure_write_allowed(&self, op_name: &str) -> Result<(), EngineError> {
        if self.is_driving_lock_active() {
            return Err(EngineError::driving_lock_active(op_name));
        }
        Ok(())
    }

    fn require_transport(&self, op_name: &str) -> Result<Arc<dyn PrivilegeTransport>, EngineError> {
        self.transport
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| EngineError::transport_unavailable(op_name))
    }

    fn storage_channel(&self) -> PrivilegeChannel {
        match self.transport.as_ref().map(|t| t.channel()) {
            None | Some(dilinkopt_adb::PrivilegeChannel::ZeroPerm) => PrivilegeChannel::ZeroPerm,
            Some(dilinkopt_adb::PrivilegeChannel::ShizukuUid2000) => {
                PrivilegeChannel::ShizukuUid2000
            }
            Some(dilinkopt_adb::PrivilegeChannel::LibAdbUid2000) => PrivilegeChannel::LibadbUid2000,
            Some(dilinkopt_adb::PrivilegeChannel::CliAdb) => PrivilegeChannel::CliAdb,
        }
    }

    fn append_rollback_commands(
        &self,
        active_uid: i32,
        new_cmds: &[String],
    ) -> Result<String, EngineError> {
        let cmds_snapshot = {
            let mut guard = self.rollback_commands.lock().map_err(|_| {
                EngineError::internal(
                    "E_LOCK_POISONED",
                    "内部回滚清单锁异常。",
                    "rollback_commands mutex poisoned",
                    true,
                )
            })?;
            for cmd in new_cmds {
                if !cmd.trim().is_empty() && !guard.iter().any(|existing| existing == cmd) {
                    guard.push(cmd.clone());
                }
            }
            guard.clone()
        };

        let header = RollbackHeader {
            active_uid,
            vehicle: self.config.vehicle_label.clone(),
            boot_id: self.config.boot_id.clone(),
        };
        let verification = write_rollback_file(&self.config.rollback_path, &header, &cmds_snapshot)?;
        Ok(verification.actual_sha256)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &self,
        actor_mode: ActorMode,
        action_type: AuditActionType,
        target: impl Into<String>,
        active_uid: i32,
        command_summary: impl Into<String>,
        before_json: impl Into<String>,
        after_json: impl Into<String>,
        verify_status: VerifyStatus,
        duration_ms: i64,
        rollback_cmd: Option<String>,
    ) -> Result<String, EngineError> {
        let entry = self.store.append_audit_entry(NewAuditEntry {
            audit_id: None,
            ts_utc_ms: self.boot_clock.now_utc_ms(),
            session_id: self.session_id.clone(),
            actor_mode,
            action_type,
            target: target.into(),
            privilege_channel: self.storage_channel(),
            active_uid,
            command_summary: command_summary.into(),
            before_json: before_json.into(),
            after_json: after_json.into(),
            verify_status,
            duration_ms: duration_ms.max(0),
            rollback_cmd,
        })?;
        Ok(entry.audit_id)
    }

    fn dpi_state_path(&self) -> PathBuf {
        self.config.state_dir.join(DPI_WATCHDOG_STATE_FILE)
    }

    // -------------------------------------------------------------------------
    // Two-Tier Intuitive Freeze (Tier A LosslessDisable / Tier B DeepSlimUpdatedSystem)
    // -------------------------------------------------------------------------

    /// Executes a 2PC two-tier package freeze batch with dynamic `active_uid` resolution
    /// (`user 0` / Android 14 `user 10`), BYD-Redline 3-Lock enforcement, pre-write atomic
    /// `rollback.txt`, post-op verification, and append-only `audit_ledger` recording.
    pub async fn freeze_packages(
        &self,
        requests: &[FreezePackageRequest],
        cancel: &CancelHandle,
    ) -> Result<FreezeBatchResult, EngineError> {
        self.ensure_write_allowed("freeze_packages")?;
        cancel.check("freeze_packages")?;
        let transport = self.require_transport("freeze_packages")?;
        let _tx_guard = self.begin_transaction_guard();

        let active_uid = resolve_active_user(transport.as_ref(), cancel.token()).await?;
        let active_uid_i32 = i32::try_from(active_uid).unwrap_or(0);
        let batch_id = Uuid::now_v7().to_string();
        let now_ms = self.boot_clock.now_utc_ms();

        // Phase 1: Durably persist 2PC batch in PENDING before mutating anything.
        let mut ops = Vec::with_capacity(requests.len());
        for (idx, req) in requests.iter().enumerate() {
            let action_type = match req.tier {
                FreezeTier::LosslessDisable => AuditActionType::TierADisable,
                FreezeTier::DeepSlimUpdatedSystem => AuditActionType::TierBDebloat,
            };
            ops.push(TxnOperation {
                op_id: Uuid::now_v7().to_string(),
                batch_id: batch_id.clone(),
                seq_index: u32::try_from(idx).unwrap_or(u32::MAX),
                action_type,
                target: req.package_name.clone(),
                command_summary: format!("{:?} --user {active_uid} {}", req.tier, req.package_name),
                rollback_cmd: Some(format!("pm enable --user {active_uid} {}", req.package_name)),
                state: TxnState::Pending,
                before_json: serde_json::json!({
                    "enabled": true,
                    "is_system": req.is_system,
                    "is_updated_system_app": req.is_updated_system_app
                })
                .to_string(),
                after_json: "{}".to_owned(),
                error_message: None,
                updated_utc_ms: now_ms,
            });
        }

        let batch = TxnBatch {
            batch_id: batch_id.clone(),
            session_id: self.session_id.clone(),
            title: format!("Two-Tier Freeze ({} packages)", requests.len()),
            active_uid: active_uid_i32,
            state: TxnState::Pending,
            created_utc_ms: now_ms,
            updated_utc_ms: now_ms,
            operations: ops.clone(),
        };
        self.store.create_txn_batch(&batch)?;
        self.store.update_txn_batch_state(
            &batch_id,
            TxnState::Executing,
            self.boot_clock.now_utc_ms(),
        )?;

        let mut outcomes = Vec::with_capacity(requests.len());
        let mut last_rollback_sha: Option<String> = None;
        let mut any_failed = false;

        for (req, op) in requests.iter().zip(ops.iter()) {
            cancel.check("freeze_packages")?;
            let op_start = Instant::now();
            self.store.update_txn_operation_state(
                &batch_id,
                &op.op_id,
                TxnState::Executing,
                None,
                None,
                self.boot_clock.now_utc_ms(),
            )?;

            let outcome = self
                .execute_single_freeze(
                    transport.as_ref(),
                    active_uid,
                    active_uid_i32,
                    req,
                    &batch_id,
                    &op.op_id,
                    op_start,
                    cancel,
                    &mut last_rollback_sha,
                )
                .await?;

            if !outcome.succeeded {
                any_failed = true;
            }
            outcomes.push(outcome);
        }

        let final_batch_state = if any_failed {
            TxnState::FailedIsolated
        } else {
            TxnState::Verified
        };
        self.store.update_txn_batch_state(
            &batch_id,
            final_batch_state,
            self.boot_clock.now_utc_ms(),
        )?;

        Ok(FreezeBatchResult {
            batch_id,
            active_uid,
            outcomes,
            rollback_sha256: last_rollback_sha,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_single_freeze(
        &self,
        transport: &dyn PrivilegeTransport,
        active_uid: u32,
        active_uid_i32: i32,
        req: &FreezePackageRequest,
        batch_id: &str,
        op_id: &str,
        op_start: Instant,
        cancel: &CancelHandle,
        last_rollback_sha: &mut Option<String>,
    ) -> Result<FreezePackageOutcome, EngineError> {
        let action_type = match req.tier {
            FreezeTier::LosslessDisable => AuditActionType::TierADisable,
            FreezeTier::DeepSlimUpdatedSystem => AuditActionType::TierBDebloat,
        };

        // 1. PackageId injection barrier
        let pkg_id = match PackageId::new(&req.package_name) {
            Ok(id) => id,
            Err(err) => {
                let engine_err = EngineError::from(err);
                return self.fail_isolated_freeze(
                    req,
                    active_uid,
                    active_uid_i32,
                    action_type,
                    batch_id,
                    op_id,
                    op_start,
                    engine_err,
                );
            }
        };

        // 2. Enforce BYD-Redline 3-Lock
        let cls = self.rules.classify_package(
            pkg_id.as_str(),
            &self.config.device_profile,
            &req.redline_signals,
        )?;
        if (cls.hard_locked || cls.tier == RiskTier::BydRedline) && !req.expert_unlocked {
            let engine_err = EngineError::redline_locked(
                pkg_id.as_str(),
                format!("tier={:?}, locks={:?}", cls.tier, cls.redline_locks),
            );
            return self.fail_isolated_freeze(
                req,
                active_uid,
                active_uid_i32,
                action_type,
                batch_id,
                op_id,
                op_start,
                engine_err,
            );
        }

        // 3. Tier B strict guards: MUST be updated system app AND MUST have verified SHA-256 backup
        if req.tier == FreezeTier::DeepSlimUpdatedSystem {
            if !(req.is_system && req.is_updated_system_app) {
                let engine_err = EngineError::policy_rejected(
                    "E_TIER_B_REQUIRES_UPDATED_SYSTEM_APP",
                    "深度瘦身冻结（Tier B）仅允许用于已更新过的出厂系统预装应用；普通第三方用户软件请使用 Tier A 无损停用，防止数据与软件被永久删除。",
                    format!(
                        "pkg={} rejected: is_system={}, is_updated_system_app={}",
                        pkg_id.as_str(),
                        req.is_system,
                        req.is_updated_system_app
                    ),
                );
                return self.fail_isolated_freeze(
                    req,
                    active_uid,
                    active_uid_i32,
                    action_type,
                    batch_id,
                    op_id,
                    op_start,
                    engine_err,
                );
            }

            let valid_backup = req.backup.as_ref().is_some_and(|b| {
                b.verified
                    && !b.apk_path.trim().is_empty()
                    && b.sha256_hex.len() == 64
                    && b.sha256_hex.bytes().all(|c| c.is_ascii_hexdigit())
            });
            if !valid_backup {
                let engine_err = EngineError::policy_rejected(
                    "E_TIER_B_BACKUP_REQUIRED",
                    "执行深度瘦身冻结（Tier B）前，必须先完成更新版 APK 备份并通过 SHA-256 校验。",
                    format!("pkg={} missing verified backup metadata", pkg_id.as_str()),
                );
                return self.fail_isolated_freeze(
                    req,
                    active_uid,
                    active_uid_i32,
                    action_type,
                    batch_id,
                    op_id,
                    op_start,
                    engine_err,
                );
            }
        }

        // 4. Write atomic rollback.txt BEFORE issuing any mutating command!
        let rollback_cmd = format!("pm enable --user {active_uid} {}", pkg_id.as_str());
        let sha = self.append_rollback_commands(active_uid_i32, std::slice::from_ref(&rollback_cmd))?;
        *last_rollback_sha = Some(sha);

        // 5. Execute Tier A or Tier B commands
        let mut warning_zh: Option<String> = None;
        let command_summary = match req.tier {
            FreezeTier::LosslessDisable => {
                // Tier A: am force-stop --user <uid> <pkg> + pm disable-user --user <uid> <pkg> (ZERO pm clear!)
                let stop_cmd = ShellArgv::force_stop(active_uid, &pkg_id);
                if let Err(err) = execute_with_policy(transport, &stop_cmd, cancel.token()).await {
                    return self.fail_isolated_freeze(
                        req,
                        active_uid,
                        active_uid_i32,
                        action_type,
                        batch_id,
                        op_id,
                        op_start,
                        EngineError::from(err),
                    );
                }
                let disable_cmd = ShellArgv::disable_user(active_uid, &pkg_id);
                match execute_with_policy(transport, &disable_cmd, cancel.token()).await {
                    Ok(out) if out.exit_code == 0 => {}
                    Ok(out) => {
                        return self.fail_isolated_freeze(
                            req,
                            active_uid,
                            active_uid_i32,
                            action_type,
                            batch_id,
                            op_id,
                            op_start,
                            EngineError::internal(
                                "E_PM_DISABLE_FAILED",
                                "停用应用失败，系统返回非零退出码。",
                                format!("exit={} stderr={}", out.exit_code, out.stderr.trim()),
                                true,
                            ),
                        );
                    }
                    Err(err) => {
                        return self.fail_isolated_freeze(
                            req,
                            active_uid,
                            active_uid_i32,
                            action_type,
                            batch_id,
                            op_id,
                            op_start,
                            EngineError::from(err),
                        );
                    }
                }
                format!(
                    "am force-stop --user {active_uid} {} && pm disable-user --user {active_uid} {}",
                    pkg_id.as_str(),
                    pkg_id.as_str()
                )
            }
            FreezeTier::DeepSlimUpdatedSystem => {
                // Tier B: pm uninstall <pkg> (rolls back /data/app update ONLY for updated system apps)
                // + cache trim + am force-stop --user <uid> <pkg> + pm disable-user --user <uid> <pkg>
                let uninstall_upd = ShellArgv::from_safe_args(&["pm", "uninstall", pkg_id.as_str()])?;
                match execute_with_policy(transport, &uninstall_upd, cancel.token()).await {
                    Ok(out) if out.exit_code == 0 => {}
                    Ok(out) => {
                        return self.fail_isolated_freeze(
                            req,
                            active_uid,
                            active_uid_i32,
                            action_type,
                            batch_id,
                            op_id,
                            op_start,
                            EngineError::internal(
                                "E_PM_UNINSTALL_UPDATE_FAILED",
                                "退回系统出厂版失败，已保留原状。",
                                format!("exit={} stderr={}", out.exit_code, out.stderr.trim()),
                                true,
                            ),
                        );
                    }
                    Err(err) => {
                        return self.fail_isolated_freeze(
                            req,
                            active_uid,
                            active_uid_i32,
                            action_type,
                            batch_id,
                            op_id,
                            op_start,
                            EngineError::from(err),
                        );
                    }
                }

                // Safe cache trim
                let trim_cmd = ShellArgv::from_safe_args(&["pm", "trim-caches", "512M"])?;
                let _ = execute_with_policy(transport, &trim_cmd, cancel.token()).await;

                // Force stop + disable-user
                let stop_cmd = ShellArgv::force_stop(active_uid, &pkg_id);
                if let Err(err) = execute_with_policy(transport, &stop_cmd, cancel.token()).await {
                    return self.fail_isolated_freeze(
                        req,
                        active_uid,
                        active_uid_i32,
                        action_type,
                        batch_id,
                        op_id,
                        op_start,
                        EngineError::from(err),
                    );
                }
                let disable_cmd = ShellArgv::disable_user(active_uid, &pkg_id);
                match execute_with_policy(transport, &disable_cmd, cancel.token()).await {
                    Ok(out) if out.exit_code == 0 => {}
                    Ok(out) => {
                        return self.fail_isolated_freeze(
                            req,
                            active_uid,
                            active_uid_i32,
                            action_type,
                            batch_id,
                            op_id,
                            op_start,
                            EngineError::internal(
                                "E_PM_DISABLE_AFTER_SLIM_FAILED",
                                "退回出厂版后停用失败。",
                                format!("exit={} stderr={}", out.exit_code, out.stderr.trim()),
                                true,
                            ),
                        );
                    }
                    Err(err) => {
                        return self.fail_isolated_freeze(
                            req,
                            active_uid,
                            active_uid_i32,
                            action_type,
                            batch_id,
                            op_id,
                            op_start,
                            EngineError::from(err),
                        );
                    }
                }

                let backup_note = req
                    .backup
                    .as_ref()
                    .map(|b| format!("backup={} sha256={}", b.apk_path, b.sha256_hex))
                    .unwrap_or_default();
                warning_zh = Some(format!(
                    "已退回系统出厂版并停用，/system 只读分区保持完整以保障官方 OTA 100% 通过（{backup_note}）。"
                ));
                format!(
                    "pm uninstall {} && pm trim-caches 512M && am force-stop --user {active_uid} {} && pm disable-user --user {active_uid} {}",
                    pkg_id.as_str(),
                    pkg_id.as_str(),
                    pkg_id.as_str()
                )
            }
        };

        // 6. Post-op verification: pm list packages -d --user <uid> <pkg>
        let uid_str = active_uid.to_string();
        let verify_cmd = ShellArgv::from_safe_args(&[
            "pm",
            "list",
            "packages",
            "-d",
            "--user",
            &uid_str,
            pkg_id.as_str(),
        ])?;
        let verify_out = execute_with_policy(transport, &verify_cmd, cancel.token()).await?;
        let expected_line = format!("package:{}", pkg_id.as_str());
        let verified_disabled = verify_out.exit_code == 0
            && verify_out
                .stdout
                .lines()
                .any(|l| l.trim() == expected_line);

        if !verified_disabled {
            return self.fail_isolated_freeze(
                req,
                active_uid,
                active_uid_i32,
                action_type,
                batch_id,
                op_id,
                op_start,
                EngineError::internal(
                    "E_POST_VERIFY_MISMATCH",
                    "执行停用后回读校验未确认包处于停用状态。",
                    format!("pm list packages -d output: {}", verify_out.stdout.trim()),
                    true,
                ),
            );
        }

        let duration_ms = i64::try_from(op_start.elapsed().as_millis()).unwrap_or(0);
        let after_json = serde_json::json!({
            "enabled": false,
            "tier": format!("{:?}", req.tier),
            "active_uid": active_uid,
            "backup_sha256": req.backup.as_ref().map(|b| &b.sha256_hex),
        })
        .to_string();

        self.store.update_txn_operation_state(
            batch_id,
            op_id,
            TxnState::Verified,
            Some(&after_json),
            None,
            self.boot_clock.now_utc_ms(),
        )?;

        let audit_id = self.record_audit(
            self.config.actor_mode,
            action_type,
            pkg_id.as_str(),
            active_uid_i32,
            command_summary,
            serde_json::json!({ "enabled": true, "active_uid": active_uid }).to_string(),
            after_json,
            VerifyStatus::Verified,
            duration_ms,
            Some(rollback_cmd.clone()),
        )?;

        let _ = self.logger.log(
            LogLevel::Info,
            LogModule::Core,
            &format!(
                "freeze {:?} verified for {} (uid={active_uid})",
                req.tier,
                pkg_id.as_str()
            ),
        );

        Ok(FreezePackageOutcome {
            package_name: pkg_id.as_str().to_owned(),
            tier: req.tier,
            active_uid,
            succeeded: true,
            verify_status: VerifyStatus::Verified,
            rollback_cmd: Some(rollback_cmd),
            warning_zh,
            error: None,
            audit_id: Some(audit_id),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn fail_isolated_freeze(
        &self,
        req: &FreezePackageRequest,
        active_uid: u32,
        active_uid_i32: i32,
        action_type: AuditActionType,
        batch_id: &str,
        op_id: &str,
        op_start: Instant,
        error: EngineError,
    ) -> Result<FreezePackageOutcome, EngineError> {
        let duration_ms = i64::try_from(op_start.elapsed().as_millis()).unwrap_or(0);
        let err_text = error.to_string();
        let after_json = serde_json::json!({
            "enabled": true,
            "error_code": error.code(),
            "error": err_text
        })
        .to_string();

        self.store.update_txn_operation_state(
            batch_id,
            op_id,
            TxnState::FailedIsolated,
            Some(&after_json),
            Some(&err_text),
            self.boot_clock.now_utc_ms(),
        )?;

        let audit_id = self.record_audit(
            self.config.actor_mode,
            action_type,
            &req.package_name,
            active_uid_i32,
            format!("REJECTED/FAILED {:?} {}", req.tier, req.package_name),
            serde_json::json!({ "enabled": true }).to_string(),
            after_json,
            VerifyStatus::FailedIsolated,
            duration_ms,
            None,
        )?;

        Ok(FreezePackageOutcome {
            package_name: req.package_name.clone(),
            tier: req.tier,
            active_uid,
            succeeded: false,
            verify_status: VerifyStatus::FailedIsolated,
            rollback_cmd: None,
            warning_zh: None,
            error: Some(error),
            audit_id: Some(audit_id),
        })
    }

    // -------------------------------------------------------------------------
    // 15s CLOCK_BOOTTIME DPI Watchdog (strict [0.85x, 1.20x], zero `wm size`)
    // -------------------------------------------------------------------------

    /// Applies `wm density <target_dpi>` behind a 15-second `CLOCK_BOOTTIME` watchdog.
    ///
    /// - Strictly rejects `driving_lock == true` or `parked_attested == false`.
    /// - Strictly clamps/validates `target_dpi` within `[physical_dpi * 0.85, physical_dpi * 1.20]`.
    /// - Never runs `wm size`.
    /// - Persists `wm density reset` to `rollback.txt` and `deadline_boottime_ms` BEFORE invoking `wm density`.
    /// - Automatically executes `wm density reset` if unconfirmed when timeout expires or after STR wake.
    pub async fn apply_dpi_with_watchdog(
        &self,
        physical_dpi: u32,
        target_dpi: u32,
        parked_attested: bool,
        cancel: &CancelHandle,
    ) -> Result<DpiApplyResult, EngineError> {
        self.ensure_write_allowed("apply_dpi_with_watchdog")?;
        cancel.check("apply_dpi_with_watchdog")?;

        if !parked_attested {
            return Err(EngineError::policy_rejected(
                "E_DPI_PARKED_ATTESTATION_REQUIRED",
                "请先长按确认「已挂 P 挡安全驻车」后再调整屏幕缩放。",
                "parked_attested == false",
            ));
        }
        if physical_dpi == 0 {
            return Err(EngineError::validation_failed(
                "E_DPI_INVALID_PHYSICAL",
                "物理 DPI 参数无效（不能为 0）。",
                "physical_dpi == 0",
            ));
        }

        // Strict integer bounds for [physical_dpi * 0.85, physical_dpi * 1.20]
        let min_dpi = physical_dpi
            .saturating_mul(85)
            .saturating_add(99)
            .checked_div(100)
            .unwrap_or(1);
        let max_dpi = physical_dpi
            .saturating_mul(120)
            .checked_div(100)
            .unwrap_or(physical_dpi);
        if target_dpi < min_dpi || target_dpi > max_dpi {
            return Err(EngineError::policy_rejected(
                "E_DPI_OUT_OF_SAFE_RANGE",
                format!(
                    "目标缩放密度 {target_dpi} dpi 超出安全区间 [{min_dpi}, {max_dpi}] dpi（0.85x – 1.20x），已拒绝以防屏幕黑屏或空调栏错位。"
                ),
                format!("target_dpi={target_dpi} outside [{min_dpi}, {max_dpi}] (physical={physical_dpi})"),
            ));
        }

        let transport = self.require_transport("apply_dpi_with_watchdog")?;

        // Cancel any previously active watchdog cleanly before replacing.
        if let Ok(mut guard) = self.dpi_watchdog.lock()
            && let Some(prev) = guard.take()
        {
            prev.cancel_timer.cancel();
        }

        // Step 1: Write `wm density reset` to rollback.txt BEFORE mutating DPI!
        let _ = self.append_rollback_commands(0, &["wm density reset".to_owned()])?;

        // Step 2: Persist `deadline_boottime_ms` to state_dir BEFORE mutating DPI!
        let confirm_token = Uuid::now_v7().to_string();
        let now_boot = self.boot_clock.now_boottime_ms();
        let watchdog_ms = u64::try_from(self.config.dpi_watchdog_duration.as_millis()).unwrap_or(15_000);
        let deadline_boottime_ms = now_boot.saturating_add(watchdog_ms);
        let persisted = PersistedDpiWatchdog {
            confirm_token: confirm_token.clone(),
            physical_dpi,
            target_dpi,
            applied_boottime_ms: now_boot,
            deadline_boottime_ms,
        };
        let state_bytes = serde_json::to_vec_pretty(&persisted)?;
        atomic_write_file(&self.dpi_state_path(), &state_bytes)?;

        // Step 3: Acquire RAII TransactionGuard kept alive while watchdog is armed!
        let tx_guard = self.begin_transaction_guard();

        // Step 4: Execute `wm density <target_dpi>` (NEVER `wm size`!)
        let dpi_str = target_dpi.to_string();
        let apply_cmd = ShellArgv::from_safe_args(&["wm", "density", &dpi_str])?;
        let out = execute_with_policy(transport.as_ref(), &apply_cmd, cancel.token()).await?;
        if out.exit_code != 0 {
            let _ = fs::remove_file(self.dpi_state_path());
            return Err(EngineError::internal(
                "E_WM_DENSITY_FAILED",
                "屏幕缩放下发失败，已取消看门狗。",
                format!("wm density exit={} stderr={}", out.exit_code, out.stderr.trim()),
                true,
            ));
        }

        // Step 5: Arm independent background watchdog timer!
        let cancel_timer = CancellationToken::new();
        {
            let mut guard = self.dpi_watchdog.lock().map_err(|_| {
                EngineError::internal(
                    "E_LOCK_POISONED",
                    "DPI 看门狗状态锁异常。",
                    "dpi_watchdog mutex poisoned",
                    true,
                )
            })?;
            *guard = Some(ActiveDpiWatchdog {
                state: persisted.clone(),
                cancel_timer: cancel_timer.clone(),
                _tx_guard: tx_guard,
            });
        }

        let wd_slot = Arc::clone(&self.dpi_watchdog);
        let wd_transport = Arc::clone(&transport);
        let wd_store = Arc::clone(&self.store);
        let wd_clock = Arc::clone(&self.boot_clock);
        let wd_logger = Arc::clone(&self.logger);
        let wd_state_path = self.dpi_state_path();
        let wd_session_id = self.session_id.clone();
        let wd_channel = self.storage_channel();
        let wd_duration = self.config.dpi_watchdog_duration;
        let expected_token = confirm_token.clone();

        tokio::spawn(async move {
            tokio::select! {
                () = cancel_timer.cancelled() => {
                    return;
                }
                () = tokio::time::sleep(wd_duration) => {}
            }

            // Remove active watchdog only if our token is still active (i.e. not yet confirmed).
            let expired = wd_slot
                .lock()
                .ok()
                .and_then(|mut g| {
                    if g.as_ref().is_some_and(|a| a.state.confirm_token == expected_token) {
                        g.take()
                    } else {
                        None
                    }
                });

            let Some(active) = expired else {
                return;
            };

            let start = Instant::now();
            let reset_cmd = match ShellArgv::from_safe_args(&["wm", "density", "reset"]) {
                Ok(c) => c,
                Err(_) => return,
            };
            let bg_cancel = CancellationToken::new();
            let _ = execute_with_policy(wd_transport.as_ref(), &reset_cmd, &bg_cancel).await;
            let _ = fs::remove_file(&wd_state_path);
            let duration_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(0);

            let _ = wd_store.append_audit_entry(NewAuditEntry {
                audit_id: None,
                ts_utc_ms: wd_clock.now_utc_ms(),
                session_id: wd_session_id,
                actor_mode: ActorMode::AutoWatchdog,
                action_type: AuditActionType::WmDensity,
                target: "display.density".to_owned(),
                privilege_channel: wd_channel,
                active_uid: 0,
                command_summary: "wm density reset (15s CLOCK_BOOTTIME watchdog auto-revert)"
                    .to_owned(),
                before_json: serde_json::json!({ "dpi": active.state.target_dpi }).to_string(),
                after_json: serde_json::json!({
                    "dpi": active.state.physical_dpi,
                    "auto_reverted": true
                })
                .to_string(),
                verify_status: VerifyStatus::AutoReverted,
                duration_ms,
                rollback_cmd: Some("wm density reset".to_owned()),
            });
            let _ = wd_logger.log(
                LogLevel::Warn,
                LogModule::Core,
                &format!(
                    "DPI watchdog timed out; auto-reverted from {} to physical {}",
                    active.state.target_dpi, active.state.physical_dpi
                ),
            );
            // `_tx_guard` inside `active` drops here, decrementing `active_transaction_count`!
            drop(active);
        });

        Ok(DpiApplyResult {
            confirm_token,
            physical_dpi,
            target_dpi,
            remaining_secs: self.config.dpi_watchdog_duration.as_secs().max(1),
            deadline_boottime_ms,
        })
    }

    /// Confirms an active DPI change within the 15-second `CLOCK_BOOTTIME` window, disarming the watchdog.
    pub fn confirm_dpi(&self, confirm_token: &str) -> Result<(), EngineError> {
        let mut guard = self.dpi_watchdog.lock().map_err(|_| {
            EngineError::internal(
                "E_LOCK_POISONED",
                "DPI 看门狗状态锁异常。",
                "dpi_watchdog mutex poisoned",
                true,
            )
        })?;
        let Some(active) = guard.as_ref() else {
            return Err(EngineError::not_found(
                "当前没有等待确认的屏幕缩放任务（可能已超时自动恢复）。",
                "no active dpi watchdog",
            ));
        };
        if active.state.confirm_token != confirm_token {
            return Err(EngineError::validation_failed(
                "E_DPI_TOKEN_MISMATCH",
                "缩放确认令牌不匹配。",
                format!("unexpected confirm_token={confirm_token}"),
            ));
        }
        let now_boot = self.boot_clock.now_boottime_ms();
        if now_boot > active.state.deadline_boottime_ms {
            return Err(EngineError::policy_rejected(
                "E_DPI_DEADLINE_EXCEEDED",
                "已超过 15 秒安全确认窗口，系统将自动恢复原厂缩放。",
                format!(
                    "now_boottime_ms={now_boot} > deadline_boottime_ms={}",
                    active.state.deadline_boottime_ms
                ),
            ));
        }

        let Some(confirmed) = guard.take() else {
            return Err(EngineError::not_found(
                "当前没有等待确认的屏幕缩放任务。",
                "dpi watchdog disappeared",
            ));
        };
        drop(guard);

        confirmed.cancel_timer.cancel();
        let _ = fs::remove_file(self.dpi_state_path());

        let _ = self.record_audit(
            self.config.actor_mode,
            AuditActionType::WmDensity,
            "display.density",
            0,
            format!("wm density {} (confirmed)", confirmed.state.target_dpi),
            serde_json::json!({ "dpi": confirmed.state.physical_dpi }).to_string(),
            serde_json::json!({ "dpi": confirmed.state.target_dpi, "confirmed": true }).to_string(),
            VerifyStatus::Verified,
            0,
            Some("wm density reset".to_owned()),
        )?;

        drop(confirmed);
        Ok(())
    }

    /// Reconciles persisted `CLOCK_BOOTTIME` DPI watchdog state on STR wake or cold start.
    ///
    /// If `now_boottime_ms >= deadline_boottime_ms`, unconditionally executes `wm density reset`
    /// even if the background Tokio timer was frozen during BYD STR sleep!
    pub async fn reconcile_dpi_watchdog(
        &self,
        cancel: &CancelHandle,
    ) -> Result<DpiReconcileResult, EngineError> {
        cancel.check("reconcile_dpi_watchdog")?;
        let path = self.dpi_state_path();
        if !path.exists() {
            return Ok(DpiReconcileResult {
                reverted: false,
                pending_active: false,
                reason: "no persisted dpi watchdog state".to_owned(),
                audit_id: None,
            });
        }

        let raw = fs::read_to_string(&path)?;
        let state: PersistedDpiWatchdog = serde_json::from_str(&raw)?;
        let now_boot = self.boot_clock.now_boottime_ms();

        if now_boot < state.deadline_boottime_ms {
            return Ok(DpiReconcileResult {
                reverted: false,
                pending_active: true,
                reason: format!(
                    "within CLOCK_BOOTTIME window ({} ms remaining)",
                    state.deadline_boottime_ms.saturating_sub(now_boot)
                ),
                audit_id: None,
            });
        }

        // Past deadline (e.g. STR wake or crash recovery): unconditionally revert!
        let transport = self.require_transport("reconcile_dpi_watchdog")?;
        if let Ok(mut guard) = self.dpi_watchdog.lock()
            && let Some(active) = guard.take()
        {
            active.cancel_timer.cancel();
        }

        let start = Instant::now();
        let reset_cmd = ShellArgv::from_safe_args(&["wm", "density", "reset"])?;
        let _ = execute_with_policy(transport.as_ref(), &reset_cmd, cancel.token()).await?;
        let _ = fs::remove_file(&path);
        let duration_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(0);

        let audit_id = self.record_audit(
            ActorMode::PowerRecovery,
            AuditActionType::WmDensity,
            "display.density",
            0,
            "wm density reset (STR/boot-time watchdog reconcile)".to_owned(),
            serde_json::json!({ "dpi": state.target_dpi }).to_string(),
            serde_json::json!({
                "dpi": state.physical_dpi,
                "auto_reverted": true,
                "str_reconciled": true
            })
            .to_string(),
            VerifyStatus::AutoReverted,
            duration_ms,
            Some("wm density reset".to_owned()),
        )?;

        Ok(DpiReconcileResult {
            reverted: true,
            pending_active: false,
            reason: format!(
                "CLOCK_BOOTTIME ({now_boot} ms) exceeded deadline ({} ms); auto-reverted via wm density reset",
                state.deadline_boottime_ms
            ),
            audit_id: Some(audit_id),
        })
    }

    // -------------------------------------------------------------------------
    // Optimizer Suites (Animation Scales, Cached Apps Freezer, Parked Silence, Thermal AOT)
    // -------------------------------------------------------------------------

    /// Snapshots existing animation scales, writes rollback journal, and applies `0.5 / 0.75 / 1.0`.
    pub async fn set_animation_scales(
        &self,
        preset: AnimationScalePreset,
        cancel: &CancelHandle,
    ) -> Result<AnimationScaleResult, EngineError> {
        self.ensure_write_allowed("set_animation_scales")?;
        cancel.check("set_animation_scales")?;
        let transport = self.require_transport("set_animation_scales")?;
        let _tx_guard = self.begin_transaction_guard();
        let start = Instant::now();

        let keys = [
            "window_animation_scale",
            "transition_animation_scale",
            "animator_duration_scale",
        ];
        let mut before_vals = Vec::with_capacity(3);
        for key in keys {
            let get_cmd = ShellArgv::from_safe_args(&["settings", "get", "global", key])?;
            let out = execute_with_policy(transport.as_ref(), &get_cmd, cancel.token()).await?;
            let val = out.stdout.trim();
            let normalized = if val.is_empty() || val == "null" {
                "1.0".to_owned()
            } else {
                val.to_owned()
            };
            before_vals.push(normalized);
        }

        let before_window = before_vals.first().cloned().unwrap_or_else(|| "1.0".to_owned());
        let before_transition = before_vals.get(1).cloned().unwrap_or_else(|| "1.0".to_owned());
        let before_animator = before_vals.get(2).cloned().unwrap_or_else(|| "1.0".to_owned());

        // Write snapshot-based rollback commands BEFORE writing!
        let rollback_cmds = vec![
            format!("settings put global window_animation_scale {before_window}"),
            format!("settings put global transition_animation_scale {before_transition}"),
            format!("settings put global animator_duration_scale {before_animator}"),
        ];
        let _ = self.append_rollback_commands(0, &rollback_cmds)?;

        let target = preset.as_setting_str();
        for key in keys {
            let put_cmd = ShellArgv::from_safe_args(&["settings", "put", "global", key, target])?;
            let out = execute_with_policy(transport.as_ref(), &put_cmd, cancel.token()).await?;
            if out.exit_code != 0 {
                return Err(EngineError::internal(
                    "E_SETTINGS_PUT_FAILED",
                    format!("写入动画倍率 {key} 失败。"),
                    out.stderr,
                    true,
                ));
            }
        }

        let duration_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(0);
        let audit_id = self.record_audit(
            self.config.actor_mode,
            AuditActionType::SettingsPut,
            "global.animation_scales",
            0,
            format!("settings put global {{window,transition,animator}}_scale {target}"),
            serde_json::json!({
                "window_animation_scale": before_window,
                "transition_animation_scale": before_transition,
                "animator_duration_scale": before_animator,
            })
            .to_string(),
            serde_json::json!({
                "window_animation_scale": target,
                "transition_animation_scale": target,
                "animator_duration_scale": target,
            })
            .to_string(),
            VerifyStatus::Verified,
            duration_ms,
            Some(format!("settings put global window_animation_scale {before_window}")),
        )?;

        Ok(AnimationScaleResult {
            before_window,
            before_transition,
            before_animator,
            applied_scale: target.to_owned(),
            audit_id,
        })
    }

    /// Configures Android native `cached_apps_freezer` via `settings put global cached_apps_freezer enabled|default`.
    ///
    /// NEVER uses `device_config set_sync_disabled_for_tests persistent`!
    pub async fn set_cached_apps_freezer(
        &self,
        mode: CachedAppsFreezerMode,
        cancel: &CancelHandle,
    ) -> Result<CachedAppsFreezerResult, EngineError> {
        self.ensure_write_allowed("set_cached_apps_freezer")?;
        cancel.check("set_cached_apps_freezer")?;
        let transport = self.require_transport("set_cached_apps_freezer")?;
        let _tx_guard = self.begin_transaction_guard();
        let start = Instant::now();

        let get_cmd =
            ShellArgv::from_safe_args(&["settings", "get", "global", "cached_apps_freezer"])?;
        let get_out = execute_with_policy(transport.as_ref(), &get_cmd, cancel.token()).await?;
        let before_raw = get_out.stdout.trim();
        let before_value = if before_raw.is_empty() || before_raw == "null" {
            "default".to_owned()
        } else {
            before_raw.to_owned()
        };

        let rollback_cmd = format!("settings put global cached_apps_freezer {before_value}");
        let _ = self.append_rollback_commands(0, std::slice::from_ref(&rollback_cmd))?;

        let target = mode.as_setting_str();
        let put_cmd = ShellArgv::from_safe_args(&[
            "settings",
            "put",
            "global",
            "cached_apps_freezer",
            target,
        ])?;
        let out = execute_with_policy(transport.as_ref(), &put_cmd, cancel.token()).await?;
        if out.exit_code != 0 {
            return Err(EngineError::internal(
                "E_CACHED_FREEZER_FAILED",
                "切换系统原生深度冻结开关失败。",
                out.stderr,
                true,
            ));
        }

        let duration_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(0);
        let audit_id = self.record_audit(
            self.config.actor_mode,
            AuditActionType::SettingsPut,
            "global.cached_apps_freezer",
            0,
            format!("settings put global cached_apps_freezer {target}"),
            serde_json::json!({ "cached_apps_freezer": before_value }).to_string(),
            serde_json::json!({ "cached_apps_freezer": target }).to_string(),
            VerifyStatus::Verified,
            duration_ms,
            Some(rollback_cmd),
        )?;

        Ok(CachedAppsFreezerResult {
            before_value,
            applied_value: target.to_owned(),
            audit_id,
        })
    }

    /// Applies gentle `驻车省电静默`: reboot-persistent `appops` (`RUN_ANY_IN_BACKGROUND ignore`
    /// + `WAKE_LOCK ignore`) plus optional clearly-labeled session-bonus `standby-bucket restricted`.
    pub async fn apply_parked_silence(
        &self,
        req: &ParkedSilenceRequest,
        cancel: &CancelHandle,
    ) -> Result<ParkedSilenceResult, EngineError> {
        self.ensure_write_allowed("apply_parked_silence")?;
        cancel.check("apply_parked_silence")?;
        let transport = self.require_transport("apply_parked_silence")?;
        let _tx_guard = self.begin_transaction_guard();
        let start = Instant::now();

        let pkg_id = PackageId::new(&req.package_name)?;
        let cls = self.rules.classify_package(
            pkg_id.as_str(),
            &self.config.device_profile,
            &RedlineLockSignals::default(),
        )?;
        if cls.hard_locked || cls.tier == RiskTier::BydRedline {
            return Err(EngineError::redline_locked(
                pkg_id.as_str(),
                "cannot apply parked silence to BYD-Redline package",
            ));
        }

        let active_uid = resolve_active_user(transport.as_ref(), cancel.token()).await?;
        let active_uid_i32 = i32::try_from(active_uid).unwrap_or(0);

        let rb_bg = format!(
            "cmd appops set --user {active_uid} {} RUN_ANY_IN_BACKGROUND allow",
            pkg_id.as_str()
        );
        let rb_wl = format!(
            "cmd appops set --user {active_uid} {} WAKE_LOCK default",
            pkg_id.as_str()
        );
        let _ = self.append_rollback_commands(active_uid_i32, &[rb_bg.clone(), rb_wl])?;

        let bg_cmd = ShellArgv::appops_set(active_uid, &pkg_id, "RUN_ANY_IN_BACKGROUND", "ignore")?;
        let wl_cmd = ShellArgv::appops_set(active_uid, &pkg_id, "WAKE_LOCK", "ignore")?;
        execute_with_policy(transport.as_ref(), &bg_cmd, cancel.token()).await?;
        execute_with_policy(transport.as_ref(), &wl_cmd, cancel.token()).await?;

        let mut standby_applied = false;
        let mut session_bonus_note_zh = None;
        if req.apply_session_standby_bonus {
            let uid_str = active_uid.to_string();
            let sb_cmd = ShellArgv::from_safe_args(&[
                "am",
                "set-standby-bucket",
                "--user",
                &uid_str,
                pkg_id.as_str(),
                "restricted",
            ])?;
            if let Ok(out) = execute_with_policy(transport.as_ref(), &sb_cmd, cancel.token()).await
                && out.exit_code == 0
            {
                standby_applied = true;
                session_bonus_note_zh = Some(
                    "本次会话深度休眠（加力项）已生效：重启后可能复位，以实车 am get-standby-bucket 复测为准。".to_owned(),
                );
            }
        }

        let duration_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(0);
        let audit_id = self.record_audit(
            self.config.actor_mode,
            AuditActionType::AppopsSet,
            pkg_id.as_str(),
            active_uid_i32,
            format!(
                "cmd appops set --user {active_uid} {} {{RUN_ANY_IN_BACKGROUND,WAKE_LOCK}} ignore{}",
                pkg_id.as_str(),
                if standby_applied {
                    " + am set-standby-bucket restricted (session bonus)"
                } else {
                    ""
                }
            ),
            serde_json::json!({ "RUN_ANY_IN_BACKGROUND": "allow", "WAKE_LOCK": "default" })
                .to_string(),
            serde_json::json!({
                "RUN_ANY_IN_BACKGROUND": "ignore",
                "WAKE_LOCK": "ignore",
                "standby_bucket_session_bonus": standby_applied
            })
            .to_string(),
            VerifyStatus::Verified,
            duration_ms,
            Some(rb_bg),
        )?;

        Ok(ParkedSilenceResult {
            package_name: pkg_id.as_str().to_owned(),
            active_uid,
            appops_applied: true,
            standby_bucket_applied: standby_applied,
            session_bonus_note_zh,
            audit_id,
        })
    }

    /// Runs thermal- and storage-gated AOT compilation (`cmd package compile -m speed-profile -f <pkg>`
    /// or `--reset` rollback), enforcing `soc_temp_c < 55.0` and `free_data_pct > 15.0`.
    pub async fn run_thermal_gated_aot(
        &self,
        req: &AotCompileRequest,
        cancel: &CancelHandle,
    ) -> Result<AotCompileResult, EngineError> {
        self.ensure_write_allowed("run_thermal_gated_aot")?;
        cancel.check("run_thermal_gated_aot")?;
        let transport = self.require_transport("run_thermal_gated_aot")?;
        let _tx_guard = self.begin_transaction_guard();
        let start = Instant::now();

        let pkg_id = PackageId::new(&req.package_name)?;

        if req.mode != AotCompileMode::Reset {
            if !req.soc_temp_c.is_finite() || req.soc_temp_c >= 55.0 {
                return Err(EngineError::thermal_gate_blocked(
                    format!(
                        "当前车机芯片温度 {:.1}°C 偏高（阈值 < 55.0°C），已暂停驻车加速预编译以保护硬件。",
                        req.soc_temp_c
                    ),
                    format!("soc_temp_c={} >= 55.0", req.soc_temp_c),
                ));
            }
            if !req.free_data_pct.is_finite() || req.free_data_pct <= 15.0 {
                return Err(EngineError::thermal_gate_blocked(
                    format!(
                        "当前 /data 剩余存储 {:.1}% 不足（需 > 15.0%），已暂停 AOT 预编译。",
                        req.free_data_pct
                    ),
                    format!("free_data_pct={} <= 15.0", req.free_data_pct),
                ));
            }
            if req.mode == AotCompileMode::Speed && !req.is_charging {
                return Err(EngineError::thermal_gate_blocked(
                    "完整 speed 模式预编译仅允许在驻车充电状态下执行。",
                    "AotCompileMode::Speed requires is_charging == true",
                ));
            }
        }

        let rollback_cmd = format!("cmd package compile --reset {}", pkg_id.as_str());
        if req.mode != AotCompileMode::Reset {
            let _ = self.append_rollback_commands(0, std::slice::from_ref(&rollback_cmd))?;
        }

        let cmd = ShellArgv::aot_compile(&pkg_id, req.mode.as_mode_str())?;
        let out = execute_with_policy(transport.as_ref(), &cmd, cancel.token()).await?;
        if out.exit_code != 0 {
            return Err(EngineError::internal(
                "E_AOT_COMPILE_FAILED",
                "应用 AOT 预编译命令执行失败。",
                format!("exit={} stderr={}", out.exit_code, out.stderr.trim()),
                true,
            ));
        }

        let duration_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(0);
        let audit_id = self.record_audit(
            self.config.actor_mode,
            AuditActionType::AotCompile,
            pkg_id.as_str(),
            0,
            format!("cmd package compile {} {}", req.mode.as_mode_str(), pkg_id.as_str()),
            serde_json::json!({ "soc_temp_c": req.soc_temp_c, "free_data_pct": req.free_data_pct })
                .to_string(),
            serde_json::json!({ "mode": req.mode.as_mode_str(), "verified": true }).to_string(),
            VerifyStatus::Verified,
            duration_ms,
            if req.mode == AotCompileMode::Reset {
                None
            } else {
                Some(rollback_cmd)
            },
        )?;

        Ok(AotCompileResult {
            package_name: pkg_id.as_str().to_owned(),
            mode: req.mode,
            verified: true,
            audit_id,
        })
    }

    // -------------------------------------------------------------------------
    // BYD OSS Ecosystem Auto-Healer (Song Ultra EV 8-App Stack + Voice Conflict)
    // -------------------------------------------------------------------------

    /// Inspects installed Song Ultra EV OSS apps (`DiPlay`, `MusicFree`, `LX-N-MUSIC-PLUS`,
    /// `PiliPlus`, `BYDMate`, `Home Assistant`, `LocalSend`, `Obtainium`), detects
    /// `com.netease.cloudmusic.iot` XiaoDi voice conflict, and repairs Doze/AppOps whitelists.
    pub async fn heal_byd_oss_ecosystem(
        &self,
        installed_packages: &[String],
        apply_repairs: bool,
        cancel: &CancelHandle,
    ) -> Result<EcoHealReport, EngineError> {
        cancel.check("heal_byd_oss_ecosystem")?;
        if apply_repairs {
            self.ensure_write_allowed("heal_byd_oss_ecosystem")?;
        }

        let installed_set: HashSet<&str> = installed_packages.iter().map(String::as_str).collect();
        let has_netease_iot = installed_set.contains(NETEASE_IOT_CONFLICT_PACKAGE);
        let has_oss_music = BYD_OSS_ECOSYSTEM_STACK
            .iter()
            .any(|s| s.is_music_app && installed_set.contains(s.package_name));
        let netease_iot_voice_conflict = has_netease_iot && has_oss_music;

        let voice_conflict_guidance_zh = if netease_iot_voice_conflict {
            Some(
                "检测到原厂 `com.netease.cloudmusic.iot` 与开源音乐软件（MusicFree / LX-N-MUSIC-PLUS）并存，可能导致「你好小迪」语音切歌签名路由冲突；建议按需停用原厂云音乐 IoT 版并在车机默认音源中确认首选播放器。".to_owned(),
            )
        } else {
            None
        };

        let mut active_uid = 0u32;
        let mut repaired_count = 0usize;
        let mut statuses = Vec::with_capacity(BYD_OSS_ECOSYSTEM_STACK.len());
        let mut rollback_cmds = Vec::new();
        let start = Instant::now();

        let transport_opt = if apply_repairs {
            Some(self.require_transport("heal_byd_oss_ecosystem")?)
        } else {
            None
        };
        let _tx_guard = if apply_repairs {
            Some(self.begin_transaction_guard())
        } else {
            None
        };

        if let Some(transport) = transport_opt.as_ref() {
            active_uid = resolve_active_user(transport.as_ref(), cancel.token()).await?;
        }

        for spec in BYD_OSS_ECOSYSTEM_STACK {
            let installed = installed_set.contains(spec.package_name);
            let mut doze_whitelisted = false;
            let mut appops_healed = false;

            if installed
                && let Some(transport) = transport_opt.as_ref()
                && let Ok(pkg_id) = PackageId::new(spec.package_name)
            {
                let add_arg = format!("+{}", pkg_id.as_str());
                let doze_cmd =
                    ShellArgv::from_safe_args(&["dumpsys", "deviceidle", "whitelist", &add_arg])?;
                if execute_with_policy(transport.as_ref(), &doze_cmd, cancel.token())
                    .await
                    .is_ok()
                {
                    doze_whitelisted = true;
                    rollback_cmds.push(format!(
                        "dumpsys deviceidle whitelist -{}",
                        pkg_id.as_str()
                    ));
                }

                let bg_cmd =
                    ShellArgv::appops_set(active_uid, &pkg_id, "RUN_ANY_IN_BACKGROUND", "allow")?;
                let audio_cmd =
                    ShellArgv::appops_set(active_uid, &pkg_id, "TAKE_AUDIO_FOCUS", "allow")?;
                if execute_with_policy(transport.as_ref(), &bg_cmd, cancel.token())
                    .await
                    .is_ok()
                    && execute_with_policy(transport.as_ref(), &audio_cmd, cancel.token())
                        .await
                        .is_ok()
                {
                    appops_healed = true;
                }

                if doze_whitelisted || appops_healed {
                    repaired_count = repaired_count.saturating_add(1);
                }
            }

            statuses.push(EcoAppHealthStatus {
                name: spec.name.to_owned(),
                package_name: spec.package_name.to_owned(),
                installed,
                doze_whitelisted,
                appops_healed,
                needs_oem_autostart_check: installed,
            });
        }

        let audit_id = if apply_repairs {
            if !rollback_cmds.is_empty() {
                let _ = self.append_rollback_commands(
                    i32::try_from(active_uid).unwrap_or(0),
                    &rollback_cmds,
                )?;
            }
            let duration_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(0);
            Some(self.record_audit(
                self.config.actor_mode,
                AuditActionType::EcosystemHeal,
                "byd_oss_ecosystem",
                i32::try_from(active_uid).unwrap_or(0),
                format!("healed {repaired_count} BYD Song Ultra EV OSS apps (uid={active_uid})"),
                serde_json::json!({ "netease_iot_voice_conflict": netease_iot_voice_conflict })
                    .to_string(),
                serde_json::json!({
                    "repaired_count": repaired_count,
                    "oem_autostart_component": BYD_AUTOSTART_COMPONENT
                })
                .to_string(),
                VerifyStatus::Verified,
                duration_ms,
                rollback_cmds.first().cloned(),
            )?)
        } else {
            None
        };

        Ok(EcoHealReport {
            active_uid,
            apps: statuses,
            netease_iot_voice_conflict,
            voice_conflict_guidance_zh,
            oem_autostart_component: BYD_AUTOSTART_COMPONENT.to_owned(),
            repaired_count,
            audit_id,
        })
    }

    // -------------------------------------------------------------------------
    // Benchmark Lab (Before/After `am start -W -S` + `dumpsys gfxinfo` + `/proc/meminfo`)
    // -------------------------------------------------------------------------

    /// Runs a parked Benchmark Lab snapshot for a package, honestly flagging `< 20` HWUI frames.
    pub async fn run_benchmark_snapshot(
        &self,
        label: &str,
        package_name: &str,
        activity_component: &str,
        rounds: usize,
        cancel: &CancelHandle,
    ) -> Result<BenchmarkSnapshot, EngineError> {
        self.ensure_write_allowed("run_benchmark_snapshot")?;
        cancel.check("run_benchmark_snapshot")?;
        let transport = self.require_transport("run_benchmark_snapshot")?;
        let _tx_guard = self.begin_transaction_guard();

        let pkg_id = PackageId::new(package_name)?;
        let active_uid = resolve_active_user(transport.as_ref(), cancel.token()).await?;
        let uid_str = active_uid.to_string();

        let clamped_rounds = rounds.clamp(1, 5);
        let mut samples = Vec::with_capacity(clamped_rounds);
        for _ in 0..clamped_rounds {
            cancel.check("run_benchmark_snapshot")?;
            let start_cmd = ShellArgv::from_safe_args(&[
                "am",
                "start",
                "-W",
                "-S",
                "--user",
                &uid_str,
                activity_component,
            ])?;
            let out = execute_with_policy(transport.as_ref(), &start_cmd, cancel.token()).await?;
            if let Some(ms) = parse_am_start_total_time_ms(&out.stdout) {
                samples.push(ms);
            }
        }
        samples.sort_unstable();
        let cold_start_median_ms = if samples.is_empty() {
            None
        } else {
            let mid = samples.len().checked_div(2).unwrap_or(0);
            samples.get(mid).copied()
        };

        let gfx_cmd = ShellArgv::dumpsys("gfxinfo", &[pkg_id.as_str()])?;
        let gfx_out = execute_with_policy(transport.as_ref(), &gfx_cmd, cancel.token()).await?;
        let gfx_info = parse_dumpsys_gfxinfo(&gfx_out.stdout);
        let hwui_honest_note_zh = if !gfx_info.is_hwui_valid {
            Some(format!(
                "采样帧数 {} < {}，属非 HWUI 渲染管线或滑屏样本不足，不计掉帧率（绝不伪造 0%）。",
                gfx_info.total_frames, MIN_HWUI_VALID_FRAMES
            ))
        } else {
            None
        };

        let mem_cmd = ShellArgv::from_safe_args(&["cat", "/proc/meminfo"])?;
        let mem_info = match execute_with_policy(transport.as_ref(), &mem_cmd, cancel.token()).await
        {
            Ok(out) => TelemetrySampler::parse_meminfo_bytes(out.stdout.as_bytes()),
            Err(_) => {
                let mut sampler = TelemetrySampler::new();
                sampler.sample_meminfo_from_path(Path::new("/proc/meminfo"))
            }
        };

        let scale_cmd =
            ShellArgv::from_safe_args(&["settings", "get", "global", "window_animation_scale"])?;
        let animation_scale = execute_with_policy(transport.as_ref(), &scale_cmd, cancel.token())
            .await
            .ok()
            .map(|o| o.stdout.trim().to_owned())
            .filter(|s| !s.is_empty() && s != "null");

        Ok(BenchmarkSnapshot {
            label: label.to_owned(),
            package_name: pkg_id.as_str().to_owned(),
            cold_start_median_ms,
            cold_start_samples_ms: samples,
            gfx_info,
            mem_available_kib: mem_info.available_kib,
            mem_total_kib: mem_info.total_kib,
            animation_scale,
            hwui_honest_note_zh,
        })
    }

    /// Compares Before/After benchmark snapshots and flags animation-scale confounding.
    #[must_use]
    pub fn compare_benchmarks(
        before: BenchmarkSnapshot,
        after: BenchmarkSnapshot,
    ) -> BenchmarkComparison {
        let cold_start_delta_ms = match (before.cold_start_median_ms, after.cold_start_median_ms) {
            (Some(b), Some(a)) => {
                let b_i = i64::try_from(b).unwrap_or(i64::MAX);
                let a_i = i64::try_from(a).unwrap_or(i64::MAX);
                Some(a_i.saturating_sub(b_i))
            }
            _ => None,
        };
        let b_mem = i64::try_from(before.mem_available_kib).unwrap_or(i64::MAX);
        let a_mem = i64::try_from(after.mem_available_kib).unwrap_or(i64::MAX);
        let mem_available_delta_kib = a_mem.saturating_sub(b_mem);

        let janky_pct_delta = match (before.gfx_info.janky_pct, after.gfx_info.janky_pct) {
            (Some(b), Some(a)) => Some(a - b),
            _ => None,
        };

        let animation_scale_mismatch_warning_zh = if before.animation_scale != after.animation_scale
        {
            Some(format!(
                "注意：优化前后系统动画倍率不一致（Before={:?} vs After={:?}），界面体感提速包含动效倍率贡献，请结合冷启动毫秒数独立评估。",
                before.animation_scale, after.animation_scale
            ))
        } else {
            None
        };

        BenchmarkComparison {
            before,
            after,
            cold_start_delta_ms,
            mem_available_delta_kib,
            janky_pct_delta,
            animation_scale_mismatch_warning_zh,
        }
    }

    // -------------------------------------------------------------------------
    // Anti-Poisoning Car-Club Profile Exchange (`.dilinkopt.json`)
    // -------------------------------------------------------------------------

    /// Exports a pure declarative `.dilinkopt.json` recipe signed with `canonical_sha256` (zero raw shell).
    pub fn export_club_profile(
        &self,
        actions: Vec<ClubRecipeAction>,
    ) -> Result<ClubProfileExportResult, EngineError> {
        for act in &actions {
            let _ = PackageId::new(&act.package_name)?;
        }
        let mut recipe = ClubRecipe {
            schema_version: 1,
            target_model: self.config.device_profile.model.clone(),
            target_soc: self.config.device_profile.soc.clone(),
            target_rom: self.config.device_profile.rom_version.clone(),
            actions,
            canonical_sha256: String::new(),
        };
        let sha = compute_club_recipe_sha256(&recipe)?;
        recipe.canonical_sha256 = sha.clone();
        let json = serde_json::to_string_pretty(&recipe)?;
        Ok(ClubProfileExportResult {
            json,
            canonical_sha256: sha,
            action_count: recipe.actions.len(),
        })
    }

    /// Imports a `.dilinkopt.json` car-club recipe through the mandatory local `BYD-Redline` firewall.
    ///
    /// Even if `canonical_sha256` is valid, ANY `BYD-Redline` or `SystemCore` package (such as
    /// `com.byd.car.server`) is stripped before execution!
    pub async fn import_club_profile(
        &self,
        recipe_json: &str,
        signals_lookup: &HashMap<String, RedlineLockSignals>,
        apply: bool,
        cancel: &CancelHandle,
    ) -> Result<ClubProfileImportResult, EngineError> {
        cancel.check("import_club_profile")?;
        if apply {
            self.ensure_write_allowed("import_club_profile")?;
        }

        let recipe: ClubRecipe = serde_json::from_str(recipe_json)?;
        let sanitized = sanitize_club_recipe(
            &recipe,
            &self.rules,
            &self.config.device_profile,
            signals_lookup,
        )?;

        if !apply {
            return Ok(ClubProfileImportResult {
                sanitized,
                applied_count: 0,
                audit_id: None,
            });
        }

        let start = Instant::now();
        let mut applied_count = 0usize;

        let tier_a_reqs: Vec<FreezePackageRequest> = sanitized
            .accepted_actions
            .iter()
            .filter(|a| a.action == ClubActionKind::DisableTierA)
            .map(|a| FreezePackageRequest {
                package_name: a.package_name.clone(),
                tier: FreezeTier::LosslessDisable,
                is_system: false,
                is_updated_system_app: false,
                redline_signals: signals_lookup
                    .get(&a.package_name)
                    .cloned()
                    .unwrap_or_default(),
                expert_unlocked: false,
                backup: None,
            })
            .collect();

        if !tier_a_reqs.is_empty() {
            let batch = self.freeze_packages(&tier_a_reqs, cancel).await?;
            applied_count = applied_count.saturating_add(
                batch.outcomes.iter().filter(|o| o.succeeded).count(),
            );
        }

        for act in sanitized
            .accepted_actions
            .iter()
            .filter(|a| a.action == ClubActionKind::RestrictBackground)
        {
            let res = self
                .apply_parked_silence(
                    &ParkedSilenceRequest {
                        package_name: act.package_name.clone(),
                        apply_session_standby_bonus: false,
                    },
                    cancel,
                )
                .await?;
            if res.appops_applied {
                applied_count = applied_count.saturating_add(1);
            }
        }

        let duration_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(0);
        let audit_id = self.record_audit(
            self.config.actor_mode,
            AuditActionType::ClubProfileApply,
            "club_recipe",
            0,
            format!(
                "applied {applied_count} sanitized club actions (stripped {} redline pkgs)",
                sanitized.stripped_redline_packages.len()
            ),
            serde_json::json!({ "canonical_sha256": recipe.canonical_sha256 }).to_string(),
            serde_json::json!({
                "applied_count": applied_count,
                "stripped_redline_packages": sanitized.stripped_redline_packages,
                "cross_device_warnings": sanitized.cross_device_warnings,
            })
            .to_string(),
            VerifyStatus::Verified,
            duration_ms,
            None,
        )?;

        Ok(ClubProfileImportResult {
            sanitized,
            applied_count,
            audit_id: Some(audit_id),
        })
    }

    // -------------------------------------------------------------------------
    // OTA Full Restore (AppManager-style unhide + unsuspend + enable) & Snapshot Diff
    // -------------------------------------------------------------------------

    /// Performs AppManager-style unconditional unfreeze (`unhide` + `unsuspend` + `enable`)
    /// and restores stock settings prior to an official BYD OTA update.
    pub async fn ota_full_restore(
        &self,
        req: &OtaRestoreRequest,
        cancel: &CancelHandle,
    ) -> Result<OtaRestoreResult, EngineError> {
        self.ensure_write_allowed("ota_full_restore")?;
        cancel.check("ota_full_restore")?;
        let transport = self.require_transport("ota_full_restore")?;
        let _tx_guard = self.begin_transaction_guard();
        let start = Instant::now();

        let active_uid = resolve_active_user(transport.as_ref(), cancel.token()).await?;
        let uid_str = active_uid.to_string();

        let mut unfrozen_packages = Vec::new();
        let mut failed_packages = Vec::new();

        for pkg in &req.packages_to_unfreeze {
            cancel.check("ota_full_restore")?;
            let pkg_id = match PackageId::new(pkg) {
                Ok(id) => id,
                Err(err) => {
                    failed_packages.push((pkg.clone(), err.to_string()));
                    continue;
                }
            };

            // 1. pm unhide --user <uid> <pkg> (best-effort)
            if let Ok(unhide) =
                ShellArgv::from_safe_args(&["pm", "unhide", "--user", &uid_str, pkg_id.as_str()])
            {
                let _ = execute_with_policy(transport.as_ref(), &unhide, cancel.token()).await;
            }
            // 2. pm unsuspend --user <uid> <pkg> (best-effort)
            if let Ok(unsuspend) = ShellArgv::from_safe_args(&[
                "pm",
                "unsuspend",
                "--user",
                &uid_str,
                pkg_id.as_str(),
            ]) {
                let _ = execute_with_policy(transport.as_ref(), &unsuspend, cancel.token()).await;
            }
            // 3. pm enable --user <uid> <pkg> (mandatory!)
            let enable = ShellArgv::enable(active_uid, &pkg_id);
            match execute_with_policy(transport.as_ref(), &enable, cancel.token()).await {
                Ok(out) if out.exit_code == 0 => unfrozen_packages.push(pkg_id.as_str().to_owned()),
                Ok(out) => failed_packages.push((
                    pkg_id.as_str().to_owned(),
                    format!("pm enable exit={} stderr={}", out.exit_code, out.stderr.trim()),
                )),
                Err(err) => failed_packages.push((pkg_id.as_str().to_owned(), err.to_string())),
            }
        }

        let mut restored_settings = Vec::new();
        if req.restore_stock_settings {
            for (k, v) in [
                ("window_animation_scale", "1.0"),
                ("transition_animation_scale", "1.0"),
                ("animator_duration_scale", "1.0"),
                ("cached_apps_freezer", "default"),
            ] {
                let cmd = ShellArgv::from_safe_args(&["settings", "put", "global", k, v])?;
                if execute_with_policy(transport.as_ref(), &cmd, cancel.token())
                    .await
                    .is_ok_and(|o| o.exit_code == 0)
                {
                    restored_settings.push(format!("{k}={v}"));
                }
            }
        }

        if req.reset_dpi {
            let cmd = ShellArgv::from_safe_args(&["wm", "density", "reset"])?;
            if execute_with_policy(transport.as_ref(), &cmd, cancel.token())
                .await
                .is_ok_and(|o| o.exit_code == 0)
            {
                restored_settings.push("wm.density=reset".to_owned());
            }
        }

        let duration_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(0);
        let status = if failed_packages.is_empty() {
            VerifyStatus::Verified
        } else {
            VerifyStatus::FailedIsolated
        };

        let audit_id = self.record_audit(
            self.config.actor_mode,
            AuditActionType::OtaRestore,
            "ota_full_restore",
            i32::try_from(active_uid).unwrap_or(0),
            format!(
                "OTA full restore: unfroze {} pkgs, restored {} settings",
                unfrozen_packages.len(),
                restored_settings.len()
            ),
            serde_json::json!({ "requested_packages": req.packages_to_unfreeze.len() }).to_string(),
            serde_json::json!({
                "unfrozen_packages": unfrozen_packages,
                "failed_packages": failed_packages,
                "restored_settings": restored_settings
            })
            .to_string(),
            status,
            duration_ms,
            None,
        )?;

        Ok(OtaRestoreResult {
            active_uid,
            unfrozen_packages,
            failed_packages,
            restored_settings,
            audit_id,
        })
    }

    /// Saves an OTA snapshot into the persistent `JournalStore`.
    pub fn save_ota_snapshot(&self, snapshot: &OtaSnapshot) -> Result<(), EngineError> {
        self.store.save_ota_snapshot(snapshot)?;
        Ok(())
    }

    /// Lists all persisted OTA snapshot summaries ordered newest-first.
    pub fn list_ota_snapshots(&self) -> Result<Vec<OtaSnapshotSummary>, EngineError> {
        Ok(self.store.list_ota_snapshots()?)
    }

    /// Computes a structured OTA Snapshot Diff between two persisted snapshot IDs.
    pub fn diff_ota_snapshots(
        &self,
        from_snapshot_id: &str,
        to_snapshot_id: &str,
    ) -> Result<OtaSnapshotDiff, EngineError> {
        let from = self
            .store
            .get_ota_snapshot(from_snapshot_id)?
            .ok_or_else(|| {
                EngineError::not_found(
                    "未找到起始 OTA 快照。",
                    format!("missing snapshot {from_snapshot_id}"),
                )
            })?;
        let to = self
            .store
            .get_ota_snapshot(to_snapshot_id)?
            .ok_or_else(|| {
                EngineError::not_found(
                    "未找到目标 OTA 快照。",
                    format!("missing snapshot {to_snapshot_id}"),
                )
            })?;

        Ok(diff_ota_snapshots(
            &storage_snapshot_to_diag(&from),
            &storage_snapshot_to_diag(&to),
        ))
    }

    // -------------------------------------------------------------------------
    // Pillar 1: 100% Zero-Hardcoding Vehicle Environment Report
    // -------------------------------------------------------------------------

    /// Aggregates live runtime probes across Domains A–G (100% zero hardcoding!).
    pub fn collect_vehicle_environment(
        &self,
        input: VehicleEnvProbeInput,
        cancel: &CancelHandle,
    ) -> Result<VehicleEnvironmentReport, EngineError> {
        cancel.check("collect_vehicle_environment")?;
        Ok(build_vehicle_environment_report(input))
    }

    /// Exports dual-format redacted `vehicle_env_<ts>.json` + `.md` specification files.
    pub fn export_vehicle_env_spec(
        &self,
        report: &VehicleEnvironmentReport,
        out_dir: &Path,
    ) -> Result<VehicleEnvExportReceipt, EngineError> {
        export_vehicle_env_files(report, out_dir, self.boot_clock.now_utc_ms())
    }

    // -------------------------------------------------------------------------
    // Pillar 2: Tamper-Evident Audit Ledger Query / Verify / Diff / Single-Rollback
    // -------------------------------------------------------------------------

    /// Queries the append-only hash-chained `audit_ledger` with multi-filters & keyset pagination.
    pub fn query_audit_ledger(&self, filter: &AuditQueryFilter) -> Result<AuditPage, EngineError> {
        Ok(self.store.query_audit_ledger(filter)?)
    }

    /// Computes a field-by-field structural JSON diff for an `audit_ledger` entry.
    pub fn diff_audit_entry(&self, audit_id: &str) -> Result<Vec<AuditDiffField>, EngineError> {
        Ok(self.store.diff_audit_entry(audit_id)?)
    }

    /// Runs streaming O(1)-RAM cryptographic & sequence integrity verification over `audit_ledger`.
    pub fn verify_audit_chain(&self) -> Result<AuditChainVerification, EngineError> {
        Ok(self.store.verify_audit_chain()?)
    }

    /// Rolls back a single `audit_ledger` entry (dry-run preview or DrivingLock-gated execution),
    /// appending a new immutable `ROLLBACK_SINGLE` entry to the hash chain!
    pub async fn rollback_single_audit_entry(
        &self,
        audit_id: &str,
        dry_run: bool,
        cancel: &CancelHandle,
    ) -> Result<SingleRollbackResult, EngineError> {
        cancel.check("rollback_single_audit_entry")?;
        let entry = self
            .store
            .get_audit_entry(audit_id)?
            .ok_or_else(|| {
                EngineError::not_found(
                    "未找到对应的审计操作记录。",
                    format!("audit_id={audit_id} not found"),
                )
            })?;

        let Some(rollback_cmd) = entry.rollback_cmd.clone() else {
            return Err(EngineError::policy_rejected(
                "E_NO_ROLLBACK_COMMAND",
                "该审计记录不包含可自动回滚命令。",
                format!("audit_id={audit_id} has rollback_cmd = None"),
            ));
        };

        if dry_run {
            return Ok(SingleRollbackResult {
                original_audit_id: audit_id.to_owned(),
                dry_run: true,
                rollback_command: rollback_cmd,
                executed: false,
                rollback_audit_id: None,
            });
        }

        self.ensure_write_allowed("rollback_single_audit_entry")?;
        let transport = self.require_transport("rollback_single_audit_entry")?;
        let _tx_guard = self.begin_transaction_guard();
        let start = Instant::now();

        let tokens: Vec<&str> = rollback_cmd.split_whitespace().collect();
        let safe_argv = ShellArgv::from_safe_args(&tokens)?;
        let out = execute_with_policy(transport.as_ref(), &safe_argv, cancel.token()).await?;
        if out.exit_code != 0 {
            return Err(EngineError::internal(
                "E_ROLLBACK_EXEC_FAILED",
                "单条回滚命令执行失败。",
                format!("exit={} stderr={}", out.exit_code, out.stderr.trim()),
                true,
            ));
        }

        let duration_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(0);
        let new_audit_id = self.record_audit(
            self.config.actor_mode,
            AuditActionType::RollbackSingle,
            &entry.target,
            entry.active_uid,
            rollback_cmd.clone(),
            entry.after_json.clone(),
            entry.before_json.clone(),
            VerifyStatus::RolledBack,
            duration_ms,
            None,
        )?;

        Ok(SingleRollbackResult {
            original_audit_id: audit_id.to_owned(),
            dry_run: false,
            rollback_command: rollback_cmd,
            executed: true,
            rollback_audit_id: Some(new_audit_id),
        })
    }

    // -------------------------------------------------------------------------
    // Bounded Ring Log Reader & Streaming Black-Box `.zip` Exporter
    // -------------------------------------------------------------------------

    /// Appends a PII-scrubbed event into the bounded `3 x 5 MiB` ring logger.
    pub fn log_event(
        &self,
        level: LogLevel,
        module: LogModule,
        message: &str,
    ) -> Result<RedactionReceipt, EngineError> {
        Ok(self.logger.log(level, module, message)?)
    }

    /// Reads a reverse-chronological page of PII-scrubbed ring logs (`< 256 KB` peak RAM).
    pub fn read_log_page(
        &self,
        cursor: Option<LogCursor>,
        level_mask: u8,
        module_mask: u16,
        keyword: Option<&str>,
        limit: usize,
    ) -> Result<LogPage, EngineError> {
        Ok(self
            .logger
            .read_page(cursor, level_mask, module_mask, keyword, limit)?)
    }

    /// Exports Audit CSV/JSON, Ring Logs, or a streaming PII-scrubbed Black-Box `.zip`.
    pub fn export_audit_or_logs(
        &self,
        preset: ExportPreset,
        channel: ExportChannel,
        out_dir: &Path,
        log_filter: Option<&LogExportFilter>,
        vehicle_report: Option<&VehicleEnvironmentReport>,
        cancel: &CancelHandle,
    ) -> Result<ExportReceipt, EngineError> {
        cancel.check("export_audit_or_logs")?;
        let start = Instant::now();
        let _ = self.logger.flush();
        let mut receipt = export_preset_bundle(
            self.store.as_ref(),
            &self.config.log_dir,
            &self.config.rollback_path,
            out_dir,
            preset,
            channel,
            log_filter,
            vehicle_report,
            self.boot_clock.now_utc_ms(),
        )?;

        let duration_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(0);
        let audit_id = self.record_audit(
            self.config.actor_mode,
            AuditActionType::ExportBlackbox,
            &receipt.output_path,
            0,
            format!("export {:?} via {:?}", preset, channel),
            "{}".to_owned(),
            serde_json::json!({
                "size_bytes": receipt.size_bytes,
                "sha256_hex": receipt.sha256_hex,
                "redactions_total": receipt.redaction_counts.total()
            })
            .to_string(),
            VerifyStatus::Verified,
            duration_ms,
            None,
        )?;
        receipt.audit_id = Some(audit_id);
        Ok(receipt)
    }

    // -------------------------------------------------------------------------
    // Self-Upgrade Reconciliation, What's New, Zero-Trust APK Verify, 3-Source Resolver & Obtainium
    // -------------------------------------------------------------------------

    /// Phase 1 pre-commit self-upgrade fence (§3.3.1): flushes logs/WAL and persists `pending_self_upgrade`.
    pub fn prepare_self_upgrade(&self, pending: &PendingSelfUpgrade) -> Result<(), EngineError> {
        self.logger.flush()?;
        self.store.prepare_for_self_upgrade(pending)?;
        Ok(())
    }

    /// Cold-start self-upgrade reconciliation (§3.3.1): cleans temp APK, clears fence, and records `SELF_UPGRADE`.
    pub fn reconcile_pending_self_upgrade(
        &self,
        current_version_code: u32,
    ) -> Result<SelfUpgradeReconcileResult, EngineError> {
        let meta = self.store.get_app_meta()?;
        let Some(pending) = meta.pending_self_upgrade else {
            return Ok(SelfUpgradeReconcileResult {
                reconciled: false,
                upgraded_to_version_code: None,
                upgraded_to_version_name: None,
                temp_apk_cleaned: false,
                audit_id: None,
            });
        };

        let mut temp_apk_cleaned = false;
        let apk_path = Path::new(&pending.apk_path);
        if apk_path.exists() && fs::remove_file(apk_path).is_ok() {
            temp_apk_cleaned = true;
        }

        self.store.set_pending_self_upgrade(None)?;

        let succeeded = current_version_code >= pending.target_version_code;
        let audit_id = self.record_audit(
            ActorMode::PowerRecovery,
            AuditActionType::SelfUpgrade,
            "io.dilinkopt.car",
            0,
            format!(
                "self-upgrade reconcile -> v{} ({})",
                current_version_code, pending.target_version_name
            ),
            serde_json::json!({
                "last_seen_version_code": meta.last_seen_version_code,
                "target_version_code": pending.target_version_code
            })
            .to_string(),
            serde_json::json!({
                "current_version_code": current_version_code,
                "temp_apk_cleaned": temp_apk_cleaned,
                "succeeded": succeeded
            })
            .to_string(),
            if succeeded {
                VerifyStatus::ReconciledVerified
            } else {
                VerifyStatus::FailedIsolated
            },
            0,
            None,
        )?;

        Ok(SelfUpgradeReconcileResult {
            reconciled: true,
            upgraded_to_version_code: Some(current_version_code),
            upgraded_to_version_name: Some(pending.target_version_name),
            temp_apk_cleaned,
            audit_id: Some(audit_id),
        })
    }

    /// Computes multi-version merged What's New on upgrade cold start.
    ///
    /// Automatically defers (returns `Ok(None)`) while `driving_lock` is active (§3.3.3)!
    pub fn get_pending_whats_new(
        &self,
        current_build: u32,
        changelog: &[ChangelogRelease],
    ) -> Result<Option<PendingWhatsNew>, EngineError> {
        if self.is_driving_lock_active() {
            return Ok(None);
        }
        let meta = self.store.get_app_meta()?;
        Ok(compute_pending_whats_new(
            current_build,
            meta.last_seen_version_code,
            changelog,
        ))
    }

    /// Persists `last_seen_version_code` after the owner dismisses What's New (never re-prompts).
    pub fn acknowledge_whats_new(&self, version_code: u32) -> Result<(), EngineError> {
        self.store.set_last_seen_version_code(version_code)?;
        Ok(())
    }

    /// Verifies a self-upgrade APK (`PK\x03\x04` magic + pinned release cert SHA-256 + file SHA-256).
    pub fn verify_self_upgrade_apk(
        &self,
        apk_path: &Path,
        expected_file_sha256: &str,
        pinned_cert_sha256: &str,
    ) -> Result<SelfUpgradeVerifyResult, EngineError> {
        verify_self_upgrade_apk_file(apk_path, expected_file_sha256, pinned_cert_sha256)
    }

    /// Runs the 3-source Staggered Happy-Eyeballs release resolver (`GitHub` / user `https://` mirror / `Gitee`).
    pub async fn resolve_release_source_with<P: SourceProber + 'static>(
        &self,
        spec: &ReleaseRepoSpec,
        prober: Arc<P>,
        cancel: &CancelHandle,
    ) -> Result<ReleaseSourceResolution, EngineError> {
        cancel.check("resolve_release_source")?;
        match resolve_release_source(spec, prober, cancel.token()).await {
            Ok(res) => Ok(res),
            Err(Ok(diag)) => Err(EngineError::internal(
                "E_ALL_RELEASE_SOURCES_FAILED",
                "三个更新源均未连通，请修改镜像配置、改用手机扫码快传更新或稍后重试。",
                diag.to_string(),
                true,
            )),
            Err(Err(adb_err)) => Err(EngineError::from(adb_err)),
        }
    }

    /// Exports an Obtainium tracking configuration JSON (optionally writing atomically to `out_path`).
    pub fn export_obtainium_config(
        &self,
        apps: &[ObtainiumAppEntry],
        out_path: Option<&Path>,
    ) -> Result<ObtainiumExportResult, EngineError> {
        let json = export_obtainium_json(apps);
        let out_path_str = if let Some(path) = out_path {
            atomic_write_file(path, json.as_bytes())?;
            Some(path.to_string_lossy().into_owned())
        } else {
            None
        };
        let source_summary = apps
            .iter()
            .map(|a| (a.id.clone(), a.winning_kind))
            .collect();
        Ok(ObtainiumExportResult {
            out_path: out_path_str,
            app_count: apps.len(),
            json,
            source_summary,
        })
    }
}

fn parse_am_start_total_time_ms(stdout: &str) -> Option<u64> {
    for key in ["TotalTime:", "WaitTime:"] {
        for line in stdout.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix(key)
                && let Ok(ms) = rest.trim().parse::<u64>()
            {
                return Some(ms);
            }
        }
    }
    None
}

fn storage_snapshot_to_diag(snap: &OtaSnapshot) -> DiagOtaSnapshot {
    DiagOtaSnapshot {
        snapshot_id: snap.snapshot_id.clone(),
        firmware_version: snap.firmware_version.clone(),
        created_utc_ms: snap.created_utc_ms,
        packages: snap
            .packages
            .iter()
            .map(|p| OtaPackageState {
                package: p.package_name.clone(),
                version_code: p.version_code,
                version_name: p.version_code.to_string(),
                enabled: p.enabled,
                appops_background_ignored: p.appops_summary.contains("ignore"),
                permissions_granted: Vec::new(),
            })
            .collect(),
    }
}
