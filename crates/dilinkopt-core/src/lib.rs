//! Platform-independent DiLinkOpt orchestration core (`DiLinkOptEngine`).
//!
//! Coordinates 2PC power-loss-safe transactions, `DrivingLock` & AVM preemption RAII guards,
//! two-tier intuitive package freeze (`LosslessDisable` / `DeepSlimUpdatedSystem`),
//! 15s `CLOCK_BOOTTIME` DPI watchdog, optimizer suites, BYD OSS ecosystem auto-healer,
//! Benchmark Lab, anti-poisoning `.dilinkopt.json` exchange, OTA full restore,
//! 100% zero-hardcoding Vehicle Environment reports, tamper-evident `audit_ledger`,
//! bounded ring log reader, streaming Black-Box `.zip` exporter, self-upgrade verification,
//! 3-source staggered release resolver, and Obtainium JSON export.

pub mod engine;
pub mod error;
pub mod export;
pub mod types;

pub use dilinkopt_adb as adb;
pub use dilinkopt_audit as audit;
pub use dilinkopt_cleaner as cleaner;
pub use dilinkopt_diag as diag;
pub use dilinkopt_lan as lan;
pub use dilinkopt_log as log;
pub use dilinkopt_storage as storage;

pub use engine::{DiLinkOptEngine, EngineConfig};
pub use error::{CancelHandle, CoreError, DrivingLock, EngineError, TransactionGuard};
pub use export::build_deflated_zip;
pub use types::{
    AnimationScalePreset, AnimationScaleResult, AotCompileMode, AotCompileRequest,
    AotCompileResult, BYD_AUTOSTART_COMPONENT, BYD_OSS_ECOSYSTEM_STACK, BackupMetadata,
    BenchmarkComparison, BenchmarkSnapshot, BootClock, CachedAppsFreezerMode,
    CachedAppsFreezerResult, ClubProfileExportResult, ClubProfileImportResult,
    DEFAULT_DPI_WATCHDOG_DURATION, DpiApplyResult, DpiReconcileResult, EcoAppHealthStatus,
    EcoHealReport, ExportChannel, ExportPreset, ExportReceipt, FreezeBatchResult,
    FreezePackageOutcome, FreezePackageRequest, FreezeTier, LogExportFilter,
    NETEASE_IOT_CONFLICT_PACKAGE, ObtainiumExportResult, OssEcoAppSpec, OtaRestoreRequest,
    OtaRestoreResult, ParkedSilenceRequest, ParkedSilenceResult, PersistedDpiWatchdog,
    SelfUpgradeReconcileResult, SelfUpgradeVerifyResult, SingleRollbackResult, SystemBootClock,
    VehicleEnvExportReceipt, default_song_ultra_obtainium_entries,
};

/// Returns crate metadata version for diagnostics.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, HashMap};
    use std::fs::File;
    use std::io::Read;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use dilinkopt_adb::{MockTransport, PrivilegeChannel as AdbChannel, UpdateSourcePolicy};
    use dilinkopt_audit::{
        APK_SIG_BLOCK_MAGIC, APK_SIGNATURE_SCHEME_V2_ID, ClubActionKind, ClubRecipeAction,
        RedlineLockSignals, sha256_hex,
    };
    use dilinkopt_diag::{FieldStatus, VehicleEnvProbeInput};
    use dilinkopt_log::{LEVEL_MASK_ALL, LogLevel, LogModule, MODULE_MASK_ALL};
    use dilinkopt_storage::{
        AuditActionType, AuditQueryFilter, ChangelogCategory, ChangelogItem, ChangelogRelease,
        FileJournalStore, OtaSnapshot, OtaSnapshotPackage, PendingSelfUpgrade, VerifyStatus,
        verify_rollback_file,
    };
    use zip::ZipArchive;

    #[derive(Debug)]
    struct ControllableBootClock {
        boot_ms: AtomicU64,
        utc_ms: i64,
    }

    impl ControllableBootClock {
        fn new(initial_boot_ms: u64, utc_ms: i64) -> Self {
            Self {
                boot_ms: AtomicU64::new(initial_boot_ms),
                utc_ms,
            }
        }

        fn advance_boot_ms(&self, delta: u64) {
            self.boot_ms.fetch_add(delta, Ordering::SeqCst);
        }
    }

    impl BootClock for ControllableBootClock {
        fn now_boottime_ms(&self) -> u64 {
            self.boot_ms.load(Ordering::SeqCst)
        }

        fn now_utc_ms(&self) -> i64 {
            self.utc_ms
        }
    }

    fn make_engine(
        tmp: &tempfile::TempDir,
        mock: Option<Arc<MockTransport>>,
        dpi_duration: Duration,
        clock: Arc<dyn BootClock>,
    ) -> Result<DiLinkOptEngine, EngineError> {
        let mut cfg = EngineConfig::new(tmp.path());
        cfg.dpi_watchdog_duration = dpi_duration;
        let store = Arc::new(FileJournalStore::open(&cfg.state_dir)?);
        let transport = mock.map(|m| m as Arc<dyn dilinkopt_adb::PrivilegeTransport>);
        DiLinkOptEngine::with_components(cfg, store, transport, clock)
    }

    #[tokio::test]
    async fn freeze_packages_supports_user_0_and_android14_user_10_and_zero_pm_clear()
    -> Result<(), Box<dyn std::error::Error>> {
        for uid in [0u32, 10u32] {
            let tmp = tempfile::tempdir()?;
            let mock = Arc::new(MockTransport::new(AdbChannel::ShizukuUid2000));
            let clock = Arc::new(ControllableBootClock::new(10_000, 1_700_000_000_000));
            let engine = make_engine(&tmp, Some(Arc::clone(&mock)), Duration::from_secs(15), clock)?;

            mock.push_ok(format!("{uid}\n")); // am get-current-user
            mock.push_ok(""); // am force-stop --user <uid>
            mock.push_ok("Package com.qiyi.video new state: disabled-user\n"); // pm disable-user
            mock.push_ok("package:com.qiyi.video\n"); // pm list packages -d --user <uid>

            let cancel = CancelHandle::new();
            let res = engine
                .freeze_packages(
                    &[FreezePackageRequest {
                        package_name: "com.qiyi.video".to_owned(),
                        tier: FreezeTier::LosslessDisable,
                        is_system: false,
                        is_updated_system_app: false,
                        redline_signals: RedlineLockSignals::default(),
                        expert_unlocked: false,
                        backup: None,
                    }],
                    &cancel,
                )
                .await?;

            assert_eq!(res.active_uid, uid);
            assert_eq!(res.outcomes.len(), 1);
            let first = res.outcomes.first().ok_or("missing outcome")?;
            assert!(first.succeeded);
            assert_eq!(first.verify_status, VerifyStatus::Verified);
            assert_eq!(
                first.rollback_cmd.as_deref(),
                Some(format!("pm enable --user {uid} com.qiyi.video").as_str())
            );
            assert_eq!(engine.active_transaction_count(), 0);

            // Verify zero `pm clear` was ever executed, and exact `--user <uid>` was used.
            let cmds = mock.recorded_commands();
            assert!(!cmds.iter().any(|c| c.argv.iter().any(|a| a == "clear")));
            assert!(cmds.iter().any(|c| {
                c.argv
                    == vec![
                        "pm",
                        "disable-user",
                        "--user",
                        &uid.to_string(),
                        "com.qiyi.video",
                    ]
            }));

            // Verify atomic rollback.txt SHA-256 & audit chain integrity
            let rb_ver = verify_rollback_file(engine.rollback_path())?;
            assert!(rb_ver.valid);
            assert_eq!(rb_ver.active_uid, Some(i32::try_from(uid).unwrap_or(0)));
            let chain = engine.verify_audit_chain()?;
            assert!(chain.valid);
            assert_eq!(chain.checked_entries, 1);
        }
        Ok(())
    }

    #[tokio::test]
    async fn driving_lock_blocks_all_write_methods_and_tx_guard_tracks_count()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let mock = Arc::new(MockTransport::new(AdbChannel::ShizukuUid2000));
        let clock = Arc::new(ControllableBootClock::new(1000, 1_700_000_000_000));
        let engine = make_engine(&tmp, Some(Arc::clone(&mock)), Duration::from_secs(15), clock)?;

        // RAII TransactionGuard increments & auto-decrements on Drop
        assert_eq!(engine.active_transaction_count(), 0);
        assert!(engine.can_safely_unbind_user_service());
        {
            let _g1 = engine.begin_transaction_guard();
            assert_eq!(engine.active_transaction_count(), 1);
            assert!(!engine.can_safely_unbind_user_service());
            {
                let _g2 = engine.begin_transaction_guard();
                assert_eq!(engine.active_transaction_count(), 2);
            }
            assert_eq!(engine.active_transaction_count(), 1);
        }
        assert_eq!(engine.active_transaction_count(), 0);
        assert!(engine.can_safely_unbind_user_service());

        // Engage DrivingLock: EVERY write method fails closed immediately with DrivingLockActive!
        engine.set_driving_lock(true);
        assert!(engine.is_driving_lock_active());
        let cancel = CancelHandle::new();

        let err1 = engine.freeze_packages(&[], &cancel).await;
        assert!(matches!(err1, Err(EngineError::DrivingLockActive { .. })));

        let err2 = engine
            .apply_dpi_with_watchdog(240, 220, true, &cancel)
            .await;
        assert!(matches!(err2, Err(EngineError::DrivingLockActive { .. })));

        let err3 = engine
            .set_animation_scales(AnimationScalePreset::Fast05x, &cancel)
            .await;
        assert!(matches!(err3, Err(EngineError::DrivingLockActive { .. })));

        let err4 = engine
            .set_cached_apps_freezer(CachedAppsFreezerMode::Enabled, &cancel)
            .await;
        assert!(matches!(err4, Err(EngineError::DrivingLockActive { .. })));

        let err5 = engine
            .apply_parked_silence(
                &ParkedSilenceRequest {
                    package_name: "com.qiyi.video".to_owned(),
                    apply_session_standby_bonus: true,
                },
                &cancel,
            )
            .await;
        assert!(matches!(err5, Err(EngineError::DrivingLockActive { .. })));

        let err6 = engine
            .run_thermal_gated_aot(
                &AotCompileRequest {
                    package_name: "com.autonavi.amapauto".to_owned(),
                    mode: AotCompileMode::SpeedProfile,
                    soc_temp_c: 42.0,
                    free_data_pct: 40.0,
                    is_charging: false,
                },
                &cancel,
            )
            .await;
        assert!(matches!(err6, Err(EngineError::DrivingLockActive { .. })));

        let err7 = engine
            .ota_full_restore(
                &OtaRestoreRequest {
                    packages_to_unfreeze: vec!["com.qiyi.video".to_owned()],
                    restore_stock_settings: true,
                    reset_dpi: true,
                },
                &cancel,
            )
            .await;
        assert!(matches!(err7, Err(EngineError::DrivingLockActive { .. })));

        // Zero transport commands were ever sent while DrivingLock was active!
        assert!(mock.recorded_commands().is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn tier_b_rejects_non_updated_user_apps_and_redline_packages()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let mock = Arc::new(MockTransport::new(AdbChannel::ShizukuUid2000));
        let clock = Arc::new(ControllableBootClock::new(1000, 1_700_000_000_000));
        let engine = make_engine(&tmp, Some(Arc::clone(&mock)), Duration::from_secs(15), clock)?;

        // am get-current-user for batch of 3:
        // 1) non-updated user app (rejected before exec)
        // 2) BYD-Redline com.byd.car.server (rejected before exec)
        // 3) valid updated system app with verified backup SHA-256 (executes Tier B!)
        mock.push_ok("0\n");
        mock.push_ok("Success\n"); // pm uninstall com.vendor.preinstalled
        mock.push_ok(""); // pm trim-caches 512M
        mock.push_ok(""); // am force-stop --user 0
        mock.push_ok("disabled-user\n"); // pm disable-user --user 0
        mock.push_ok("package:com.vendor.preinstalled\n"); // pm list packages -d

        let cancel = CancelHandle::new();
        let res = engine
            .freeze_packages(
                &[
                    FreezePackageRequest {
                        package_name: "com.user.thirdparty".to_owned(),
                        tier: FreezeTier::DeepSlimUpdatedSystem,
                        is_system: false,
                        is_updated_system_app: false,
                        redline_signals: RedlineLockSignals::default(),
                        expert_unlocked: false,
                        backup: Some(BackupMetadata {
                            apk_path: "/sdcard/backup.apk".to_owned(),
                            sha256_hex: "a".repeat(64),
                            size_bytes: 1024,
                            verified: true,
                        }),
                    },
                    FreezePackageRequest {
                        package_name: "com.byd.car.server".to_owned(),
                        tier: FreezeTier::LosslessDisable,
                        is_system: true,
                        is_updated_system_app: false,
                        redline_signals: RedlineLockSignals::default(),
                        expert_unlocked: false,
                        backup: None,
                    },
                    FreezePackageRequest {
                        package_name: "com.vendor.preinstalled".to_owned(),
                        tier: FreezeTier::DeepSlimUpdatedSystem,
                        is_system: true,
                        is_updated_system_app: true,
                        redline_signals: RedlineLockSignals::default(),
                        expert_unlocked: false,
                        backup: Some(BackupMetadata {
                            apk_path: "/sdcard/Download/DiLinkOpt/backups/preinstalled.apk"
                                .to_owned(),
                            sha256_hex: "b".repeat(64),
                            size_bytes: 40_000_000,
                            verified: true,
                        }),
                    },
                ],
                &cancel,
            )
            .await?;

        assert_eq!(res.outcomes.len(), 3);
        let o0 = res.outcomes.first().ok_or("o0")?;
        let o1 = res.outcomes.get(1).ok_or("o1")?;
        let o2 = res.outcomes.get(2).ok_or("o2")?;

        assert!(!o0.succeeded);
        assert_eq!(
            o0.error.as_ref().map(EngineError::code),
            Some("E_TIER_B_REQUIRES_UPDATED_SYSTEM_APP")
        );
        assert!(!o1.succeeded);
        assert!(matches!(o1.error, Some(EngineError::RedlineLocked { .. })));
        assert!(o2.succeeded);
        assert!(o2.warning_zh.as_deref().is_some_and(|w| w.contains("/system")));

        let cmds = mock.recorded_commands();
        assert!(cmds.iter().any(|c| c.argv == vec!["pm", "uninstall", "com.vendor.preinstalled"]));
        assert!(!cmds.iter().any(|c| c.argv.iter().any(|a| a.contains("com.user.thirdparty"))));
        assert!(!cmds.iter().any(|c| c.argv.iter().any(|a| a.contains("com.byd.car.server"))));

        Ok(())
    }

    #[tokio::test]
    async fn dpi_watchdog_bounds_timeout_auto_revert_and_str_reconcile()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Out-of-range clamp rejection + fast 60ms timeout auto-revert
        let tmp = tempfile::tempdir()?;
        let mock = Arc::new(MockTransport::new(AdbChannel::ShizukuUid2000));
        let clock = Arc::new(ControllableBootClock::new(50_000, 1_700_000_000_000));
        let engine = make_engine(
            &tmp,
            Some(Arc::clone(&mock)),
            Duration::from_millis(60),
            Arc::clone(&clock) as Arc<dyn BootClock>,
        )?;
        let cancel = CancelHandle::new();

        // Reject out-of-range DPI for 240dpi (safe range: [204, 288])
        assert!(engine.apply_dpi_with_watchdog(240, 180, true, &cancel).await.is_err());
        assert!(engine.apply_dpi_with_watchdog(240, 320, true, &cancel).await.is_err());
        // Reject parked_attested == false
        assert!(engine.apply_dpi_with_watchdog(240, 220, false, &cancel).await.is_err());

        // Apply valid 220dpi and let the 60ms watchdog time out -> auto wm density reset!
        mock.push_ok(""); // wm density 220
        mock.push_ok(""); // wm density reset (auto-revert!)
        let applied = engine.apply_dpi_with_watchdog(240, 220, true, &cancel).await?;
        assert_eq!(applied.target_dpi, 220);
        assert!(engine.is_dpi_watchdog_active());
        assert_eq!(engine.active_transaction_count(), 1);
        assert!(!engine.can_safely_unbind_user_service());

        tokio::time::sleep(Duration::from_millis(160)).await;
        assert!(!engine.is_dpi_watchdog_active());
        assert_eq!(engine.active_transaction_count(), 0);
        assert!(engine.can_safely_unbind_user_service());

        let cmds = mock.recorded_commands();
        assert_eq!(cmds.first().map(|c| &c.argv), Some(&vec!["wm".to_owned(), "density".to_owned(), "220".to_owned()]));
        assert_eq!(cmds.get(1).map(|c| &c.argv), Some(&vec!["wm".to_owned(), "density".to_owned(), "reset".to_owned()]));
        assert!(!cmds.iter().any(|c| c.argv.iter().any(|a| a == "size")));

        let page = engine.query_audit_ledger(&AuditQueryFilter::default())?;
        assert_eq!(
            page.entries.first().map(|e| e.verify_status),
            Some(VerifyStatus::AutoReverted)
        );

        // 2. STR sleep jump past CLOCK_BOOTTIME deadline -> reconcile_dpi_watchdog auto-reverts!
        let tmp2 = tempfile::tempdir()?;
        let mock2 = Arc::new(MockTransport::new(AdbChannel::ShizukuUid2000));
        let clock2 = Arc::new(ControllableBootClock::new(100_000, 1_700_000_000_000));
        let engine2 = make_engine(
            &tmp2,
            Some(Arc::clone(&mock2)),
            Duration::from_secs(15),
            Arc::clone(&clock2) as Arc<dyn BootClock>,
        )?;
        mock2.push_ok(""); // wm density 260
        mock2.push_ok(""); // wm density reset during reconcile
        let _ = engine2.apply_dpi_with_watchdog(240, 260, true, &cancel).await?;

        // Simulate BYD STR sleep for 45 seconds (45_000 ms) on CLOCK_BOOTTIME!
        clock2.advance_boot_ms(45_000);
        let rec = engine2.reconcile_dpi_watchdog(&cancel).await?;
        assert!(rec.reverted);
        assert!(!rec.pending_active);
        assert!(rec.audit_id.is_some());
        assert_eq!(engine2.active_transaction_count(), 0);

        Ok(())
    }

    #[tokio::test]
    async fn optimizers_eco_healer_and_benchmark_lab_honest_hwui_guard()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let mock = Arc::new(MockTransport::new(AdbChannel::ShizukuUid2000));
        let clock = Arc::new(ControllableBootClock::new(1000, 1_700_000_000_000));
        let engine = make_engine(&tmp, Some(Arc::clone(&mock)), Duration::from_secs(15), clock)?;
        let cancel = CancelHandle::new();

        // 1. Animation scales snapshot-before-write
        mock.push_ok("1.0\n");
        mock.push_ok("1.0\n");
        mock.push_ok("1.0\n");
        mock.push_ok("");
        mock.push_ok("");
        mock.push_ok("");
        let anim = engine
            .set_animation_scales(AnimationScalePreset::Fast05x, &cancel)
            .await?;
        assert_eq!(anim.applied_scale, "0.5");
        assert_eq!(anim.before_window, "1.0");

        // 2. Cached apps freezer (NEVER device_config set_sync_disabled_for_tests!)
        mock.push_ok("default\n");
        mock.push_ok("");
        let freezer = engine
            .set_cached_apps_freezer(CachedAppsFreezerMode::Enabled, &cancel)
            .await?;
        assert_eq!(freezer.applied_value, "enabled");

        // 3. Parked silence
        mock.push_ok("10\n");
        mock.push_ok("");
        mock.push_ok("");
        mock.push_ok("");
        let silence = engine
            .apply_parked_silence(
                &ParkedSilenceRequest {
                    package_name: "com.ximalaya.ting.android.car".to_owned(),
                    apply_session_standby_bonus: true,
                },
                &cancel,
            )
            .await?;
        assert_eq!(silence.active_uid, 10);
        assert!(silence.appops_applied);
        assert!(silence.standby_bucket_applied);
        assert!(silence.session_bonus_note_zh.is_some());

        // 4. Thermal-gated AOT: blocks at 58°C, allows at 44°C + 35% free
        let hot_err = engine
            .run_thermal_gated_aot(
                &AotCompileRequest {
                    package_name: "com.autonavi.amapauto".to_owned(),
                    mode: AotCompileMode::SpeedProfile,
                    soc_temp_c: 58.0,
                    free_data_pct: 35.0,
                    is_charging: false,
                },
                &cancel,
            )
            .await;
        assert!(matches!(hot_err, Err(EngineError::ThermalGateBlocked { .. })));

        mock.push_ok("Success\n");
        let aot_ok = engine
            .run_thermal_gated_aot(
                &AotCompileRequest {
                    package_name: "com.autonavi.amapauto".to_owned(),
                    mode: AotCompileMode::SpeedProfile,
                    soc_temp_c: 44.0,
                    free_data_pct: 35.0,
                    is_charging: false,
                },
                &cancel,
            )
            .await?;
        assert!(aot_ok.verified);

        // 5. BYD Eco Auto-Healer with netease.cloudmusic.iot voice conflict
        mock.push_ok("0\n"); // get-current-user
        mock.push_ok("Added: fun.upup.musicfree\n"); // deviceidle whitelist
        mock.push_ok(""); // appops RUN_ANY_IN_BACKGROUND
        mock.push_ok(""); // appops TAKE_AUDIO_FOCUS
        let eco = engine
            .heal_byd_oss_ecosystem(
                &[
                    "fun.upup.musicfree".to_owned(),
                    "com.netease.cloudmusic.iot".to_owned(),
                ],
                true,
                &cancel,
            )
            .await?;
        assert!(eco.netease_iot_voice_conflict);
        assert!(eco.voice_conflict_guidance_zh.is_some());
        assert_eq!(eco.repaired_count, 1);

        // 6. Benchmark Lab (< 20 frames honestly flagged)
        mock.push_ok("0\n"); // get-current-user
        mock.push_ok("Starting: Intent\nTotalTime: 620\nWaitTime: 625\n"); // am start -W -S
        mock.push_ok("Total frames rendered: 12\nJanky frames: 0 (0.00%)\n"); // gfxinfo
        mock.push_ok("MemTotal: 12000000 kB\nMemAvailable: 5200000 kB\n"); // /proc/meminfo
        mock.push_ok("1.0\n"); // animation scale
        let snap_before = engine
            .run_benchmark_snapshot(
                "before",
                "com.autonavi.amapauto",
                "com.autonavi.amapauto/.MainMapActivity",
                1,
                &cancel,
            )
            .await?;
        assert_eq!(snap_before.cold_start_median_ms, Some(620));
        assert!(!snap_before.gfx_info.is_hwui_valid);
        assert!(snap_before.gfx_info.janky_pct.is_none());
        assert!(snap_before.hwui_honest_note_zh.is_some());

        // Ensure device_config was NEVER invoked anywhere!
        assert!(
            !mock
                .recorded_commands()
                .iter()
                .any(|c| c.argv.iter().any(|a| a == "device_config"))
        );
        Ok(())
    }

    #[tokio::test]
    async fn anti_poisoning_club_profile_strips_byd_car_server_and_ota_full_restore_works()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let mock = Arc::new(MockTransport::new(AdbChannel::ShizukuUid2000));
        let clock = Arc::new(ControllableBootClock::new(1000, 1_700_000_000_000));
        let engine = make_engine(&tmp, Some(Arc::clone(&mock)), Duration::from_secs(15), clock)?;
        let cancel = CancelHandle::new();

        // Craft a validly signed car-club recipe poisoned with `com.byd.car.server`!
        let exported = engine.export_club_profile(vec![
            ClubRecipeAction {
                package_name: "com.byd.car.server".to_owned(),
                action: ClubActionKind::DisableTierA,
            },
            ClubRecipeAction {
                package_name: "com.qiyi.video".to_owned(),
                action: ClubActionKind::DisableTierA,
            },
        ])?;

        // Import & apply: `com.byd.car.server` MUST be stripped by local BYD-Redline firewall!
        mock.push_ok("0\n"); // get-current-user
        mock.push_ok(""); // force-stop com.qiyi.video
        mock.push_ok("disabled-user\n"); // disable-user com.qiyi.video
        mock.push_ok("package:com.qiyi.video\n"); // verify

        let imported = engine
            .import_club_profile(&exported.json, &HashMap::new(), true, &cancel)
            .await?;
        assert_eq!(
            imported.sanitized.stripped_redline_packages,
            vec!["com.byd.car.server".to_owned()]
        );
        assert_eq!(imported.applied_count, 1);

        // OTA Full Restore (AppManager-style unhide + unsuspend + enable + stock settings + dpi reset)
        mock.push_ok("0\n"); // get-current-user
        mock.push_ok("Package com.qiyi.video new hidden state: false\n"); // pm unhide
        mock.push_ok("Package com.qiyi.video new suspended state: false\n"); // pm unsuspend
        mock.push_ok("Package com.qiyi.video new state: enabled\n"); // pm enable
        mock.push_ok(""); // window_animation_scale 1.0
        mock.push_ok(""); // transition_animation_scale 1.0
        mock.push_ok(""); // animator_duration_scale 1.0
        mock.push_ok(""); // cached_apps_freezer default
        mock.push_ok(""); // wm density reset

        let ota = engine
            .ota_full_restore(
                &OtaRestoreRequest {
                    packages_to_unfreeze: vec!["com.qiyi.video".to_owned()],
                    restore_stock_settings: true,
                    reset_dpi: true,
                },
                &cancel,
            )
            .await?;
        assert_eq!(ota.unfrozen_packages, vec!["com.qiyi.video".to_owned()]);
        assert!(ota.failed_packages.is_empty());
        assert_eq!(ota.restored_settings.len(), 5);

        // OTA Snapshot Diff
        engine.save_ota_snapshot(&OtaSnapshot {
            snapshot_id: "snap1".to_owned(),
            label: "Before OTA".to_owned(),
            firmware_version: "2606".to_owned(),
            active_uid: 0,
            created_utc_ms: 1000,
            packages: vec![OtaSnapshotPackage {
                package_name: "com.qiyi.video".to_owned(),
                version_code: 10,
                enabled: false,
                is_system: false,
                is_updated_system: false,
                appops_summary: "ignore".to_owned(),
                standby_bucket: None,
            }],
        })?;
        engine.save_ota_snapshot(&OtaSnapshot {
            snapshot_id: "snap2".to_owned(),
            label: "After OTA".to_owned(),
            firmware_version: "2609".to_owned(),
            active_uid: 0,
            created_utc_ms: 2000,
            packages: vec![OtaSnapshotPackage {
                package_name: "com.qiyi.video".to_owned(),
                version_code: 11,
                enabled: true,
                is_system: false,
                is_updated_system: false,
                appops_summary: "allow".to_owned(),
                standby_bucket: None,
            }],
        })?;
        let diff = engine.diff_ota_snapshots("snap1", "snap2")?;
        assert_eq!(diff.upgraded.len(), 1);
        assert_eq!(diff.state_or_permission_reset.len(), 1);

        Ok(())
    }

    #[tokio::test]
    async fn audit_hash_chain_single_rollback_and_streaming_blackbox_zip_pii_scrubbing()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let mock = Arc::new(MockTransport::new(AdbChannel::ShizukuUid2000));
        let clock = Arc::new(ControllableBootClock::new(1000, 1_700_000_000_000));
        let engine = make_engine(&tmp, Some(Arc::clone(&mock)), Duration::from_secs(15), clock)?;
        let cancel = CancelHandle::new();

        // Write a log entry containing sensitive VIN + phone + MAC to test scrubbing end-to-end!
        let _ = engine.log_event(
            LogLevel::Info,
            LogModule::Core,
            "connected car VIN LGXC16DF4R0123456 phone 13812345678 mac aa:bb:cc:dd:ee:ff",
        )?;

        // Perform Tier A freeze so we have an audit entry with a rollback_cmd
        mock.push_ok("0\n");
        mock.push_ok("");
        mock.push_ok("disabled-user\n");
        mock.push_ok("package:com.qiyi.video\n");
        let frozen = engine
            .freeze_packages(
                &[FreezePackageRequest {
                    package_name: "com.qiyi.video".to_owned(),
                    tier: FreezeTier::LosslessDisable,
                    is_system: false,
                    is_updated_system_app: false,
                    redline_signals: RedlineLockSignals::default(),
                    expert_unlocked: false,
                    backup: None,
                }],
                &cancel,
            )
            .await?;
        let audit_id = frozen
            .outcomes
            .first()
            .and_then(|o| o.audit_id.clone())
            .ok_or("missing audit_id")?;

        // Diff audit entry
        let diff = engine.diff_audit_entry(&audit_id)?;
        assert!(!diff.is_empty());

        // Single-entry rollback (appends new ROLLBACK_SINGLE entry to hash chain!)
        mock.push_ok("Package com.qiyi.video new state: enabled\n");
        let rb = engine
            .rollback_single_audit_entry(&audit_id, false, &cancel)
            .await?;
        assert!(rb.executed);
        assert!(rb.rollback_audit_id.is_some());

        let verify = engine.verify_audit_chain()?;
        assert!(verify.valid);
        assert_eq!(verify.checked_entries, 2);

        // Ring log page reader returns scrubbed record
        let log_page = engine.read_log_page(None, LEVEL_MASK_ALL, MODULE_MASK_ALL, None, 10)?;
        assert!(
            log_page
                .records
                .iter()
                .all(|r| !r.message.contains("LGXC16DF4R0123456") && !r.message.contains("13812345678"))
        );

        // Collect 100% zero-hardcoding vehicle environment report
        let mut raw_props = BTreeMap::new();
        raw_props.insert("ro.board.platform".to_owned(), "mt8673".to_owned());
        raw_props.insert("persist.byd.vin".to_owned(), "LGXC16DF4R0123456".to_owned());
        let env_report = engine.collect_vehicle_environment(
            VehicleEnvProbeInput {
                generated_utc_ms: 1_700_000_000_000,
                raw_system_properties: raw_props,
                ..VehicleEnvProbeInput::default()
            },
            &cancel,
        )?;
        assert_eq!(
            env_report.domain_g.external_lidar_telemetry.status,
            FieldStatus::UnexposedIsolatedEcu
        );

        // Export streaming Black-Box `.zip`
        let export_dir = tmp.path().join("exports");
        let receipt = engine.export_audit_or_logs(
            ExportPreset::FullBlackboxZip,
            ExportChannel::LanQr,
            &export_dir,
            None,
            Some(&env_report),
            &cancel,
        )?;
        assert!(receipt.size_bytes > 0);
        assert_eq!(receipt.sha256_hex.len(), 64);

        // Read back the ZIP archive and verify contents + ZERO raw PII!
        let mut archive = ZipArchive::new(File::open(&receipt.output_path)?)?;
        let mut names = Vec::new();
        for idx in 0..archive.len() {
            let mut f = archive.by_index(idx)?;
            let entry_name = f.name()?.into_owned();
            let mut text = String::new();
            let _ = f.read_to_string(&mut text);
            assert!(
                !text.contains("LGXC16DF4R0123456"),
                "raw VIN leaked in {entry_name}"
            );
            assert!(
                !text.contains("13812345678"),
                "raw phone leaked in {entry_name}"
            );
            names.push(entry_name);
        }
        assert!(names.contains(&"manifest.json".to_owned()));
        assert!(names.contains(&"redaction_receipt.json".to_owned()));
        assert!(names.contains(&"SHA256SUMS.txt".to_owned()));
        assert!(names.contains(&"audit_ledger.csv".to_owned()));
        assert!(names.contains(&"hardware_snapshot.json".to_owned()));
        assert!(names.contains(&"logs/dilinkopt.0.jsonl".to_owned()));
        assert!(names.contains(&"rollback.txt".to_owned()));

        // Verify final audit chain (Freeze + RollbackSingle + ExportBlackbox = 3 entries)
        let final_chain = engine.verify_audit_chain()?;
        assert!(final_chain.valid);
        assert_eq!(final_chain.checked_entries, 3);
        Ok(())
    }

    fn build_synthetic_signed_apk(cert_der: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let name = b"AndroidManifest.xml";
        let payload = b"dummy-manifest";
        let local_off = 0u32;

        // Local File Header (`PK\x03\x04`)
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(payload);

        // APK Sig Block 42 (Scheme v2 with cert_der)
        let len_pref = |d: &[u8]| -> Vec<u8> {
            let mut v = Vec::with_capacity(4usize.saturating_add(d.len()));
            v.extend_from_slice(&(d.len() as u32).to_le_bytes());
            v.extend_from_slice(d);
            v
        };
        let certs_seq = len_pref(&len_pref(cert_der));
        let digests_seq = len_pref(&[]);
        let mut sd_body = Vec::new();
        sd_body.extend_from_slice(&digests_seq);
        sd_body.extend_from_slice(&certs_seq);
        let signers = len_pref(&len_pref(&len_pref(&sd_body)));

        let pair_len = 4u64.saturating_add(signers.len() as u64);
        let mut pairs = Vec::new();
        pairs.extend_from_slice(&pair_len.to_le_bytes());
        pairs.extend_from_slice(&APK_SIGNATURE_SCHEME_V2_ID.to_le_bytes());
        pairs.extend_from_slice(&signers);

        let size_of_block = (pairs.len() as u64).saturating_add(24);
        out.extend_from_slice(&size_of_block.to_le_bytes());
        out.extend_from_slice(&pairs);
        out.extend_from_slice(&size_of_block.to_le_bytes());
        out.extend_from_slice(APK_SIG_BLOCK_MAGIC);

        let cd_offset = out.len() as u32;
        let mut cd = Vec::new();
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&local_off.to_le_bytes());
        cd.extend_from_slice(name);
        out.extend_from_slice(&cd);

        // EOCD
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn self_upgrade_reconciliation_verify_apk_whats_new_multi_version_and_obtainium()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let clock = Arc::new(ControllableBootClock::new(1000, 1_700_000_000_000));
        let engine = make_engine(&tmp, None, Duration::from_secs(15), clock)?;

        // 1. Self-upgrade APK verification (PK magic + pinned cert SHA-256 + file SHA-256)
        let release_cert = b"DILINKOPT_OFFICIAL_RELEASE_CERT_DER_V1";
        let pinned_cert_sha = sha256_hex(release_cert);
        let apk_bytes = build_synthetic_signed_apk(release_cert);
        let expected_file_sha = sha256_hex(&apk_bytes);
        let apk_path = tmp.path().join("io.dilinkopt.car-v1.3.0.apk");
        std::fs::write(&apk_path, &apk_bytes)?;

        let ok_ver = engine.verify_self_upgrade_apk(&apk_path, &expected_file_sha, &pinned_cert_sha)?;
        assert!(ok_ver.verified);
        assert!(ok_ver.valid_zip_magic);
        assert!(ok_ver.pinned_cert_matched);
        assert!(ok_ver.file_sha256_matched);

        // Wrong pinned cert must fail!
        let bad_cert = engine.verify_self_upgrade_apk(&apk_path, &expected_file_sha, &"0".repeat(64))?;
        assert!(!bad_cert.verified);
        assert!(!bad_cert.pinned_cert_matched);

        // Fake HTML proxy page must fail PK magic check!
        let html_path = tmp.path().join("hijacked.apk");
        std::fs::write(&html_path, b"<html><body>Proxy Error</body></html>")?;
        let bad_magic = engine.verify_self_upgrade_apk(&html_path, &expected_file_sha, &pinned_cert_sha)?;
        assert!(!bad_magic.verified);
        assert!(!bad_magic.valid_zip_magic);

        // 2. Self-upgrade fence & cold-start reconciliation
        engine.prepare_self_upgrade(&PendingSelfUpgrade {
            target_version_code: 3,
            target_version_name: "1.3.0".to_owned(),
            apk_path: apk_path.to_string_lossy().into_owned(),
            expected_sha256: expected_file_sha,
            initiated_utc_ms: 1_700_000_000_000,
        })?;
        let rec = engine.reconcile_pending_self_upgrade(3)?;
        assert!(rec.reconciled);
        assert!(rec.temp_apk_cleaned);
        assert!(!apk_path.exists());
        assert!(rec.audit_id.is_some());

        // 3. Multi-version What's New merge (v1 -> v3 merges v3 + v2 in reverse chrono order!)
        let changelog = vec![
            ChangelogRelease {
                version_code: 1,
                version_name: "1.0.0".to_owned(),
                release_date: "2026-10-01".to_owned(),
                items: vec![ChangelogItem {
                    category: ChangelogCategory::Feature,
                    plain_text: "首个正式版".to_owned(),
                    geek_text: "Initial release".to_owned(),
                }],
            },
            ChangelogRelease {
                version_code: 2,
                version_name: "1.1.0".to_owned(),
                release_date: "2026-11-01".to_owned(),
                items: vec![ChangelogItem {
                    category: ChangelogCategory::Optimization,
                    plain_text: "冷启动提速".to_owned(),
                    geek_text: "TTFD < 150ms".to_owned(),
                }],
            },
            ChangelogRelease {
                version_code: 3,
                version_name: "1.2.0".to_owned(),
                release_date: "2026-12-01".to_owned(),
                items: vec![
                    ChangelogItem {
                        category: ChangelogCategory::Feature,
                        plain_text: "新增车机环境总览与防篡改审计".to_owned(),
                        geek_text: "Domains A-G + audit_ledger SHA-256 chain".to_owned(),
                    },
                    ChangelogItem {
                        category: ChangelogCategory::SecurityFix,
                        plain_text: "加固 15s STR 看门狗".to_owned(),
                        geek_text: "CLOCK_BOOTTIME watchdog".to_owned(),
                    },
                ],
            },
        ];

        // Fresh install (last_seen == 0) returns None
        assert!(engine.get_pending_whats_new(3, &changelog)?.is_none());

        // Upgrade from v1 -> v3
        engine.acknowledge_whats_new(1)?;
        // Deferred while driving_lock == true!
        engine.set_driving_lock(true);
        assert!(engine.get_pending_whats_new(3, &changelog)?.is_none());

        // Unlocked/parked -> merges v3 and v2 in reverse chronological order!
        engine.set_driving_lock(false);
        let wn = engine
            .get_pending_whats_new(3, &changelog)?
            .ok_or("expected pending whats new")?;
        assert_eq!(wn.from_version_code, 1);
        assert_eq!(wn.to_version_code, 3);
        assert_eq!(wn.releases.len(), 2);
        assert_eq!(wn.releases.first().map(|r| r.version_code), Some(3));
        assert_eq!(wn.releases.get(1).map(|r| r.version_code), Some(2));
        assert_eq!(wn.merged_features.len(), 1);
        assert_eq!(wn.merged_optimizations.len(), 1);
        assert_eq!(wn.merged_security_fixes.len(), 1);

        // Acknowledge v3 -> never re-prompts
        engine.acknowledge_whats_new(3)?;
        assert!(engine.get_pending_whats_new(3, &changelog)?.is_none());

        // 4. Obtainium JSON export
        let entries = default_song_ultra_obtainium_entries(
            Some("https://mirror.example.org/"),
            UpdateSourcePolicy::MirrorFirst5G,
        );
        let obt_out = tmp.path().join("obtainium.json");
        let obt = engine.export_obtainium_config(&entries, Some(&obt_out))?;
        assert_eq!(obt.app_count, BYD_OSS_ECOSYSTEM_STACK.len().saturating_add(1));
        assert!(obt_out.exists());
        assert!(obt.json.contains("https://mirror.example.org/https://github.com/"));

        // Verify SELF_UPGRADE audit entry recorded in chain
        let chain = engine.verify_audit_chain()?;
        assert!(chain.valid);
        let page = engine.query_audit_ledger(&AuditQueryFilter {
            action_types: Some(vec![AuditActionType::SelfUpgrade]),
            ..AuditQueryFilter::default()
        })?;
        assert_eq!(page.entries.len(), 1);

        Ok(())
    }

    #[tokio::test]
    async fn dpi_confirm_within_window_disarms_watchdog_and_aot_reset_works()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let mock = Arc::new(MockTransport::new(AdbChannel::ShizukuUid2000));
        let clock = Arc::new(ControllableBootClock::new(10_000, 1_700_000_000_000));
        let engine = make_engine(
            &tmp,
            Some(Arc::clone(&mock)),
            Duration::from_millis(120),
            Arc::clone(&clock) as Arc<dyn BootClock>,
        )?;
        let cancel = CancelHandle::new();

        mock.push_ok(""); // wm density 216
        let applied = engine.apply_dpi_with_watchdog(240, 216, true, &cancel).await?;
        assert!(engine.is_dpi_watchdog_active());
        assert_eq!(engine.active_transaction_count(), 1);

        // Confirm within window -> disarms timer, releases tx guard, does NOT issue wm density reset!
        engine.confirm_dpi(&applied.confirm_token)?;
        assert!(!engine.is_dpi_watchdog_active());
        assert_eq!(engine.active_transaction_count(), 0);
        tokio::time::sleep(Duration::from_millis(180)).await;
        assert_eq!(mock.recorded_commands().len(), 1);

        // AOT Reset rollback bypasses thermal gate
        mock.push_ok("Success\n");
        let reset = engine
            .run_thermal_gated_aot(
                &AotCompileRequest {
                    package_name: "com.autonavi.amapauto".to_owned(),
                    mode: AotCompileMode::Reset,
                    soc_temp_c: 62.0,
                    free_data_pct: 10.0,
                    is_charging: false,
                },
                &cancel,
            )
            .await?;
        assert!(reset.verified);
        assert_eq!(reset.mode, AotCompileMode::Reset);

        // Vehicle env dual-format JSON + MD export
        let env_report = engine.collect_vehicle_environment(
            VehicleEnvProbeInput {
                generated_utc_ms: 1_700_000_000_000,
                soc_model: Some("MT8673".to_owned()),
                ..VehicleEnvProbeInput::default()
            },
            &cancel,
        )?;
        let env_receipt = engine.export_vehicle_env_spec(&env_report, &tmp.path().join("env"))?;
        assert!(std::path::Path::new(&env_receipt.json_path).exists());
        assert!(std::path::Path::new(&env_receipt.md_path).exists());
        assert_eq!(env_receipt.payload_sha256.len(), 64);

        Ok(())
    }

    #[tokio::test]
    async fn release_resolver_and_audit_csv_logs_export_presets()
    -> Result<(), Box<dyn std::error::Error>> {
        use dilinkopt_adb::{
            BoxFuture, ReleaseRepoSpec, ReleaseSourceKind, SourceProbeResponse, SourceProber,
        };
        use tokio_util::sync::CancellationToken;

        struct FastOkProber;
        impl SourceProber for FastOkProber {
            fn probe<'a>(
                &'a self,
                _url: &'a str,
                _timeout: Duration,
                _cancel: CancellationToken,
            ) -> BoxFuture<'a, Result<SourceProbeResponse, String>> {
                Box::pin(async move {
                    Ok(SourceProbeResponse {
                        status_code: 200,
                        content_type: Some("application/json".to_owned()),
                        body: "{\"tag_name\":\"v1.3.0\"}".to_owned(),
                    })
                })
            }
        }

        let tmp = tempfile::tempdir()?;
        let clock = Arc::new(ControllableBootClock::new(1000, 1_700_000_000_000));
        let engine = make_engine(&tmp, None, Duration::from_secs(15), clock)?;
        let cancel = CancelHandle::new();

        let res = engine
            .resolve_release_source_with(
                &ReleaseRepoSpec {
                    app_id: "io.dilinkopt.car".to_owned(),
                    github_url: "https://github.com/dilinkopt/dilinkopt".to_owned(),
                    gitee_url: Some("https://gitee.com/dilinkopt/dilinkopt".to_owned()),
                    user_mirror_prefixes: vec!["https://cf.example.org/".to_owned()],
                    policy: UpdateSourcePolicy::MirrorFirst5G,
                },
                Arc::new(FastOkProber),
                &cancel,
            )
            .await?;
        assert_eq!(res.winning_kind, ReleaseSourceKind::UserMirror);

        // Export AuditCsvJson and LogsJsonlTxt presets
        let _ = engine.log_event(LogLevel::Warn, LogModule::Upgrade, "checked release source")?;
        let out_dir = tmp.path().join("exports");
        let csv_receipt = engine.export_audit_or_logs(
            ExportPreset::AuditCsvJson,
            ExportChannel::PublicDownloads,
            &out_dir,
            None,
            None,
            &cancel,
        )?;
        assert!(std::path::Path::new(&csv_receipt.output_path).exists());
        let log_receipt = engine.export_audit_or_logs(
            ExportPreset::LogsJsonlTxt,
            ExportChannel::ShareCache,
            &out_dir,
            None,
            None,
            &cancel,
        )?;
        assert!(std::path::Path::new(&log_receipt.output_path).exists());

        Ok(())
    }
}
