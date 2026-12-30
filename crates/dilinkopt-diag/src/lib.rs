//! Zero-allocation `[u8; 8192]` telemetry parser, `dumpsys` diagnostics,
//! 100-point traceable health scorecard, OTA snapshot diff,
//! and 100% zero-hardcoding Vehicle Environment probe aggregation (Domains A-G).

pub mod dumpsys;
pub mod scorecard;
pub mod telemetry;
pub mod vehicle_env;

use dilinkopt_log::LogModule;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub use dumpsys::{
    AlarmWakeupStats, AudioFocusEntry, AudioMediaDiagnosis, BluetoothA2dpInfo, GfxInfoStats,
    MIN_HWUI_VALID_FRAMES, NotificationChannelInfo, ThermalReading, ThermalReport, UidNetStats,
    ZramMeminfo, channel_policy, parse_dumpsys_alarm, parse_dumpsys_audio_and_media_session,
    parse_dumpsys_bluetooth_a2dp, parse_dumpsys_gfxinfo, parse_dumpsys_meminfo_zram,
    parse_dumpsys_netstats, parse_dumpsys_notification_channels, parse_dumpsys_thermalservice,
};
pub use scorecard::{
    HealthScoreInput, HealthScorecard, OtaPackageChange, OtaPackageState, OtaSnapshot,
    OtaSnapshotDiff, RepairSafetyTier, ScoreDeductionItem, ScoreDimension,
    compute_health_scorecard, diff_ota_snapshots,
};
pub use telemetry::{
    CpuLoadSample, CpuTimes, MetricAvailability, ProcMemInfo, TelemetrySampler,
};
pub use vehicle_env::{
    AdasPackageProbe, AuditCsvRow, BlackboxBundle, BlackboxBundleBuilder, BlackboxEntry,
    BlackboxManifest, BlackboxManifestEntry, DomainASocCpuGpu, DomainBMemoryStorage,
    DomainCThermalUptime, DomainDDisplayMediaBt, DomainEDilinkBaseline,
    DomainFRuntimeCapabilities, DomainGAdasLidar, ExternalVolumeInfo, FieldProvenance, FieldStatus,
    PII_PROPERTY_KEY_DENY_REGEX, ProbedField, RedactionCounts, RestrictedBundleItem,
    VehicleEnvProbeInput, VehicleEnvironmentReport, build_vehicle_environment_report,
    escape_csv_formula_cell, export_audit_csv, filter_non_pii_properties, is_pii_property_key,
    redact_pii_text,
};

/// Logging module tag for diagnostics operations.
pub const LOG_MODULE: LogModule = LogModule::Diag;

/// Reusable stack buffer size for zero-allocation `/proc` and `/sys` sampling.
pub const TELEMETRY_BUF_BYTES: usize = 8192;

/// Honest probe availability state enforcing the zero-hardcoding mandate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeAvailability {
    Available,
    Degraded,
    Restricted,
    UnexposedIsolatedEcu,
}

/// Diagnostic and parsing errors.
#[derive(Debug, Error)]
pub enum DiagError {
    #[error("I/O error during diagnostics probe: {0}")]
    Io(#[from] std::io::Error),
    #[error("diagnostic parse error: {0}")]
    Parse(String),
}

/// Computes canonical payload SHA-256 hex digest for exported vehicle environment reports.
#[must_use]
pub fn payload_sha256_hex(payload: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(payload);
    hex::encode(hasher.finalize())
}

/// Returns crate metadata version for diagnostics.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::collections::BTreeMap;

    #[test]
    fn telemetry_meminfo_and_two_sample_cpu_delta() {
        let mem_sample = b"MemTotal:       16384000 kB\nMemFree:         2048000 kB\nMemAvailable:    6144000 kB\nCached:          3072000 kB\nSwapTotal:       4194304 kB\nSwapFree:        3145728 kB\n";
        let mem = TelemetrySampler::parse_meminfo_bytes(mem_sample);
        assert_eq!(mem.availability, MetricAvailability::Available);
        assert_eq!(mem.total_kib, 16_384_000);
        assert_eq!(mem.available_kib, 6_144_000);
        assert_eq!(mem.cached_kib, 3_072_000);
        assert_eq!(mem.swap_used_kib(), 1_048_576);

        let mut sampler = TelemetrySampler::new();
        let stat1 = b"cpu  1000 100 500 8000 400 0 0 0\ncpu0 500 50 250 4000 200 0 0 0\n";
        let stat2 = b"cpu  1300 100 700 8400 500 0 0 0\ncpu0 650 50 350 4200 250 0 0 0\n";
        let first = sampler.sample_cpu_from_bytes(stat1);
        assert!(first.load_pct.is_none());
        let second = sampler.sample_cpu_from_bytes(stat2);
        assert_eq!(second.availability, MetricAvailability::Available);
        let pct = second.load_pct.unwrap_or(-1.0);
        // busy delta = 300 + 200 = 500, total delta = 500 + 400 + 100 = 1000 => 50.0%
        assert!((pct - 50.0).abs() < 0.01);
    }

    #[test]
    fn telemetry_file_sampling_from_temp_files() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let mem_path = dir.path().join("meminfo");
        std::fs::write(&mem_path, "MemTotal: 8000000 kB\nMemAvailable: 4000000 kB\n")?;
        let mut sampler = TelemetrySampler::new();
        let mem = sampler.sample_meminfo_from_path(&mem_path);
        assert_eq!(mem.availability, MetricAvailability::Available);
        assert_eq!(mem.total_kib, 8_000_000);
        assert_eq!(mem.available_kib, 4_000_000);
        Ok(())
    }

    #[test]
    fn dumpsys_zram_thermal_netstats_alarm_audio_gfx_notif_bt() {
        // ZRAM
        let zram = parse_dumpsys_meminfo_zram(
            "Total RAM: 12,000,000K\nFree RAM: 3,000,000K\nUsed RAM: 9,000,000K\nZRAM: 200,000K physical used for 600,000K in swap (4,000,000K total swap)\n",
        );
        assert_eq!(zram.zram_physical_kib, 200_000);
        assert_eq!(zram.zram_orig_kib, 600_000);
        assert!((zram.compression_ratio.unwrap_or(0.0) - 3.0).abs() < 0.01);

        // Thermal (filters virtual 25.0°C battery & <= 0°C)
        let therm = parse_dumpsys_thermalservice(
            "Current temperatures from HAL:\n\
             Temperature{mValue=25.0, mType=2, mName=virtual_battery, mStatus=0}\n\
             Temperature{mValue=-1.0, mType=0, mName=invalid_sensor, mStatus=0}\n\
             Temperature{mValue=46.5, mType=0, mName=soc_cpu_big, mStatus=1}\n\
             Temperature{mValue=42.0, mType=1, mName=gpu_thermal, mStatus=0}\n",
        );
        assert_eq!(therm.filtered_bogus_count, 2);
        assert_eq!(therm.readings.len(), 2);
        assert!((therm.max_soc_temp_c.unwrap_or(0.0) - 46.5).abs() < 0.01);

        // Netstats
        let net = parse_dumpsys_netstats(
            "Active interfaces:\n\
             ident=[{type=MOBILE, subId=1}] uid=10150 set=DEFAULT tag=0x0\n\
               st=1700000000 rb=5000000 tb=1000000\n\
             ident=[{type=WIFI, networkId=\"CarHotspot\"}] uid=10150 set=DEFAULT tag=0x0\n\
               st=1700000000 rb=9000000 tb=2000000\n",
        );
        assert_eq!(net.len(), 1);
        let first = net.first();
        assert_eq!(first.map(UidNetStats::mobile_total_bytes), Some(6_000_000));
        assert_eq!(first.map(UidNetStats::wifi_total_bytes), Some(11_000_000));

        // Alarm
        let alarms = parse_dumpsys_alarm(
            "Alarm Stats:\n\
             u0a150:com.promo.app +2m10s running, 88 wakeups:\n\
             u0a120:com.musicfree.app +10s running, 3 wakeups:\n",
        );
        assert_eq!(alarms.len(), 2);
        assert_eq!(alarms.first().map(|a| a.package.as_str()), Some("com.promo.app"));
        assert_eq!(alarms.first().map(|a| a.wakeups), Some(88));

        // Audio Focus + MediaSession conflict
        let audio = "Audio Focus stack entries (last is top of stack):\n\
          source:android.os.BinderProxy -- pack: com.musicfree.app -- client: c1 -- gain: GAIN -- uid: 10120 -- attr: AudioAttributes: usage=USAGE_MEDIA\n\
          source:android.os.BinderProxy -- pack: com.autonavi.amapauto -- client: c2 -- gain: GAIN -- uid: 10080 -- attr: AudioAttributes: usage=USAGE_ASSISTANCE_NAVIGATION_GUIDANCE\n";
        let media = "MediaButtonSession: com.musicfree.app/MusicSession (userId=0)\n";
        let diag = parse_dumpsys_audio_and_media_session(audio, media);
        assert_eq!(diag.focus_stack.len(), 2);
        assert!(diag.has_nav_music_conflict);
        assert_eq!(
            diag.active_media_button_session.as_deref(),
            Some("com.musicfree.app")
        );
        assert!(diag.diagnosis_zh.contains("冲突"));

        // Gfxinfo honest < 20 frames guard
        let gfx_low = parse_dumpsys_gfxinfo(
            "Total frames rendered: 12\nJanky frames: 0 (0.00%)\n50th percentile: 6ms\n",
        );
        assert!(!gfx_low.is_hwui_valid);
        assert!(gfx_low.janky_pct.is_none());

        let gfx_ok = parse_dumpsys_gfxinfo(
            "Total frames rendered: 120\nJanky frames: 6 (5.00%)\n50th percentile: 7ms\n90th percentile: 12ms\n95th percentile: 14ms\n99th percentile: 19ms\n",
        );
        assert!(gfx_ok.is_hwui_valid);
        assert!((gfx_ok.janky_pct.unwrap_or(0.0) - 5.0).abs() < 0.01);
        assert!((gfx_ok.p99_ms.unwrap_or(0.0) - 19.0).abs() < 0.01);

        // Notification channels + car-safe SKIP policy
        let notif_dump = "\
            AppSettings: com.autonavi.amapauto (10080)\n\
              NotificationChannel{mId='nav_guidance', mName=导航播报, mImportance=4}\n\
            AppSettings: com.vendor.store (10200)\n\
              NotificationChannel{mId='promo_ads', mName=福利活动推荐, mImportance=3}\n\
              NotificationChannel{mId='tpms_alert', mName=胎压异常警告, mImportance=4}\n";
        let channels = parse_dumpsys_notification_channels(notif_dump);
        assert_eq!(channels.len(), 3);
        let c0 = channels.first().map(channel_policy::classify);
        let c1 = channels.get(1).map(channel_policy::classify);
        let c2 = channels.get(2).map(channel_policy::classify);
        assert_eq!(
            c0.map(|c| c.disposition),
            Some(channel_policy::ChannelDisposition::ProtectSkip)
        );
        assert_eq!(
            c1.map(|c| c.disposition),
            Some(channel_policy::ChannelDisposition::AdPromoCandidate)
        );
        assert_eq!(
            c2.map(|c| c.disposition),
            Some(channel_policy::ChannelDisposition::ProtectSkip)
        );

        // Bluetooth A2DP
        let bt = parse_dumpsys_bluetooth_a2dp(
            "mActiveDevice: 11:22:33:44:55:66\nmCodecConfig: codecName:LDAC, sampleRate:96000, bitsPerSample:BITS_PER_SAMPLE_24, channelMode:CHANNEL_MODE_STEREO\n",
        );
        assert_eq!(bt.availability, MetricAvailability::Available);
        assert_eq!(bt.codec.as_deref(), Some("LDAC"));
        assert_eq!(bt.sample_rate_hz, Some(96_000));
        assert_eq!(bt.bits_per_sample, Some(24));
    }

    #[test]
    fn health_scorecard_and_ota_diff() {
        let card = compute_health_scorecard(&HealthScoreInput {
            ram_available_pct: Some(12.0),
            hwui_janky_pct: Some(18.0),
            cached_apps_freezer_enabled: Some(false),
            data_free_pct: Some(30.0),
            recoverable_residue_mib: 1500,
            adpf_thermal_status: Some(0),
            soc_temp_c: Some(45.0),
            background_5g_mib: 600,
            top_wakeup_package: Some("com.promo.app".to_owned()),
            top_wakeup_count: 150,
            has_current_ota_snapshot: false,
            rollback_journal_valid: true,
            audit_chain_valid: true,
        });
        assert_eq!(
            card.total_score,
            card.smoothness_memory_score
                .saturating_add(card.storage_residue_score)
                .saturating_add(card.thermal_state_score)
                .saturating_add(card.traffic_wakeup_score)
                .saturating_add(card.ota_readiness_score)
        );
        assert_eq!(card.smoothness_memory_score, 0);
        assert_eq!(card.thermal_state_score, 15);
        assert!(!card.safe_repair_queue().is_empty());

        let snap1 = OtaSnapshot {
            snapshot_id: "s1".to_owned(),
            firmware_version: "2606".to_owned(),
            created_utc_ms: 1000,
            packages: vec![
                OtaPackageState {
                    package: "com.keep.upgraded".to_owned(),
                    version_code: 10,
                    version_name: "1.0".to_owned(),
                    enabled: false,
                    appops_background_ignored: true,
                    permissions_granted: vec!["android.permission.GET_USAGE_STATS".to_owned()],
                },
                OtaPackageState {
                    package: "com.old.removed".to_owned(),
                    version_code: 5,
                    version_name: "0.5".to_owned(),
                    enabled: true,
                    appops_background_ignored: false,
                    permissions_granted: vec![],
                },
            ],
        };
        let snap2 = OtaSnapshot {
            snapshot_id: "s2".to_owned(),
            firmware_version: "2609".to_owned(),
            created_utc_ms: 2000,
            packages: vec![
                OtaPackageState {
                    package: "com.keep.upgraded".to_owned(),
                    version_code: 12,
                    version_name: "1.2".to_owned(),
                    enabled: true,
                    appops_background_ignored: false,
                    permissions_granted: vec![],
                },
                OtaPackageState {
                    package: "com.new.added".to_owned(),
                    version_code: 1,
                    version_name: "1.0".to_owned(),
                    enabled: true,
                    appops_background_ignored: false,
                    permissions_granted: vec![],
                },
            ],
        };
        let diff = diff_ota_snapshots(&snap1, &snap2);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.upgraded.len(), 1);
        assert_eq!(diff.downgraded.len(), 0);
        assert_eq!(diff.state_or_permission_reset.len(), 1);
    }

    #[test]
    fn vehicle_env_zero_hardcoding_pii_csv_and_blackbox() -> Result<(), DiagError> {
        let mut raw_props = BTreeMap::new();
        raw_props.insert("ro.board.platform".to_owned(), "mt8673".to_owned());
        raw_props.insert("ro.serialno".to_owned(), "SECRET123456".to_owned());
        raw_props.insert("persist.byd.vin".to_owned(), "LGXC16DF4R0123456".to_owned());
        raw_props.insert("ro.btaddr.mac".to_owned(), "AA:BB:CC:DD:EE:FF".to_owned());
        raw_props.insert("ro.device.imei".to_owned(), "860123456789012".to_owned());

        let report = build_vehicle_environment_report(VehicleEnvProbeInput {
            generated_utc_ms: 1_700_000_000_000,
            soc_model: Some("MT8673".to_owned()),
            raw_system_properties: raw_props,
            android_visible_camera_count: Some(2),
            ..VehicleEnvProbeInput::default()
        });

        // PII property keys must NEVER appear in the report
        assert_eq!(report.redaction_counts.pii_property_keys_dropped, 4);
        assert!(!report.domain_e.non_pii_properties.contains_key("ro.serialno"));
        assert!(!report.domain_e.non_pii_properties.contains_key("persist.byd.vin"));
        assert!(report.domain_e.non_pii_properties.contains_key("ro.board.platform"));

        // External ASIL ECU metrics must honestly be unexposed_isolated_ecu
        assert_eq!(
            report.domain_g.external_lidar_telemetry.status,
            FieldStatus::UnexposedIsolatedEcu
        );
        assert_eq!(
            report.domain_g.external_adas_compute_tops.status,
            FieldStatus::UnexposedIsolatedEcu
        );

        let json = report.render_json()?;
        assert!(json.contains("\"runtime_probe\""));
        assert!(json.contains("\"unexposed_isolated_ecu\""));
        assert!(!json.contains("SECRET123456"));
        let md = report.render_markdown();
        assert!(md.contains("unexposed_isolated_ecu"));

        // CSV UTF-8 BOM + Formula injection defense
        let csv = export_audit_csv(&[AuditCsvRow {
            audit_id: "a1".to_owned(),
            seq_no: 1,
            ts_utc_ms: 123,
            session_id: "s1".to_owned(),
            actor_mode: "PLAIN_UI".to_owned(),
            action_type: "TIER_A_DISABLE".to_owned(),
            target: "=CMD|' /C calc'!A0".to_owned(),
            privilege_channel: "SHIZUKU_UID2000".to_owned(),
            active_uid: 10,
            command_summary: "+SUM(A1:A2)".to_owned(),
            before_json: "-1+1".to_owned(),
            after_json: "@evil".to_owned(),
            verify_status: "VERIFIED".to_owned(),
            duration_ms: 42,
            rollback_cmd: Some("\tpm enable com.foo".to_owned()),
            prev_hash: "0".repeat(64),
            entry_hash: "1".repeat(64),
        }]);
        assert!(csv.starts_with('\u{FEFF}'));
        assert!(csv.contains("'=CMD|' /C calc'!A0"));
        assert!(csv.contains("'+SUM(A1:A2)"));
        assert!(csv.contains("'-1+1"));
        assert!(csv.contains("'@evil"));
        assert!(csv.contains("'\tpm enable com.foo"));

        // Blackbox bundle with redaction + SHA256SUMS.txt
        let mut bb = BlackboxBundleBuilder::new(1_700_000_000_000);
        bb.add_redacted_text(
            "logs/dilinkopt.0.jsonl",
            "VIN LGXC16DF4R0123456 phone 13812345678 mac aa:bb:cc:dd:ee:ff ip 8.8.8.8",
        );
        bb.record_restricted_item(
            "/data/anr",
            "restricted_by_android13_selinux_uid2000",
            "SELinux blocks UID 2000 from reading /data/anr",
        );
        let bundle = bb.finish()?;
        assert!(bundle.redaction_counts.vin_redacted >= 1);
        assert!(bundle.redaction_counts.phone_redacted >= 1);
        assert!(bundle.redaction_counts.mac_redacted >= 1);
        assert!(bundle.redaction_counts.public_ip_redacted >= 1);
        assert!(bundle.sha256sums_txt.contains("manifest.json"));
        assert!(bundle.sha256sums_txt.contains("redaction_receipt.json"));
        assert!(!bundle.as_zip_entries().is_empty());
        Ok(())
    }

    proptest! {
        #[test]
        fn fuzz_all_dumpsys_and_proc_parsers_never_panic(s in "\\PC{0,512}", s2 in "\\PC{0,256}") {
            let _ = TelemetrySampler::parse_meminfo_bytes(s.as_bytes());
            let _ = TelemetrySampler::parse_proc_stat_cpu_bytes(s.as_bytes());
            let _ = parse_dumpsys_meminfo_zram(&s);
            let _ = parse_dumpsys_thermalservice(&s);
            let _ = parse_dumpsys_netstats(&s);
            let _ = parse_dumpsys_alarm(&s);
            let _ = parse_dumpsys_audio_and_media_session(&s, &s2);
            let gfx = parse_dumpsys_gfxinfo(&s);
            if gfx.total_frames < MIN_HWUI_VALID_FRAMES {
                prop_assert!(!gfx.is_hwui_valid);
                prop_assert!(gfx.janky_pct.is_none());
            }
            let channels = parse_dumpsys_notification_channels(&s);
            for ch in &channels {
                let _ = channel_policy::classify(ch);
            }
            let _ = parse_dumpsys_bluetooth_a2dp(&s);
            let _ = escape_csv_formula_cell(&s);
            let _ = redact_pii_text(&s);
        }
    }
}
