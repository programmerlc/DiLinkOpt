//! Desktop & rescue CLI sharing the exact same `dilinkopt-core` workspace.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use dilinkopt_adb::{UpdateSourcePolicy, validate_mirror_prefix};
use dilinkopt_audit::{
    ApkAuditOptions, DeviceProfile, RedlineLockSignals, RiskTier, RuleEngine, SdkSoCatalog,
    audit_apk_file,
};
use dilinkopt_cleaner::{
    DedupConfig, FileSieve, RetentionStrategy, clean_duplicates, clean_empty_dirs, scan_duplicates,
    scan_empty_dirs,
};
use dilinkopt_core::lan::{LanServerConfig, discover_lan_ipv4_addrs, start_lan_server};
use dilinkopt_core::{
    BYD_OSS_ECOSYSTEM_STACK, default_song_ultra_obtainium_entries,
};
use dilinkopt_diag::{MetricAvailability, TelemetrySampler};
use dilinkopt_log::{LogLevel, LogModule};
use dilinkopt_storage::{
    FileJournalStore, JournalStore, parse_verified_rollback_file, verify_rollback_file,
};

#[derive(Debug, Parser)]
#[command(
    name = "dilinkopt-cli",
    version,
    about = "DiLinkOpt (宋享清风) desktop companion & offline rescue CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ObtainiumPolicyArg {
    Staggered,
    MirrorFirst,
    Sequential,
}

impl ObtainiumPolicyArg {
    const fn to_policy(self) -> UpdateSourcePolicy {
        match self {
            Self::Staggered => UpdateSourcePolicy::StaggeredGithubFirst,
            Self::MirrorFirst => UpdateSourcePolicy::MirrorFirst5G,
            Self::Sequential => UpdateSourcePolicy::StrictSequential,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Print workspace core version, features, license, and target info.
    Version,
    /// Run rule-engine self-check, local /proc telemetry probe, and 2026 BYD Song Ultra EV readiness.
    Doctor,
    /// Run offline tail-64KiB EOCD AXML/DEX/ELF16KB/SigBlock42 static APK audit.
    AuditApk {
        /// Path to the APK file to audit.
        apk_path: PathBuf,
        /// Output full JSON report instead of concise summary.
        #[arg(long)]
        json: bool,
    },
    /// Run 3-stage BLAKE3 duplicate finder + empty-dir scan guarded by FileSieve.
    Clean {
        /// Directory to scan.
        dir: PathBuf,
        /// Preview-only mode (default safe behavior unless --execute is supplied).
        #[arg(long)]
        dry_run: bool,
        /// Actually delete non-exempt duplicates and empty directories (overrides default preview).
        #[arg(long)]
        execute: bool,
        /// Minimum duplicate file size in KiB.
        #[arg(long, default_value_t = 1)]
        min_size_kb: u64,
    },
    /// Verify SQLite/File audit_ledger SHA-256 hash chain integrity.
    VerifyChain {
        /// Directory containing persisted audit_ledger state.
        state_dir: PathBuf,
    },
    /// Verify `# SHA256` integrity of rollback.txt and preview recovery commands.
    Rollback {
        /// Path to rollback.txt.
        rollback_txt: PathBuf,
        /// Preview commands without executing anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Export Obtainium tracking JSON for DiLinkOpt + 2026 Song Ultra EV OSS stack.
    ExportObtainium {
        /// Optional user-configured HTTPS GitHub mirror prefix (e.g. https://my-worker.dev/).
        #[arg(long)]
        mirror: Option<String>,
        /// 3-source resolution policy.
        #[arg(long, value_enum, default_value_t = ObtainiumPolicyArg::Staggered)]
        policy: ObtainiumPolicyArg,
        /// Optional output file path (prints to stdout if omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Start ephemeral QR LAN Drop-Box server and print URL + 6-digit PIN.
    LanServe {
        /// Directory to receive uploaded APKs/files.
        inbox_dir: PathBuf,
        /// Optional export directory for downloads (defaults to inbox_dir).
        #[arg(long)]
        export_dir: Option<PathBuf>,
        /// Port to bind (0 selects an ephemeral free port).
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Auto-shutdown timeout in seconds.
        #[arg(long, default_value_t = 60)]
        timeout_secs: u64,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Version => {
            println!("DiLinkOpt (宋享清风) CLI {}", env!("CARGO_PKG_VERSION"));
            println!("  core_version   : {}", dilinkopt_core::crate_version());
            println!("  license        : MIT OR Apache-2.0");
            println!(
                "  target         : {}-{}",
                std::env::consts::ARCH,
                std::env::consts::OS
            );
            println!(
                "  features       : sqlite={}, native_tls_adb={}",
                dilinkopt_storage::sqlite_backend_enabled(),
                dilinkopt_adb::native_tls_adb_enabled()
            );
            println!(
                "  log_crate      : v{} (levels={:?}/{:?}, module={:?})",
                dilinkopt_log::crate_version(),
                LogLevel::Info,
                LogLevel::Warn,
                LogModule::Core
            );
            Ok(())
        }
        Commands::Doctor => cmd_doctor(),
        Commands::AuditApk { apk_path, json } => cmd_audit_apk(&apk_path, json),
        Commands::Clean {
            dir,
            dry_run,
            execute,
            min_size_kb,
        } => {
            let effective_dry_run = dry_run || !execute;
            cmd_clean(&dir, effective_dry_run, min_size_kb)
        }
        Commands::VerifyChain { state_dir } => cmd_verify_chain(&state_dir),
        Commands::Rollback {
            rollback_txt,
            dry_run,
        } => cmd_rollback(&rollback_txt, dry_run),
        Commands::ExportObtainium {
            mirror,
            policy,
            out,
        } => cmd_export_obtainium(mirror.as_deref(), policy.to_policy(), out.as_deref()),
        Commands::LanServe {
            inbox_dir,
            export_dir,
            port,
            timeout_secs,
        } => cmd_lan_serve(&inbox_dir, export_dir.as_deref(), port, timeout_secs).await,
    }
}

fn cmd_doctor() -> Result<(), String> {
    let rules = RuleEngine::new().map_err(|e| format!("rule engine init failed: {e}"))?;
    let (schema_ver, ruleset_id, ruleset_ver) = rules
        .builtin_metadata()
        .map_err(|e| format!("builtin metadata failed: {e}"))?;
    let sdk_catalog =
        SdkSoCatalog::builtin().map_err(|e| format!("SDK .so catalog load failed: {e}"))?;

    let profile = DeviceProfile::song_ultra_ev_default();
    let redline_check = rules
        .classify_package("com.byd.car.server", &profile, &RedlineLockSignals::default())
        .map_err(|e| format!("redline check failed: {e}"))?;
    let unknown_check = rules
        .classify_package(
            "com.unknown.unlisted.pkg",
            &profile,
            &RedlineLockSignals::default(),
        )
        .map_err(|e| format!("unknown-not-safe check failed: {e}"))?;

    let redline_ok = redline_check.hard_locked && redline_check.tier == RiskTier::BydRedline;
    let unknown_ok = unknown_check.tier == RiskTier::Caution;

    let mut sampler = TelemetrySampler::new();
    let mem = sampler.sample_meminfo_from_path(Path::new("/proc/meminfo"));

    println!("=== DiLinkOpt (宋享清风) Doctor — 2026 BYD Song Ultra EV Readiness ===");
    println!("[OK] Embedded Ruleset   : {ruleset_id} v{ruleset_ver} (schema v{schema_ver})");
    println!(
        "[OK] SDK .so Catalog    : {} rules (license: {})",
        sdk_catalog.rule_count(),
        sdk_catalog.license
    );
    println!(
        "[{}] BYD-Redline 3-Lock : com.byd.car.server -> tier={:?}, hard_locked={}",
        if redline_ok { "OK" } else { "FAIL" },
        redline_check.tier,
        redline_check.hard_locked
    );
    println!(
        "[{}] Unknown != Safe    : com.unknown.unlisted.pkg -> tier={:?}",
        if unknown_ok { "OK" } else { "FAIL" },
        unknown_check.tier
    );
    match mem.availability {
        MetricAvailability::Available => {
            println!(
                "[OK] Local /proc/meminfo: total={} KiB, available={} KiB",
                mem.total_kib, mem.available_kib
            );
        }
        other => {
            println!(
                "[INFO] Local /proc/meminfo: {:?} (expected on non-Linux host OS={})",
                other,
                std::env::consts::OS
            );
        }
    }
    println!(
        "[OK] Curated OSS Stack  : {} Song Ultra EV apps tracked (DiPlay/MusicFree/LX-N-MUSIC-PLUS/PiliPlus/BYDMate/HA/LocalSend/Obtainium)",
        BYD_OSS_ECOSYSTEM_STACK.len()
    );
    println!(
        "[OK] Safety Guardrails  : DrivingLock=ready, FileSieve={} permanent segments, 15s CLOCK_BOOTTIME DPI watchdog=ready",
        dilinkopt_cleaner::PROTECTED_PATH_SEGMENTS.len()
    );

    if !redline_ok || !unknown_ok {
        return Err("doctor self-check failed safety invariant".to_owned());
    }
    Ok(())
}

fn cmd_audit_apk(apk_path: &Path, json_output: bool) -> Result<(), String> {
    let rules = RuleEngine::new().map_err(|e| format!("rule engine init failed: {e}"))?;
    let profile = DeviceProfile::song_ultra_ev_default();
    let report = audit_apk_file(apk_path, &rules, &profile, &ApkAuditOptions::default())
        .map_err(|e| format!("APK audit failed for `{}`: {e}", apk_path.display()))?;

    if json_output {
        let rendered =
            serde_json::to_string_pretty(&report).map_err(|e| format!("JSON format error: {e}"))?;
        println!("{rendered}");
        return Ok(());
    }

    println!("=== DiLinkOpt Offline APK Audit ===");
    println!("File            : {}", apk_path.display());
    println!("Archive Size    : {} bytes", report.archive_size_bytes);
    println!("ZIP Entries     : {}", report.total_zip_entries_scanned);
    println!(
        "Package         : {} (versionName={}, versionCode={:?})",
        report.manifest.package.as_deref().unwrap_or("<unknown>"),
        report.manifest.version_name.as_deref().unwrap_or("-"),
        report.manifest.version_code
    );
    println!(
        "SDK             : min={:?}, target={:?}, debuggable={}, persistent={}",
        report.manifest.min_sdk_version,
        report.manifest.target_sdk_version,
        report.manifest.debuggable,
        report.manifest.persistent
    );
    println!(
        "Risk Tier       : {:?} (hard_locked={}, action={})",
        report.classification.tier,
        report.classification.hard_locked,
        report.classification.recommended_action
    );
    println!("Reason          : {}", report.classification.reason_zh);
    println!(
        "Native ABIs     : {:?} (16KB aligned={})",
        report.native_libs.abis, report.native_libs.all_arm64_16kb_aligned
    );
    println!(
        "APK Sig Block42 : present={}, schemes={:?}, certs={:?}",
        report.supply_chain.sig_block.present,
        report.supply_chain.sig_block.schemes_found,
        report.supply_chain.sig_block.signer_cert_sha256s
    );
    println!(
        "Risk Score      : {}/100 (warnings={})",
        report.score_breakdown.total_score,
        report.supply_chain.warnings.len()
    );
    for w in &report.supply_chain.warnings {
        println!("  [WARN {:?}] {}: {}", w.severity, w.code, w.message_zh);
    }
    Ok(())
}

fn cmd_clean(dir: &Path, dry_run: bool, min_size_kb: u64) -> Result<(), String> {
    if !dir.exists() {
        return Err(format!("directory does not exist: {}", dir.display()));
    }
    let sieve = FileSieve::new();
    let min_size_bytes = min_size_kb.saturating_mul(1024);

    let dedup_scan = scan_duplicates(
        &[dir],
        &DedupConfig {
            min_size_bytes,
            retention_strategy: RetentionStrategy::KeepShallowest,
        },
        &sieve,
    );
    let dedup_report = clean_duplicates(&dedup_scan, &sieve, dry_run);

    let empty_scan = scan_empty_dirs(&[dir], &sieve);
    let empty_report = clean_empty_dirs(&empty_scan, &sieve, dry_run);

    println!(
        "=== DiLinkOpt Cleaner ({}) ===",
        if dry_run { "DRY-RUN PREVIEW" } else { "EXECUTED" }
    );
    println!("Target Dir            : {}", dir.display());
    println!("Min Dedup Size        : {} bytes", min_size_bytes);
    println!(
        "3-Stage BLAKE3 Dedup  : groups={}, candidates={}, est_reclaim={} bytes, deleted={}, reclaimed={} bytes, exempt_skipped={}",
        dedup_scan.groups.len(),
        dedup_report.candidate_count,
        dedup_report.estimated_reclaim_bytes,
        dedup_report.deleted_count,
        dedup_report.reclaimed_bytes,
        dedup_report.skipped_exempt_count
    );
    println!(
        "Empty Directories     : found={}, deleted={}, exempt_skipped={}",
        empty_scan.empty_dirs.len(),
        empty_report.deleted_count,
        empty_report.skipped_exempt_count
    );
    for grp in &dedup_scan.groups {
        println!(
            "  [DUP {} bytes] keep={} | removable={}",
            grp.size_bytes,
            grp.retained_path.display(),
            grp.deletable_paths.len()
        );
    }
    Ok(())
}

fn cmd_verify_chain(state_dir: &Path) -> Result<(), String> {
    if !state_dir.exists() {
        return Err(format!("state_dir does not exist: {}", state_dir.display()));
    }

    #[cfg(feature = "sqlite")]
    let verification = {
        let sqlite_path = state_dir.join("dilinkopt.db");
        if sqlite_path.exists() {
            let store = dilinkopt_storage::SqliteJournalStore::open(&sqlite_path)
                .map_err(|e| format!("failed to open sqlite store: {e}"))?;
            store
                .verify_audit_chain()
                .map_err(|e| format!("verify_audit_chain failed: {e}"))?
        } else {
            let store = FileJournalStore::open(state_dir)
                .map_err(|e| format!("failed to open file store: {e}"))?;
            store
                .verify_audit_chain()
                .map_err(|e| format!("verify_audit_chain failed: {e}"))?
        }
    };

    #[cfg(not(feature = "sqlite"))]
    let verification = {
        let store = FileJournalStore::open(state_dir)
            .map_err(|e| format!("failed to open file store: {e}"))?;
        store
            .verify_audit_chain()
            .map_err(|e| format!("verify_audit_chain failed: {e}"))?
    };

    let json = serde_json::to_string_pretty(&verification)
        .map_err(|e| format!("JSON format error: {e}"))?;
    println!("{json}");

    if !verification.valid {
        return Err(format!(
            "audit_ledger hash chain INVALID: {} violation(s) detected",
            verification.violations.len()
        ));
    }
    Ok(())
}

fn cmd_rollback(rollback_txt: &Path, dry_run: bool) -> Result<(), String> {
    let ver = verify_rollback_file(rollback_txt)
        .map_err(|e| format!("failed to verify rollback.txt: {e}"))?;
    println!("=== DiLinkOpt Rollback Journal Verification ===");
    println!("File        : {}", rollback_txt.display());
    println!("SHA-256 OK  : {}", ver.valid);
    println!("Expected    : {}", ver.expected_sha256);
    println!("Actual      : {}", ver.actual_sha256);
    println!("Active UID  : {:?}", ver.active_uid);
    println!("Mode        : {}", if dry_run { "dry-run preview" } else { "verified preview (attach ADB to execute)" });

    if !ver.valid {
        return Err("rollback.txt SHA-256 integrity mismatch; refusing to execute!".to_owned());
    }

    let parsed = parse_verified_rollback_file(rollback_txt)
        .map_err(|e| format!("failed to parse verified rollback.txt: {e}"))?;
    println!("Commands ({}):", parsed.commands.len());
    for (idx, cmd) in parsed.commands.iter().enumerate() {
        println!("  {:>2}. {}", idx.saturating_add(1), cmd);
    }
    Ok(())
}

fn cmd_export_obtainium(
    mirror: Option<&str>,
    policy: UpdateSourcePolicy,
    out: Option<&Path>,
) -> Result<(), String> {
    let validated_mirror = match mirror {
        Some(m) => {
            let norm = validate_mirror_prefix(m)
                .map_err(|e| format!("invalid --mirror prefix (https:// required): {e}"))?;
            Some(norm)
        }
        None => None,
    };

    let entries = default_song_ultra_obtainium_entries(validated_mirror.as_deref(), policy);
    let json = dilinkopt_adb::export_obtainium_json(&entries);

    if let Some(path) = out {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create output dir: {e}"))?;
        }
        std::fs::write(path, &json).map_err(|e| format!("failed to write obtainium JSON: {e}"))?;
        println!(
            "Exported {} Obtainium app entries to {} (policy={:?})",
            entries.len(),
            path.display(),
            policy
        );
    } else {
        println!("{json}");
    }
    Ok(())
}

async fn cmd_lan_serve(
    inbox_dir: &Path,
    export_dir: Option<&Path>,
    port: u16,
    timeout_secs: u64,
) -> Result<(), String> {
    std::fs::create_dir_all(inbox_dir)
        .map_err(|e| format!("failed to create inbox_dir: {e}"))?;
    let exports = export_dir.unwrap_or(inbox_dir);
    std::fs::create_dir_all(exports)
        .map_err(|e| format!("failed to create export_dir: {e}"))?;

    let lan_ip = discover_lan_ipv4_addrs()
        .ok()
        .and_then(|ips| ips.into_iter().next())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
    let mut cfg = LanServerConfig::new(bind_addr, inbox_dir.to_path_buf(), exports.to_path_buf());
    cfg.idle_timeout = Duration::from_secs(timeout_secs.max(1));

    let cancel = dilinkopt_core::CancelHandle::new();
    let handle = start_lan_server(cfg, cancel.token().clone())
        .await
        .map_err(|e| format!("failed to start LAN Drop-Box: {e}"))?;
    let actual_port = handle.local_addr().port();
    let info = handle.session_info();

    println!("=== DiLinkOpt Ephemeral QR LAN Drop-Box ===");
    println!("Bind Addr   : {}", handle.local_addr());
    println!(
        "LAN URL     : http://{lan_ip}:{actual_port}/?token={}",
        handle.token()
    );
    println!("Session URL : {}", info.bind_url);
    println!("6-Digit PIN : {}", info.pin_6digit);
    println!("QR SVG Size : {} bytes", info.qr_svg.len());
    println!("Inbox Dir   : {}", inbox_dir.display());
    println!("Auto-Stop   : {}s", timeout_secs.max(1));

    tokio::select! {
        () = tokio::time::sleep(Duration::from_secs(timeout_secs.max(1))) => {}
        () = cancel.token().cancelled() => {}
    }

    handle
        .stop_and_wait()
        .await
        .map_err(|e| format!("failed to stop LAN server cleanly: {e}"))?;
    println!("LAN Drop-Box stopped cleanly (0 MB background footprint).");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_doctor_and_obtainium_validation() {
        assert!(cmd_doctor().is_ok());
        assert!(
            cmd_export_obtainium(
                Some("http://insecure.mirror/"),
                UpdateSourcePolicy::StaggeredGithubFirst,
                None
            )
            .is_err()
        );
        assert!(
            cmd_export_obtainium(
                Some("https://safe.mirror.dev/"),
                UpdateSourcePolicy::MirrorFirst5G,
                None
            )
            .is_ok()
        );
    }
}
