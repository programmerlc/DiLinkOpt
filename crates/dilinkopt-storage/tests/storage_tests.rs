use std::fs;

use dilinkopt_storage::{
    ActorMode, ApkAuditCacheEntry, ApkFingerprint, AuditActionType, AuditDiffKind, AuditEntry,
    AuditQueryFilter, ChainViolationKind, ChangelogCategory, ChangelogItem, ChangelogRelease,
    FileJournalStore, JournalStore, NewAuditEntry, OtaSnapshot, OtaSnapshotPackage,
    PendingSelfUpgrade, PrivilegeChannel, RollbackHeader, SCHEMA_VERSION, StorageError, TxnBatch,
    TxnOperation, TxnState, TxnStatus, UpdateSourcePolicy, VerifyStatus, backup_path_for,
    compute_pending_whats_new, crate_version, genesis_hash_hex, new_audit_id,
    parse_verified_rollback_file, verify_rollback_file, write_rollback_file,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sample_audit_entry(
    ts: i64,
    session_id: &str,
    action: AuditActionType,
    target: &str,
    status: VerifyStatus,
    before_json: &str,
    after_json: &str,
) -> NewAuditEntry {
    NewAuditEntry {
        audit_id: None,
        ts_utc_ms: ts,
        session_id: session_id.to_owned(),
        actor_mode: ActorMode::PlainUi,
        action_type: action,
        target: target.to_owned(),
        privilege_channel: PrivilegeChannel::ShizukuUid2000,
        active_uid: 10,
        command_summary: format!("pm disable-user --user 10 {target}"),
        before_json: before_json.to_owned(),
        after_json: after_json.to_owned(),
        verify_status: status,
        duration_ms: 42,
        rollback_cmd: Some(format!("pm enable --user 10 {target}")),
    }
}

#[test]
fn two_phase_commit_transitions_and_power_loss_recovery() -> TestResult {
    let dir = TempDir::new()?;
    let store = FileJournalStore::open(dir.path())?;
    store.quick_check()?;
    assert_eq!(store.schema_version()?, SCHEMA_VERSION);
    assert!(!crate_version().is_empty());

    let batch = TxnBatch {
        batch_id: "batch-001".to_owned(),
        session_id: "sess-1".to_owned(),
        title: "Tier A Debloat".to_owned(),
        active_uid: 10,
        state: TxnStatus::Pending,
        created_utc_ms: 1_700_000_000_000,
        updated_utc_ms: 1_700_000_000_000,
        operations: vec![
            TxnOperation {
                op_id: "op-1".to_owned(),
                batch_id: "batch-001".to_owned(),
                seq_index: 0,
                action_type: AuditActionType::TierADisable,
                target: "com.qiyi.video".to_owned(),
                command_summary: "pm disable-user --user 10 com.qiyi.video".to_owned(),
                rollback_cmd: Some("pm enable --user 10 com.qiyi.video".to_owned()),
                state: TxnState::Pending,
                before_json: r#"{"enabled":true}"#.to_owned(),
                after_json: "{}".to_owned(),
                error_message: None,
                updated_utc_ms: 1_700_000_000_000,
            },
            TxnOperation {
                op_id: "op-2".to_owned(),
                batch_id: "batch-001".to_owned(),
                seq_index: 1,
                action_type: AuditActionType::TierADisable,
                target: "com.ximalaya.ting.android.car".to_owned(),
                command_summary: "pm disable-user --user 10 com.ximalaya.ting.android.car"
                    .to_owned(),
                rollback_cmd: Some("pm enable --user 10 com.ximalaya.ting.android.car".to_owned()),
                state: TxnState::Pending,
                before_json: r#"{"enabled":true}"#.to_owned(),
                after_json: "{}".to_owned(),
                error_message: None,
                updated_utc_ms: 1_700_000_000_000,
            },
            TxnOperation {
                op_id: "op-3".to_owned(),
                batch_id: "batch-001".to_owned(),
                seq_index: 2,
                action_type: AuditActionType::AppopsSet,
                target: "com.netease.cloudmusic".to_owned(),
                command_summary: "cmd appops set --user 10 com.netease.cloudmusic WAKE_LOCK ignore"
                    .to_owned(),
                rollback_cmd: Some(
                    "cmd appops set --user 10 com.netease.cloudmusic WAKE_LOCK default".to_owned(),
                ),
                state: TxnState::Pending,
                before_json: r#"{"wake_lock":"allow"}"#.to_owned(),
                after_json: "{}".to_owned(),
                error_message: None,
                updated_utc_ms: 1_700_000_000_000,
            },
        ],
    };

    store.create_txn_batch(&batch)?;
    store.update_txn_batch_state("batch-001", TxnState::Executing, 1_700_000_000_100)?;
    store.update_txn_operation_state(
        "batch-001",
        "op-1",
        TxnState::Verified,
        Some(r#"{"enabled":false}"#),
        None,
        1_700_000_000_200,
    )?;
    store.update_txn_operation_state(
        "batch-001",
        "op-2",
        TxnState::Executing,
        None,
        None,
        1_700_000_000_300,
    )?;
    // Simulate sudden power loss before op-2 finishes and before op-3 starts!
    drop(store);

    // Cold-start recovery reopen.
    let recovered = FileJournalStore::open(dir.path())?;
    let interrupted = recovered.detect_interrupted_batches()?;
    assert_eq!(interrupted.len(), 1);
    let report = interrupted
        .first()
        .ok_or("expected interrupted batch report")?;
    assert_eq!(report.batch.batch_id, "batch-001");
    assert_eq!(report.batch.state, TxnState::Interrupted);
    assert_eq!(report.interrupted_ops.len(), 1);
    assert_eq!(
        report.interrupted_ops.first().map(|o| o.op_id.as_str()),
        Some("op-2")
    );
    assert_eq!(report.pending_ops.len(), 1);
    assert_eq!(
        report.pending_ops.first().map(|o| o.op_id.as_str()),
        Some("op-3")
    );

    // Reconcile op-2 as ReconciledVerified, op-3 as FailedIsolated, and finish batch.
    recovered.update_txn_operation_state(
        "batch-001",
        "op-2",
        TxnState::ReconciledVerified,
        Some(r#"{"enabled":false}"#),
        None,
        1_700_000_001_000,
    )?;
    recovered.update_txn_operation_state(
        "batch-001",
        "op-3",
        TxnState::FailedIsolated,
        None,
        Some("package not installed"),
        1_700_000_001_100,
    )?;
    recovered.update_txn_batch_state("batch-001", TxnState::ReconciledVerified, 1_700_000_001_200)?;

    // No more interrupted batches after reconciliation.
    assert!(recovered.detect_interrupted_batches()?.is_empty());
    let final_batch = recovered
        .get_txn_batch("batch-001")?
        .ok_or("missing batch")?;
    assert_eq!(final_batch.state, TxnState::ReconciledVerified);
    Ok(())
}

#[test]
fn audit_ledger_hash_chain_query_diff_and_tamper_detection() -> TestResult {
    let dir = TempDir::new()?;
    let store = FileJournalStore::open(dir.path())?;

    let e1 = store.append_audit_entry(sample_audit_entry(
        10_000,
        "sess-a",
        AuditActionType::TierADisable,
        "com.qiyi.video",
        VerifyStatus::Verified,
        r#"{"enabled":true,"appops":{"WAKE_LOCK":"allow"},"legacy_flag":1}"#,
        r#"{"enabled":false,"appops":{"WAKE_LOCK":"ignore"},"tier":"A"}"#,
    ))?;
    assert_eq!(e1.seq_no, 1);
    assert_eq!(e1.prev_hash, genesis_hash_hex());
    assert_eq!(e1.entry_hash.len(), 64);

    let e2 = store.append_audit_entry(sample_audit_entry(
        10_500,
        "sess-a",
        AuditActionType::WmDensity,
        "display.density",
        VerifyStatus::AutoReverted,
        r#"{"density":240}"#,
        r#"{"density":240}"#,
    ))?;
    assert_eq!(e2.seq_no, 2);
    assert_eq!(e2.prev_hash, e1.entry_hash);

    let e3 = store.append_audit_entry(sample_audit_entry(
        11_000,
        "sess-b",
        AuditActionType::TierADisable,
        "com.kugou.android.auto",
        VerifyStatus::Verified,
        r#"{"enabled":true}"#,
        r#"{"enabled":false}"#,
    ))?;
    assert_eq!(e3.seq_no, 3);
    assert_eq!(e3.prev_hash, e2.entry_hash);

    // Valid chain verification.
    let ok_ver = store.verify_audit_chain()?;
    assert!(ok_ver.valid);
    assert_eq!(ok_ver.checked_entries, 3);
    assert_eq!(ok_ver.head_seq_no, 3);
    assert_eq!(ok_ver.head_hash, e3.entry_hash);
    assert!(ok_ver.violations.is_empty());

    // Diff audit entry 1: Added `tier`, Changed `appops.WAKE_LOCK` & `enabled`, Removed `legacy_flag`.
    let diffs = store.diff_audit_entry(&e1.audit_id)?;
    assert_eq!(diffs.len(), 4);
    assert!(diffs.iter().any(|d| d.path == "enabled"
        && d.kind == AuditDiffKind::Changed
        && d.before.as_deref() == Some("true")
        && d.after.as_deref() == Some("false")));
    assert!(diffs.iter().any(|d| d.path == "appops.WAKE_LOCK"
        && d.kind == AuditDiffKind::Changed
        && d.before.as_deref() == Some("allow")
        && d.after.as_deref() == Some("ignore")));
    assert!(diffs
        .iter()
        .any(|d| d.path == "tier" && d.kind == AuditDiffKind::Added));
    assert!(diffs
        .iter()
        .any(|d| d.path == "legacy_flag" && d.kind == AuditDiffKind::Removed));

    // Multi-filter + keyset pagination.
    let p1 = store.query_audit_ledger(&AuditQueryFilter {
        action_types: Some(vec![AuditActionType::TierADisable]),
        limit: 1,
        ..AuditQueryFilter::default()
    })?;
    assert_eq!(p1.total_matched, 2);
    assert!(p1.has_more);
    assert_eq!(p1.entries.first().map(|e| e.seq_no), Some(3));
    assert_eq!(p1.next_before_seq_no, Some(3));

    let p2 = store.query_audit_ledger(&AuditQueryFilter {
        action_types: Some(vec![AuditActionType::TierADisable]),
        before_seq_no: p1.next_before_seq_no,
        limit: 1,
        ..AuditQueryFilter::default()
    })?;
    assert!(!p2.has_more);
    assert_eq!(p2.entries.first().map(|e| e.seq_no), Some(1));

    // Tamper test 1: mutate payload of entry #2 -> HASH_MISMATCH!
    let ledger_path = store.ledger_path();
    let original_ledger = fs::read_to_string(&ledger_path)?;
    let tampered_payload = original_ledger.replace("display.density", "display.tampered");
    fs::write(&ledger_path, &tampered_payload)?;
    let tamper_ver = store.verify_audit_chain()?;
    assert!(!tamper_ver.valid);
    assert!(tamper_ver
        .violations
        .iter()
        .any(|v| v.seq_no == 2 && v.kind == ChainViolationKind::HashMismatch));

    // Tamper test 2: delete row #2 -> SEQUENCE_GAP + PREV_HASH_MISMATCH on row #3!
    let lines: Vec<&str> = original_ledger.lines().collect();
    let mut gapped = String::new();
    if let Some(first) = lines.first() {
        gapped.push_str(first);
        gapped.push('\n');
    }
    if let Some(third) = lines.get(2) {
        gapped.push_str(third);
        gapped.push('\n');
    }
    fs::write(&ledger_path, &gapped)?;
    let gap_ver = store.verify_audit_chain()?;
    assert!(!gap_ver.valid);
    assert!(gap_ver
        .violations
        .iter()
        .any(|v| v.seq_no == 3 && v.kind == ChainViolationKind::SequenceGap));
    assert!(gap_ver
        .violations
        .iter()
        .any(|v| v.seq_no == 3 && v.kind == ChainViolationKind::PrevHashMismatch));

    // Tamper test 3: corrupt prev_hash of row #2 while keeping seq_no continuous.
    let mut parsed_lines: Vec<AuditEntry> = Vec::new();
    for line in original_ledger.lines() {
        parsed_lines.push(serde_json::from_str(line)?);
    }
    if let Some(second) = parsed_lines.get_mut(1) {
        second.prev_hash = "0".repeat(64);
    }
    let mut bad_prev = String::new();
    for entry in &parsed_lines {
        bad_prev.push_str(&serde_json::to_string(entry)?);
        bad_prev.push('\n');
    }
    fs::write(&ledger_path, &bad_prev)?;
    let prev_ver = store.verify_audit_chain()?;
    assert!(!prev_ver.valid);
    assert!(prev_ver
        .violations
        .iter()
        .any(|v| v.seq_no == 2 && v.kind == ChainViolationKind::PrevHashMismatch));

    Ok(())
}

#[test]
fn atomic_rollback_writer_creates_backup_and_detects_tampering() -> TestResult {
    let dir = TempDir::new()?;
    let rollback_path = dir.path().join("rollback.txt");

    let header = RollbackHeader {
        active_uid: 10,
        vehicle: "song_ultra_ev_605".to_owned(),
        boot_id: "8c4e-boot-01".to_owned(),
    };
    let cmds_v1 = vec![
        "wm density reset".to_owned(),
        "pm enable --user 10 com.qiyi.video".to_owned(),
    ];

    let v1 = write_rollback_file(&rollback_path, &header, &cmds_v1)?;
    assert!(v1.valid);
    assert_eq!(v1.command_count, 2);
    assert_eq!(v1.active_uid, Some(10));

    let parsed = parse_verified_rollback_file(&rollback_path)?;
    assert_eq!(parsed.active_uid, Some(10));
    assert_eq!(parsed.commands, cmds_v1);

    // Second atomic write should preserve previous version into `rollback.txt.bak`.
    let cmds_v2 = vec![
        "wm density reset".to_owned(),
        "pm enable --user 10 com.qiyi.video".to_owned(),
        "settings put global cached_apps_freezer default".to_owned(),
    ];
    let v2 = write_rollback_file(&rollback_path, &header, &cmds_v2)?;
    assert!(v2.valid);
    assert_ne!(v1.actual_sha256, v2.actual_sha256);

    let bak_path = backup_path_for(&rollback_path);
    assert!(bak_path.exists());
    let bak_check = verify_rollback_file(&bak_path)?;
    assert!(bak_check.valid);
    assert_eq!(bak_check.command_count, 2);

    // Tamper with a command in `rollback.txt` -> verify must report valid == false!
    let raw = fs::read_to_string(&rollback_path)?;
    let tampered = raw.replace("com.qiyi.video", "com.evil.injected");
    fs::write(&rollback_path, tampered)?;

    let tampered_check = verify_rollback_file(&rollback_path)?;
    assert!(!tampered_check.valid);
    assert!(parse_verified_rollback_file(&rollback_path).is_err());
    Ok(())
}

#[test]
fn whats_new_fresh_install_and_multi_version_merge() -> TestResult {
    let entries = vec![
        ChangelogRelease {
            version_code: 101,
            version_name: "1.0.1".to_owned(),
            release_date: "2026-06-01".to_owned(),
            items: vec![ChangelogItem {
                category: ChangelogCategory::Optimization,
                plain_text: "更快打开应用列表".to_owned(),
                geek_text: "apk_audit_cache 5-tuple hit < 25ms".to_owned(),
            }],
        },
        ChangelogRelease {
            version_code: 103,
            version_name: "1.2.0".to_owned(),
            release_date: "2026-07-01".to_owned(),
            items: vec![
                ChangelogItem {
                    category: ChangelogCategory::Feature,
                    plain_text: "新增操作审计与哈希链".to_owned(),
                    geek_text: "17-col append-only audit_ledger SHA-256 chain".to_owned(),
                },
                ChangelogItem {
                    category: ChangelogCategory::SecurityFix,
                    plain_text: "加固防误删车控锁".to_owned(),
                    geek_text: "BYD-Redline triple static lock".to_owned(),
                },
            ],
        },
        ChangelogRelease {
            version_code: 102,
            version_name: "1.1.0".to_owned(),
            release_date: "2026-06-15".to_owned(),
            items: vec![ChangelogItem {
                category: ChangelogCategory::Feature,
                plain_text: "新增车机环境总览".to_owned(),
                geek_text: "Domain A-G zero-hardcoded runtime probes".to_owned(),
            }],
        },
        ChangelogRelease {
            version_code: 105,
            version_name: "1.4.0".to_owned(),
            release_date: "2026-08-01".to_owned(),
            items: vec![ChangelogItem {
                category: ChangelogCategory::Feature,
                plain_text: "未来版本".to_owned(),
                geek_text: "future build".to_owned(),
            }],
        },
    ];

    // Fresh install (`last_seen_build == 0`) MUST return None.
    assert!(compute_pending_whats_new(103, 0, &entries).is_none());

    // Already on latest (`103 -> 103`) MUST return None.
    assert!(compute_pending_whats_new(103, 103, &entries).is_none());

    // Multi-version skip (`100 -> 103`): must include 103, 102, 101 in reverse chronological order and exclude 105.
    let pending =
        compute_pending_whats_new(103, 100, &entries).ok_or("expected PendingWhatsNew")?;
    let codes: Vec<u32> = pending.releases.iter().map(|r| r.version_code).collect();
    assert_eq!(codes, vec![103, 102, 101]);
    assert_eq!(pending.merged_features.len(), 2);
    assert_eq!(pending.merged_optimizations.len(), 1);
    assert_eq!(pending.merged_security_fixes.len(), 1);
    // Newest feature (from 103) appears before older feature (from 102).
    assert_eq!(
        pending
            .merged_features
            .first()
            .map(|i| i.plain_text.as_str()),
        Some("新增操作审计与哈希链")
    );
    Ok(())
}

#[test]
fn app_meta_self_upgrade_and_forward_migration_backup_restore() -> TestResult {
    let dir = TempDir::new()?;
    let store = FileJournalStore::open(dir.path())?;

    store.set_last_seen_version_code(102)?;
    store.set_update_source_config(
        UpdateSourcePolicy::MirrorFirst5G,
        r#"["https://mirror.example.com/"]"#,
    )?;
    let pending = PendingSelfUpgrade {
        target_version_code: 103,
        target_version_name: "1.2.0".to_owned(),
        apk_path: "/data/user/0/io.dilinkopt.car/cache/update.apk".to_owned(),
        expected_sha256: "a".repeat(64),
        initiated_utc_ms: 1_700_000_500_000,
    };
    store.prepare_for_self_upgrade(&pending)?;

    let meta = store.get_app_meta()?;
    assert_eq!(meta.last_seen_version_code, 102);
    assert_eq!(meta.update_source_policy, UpdateSourcePolicy::MirrorFirst5G);
    assert_eq!(
        meta.update_github_mirrors_json,
        r#"["https://mirror.example.com/"]"#
    );
    assert_eq!(meta.pending_self_upgrade, Some(pending));

    // Failed forward migration must create `.pre_upgrade_v1.bak` AND restore state untouched!
    let fail_res = store.migrate_forward(2, |m| {
        m.last_seen_version_code = 999;
        Err(StorageError::Database("simulated migration crash".to_owned()))
    });
    assert!(fail_res.is_err());
    assert_eq!(store.schema_version()?, 1);
    assert_eq!(store.get_app_meta()?.last_seen_version_code, 102);
    assert!(dir.path().join("state.json.pre_upgrade_v1.bak").exists());

    // Successful forward migration persists schema_version = 2 and keeps backup.
    let bak = store.migrate_forward(2, |m| {
        m.extra
            .insert("migrated_from".to_owned(), "v1".to_owned());
        Ok(())
    })?;
    assert!(bak.exists());
    assert_eq!(store.schema_version()?, 2);
    assert_eq!(
        store.get_app_meta()?.extra.get("migrated_from").map(String::as_str),
        Some("v1")
    );
    Ok(())
}

#[test]
fn ota_snapshots_and_apk_audit_cache_five_tuple_invalidation() -> TestResult {
    let dir = TempDir::new()?;
    let store = FileJournalStore::open(dir.path())?;

    let snap1 = OtaSnapshot {
        snapshot_id: new_audit_id(),
        label: "Pre-OTA 2606".to_owned(),
        firmware_version: "DiLink100-2606".to_owned(),
        active_uid: 0,
        created_utc_ms: 1_700_000_000_000,
        packages: vec![OtaSnapshotPackage {
            package_name: "com.qiyi.video".to_owned(),
            version_code: 1200,
            enabled: false,
            is_system: true,
            is_updated_system: true,
            appops_summary: "WAKE_LOCK=ignore".to_owned(),
            standby_bucket: Some("restricted".to_owned()),
        }],
    };
    let snap2 = OtaSnapshot {
        snapshot_id: new_audit_id(),
        label: "Post-OTA 2609".to_owned(),
        firmware_version: "DiLink100-2609".to_owned(),
        active_uid: 10,
        created_utc_ms: 1_700_100_000_000,
        packages: vec![],
    };

    store.save_ota_snapshot(&snap1)?;
    store.save_ota_snapshot(&snap2)?;

    let list = store.list_ota_snapshots()?;
    assert_eq!(list.len(), 2);
    // Ordered newest-first!
    assert_eq!(list.first().map(|s| s.label.as_str()), Some("Post-OTA 2609"));
    assert_eq!(list.get(1).map(|s| s.package_count), Some(1));
    assert_eq!(store.get_ota_snapshot(&snap1.snapshot_id)?, Some(snap1));

    // Incremental 5-tuple apk_audit_cache: hit only when ALL 5 tuple fields match.
    let fp = ApkFingerprint {
        package_name: "com.autonavi.amapauto".to_owned(),
        source_dir: "/data/app/~~abc/com.autonavi.amapauto/base.apk".to_owned(),
        version_code: 750_001,
        last_update_time: 1_700_000_123_456,
        apk_size: 128_450_112,
    };
    let cache_entry = ApkAuditCacheEntry {
        fingerprint: fp.clone(),
        audit_json: r#"{"abi":"arm64-v8a","page16k":true}"#.to_owned(),
        cached_utc_ms: 1_700_000_200_000,
    };
    store.put_apk_audit_cache(&cache_entry)?;

    assert_eq!(store.get_apk_audit_cache(&fp)?, Some(cache_entry));

    // Mutate each of the 4 non-PK fingerprint fields -> must miss!
    let mut fp_dir = fp.clone();
    fp_dir.source_dir = "/data/app/~~xyz/com.autonavi.amapauto/base.apk".to_owned();
    assert!(store.get_apk_audit_cache(&fp_dir)?.is_none());

    let mut fp_ver = fp.clone();
    fp_ver.version_code = 750_002;
    assert!(store.get_apk_audit_cache(&fp_ver)?.is_none());

    let mut fp_time = fp.clone();
    fp_time.last_update_time = 1_700_000_999_999;
    assert!(store.get_apk_audit_cache(&fp_time)?.is_none());

    let mut fp_size = fp.clone();
    fp_size.apk_size = 128_450_999;
    assert!(store.get_apk_audit_cache(&fp_size)?.is_none());

    // Explicit invalidation.
    assert!(store.invalidate_apk_audit_cache("com.autonavi.amapauto")?);
    assert!(!store.invalidate_apk_audit_cache("com.autonavi.amapauto")?);
    assert!(store.get_apk_audit_cache(&fp)?.is_none());
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_store_wal_immutability_triggers_and_full_contract() -> TestResult {
    use dilinkopt_storage::SqliteJournalStore;

    let dir = TempDir::new()?;
    let db_path = dir.path().join("dilinkopt.db");
    let store = SqliteJournalStore::open(&db_path)?;
    store.quick_check()?;
    assert_eq!(store.schema_version()?, SCHEMA_VERSION);

    let e1 = store.append_audit_entry(sample_audit_entry(
        20_000,
        "sql-sess",
        AuditActionType::TierADisable,
        "com.qiyi.video",
        VerifyStatus::Verified,
        r#"{"enabled":true}"#,
        r#"{"enabled":false}"#,
    ))?;
    let e2 = store.append_audit_entry(sample_audit_entry(
        20_500,
        "sql-sess",
        AuditActionType::SelfUpgrade,
        "io.dilinkopt.car",
        VerifyStatus::Verified,
        r#"{"version":101}"#,
        r#"{"version":102}"#,
    ))?;
    assert_eq!(e1.seq_no, 1);
    assert_eq!(e2.seq_no, 2);
    assert_eq!(e2.prev_hash, e1.entry_hash);

    let ver = store.verify_audit_chain()?;
    assert!(ver.valid);
    assert_eq!(ver.checked_entries, 2);
    assert_eq!(ver.head_seq_no, 2);

    // Verify BEFORE UPDATE and BEFORE DELETE triggers reject tampering at the SQLite engine level!
    let raw_conn = rusqlite::Connection::open(&db_path)?;
    let upd_err = raw_conn.execute(
        "UPDATE audit_ledger SET target = 'tampered' WHERE seq_no = 1",
        [],
    );
    assert!(upd_err.is_err());
    let del_err = raw_conn.execute("DELETE FROM audit_ledger WHERE seq_no = 1", []);
    assert!(del_err.is_err());
    drop(raw_conn);

    // Test WAL checkpoint + pending self-upgrade + forward migration hot backup.
    let pending = PendingSelfUpgrade {
        target_version_code: 200,
        target_version_name: "2.0.0".to_owned(),
        apk_path: "/cache/v2.apk".to_owned(),
        expected_sha256: "b".repeat(64),
        initiated_utc_ms: 21_000,
    };
    store.prepare_for_self_upgrade(&pending)?;
    assert_eq!(store.get_app_meta()?.pending_self_upgrade, Some(pending));

    let bak = store.migrate_forward(2, |tx| {
        tx.execute(
            "INSERT INTO app_meta (meta_key, meta_value) VALUES ('v2_marker', 'ok')",
            [],
        )
        .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(())
    })?;
    assert!(bak.exists());
    assert_eq!(store.schema_version()?, 2);
    Ok(())
}
