//! Streaming Black-Box `.zip` exporter, Vehicle Environment spec exporter,
//! and zero-trust self-upgrade APK verifier (`PK` magic + pinned cert SHA-256 + file SHA-256).

use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::path::Path;

use dilinkopt_audit::{extract_apk_sig_block, scan_apk_zip_index};
use dilinkopt_diag::{
    AuditCsvRow, BlackboxBundleBuilder, RedactionCounts, VehicleEnvironmentReport,
    export_audit_csv, payload_sha256_hex,
};
use dilinkopt_log::{LEVEL_MASK_ALL, MODULE_MASK_ALL, PiiScrubber, generation_path};
use dilinkopt_storage::{AuditEntry, AuditQueryFilter, JournalStore};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::error::{CoreError, EngineError};
use crate::types::{
    ExportChannel, ExportPreset, ExportReceipt, LogExportFilter, SelfUpgradeVerifyResult,
    VehicleEnvExportReceipt,
};

const ZIP_LOCAL_FILE_MAGIC: [u8; 4] = [0x50, 0x4b, 0x03, 0x04];

/// Packages an in-memory deflated ZIP archive from `(name, bytes)` pairs.
pub fn build_deflated_zip(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, CoreError> {
    let cursor = Cursor::new(Vec::new());
    let mut writer = ZipWriter::new(cursor);
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    for (name, content) in entries {
        writer.start_file(*name, options)?;
        writer.write_all(content)?;
    }
    let cursor = writer.finish()?;
    Ok(cursor.into_inner())
}

/// Atomically writes `bytes` to `target` via sibling temp file + `sync_all` + rename.
pub(crate) fn atomic_write_file(target: &Path, bytes: &[u8]) -> Result<(), EngineError> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)?;
    }
    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let tmp = parent.join(format!("{fname}.tmp.{}", Uuid::now_v7()));
    {
        let mut f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.flush()?;
        f.sync_all()?;
    }
    if fs::rename(&tmp, target).is_err() {
        if target.exists() {
            fs::remove_file(target)?;
        }
        if let Err(e) = fs::rename(&tmp, target) {
            let _ = fs::remove_file(&tmp);
            return Err(EngineError::from(e));
        }
    }
    Ok(())
}

/// Streams a file in 16 KiB chunks to compute its lowercase hex SHA-256 and byte length.
pub(crate) fn stream_file_sha256(path: &Path) -> Result<(String, u64), EngineError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            hasher.update(chunk);
        }
        total = total.saturating_add(n as u64);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

/// Exports dual-format Vehicle Environment JSON + Markdown specification files.
pub(crate) fn export_vehicle_env_files(
    report: &VehicleEnvironmentReport,
    out_dir: &Path,
    ts_utc_ms: i64,
) -> Result<VehicleEnvExportReceipt, EngineError> {
    fs::create_dir_all(out_dir)?;
    let json_text = report.render_json()?;
    let md_text = report.render_markdown();
    let payload_sha256 = payload_sha256_hex(json_text.as_bytes());

    let json_path = out_dir.join(format!("vehicle_env_{ts_utc_ms}.json"));
    let md_path = out_dir.join(format!("vehicle_env_{ts_utc_ms}.md"));
    atomic_write_file(&json_path, json_text.as_bytes())?;
    atomic_write_file(&md_path, md_text.as_bytes())?;

    Ok(VehicleEnvExportReceipt {
        json_path: json_path.to_string_lossy().into_owned(),
        md_path: md_path.to_string_lossy().into_owned(),
        payload_sha256,
        redaction_counts: report.redaction_counts.clone(),
    })
}

/// Collects all audit entries via keyset pagination into oldest-or-newest deterministic order.
pub(crate) fn collect_all_audit_entries(
    store: &dyn JournalStore,
) -> Result<Vec<AuditEntry>, EngineError> {
    let mut all = Vec::new();
    let mut cursor: Option<i64> = None;
    loop {
        let page = store.query_audit_ledger(&AuditQueryFilter {
            before_seq_no: cursor,
            limit: 256,
            ..AuditQueryFilter::default()
        })?;
        if page.entries.is_empty() {
            break;
        }
        all.extend(page.entries);
        if !page.has_more {
            break;
        }
        cursor = page.next_before_seq_no;
        if cursor.is_none() {
            break;
        }
    }
    Ok(all)
}

fn to_csv_rows(entries: &[AuditEntry]) -> Vec<AuditCsvRow> {
    entries
        .iter()
        .map(|e| AuditCsvRow {
            audit_id: e.audit_id.clone(),
            seq_no: e.seq_no,
            ts_utc_ms: e.ts_utc_ms,
            session_id: e.session_id.clone(),
            actor_mode: e.actor_mode.as_sql_str().to_owned(),
            action_type: e.action_type.as_sql_str().to_owned(),
            target: e.target.clone(),
            privilege_channel: e.privilege_channel.as_sql_str().to_owned(),
            active_uid: i64::from(e.active_uid),
            command_summary: e.command_summary.clone(),
            before_json: e.before_json.clone(),
            after_json: e.after_json.clone(),
            verify_status: e.verify_status.as_sql_str().to_owned(),
            duration_ms: e.duration_ms,
            rollback_cmd: e.rollback_cmd.clone(),
            prev_hash: e.prev_hash.clone(),
            entry_hash: e.entry_hash.clone(),
        })
        .collect()
}

/// Streams a Black-Box `.zip`, Audit CSV/JSON, or PII-scrubbed Logs bundle to `out_dir`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn export_preset_bundle(
    store: &dyn JournalStore,
    log_dir: &Path,
    rollback_path: &Path,
    out_dir: &Path,
    preset: ExportPreset,
    channel: ExportChannel,
    log_filter: Option<&LogExportFilter>,
    vehicle_report: Option<&VehicleEnvironmentReport>,
    ts_utc_ms: i64,
) -> Result<ExportReceipt, EngineError> {
    fs::create_dir_all(out_dir)?;
    let scrubber = PiiScrubber::new()?;

    match preset {
        ExportPreset::AuditCsvJson => {
            let entries = collect_all_audit_entries(store)?;
            let verification = store.verify_audit_chain()?;
            let csv = export_audit_csv(&to_csv_rows(&entries));
            let csv_path = out_dir.join(format!("audit_ledger_{ts_utc_ms}.csv"));
            let json_path = out_dir.join(format!("audit_ledger_{ts_utc_ms}.json"));
            let json_payload = serde_json::to_string_pretty(&serde_json::json!({
                "verification": verification,
                "entries": entries,
            }))?;
            let (clean_csv, csv_diag_counts) = dilinkopt_diag::redact_pii_text(&csv);
            let (clean_json, json_diag_counts) = dilinkopt_diag::redact_pii_text(&json_payload);
            let mut total_counts = csv_diag_counts;
            total_counts.merge(&json_diag_counts);

            atomic_write_file(&csv_path, clean_csv.as_bytes())?;
            atomic_write_file(&json_path, clean_json.as_bytes())?;
            let (sha, size) = stream_file_sha256(&json_path)?;
            Ok(ExportReceipt {
                output_path: json_path.to_string_lossy().into_owned(),
                size_bytes: size,
                sha256_hex: sha,
                redaction_counts: total_counts,
                channel,
                preset,
                audit_id: None,
            })
        }
        ExportPreset::LogsJsonlTxt => {
            let filter = log_filter.cloned().unwrap_or(LogExportFilter {
                level_mask: LEVEL_MASK_ALL,
                module_mask: MODULE_MASK_ALL,
                keyword: None,
            });
            let mut cursor = None;
            let mut lines = String::new();
            let mut total_counts = RedactionCounts::default();
            loop {
                let page = dilinkopt_log::read_log_page(
                    log_dir,
                    cursor,
                    filter.level_mask,
                    filter.module_mask,
                    filter.keyword.as_deref(),
                    128,
                )?;
                for rec in &page.records {
                    let encoded = dilinkopt_log::encode_record_json(rec)?;
                    let (scrubbed, _) = scrubber.scrub(&encoded);
                    let (clean, counts) = dilinkopt_diag::redact_pii_text(&scrubbed);
                    total_counts.merge(&counts);
                    lines.push_str(&clean);
                    lines.push('\n');
                }
                if !page.has_more || page.next_cursor.is_none() {
                    break;
                }
                cursor = page.next_cursor;
            }
            let out_path = out_dir.join(format!("dilinkopt_logs_{ts_utc_ms}.jsonl"));
            atomic_write_file(&out_path, lines.as_bytes())?;
            let (sha, size) = stream_file_sha256(&out_path)?;
            Ok(ExportReceipt {
                output_path: out_path.to_string_lossy().into_owned(),
                size_bytes: size,
                sha256_hex: sha,
                redaction_counts: total_counts,
                channel,
                preset,
                audit_id: None,
            })
        }
        ExportPreset::FullBlackboxZip => {
            let mut builder = BlackboxBundleBuilder::new(ts_utc_ms);

            // 1. Audit ledger JSON + BOM/formula-safe CSV
            let entries = collect_all_audit_entries(store)?;
            let verification = store.verify_audit_chain()?;
            let audit_json = serde_json::to_string_pretty(&serde_json::json!({
                "verification": verification,
                "entries": entries,
            }))?;
            builder.add_redacted_text("audit_ledger.json", &audit_json);
            let audit_csv = export_audit_csv(&to_csv_rows(&entries));
            builder.add_redacted_text("audit_ledger.csv", &audit_csv);

            // 2. Hardware / Vehicle Environment Snapshot (when supplied)
            if let Some(report) = vehicle_report {
                let env_json = report.render_json()?;
                let env_md = report.render_markdown();
                builder.add_redacted_text("hardware_snapshot.json", &env_json);
                builder.add_redacted_text("hardware_snapshot.md", &env_md);
            }

            // 3. Bounded Ring Logs (dilinkopt.0..2.jsonl) with double PII scrubbing
            for gen_idx in 0..dilinkopt_log::MAX_LOG_GENERATIONS {
                let p = generation_path(log_dir, gen_idx);
                if p.exists() {
                    let raw = fs::read_to_string(&p)?;
                    let (scrubbed, _) = scrubber.scrub(&raw);
                    builder.add_redacted_text(format!("logs/dilinkopt.{gen_idx}.jsonl"), &scrubbed);
                }
            }

            // 4. Atomic rollback.txt (if present)
            if rollback_path.exists() {
                let raw_rb = fs::read_to_string(rollback_path)?;
                let (scrubbed, _) = scrubber.scrub(&raw_rb);
                builder.add_redacted_text("rollback.txt", &scrubbed);
            }

            // 5. Honest Android 13/14 SELinux restricted items note (§3.2 ④ & §3.5.3)
            builder.record_restricted_item(
                "/data/anr",
                "restricted_by_android13_selinux_uid2000",
                "Android 13/14 SELinux prevents UID 2000 and untrusted_app from reading /data/anr or dropbox directly.",
            );

            let bundle = builder.finish()?;
            let zip_path = out_dir.join(format!("dilinkopt_blackbox_{ts_utc_ms}.zip"));
            let tmp_zip_path = out_dir.join(format!("dilinkopt_blackbox_{ts_utc_ms}.zip.tmp.{}", Uuid::now_v7()));

            // Stream deflated entries directly into the output ZIP file (zero large in-memory buffer!)
            {
                let zip_file = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(&tmp_zip_path)?;
                let mut writer = ZipWriter::new(zip_file);
                let opts = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Deflated);
                for entry in &bundle.entries {
                    writer.start_file(&entry.path, opts)?;
                    writer.write_all(&entry.bytes)?;
                }
                let finished_file = writer.finish()?;
                finished_file.sync_all()?;
            }

            if fs::rename(&tmp_zip_path, &zip_path).is_err() {
                if zip_path.exists() {
                    fs::remove_file(&zip_path)?;
                }
                if let Err(e) = fs::rename(&tmp_zip_path, &zip_path) {
                    let _ = fs::remove_file(&tmp_zip_path);
                    return Err(EngineError::from(e));
                }
            }

            let (sha, size) = stream_file_sha256(&zip_path)?;
            Ok(ExportReceipt {
                output_path: zip_path.to_string_lossy().into_owned(),
                size_bytes: size,
                sha256_hex: sha,
                redaction_counts: bundle.redaction_counts,
                channel,
                preset,
                audit_id: None,
            })
        }
    }
}

/// Zero-trust self-upgrade APK verifier: checks ZIP magic `PK\x03\x04`, full streaming file
/// SHA-256, and `APK Sig Block 42` pinned release signing certificate SHA-256 (§3.3.2).
pub(crate) fn verify_self_upgrade_apk_file(
    apk_path: &Path,
    expected_file_sha256: &str,
    pinned_cert_sha256: &str,
) -> Result<SelfUpgradeVerifyResult, EngineError> {
    let mut file = File::open(apk_path)?;
    let mut magic = [0u8; 4];
    let magic_read = file.read(&mut magic)?;
    let valid_zip_magic = magic_read == 4 && magic == ZIP_LOCAL_FILE_MAGIC;

    let (file_sha256, _) = stream_file_sha256(apk_path)?;
    let file_sha256_matched =
        expected_file_sha256.len() == 64 && file_sha256.eq_ignore_ascii_case(expected_file_sha256);

    if !valid_zip_magic {
        return Ok(SelfUpgradeVerifyResult {
            apk_path: apk_path.to_string_lossy().into_owned(),
            valid_zip_magic: false,
            file_sha256,
            signer_cert_sha256s: Vec::new(),
            pinned_cert_matched: false,
            file_sha256_matched,
            verified: false,
            failure_reason: Some("文件头不是合法 ZIP/APK 魔数 (PK\\x03\\x04)，可能为代理劫持 HTML 页或损坏包".to_owned()),
        });
    }

    let reader_file = File::open(apk_path)?;
    let index = match scan_apk_zip_index(&reader_file) {
        Ok(idx) => idx,
        Err(err) => {
            return Ok(SelfUpgradeVerifyResult {
                apk_path: apk_path.to_string_lossy().into_owned(),
                valid_zip_magic: true,
                file_sha256,
                signer_cert_sha256s: Vec::new(),
                pinned_cert_matched: false,
                file_sha256_matched,
                verified: false,
                failure_reason: Some(format!("APK ZIP 目录损坏: {err}")),
            });
        }
    };

    let sig_block = match extract_apk_sig_block(&reader_file, index.eocd.cd_offset) {
        Ok(sb) => sb,
        Err(err) => {
            return Ok(SelfUpgradeVerifyResult {
                apk_path: apk_path.to_string_lossy().into_owned(),
                valid_zip_magic: true,
                file_sha256,
                signer_cert_sha256s: Vec::new(),
                pinned_cert_matched: false,
                file_sha256_matched,
                verified: false,
                failure_reason: Some(format!("APK Signing Block v2/v3 校验失败: {err}")),
            });
        }
    };

    let pinned_cert_matched = pinned_cert_sha256.len() == 64
        && sig_block
            .signer_cert_sha256s
            .iter()
            .any(|fp| fp.eq_ignore_ascii_case(pinned_cert_sha256));

    let verified = valid_zip_magic && file_sha256_matched && pinned_cert_matched;
    let failure_reason = if verified {
        None
    } else if !file_sha256_matched {
        Some(format!(
            "文件 SHA-256 不匹配：期望 {expected_file_sha256}，实际 {file_sha256}"
        ))
    } else {
        Some("APK 签名证书指纹与官方锁定发布证书不匹配，已拒绝安装以防供应链投毒！".to_owned())
    };

    Ok(SelfUpgradeVerifyResult {
        apk_path: apk_path.to_string_lossy().into_owned(),
        valid_zip_magic,
        file_sha256,
        signer_cert_sha256s: sig_block.signer_cert_sha256s,
        pinned_cert_matched,
        file_sha256_matched,
        verified,
        failure_reason,
    })
}
