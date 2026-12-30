//! Offline APK/AXML/DEX/ELF 16KB/APK Sig Block 42 `pread` auditor,
//! 4-level BYD-Redline safety classifier, and `.dilinkopt.json` anti-poisoning validator.

pub mod axml;
pub mod dex;
pub mod elf;
pub mod inflate;
pub mod io_pread;
pub mod rules;
pub mod sigblock;
pub mod zip_tail;

use std::fs::File;
use std::path::Path;

use dilinkopt_log::LogModule;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub use crate::axml::{ParsedManifest, parse_binary_axml};
pub use crate::dex::{AuditScoreBreakdown, DexScanReport, merge_dex_reports, scan_dex_bytes};
pub use crate::elf::{
    ElfClass, ElfLibraryInfo, ElfNativeReport, PAGE_SIZE_16KB, inspect_elf_bytes,
    summarize_native_libraries,
};
pub use crate::io_pread::{RandomAccessReader, SliceReader, read_at, read_exact_at};
pub use crate::rules::{
    BUILTIN_BYD_RULES_JSON, BUILTIN_SDK_SO_RULES_JSON, BuiltinPackageRule, ClubActionKind,
    ClubRecipe, ClubRecipeAction, DeviceProfile, MAX_EXTERNAL_UAD_BYTES, OssReplacement,
    PackageClassification, RedlineLockReason, RedlineLockSignals, RedlinePrefixRule, RuleEngine,
    RuleSpecificity, SanitizedClubRecipe, SdkSoCatalog, SdkSoRule, UNKNOWN_NOT_SAFE_REASON_ZH,
    compute_club_recipe_sha256, sanitize_club_recipe,
};
pub use crate::sigblock::{
    APK_SIG_BLOCK_MAGIC, APK_SIGNATURE_SCHEME_V2_ID, APK_SIGNATURE_SCHEME_V3_ID,
    APK_SIGNATURE_SCHEME_V31_ID, ApkSigningScheme, KNOWN_TESTKEY_SHA256S, KnownPublicKeyEntry,
    MAX_SIG_BLOCK_BYTES, SigBlockInfo, SupplyChainReport, SupplyChainSeverity, SupplyChainWarning,
    builtin_publicly_disclosed_keys, evaluate_supply_chain_guard, extract_apk_sig_block,
    parse_apk_sig_block_bytes,
};
pub use crate::zip_tail::{
    MAX_DEX_UNCOMPRESSED_BYTES, MAX_ELF_INSPECT_BYTES, MAX_MANIFEST_UNCOMPRESSED_BYTES,
    ZipAuditIndex, ZipEntryInfo, ZipEocd, extract_entry_bounded, extract_entry_prefix,
    parse_tail_eocd, scan_apk_zip_index,
};

/// Logging module tag for audit operations.
pub const LOG_MODULE: LogModule = LogModule::Audit;

/// Maximum tail read window for ZIP EOCD parsing (64 KiB + margin).
pub const EOCD_TAIL_WINDOW_BYTES: usize = 65_568;

/// Built-in 4-tier BYD DiLink 100 risk classification (`Unknown != Safe` maps to `Caution`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RiskTier {
    BydRedline,
    SystemCore,
    Caution,
    Safe,
}

/// Compatibility alias for `RiskTier`.
pub type SafetyTier = RiskTier;

/// Static audit errors (strictly non-panicking on malformed inputs).
#[derive(Debug, Error)]
pub enum AuditError {
    #[error("I/O error while reading APK: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed archive or binary structure: {0}")]
    Malformed(String),
    #[error("ruleset load error: {0}")]
    Ruleset(String),
}

/// Complete offline static audit report for an APK file or byte stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApkAuditReport {
    pub archive_size_bytes: u64,
    pub total_zip_entries_scanned: usize,
    pub manifest: ParsedManifest,
    pub dex: DexScanReport,
    pub native_libs: ElfNativeReport,
    pub supply_chain: SupplyChainReport,
    pub classification: PackageClassification,
    pub score_breakdown: AuditScoreBreakdown,
    pub parser_notes: Vec<String>,
}

/// Options controlling offline APK auditing.
#[derive(Debug, Clone, Default)]
pub struct ApkAuditOptions<'a> {
    /// Optional platform signing certificate SHA-256 hex for 3-Lock platform signature matching.
    pub platform_cert_sha256: Option<&'a str>,
    /// Additional known publicly disclosed signing keys to check.
    pub extra_public_keys: &'a [KnownPublicKeyEntry],
}

/// Computes lowercase hexadecimal SHA-256 digest of a byte slice.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Returns crate metadata version for diagnostics.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Performs a complete offline `pread`/`seek_read` static audit of an APK file on disk.
pub fn audit_apk_file(
    path: &Path,
    rules: &RuleEngine,
    profile: &DeviceProfile,
    options: &ApkAuditOptions<'_>,
) -> Result<ApkAuditReport, AuditError> {
    let file = File::open(path)?;
    audit_apk_reader(&file, rules, profile, options)
}

/// Performs a complete offline static audit over an in-memory APK byte slice.
pub fn audit_apk_bytes(
    data: &[u8],
    rules: &RuleEngine,
    profile: &DeviceProfile,
    options: &ApkAuditOptions<'_>,
) -> Result<ApkAuditReport, AuditError> {
    let reader = SliceReader::new(data);
    audit_apk_reader(&reader, rules, profile, options)
}

/// Core `RandomAccessReader`-based APK auditing pipeline (zero `mmap`, bounded heap).
pub fn audit_apk_reader<R: RandomAccessReader>(
    reader: &R,
    rules: &RuleEngine,
    profile: &DeviceProfile,
    options: &ApkAuditOptions<'_>,
) -> Result<ApkAuditReport, AuditError> {
    let index = scan_apk_zip_index(reader)?;
    let mut parser_notes = Vec::new();

    // 1. Parse AndroidManifest.xml (bounded <= 4 MiB).
    let manifest = if let Some(entry) = &index.manifest_entry {
        match extract_entry_bounded(reader, entry, MAX_MANIFEST_UNCOMPRESSED_BYTES) {
            Ok(bytes) => match parse_binary_axml(&bytes) {
                Ok(parsed) => parsed,
                Err(err) => {
                    parser_notes.push(format!("AXML parse skipped: {err}"));
                    ParsedManifest::default()
                }
            },
            Err(err) => {
                parser_notes.push(format!("AndroidManifest.xml extraction failed: {err}"));
                ParsedManifest::default()
            }
        }
    } else {
        parser_notes.push("AndroidManifest.xml entry not found in ZIP".to_owned());
        ParsedManifest::default()
    };

    // 2. Scan classes*.dex string_ids (bounded <= 16 MiB per DEX).
    let mut dex_report = DexScanReport::default();
    for dex_entry in &index.dex_entries {
        match extract_entry_bounded(reader, dex_entry, MAX_DEX_UNCOMPRESSED_BYTES) {
            Ok(dex_bytes) => match scan_dex_bytes(&dex_bytes) {
                Ok(partial) => merge_dex_reports(&mut dex_report, partial),
                Err(err) => parser_notes.push(format!("DEX '{}' skipped: {err}", dex_entry.name)),
            },
            Err(err) => {
                parser_notes.push(format!(
                    "DEX '{}' extraction skipped: {err}",
                    dex_entry.name
                ));
            }
        }
    }

    // 3. Inspect native lib/<abi>/*.so ELF headers + SDK catalog matching (prefix <= 64 KiB).
    let sdk_catalog = SdkSoCatalog::builtin().ok();
    let mut libs = Vec::new();
    for so_entry in &index.native_lib_entries {
        match extract_entry_prefix(reader, so_entry, MAX_ELF_INSPECT_BYTES) {
            Ok(prefix) => match inspect_elf_bytes(&so_entry.name, &prefix, sdk_catalog) {
                Ok(info) => libs.push(info),
                Err(err) => parser_notes.push(format!("ELF '{}' skipped: {err}", so_entry.name)),
            },
            Err(err) => {
                parser_notes.push(format!("ELF '{}' read skipped: {err}", so_entry.name));
            }
        }
    }
    let native_libs = summarize_native_libraries(libs);

    // 4. Extract APK Sig Block 42 (<= 2 MiB) & evaluate Supply-Chain Guard.
    let sig_block = match extract_apk_sig_block(reader, index.eocd.cd_offset) {
        Ok(sb) => sb,
        Err(err) => {
            parser_notes.push(format!("APK Sig Block 42 parse warning: {err}"));
            SigBlockInfo::default()
        }
    };
    let supply_chain =
        evaluate_supply_chain_guard(sig_block, &manifest, &native_libs, options.extra_public_keys);

    // 5. Evaluate 4-level specificity + 3-Lock BYD-Redline Guard.
    let matches_platform_signature = options.platform_cert_sha256.is_some_and(|plat| {
        supply_chain
            .sig_block
            .signer_cert_sha256s
            .iter()
            .any(|fp| fp.eq_ignore_ascii_case(plat))
    });
    let signals = RedlineLockSignals {
        shared_user_id: manifest.shared_user_id.clone(),
        persistent: manifest.persistent,
        matches_platform_signature,
    };
    let package_name = manifest.package.as_deref().unwrap_or("unknown.package");
    let classification = rules.classify_package(package_name, profile, &signals)?;

    // 6. Compute deterministic, explainable AuditScoreBreakdown.
    let score_breakdown =
        compute_audit_score_breakdown(&manifest, &dex_report, &native_libs, &supply_chain);

    Ok(ApkAuditReport {
        archive_size_bytes: index.eocd.file_len,
        total_zip_entries_scanned: index.total_entries_scanned,
        manifest,
        dex: dex_report,
        native_libs,
        supply_chain,
        classification,
        score_breakdown,
        parser_notes,
    })
}

/// Computes an explainable deterministic risk breakdown (0..=100) from static audit artifacts.
#[must_use]
pub fn compute_audit_score_breakdown(
    manifest: &ParsedManifest,
    dex: &DexScanReport,
    native_libs: &ElfNativeReport,
    supply_chain: &SupplyChainReport,
) -> AuditScoreBreakdown {
    let mut reasons = Vec::new();

    // Tracker & Ad SDKs (0..=25)
    let ad_so_count = native_libs
        .detected_sdks
        .iter()
        .filter(|s| s.risk_tag == "ad" || s.risk_tag == "telemetry")
        .count();
    let tracker_hits = dex.matched_trackers.len().saturating_add(ad_so_count);
    let tracker_ad_score = (tracker_hits.saturating_mul(5)).min(25) as u8;
    if tracker_ad_score > 0 {
        reasons.push(format!(
            "命中 {} 项广告/统计埋点特征 (+{} 分)",
            tracker_hits, tracker_ad_score
        ));
    }

    // Upload / Command / Dynamic Loader Endpoints (0..=25)
    let endpoint_command_score = (dex.matched_endpoints.len().saturating_mul(8)).min(25) as u8;
    if endpoint_command_score > 0 {
        reasons.push(format!(
            "命中 {} 项上报/命令/动态加载敏感特征 (+{} 分)",
            dex.matched_endpoints.len(),
            endpoint_command_score
        ));
    }

    // BYD Private SDK References (0..=15)
    let byd_private_sdk_score = if dex.matched_byd_sdk_refs.is_empty() {
        0
    } else {
        (dex.matched_byd_sdk_refs.len().saturating_mul(5)).min(15) as u8
    };
    if byd_private_sdk_score > 0 {
        reasons.push(format!(
            "检测到 {} 处比亚迪私有车载 SDK 调用（android.hardware.bydauto.*）(+{} 分)",
            dex.matched_byd_sdk_refs.len(),
            byd_private_sdk_score
        ));
    }

    // Manifest & Permission Surface (0..=15)
    let mut manifest_pts = 0u8;
    if manifest
        .permissions
        .iter()
        .any(|p| p == "android.permission.BIND_ACCESSIBILITY_SERVICE")
    {
        manifest_pts = manifest_pts.saturating_add(10);
        reasons.push("声明高危无障碍服务权限 BIND_ACCESSIBILITY_SERVICE (+10 分)".to_owned());
    }
    if manifest
        .permissions
        .iter()
        .any(|p| p == "android.permission.REQUEST_INSTALL_PACKAGES")
    {
        manifest_pts = manifest_pts.saturating_add(5);
        reasons.push("声明静默/应用安装权限 REQUEST_INSTALL_PACKAGES (+5 分)".to_owned());
    }
    if manifest.exported_components >= 5 {
        manifest_pts = manifest_pts.saturating_add(3);
        reasons.push(format!(
            "暴露 {} 个导出组件 (+3 分)",
            manifest.exported_components
        ));
    }
    let manifest_permission_score = manifest_pts.min(15);

    // Supply-Chain & Signature Guard (0..=20)
    let mut sig_pts = 0u8;
    for warning in &supply_chain.warnings {
        let delta = match warning.severity {
            SupplyChainSeverity::High => 10,
            SupplyChainSeverity::Medium => 5,
            SupplyChainSeverity::Info => 2,
        };
        sig_pts = sig_pts.saturating_add(delta);
    }
    let signature_supply_chain_score = sig_pts.min(20);
    if signature_supply_chain_score > 0 {
        reasons.push(format!(
            "供应链与签名卫士告警 {} 项 (+{} 分)",
            supply_chain.warnings.len(),
            signature_supply_chain_score
        ));
    }

    let total_score = tracker_ad_score
        .saturating_add(endpoint_command_score)
        .saturating_add(byd_private_sdk_score)
        .saturating_add(manifest_permission_score)
        .saturating_add(signature_supply_chain_score)
        .min(100);

    AuditScoreBreakdown {
        total_score,
        tracker_ad_score,
        endpoint_command_score,
        byd_private_sdk_score,
        manifest_permission_score,
        signature_supply_chain_score,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Write;
    use proptest::prelude::*;

    // --- Synthetic Binary Builders for Deterministic Real-Format Fixtures ---

    struct AxmlFixture<'a> {
        pkg: &'a str,
        ver_code: i32,
        ver_name: &'a str,
        shared_uid: Option<&'a str>,
        min_sdk: i32,
        target_sdk: i32,
        persistent: bool,
        debuggable: bool,
        allow_backup: bool,
        perms: &'a [&'a str],
        exported_activity: bool,
    }

    fn build_utf8_axml(cfg: &AxmlFixture<'_>) -> Vec<u8> {
        let mut strings: Vec<String> = Vec::new();
        let mut intern = |s: &str| -> i32 {
            if let Some(pos) = strings.iter().position(|existing| existing == s) {
                pos as i32
            } else {
                let idx = strings.len() as i32;
                strings.push(s.to_owned());
                idx
            }
        };

        let s_manifest = intern("manifest");
        let s_package = intern("package");
        let s_pkg_val = intern(cfg.pkg);
        let s_ver_code = intern("versionCode");
        let s_ver_name = intern("versionName");
        let s_ver_name_val = intern(cfg.ver_name);
        let s_shared_uid = intern("sharedUserId");
        let s_shared_uid_val = cfg.shared_uid.map(&mut intern);
        let s_uses_sdk = intern("uses-sdk");
        let s_min_sdk = intern("minSdkVersion");
        let s_target_sdk = intern("targetSdkVersion");
        let s_application = intern("application");
        let s_persistent = intern("persistent");
        let s_debuggable = intern("debuggable");
        let s_allow_backup = intern("allowBackup");
        let s_uses_perm = intern("uses-permission");
        let s_name = intern("name");
        let s_activity = intern("activity");
        let s_exported = intern("exported");
        let s_service = intern("service");
        let s_intent_filter = intern("intent-filter");
        let perm_idxs: Vec<i32> = cfg.perms.iter().map(|p| intern(p)).collect();

        let sp_chunk = encode_string_pool_utf8(&strings);
        let mut body = Vec::new();
        body.extend_from_slice(&sp_chunk);

        // <manifest ...>
        let mut manifest_attrs = vec![
            (s_package, s_pkg_val, 0x03u8, s_pkg_val as u32),
            (s_ver_code, -1, 0x10u8, cfg.ver_code as u32),
            (s_ver_name, s_ver_name_val, 0x03u8, s_ver_name_val as u32),
        ];
        if let Some(suid_idx) = s_shared_uid_val {
            manifest_attrs.push((s_shared_uid, suid_idx, 0x03u8, suid_idx as u32));
        }
        body.extend_from_slice(&encode_start_element(s_manifest, &manifest_attrs));

        // <uses-sdk .../>
        body.extend_from_slice(&encode_start_element(
            s_uses_sdk,
            &[
                (s_min_sdk, -1, 0x10, cfg.min_sdk as u32),
                (s_target_sdk, -1, 0x10, cfg.target_sdk as u32),
            ],
        ));
        body.extend_from_slice(&encode_end_element(s_uses_sdk));

        // <uses-permission .../>
        for p_idx in perm_idxs {
            body.extend_from_slice(&encode_start_element(
                s_uses_perm,
                &[(s_name, p_idx, 0x03, p_idx as u32)],
            ));
            body.extend_from_slice(&encode_end_element(s_uses_perm));
        }

        // <application ...>
        body.extend_from_slice(&encode_start_element(
            s_application,
            &[
                (s_persistent, -1, 0x12, u32::from(cfg.persistent)),
                (s_debuggable, -1, 0x12, u32::from(cfg.debuggable)),
                (s_allow_backup, -1, 0x12, u32::from(cfg.allow_backup)),
            ],
        ));

        // <activity android:exported="..."/>
        body.extend_from_slice(&encode_start_element(
            s_activity,
            &[(s_exported, -1, 0x12, u32::from(cfg.exported_activity))],
        ));
        body.extend_from_slice(&encode_end_element(s_activity));

        // <service><intent-filter/></service> (implicitly exported!)
        body.extend_from_slice(&encode_start_element(s_service, &[]));
        body.extend_from_slice(&encode_start_element(s_intent_filter, &[]));
        body.extend_from_slice(&encode_end_element(s_intent_filter));
        body.extend_from_slice(&encode_end_element(s_service));

        body.extend_from_slice(&encode_end_element(s_application));
        body.extend_from_slice(&encode_end_element(s_manifest));

        let total_size = 8u32.saturating_add(body.len() as u32);
        let mut out = Vec::with_capacity(total_size as usize);
        out.extend_from_slice(&0x0003u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&total_size.to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    fn encode_string_pool_utf8(strings: &[String]) -> Vec<u8> {
        let mut offsets = Vec::with_capacity(strings.len());
        let mut pool_data = Vec::new();
        for s in strings {
            offsets.push(pool_data.len() as u32);
            let char_len = s.chars().count() as u8;
            let byte_len = s.len() as u8;
            pool_data.push(char_len);
            pool_data.push(byte_len);
            pool_data.extend_from_slice(s.as_bytes());
            pool_data.push(0);
        }
        while pool_data.len() % 4 != 0 {
            pool_data.push(0);
        }
        let header_size = 28u16;
        let strings_start = u32::from(header_size).saturating_add((strings.len() as u32).saturating_mul(4));
        let chunk_size = strings_start.saturating_add(pool_data.len() as u32);

        let mut chunk = Vec::with_capacity(chunk_size as usize);
        chunk.extend_from_slice(&0x0001u16.to_le_bytes());
        chunk.extend_from_slice(&header_size.to_le_bytes());
        chunk.extend_from_slice(&chunk_size.to_le_bytes());
        chunk.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        chunk.extend_from_slice(&0u32.to_le_bytes()); // style_count
        chunk.extend_from_slice(&0x0100u32.to_le_bytes()); // UTF8_FLAG
        chunk.extend_from_slice(&strings_start.to_le_bytes());
        chunk.extend_from_slice(&0u32.to_le_bytes()); // styles_start
        for off in offsets {
            chunk.extend_from_slice(&off.to_le_bytes());
        }
        chunk.extend_from_slice(&pool_data);
        chunk
    }

    fn encode_string_pool_utf16(strings: &[String]) -> Vec<u8> {
        let mut offsets = Vec::with_capacity(strings.len());
        let mut pool_data = Vec::new();
        for s in strings {
            offsets.push(pool_data.len() as u32);
            let units: Vec<u16> = s.encode_utf16().collect();
            pool_data.extend_from_slice(&(units.len() as u16).to_le_bytes());
            for u in units {
                pool_data.extend_from_slice(&u.to_le_bytes());
            }
            pool_data.extend_from_slice(&0u16.to_le_bytes());
        }
        while pool_data.len() % 4 != 0 {
            pool_data.push(0);
        }
        let header_size = 28u16;
        let strings_start = u32::from(header_size).saturating_add((strings.len() as u32).saturating_mul(4));
        let chunk_size = strings_start.saturating_add(pool_data.len() as u32);

        let mut chunk = Vec::with_capacity(chunk_size as usize);
        chunk.extend_from_slice(&0x0001u16.to_le_bytes());
        chunk.extend_from_slice(&header_size.to_le_bytes());
        chunk.extend_from_slice(&chunk_size.to_le_bytes());
        chunk.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        chunk.extend_from_slice(&0u32.to_le_bytes());
        chunk.extend_from_slice(&0u32.to_le_bytes()); // UTF-16LE (no UTF8_FLAG)
        chunk.extend_from_slice(&strings_start.to_le_bytes());
        chunk.extend_from_slice(&0u32.to_le_bytes());
        for off in offsets {
            chunk.extend_from_slice(&off.to_le_bytes());
        }
        chunk.extend_from_slice(&pool_data);
        chunk
    }

    fn encode_start_element(name_idx: i32, attrs: &[(i32, i32, u8, u32)]) -> Vec<u8> {
        let header_size = 16u16;
        let body_fixed = 20usize;
        let attrs_bytes = attrs.len().saturating_mul(20);
        let chunk_size = usize::from(header_size)
            .saturating_add(body_fixed)
            .saturating_add(attrs_bytes) as u32;

        let mut out = Vec::with_capacity(chunk_size as usize);
        out.extend_from_slice(&0x0102u16.to_le_bytes());
        out.extend_from_slice(&header_size.to_le_bytes());
        out.extend_from_slice(&chunk_size.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes()); // line
        out.extend_from_slice(&(-1i32).to_le_bytes()); // comment

        out.extend_from_slice(&(-1i32).to_le_bytes()); // ns
        out.extend_from_slice(&name_idx.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // attr_start
        out.extend_from_slice(&20u16.to_le_bytes()); // attr_size
        out.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // id
        out.extend_from_slice(&0u16.to_le_bytes()); // class
        out.extend_from_slice(&0u16.to_le_bytes()); // style

        for &(attr_name, raw_val, data_type, data) in attrs {
            out.extend_from_slice(&(-1i32).to_le_bytes()); // attr_ns
            out.extend_from_slice(&attr_name.to_le_bytes());
            out.extend_from_slice(&raw_val.to_le_bytes());
            out.extend_from_slice(&8u16.to_le_bytes()); // typed value size
            out.push(0); // res0
            out.push(data_type);
            out.extend_from_slice(&data.to_le_bytes());
        }
        out
    }

    fn encode_end_element(name_idx: i32) -> Vec<u8> {
        let mut out = Vec::with_capacity(24);
        out.extend_from_slice(&0x0103u16.to_le_bytes());
        out.extend_from_slice(&16u16.to_le_bytes());
        out.extend_from_slice(&24u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&(-1i32).to_le_bytes());
        out.extend_from_slice(&(-1i32).to_le_bytes());
        out.extend_from_slice(&name_idx.to_le_bytes());
        out
    }

    fn build_synthetic_dex(version: &[u8; 3], strings: &[&str]) -> Vec<u8> {
        let string_ids_off = 112usize;
        let data_start = string_ids_off.saturating_add(strings.len().saturating_mul(4));
        let mut data_section = Vec::new();
        let mut id_offsets = Vec::with_capacity(strings.len());

        for s in strings {
            id_offsets.push((data_start.saturating_add(data_section.len())) as u32);
            // ULEB128 length (works cleanly for len < 128 in test fixtures)
            let mut n = s.len();
            loop {
                let mut byte = (n & 0x7f) as u8;
                n >>= 7;
                if n != 0 {
                    byte |= 0x80;
                }
                data_section.push(byte);
                if n == 0 {
                    break;
                }
            }
            data_section.extend_from_slice(s.as_bytes());
            data_section.push(0);
        }

        let total_len = data_start.saturating_add(data_section.len());
        let mut dex = vec![0u8; 112];
        if let Some(m) = dex.get_mut(0..4) {
            m.copy_from_slice(b"dex\n");
        }
        if let Some(v) = dex.get_mut(4..7) {
            v.copy_from_slice(version);
        }
        if let Some(fs) = dex.get_mut(32..36) {
            fs.copy_from_slice(&(total_len as u32).to_le_bytes());
        }
        if let Some(hs) = dex.get_mut(36..40) {
            hs.copy_from_slice(&112u32.to_le_bytes());
        }
        if let Some(et) = dex.get_mut(40..44) {
            et.copy_from_slice(&0x1234_5678u32.to_le_bytes());
        }
        if let Some(ss) = dex.get_mut(56..60) {
            ss.copy_from_slice(&(strings.len() as u32).to_le_bytes());
        }
        if let Some(so) = dex.get_mut(60..64) {
            so.copy_from_slice(&(string_ids_off as u32).to_le_bytes());
        }
        for off in id_offsets {
            dex.extend_from_slice(&off.to_le_bytes());
        }
        dex.extend_from_slice(&data_section);
        dex
    }

    fn build_synthetic_elf64(pt_load_aligns: &[u64]) -> Vec<u8> {
        let mut buf = vec![0u8; 64usize.saturating_add(pt_load_aligns.len().saturating_mul(56))];
        if let Some(m) = buf.get_mut(0..6) {
            m.copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1]);
        }
        if let Some(phoff) = buf.get_mut(32..40) {
            phoff.copy_from_slice(&64u64.to_le_bytes());
        }
        if let Some(phentsize) = buf.get_mut(54..56) {
            phentsize.copy_from_slice(&56u16.to_le_bytes());
        }
        if let Some(phnum) = buf.get_mut(56..58) {
            phnum.copy_from_slice(&(pt_load_aligns.len() as u16).to_le_bytes());
        }
        for (i, &align) in pt_load_aligns.iter().enumerate() {
            let off = 64usize.saturating_add(i.saturating_mul(56));
            if let Some(pt) = buf.get_mut(off..off.saturating_add(4)) {
                pt.copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
            }
            if let Some(pa) = buf.get_mut(off.saturating_add(48)..off.saturating_add(56)) {
                pa.copy_from_slice(&align.to_le_bytes());
            }
        }
        buf
    }

    fn build_synthetic_elf32(align: u32) -> Vec<u8> {
        let mut buf = vec![0u8; 52usize.saturating_add(32)];
        if let Some(m) = buf.get_mut(0..6) {
            m.copy_from_slice(&[0x7f, b'E', b'L', b'F', 1, 1]);
        }
        if let Some(phoff) = buf.get_mut(28..32) {
            phoff.copy_from_slice(&52u32.to_le_bytes());
        }
        if let Some(phentsize) = buf.get_mut(42..44) {
            phentsize.copy_from_slice(&32u16.to_le_bytes());
        }
        if let Some(phnum) = buf.get_mut(44..46) {
            phnum.copy_from_slice(&1u16.to_le_bytes());
        }
        if let Some(pt) = buf.get_mut(52..56) {
            pt.copy_from_slice(&1u32.to_le_bytes());
        }
        if let Some(pa) = buf.get_mut(80..84) {
            pa.copy_from_slice(&align.to_le_bytes());
        }
        buf
    }

    fn len_prefix_u32(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4usize.saturating_add(data.len()));
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
        out
    }

    fn build_apk_sig_block(scheme_id: u32, cert_der: &[u8]) -> Vec<u8> {
        let cert_entry = len_prefix_u32(cert_der);
        let certs_seq = len_prefix_u32(&cert_entry);
        let digests_seq = len_prefix_u32(&[]);
        let mut signed_data_body = Vec::new();
        signed_data_body.extend_from_slice(&digests_seq);
        signed_data_body.extend_from_slice(&certs_seq);
        let signed_data = len_prefix_u32(&signed_data_body);
        let signer = len_prefix_u32(&signed_data);
        let signers = len_prefix_u32(&signer);

        let pair_len = 4u64.saturating_add(signers.len() as u64);
        let mut pairs = Vec::new();
        pairs.extend_from_slice(&pair_len.to_le_bytes());
        pairs.extend_from_slice(&scheme_id.to_le_bytes());
        pairs.extend_from_slice(&signers);

        let size_of_block = (pairs.len() as u64).saturating_add(24);
        let mut block = Vec::new();
        block.extend_from_slice(&size_of_block.to_le_bytes());
        block.extend_from_slice(&pairs);
        block.extend_from_slice(&size_of_block.to_le_bytes());
        block.extend_from_slice(APK_SIG_BLOCK_MAGIC);
        block
    }

    /// Encodes bytes into a valid RFC 1951 stored-block DEFLATE stream (method 8).
    fn deflate_stored_block(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len().saturating_add(5));
        out.push(0x01); // BFINAL=1, BTYPE=00 (stored)
        let len = data.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(data);
        out
    }

    fn build_synthetic_zip(
        entries: &[(&str, u16, &[u8], u32)],
        sig_block: Option<&[u8]>,
        comment: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();

        for &(name, method, payload, uncomp_len) in entries {
            let local_off = out.len() as u32;
            let name_bytes = name.as_bytes();
            let comp_len = payload.len() as u32;

            // Local file header
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // ver
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes()); // time/date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc
            out.extend_from_slice(&comp_len.to_le_bytes());
            out.extend_from_slice(&uncomp_len.to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(payload);

            // Central directory entry
            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes()); // ver made
            cd.extend_from_slice(&20u16.to_le_bytes()); // ver needed
            cd.extend_from_slice(&0u16.to_le_bytes()); // flags
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes()); // time/date
            cd.extend_from_slice(&0u32.to_le_bytes()); // crc
            cd.extend_from_slice(&comp_len.to_le_bytes());
            cd.extend_from_slice(&uncomp_len.to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk
            cd.extend_from_slice(&0u16.to_le_bytes()); // int attr
            cd.extend_from_slice(&0u32.to_le_bytes()); // ext attr
            cd.extend_from_slice(&local_off.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }

        if let Some(sb) = sig_block {
            out.extend_from_slice(sb);
        }

        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);

        // EOCD
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        out.extend_from_slice(comment);
        out
    }

    #[test]
    fn rules_engine_4_level_specificity_and_unknown_not_safe() -> Result<(), Box<dyn std::error::Error>> {
        let mut engine = RuleEngine::new()?;
        let profile = DeviceProfile::song_ultra_ev_default();
        let no_signals = RedlineLockSignals::default();

        // Unknown != Safe -> RiskTier::Caution with exact reason
        let unknown = engine.classify_package("com.example.brandnew.unlisted", &profile, &no_signals)?;
        assert_eq!(unknown.tier, RiskTier::Caution);
        assert!(!unknown.hard_locked);
        assert_eq!(unknown.reason_zh, UNKNOWN_NOT_SAFE_REASON_ZH);

        // External UAD (specificity 0) -> Safe
        let uad = br#"{
            "com.example.uadpkg": {
                "list": "Misc",
                "description": "External UAD entry",
                "removal": "Recommended"
            }
        }"#;
        assert_eq!(engine.load_external_uad_json(uad)?, 1);
        let from_uad = engine.classify_package("com.example.uadpkg", &profile, &no_signals)?;
        assert_eq!(from_uad.tier, RiskTier::Safe);
        assert_eq!(from_uad.specificity, Some(RuleSpecificity::ExternalUad));

        // BRAND/SOC (1) overrides UAD (0)
        engine.add_rule(BuiltinPackageRule {
            package_name: "com.example.uadpkg".to_owned(),
            tier: RiskTier::Caution,
            scope: "BRAND:byd".to_owned(),
            priority: 1,
            display_name_zh: "品牌级规则".to_owned(),
            category: "test".to_owned(),
            plain_description_zh: "brand rule".to_owned(),
            impact_warning_zh: "warn".to_owned(),
            recommended_action: "Keep".to_owned(),
            oss_replacements: Vec::new(),
        })?;
        let from_brand = engine.classify_package("com.example.uadpkg", &profile, &no_signals)?;
        assert_eq!(from_brand.tier, RiskTier::Caution);
        assert_eq!(from_brand.specificity, Some(RuleSpecificity::BrandOrSoc));
        assert!(from_brand.overridden_external_uad);

        // ROM:ver (2) overrides BRAND/SOC (1)
        engine.add_rule(BuiltinPackageRule {
            package_name: "com.example.uadpkg".to_owned(),
            tier: RiskTier::Safe,
            scope: "ROM:dilink100:2606".to_owned(),
            priority: 1,
            display_name_zh: "固件级规则".to_owned(),
            category: "test".to_owned(),
            plain_description_zh: "rom rule".to_owned(),
            impact_warning_zh: "warn".to_owned(),
            recommended_action: "DisableTierA".to_owned(),
            oss_replacements: Vec::new(),
        })?;
        let from_rom = engine.classify_package("com.example.uadpkg", &profile, &no_signals)?;
        assert_eq!(from_rom.tier, RiskTier::Safe);
        assert_eq!(from_rom.specificity, Some(RuleSpecificity::RomVersion));

        // MODEL (3) overrides ROM:ver (2)
        engine.add_rule(BuiltinPackageRule {
            package_name: "com.example.uadpkg".to_owned(),
            tier: RiskTier::SystemCore,
            scope: "MODEL:song_ultra_ev".to_owned(),
            priority: 1,
            display_name_zh: "车型级规则".to_owned(),
            category: "test".to_owned(),
            plain_description_zh: "model rule".to_owned(),
            impact_warning_zh: "warn".to_owned(),
            recommended_action: "Lock".to_owned(),
            oss_replacements: Vec::new(),
        })?;
        let from_model = engine.classify_package("com.example.uadpkg", &profile, &no_signals)?;
        assert_eq!(from_model.tier, RiskTier::SystemCore);
        assert_eq!(from_model.specificity, Some(RuleSpecificity::Model));

        Ok(())
    }

    #[test]
    fn byd_redline_3lock_always_overrides_dangerous_uad() -> Result<(), Box<dyn std::error::Error>> {
        let mut engine = RuleEngine::new()?;
        let profile = DeviceProfile::song_ultra_ev_default();
        let no_signals = RedlineLockSignals::default();

        // Dangerous external UAD marking MTK thermalmanager and a new BYD package as Recommended!
        let dangerous_uad = br#"{
            "com.mediatek.thermalmanager": {
                "list": "Oem",
                "description": "Dangerous UAD recommendation",
                "removal": "Recommended"
            },
            "com.byd.new_adas_controller": {
                "list": "Oem",
                "description": "Unknown BYD package",
                "removal": "Recommended"
            }
        }"#;
        assert_eq!(engine.load_external_uad_json(dangerous_uad)?, 2);

        let mtk = engine.classify_package("com.mediatek.thermalmanager", &profile, &no_signals)?;
        assert_eq!(mtk.tier, RiskTier::BydRedline);
        assert!(mtk.hard_locked);
        assert!(mtk.overridden_external_uad);
        assert!(!mtk.redline_locks.is_empty());

        let byd_prefix =
            engine.classify_package("com.byd.new_adas_controller", &profile, &no_signals)?;
        assert_eq!(byd_prefix.tier, RiskTier::BydRedline);
        assert!(byd_prefix.hard_locked);
        assert!(byd_prefix.overridden_external_uad);

        // 3-Lock: shared_user_id == android.uid.system
        let lock_uid = engine.classify_package(
            "com.qiyi.video",
            &profile,
            &RedlineLockSignals {
                shared_user_id: Some("android.uid.system".to_owned()),
                persistent: false,
                matches_platform_signature: false,
            },
        )?;
        assert_eq!(lock_uid.tier, RiskTier::BydRedline);
        assert!(lock_uid.hard_locked);
        assert!(lock_uid.redline_locks.contains(&RedlineLockReason::SystemSharedUserId));

        // 3-Lock: persistent == true
        let lock_pers = engine.classify_package(
            "com.qiyi.video",
            &profile,
            &RedlineLockSignals {
                shared_user_id: None,
                persistent: true,
                matches_platform_signature: false,
            },
        )?;
        assert_eq!(lock_pers.tier, RiskTier::BydRedline);
        assert!(lock_pers.hard_locked);
        assert!(lock_pers.redline_locks.contains(&RedlineLockReason::PersistentApplication));

        // 3-Lock: matches_platform_signature == true
        let lock_sig = engine.classify_package(
            "com.qiyi.video",
            &profile,
            &RedlineLockSignals {
                shared_user_id: None,
                persistent: false,
                matches_platform_signature: true,
            },
        )?;
        assert_eq!(lock_sig.tier, RiskTier::BydRedline);
        assert!(lock_sig.hard_locked);
        assert!(lock_sig.redline_locks.contains(&RedlineLockReason::PlatformSignatureMatch));

        Ok(())
    }

    #[test]
    fn package_lookup_is_strictly_case_sensitive() -> Result<(), Box<dyn std::error::Error>> {
        let engine = RuleEngine::new()?;
        let profile = DeviceProfile::song_ultra_ev_default();
        let no_signals = RedlineLockSignals::default();

        // Embedded rules contain exact "com.UCMobile" -> Safe
        let exact = engine.classify_package("com.UCMobile", &profile, &no_signals)?;
        assert_eq!(exact.tier, RiskTier::Safe);

        // Wrong case must NOT match "com.UCMobile"; falls back to Unknown != Safe -> Caution
        let wrong_case = engine.classify_package("com.ucmobile", &profile, &no_signals)?;
        assert_eq!(wrong_case.tier, RiskTier::Caution);
        assert_eq!(wrong_case.reason_zh, UNKNOWN_NOT_SAFE_REASON_ZH);

        Ok(())
    }

    #[test]
    fn external_uad_rejects_oversized_and_malformed_schema() -> Result<(), Box<dyn std::error::Error>> {
        let mut engine = RuleEngine::new()?;

        // Reject > 8 MiB
        let oversized = vec![b' '; MAX_EXTERNAL_UAD_BYTES.saturating_add(1)];
        assert!(engine.load_external_uad_json(&oversized).is_err());

        // Reject bad removal enum
        let bad_removal = br#"{"com.foo.bar": {"list": "Misc", "description": "x", "removal": "DeleteAll"}}"#;
        assert!(engine.load_external_uad_json(bad_removal).is_err());

        // Reject shell injection package id
        let bad_pkg = br#"{"com.foo;rm -rf /": {"list": "Misc", "description": "x", "removal": "Recommended"}}"#;
        assert!(engine.load_external_uad_json(bad_pkg).is_err());

        Ok(())
    }

    #[test]
    fn utf16_axml_parsing_works() -> Result<(), Box<dyn std::error::Error>> {
        let strings = vec![
            "manifest".to_owned(),
            "package".to_owned(),
            "io.dilinkopt.utf16test".to_owned(),
        ];
        let sp = encode_string_pool_utf16(&strings);
        let mut body = Vec::new();
        body.extend_from_slice(&sp);
        body.extend_from_slice(&encode_start_element(0, &[(1, 2, 0x03, 2)]));
        body.extend_from_slice(&encode_end_element(0));

        let total = 8u32.saturating_add(body.len() as u32);
        let mut axml = Vec::new();
        axml.extend_from_slice(&0x0003u16.to_le_bytes());
        axml.extend_from_slice(&8u16.to_le_bytes());
        axml.extend_from_slice(&total.to_le_bytes());
        axml.extend_from_slice(&body);

        let parsed = parse_binary_axml(&axml)?;
        assert_eq!(parsed.package.as_deref(), Some("io.dilinkopt.utf16test"));
        Ok(())
    }

    #[test]
    fn end_to_end_synthetic_apk_file_audit() -> Result<(), Box<dyn std::error::Error>> {
        let engine = RuleEngine::new()?;
        let profile = DeviceProfile::song_ultra_ev_default();

        let axml = build_utf8_axml(&AxmlFixture {
            pkg: "com.example.carplugin",
            ver_code: 42,
            ver_name: "2.1.0",
            shared_uid: None,
            min_sdk: 26,
            target_sdk: 27, // < 28 triggers LOW_TARGET_SDK
            persistent: false,
            debuggable: true, // debuggable triggers DEBUGGABLE_APK
            allow_backup: false,
            perms: &[
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.REQUEST_INSTALL_PACKAGES",
            ],
            exported_activity: true, // exported activity + implicit exported service = 2
        });
        let axml_deflated = deflate_stored_block(&axml);

        let dex = build_synthetic_dex(
            b"039",
            &[
                "https://alog.umeng.com/app_logs",
                "https://evil.example.com/api/upload?id=1",
                "android.hardware.bydauto.ac.BYDAutoAcDevice",
                "normal_string",
            ],
        );
        let elf_aligned = build_synthetic_elf64(&[0x4000, 0x4000]);
        let elf_unaligned = build_synthetic_elf64(&[0x1000]);

        let cert_der = b"SYNTHETIC_DIPLAY_OR_CUSTOM_CERT_DER_BYTES";
        let cert_fp = sha256_hex(cert_der);
        let sig_block = build_apk_sig_block(APK_SIGNATURE_SCHEME_V3_ID, cert_der);

        let apk_bytes = build_synthetic_zip(
            &[
                ("AndroidManifest.xml", 8, &axml_deflated, axml.len() as u32),
                ("classes.dex", 0, &dex, dex.len() as u32),
                ("lib/arm64-v8a/libflutter.so", 0, &elf_aligned, elf_aligned.len() as u32),
                ("lib/arm64-v8a/libpanglearm.so", 0, &elf_unaligned, elf_unaligned.len() as u32),
                ("res/drawable/ignored.png", 0, b"PNGDATA", 7),
            ],
            Some(&sig_block),
            b"APK comment with tail bytes",
        );

        let dir = tempfile::tempdir()?;
        let apk_path = dir.path().join("sample.apk");
        let mut f = File::create(&apk_path)?;
        f.write_all(&apk_bytes)?;
        f.sync_all()?;

        let custom_public = vec![KnownPublicKeyEntry {
            label: "DiPlay-CN".to_owned(),
            cert_sha256: cert_fp.clone(),
            warning_zh: "公开签名密钥告警".to_owned(),
        }];
        let report = audit_apk_file(
            &apk_path,
            &engine,
            &profile,
            &ApkAuditOptions {
                platform_cert_sha256: None,
                extra_public_keys: &custom_public,
            },
        )?;

        assert_eq!(report.manifest.package.as_deref(), Some("com.example.carplugin"));
        assert_eq!(report.manifest.version_code, Some(42));
        assert_eq!(report.manifest.version_name.as_deref(), Some("2.1.0"));
        assert_eq!(report.manifest.min_sdk_version, Some(26));
        assert_eq!(report.manifest.target_sdk_version, Some(27));
        assert!(report.manifest.debuggable);
        assert_eq!(report.manifest.allow_backup, Some(false));
        assert_eq!(report.manifest.exported_components, 2);
        assert_eq!(report.manifest.permissions.len(), 2);

        assert_eq!(report.dex.dex_files_scanned, 1);
        assert_eq!(report.dex.dex_version.as_deref(), Some("039"));
        assert!(report.dex.matched_trackers.iter().any(|s| s.contains("umeng")));
        assert!(report.dex.matched_endpoints.iter().any(|s| s.contains("/api/upload")));
        assert!(
            report
                .dex
                .matched_byd_sdk_refs
                .iter()
                .any(|s| s.contains("android.hardware.bydauto."))
        );

        assert!(report.native_libs.has_64bit);
        assert!(!report.native_libs.is_32bit_only);
        assert!(!report.native_libs.all_arm64_16kb_aligned);
        assert_eq!(report.native_libs.unaligned_arm64_libs, vec!["libpanglearm.so".to_owned()]);
        assert!(report.native_libs.detected_sdks.iter().any(|s| s.name == "Flutter"));
        assert!(
            report
                .native_libs
                .detected_sdks
                .iter()
                .any(|s| s.name == "ByteDance Pangle Ad")
        );

        assert!(report.supply_chain.sig_block.present);
        assert_eq!(
            report.supply_chain.sig_block.primary_cert_sha256.as_deref(),
            Some(cert_fp.as_str())
        );
        assert!(report.supply_chain.is_testkey_or_debuggable);
        assert_eq!(
            report.supply_chain.matched_publicly_disclosed_key.as_deref(),
            Some("DiPlay-CN")
        );
        assert!(report.score_breakdown.total_score >= 40);

        // Now verify 3-Lock triggers when platform_cert_sha256 matches!
        let plat_report = audit_apk_bytes(
            &apk_bytes,
            &engine,
            &profile,
            &ApkAuditOptions {
                platform_cert_sha256: Some(&cert_fp),
                extra_public_keys: &[],
            },
        )?;
        assert_eq!(plat_report.classification.tier, RiskTier::BydRedline);
        assert!(plat_report.classification.hard_locked);

        Ok(())
    }

    #[test]
    fn elf_32bit_only_detection_and_zip_bomb_rejection() -> Result<(), Box<dyn std::error::Error>> {
        let engine = RuleEngine::new()?;
        let profile = DeviceProfile::song_ultra_ev_default();

        let elf32 = build_synthetic_elf32(0x1000);
        let info = inspect_elf_bytes("lib/armeabi-v7a/libavcodec-58.so", &elf32, Some(SdkSoCatalog::builtin()?))?;
        assert_eq!(info.elf_class, Some(ElfClass::Elf32));
        assert!(!info.is_16kb_aligned);
        assert_eq!(
            info.matched_sdk.as_ref().map(|s| s.name.as_str()),
            Some("FFmpeg libavcodec")
        );
        let summary = summarize_native_libraries(vec![info]);
        assert!(summary.is_32bit_only);

        // Zip-bomb declared uncompressed size > 4 MiB for AndroidManifest.xml must be rejected.
        let bomb_zip = build_synthetic_zip(
            &[("AndroidManifest.xml", 0, b"tiny", 5 * 1024 * 1024)],
            None,
            &[],
        );
        let idx = scan_apk_zip_index(&SliceReader::new(&bomb_zip))?;
        let Some(manifest_entry) = idx.manifest_entry else {
            return Err("missing manifest entry".into());
        };
        assert!(
            extract_entry_bounded(
                &SliceReader::new(&bomb_zip),
                &manifest_entry,
                MAX_MANIFEST_UNCOMPRESSED_BYTES
            )
            .is_err()
        );

        // Club recipe anti-poisoning firewall strips BYD-Redline even with valid SHA-256!
        let mut recipe = ClubRecipe {
            schema_version: 1,
            target_model: "song_ultra_ev".to_owned(),
            target_soc: "mt8673".to_owned(),
            target_rom: "dilink100:2606".to_owned(),
            actions: vec![
                ClubRecipeAction {
                    package_name: "com.qiyi.video".to_owned(),
                    action: ClubActionKind::DisableTierA,
                },
                ClubRecipeAction {
                    package_name: "com.byd.car.server".to_owned(),
                    action: ClubActionKind::DisableTierA,
                },
                ClubRecipeAction {
                    package_name: "com.mediatek.thermalmanager".to_owned(),
                    action: ClubActionKind::DisableTierA,
                },
            ],
            canonical_sha256: String::new(),
        };
        recipe.canonical_sha256 = compute_club_recipe_sha256(&recipe)?;
        let sanitized = sanitize_club_recipe(&recipe, &engine, &profile, &HashMap::new())?;
        assert_eq!(sanitized.accepted_actions.len(), 1);
        assert_eq!(sanitized.stripped_redline_packages.len(), 2);

        Ok(())
    }

    // --- Anti-Bomb Proptest Fuzzing (256+ cases per parser, ZERO panics) ---

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(300))]

        #[test]
        fn fuzz_axml_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
            let _ = parse_binary_axml(&bytes);
        }

        #[test]
        fn fuzz_dex_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
            let _ = scan_dex_bytes(&bytes);
        }

        #[test]
        fn fuzz_elf_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
            let catalog = SdkSoCatalog::builtin().ok();
            let _ = inspect_elf_bytes("lib/arm64-v8a/libfuzz.so", &bytes, catalog);
        }

        #[test]
        fn fuzz_sigblock_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
            let _ = parse_apk_sig_block_bytes(&bytes);
        }

        #[test]
        fn fuzz_inflate_and_tail_eocd_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
            let _ = crate::inflate::inflate_raw_bounded(&bytes, 65_536);
            let reader = SliceReader::new(&bytes);
            let _ = scan_apk_zip_index(&reader);
        }

        #[test]
        fn fuzz_full_apk_pipeline_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
            if let Ok(engine) = RuleEngine::new() {
                let profile = DeviceProfile::song_ultra_ev_default();
                let _ = audit_apk_bytes(&bytes, &engine, &profile, &ApkAuditOptions::default());
            }
        }
    }

    #[test]
    fn inflate_fixed_and_dynamic_huffman_and_zip_bomb_cap() -> Result<(), Box<dyn std::error::Error>> {
        // Real RFC 1951 fixed-Huffman (BTYPE=1) stream for "hello hello hello hello!"
        let fixed_stream: &[u8] = &[
            0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40, 0x27, 0x15, 0x01,
        ];
        let out = crate::inflate::inflate_raw_bounded(fixed_stream, 1024)?;
        assert_eq!(out, b"hello hello hello hello!");

        // Tight cap rejects expansion beyond limit
        assert!(crate::inflate::inflate_raw_bounded(fixed_stream, 10).is_err());

        // Prefix mode stops cleanly at cap without error
        let prefix = crate::inflate::inflate_prefix_bounded(fixed_stream, 10)?;
        assert_eq!(prefix, b"hello hell");

        // Real RFC 1951 dynamic-Huffman (BTYPE=2) stream
        let dynamic_stream: &[u8] = &[
            0xed, 0x4e, 0xc9, 0x4e, 0xc3, 0x30, 0x14, 0xbc, 0xf3, 0x15, 0x41, 0x2c, 0x6a, 0x39,
            0x58, 0xec, 0x85, 0x1b, 0x2f, 0x8d, 0x95, 0x58, 0xd8, 0x89, 0x69, 0x63, 0xa9, 0xe5,
            0xc0, 0x93, 0xeb, 0xb8, 0x10, 0x29, 0x0b, 0x72, 0xd3, 0x02, 0x7f, 0x8f, 0x2d, 0xfa,
            0x11, 0x1c, 0x7a, 0x78, 0xa3, 0x37, 0x9a, 0x45, 0x03, 0x5d, 0xe5, 0xfa, 0xba, 0x12,
            0xba, 0xab, 0xd7, 0x76, 0x33, 0x90, 0xef, 0xb6, 0x89, 0x4c, 0xdf, 0x92, 0xd5, 0x4f,
            0x45, 0x8c, 0x76, 0x64, 0x63, 0xdd, 0xce, 0xba, 0x48, 0xff, 0xd9, 0xc8, 0x87, 0x76,
            0xd5, 0x97, 0x76, 0x36, 0xe8, 0x7a, 0x3b, 0xf4, 0x44, 0x1b, 0x12, 0x2f, 0x13, 0xf0,
            0x2f, 0x98, 0xc4, 0xee, 0x6a, 0x63, 0xa3, 0xa6, 0x5e, 0xad, 0x9b, 0xed, 0x30, 0x58,
            0x9f, 0xee, 0x03, 0xfb, 0xd4, 0xdd, 0x7b, 0x63, 0xb5, 0x6b, 0x03, 0xbf, 0xbc, 0xba,
            0xbe, 0xb9, 0xbd, 0xbb, 0x9f, 0x3c, 0x3c, 0x1e, 0x3f, 0x9d, 0x9c, 0x9e, 0xbd, 0x9d,
            0x5f, 0x8c, 0xc6, 0x47, 0x70, 0x58, 0x71, 0x58, 0xf1, 0x6f, 0x57, 0xa8, 0x9c, 0xbd,
            0x28, 0x8a, 0x25, 0x30, 0x8e, 0xc0, 0x65, 0x06, 0x18, 0xd3, 0x12, 0x30, 0x05, 0x21,
            0x00, 0x13, 0xca, 0xfd, 0x4f, 0xe5, 0x9c, 0xf1, 0x22, 0xc7, 0xd7, 0x20, 0x84, 0x2b,
            0xb3, 0x80, 0xac, 0xf0, 0xf0, 0x0c, 0x52, 0x02, 0x72, 0x10, 0x71, 0x02, 0x28, 0x14,
            0xe6, 0x0a, 0x17, 0x0c, 0x0b, 0xc1, 0xa6, 0x33, 0x9f, 0x90, 0x0c, 0x67, 0x59, 0x81,
            0x73, 0x96, 0xfa, 0xb2, 0x12, 0x14, 0xaa, 0x7d, 0x95, 0xcc, 0x18, 0x4e, 0xfd, 0x79,
            0xea, 0xcd, 0x34, 0x85, 0x5f,
        ];
        let expected_dyn = format!(
            "{}UNIQUE_TAIL_ALPHA_BETA_GAMMA_DELTA_EPSILON_ZETA_ETA_THETA_IOTA_KAPPA_LAMBDA_MU_NU_XI_OMICRON_PI_RHO_SIGMA_TAU_UPSILON_PHI_CHI_PSI_OMEGA",
            "AndroidManifest.xml com.byd.car.server android.hardware.bydauto.ac.BYDAutoAcDevice libflutter.so libpanglearm.so 0123456789!@#$%^&*()\n"
                .repeat(6)
        );
        let dyn_out = crate::inflate::inflate_raw_bounded(dynamic_stream, 4096)?;
        assert_eq!(dyn_out, expected_dyn.as_bytes());
        Ok(())
    }

    #[test]
    fn sigblock_v2_and_external_uad_array_schema() -> Result<(), Box<dyn std::error::Error>> {
        let cert = b"V2_SIGNER_DER_CERT";
        let block = build_apk_sig_block(APK_SIGNATURE_SCHEME_V2_ID, cert);
        let info = parse_apk_sig_block_bytes(&block)?;
        assert!(info.present);
        assert_eq!(info.schemes_found, vec![ApkSigningScheme::V2]);
        assert_eq!(info.primary_cert_sha256.as_deref(), Some(sha256_hex(cert).as_str()));

        let mut engine = RuleEngine::new()?;
        let uad_array = br#"[
            { "id": "com.example.arrpkg", "list": "Misc", "description": "Array UAD", "removal": "Recommended" }
        ]"#;
        assert_eq!(engine.load_external_uad_json(uad_array)?, 1);
        let cls = engine.classify_package(
            "com.example.arrpkg",
            &DeviceProfile::song_ultra_ev_default(),
            &RedlineLockSignals::default(),
        )?;
        assert_eq!(cls.tier, RiskTier::Safe);
        assert_eq!(cls.specificity, Some(RuleSpecificity::ExternalUad));
        Ok(())
    }
}
