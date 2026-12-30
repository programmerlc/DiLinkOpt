//! Clean-room streaming DEX `string_ids` scanner and deterministic risk scorer.
//!
//! Validates the 112-byte DEX header (`dex\n035\0`..=`041\0`), iterates `string_ids`
//! within a bounded cap, and detects tracker/ad domains, suspicious upload/command
//! endpoints, and BYD private SDK references (`android.hardware.bydauto.`).

use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex_lite::Regex;
use serde::{Deserialize, Serialize};

use crate::AuditError;

const DEX_HEADER_LEN: usize = 112;
const DEX_ENDIAN_CONSTANT: u32 = 0x1234_5678;
/// Maximum number of DEX `string_ids` inspected per DEX file.
pub const MAX_DEX_STRINGS_SCANNED: usize = 200_000;
const MAX_SINGLE_DEX_STRING_BYTES: usize = 4096;

const TRACKER_AD_INDICATORS: &[&str] = &[
    "umeng.com",
    "alog.umeng.com",
    "doubleclick.net",
    "googleadservices.com",
    "pangolin-sdk",
    "pangle.io",
    "snssdk.com",
    "byteoversea.com",
    "gdt.qq.com",
    "e.qq.com",
    "bugly.qq.com",
    "jpush.cn",
    "getui.com",
    "mobads.baidu.com",
    "appsflyer.com",
    "adjust.com",
    "flurry.com",
    "com.bytedance.sdk.openadsdk",
    "com.qq.e.ads",
    "com.umeng.analytics",
    "cn.jpush.android",
];

const UPLOAD_COMMAND_INDICATORS: &[&str] = &[
    "/api/upload",
    "/telemetry/report",
    "/device/collect",
    "/cmd/exec",
    "Runtime.getRuntime",
    "dalvik.system.DexClassLoader",
    "android.app.admin.DevicePolicyManager",
];

const BYD_PRIVATE_SDK_INDICATORS: &[&str] = &[
    "android.hardware.bydauto.",
    "Landroid/hardware/bydauto/",
    "com.byd.auto.",
    "Lcom/byd/auto/",
];

/// Result of scanning one or more DEX payloads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexScanReport {
    pub dex_files_scanned: usize,
    pub dex_version: Option<String>,
    pub strings_inspected: usize,
    pub truncated_by_cap: bool,
    pub matched_trackers: Vec<String>,
    pub matched_endpoints: Vec<String>,
    pub matched_byd_sdk_refs: Vec<String>,
}

/// Deterministic, explainable breakdown of static APK audit risk scoring (0..=100).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditScoreBreakdown {
    pub total_score: u8,
    pub tracker_ad_score: u8,
    pub endpoint_command_score: u8,
    pub byd_private_sdk_score: u8,
    pub manifest_permission_score: u8,
    pub signature_supply_chain_score: u8,
    pub reasons: Vec<String>,
}

fn http_endpoint_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^https?://[A-Za-z0-9._-]+(?::\d+)?/(?:upload|report|collect|cmd|exec|beacon|track)[A-Za-z0-9._/?=&-]*$")
            .ok()
    })
    .as_ref()
}

/// Validates a DEX magic header (`dex\n035\0`..=`dex\n041\0`) and returns its 3-digit version.
fn parse_dex_magic(header: &[u8]) -> Option<String> {
    let magic = header.get(0..8)?;
    if magic.get(0..4) != Some(b"dex\n") || magic.get(7) != Some(&0u8) {
        return None;
    }
    let ver_bytes = magic.get(4..7)?;
    let ver_str = std::str::from_utf8(ver_bytes).ok()?;
    let ver_num: u16 = ver_str.parse().ok()?;
    if (35..=41).contains(&ver_num) {
        Some(ver_str.to_owned())
    } else {
        None
    }
}

/// Scans a single DEX file's `string_ids` table and merges matches into a `DexScanReport`.
pub fn scan_dex_bytes(dex: &[u8]) -> Result<DexScanReport, AuditError> {
    if dex.len() < DEX_HEADER_LEN {
        return Err(AuditError::Malformed(
            "DEX input shorter than 112-byte header".to_owned(),
        ));
    }
    let Some(version) = parse_dex_magic(dex) else {
        return Err(AuditError::Malformed(
            "invalid DEX magic or unsupported version (expected 035..041)".to_owned(),
        ));
    };

    let header_size = read_u32_le(dex, 36).unwrap_or(0) as usize;
    let endian_tag = read_u32_le(dex, 40).unwrap_or(0);
    if header_size < DEX_HEADER_LEN || endian_tag != DEX_ENDIAN_CONSTANT {
        return Err(AuditError::Malformed(
            "invalid DEX header_size or endian_tag".to_owned(),
        ));
    }

    let string_ids_size = read_u32_le(dex, 56).unwrap_or(0) as usize;
    let string_ids_off = read_u32_le(dex, 60).unwrap_or(0) as usize;

    let mut trackers = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    let mut byd_refs = BTreeSet::new();

    let scan_count = string_ids_size.min(MAX_DEX_STRINGS_SCANNED);
    let truncated_by_cap = string_ids_size > MAX_DEX_STRINGS_SCANNED;
    let mut strings_inspected = 0usize;

    for idx in 0..scan_count {
        let Some(id_off) = idx
            .checked_mul(4)
            .and_then(|step| string_ids_off.checked_add(step))
        else {
            break;
        };
        let Some(data_off_u32) = read_u32_le(dex, id_off) else {
            break;
        };
        let data_off = data_off_u32 as usize;
        let Some(text) = read_dex_mutf8_string(dex, data_off) else {
            continue;
        };
        strings_inspected = strings_inspected.saturating_add(1);
        classify_dex_string(text, &mut trackers, &mut endpoints, &mut byd_refs);
    }

    Ok(DexScanReport {
        dex_files_scanned: 1,
        dex_version: Some(version),
        strings_inspected,
        truncated_by_cap,
        matched_trackers: trackers.into_iter().collect(),
        matched_endpoints: endpoints.into_iter().collect(),
        matched_byd_sdk_refs: byd_refs.into_iter().collect(),
    })
}

/// Merges a secondary `DexScanReport` into an aggregate report cleanly.
pub fn merge_dex_reports(target: &mut DexScanReport, other: DexScanReport) {
    target.dex_files_scanned = target
        .dex_files_scanned
        .saturating_add(other.dex_files_scanned);
    if target.dex_version.is_none() {
        target.dex_version = other.dex_version;
    }
    target.strings_inspected = target
        .strings_inspected
        .saturating_add(other.strings_inspected);
    target.truncated_by_cap |= other.truncated_by_cap;

    let mut trackers: BTreeSet<String> = target.matched_trackers.drain(..).collect();
    trackers.extend(other.matched_trackers);
    target.matched_trackers = trackers.into_iter().collect();

    let mut endpoints: BTreeSet<String> = target.matched_endpoints.drain(..).collect();
    endpoints.extend(other.matched_endpoints);
    target.matched_endpoints = endpoints.into_iter().collect();

    let mut byd_refs: BTreeSet<String> = target.matched_byd_sdk_refs.drain(..).collect();
    byd_refs.extend(other.matched_byd_sdk_refs);
    target.matched_byd_sdk_refs = byd_refs.into_iter().collect();
}

fn read_dex_mutf8_string(dex: &[u8], offset: usize) -> Option<&str> {
    // Skip ULEB128 utf16_size (up to 5 bytes).
    let mut pos = offset;
    let mut shift = 0u32;
    loop {
        let byte = *dex.get(pos)?;
        pos = pos.checked_add(1)?;
        if (byte & 0x80) == 0 {
            break;
        }
        shift = shift.saturating_add(7);
        if shift >= 35 {
            return None;
        }
    }

    let max_end = pos
        .checked_add(MAX_SINGLE_DEX_STRING_BYTES)
        .map_or(dex.len(), |v| v.min(dex.len()));
    let slice = dex.get(pos..max_end)?;
    let nul_pos = slice.iter().position(|&b| b == 0)?;
    let str_bytes = slice.get(0..nul_pos)?;
    std::str::from_utf8(str_bytes).ok()
}

fn classify_dex_string(
    text: &str,
    trackers: &mut BTreeSet<String>,
    endpoints: &mut BTreeSet<String>,
    byd_refs: &mut BTreeSet<String>,
) {
    if text.len() < 6 {
        return;
    }

    for &indicator in BYD_PRIVATE_SDK_INDICATORS {
        if text.contains(indicator) && byd_refs.len() < 64 {
            byd_refs.insert(truncate_evidence(text, 160));
            break;
        }
    }

    for &indicator in TRACKER_AD_INDICATORS {
        if text.contains(indicator) && trackers.len() < 64 {
            trackers.insert(indicator.to_owned());
            break;
        }
    }

    let mut matched_ep = false;
    for &indicator in UPLOAD_COMMAND_INDICATORS {
        if text.contains(indicator) && endpoints.len() < 64 {
            endpoints.insert(truncate_evidence(text, 160));
            matched_ep = true;
            break;
        }
    }
    if !matched_ep
        && (text.starts_with("http://") || text.starts_with("https://"))
        && let Some(re) = http_endpoint_regex()
        && re.is_match(text)
        && endpoints.len() < 64
    {
        endpoints.insert(truncate_evidence(text, 160));
    }
}

fn truncate_evidence(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_owned()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}
