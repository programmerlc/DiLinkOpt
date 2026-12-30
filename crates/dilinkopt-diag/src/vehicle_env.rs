//! 100% ZERO-HARDCODING Vehicle Environment Report (Domains A-G), PII guard,
//! formula-injection-safe Audit CSV exporter, and Black-Box bundle assembler.
//!
//! Strict zero-hardcoding invariant: this module contains ZERO hardcoded vehicle
//! model names, ZERO hardcoded SoC TOPS figures, and ZERO hardcoded LiDAR/radar
//! brochure numbers. Every metric either comes from a live runtime probe
//! (`source = "runtime_probe"`) or is honestly reported as
//! `status = "unexposed_isolated_ecu"` / `"restricted"`.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use regex_lite::Regex;
use serde::{Deserialize, Serialize};

use crate::{DiagError, ProbeAvailability, payload_sha256_hex};

/// Hard deny-list regex blocking PII system property keys.
pub const PII_PROPERTY_KEY_DENY_REGEX: &str =
    r"(?i)(serialno|vin|imei|iccid|imsi|mac|btaddr|meid|udid|android_id)";

fn pii_key_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(PII_PROPERTY_KEY_DENY_REGEX).ok())
        .as_ref()
}

/// Returns `true` if a system property key matches the mandatory PII hard deny-list.
#[must_use]
pub fn is_pii_property_key(key: &str) -> bool {
    if let Some(re) = pii_key_regex() {
        return re.is_match(key);
    }
    let lower = key.to_ascii_lowercase();
    [
        "serialno",
        "vin",
        "imei",
        "iccid",
        "imsi",
        "mac",
        "btaddr",
        "meid",
        "udid",
        "android_id",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

/// Counts of redacted PII patterns across the 7 redaction classes.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RedactionCounts {
    pub pii_property_keys_dropped: usize,
    pub vin_redacted: usize,
    pub phone_redacted: usize,
    pub mac_redacted: usize,
    pub ssid_redacted: usize,
    pub public_ip_redacted: usize,
    pub gps_redacted: usize,
    pub token_redacted: usize,
}

impl RedactionCounts {
    /// Accumulates another `RedactionCounts` into `self` with saturating arithmetic.
    pub fn merge(&mut self, other: &Self) {
        self.pii_property_keys_dropped = self
            .pii_property_keys_dropped
            .saturating_add(other.pii_property_keys_dropped);
        self.vin_redacted = self.vin_redacted.saturating_add(other.vin_redacted);
        self.phone_redacted = self.phone_redacted.saturating_add(other.phone_redacted);
        self.mac_redacted = self.mac_redacted.saturating_add(other.mac_redacted);
        self.ssid_redacted = self.ssid_redacted.saturating_add(other.ssid_redacted);
        self.public_ip_redacted = self
            .public_ip_redacted
            .saturating_add(other.public_ip_redacted);
        self.gps_redacted = self.gps_redacted.saturating_add(other.gps_redacted);
        self.token_redacted = self.token_redacted.saturating_add(other.token_redacted);
    }

    /// Total number of redactions applied.
    #[must_use]
    pub const fn total(&self) -> usize {
        self.pii_property_keys_dropped
            .saturating_add(self.vin_redacted)
            .saturating_add(self.phone_redacted)
            .saturating_add(self.mac_redacted)
            .saturating_add(self.ssid_redacted)
            .saturating_add(self.public_ip_redacted)
            .saturating_add(self.gps_redacted)
            .saturating_add(self.token_redacted)
    }
}

/// Applies 7-class PII redaction (VIN, phone, MAC, SSID, public IPv4, GPS, tokens) to text.
#[must_use]
pub fn redact_pii_text(input: &str) -> (String, RedactionCounts) {
    static VIN_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static PHONE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static MAC_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static SSID_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static IPV4_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static GPS_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static TOKEN_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let mut counts = RedactionCounts::default();
    let mut text = input.to_owned();

    if let Some(re) = MAC_RE
        .get_or_init(|| Regex::new(r"(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b").ok())
        .as_ref()
    {
        let n = re.find_iter(&text).count();
        if n > 0 {
            counts.mac_redacted = counts.mac_redacted.saturating_add(n);
            text = re.replace_all(&text, "[REDACTED_MAC]").into_owned();
        }
    }

    if let Some(re) = VIN_RE
        .get_or_init(|| Regex::new(r"\b[A-HJ-NPR-Z0-9]{17}\b").ok())
        .as_ref()
    {
        // Only redact 17-char tokens containing both letters and digits (avoids pure hex or words).
        let mut out = String::with_capacity(text.len());
        let mut last = 0usize;
        for m in re.find_iter(&text) {
            let s = m.as_str();
            let has_alpha = s.bytes().any(|b| b.is_ascii_alphabetic());
            let has_digit = s.bytes().any(|b| b.is_ascii_digit());
            if has_alpha && has_digit {
                if let Some(prefix) = text.get(last..m.start()) {
                    out.push_str(prefix);
                }
                out.push_str("[REDACTED_VIN]");
                last = m.end();
                counts.vin_redacted = counts.vin_redacted.saturating_add(1);
            }
        }
        if counts.vin_redacted > 0 {
            if let Some(tail) = text.get(last..) {
                out.push_str(tail);
            }
            text = out;
        }
    }

    if let Some(re) = PHONE_RE
        .get_or_init(|| Regex::new(r"\b1[3-9]\d{9}\b").ok())
        .as_ref()
    {
        let n = re.find_iter(&text).count();
        if n > 0 {
            counts.phone_redacted = counts.phone_redacted.saturating_add(n);
            text = re.replace_all(&text, "[REDACTED_PHONE]").into_owned();
        }
    }

    if let Some(re) = SSID_RE
        .get_or_init(|| Regex::new(r#"(?i)(ssid\s*[:=]\s*)"?[^"\r\n,;]+"?"#).ok())
        .as_ref()
    {
        let n = re.find_iter(&text).count();
        if n > 0 {
            counts.ssid_redacted = counts.ssid_redacted.saturating_add(n);
            text = re.replace_all(&text, "${1}[REDACTED_SSID]").into_owned();
        }
    }

    if let Some(re) = IPV4_RE
        .get_or_init(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").ok())
        .as_ref()
    {
        let mut out = String::with_capacity(text.len());
        let mut last = 0usize;
        for m in re.find_iter(&text) {
            if let Ok(ip) = m.as_str().parse::<std::net::Ipv4Addr>()
                && !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_unspecified()
            {
                if let Some(prefix) = text.get(last..m.start()) {
                    out.push_str(prefix);
                }
                out.push_str("[REDACTED_PUBLIC_IP]");
                last = m.end();
                counts.public_ip_redacted = counts.public_ip_redacted.saturating_add(1);
            }
        }
        if counts.public_ip_redacted > 0 {
            if let Some(tail) = text.get(last..) {
                out.push_str(tail);
            }
            text = out;
        }
    }

    if let Some(re) = GPS_RE
        .get_or_init(|| Regex::new(r"(?i)(lat|lon|lng|latitude|longitude)\s*[:=]\s*-?\d+\.\d{3,}").ok())
        .as_ref()
    {
        let n = re.find_iter(&text).count();
        if n > 0 {
            counts.gps_redacted = counts.gps_redacted.saturating_add(n);
            text = re.replace_all(&text, "${1}=[REDACTED_GPS]").into_owned();
        }
    }

    if let Some(re) = TOKEN_RE
        .get_or_init(|| Regex::new(r"(?i)(token|bearer|authorization|secret|apikey)\s*[:=]\s*[^\s,;]+").ok())
        .as_ref()
    {
        let n = re.find_iter(&text).count();
        if n > 0 {
            counts.token_redacted = counts.token_redacted.saturating_add(n);
            text = re.replace_all(&text, "${1}=[REDACTED_TOKEN]").into_owned();
        }
    }

    (text, counts)
}

/// Filters a property map through the PII hard deny-list and redacts PII values.
#[must_use]
pub fn filter_non_pii_properties(
    raw_props: &BTreeMap<String, String>,
) -> (BTreeMap<String, String>, RedactionCounts) {
    let mut safe = BTreeMap::new();
    let mut counts = RedactionCounts::default();

    for (k, v) in raw_props {
        if is_pii_property_key(k) {
            counts.pii_property_keys_dropped = counts.pii_property_keys_dropped.saturating_add(1);
            continue;
        }
        let (clean_val, val_counts) = redact_pii_text(v);
        counts.merge(&val_counts);
        safe.insert(k.clone(), clean_val);
    }

    (safe, counts)
}

/// Explicit provenance tag enforcing the zero-hardcoding mandate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldProvenance {
    RuntimeProbe,
    UnexposedIsolatedEcu,
    RestrictedByOs,
}

/// Honest status tag serialized alongside every vehicle environment metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldStatus {
    Available,
    Degraded,
    Restricted,
    UnexposedIsolatedEcu,
}

/// Self-describing probed field guaranteeing zero hardcoded brochure values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbedField<T> {
    pub value: Option<T>,
    pub source: FieldProvenance,
    pub status: FieldStatus,
    pub reason: Option<String>,
}

impl<T> ProbedField<T> {
    /// Marks a value as directly measured from a live runtime probe.
    #[must_use]
    pub const fn runtime_probe(value: T) -> Self {
        Self {
            value: Some(value),
            source: FieldProvenance::RuntimeProbe,
            status: FieldStatus::Available,
            reason: None,
        }
    }

    /// Marks an external ASIL ECU metric as honestly unexposed to Android.
    #[must_use]
    pub fn unexposed_isolated_ecu(reason: impl Into<String>) -> Self {
        Self {
            value: None,
            source: FieldProvenance::UnexposedIsolatedEcu,
            status: FieldStatus::UnexposedIsolatedEcu,
            reason: Some(reason.into()),
        }
    }

    /// Marks an Android metric as blocked by SELinux or missing privilege.
    #[must_use]
    pub fn restricted(reason: impl Into<String>) -> Self {
        Self {
            value: None,
            source: FieldProvenance::RestrictedByOs,
            status: FieldStatus::Restricted,
            reason: Some(reason.into()),
        }
    }

    /// Wraps an optional runtime probe value, falling back to `restricted` when absent.
    #[must_use]
    pub fn from_runtime_option(opt: Option<T>, missing_reason: impl Into<String>) -> Self {
        match opt {
            Some(v) => Self::runtime_probe(v),
            None => Self::restricted(missing_reason),
        }
    }

    /// Wraps an optional runtime probe value for external isolated ECU metrics.
    #[must_use]
    pub fn from_ecu_option(opt: Option<T>, unexposed_reason: impl Into<String>) -> Self {
        match opt {
            Some(v) => Self::runtime_probe(v),
            None => Self::unexposed_isolated_ecu(unexposed_reason),
        }
    }
}

/// Domain A: SoC / CPU / GPU / Vulkan runtime telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainASocCpuGpu {
    pub soc_model: ProbedField<String>,
    pub board_platform: ProbedField<String>,
    pub cpu_cluster_summary: ProbedField<String>,
    pub page_size_bytes: ProbedField<u64>,
    pub gpu_renderer: ProbedField<String>,
    pub gles_version: ProbedField<String>,
    pub vulkan_version: ProbedField<String>,
    pub cpu_load_pct: ProbedField<f32>,
}

/// External storage volume metadata (TF card / USB OTG).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalVolumeInfo {
    pub label: String,
    pub mount_path: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
}

/// Domain B: Memory / ZRAM / Storage & External Volumes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainBMemoryStorage {
    pub ram_total_kib: ProbedField<u64>,
    pub ram_available_kib: ProbedField<u64>,
    pub zram_physical_kib: ProbedField<u64>,
    pub zram_orig_kib: ProbedField<u64>,
    pub zram_compression_ratio: ProbedField<f32>,
    pub data_total_bytes: ProbedField<u64>,
    pub data_free_bytes: ProbedField<u64>,
    pub external_volumes: Vec<ExternalVolumeInfo>,
}

/// Domain C: Thermal management, uptime, and deep sleep telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainCThermalUptime {
    pub adpf_thermal_status: ProbedField<u8>,
    pub thermal_headroom_10s: ProbedField<f32>,
    pub soc_temp_c: ProbedField<f32>,
    pub deep_sleep_ratio_pct: ProbedField<f32>,
    pub boot_count: ProbedField<u32>,
}

/// Domain D: Display, DRM, hardware codecs, and Bluetooth A2DP.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainDDisplayMediaBt {
    pub resolution_px: ProbedField<String>,
    pub density_dpi: ProbedField<u32>,
    pub refresh_rate_hz: ProbedField<f32>,
    pub widevine_security_level: ProbedField<String>,
    pub hw_video_decoders: ProbedField<Vec<String>>,
    pub bluetooth_a2dp_codec: ProbedField<String>,
}

/// Domain E: Non-PII system properties and Android security baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainEDilinkBaseline {
    pub non_pii_properties: BTreeMap<String, ProbedField<String>>,
    pub selinux_context: ProbedField<String>,
    pub active_uid: ProbedField<u32>,
    pub policy_2606_adb_reset: ProbedField<bool>,
}

/// Domain F: Runtime capability probe matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainFRuntimeCapabilities {
    pub capabilities: BTreeMap<String, ProbeAvailability>,
}

/// Dynamically probed ADAS/AVM-related Android package record (read-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdasPackageProbe {
    pub package: String,
    pub installed: bool,
    pub version_name: Option<String>,
    pub version_code: Option<i64>,
    pub redline_locked: bool,
}

/// Domain G: ADAS / LiDAR / Intelligent Driving runtime probes.
///
/// External ASIL ECU metrics (LiDAR channels/point-cloud, external compute TOPS,
/// millimeter-wave/ultrasonic radar) default strictly to `unexposed_isolated_ecu`
/// unless explicitly returned by a real runtime probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainGAdasLidar {
    pub non_pii_adas_properties: BTreeMap<String, ProbedField<String>>,
    pub related_packages: Vec<AdasPackageProbe>,
    pub android_visible_camera_count: ProbedField<u32>,
    pub vehicle_sensor_types: ProbedField<Vec<String>>,
    pub external_lidar_telemetry: ProbedField<String>,
    pub external_adas_compute_tops: ProbedField<String>,
    pub external_radar_readings: ProbedField<String>,
}

/// Raw runtime probe inputs collected from the host Android / UID 2000 layer.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VehicleEnvProbeInput {
    pub generated_utc_ms: i64,
    // Domain A
    pub soc_model: Option<String>,
    pub board_platform: Option<String>,
    pub cpu_cluster_summary: Option<String>,
    pub page_size_bytes: Option<u64>,
    pub gpu_renderer: Option<String>,
    pub gles_version: Option<String>,
    pub vulkan_version: Option<String>,
    pub cpu_load_pct: Option<f32>,
    // Domain B
    pub ram_total_kib: Option<u64>,
    pub ram_available_kib: Option<u64>,
    pub zram_physical_kib: Option<u64>,
    pub zram_orig_kib: Option<u64>,
    pub zram_compression_ratio: Option<f32>,
    pub data_total_bytes: Option<u64>,
    pub data_free_bytes: Option<u64>,
    pub external_volumes: Vec<ExternalVolumeInfo>,
    // Domain C
    pub adpf_thermal_status: Option<u8>,
    pub thermal_headroom_10s: Option<f32>,
    pub soc_temp_c: Option<f32>,
    pub deep_sleep_ratio_pct: Option<f32>,
    pub boot_count: Option<u32>,
    // Domain D
    pub resolution_px: Option<String>,
    pub density_dpi: Option<u32>,
    pub refresh_rate_hz: Option<f32>,
    pub widevine_security_level: Option<String>,
    pub hw_video_decoders: Option<Vec<String>>,
    pub bluetooth_a2dp_codec: Option<String>,
    // Domain E
    pub raw_system_properties: BTreeMap<String, String>,
    pub selinux_context: Option<String>,
    pub active_uid: Option<u32>,
    pub policy_2606_adb_reset: Option<bool>,
    // Domain F
    pub runtime_capabilities: BTreeMap<String, ProbeAvailability>,
    // Domain G
    pub raw_adas_properties: BTreeMap<String, String>,
    pub adas_related_packages: Vec<AdasPackageProbe>,
    pub android_visible_camera_count: Option<u32>,
    pub vehicle_sensor_types: Option<Vec<String>>,
    pub external_lidar_telemetry: Option<String>,
    pub external_adas_compute_tops: Option<String>,
    pub external_radar_readings: Option<String>,
}

/// Complete 7-domain (A-G) Zero-Hardcoding Vehicle Environment Report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VehicleEnvironmentReport {
    pub schema_version: u32,
    pub generated_utc_ms: i64,
    pub domain_a: DomainASocCpuGpu,
    pub domain_b: DomainBMemoryStorage,
    pub domain_c: DomainCThermalUptime,
    pub domain_d: DomainDDisplayMediaBt,
    pub domain_e: DomainEDilinkBaseline,
    pub domain_f: DomainFRuntimeCapabilities,
    pub domain_g: DomainGAdasLidar,
    pub unavailable_reasons: Vec<String>,
    pub redaction_counts: RedactionCounts,
    pub payload_sha256: String,
}

const ISOLATED_ECU_REASON: &str = "系统未透出（独立安全域控隔离，零写死）";

/// Builds a 100% zero-hardcoding 7-domain Vehicle Environment Report with mandatory PII enforcement.
#[must_use]
pub fn build_vehicle_environment_report(input: VehicleEnvProbeInput) -> VehicleEnvironmentReport {
    let mut redaction_counts = RedactionCounts::default();
    let mut unavailable_reasons = Vec::new();

    let (safe_sys_props, sys_counts) = filter_non_pii_properties(&input.raw_system_properties);
    redaction_counts.merge(&sys_counts);

    let (safe_adas_props, adas_counts) = filter_non_pii_properties(&input.raw_adas_properties);
    redaction_counts.merge(&adas_counts);

    let domain_a = DomainASocCpuGpu {
        soc_model: ProbedField::from_runtime_option(input.soc_model, "runtime_probe_unavailable"),
        board_platform: ProbedField::from_runtime_option(input.board_platform, "runtime_probe_unavailable"),
        cpu_cluster_summary: ProbedField::from_runtime_option(
            input.cpu_cluster_summary,
            "runtime_probe_unavailable",
        ),
        page_size_bytes: ProbedField::from_runtime_option(
            input.page_size_bytes,
            "runtime_probe_unavailable",
        ),
        gpu_renderer: ProbedField::from_runtime_option(input.gpu_renderer, "runtime_probe_unavailable"),
        gles_version: ProbedField::from_runtime_option(input.gles_version, "runtime_probe_unavailable"),
        vulkan_version: ProbedField::from_runtime_option(
            input.vulkan_version,
            "runtime_probe_unavailable",
        ),
        cpu_load_pct: ProbedField::from_runtime_option(
            input.cpu_load_pct,
            "restricted_proc_stat_requires_uid2000",
        ),
    };
    if domain_a.cpu_load_pct.value.is_none() {
        unavailable_reasons.push("domain_a.cpu_load_pct: restricted_proc_stat_requires_uid2000".to_owned());
    }

    let domain_b = DomainBMemoryStorage {
        ram_total_kib: ProbedField::from_runtime_option(input.ram_total_kib, "meminfo_unavailable"),
        ram_available_kib: ProbedField::from_runtime_option(
            input.ram_available_kib,
            "meminfo_unavailable",
        ),
        zram_physical_kib: ProbedField::from_runtime_option(
            input.zram_physical_kib,
            "zram_requires_dumpsys_meminfo_uid2000",
        ),
        zram_orig_kib: ProbedField::from_runtime_option(
            input.zram_orig_kib,
            "zram_requires_dumpsys_meminfo_uid2000",
        ),
        zram_compression_ratio: ProbedField::from_runtime_option(
            input.zram_compression_ratio,
            "zram_requires_dumpsys_meminfo_uid2000",
        ),
        data_total_bytes: ProbedField::from_runtime_option(
            input.data_total_bytes,
            "statfs_unavailable",
        ),
        data_free_bytes: ProbedField::from_runtime_option(
            input.data_free_bytes,
            "statfs_unavailable",
        ),
        external_volumes: input.external_volumes,
    };
    if domain_b.zram_compression_ratio.value.is_none() {
        unavailable_reasons
            .push("domain_b.zram_compression_ratio: zram_requires_dumpsys_meminfo_uid2000".to_owned());
    }

    let domain_c = DomainCThermalUptime {
        adpf_thermal_status: ProbedField::from_runtime_option(
            input.adpf_thermal_status,
            "adpf_unavailable",
        ),
        thermal_headroom_10s: ProbedField::from_runtime_option(
            input.thermal_headroom_10s,
            "adpf_headroom_throttled_or_unavailable",
        ),
        soc_temp_c: ProbedField::from_runtime_option(
            input.soc_temp_c,
            "thermalservice_requires_uid2000",
        ),
        deep_sleep_ratio_pct: ProbedField::from_runtime_option(
            input.deep_sleep_ratio_pct,
            "uptime_probe_unavailable",
        ),
        boot_count: ProbedField::from_runtime_option(input.boot_count, "boot_count_unavailable"),
    };
    if domain_c.soc_temp_c.value.is_none() {
        unavailable_reasons.push("domain_c.soc_temp_c: thermalservice_requires_uid2000".to_owned());
    }

    let domain_d = DomainDDisplayMediaBt {
        resolution_px: ProbedField::from_runtime_option(input.resolution_px, "display_unavailable"),
        density_dpi: ProbedField::from_runtime_option(input.density_dpi, "display_unavailable"),
        refresh_rate_hz: ProbedField::from_runtime_option(
            input.refresh_rate_hz,
            "display_unavailable",
        ),
        widevine_security_level: ProbedField::from_runtime_option(
            input.widevine_security_level,
            "mediadrm_unavailable",
        ),
        hw_video_decoders: ProbedField::from_runtime_option(
            input.hw_video_decoders,
            "mediacodec_unavailable",
        ),
        bluetooth_a2dp_codec: ProbedField::from_runtime_option(
            input.bluetooth_a2dp_codec,
            "bluetooth_a2dp_requires_uid2000_or_active_device",
        ),
    };

    let non_pii_properties = safe_sys_props
        .into_iter()
        .map(|(k, v)| (k, ProbedField::runtime_probe(v)))
        .collect();
    let domain_e = DomainEDilinkBaseline {
        non_pii_properties,
        selinux_context: ProbedField::from_runtime_option(
            input.selinux_context,
            "selinux_context_unavailable",
        ),
        active_uid: ProbedField::from_runtime_option(input.active_uid, "active_uid_requires_uid2000"),
        policy_2606_adb_reset: ProbedField::from_runtime_option(
            input.policy_2606_adb_reset,
            "policy_probe_unavailable",
        ),
    };

    let domain_f = DomainFRuntimeCapabilities {
        capabilities: input.runtime_capabilities,
    };

    // Only keep ADAS/LiDAR/MCU relevant keys from safe_adas_props
    let non_pii_adas_properties = safe_adas_props
        .into_iter()
        .filter(|(k, _)| {
            let lower = k.to_ascii_lowercase();
            lower.contains("adas")
                || lower.contains("dipilot")
                || lower.contains("lidar")
                || lower.contains("mcu")
                || lower.contains("pilot")
                || lower.contains("avm")
        })
        .map(|(k, v)| (k, ProbedField::runtime_probe(v)))
        .collect();

    let domain_g = DomainGAdasLidar {
        non_pii_adas_properties,
        related_packages: input.adas_related_packages,
        android_visible_camera_count: ProbedField::from_runtime_option(
            input.android_visible_camera_count,
            "camera_metadata_unavailable",
        ),
        vehicle_sensor_types: ProbedField::from_runtime_option(
            input.vehicle_sensor_types,
            "sensor_list_unavailable",
        ),
        external_lidar_telemetry: ProbedField::from_ecu_option(
            input.external_lidar_telemetry,
            ISOLATED_ECU_REASON,
        ),
        external_adas_compute_tops: ProbedField::from_ecu_option(
            input.external_adas_compute_tops,
            ISOLATED_ECU_REASON,
        ),
        external_radar_readings: ProbedField::from_ecu_option(
            input.external_radar_readings,
            ISOLATED_ECU_REASON,
        ),
    };
    if domain_g.external_lidar_telemetry.status == FieldStatus::UnexposedIsolatedEcu {
        unavailable_reasons.push("domain_g.external_lidar_telemetry: unexposed_isolated_ecu".to_owned());
    }
    if domain_g.external_adas_compute_tops.status == FieldStatus::UnexposedIsolatedEcu {
        unavailable_reasons.push("domain_g.external_adas_compute_tops: unexposed_isolated_ecu".to_owned());
    }
    if domain_g.external_radar_readings.status == FieldStatus::UnexposedIsolatedEcu {
        unavailable_reasons.push("domain_g.external_radar_readings: unexposed_isolated_ecu".to_owned());
    }

    let mut report = VehicleEnvironmentReport {
        schema_version: 1,
        generated_utc_ms: input.generated_utc_ms,
        domain_a,
        domain_b,
        domain_c,
        domain_d,
        domain_e,
        domain_f,
        domain_g,
        unavailable_reasons,
        redaction_counts,
        payload_sha256: String::new(),
    };

    if let Ok(canonical) = serde_json::to_vec(&report) {
        report.payload_sha256 = payload_sha256_hex(&canonical);
    }
    report
}

impl VehicleEnvironmentReport {
    /// Serializes the report to canonical pretty JSON (every field carries `source` and `status`).
    pub fn render_json(&self) -> Result<String, DiagError> {
        serde_json::to_string_pretty(self).map_err(|e| DiagError::Parse(e.to_string()))
    }

    /// Renders a human-readable Chinese/English Markdown specification report across Domains A–G.
    #[must_use]
    pub fn render_markdown(&self) -> String {
        let mut md = String::with_capacity(2048);
        md.push_str("# 车机环境总览报告（100% 实机动态探针 · 零写死）\n\n");
        md.push_str(&format!("- 生成时间戳 (UTC ms): `{}`\n", self.generated_utc_ms));
        md.push_str(&format!("- 规范负载 SHA-256: `{}`\n", self.payload_sha256));
        md.push_str(&format!(
            "- PII 脱敏拦截总数: `{}`（其中禁止属性键丢弃 `{}` 项）\n\n",
            self.redaction_counts.total(),
            self.redaction_counts.pii_property_keys_dropped
        ));

        md.push_str("## Domain A — SoC / CPU / GPU / Vulkan\n");
        md.push_str(&format!("- SoC Model: {}\n", fmt_field(&self.domain_a.soc_model)));
        md.push_str(&format!(
            "- Board Platform: {}\n",
            fmt_field(&self.domain_a.board_platform)
        ));
        md.push_str(&format!(
            "- CPU 拓扑: {}\n",
            fmt_field(&self.domain_a.cpu_cluster_summary)
        ));
        md.push_str(&format!(
            "- 内存页大小 (Bytes): {}\n",
            fmt_field(&self.domain_a.page_size_bytes)
        ));
        md.push_str(&format!("- GPU: {}\n", fmt_field(&self.domain_a.gpu_renderer)));
        md.push_str(&format!("- CPU 负载 (%): {}\n\n", fmt_field(&self.domain_a.cpu_load_pct)));

        md.push_str("## Domain B — 内存 / ZRAM / 存储与外设卷\n");
        md.push_str(&format!(
            "- RAM 总量 (KiB): {}\n",
            fmt_field(&self.domain_b.ram_total_kib)
        ));
        md.push_str(&format!(
            "- RAM 可用 (KiB): {}\n",
            fmt_field(&self.domain_b.ram_available_kib)
        ));
        md.push_str(&format!(
            "- ZRAM 压缩比: {}\n",
            fmt_field(&self.domain_b.zram_compression_ratio)
        ));
        md.push_str(&format!(
            "- 外设存储卷数量: {}\n\n",
            self.domain_b.external_volumes.len()
        ));

        md.push_str("## Domain C — 温控与深度休眠\n");
        md.push_str(&format!(
            "- ADPF 热状态: {}\n",
            fmt_field(&self.domain_c.adpf_thermal_status)
        ));
        md.push_str(&format!(
            "- SoC 温度 (°C): {}\n\n",
            fmt_field(&self.domain_c.soc_temp_c)
        ));

        md.push_str("## Domain D — 显示 / DRM / 硬解与蓝牙音频\n");
        md.push_str(&format!(
            "- 分辨率: {}\n",
            fmt_field(&self.domain_d.resolution_px)
        ));
        md.push_str(&format!(
            "- DPI: {}\n",
            fmt_field(&self.domain_d.density_dpi)
        ));
        md.push_str(&format!(
            "- Widevine: {}\n",
            fmt_field(&self.domain_d.widevine_security_level)
        ));
        md.push_str(&format!(
            "- 蓝牙 A2DP 编码: {}\n\n",
            fmt_field(&self.domain_d.bluetooth_a2dp_codec)
        ));

        md.push_str("## Domain E — 非 PII 系统属性与安全基线\n");
        md.push_str(&format!(
            "- Active UID: {}\n",
            fmt_field(&self.domain_e.active_uid)
        ));
        md.push_str(&format!(
            "- SELinux 上下文: {}\n",
            fmt_field(&self.domain_e.selinux_context)
        ));
        for (k, v) in &self.domain_e.non_pii_properties {
            md.push_str(&format!("- `{k}`: {}\n", fmt_field(v)));
        }
        md.push('\n');

        md.push_str("## Domain F — 运行时能力探测矩阵\n");
        for (cap, avail) in &self.domain_f.capabilities {
            md.push_str(&format!("- `{cap}`: `{avail:?}`\n"));
        }
        md.push('\n');

        md.push_str("## Domain G — 智驾与激光雷达域动态探测\n");
        md.push_str(&format!(
            "- Android 可见逻辑摄像头数: {}\n",
            fmt_field(&self.domain_g.android_visible_camera_count)
        ));
        md.push_str(&format!(
            "- 外部激光雷达点云/线数: {}\n",
            fmt_field(&self.domain_g.external_lidar_telemetry)
        ));
        md.push_str(&format!(
            "- 外部智驾算力 TOPS: {}\n",
            fmt_field(&self.domain_g.external_adas_compute_tops)
        ));
        md.push_str(&format!(
            "- 外部毫米波/超声波雷达读数: {}\n",
            fmt_field(&self.domain_g.external_radar_readings)
        ));
        for pkg in &self.domain_g.related_packages {
            md.push_str(&format!(
                "- 关联包 `{}`: installed={}, version={}, redline_locked={}\n",
                pkg.package,
                pkg.installed,
                pkg.version_name.as_deref().unwrap_or("-"),
                pkg.redline_locked
            ));
        }

        md
    }
}

fn fmt_field<T: std::fmt::Display>(field: &ProbedField<T>) -> String {
    match &field.value {
        Some(v) => format!("`{v}` (`runtime_probe`)"),
        None => match field.status {
            FieldStatus::UnexposedIsolatedEcu => {
                format!(
                    "系统未透出（`unexposed_isolated_ecu`: {}）",
                    field.reason.as_deref().unwrap_or(ISOLATED_ECU_REASON)
                )
            }
            _ => format!(
                "不可用（`{:?}`: {}）",
                field.status,
                field.reason.as_deref().unwrap_or("unavailable")
            ),
        },
    }
}

// --- UTF-8 BOM + CSV Formula-Injection-Safe Audit Exporter ---

/// Single audit ledger row exported to CSV.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCsvRow {
    pub audit_id: String,
    pub seq_no: i64,
    pub ts_utc_ms: i64,
    pub session_id: String,
    pub actor_mode: String,
    pub action_type: String,
    pub target: String,
    pub privilege_channel: String,
    pub active_uid: i64,
    pub command_summary: String,
    pub before_json: String,
    pub after_json: String,
    pub verify_status: String,
    pub duration_ms: i64,
    pub rollback_cmd: Option<String>,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Escapes a CSV cell against spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`)
/// by prefixing `'`, then applies RFC 4180 quoting when required.
#[must_use]
pub fn escape_csv_formula_cell(cell: &str) -> String {
    let needs_formula_prefix = matches!(
        cell.bytes().next(),
        Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')
    );
    let neutralized = if needs_formula_prefix {
        format!("'{cell}")
    } else {
        cell.to_owned()
    };

    if neutralized.contains([',', '"', '\n', '\r']) {
        let escaped = neutralized.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        neutralized
    }
}

/// Exports audit rows as UTF-8 BOM (`\u{FEFF}`) CSV with strict CSV formula-injection defense.
#[must_use]
pub fn export_audit_csv(rows: &[AuditCsvRow]) -> String {
    let mut out = String::from("\u{FEFF}");
    out.push_str(
        "audit_id,seq_no,ts_utc_ms,session_id,actor_mode,action_type,target,privilege_channel,active_uid,command_summary,before_json,after_json,verify_status,duration_ms,rollback_cmd,prev_hash,entry_hash\r\n",
    );

    for r in rows {
        let fields = [
            escape_csv_formula_cell(&r.audit_id),
            r.seq_no.to_string(),
            r.ts_utc_ms.to_string(),
            escape_csv_formula_cell(&r.session_id),
            escape_csv_formula_cell(&r.actor_mode),
            escape_csv_formula_cell(&r.action_type),
            escape_csv_formula_cell(&r.target),
            escape_csv_formula_cell(&r.privilege_channel),
            r.active_uid.to_string(),
            escape_csv_formula_cell(&r.command_summary),
            escape_csv_formula_cell(&r.before_json),
            escape_csv_formula_cell(&r.after_json),
            escape_csv_formula_cell(&r.verify_status),
            r.duration_ms.to_string(),
            escape_csv_formula_cell(r.rollback_cmd.as_deref().unwrap_or("")),
            escape_csv_formula_cell(&r.prev_hash),
            escape_csv_formula_cell(&r.entry_hash),
        ];
        out.push_str(&fields.join(","));
        out.push_str("\r\n");
    }

    out
}

// --- Black-Box Bundle Builder (manifest.json + redaction_receipt.json + SHA256SUMS.txt) ---

/// Honest note for items restricted by Android 13/14 SELinux (e.g. `/data/anr` or `dropbox`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestrictedBundleItem {
    pub item_name: String,
    pub status: String,
    pub detail: String,
}

/// Entry descriptor stored inside `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlackboxManifestEntry {
    pub path: String,
    pub size_bytes: usize,
    pub sha256: String,
}

/// Structured manifest serialized as `manifest.json` in the support blackbox bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlackboxManifest {
    pub schema_version: u32,
    pub generated_utc_ms: i64,
    pub entries: Vec<BlackboxManifestEntry>,
    pub restricted_items: Vec<RestrictedBundleItem>,
}

/// Single packaged file entry ready to pass to `dilinkopt-core::build_deflated_zip`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlackboxEntry {
    pub path: String,
    pub bytes: Vec<u8>,
    pub sha256: String,
}

/// Complete redacted black-box bundle containing `manifest.json`, `redaction_receipt.json`,
/// and `SHA256SUMS.txt` ready for streaming ZIP archival.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlackboxBundle {
    pub entries: Vec<BlackboxEntry>,
    pub manifest: BlackboxManifest,
    pub redaction_counts: RedactionCounts,
    pub sha256sums_txt: String,
}

impl BlackboxBundle {
    /// Borrows all entries as `(&str, &[u8])` slices for `dilinkopt-core::build_deflated_zip`.
    #[must_use]
    pub fn as_zip_entries(&self) -> Vec<(&str, &[u8])> {
        self.entries
            .iter()
            .map(|e| (e.path.as_str(), e.bytes.as_slice()))
            .collect()
    }
}

/// Incremental builder that applies 7-class PII redaction and computes canonical SHA-256 sums.
#[derive(Debug, Default)]
pub struct BlackboxBundleBuilder {
    generated_utc_ms: i64,
    entries: Vec<BlackboxEntry>,
    restricted_items: Vec<RestrictedBundleItem>,
    redaction_counts: RedactionCounts,
}

impl BlackboxBundleBuilder {
    /// Creates a new black-box bundle builder anchored at `generated_utc_ms`.
    #[must_use]
    pub fn new(generated_utc_ms: i64) -> Self {
        Self {
            generated_utc_ms,
            entries: Vec::new(),
            restricted_items: Vec::new(),
            redaction_counts: RedactionCounts::default(),
        }
    }

    /// Adds a UTF-8 text entry after running mandatory 7-class PII redaction.
    pub fn add_redacted_text(&mut self, path: impl Into<String>, content: &str) {
        let (clean, counts) = redact_pii_text(content);
        self.redaction_counts.merge(&counts);
        let bytes = clean.into_bytes();
        let sha256 = payload_sha256_hex(&bytes);
        self.entries.push(BlackboxEntry {
            path: path.into(),
            bytes,
            sha256,
        });
    }

    /// Adds pre-sanitized binary/raw bytes directly with SHA-256 checksum.
    pub fn add_raw_bytes(&mut self, path: impl Into<String>, bytes: Vec<u8>) {
        let sha256 = payload_sha256_hex(&bytes);
        self.entries.push(BlackboxEntry {
            path: path.into(),
            bytes,
            sha256,
        });
    }

    /// Records an item that could not be collected (e.g., `restricted_by_android13_selinux_uid2000`).
    pub fn record_restricted_item(
        &mut self,
        item_name: impl Into<String>,
        status: impl Into<String>,
        detail: impl Into<String>,
    ) {
        self.restricted_items.push(RestrictedBundleItem {
            item_name: item_name.into(),
            status: status.into(),
            detail: detail.into(),
        });
    }

    /// Finalizes the bundle, appending `redaction_receipt.json`, `manifest.json`, and `SHA256SUMS.txt`.
    pub fn finish(mut self) -> Result<BlackboxBundle, DiagError> {
        let receipt_bytes = serde_json::to_vec_pretty(&self.redaction_counts)
            .map_err(|e| DiagError::Parse(e.to_string()))?;
        let receipt_sha = payload_sha256_hex(&receipt_bytes);
        self.entries.push(BlackboxEntry {
            path: "redaction_receipt.json".to_owned(),
            bytes: receipt_bytes,
            sha256: receipt_sha,
        });

        let manifest_entries: Vec<BlackboxManifestEntry> = self
            .entries
            .iter()
            .map(|e| BlackboxManifestEntry {
                path: e.path.clone(),
                size_bytes: e.bytes.len(),
                sha256: e.sha256.clone(),
            })
            .collect();

        let manifest = BlackboxManifest {
            schema_version: 1,
            generated_utc_ms: self.generated_utc_ms,
            entries: manifest_entries,
            restricted_items: self.restricted_items,
        };
        let manifest_bytes =
            serde_json::to_vec_pretty(&manifest).map_err(|e| DiagError::Parse(e.to_string()))?;
        let manifest_sha = payload_sha256_hex(&manifest_bytes);
        self.entries.push(BlackboxEntry {
            path: "manifest.json".to_owned(),
            bytes: manifest_bytes,
            sha256: manifest_sha,
        });

        let mut sums = String::new();
        for e in &self.entries {
            sums.push_str(&format!("{}  {}\n", e.sha256, e.path));
        }
        let sums_bytes = sums.as_bytes().to_vec();
        let sums_sha = payload_sha256_hex(&sums_bytes);
        self.entries.push(BlackboxEntry {
            path: "SHA256SUMS.txt".to_owned(),
            bytes: sums_bytes,
            sha256: sums_sha,
        });

        Ok(BlackboxBundle {
            entries: self.entries,
            manifest,
            redaction_counts: self.redaction_counts,
            sha256sums_txt: sums,
        })
    }
}
