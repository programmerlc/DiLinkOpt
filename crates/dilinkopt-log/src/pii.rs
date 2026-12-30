//! 7-class PII redactor built on `regex-lite` for pre-write ring logs and blackbox exports.
//!
//! Redacts:
//! 1. VIN (17-character ISO 3779 vehicle identification numbers)
//! 2. CN mobile phone numbers (11-digit, optional `+86`/`86` prefix)
//! 3. MAC addresses / BSSIDs
//! 4. Wi-Fi SSID / PSK / passphrase key-value fields
//! 5. Public IPv4 & IPv6 addresses (preserving RFC1918 LAN, loopback, link-local, ULA)
//! 6. GPS latitude/longitude coordinates (labeled and coordinate pairs)
//! 7. Auth tokens (JWT / Bearer / labeled secrets), hardware serials, and 15-digit IMEIs

use std::net::{Ipv4Addr, Ipv6Addr};

use regex_lite::{Captures, Regex};
use serde::{Deserialize, Serialize};

use crate::LogError;

/// Per-class redaction counts emitted by [`PiiScrubber::scrub`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionReceipt {
    pub vin: u64,
    pub cn_phone: u64,
    pub mac_bssid: u64,
    pub wifi_ssid_psk: u64,
    pub public_ip: u64,
    pub gps_coords: u64,
    pub auth_tokens_serials: u64,
}

impl RedactionReceipt {
    /// Total number of redacted items across all 7 PII classes.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.vin
            .saturating_add(self.cn_phone)
            .saturating_add(self.mac_bssid)
            .saturating_add(self.wifi_ssid_psk)
            .saturating_add(self.public_ip)
            .saturating_add(self.gps_coords)
            .saturating_add(self.auth_tokens_serials)
    }

    /// Accumulates counts from another receipt into `self`.
    pub fn merge(&mut self, other: &Self) {
        self.vin = self.vin.saturating_add(other.vin);
        self.cn_phone = self.cn_phone.saturating_add(other.cn_phone);
        self.mac_bssid = self.mac_bssid.saturating_add(other.mac_bssid);
        self.wifi_ssid_psk = self.wifi_ssid_psk.saturating_add(other.wifi_ssid_psk);
        self.public_ip = self.public_ip.saturating_add(other.public_ip);
        self.gps_coords = self.gps_coords.saturating_add(other.gps_coords);
        self.auth_tokens_serials = self
            .auth_tokens_serials
            .saturating_add(other.auth_tokens_serials);
    }
}

/// Compiled 7-class PII scrubber using pure-Rust `regex-lite`.
#[derive(Debug)]
pub struct PiiScrubber {
    jwt_re: Regex,
    bearer_re: Regex,
    labeled_secret_re: Regex,
    wifi_kv_re: Regex,
    mac_re: Regex,
    labeled_vin_re: Regex,
    standalone_vin_re: Regex,
    cn_phone_re: Regex,
    labeled_gps_re: Regex,
    pair_gps_re: Regex,
    ipv4_re: Regex,
    ipv6_re: Regex,
    standalone_imei_re: Regex,
}

impl PiiScrubber {
    /// Compiles all 7 PII detection classes.
    pub fn new() -> Result<Self, LogError> {
        Ok(Self {
            jwt_re: Regex::new(
                r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
            )?,
            bearer_re: Regex::new(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]{8,}=*")?,
            labeled_secret_re: Regex::new(
                r#"(?i)\b(token|access_token|refresh_token|auth_token|api_key|apikey|secret|authorization|cookie|ro\.boot\.serialno|ro\.serialno|serialno|serial_no|imei|iccid|imsi|meid|udid|android_id)\b(\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;\}\]]+)"#,
            )?,
            wifi_kv_re: Regex::new(
                r#"(?i)\b(wifi_ssid|ssid|wpa_psk|psk|passphrase|presharedkey|wifi_password)\b(\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;\}\]]+)"#,
            )?,
            mac_re: Regex::new(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")?,
            labeled_vin_re: Regex::new(
                r#"(?i)\b(vin)\b(\s*[:=]\s*)(?:"[A-HJ-NPR-Z0-9]{17}"|'[A-HJ-NPR-Z0-9]{17}'|[A-HJ-NPR-Z0-9]{17}\b)"#,
            )?,
            standalone_vin_re: Regex::new(r"\b[A-HJ-NPR-Z0-9]{17}\b")?,
            cn_phone_re: Regex::new(
                r"(?:\+86[\s-]?|\b86[\s-]+|\b)1[3-9]\d(?:[\s-]?\d{4}){2}\b",
            )?,
            labeled_gps_re: Regex::new(
                r"(?i)\b(lat|latitude|lon|lng|longitude|gps)\b(\s*[:=]\s*)[-+]?\d{1,3}\.\d{3,8}(?:\s*,\s*[-+]?\d{1,3}\.\d{3,8})?",
            )?,
            pair_gps_re: Regex::new(
                r"(?:^|[^0-9A-Za-z._-])([-+]?(?:[1-8]?\d\.\d{4,8}|90\.0{4,8})\s*,\s*[-+]?(?:1[0-7]\d\.\d{4,8}|[1-9]?\d\.\d{4,8}|180\.0{4,8}))\b",
            )?,
            ipv4_re: Regex::new(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")?,
            ipv6_re: Regex::new(r"(?i)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}")?,
            standalone_imei_re: Regex::new(r"\b\d{15}\b")?,
        })
    }

    /// Scrubs all 7 PII classes from `input` and returns `(redacted_text, receipt)`.
    #[must_use]
    pub fn scrub(&self, input: &str) -> (String, RedactionReceipt) {
        let mut receipt = RedactionReceipt::default();

        // 1a. Auth tokens: JWT
        let mut auth_count = 0u64;
        let text = self
            .jwt_re
            .replace_all(input, |_caps: &Captures<'_>| {
                auth_count = auth_count.saturating_add(1);
                "[REDACTED_TOKEN]"
            })
            .into_owned();

        // 1b. Auth tokens: Bearer / Basic
        let text = self
            .bearer_re
            .replace_all(&text, |caps: &Captures<'_>| {
                let scheme = caps.get(1).map_or("Bearer", |m| m.as_str());
                auth_count = auth_count.saturating_add(1);
                format!("{scheme} [REDACTED_TOKEN]")
            })
            .into_owned();

        // 1c. Labeled secrets / serials / IMEI / hardware IDs
        let text = self
            .labeled_secret_re
            .replace_all(&text, |caps: &Captures<'_>| {
                let full = caps.get(0).map_or("", |m| m.as_str());
                if full.contains("[REDACTED_") {
                    return full.to_owned();
                }
                let key = caps.get(1).map_or("", |m| m.as_str());
                let sep = caps.get(2).map_or("=", |m| m.as_str());
                auth_count = auth_count.saturating_add(1);
                format!("{key}{sep}[REDACTED_SECRET]")
            })
            .into_owned();

        // 2. Wi-Fi SSID / PSK fields
        let mut wifi_count = 0u64;
        let text = self
            .wifi_kv_re
            .replace_all(&text, |caps: &Captures<'_>| {
                let full = caps.get(0).map_or("", |m| m.as_str());
                if full.contains("[REDACTED_") {
                    return full.to_owned();
                }
                let key = caps.get(1).map_or("", |m| m.as_str());
                let sep = caps.get(2).map_or("=", |m| m.as_str());
                wifi_count = wifi_count.saturating_add(1);
                format!("{key}{sep}[REDACTED_WIFI]")
            })
            .into_owned();

        // 3. MAC / BSSID
        let mut mac_count = 0u64;
        let text = self
            .mac_re
            .replace_all(&text, |_caps: &Captures<'_>| {
                mac_count = mac_count.saturating_add(1);
                "[REDACTED_MAC]"
            })
            .into_owned();

        // 4a. Labeled VIN
        let mut vin_count = 0u64;
        let text = self
            .labeled_vin_re
            .replace_all(&text, |caps: &Captures<'_>| {
                let key = caps.get(1).map_or("vin", |m| m.as_str());
                let sep = caps.get(2).map_or("=", |m| m.as_str());
                vin_count = vin_count.saturating_add(1);
                format!("{key}{sep}[REDACTED_VIN]")
            })
            .into_owned();

        // 4b. Standalone 17-char ISO 3779 VIN (must contain both uppercase letters and digits)
        let text = self
            .standalone_vin_re
            .replace_all(&text, |caps: &Captures<'_>| {
                let candidate = caps.get(0).map_or("", |m| m.as_str());
                let has_alpha = candidate.bytes().any(|b| b.is_ascii_uppercase());
                let has_digit = candidate.bytes().any(|b| b.is_ascii_digit());
                if has_alpha && has_digit {
                    vin_count = vin_count.saturating_add(1);
                    "[REDACTED_VIN]".to_owned()
                } else {
                    candidate.to_owned()
                }
            })
            .into_owned();

        // 5. CN 11-digit mobile phone numbers
        let mut phone_count = 0u64;
        let text = self
            .cn_phone_re
            .replace_all(&text, |_caps: &Captures<'_>| {
                phone_count = phone_count.saturating_add(1);
                "[REDACTED_PHONE]"
            })
            .into_owned();

        // 6a. Labeled GPS lat/lon
        let mut gps_count = 0u64;
        let text = self
            .labeled_gps_re
            .replace_all(&text, |caps: &Captures<'_>| {
                let key = caps.get(1).map_or("gps", |m| m.as_str());
                let sep = caps.get(2).map_or("=", |m| m.as_str());
                gps_count = gps_count.saturating_add(1);
                format!("{key}{sep}[REDACTED_GPS]")
            })
            .into_owned();

        // 6b. Unlabeled GPS lat,lon pairs
        let text = self
            .pair_gps_re
            .replace_all(&text, |caps: &Captures<'_>| {
                let full = caps.get(0).map_or("", |m| m.as_str());
                let coord = caps.get(1).map_or("", |m| m.as_str());
                let prefix_len = full.len().saturating_sub(coord.len());
                let prefix = full.get(..prefix_len).unwrap_or("");
                if is_valid_gps_pair(coord) {
                    gps_count = gps_count.saturating_add(1);
                    format!("{prefix}[REDACTED_GPS]")
                } else {
                    full.to_owned()
                }
            })
            .into_owned();

        // 7a. Public IPv4 (preserving RFC1918 LAN, loopback, link-local, unspecified/broadcast)
        let mut ip_count = 0u64;
        let text = self
            .ipv4_re
            .replace_all(&text, |caps: &Captures<'_>| {
                let candidate = caps.get(0).map_or("", |m| m.as_str());
                match candidate.parse::<Ipv4Addr>() {
                    Ok(ip) if !is_preserved_ipv4(ip) => {
                        ip_count = ip_count.saturating_add(1);
                        "[REDACTED_IP]".to_owned()
                    }
                    _ => candidate.to_owned(),
                }
            })
            .into_owned();

        // 7b. Public IPv6 (preserving loopback, unspecified, link-local fe80::/10, ULA fc00::/7)
        let text = self
            .ipv6_re
            .replace_all(&text, |caps: &Captures<'_>| {
                let candidate = caps.get(0).map_or("", |m| m.as_str());
                match candidate.parse::<Ipv6Addr>() {
                    Ok(ip) if !is_preserved_ipv6(ip) => {
                        ip_count = ip_count.saturating_add(1);
                        "[REDACTED_IP]".to_owned()
                    }
                    _ => candidate.to_owned(),
                }
            })
            .into_owned();

        // 1d. Standalone 15-digit IMEI
        let text = self
            .standalone_imei_re
            .replace_all(&text, |_caps: &Captures<'_>| {
                auth_count = auth_count.saturating_add(1);
                "[REDACTED_IMEI]"
            })
            .into_owned();

        receipt.vin = vin_count;
        receipt.cn_phone = phone_count;
        receipt.mac_bssid = mac_count;
        receipt.wifi_ssid_psk = wifi_count;
        receipt.public_ip = ip_count;
        receipt.gps_coords = gps_count;
        receipt.auth_tokens_serials = auth_count;

        (text, receipt)
    }
}

fn is_preserved_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
}

fn is_preserved_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    let first = segs.first().copied().unwrap_or(0);
    let is_link_local = (first & 0xffc0) == 0xfe80;
    let is_ula = (first & 0xfe00) == 0xfc00;
    ip.is_loopback() || ip.is_unspecified() || is_link_local || is_ula
}

fn is_valid_gps_pair(coord: &str) -> bool {
    let Some((lat_s, lon_s)) = coord.split_once(',') else {
        return false;
    };
    let Ok(lat) = lat_s.trim().parse::<f64>() else {
        return false;
    };
    let Ok(lon) = lon_s.trim().parse::<f64>() else {
        return false;
    };
    lat.is_finite() && lon.is_finite() && lat.abs() <= 90.0 && lon.abs() <= 180.0
}
