//! Pure-Rust bounds-checked `dumpsys` parsers for Android 13/14 car head-units.
//!
//! Every parser is panic-free on arbitrary or garbled OEM output (fuzz-tested via `proptest`),
//! uses zero slice indexing, and enforces honest fallbacks (e.g., filtering bogus `25.0°C`
//! virtual battery sensors and marking `gfxinfo` invalid when `total_frames < 20`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::telemetry::MetricAvailability;

/// Parsed ZRAM & RAM summary from `dumpsys meminfo`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ZramMeminfo {
    pub zram_physical_kib: u64,
    pub zram_orig_kib: u64,
    pub zram_total_swap_kib: u64,
    pub compression_ratio: Option<f32>,
    pub total_ram_kib: Option<u64>,
    pub free_ram_kib: Option<u64>,
    pub used_ram_kib: Option<u64>,
}

/// Parses ZRAM physical vs original compression ratio from `dumpsys meminfo` output.
///
/// Handles standard Android formats such as:
/// `ZRAM: 145,236K physical used for 512,000K in swap (2,097,152K total swap)`
#[must_use]
pub fn parse_dumpsys_meminfo_zram(input: &str) -> ZramMeminfo {
    let mut out = ZramMeminfo::default();
    for raw_line in input.lines() {
        let line = raw_line.trim();
        if let Some(rest) = strip_prefix_ignore_ascii_case(line, "Total RAM:") {
            if let Some(kib) = parse_size_kib(rest) {
                out.total_ram_kib = Some(kib);
            }
        } else if let Some(rest) = strip_prefix_ignore_ascii_case(line, "Free RAM:") {
            if let Some(kib) = parse_size_kib(rest) {
                out.free_ram_kib = Some(kib);
            }
        } else if let Some(rest) = strip_prefix_ignore_ascii_case(line, "Used RAM:") {
            if let Some(kib) = parse_size_kib(rest) {
                out.used_ram_kib = Some(kib);
            }
        } else if let Some(rest) = strip_prefix_ignore_ascii_case(line, "ZRAM:") {
            let mut nums = extract_kib_numbers(rest);
            if let Some(phys) = nums.first().copied() {
                out.zram_physical_kib = phys;
            }
            if let Some(orig) = nums.get(1).copied() {
                out.zram_orig_kib = orig;
            }
            if let Some(total_swap) = nums.get(2).copied() {
                out.zram_total_swap_kib = total_swap;
            }
            nums.clear();
        }
    }
    if out.zram_physical_kib > 0 && out.zram_orig_kib > 0 {
        out.compression_ratio = Some((out.zram_orig_kib as f64 / out.zram_physical_kib as f64) as f32);
    }
    out
}

/// Single parsed temperature sensor reading from `dumpsys thermalservice`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThermalReading {
    pub sensor_type: i32,
    pub name: String,
    pub temp_c: f32,
    pub status: i32,
}

/// Aggregated thermal report after filtering bogus virtual sensors.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ThermalReport {
    pub readings: Vec<ThermalReading>,
    pub filtered_bogus_count: usize,
    pub max_soc_temp_c: Option<f32>,
}

/// Parses `dumpsys thermalservice` while filtering bogus `<= 0°C` and virtual `25.0°C` battery readings.
#[must_use]
pub fn parse_dumpsys_thermalservice(input: &str) -> ThermalReport {
    let mut report = ThermalReport::default();

    for raw_line in input.lines() {
        let Some(start) = raw_line.find("Temperature{") else {
            continue;
        };
        let Some(tail) = raw_line.get(start.saturating_add("Temperature{".len())..) else {
            continue;
        };
        let body = match tail.find('}') {
            Some(end) => tail.get(..end).unwrap_or(tail),
            None => tail,
        };

        let mut val_opt: Option<f32> = None;
        let mut type_opt: Option<i32> = None;
        let mut name_opt: Option<String> = None;
        let mut status_val: i32 = 0;

        for field in body.split(',') {
            let trimmed = field.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                match key {
                    "mValue" => {
                        val_opt = val.parse::<f32>().ok();
                    }
                    "mType" => {
                        type_opt = val.parse::<i32>().ok();
                    }
                    "mName" => {
                        name_opt = Some(val.trim_matches('\'').trim_matches('"').to_owned());
                    }
                    "mStatus" => {
                        if let Ok(s) = val.parse::<i32>() {
                            status_val = s;
                        }
                    }
                    _ => {}
                }
            }
        }

        let (Some(temp_c), Some(name)) = (val_opt, name_opt) else {
            continue;
        };
        let sensor_type = type_opt.unwrap_or(-1);

        // Filter non-finite, <= 0°C, absurd > 150°C, and virtual/battery exact 25.0°C dummy values.
        let lower_name = name.to_ascii_lowercase();
        let is_battery_or_virtual = sensor_type == 2
            || lower_name.contains("battery")
            || lower_name.contains("batt")
            || lower_name.contains("virtual")
            || lower_name.contains("dummy");
        let is_exact_25 = (temp_c - 25.0_f32).abs() < 0.001_f32;
        if !temp_c.is_finite() || temp_c <= 0.0_f32 || temp_c > 150.0_f32 || (is_battery_or_virtual && is_exact_25) {
            report.filtered_bogus_count = report.filtered_bogus_count.saturating_add(1);
            continue;
        }

        let is_soc_like = sensor_type == 0
            || sensor_type == 1
            || lower_name.contains("cpu")
            || lower_name.contains("soc")
            || lower_name.contains("gpu")
            || lower_name.contains("ap");
        if is_soc_like {
            report.max_soc_temp_c = Some(match report.max_soc_temp_c {
                Some(prev) => prev.max(temp_c),
                None => temp_c,
            });
        }

        report.readings.push(ThermalReading {
            sensor_type,
            name,
            temp_c,
            status: status_val,
        });
    }

    report
}

/// Per-UID mobile 5G and Wi-Fi byte totals parsed from `dumpsys netstats`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UidNetStats {
    pub uid: u32,
    pub mobile_rx_bytes: u64,
    pub mobile_tx_bytes: u64,
    pub wifi_rx_bytes: u64,
    pub wifi_tx_bytes: u64,
}

impl UidNetStats {
    /// Total cellular/5G bytes (`rx + tx`, saturating).
    #[must_use]
    pub const fn mobile_total_bytes(&self) -> u64 {
        self.mobile_rx_bytes.saturating_add(self.mobile_tx_bytes)
    }

    /// Total Wi-Fi bytes (`rx + tx`, saturating).
    #[must_use]
    pub const fn wifi_total_bytes(&self) -> u64 {
        self.wifi_rx_bytes.saturating_add(self.wifi_tx_bytes)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NetTransportKind {
    Mobile,
    Wifi,
    Other,
}

/// Parses per-UID 5G mobile and Wi-Fi byte totals from `dumpsys netstats`.
///
/// Supports both `ident=[{type=MOBILE,...}] uid=10123` + `rb=... tb=...` blocks
/// and `rxBytes=`/`txBytes=` variants across Android 12–14.
#[must_use]
pub fn parse_dumpsys_netstats(input: &str) -> Vec<UidNetStats> {
    let mut map: BTreeMap<u32, UidNetStats> = BTreeMap::new();
    let mut cur_transport = NetTransportKind::Other;
    let mut cur_uid: Option<u32> = None;

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.contains("ident=") {
            let upper = line.to_ascii_uppercase();
            if upper.contains("TYPE=MOBILE") || upper.contains("TYPE=0") {
                cur_transport = NetTransportKind::Mobile;
            } else if upper.contains("TYPE=WIFI") || upper.contains("TYPE=1") {
                cur_transport = NetTransportKind::Wifi;
            } else {
                cur_transport = NetTransportKind::Other;
            }
            cur_uid = parse_kv_u32(line, "uid=");
        } else if let Some(u) = parse_kv_u32(line, "uid=") {
            cur_uid = Some(u);
        }

        let rx = parse_kv_u64(line, "rb=").or_else(|| parse_kv_u64(line, "rxBytes="));
        let tx = parse_kv_u64(line, "tb=").or_else(|| parse_kv_u64(line, "txBytes="));
        if rx.is_none() && tx.is_none() {
            continue;
        }
        let Some(uid) = cur_uid else {
            continue;
        };
        let rx_val = rx.unwrap_or(0);
        let tx_val = tx.unwrap_or(0);

        let entry = map.entry(uid).or_insert_with(|| UidNetStats {
            uid,
            ..UidNetStats::default()
        });
        match cur_transport {
            NetTransportKind::Mobile => {
                entry.mobile_rx_bytes = entry.mobile_rx_bytes.saturating_add(rx_val);
                entry.mobile_tx_bytes = entry.mobile_tx_bytes.saturating_add(tx_val);
            }
            NetTransportKind::Wifi => {
                entry.wifi_rx_bytes = entry.wifi_rx_bytes.saturating_add(rx_val);
                entry.wifi_tx_bytes = entry.wifi_tx_bytes.saturating_add(tx_val);
            }
            NetTransportKind::Other => {}
        }
    }

    let mut out: Vec<UidNetStats> = map.into_values().collect();
    out.sort_by(|a, b| {
        b.mobile_total_bytes()
            .cmp(&a.mobile_total_bytes())
            .then_with(|| b.wifi_total_bytes().cmp(&a.wifi_total_bytes()))
            .then_with(|| a.uid.cmp(&b.uid))
    });
    out
}

/// Aggregated background wakeup statistics per package from `dumpsys alarm`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlarmWakeupStats {
    pub package: String,
    pub wakeups: u64,
    pub alarms: u64,
}

/// Parses top background wakeup packages from `dumpsys alarm`.
///
/// Recognizes standard `Alarm Stats:` lines such as:
/// `u0a142:com.example.app +12s340ms running, 37 wakeups:`
#[must_use]
pub fn parse_dumpsys_alarm(input: &str) -> Vec<AlarmWakeupStats> {
    let mut map: BTreeMap<String, AlarmWakeupStats> = BTreeMap::new();

    for raw_line in input.lines() {
        let line = raw_line.trim();
        let Some(wake_pos) = line.find(" wakeups") else {
            continue;
        };
        let Some(prefix) = line.get(..wake_pos) else {
            continue;
        };
        // Find wakeup count right before " wakeups"
        let wakeups = prefix
            .split(|c: char| !c.is_ascii_digit())
            .rfind(|tok| !tok.is_empty())
            .and_then(|tok| tok.parse::<u64>().ok())
            .unwrap_or(0);

        // Extract package token from leading `u0a123:com.pkg` or `1000:android`
        let first_tok = line.split_whitespace().next().unwrap_or("");
        let pkg = match first_tok.split_once(':') {
            Some((_, p)) => p.trim_end_matches(':'),
            None => continue,
        };
        if pkg.is_empty() || !pkg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-') {
            continue;
        }

        let alarms = line
            .find(" alarms")
            .and_then(|p| line.get(..p))
            .and_then(|sub| {
                sub.split(|c: char| !c.is_ascii_digit())
                    .rfind(|t| !t.is_empty())
                    .and_then(|t| t.parse::<u64>().ok())
            })
            .unwrap_or(wakeups);

        let entry = map.entry(pkg.to_owned()).or_insert_with(|| AlarmWakeupStats {
            package: pkg.to_owned(),
            wakeups: 0,
            alarms: 0,
        });
        entry.wakeups = entry.wakeups.saturating_add(wakeups);
        entry.alarms = entry.alarms.saturating_add(alarms);
    }

    let mut out: Vec<AlarmWakeupStats> = map.into_values().collect();
    out.sort_by(|a, b| b.wakeups.cmp(&a.wakeups).then_with(|| a.package.cmp(&b.package)));
    out
}

/// Single entry in Android's live Audio Focus stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioFocusEntry {
    pub package: String,
    pub client_id: String,
    pub gain_type: String,
    pub usage: String,
    pub uid: Option<u32>,
}

/// Live Audio Focus + MediaButtonSession diagnosis in plain Chinese.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioMediaDiagnosis {
    pub focus_stack: Vec<AudioFocusEntry>,
    pub active_media_button_session: Option<String>,
    pub has_nav_music_conflict: bool,
    pub diagnosis_zh: String,
}

/// Parses `dumpsys audio` and `dumpsys media_session` to diagnose navigation vs music conflicts.
#[must_use]
pub fn parse_dumpsys_audio_and_media_session(
    audio_dump: &str,
    media_session_dump: &str,
) -> AudioMediaDiagnosis {
    let mut focus_stack = Vec::new();
    let mut in_focus_section = false;

    for raw_line in audio_dump.lines() {
        let line = raw_line.trim();
        if line.contains("Audio Focus stack entries") {
            in_focus_section = true;
            continue;
        }
        if in_focus_section && line.is_empty() {
            in_focus_section = false;
            continue;
        }
        if line.contains("pack:") && line.contains("gain:") {
            let package = extract_delimited_field(line, "pack:", "--").unwrap_or_default();
            if package.is_empty() {
                continue;
            }
            let client_id = extract_delimited_field(line, "client:", "--").unwrap_or_default();
            let gain_type = extract_delimited_field(line, "gain:", "--").unwrap_or_default();
            let uid = extract_delimited_field(line, "uid:", "--")
                .and_then(|s| s.parse::<u32>().ok());
            let usage = extract_usage_field(line).unwrap_or_else(|| "USAGE_UNKNOWN".to_owned());
            focus_stack.push(AudioFocusEntry {
                package,
                client_id,
                gain_type,
                usage,
                uid,
            });
        }
    }

    let active_media_button_session = parse_active_media_button_session(media_session_dump);

    // Detect navigation/guidance holding non-ducking gain or conflicting with music media holder.
    let nav_holder = focus_stack.iter().find(|e| {
        let u = e.usage.to_ascii_uppercase();
        let p = e.package.to_ascii_lowercase();
        u.contains("NAVIGATION")
            || u.contains("ASSISTANCE")
            || p.contains("autonavi")
            || p.contains("amap")
            || p.contains("baidu.navi")
            || p.contains("tencent.map")
    });
    let media_holder = focus_stack.iter().find(|e| {
        let u = e.usage.to_ascii_uppercase();
        let p = e.package.to_ascii_lowercase();
        (u.contains("MEDIA") || p.contains("music") || p.contains("diplay") || p.contains("audio"))
            && nav_holder.is_none_or(|n| n.package != e.package)
    });

    let top_holder = focus_stack.last();
    let has_nav_music_conflict = match (nav_holder, media_holder) {
        (Some(nav), Some(_)) => {
            let g = nav.gain_type.to_ascii_uppercase();
            g == "GAIN" || g == "GAIN_TRANSIENT" || g == "GAIN_TRANSIENT_EXCLUSIVE"
        }
        (Some(nav), None) => {
            let g = nav.gain_type.to_ascii_uppercase();
            g == "GAIN" && active_media_button_session.as_deref() != Some(nav.package.as_str())
        }
        _ => false,
    };

    let diagnosis_zh = if has_nav_music_conflict {
        let nav_pkg = nav_holder.map_or("导航应用", |e| e.package.as_str());
        let media_pkg = media_holder
            .map(|e| e.package.as_str())
            .or(active_media_button_session.as_deref())
            .unwrap_or("音乐应用");
        format!(
            "检测到导航与音乐音频焦点冲突：{nav_pkg} 占用了非压低式焦点，可能导致 {media_pkg} 播报后不自动恢复播放；建议仅对冲突方执行安全强停或复核 TAKE_AUDIO_FOCUS。"
        )
    } else if let Some(top) = top_holder {
        match active_media_button_session.as_deref() {
            Some(btn) => format!(
                "当前主声音焦点由 {}（{}）持有，方向盘切歌键由 {} 响应，未检测到导航/音乐焦点冲突。",
                top.package, top.gain_type, btn
            ),
            None => format!(
                "当前主声音焦点由 {}（{}）持有，暂无活跃媒体按键会话，未检测到焦点冲突。",
                top.package, top.gain_type
            ),
        }
    } else if let Some(btn) = active_media_button_session.as_deref() {
        format!("当前无应用占用音频焦点，方向盘媒体切歌键默认指向 {btn}。")
    } else {
        "当前无活跃音频焦点及媒体按键会话，座舱音频通道空闲。".to_owned()
    };

    AudioMediaDiagnosis {
        focus_stack,
        active_media_button_session,
        has_nav_music_conflict,
        diagnosis_zh,
    }
}

/// Parsed HWUI frame timing report from `dumpsys gfxinfo`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GfxInfoStats {
    pub total_frames: u64,
    pub janky_frames: u64,
    pub janky_pct: Option<f32>,
    pub p50_ms: Option<f32>,
    pub p90_ms: Option<f32>,
    pub p95_ms: Option<f32>,
    pub p99_ms: Option<f32>,
    pub is_hwui_valid: bool,
    pub note_zh: String,
}

/// Minimum frame count required for HWUI jank percentage to be statistically valid.
pub const MIN_HWUI_VALID_FRAMES: u64 = 20;

/// Parses `dumpsys gfxinfo` output.
///
/// Honestly sets `is_hwui_valid = false` and `janky_pct = None` whenever `total_frames < 20`
/// so non-HWUI / SurfaceView apps never report a fabricated `0%` jank rate.
#[must_use]
pub fn parse_dumpsys_gfxinfo(input: &str) -> GfxInfoStats {
    let mut total_frames: u64 = 0;
    let mut janky_frames: u64 = 0;
    let mut parsed_pct: Option<f32> = None;
    let mut p50_ms: Option<f32> = None;
    let mut p90_ms: Option<f32> = None;
    let mut p95_ms: Option<f32> = None;
    let mut p99_ms: Option<f32> = None;

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if let Some(rest) = strip_prefix_ignore_ascii_case(line, "Total frames rendered:") {
            if let Some(v) = parse_first_u64_str(rest) {
                total_frames = v;
            }
        } else if let Some(rest) = strip_prefix_ignore_ascii_case(line, "Janky frames:") {
            if let Some(v) = parse_first_u64_str(rest) {
                janky_frames = v;
            }
            if let Some(open) = rest.find('(')
                && let Some(sub) = rest.get(open.saturating_add(1)..)
                && let Some(pct_end) = sub.find('%')
                && let Some(pct_str) = sub.get(..pct_end)
                && let Ok(p) = pct_str.trim().parse::<f32>()
                && p.is_finite()
            {
                parsed_pct = Some(p.clamp(0.0, 100.0));
            }
        } else if let Some(rest) = strip_prefix_ignore_ascii_case(line, "50th percentile:") {
            p50_ms = parse_ms_f32(rest);
        } else if let Some(rest) = strip_prefix_ignore_ascii_case(line, "90th percentile:") {
            p90_ms = parse_ms_f32(rest);
        } else if let Some(rest) = strip_prefix_ignore_ascii_case(line, "95th percentile:") {
            p95_ms = parse_ms_f32(rest);
        } else if let Some(rest) = strip_prefix_ignore_ascii_case(line, "99th percentile:") {
            p99_ms = parse_ms_f32(rest);
        }
    }

    let is_hwui_valid = total_frames >= MIN_HWUI_VALID_FRAMES;
    let janky_pct = if is_hwui_valid {
        parsed_pct.or_else(|| {
            if total_frames > 0 {
                let ratio = (janky_frames.min(total_frames) as f64 * 100.0) / (total_frames as f64);
                Some(ratio.clamp(0.0, 100.0) as f32)
            } else {
                None
            }
        })
    } else {
        None
    };

    let note_zh = if is_hwui_valid {
        format!("HWUI 帧采样有效（共 {total_frames} 帧）")
    } else {
        "非 HWUI 管线或样本不足 (<20帧)，不计掉帧率".to_owned()
    };

    GfxInfoStats {
        total_frames,
        janky_frames,
        janky_pct,
        p50_ms,
        p90_ms,
        p95_ms,
        p99_ms,
        is_hwui_valid,
        note_zh,
    }
}

/// Notification channel record parsed from `dumpsys notification`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationChannelInfo {
    pub package: String,
    pub channel_id: String,
    pub name: String,
    pub importance: i32,
    pub blocked: bool,
}

/// Car-safe notification channel classification policy.
pub mod channel_policy {
    use serde::{Deserialize, Serialize};

    use super::NotificationChannelInfo;

    /// Recommended action for a notification channel.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub enum ChannelDisposition {
        /// Protected car-safety / navigation / voice / charging / TPMS / phone link channel.
        ProtectSkip,
        /// Likely advertising, promotional, or recommendation channel safe to mute.
        AdPromoCandidate,
        /// General functional channel — leave untouched by default.
        Neutral,
    }

    /// Classification result with traceable matched keyword and Chinese rationale.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ChannelClassification {
        pub disposition: ChannelDisposition,
        pub matched_keyword: Option<String>,
        pub reason_zh: String,
    }

    /// Car-safety `SKIP` keywords — checked BEFORE ad/promo heuristics so critical
    /// navigation, voice, charging, TPMS, CarPlay, and safety channels are never flagged.
    const PROTECT_SKIP_KEYWORDS: &[&str] = &[
        "nav",
        "navi",
        "navigation",
        "route",
        "amap",
        "autonavi",
        "导航",
        "路线",
        "路况",
        "voice",
        "xiaodi",
        "speech",
        "语音",
        "小迪",
        "charg",
        "battery",
        "充电",
        "电量",
        "电池",
        "tpms",
        "tire",
        "胎压",
        "carplay",
        "hicar",
        "iccoa",
        "carlife",
        "androidauto",
        "call",
        "phone",
        "bluetooth",
        "通话",
        "来电",
        "蓝牙",
        "safety",
        "adas",
        "sentry",
        "warning",
        "alert",
        "紧急",
        "告警",
        "安全",
        "哨兵",
        "media",
        "playback",
        "music",
        "播放",
        "音乐",
    ];

    /// Commercial advertising / promotional / recommendation keywords.
    const AD_PROMO_KEYWORDS: &[&str] = &[
        "promo",
        "promotion",
        "recommend",
        "marketing",
        "commercial",
        "campaign",
        "advert",
        "push_ad",
        "ad_channel",
        "ads",
        "coupon",
        "vip_offer",
        "广告",
        "推广",
        "促销",
        "活动",
        "福利",
        "推荐",
        "营销",
        "优惠",
        "热搜",
        "精选",
        "资讯",
        "运营",
    ];

    /// Classifies a notification channel with strict car-safe protection precedence.
    #[must_use]
    pub fn classify(channel: &NotificationChannelInfo) -> ChannelClassification {
        let haystack = format!(
            "{} {} {}",
            channel.channel_id.to_ascii_lowercase(),
            channel.name.to_ascii_lowercase(),
            channel.package.to_ascii_lowercase()
        );
        let id_and_name = format!(
            "{} {}",
            channel.channel_id.to_ascii_lowercase(),
            channel.name.to_ascii_lowercase()
        );

        for &kw in PROTECT_SKIP_KEYWORDS {
            if id_and_name.contains(kw) {
                return ChannelClassification {
                    disposition: ChannelDisposition::ProtectSkip,
                    matched_keyword: Some(kw.to_owned()),
                    reason_zh: format!("命中车机安全保护词「{kw}」，禁止误关"),
                };
            }
        }

        // Also check standalone "ad" token boundaries in channel_id/name
        for &kw in AD_PROMO_KEYWORDS {
            if id_and_name.contains(kw) {
                return ChannelClassification {
                    disposition: ChannelDisposition::AdPromoCandidate,
                    matched_keyword: Some(kw.to_owned()),
                    reason_zh: format!("命中商业推广词「{kw}」，建议一键直达静音"),
                };
            }
        }

        if has_standalone_token(&id_and_name, "ad") {
            return ChannelClassification {
                disposition: ChannelDisposition::AdPromoCandidate,
                matched_keyword: Some("ad".to_owned()),
                reason_zh: "命中独立广告频道标识「ad」，建议一键直达静音".to_owned(),
            };
        }

        let _ = haystack;
        ChannelClassification {
            disposition: ChannelDisposition::Neutral,
            matched_keyword: None,
            reason_zh: "常规功能通知频道，默认保持原状".to_owned(),
        }
    }

    fn has_standalone_token(text: &str, token: &str) -> bool {
        text.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|part| part == token)
    }
}

/// Parses notification channels from `dumpsys notification` (or `--noredact`).
#[must_use]
pub fn parse_dumpsys_notification_channels(input: &str) -> Vec<NotificationChannelInfo> {
    let mut out = Vec::new();
    let mut cur_pkg = String::new();

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if let Some(rest) = strip_prefix_ignore_ascii_case(line, "AppSettings:") {
            if let Some(pkg) = rest.split_whitespace().next() {
                let cleaned = pkg.trim_end_matches(['(', ',', ':']);
                if !cleaned.is_empty() {
                    cur_pkg = cleaned.to_owned();
                }
            }
        } else if let Some(rest) = strip_prefix_ignore_ascii_case(line, "Package:")
            && let Some(pkg) = rest.split_whitespace().next()
        {
            let cleaned = pkg.trim_end_matches(',');
            if !cleaned.is_empty() {
                cur_pkg = cleaned.to_owned();
            }
        }

        let Some(start) = line.find("NotificationChannel{") else {
            continue;
        };
        let Some(body_all) = line.get(start.saturating_add("NotificationChannel{".len())..) else {
            continue;
        };
        let body = match body_all.find('}') {
            Some(end) => body_all.get(..end).unwrap_or(body_all),
            None => body_all,
        };

        let channel_id = extract_channel_kv(body, "mId=").unwrap_or_default();
        if channel_id.is_empty() {
            continue;
        }
        let name = extract_channel_kv(body, "mName=").unwrap_or_else(|| channel_id.clone());
        let importance = extract_channel_kv(body, "mImportance=")
            .and_then(|v| v.parse::<i32>().ok())
            .unwrap_or(3);
        let blocked = importance == 0;

        out.push(NotificationChannelInfo {
            package: if cur_pkg.is_empty() {
                "unknown".to_owned()
            } else {
                cur_pkg.clone()
            },
            channel_id,
            name,
            importance,
            blocked,
        });
    }

    out
}

/// Read-only active Bluetooth A2DP codec metadata from `dumpsys bluetooth_manager`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BluetoothA2dpInfo {
    pub active_device: Option<String>,
    pub codec: Option<String>,
    pub sample_rate_hz: Option<u32>,
    pub bits_per_sample: Option<u8>,
    pub channel_mode: Option<String>,
    pub availability: MetricAvailability,
}

/// Parses read-only active A2DP codec parameters from `dumpsys bluetooth_manager`.
#[must_use]
pub fn parse_dumpsys_bluetooth_a2dp(input: &str) -> BluetoothA2dpInfo {
    let mut info = BluetoothA2dpInfo {
        availability: MetricAvailability::Degraded,
        ..BluetoothA2dpInfo::default()
    };

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if let Some(rest) = strip_prefix_ignore_ascii_case(line, "mActiveDevice:") {
            let val = rest.trim();
            if !val.is_empty() && !val.eq_ignore_ascii_case("null") {
                info.active_device = Some(val.to_owned());
            }
        }
        if line.contains("mCodecConfig:") || line.contains("codecType:") || line.contains("codecName:") {
            if let Some(codec) = detect_a2dp_codec_name(line) {
                info.codec = Some(codec.to_owned());
            }
            if let Some(sr) = detect_sample_rate(line) {
                info.sample_rate_hz = Some(sr);
            }
            if let Some(bps) = detect_bits_per_sample(line) {
                info.bits_per_sample = Some(bps);
            }
            if line.contains("CHANNEL_MODE_STEREO") {
                info.channel_mode = Some("STEREO".to_owned());
            } else if line.contains("CHANNEL_MODE_MONO") {
                info.channel_mode = Some("MONO".to_owned());
            }
        }
    }

    if info.codec.is_some() {
        info.availability = MetricAvailability::Available;
    }
    info
}

// --- Internal bounds-safe helper parsers ---

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() < prefix.len() {
        return None;
    }
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        s.get(prefix.len()..)
    } else {
        None
    }
}

fn parse_size_kib(s: &str) -> Option<u64> {
    extract_kib_numbers(s).into_iter().next()
}

fn extract_kib_numbers(s: &str) -> Vec<u64> {
    let mut out = Vec::new();
    let mut acc: u64 = 0;
    let mut in_num = false;
    let bytes = s.as_bytes();
    let mut i = 0usize;

    while let Some(&b) = bytes.get(i) {
        if b.is_ascii_digit() {
            in_num = true;
            let d = u64::from(b.saturating_sub(b'0'));
            acc = acc.saturating_mul(10).saturating_add(d);
        } else if b == b',' && in_num {
            // Thousand separator inside Android meminfo numbers (e.g. 2,097,152K)
        } else if in_num {
            let scaled = match b {
                b'M' | b'm' => acc.saturating_mul(1024),
                b'G' | b'g' => acc.saturating_mul(1024 * 1024),
                _ => acc,
            };
            out.push(scaled);
            acc = 0;
            in_num = false;
        }
        i = i.saturating_add(1);
    }
    if in_num {
        out.push(acc);
    }
    out
}

fn parse_kv_u64(line: &str, key: &str) -> Option<u64> {
    let pos = line.find(key)?;
    let rest = line.get(pos.saturating_add(key.len())..)?;
    parse_first_u64_str(rest)
}

fn parse_kv_u32(line: &str, key: &str) -> Option<u32> {
    let val = parse_kv_u64(line, key)?;
    u32::try_from(val).ok()
}

fn parse_first_u64_str(s: &str) -> Option<u64> {
    let trimmed = s.trim_start();
    let mut acc: u64 = 0;
    let mut has_digit = false;
    for b in trimmed.bytes() {
        if b.is_ascii_digit() {
            has_digit = true;
            acc = acc.saturating_mul(10).saturating_add(u64::from(b.saturating_sub(b'0')));
        } else if b == b',' && has_digit {
            continue;
        } else {
            break;
        }
    }
    if has_digit { Some(acc) } else { None }
}

fn parse_ms_f32(s: &str) -> Option<f32> {
    let tok = s.split_whitespace().next()?;
    let cleaned = tok.trim_end_matches("ms").trim_end_matches("MS");
    let v = cleaned.parse::<f32>().ok()?;
    if v.is_finite() && v >= 0.0 {
        Some(v)
    } else {
        None
    }
}

fn extract_delimited_field(line: &str, key: &str, end_marker: &str) -> Option<String> {
    let pos = line.find(key)?;
    let rest = line.get(pos.saturating_add(key.len())..)?.trim_start();
    let slice = match rest.find(end_marker) {
        Some(end) => rest.get(..end).unwrap_or(rest),
        None => rest,
    };
    let trimmed = slice.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn extract_usage_field(line: &str) -> Option<String> {
    let pos = line.find("usage=")?;
    let rest = line.get(pos.saturating_add("usage=".len())..)?;
    let tok: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if tok.is_empty() { None } else { Some(tok) }
}

fn parse_active_media_button_session(dump: &str) -> Option<String> {
    for raw_line in dump.lines() {
        let line = raw_line.trim();
        for prefix in [
            "MediaButtonSession:",
            "mMediaButtonSession=",
            "Global priority session:",
            "Media button session is ",
        ] {
            if let Some(rest) = strip_prefix_ignore_ascii_case(line, prefix) {
                let val = rest.trim();
                if val.is_empty() || val.eq_ignore_ascii_case("null") {
                    continue;
                }
                // Formats like `com.musicfree.app/MediaSession (userId=0)` or `com.pkg`
                let candidate = val
                    .split(|c: char| c == '/' || c.is_whitespace() || c == '(' || c == ',')
                    .next()
                    .unwrap_or("")
                    .trim();
                if !candidate.is_empty() && !candidate.eq_ignore_ascii_case("null") {
                    return Some(candidate.to_owned());
                }
            }
        }
    }
    None
}

fn extract_channel_kv(body: &str, key: &str) -> Option<String> {
    let pos = body.find(key)?;
    let rest = body.get(pos.saturating_add(key.len())..)?;
    if let Some(inner) = rest.strip_prefix('\'') {
        let end = inner.find('\'')?;
        return inner.get(..end).map(ToOwned::to_owned);
    }
    let end = rest.find(',').unwrap_or(rest.len());
    rest.get(..end).map(|s| s.trim().to_owned())
}

fn detect_a2dp_codec_name(line: &str) -> Option<&'static str> {
    let upper = line.to_ascii_uppercase();
    if upper.contains("LDAC") {
        Some("LDAC")
    } else if upper.contains("LHDC") {
        Some("LHDC")
    } else if upper.contains("APTX_HD") || upper.contains("APTX HD") {
        Some("aptX HD")
    } else if upper.contains("APTX") {
        Some("aptX")
    } else if upper.contains("OPUS") {
        Some("Opus")
    } else if upper.contains("AAC") {
        Some("AAC")
    } else if upper.contains("SBC") {
        Some("SBC")
    } else {
        None
    }
}

fn detect_sample_rate(line: &str) -> Option<u32> {
    let upper = line.to_ascii_uppercase();
    if upper.contains("96000") || upper.contains("96K") {
        Some(96_000)
    } else if upper.contains("88200") {
        Some(88_200)
    } else if upper.contains("48000") || upper.contains("48K") {
        Some(48_000)
    } else if upper.contains("44100") || upper.contains("44.1K") {
        Some(44_100)
    } else {
        None
    }
}

fn detect_bits_per_sample(line: &str) -> Option<u8> {
    let upper = line.to_ascii_uppercase();
    if upper.contains("BITS_PER_SAMPLE_32") || upper.contains("32BIT") {
        Some(32)
    } else if upper.contains("BITS_PER_SAMPLE_24") || upper.contains("24BIT") {
        Some(24)
    } else if upper.contains("BITS_PER_SAMPLE_16") || upper.contains("16BIT") {
        Some(16)
    } else {
        None
    }
}
