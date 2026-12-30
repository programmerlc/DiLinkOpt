//! 100-point transparent 5-dimension cockpit Health Scorecard and OTA Snapshot Diff.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// The five transparent weighted dimensions summing to 100 points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ScoreDimension {
    /// Smoothness & RAM/ZRAM (max 25 pts).
    SmoothnessMemory,
    /// Storage headroom & duplicate/cache residue (max 20 pts).
    StorageResidue,
    /// Thermal throttling & SoC temperature state (max 15 pts).
    ThermalState,
    /// Background 5G mobile traffic & alarm wakeups (max 20 pts).
    TrafficWakeup,
    /// OTA snapshot freshness, rollback journal, and audit chain health (max 20 pts).
    OtaReadiness,
}

impl ScoreDimension {
    /// Maximum weight of this dimension in the 100-point scorecard.
    #[must_use]
    pub const fn max_points(self) -> u8 {
        match self {
            Self::SmoothnessMemory => 25,
            Self::StorageResidue => 20,
            Self::ThermalState => 15,
            Self::TrafficWakeup => 20,
            Self::OtaReadiness => 20,
        }
    }
}

/// Repair queue safety classification (BYD-Redline items are NEVER scheduled).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RepairSafetyTier {
    /// Auto-selectable in the unified atomic Dry-Run repair queue.
    Safe,
    /// Shown for review; unchecked by default.
    Caution,
    /// Informational or manual intervention only.
    ManualOnly,
}

/// Single traceable deduction item linked directly to evidence and an optional repair action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoreDeductionItem {
    pub id: String,
    pub dimension: ScoreDimension,
    pub points_deducted: u8,
    pub title_zh: String,
    pub evidence: String,
    pub target_package: Option<String>,
    pub repair_action: Option<String>,
    pub safety_tier: RepairSafetyTier,
}

/// Measured cockpit telemetry fed into [`compute_health_scorecard`].
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct HealthScoreInput {
    /// Available RAM percentage (`0.0..=100.0`).
    pub ram_available_pct: Option<f32>,
    /// Measured HWUI jank percentage (only when `is_hwui_valid == true`).
    pub hwui_janky_pct: Option<f32>,
    /// Whether Android native Cached Apps Freezer is enabled.
    pub cached_apps_freezer_enabled: Option<bool>,
    /// `/data` free space percentage (`0.0..=100.0`).
    pub data_free_pct: Option<f32>,
    /// Recoverable duplicate / stale APK / cache size in MiB.
    pub recoverable_residue_mib: u64,
    /// ADPF thermal status (`0` = NONE, `1` = LIGHT, `2` = MODERATE, `3+` = SEVERE).
    pub adpf_thermal_status: Option<u8>,
    /// Verified SoC temperature in °C (from `dumpsys thermalservice`, bogus filtered).
    pub soc_temp_c: Option<f32>,
    /// Background cellular 5G traffic in MiB across non-essential apps.
    pub background_5g_mib: u64,
    /// Highest background alarm wakeup package + count.
    pub top_wakeup_package: Option<String>,
    pub top_wakeup_count: u64,
    /// Whether an OTA baseline snapshot exists for the current firmware.
    pub has_current_ota_snapshot: bool,
    /// Whether `rollback.txt` passed SHA-256 verification.
    pub rollback_journal_valid: bool,
    /// Whether `audit_ledger` SHA-256 hash chain passed integrity verification.
    pub audit_chain_valid: bool,
}

/// Transparent 100-point cockpit health scorecard with traceable deductions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthScorecard {
    pub total_score: u8,
    pub smoothness_memory_score: u8,
    pub storage_residue_score: u8,
    pub thermal_state_score: u8,
    pub traffic_wakeup_score: u8,
    pub ota_readiness_score: u8,
    pub deductions: Vec<ScoreDeductionItem>,
}

impl HealthScorecard {
    /// Returns deduplicated `Safe` deduction items ready to merge into one atomic Dry-Run repair queue.
    #[must_use]
    pub fn safe_repair_queue(&self) -> Vec<&ScoreDeductionItem> {
        let mut seen = BTreeSet::new();
        let mut queue = Vec::new();
        for item in &self.deductions {
            if item.safety_tier != RepairSafetyTier::Safe || item.repair_action.is_none() {
                continue;
            }
            let key = (
                item.target_package.as_deref().unwrap_or(""),
                item.repair_action.as_deref().unwrap_or(""),
            );
            if seen.insert(key) {
                queue.push(item);
            }
        }
        queue
    }
}

/// Computes the 100-point transparent 5-dimension cockpit Health Scorecard.
///
/// Every deducted point is accounted for in `deductions`, and each sub-score is clamped
/// to `[0, max_points]`. `total_score` always equals the exact sum of the 5 sub-scores.
#[must_use]
pub fn compute_health_scorecard(input: &HealthScoreInput) -> HealthScorecard {
    let mut deductions = Vec::new();

    // 1. Smoothness & Memory (25 pts)
    let mut smooth_deduct: u8 = 0;
    if let Some(ram_pct) = input.ram_available_pct {
        if ram_pct < 15.0 {
            let pts = 12;
            smooth_deduct = smooth_deduct.saturating_add(pts);
            deductions.push(ScoreDeductionItem {
                id: "smooth.ram_critical".to_owned(),
                dimension: ScoreDimension::SmoothnessMemory,
                points_deducted: pts,
                title_zh: "可用运行内存严重偏低".to_owned(),
                evidence: format!("当前可用 RAM 仅 {ram_pct:.1}% (< 15%)"),
                target_package: None,
                repair_action: Some("apply_tier_a_bloatware_freeze".to_owned()),
                safety_tier: RepairSafetyTier::Safe,
            });
        } else if ram_pct < 25.0 {
            let pts = 6;
            smooth_deduct = smooth_deduct.saturating_add(pts);
            deductions.push(ScoreDeductionItem {
                id: "smooth.ram_low".to_owned(),
                dimension: ScoreDimension::SmoothnessMemory,
                points_deducted: pts,
                title_zh: "可用运行内存偏紧".to_owned(),
                evidence: format!("当前可用 RAM 为 {ram_pct:.1}% (< 25%)"),
                target_package: None,
                repair_action: Some("apply_tier_a_bloatware_freeze".to_owned()),
                safety_tier: RepairSafetyTier::Safe,
            });
        }
    }
    if let Some(jank) = input.hwui_janky_pct
        && jank > 15.0
    {
        let pts = 8;
        smooth_deduct = smooth_deduct.saturating_add(pts);
        deductions.push(ScoreDeductionItem {
            id: "smooth.hwui_jank".to_owned(),
            dimension: ScoreDimension::SmoothnessMemory,
            points_deducted: pts,
            title_zh: "界面渲染掉帧率偏高".to_owned(),
            evidence: format!("实测 HWUI 掉帧率 {jank:.1}% (> 15%)"),
            target_package: None,
            repair_action: Some("set_animation_scale_0_5x".to_owned()),
            safety_tier: RepairSafetyTier::Safe,
        });
    }
    if input.cached_apps_freezer_enabled == Some(false) {
        let pts = 5;
        smooth_deduct = smooth_deduct.saturating_add(pts);
        deductions.push(ScoreDeductionItem {
            id: "smooth.freezer_off".to_owned(),
            dimension: ScoreDimension::SmoothnessMemory,
            points_deducted: pts,
            title_zh: "系统原生深度省电冻结未开启".to_owned(),
            evidence: "settings global cached_apps_freezer != enabled".to_owned(),
            target_package: None,
            repair_action: Some("enable_cached_apps_freezer".to_owned()),
            safety_tier: RepairSafetyTier::Safe,
        });
    }
    let smoothness_memory_score = ScoreDimension::SmoothnessMemory
        .max_points()
        .saturating_sub(smooth_deduct);

    // 2. Storage & Residue (20 pts)
    let mut storage_deduct: u8 = 0;
    if let Some(free_pct) = input.data_free_pct {
        if free_pct < 15.0 {
            let pts = 12;
            storage_deduct = storage_deduct.saturating_add(pts);
            deductions.push(ScoreDeductionItem {
                id: "storage.data_critical".to_owned(),
                dimension: ScoreDimension::StorageResidue,
                points_deducted: pts,
                title_zh: "车机 /data 存储余量不足 15%".to_owned(),
                evidence: format!("/data 剩余空间 {free_pct:.1}%，将阻断驻车 AOT 预编译"),
                target_package: None,
                repair_action: Some("clean_verified_duplicates_and_apks".to_owned()),
                safety_tier: RepairSafetyTier::Caution,
            });
        } else if free_pct < 25.0 {
            let pts = 5;
            storage_deduct = storage_deduct.saturating_add(pts);
            deductions.push(ScoreDeductionItem {
                id: "storage.data_warn".to_owned(),
                dimension: ScoreDimension::StorageResidue,
                points_deducted: pts,
                title_zh: "车机存储空间偏紧".to_owned(),
                evidence: format!("/data 剩余空间 {free_pct:.1}% (< 25%)"),
                target_package: None,
                repair_action: Some("clean_verified_duplicates_and_apks".to_owned()),
                safety_tier: RepairSafetyTier::Caution,
            });
        }
    }
    if input.recoverable_residue_mib >= 1024 {
        let pts = 8;
        storage_deduct = storage_deduct.saturating_add(pts);
        deductions.push(ScoreDeductionItem {
            id: "storage.residue_high".to_owned(),
            dimension: ScoreDimension::StorageResidue,
            points_deducted: pts,
            title_zh: "存在超过 1 GB 可回收重复文件或旧安装包".to_owned(),
            evidence: format!("可回收残留 {} MiB", input.recoverable_residue_mib),
            target_package: None,
            repair_action: Some("clean_verified_duplicates_and_apks".to_owned()),
            safety_tier: RepairSafetyTier::Safe,
        });
    } else if input.recoverable_residue_mib >= 256 {
        let pts = 4;
        storage_deduct = storage_deduct.saturating_add(pts);
        deductions.push(ScoreDeductionItem {
            id: "storage.residue_mid".to_owned(),
            dimension: ScoreDimension::StorageResidue,
            points_deducted: pts,
            title_zh: "存在可清理的重复文件或旧安装包".to_owned(),
            evidence: format!("可回收残留 {} MiB", input.recoverable_residue_mib),
            target_package: None,
            repair_action: Some("clean_verified_duplicates_and_apks".to_owned()),
            safety_tier: RepairSafetyTier::Safe,
        });
    }
    let storage_residue_score = ScoreDimension::StorageResidue
        .max_points()
        .saturating_sub(storage_deduct);

    // 3. Thermal State (15 pts)
    let mut thermal_deduct: u8 = 0;
    if let Some(status) = input.adpf_thermal_status {
        if status >= 3 {
            let pts = 10;
            thermal_deduct = thermal_deduct.saturating_add(pts);
            deductions.push(ScoreDeductionItem {
                id: "thermal.severe".to_owned(),
                dimension: ScoreDimension::ThermalState,
                points_deducted: pts,
                title_zh: "座舱芯片触发严重温控降频".to_owned(),
                evidence: format!("ADPF ThermalStatus={status} (>= SEVERE)"),
                target_package: None,
                repair_action: None,
                safety_tier: RepairSafetyTier::ManualOnly,
            });
        } else if status >= 1 {
            let pts = 4;
            thermal_deduct = thermal_deduct.saturating_add(pts);
            deductions.push(ScoreDeductionItem {
                id: "thermal.light_moderate".to_owned(),
                dimension: ScoreDimension::ThermalState,
                points_deducted: pts,
                title_zh: "座舱芯片处于轻中度温控状态".to_owned(),
                evidence: format!("ADPF ThermalStatus={status}"),
                target_package: None,
                repair_action: None,
                safety_tier: RepairSafetyTier::ManualOnly,
            });
        }
    }
    if let Some(soc_c) = input.soc_temp_c
        && soc_c >= 60.0
    {
        let pts = 5;
        thermal_deduct = thermal_deduct.saturating_add(pts);
        deductions.push(ScoreDeductionItem {
            id: "thermal.soc_hot".to_owned(),
            dimension: ScoreDimension::ThermalState,
            points_deducted: pts,
            title_zh: "SoC 实测温度偏高（暂停 AOT 编译）".to_owned(),
            evidence: format!("SoC 温度 {soc_c:.1}°C (>= 60°C)"),
            target_package: None,
            repair_action: None,
            safety_tier: RepairSafetyTier::ManualOnly,
        });
    }
    let thermal_state_score = ScoreDimension::ThermalState
        .max_points()
        .saturating_sub(thermal_deduct);

    // 4. 5G Traffic & Wakeup Hygiene (20 pts)
    let mut traffic_deduct: u8 = 0;
    if input.background_5g_mib >= 500 {
        let pts = 10;
        traffic_deduct = traffic_deduct.saturating_add(pts);
        deductions.push(ScoreDeductionItem {
            id: "traffic.5g_high".to_owned(),
            dimension: ScoreDimension::TrafficWakeup,
            points_deducted: pts,
            title_zh: "后台 5G 流量消耗异常偏高".to_owned(),
            evidence: format!("后台非核心应用消耗 {} MiB 车载 5G 流量", input.background_5g_mib),
            target_package: input.top_wakeup_package.clone(),
            repair_action: Some("apply_background_appops_ignore".to_owned()),
            safety_tier: RepairSafetyTier::Safe,
        });
    } else if input.background_5g_mib >= 100 {
        let pts = 5;
        traffic_deduct = traffic_deduct.saturating_add(pts);
        deductions.push(ScoreDeductionItem {
            id: "traffic.5g_moderate".to_owned(),
            dimension: ScoreDimension::TrafficWakeup,
            points_deducted: pts,
            title_zh: "后台存在持续 5G 流量偷跑".to_owned(),
            evidence: format!("后台消耗 {} MiB 车载 5G 流量", input.background_5g_mib),
            target_package: input.top_wakeup_package.clone(),
            repair_action: Some("apply_background_appops_ignore".to_owned()),
            safety_tier: RepairSafetyTier::Safe,
        });
    }
    if input.top_wakeup_count >= 100 {
        let pts = 10;
        traffic_deduct = traffic_deduct.saturating_add(pts);
        deductions.push(ScoreDeductionItem {
            id: "traffic.wakeups_high".to_owned(),
            dimension: ScoreDimension::TrafficWakeup,
            points_deducted: pts,
            title_zh: "存在高频后台唤醒应用".to_owned(),
            evidence: format!(
                "{} 累计触发 {} 次后台唤醒",
                input.top_wakeup_package.as_deref().unwrap_or("未知应用"),
                input.top_wakeup_count
            ),
            target_package: input.top_wakeup_package.clone(),
            repair_action: Some("apply_background_appops_ignore".to_owned()),
            safety_tier: RepairSafetyTier::Safe,
        });
    } else if input.top_wakeup_count >= 30 {
        let pts = 5;
        traffic_deduct = traffic_deduct.saturating_add(pts);
        deductions.push(ScoreDeductionItem {
            id: "traffic.wakeups_mid".to_owned(),
            dimension: ScoreDimension::TrafficWakeup,
            points_deducted: pts,
            title_zh: "检测到较频繁后台唤醒".to_owned(),
            evidence: format!(
                "{} 累计触发 {} 次后台唤醒",
                input.top_wakeup_package.as_deref().unwrap_or("未知应用"),
                input.top_wakeup_count
            ),
            target_package: input.top_wakeup_package.clone(),
            repair_action: Some("apply_background_appops_ignore".to_owned()),
            safety_tier: RepairSafetyTier::Safe,
        });
    }
    let traffic_wakeup_score = ScoreDimension::TrafficWakeup
        .max_points()
        .saturating_sub(traffic_deduct);

    // 5. OTA Readiness & Backup Integrity (20 pts)
    let mut ota_deduct: u8 = 0;
    if !input.has_current_ota_snapshot {
        let pts = 8;
        ota_deduct = ota_deduct.saturating_add(pts);
        deductions.push(ScoreDeductionItem {
            id: "ota.no_snapshot".to_owned(),
            dimension: ScoreDimension::OtaReadiness,
            points_deducted: pts,
            title_zh: "当前固件尚未建立 OTA 基线快照".to_owned(),
            evidence: "未检测到匹配当前固件版本的系统时光机快照".to_owned(),
            target_package: None,
            repair_action: Some("capture_ota_snapshot".to_owned()),
            safety_tier: RepairSafetyTier::Safe,
        });
    }
    if !input.rollback_journal_valid {
        let pts = 6;
        ota_deduct = ota_deduct.saturating_add(pts);
        deductions.push(ScoreDeductionItem {
            id: "ota.rollback_invalid".to_owned(),
            dimension: ScoreDimension::OtaReadiness,
            points_deducted: pts,
            title_zh: "rollback.txt 救砖脚本缺失或校验未通过".to_owned(),
            evidence: "rollback.txt SHA-256 校验未通过或文件不存在".to_owned(),
            target_package: None,
            repair_action: Some("rebuild_atomic_rollback_journal".to_owned()),
            safety_tier: RepairSafetyTier::Safe,
        });
    }
    if !input.audit_chain_valid {
        let pts = 6;
        ota_deduct = ota_deduct.saturating_add(pts);
        deductions.push(ScoreDeductionItem {
            id: "ota.audit_chain_broken".to_owned(),
            dimension: ScoreDimension::OtaReadiness,
            points_deducted: pts,
            title_zh: "操作审计哈希链校验异常".to_owned(),
            evidence: "audit_ledger SHA-256 完整性校验失败，请前往审计中心核验".to_owned(),
            target_package: None,
            repair_action: None,
            safety_tier: RepairSafetyTier::ManualOnly,
        });
    }
    let ota_readiness_score = ScoreDimension::OtaReadiness
        .max_points()
        .saturating_sub(ota_deduct);

    let total_score = smoothness_memory_score
        .saturating_add(storage_residue_score)
        .saturating_add(thermal_state_score)
        .saturating_add(traffic_wakeup_score)
        .saturating_add(ota_readiness_score);

    HealthScorecard {
        total_score,
        smoothness_memory_score,
        storage_residue_score,
        thermal_state_score,
        traffic_wakeup_score,
        ota_readiness_score,
        deductions,
    }
}

/// Per-package snapshot state captured before/after an official BYD OTA update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtaPackageState {
    pub package: String,
    pub version_code: i64,
    pub version_name: String,
    pub enabled: bool,
    pub appops_background_ignored: bool,
    pub permissions_granted: Vec<String>,
}

/// Point-in-time OTA system snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtaSnapshot {
    pub snapshot_id: String,
    pub firmware_version: String,
    pub created_utc_ms: i64,
    pub packages: Vec<OtaPackageState>,
}

/// Change details for a package present in both snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtaPackageChange {
    pub package: String,
    pub before: OtaPackageState,
    pub after: OtaPackageState,
    pub reset_reasons: Vec<String>,
}

/// Complete diff between two OTA snapshots (`before` -> `after`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtaSnapshotDiff {
    pub from_snapshot_id: String,
    pub to_snapshot_id: String,
    pub from_firmware: String,
    pub to_firmware: String,
    pub added: Vec<OtaPackageState>,
    pub removed: Vec<OtaPackageState>,
    pub upgraded: Vec<OtaPackageChange>,
    pub downgraded: Vec<OtaPackageChange>,
    pub state_or_permission_reset: Vec<OtaPackageChange>,
}

/// Computes added, removed, upgraded, downgraded, and permission/state-reset packages
/// between any two OTA snapshots.
#[must_use]
pub fn diff_ota_snapshots(before: &OtaSnapshot, after: &OtaSnapshot) -> OtaSnapshotDiff {
    let before_map: BTreeMap<&str, &OtaPackageState> = before
        .packages
        .iter()
        .map(|p| (p.package.as_str(), p))
        .collect();
    let after_map: BTreeMap<&str, &OtaPackageState> = after
        .packages
        .iter()
        .map(|p| (p.package.as_str(), p))
        .collect();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut upgraded = Vec::new();
    let mut downgraded = Vec::new();
    let mut state_or_permission_reset = Vec::new();

    for (pkg, &after_pkg) in &after_map {
        match before_map.get(pkg) {
            None => added.push(after_pkg.clone()),
            Some(&before_pkg) => {
                let mut reset_reasons = Vec::new();
                if before_pkg.enabled != after_pkg.enabled {
                    reset_reasons.push(format!(
                        "enabled_changed:{}->{}",
                        before_pkg.enabled, after_pkg.enabled
                    ));
                }
                if before_pkg.appops_background_ignored != after_pkg.appops_background_ignored {
                    reset_reasons.push(format!(
                        "appops_bg_ignored_changed:{}->{}",
                        before_pkg.appops_background_ignored, after_pkg.appops_background_ignored
                    ));
                }
                let prev_perms: BTreeSet<&str> =
                    before_pkg.permissions_granted.iter().map(String::as_str).collect();
                let next_perms: BTreeSet<&str> =
                    after_pkg.permissions_granted.iter().map(String::as_str).collect();
                for revoked in prev_perms.difference(&next_perms) {
                    reset_reasons.push(format!("permission_revoked:{revoked}"));
                }
                for granted in next_perms.difference(&prev_perms) {
                    reset_reasons.push(format!("permission_granted:{granted}"));
                }

                let change = OtaPackageChange {
                    package: (*pkg).to_owned(),
                    before: before_pkg.clone(),
                    after: after_pkg.clone(),
                    reset_reasons: reset_reasons.clone(),
                };

                if after_pkg.version_code > before_pkg.version_code {
                    upgraded.push(change.clone());
                } else if after_pkg.version_code < before_pkg.version_code {
                    downgraded.push(change.clone());
                }
                if !reset_reasons.is_empty() {
                    state_or_permission_reset.push(change);
                }
            }
        }
    }

    for (pkg, &before_pkg) in &before_map {
        if !after_map.contains_key(pkg) {
            removed.push(before_pkg.clone());
        }
    }

    OtaSnapshotDiff {
        from_snapshot_id: before.snapshot_id.clone(),
        to_snapshot_id: after.snapshot_id.clone(),
        from_firmware: before.firmware_version.clone(),
        to_firmware: after.firmware_version.clone(),
        added,
        removed,
        upgraded,
        downgraded,
        state_or_permission_reset,
    }
}
