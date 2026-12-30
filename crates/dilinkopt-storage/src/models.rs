//! Rich domain models for 2PC transactions, 17-column hash-chained `audit_ledger`,
//! self-upgrade `app_meta` / What's New, OTA snapshots, and `apk_audit_cache`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::StorageError;

/// Two-phase commit transaction state for power-loss recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxnState {
    Pending,
    Executing,
    Verified,
    FailedIsolated,
    Interrupted,
    ReconciledVerified,
    RolledBack,
}

/// Alias for [`TxnState`] matching the transaction status terminology in the design spec.
pub type TxnStatus = TxnState;

impl TxnState {
    /// Returns the canonical SQL/wire string representation.
    #[must_use]
    pub const fn as_sql_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Executing => "EXECUTING",
            Self::Verified => "VERIFIED",
            Self::FailedIsolated => "FAILED_ISOLATED",
            Self::Interrupted => "INTERRUPTED",
            Self::ReconciledVerified => "RECONCILED_VERIFIED",
            Self::RolledBack => "ROLLED_BACK",
        }
    }

    /// Parses a [`TxnState`] from its canonical SQL/wire string.
    pub fn from_sql_str(s: &str) -> Result<Self, StorageError> {
        match s {
            "PENDING" => Ok(Self::Pending),
            "EXECUTING" => Ok(Self::Executing),
            "VERIFIED" => Ok(Self::Verified),
            "FAILED_ISOLATED" => Ok(Self::FailedIsolated),
            "INTERRUPTED" => Ok(Self::Interrupted),
            "RECONCILED_VERIFIED" => Ok(Self::ReconciledVerified),
            "ROLLED_BACK" => Ok(Self::RolledBack),
            other => Err(StorageError::Database(format!("unknown TxnState: {other}"))),
        }
    }
}

/// Single operation within a 2PC transaction batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxnOperation {
    pub op_id: String,
    pub batch_id: String,
    pub seq_index: u32,
    pub action_type: AuditActionType,
    pub target: String,
    pub command_summary: String,
    pub rollback_cmd: Option<String>,
    pub state: TxnState,
    pub before_json: String,
    pub after_json: String,
    pub error_message: Option<String>,
    pub updated_utc_ms: i64,
}

/// Two-phase commit transaction batch persisted prior to execution for power-loss safety.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxnBatch {
    pub batch_id: String,
    pub session_id: String,
    pub title: String,
    pub active_uid: i32,
    pub state: TxnState,
    pub created_utc_ms: i64,
    pub updated_utc_ms: i64,
    pub operations: Vec<TxnOperation>,
}

/// Crash-recovery summary returned by [`crate::JournalStore::detect_interrupted_batches`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterruptedBatchReport {
    pub batch: TxnBatch,
    /// Operations that were in-flight when power loss / process death occurred.
    pub interrupted_ops: Vec<TxnOperation>,
    /// Remaining operations that had not yet started.
    pub pending_ops: Vec<TxnOperation>,
}

/// Actor UI/execution mode stored in `audit_ledger.actor_mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActorMode {
    PlainUi,
    GeekUi,
    ScenarioPack,
    Cli,
    AutoWatchdog,
    PowerRecovery,
}

impl ActorMode {
    #[must_use]
    pub const fn as_sql_str(self) -> &'static str {
        match self {
            Self::PlainUi => "PLAIN_UI",
            Self::GeekUi => "GEEK_UI",
            Self::ScenarioPack => "SCENARIO_PACK",
            Self::Cli => "CLI",
            Self::AutoWatchdog => "AUTO_WATCHDOG",
            Self::PowerRecovery => "POWER_RECOVERY",
        }
    }

    pub fn from_sql_str(s: &str) -> Result<Self, StorageError> {
        match s {
            "PLAIN_UI" => Ok(Self::PlainUi),
            "GEEK_UI" => Ok(Self::GeekUi),
            "SCENARIO_PACK" => Ok(Self::ScenarioPack),
            "CLI" => Ok(Self::Cli),
            "AUTO_WATCHDOG" => Ok(Self::AutoWatchdog),
            "POWER_RECOVERY" => Ok(Self::PowerRecovery),
            other => Err(StorageError::Database(format!("unknown actor_mode: {other}"))),
        }
    }
}

/// Action category stored in `audit_ledger.action_type` (all 17 §6 spec values).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuditActionType {
    TierADisable,
    TierBDebloat,
    EnableRestore,
    AppopsSet,
    StandbyBucket,
    SettingsPut,
    WmDensity,
    AotCompile,
    CleanerDelete,
    ApkInstall,
    OtaRestore,
    EcosystemHeal,
    ClubProfileApply,
    RollbackSingle,
    ExportBlackbox,
    SelfUpgrade,
    ChainVerify,
}

impl AuditActionType {
    #[must_use]
    pub const fn as_sql_str(self) -> &'static str {
        match self {
            Self::TierADisable => "TIER_A_DISABLE",
            Self::TierBDebloat => "TIER_B_DEBLOAT",
            Self::EnableRestore => "ENABLE_RESTORE",
            Self::AppopsSet => "APPOPS_SET",
            Self::StandbyBucket => "STANDBY_BUCKET",
            Self::SettingsPut => "SETTINGS_PUT",
            Self::WmDensity => "WM_DENSITY",
            Self::AotCompile => "AOT_COMPILE",
            Self::CleanerDelete => "CLEANER_DELETE",
            Self::ApkInstall => "APK_INSTALL",
            Self::OtaRestore => "OTA_RESTORE",
            Self::EcosystemHeal => "ECOSYSTEM_HEAL",
            Self::ClubProfileApply => "CLUB_PROFILE_APPLY",
            Self::RollbackSingle => "ROLLBACK_SINGLE",
            Self::ExportBlackbox => "EXPORT_BLACKBOX",
            Self::SelfUpgrade => "SELF_UPGRADE",
            Self::ChainVerify => "CHAIN_VERIFY",
        }
    }

    pub fn from_sql_str(s: &str) -> Result<Self, StorageError> {
        match s {
            "TIER_A_DISABLE" => Ok(Self::TierADisable),
            "TIER_B_DEBLOAT" => Ok(Self::TierBDebloat),
            "ENABLE_RESTORE" => Ok(Self::EnableRestore),
            "APPOPS_SET" => Ok(Self::AppopsSet),
            "STANDBY_BUCKET" => Ok(Self::StandbyBucket),
            "SETTINGS_PUT" => Ok(Self::SettingsPut),
            "WM_DENSITY" => Ok(Self::WmDensity),
            "AOT_COMPILE" => Ok(Self::AotCompile),
            "CLEANER_DELETE" => Ok(Self::CleanerDelete),
            "APK_INSTALL" => Ok(Self::ApkInstall),
            "OTA_RESTORE" => Ok(Self::OtaRestore),
            "ECOSYSTEM_HEAL" => Ok(Self::EcosystemHeal),
            "CLUB_PROFILE_APPLY" => Ok(Self::ClubProfileApply),
            "ROLLBACK_SINGLE" => Ok(Self::RollbackSingle),
            "EXPORT_BLACKBOX" => Ok(Self::ExportBlackbox),
            "SELF_UPGRADE" => Ok(Self::SelfUpgrade),
            "CHAIN_VERIFY" => Ok(Self::ChainVerify),
            other => Err(StorageError::Database(format!("unknown action_type: {other}"))),
        }
    }
}

/// Execution privilege channel stored in `audit_ledger.privilege_channel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrivilegeChannel {
    ZeroPerm,
    ShizukuUid2000,
    LibadbUid2000,
    CliAdb,
}

impl PrivilegeChannel {
    #[must_use]
    pub const fn as_sql_str(self) -> &'static str {
        match self {
            Self::ZeroPerm => "ZERO_PERM",
            Self::ShizukuUid2000 => "SHIZUKU_UID2000",
            Self::LibadbUid2000 => "LIBADB_UID2000",
            Self::CliAdb => "CLI_ADB",
        }
    }

    pub fn from_sql_str(s: &str) -> Result<Self, StorageError> {
        match s {
            "ZERO_PERM" => Ok(Self::ZeroPerm),
            "SHIZUKU_UID2000" => Ok(Self::ShizukuUid2000),
            "LIBADB_UID2000" => Ok(Self::LibadbUid2000),
            "CLI_ADB" => Ok(Self::CliAdb),
            other => Err(StorageError::Database(format!(
                "unknown privilege_channel: {other}"
            ))),
        }
    }
}

/// Final verification status stored in `audit_ledger.verify_status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VerifyStatus {
    Verified,
    FailedIsolated,
    Interrupted,
    ReconciledVerified,
    RolledBack,
    AutoReverted,
    DryRunOnly,
}

impl VerifyStatus {
    #[must_use]
    pub const fn as_sql_str(self) -> &'static str {
        match self {
            Self::Verified => "VERIFIED",
            Self::FailedIsolated => "FAILED_ISOLATED",
            Self::Interrupted => "INTERRUPTED",
            Self::ReconciledVerified => "RECONCILED_VERIFIED",
            Self::RolledBack => "ROLLED_BACK",
            Self::AutoReverted => "AUTO_REVERTED",
            Self::DryRunOnly => "DRY_RUN_ONLY",
        }
    }

    pub fn from_sql_str(s: &str) -> Result<Self, StorageError> {
        match s {
            "VERIFIED" => Ok(Self::Verified),
            "FAILED_ISOLATED" => Ok(Self::FailedIsolated),
            "INTERRUPTED" => Ok(Self::Interrupted),
            "RECONCILED_VERIFIED" => Ok(Self::ReconciledVerified),
            "ROLLED_BACK" => Ok(Self::RolledBack),
            "AUTO_REVERTED" => Ok(Self::AutoReverted),
            "DRY_RUN_ONLY" => Ok(Self::DryRunOnly),
            other => Err(StorageError::Database(format!(
                "unknown verify_status: {other}"
            ))),
        }
    }
}

/// Payload used to append a new immutable entry to `audit_ledger`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewAuditEntry {
    /// Optional explicit UUIDv7; when `None`, generated via [`crate::new_audit_id`].
    pub audit_id: Option<String>,
    pub ts_utc_ms: i64,
    pub session_id: String,
    pub actor_mode: ActorMode,
    pub action_type: AuditActionType,
    pub target: String,
    pub privilege_channel: PrivilegeChannel,
    pub active_uid: i32,
    pub command_summary: String,
    pub before_json: String,
    pub after_json: String,
    pub verify_status: VerifyStatus,
    pub duration_ms: i64,
    pub rollback_cmd: Option<String>,
}

/// Complete 17-column immutable `audit_ledger` row matching spec §6.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub audit_id: String,
    pub seq_no: i64,
    pub ts_utc_ms: i64,
    pub session_id: String,
    pub actor_mode: ActorMode,
    pub action_type: AuditActionType,
    pub target: String,
    pub privilege_channel: PrivilegeChannel,
    pub active_uid: i32,
    pub command_summary: String,
    pub before_json: String,
    pub after_json: String,
    pub verify_status: VerifyStatus,
    pub duration_ms: i64,
    pub rollback_cmd: Option<String>,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Multi-filter keyset-paginated query for `audit_ledger`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditQueryFilter {
    pub action_types: Option<Vec<AuditActionType>>,
    pub verify_statuses: Option<Vec<VerifyStatus>>,
    pub target_contains: Option<String>,
    pub session_id: Option<String>,
    pub since_utc_ms: Option<i64>,
    pub until_utc_ms: Option<i64>,
    pub keyword: Option<String>,
    /// Keyset pagination cursor: only return entries with `seq_no < before_seq_no`.
    pub before_seq_no: Option<i64>,
    /// Maximum entries returned per page (default 32).
    pub limit: usize,
}

impl Default for AuditQueryFilter {
    fn default() -> Self {
        Self {
            action_types: None,
            verify_statuses: None,
            target_contains: None,
            session_id: None,
            since_utc_ms: None,
            until_utc_ms: None,
            keyword: None,
            before_seq_no: None,
            limit: 32,
        }
    }
}

/// Paginated `audit_ledger` query result ordered newest-first (`seq_no DESC`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditPage {
    pub entries: Vec<AuditEntry>,
    pub next_before_seq_no: Option<i64>,
    pub has_more: bool,
    pub total_matched: u64,
}

/// Kind of structural difference between `before_json` and `after_json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditDiffKind {
    Added,
    Removed,
    Changed,
}

/// Single flattened field difference produced by `diff_audit_entry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditDiffField {
    pub path: String,
    pub before: Option<String>,
    pub after: Option<String>,
    pub kind: AuditDiffKind,
}

/// Type of cryptographic or sequence integrity failure in `audit_ledger`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChainViolationKind {
    SequenceGap,
    PrevHashMismatch,
    HashMismatch,
}

impl ChainViolationKind {
    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::SequenceGap => "SEQUENCE_GAP",
            Self::PrevHashMismatch => "PREV_HASH_MISMATCH",
            Self::HashMismatch => "HASH_MISMATCH",
        }
    }
}

/// Single integrity defect found while streaming-verifying `audit_ledger`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainViolation {
    pub seq_no: i64,
    pub audit_id: String,
    pub kind: ChainViolationKind,
    pub expected: String,
    pub actual: String,
}

/// Aggregate result of streaming O(1)-RAM `verify_audit_chain()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainVerification {
    pub valid: bool,
    pub checked_entries: u64,
    pub head_seq_no: i64,
    pub head_hash: String,
    pub violations: Vec<ChainViolation>,
}

/// Three-source staggered release resolution policy stored in `app_meta`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum UpdateSourcePolicy {
    #[default]
    StaggeredGithubFirst,
    MirrorFirst5G,
    StrictSequential,
}

impl UpdateSourcePolicy {
    #[must_use]
    pub const fn as_sql_str(self) -> &'static str {
        match self {
            Self::StaggeredGithubFirst => "STAGGERED_GITHUB_FIRST",
            Self::MirrorFirst5G => "MIRROR_FIRST_5G",
            Self::StrictSequential => "STRICT_SEQUENTIAL",
        }
    }

    pub fn from_sql_str(s: &str) -> Result<Self, StorageError> {
        match s {
            "STAGGERED_GITHUB_FIRST" => Ok(Self::StaggeredGithubFirst),
            "MIRROR_FIRST_5G" => Ok(Self::MirrorFirst5G),
            "STRICT_SEQUENTIAL" => Ok(Self::StrictSequential),
            other => Err(StorageError::Database(format!(
                "unknown update_source_policy: {other}"
            ))),
        }
    }
}

/// Fence record written before self-upgrade `Session.commit()` to reconcile on next cold start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSelfUpgrade {
    pub target_version_code: u32,
    pub target_version_name: String,
    pub apk_path: String,
    pub expected_sha256: String,
    pub initiated_utc_ms: i64,
}

/// Persistent application metadata (`app_meta`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppMeta {
    pub schema_version: u32,
    pub last_seen_version_code: u32,
    pub update_source_policy: UpdateSourcePolicy,
    pub update_github_mirrors_json: String,
    pub pending_self_upgrade: Option<PendingSelfUpgrade>,
    pub extra: BTreeMap<String, String>,
}

impl Default for AppMeta {
    fn default() -> Self {
        Self {
            schema_version: crate::CURRENT_SCHEMA_VERSION,
            last_seen_version_code: 0,
            update_source_policy: UpdateSourcePolicy::StaggeredGithubFirst,
            update_github_mirrors_json: "[]".to_owned(),
            pending_self_upgrade: None,
            extra: BTreeMap::new(),
        }
    }
}

/// Category of an entry in the offline changelog (`assets/changelog_zh.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChangelogCategory {
    Feature,
    Optimization,
    SecurityFix,
}

/// Single release note item with Plain-UI and Geek-UI dual copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangelogItem {
    pub category: ChangelogCategory,
    pub plain_text: String,
    pub geek_text: String,
}

/// One release record in the offline changelog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangelogRelease {
    pub version_code: u32,
    pub version_name: String,
    pub release_date: String,
    pub items: Vec<ChangelogItem>,
}

/// Multi-version merged What's New payload computed on upgrade cold start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingWhatsNew {
    pub from_version_code: u32,
    pub to_version_code: u32,
    /// Intermediate releases sorted newest-first (reverse chronological order).
    pub releases: Vec<ChangelogRelease>,
    pub merged_features: Vec<ChangelogItem>,
    pub merged_optimizations: Vec<ChangelogItem>,
    pub merged_security_fixes: Vec<ChangelogItem>,
}

/// Captured package state inside an OTA snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtaSnapshotPackage {
    pub package_name: String,
    pub version_code: i64,
    pub enabled: bool,
    pub is_system: bool,
    pub is_updated_system: bool,
    pub appops_summary: String,
    pub standby_bucket: Option<String>,
}

/// Full OTA baseline / timeline snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtaSnapshot {
    pub snapshot_id: String,
    pub label: String,
    pub firmware_version: String,
    pub active_uid: i32,
    pub created_utc_ms: i64,
    pub packages: Vec<OtaSnapshotPackage>,
}

/// Lightweight metadata summary for listing OTA snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtaSnapshotSummary {
    pub snapshot_id: String,
    pub label: String,
    pub firmware_version: String,
    pub active_uid: i32,
    pub created_utc_ms: i64,
    pub package_count: usize,
}

/// 5-tuple incremental cache fingerprint for `apk_audit_cache`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApkFingerprint {
    pub package_name: String,
    pub source_dir: String,
    pub version_code: i64,
    pub last_update_time: i64,
    pub apk_size: u64,
}

/// Cached APK audit payload keyed by [`ApkFingerprint`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApkAuditCacheEntry {
    pub fingerprint: ApkFingerprint,
    pub audit_json: String,
    pub cached_utc_ms: i64,
}
