//! Storage abstraction trait implemented by both [`crate::FileJournalStore`] and
//! [`crate::SqliteJournalStore`] (under `--features sqlite`).

use crate::StorageError;
use crate::ledger::diff_json_values;
use crate::models::{
    ApkAuditCacheEntry, ApkFingerprint, AppMeta, AuditChainVerification, AuditDiffField,
    AuditEntry, AuditPage, AuditQueryFilter, InterruptedBatchReport, NewAuditEntry, OtaSnapshot,
    OtaSnapshotSummary, PendingSelfUpgrade, TxnBatch, TxnState, UpdateSourcePolicy,
};

/// Unified persistence contract for 2PC transactions, tamper-evident `audit_ledger`,
/// `app_meta` / self-upgrade state, OTA snapshots, and `apk_audit_cache`.
pub trait JournalStore: Send + Sync {
    /// Performs a fast startup health check (`PRAGMA quick_check(1)` on SQLite).
    fn quick_check(&self) -> Result<(), StorageError>;

    /// Returns the active persisted schema version (`PRAGMA user_version`).
    fn schema_version(&self) -> Result<u32, StorageError>;

    // --- app_meta & Self-Upgrade ---

    /// Loads current application metadata (`app_meta`).
    fn get_app_meta(&self) -> Result<AppMeta, StorageError>;

    /// Persists `last_seen_version_code` after What's New acknowledgement or fresh install.
    fn set_last_seen_version_code(&self, version_code: u32) -> Result<(), StorageError>;

    /// Persists 3-source staggered update policy and user GitHub mirror JSON array.
    fn set_update_source_config(
        &self,
        policy: UpdateSourcePolicy,
        mirrors_json: &str,
    ) -> Result<(), StorageError>;

    /// Sets or clears `pending_self_upgrade` fence metadata.
    fn set_pending_self_upgrade(
        &self,
        pending: Option<&PendingSelfUpgrade>,
    ) -> Result<(), StorageError>;

    /// Pre-commit self-upgrade fence (§3.3.1): flushes/truncates WAL and writes `pending_self_upgrade`.
    fn prepare_for_self_upgrade(
        &self,
        pending: &PendingSelfUpgrade,
    ) -> Result<(), StorageError>;

    // --- 2-Phase Power-Loss Transaction Engine ---

    /// Persists a new 2PC transaction batch and all its operations durably before execution.
    fn create_txn_batch(&self, batch: &TxnBatch) -> Result<(), StorageError>;

    /// Transitions the batch-level [`TxnState`].
    fn update_txn_batch_state(
        &self,
        batch_id: &str,
        state: TxnState,
        updated_utc_ms: i64,
    ) -> Result<(), StorageError>;

    /// Transitions an individual operation's [`TxnState`] and optional `after_json`/error.
    fn update_txn_operation_state(
        &self,
        batch_id: &str,
        op_id: &str,
        state: TxnState,
        after_json: Option<&str>,
        error_message: Option<&str>,
        updated_utc_ms: i64,
    ) -> Result<(), StorageError>;

    /// Fetches a persisted transaction batch by ID.
    fn get_txn_batch(&self, batch_id: &str) -> Result<Option<TxnBatch>, StorageError>;

    /// Crash-recovery detector run on cold start: transitions any stale `Executing` batches/ops
    /// to `Interrupted` and returns all batches requiring reconciliation or resume.
    fn detect_interrupted_batches(&self) -> Result<Vec<InterruptedBatchReport>, StorageError>;

    // --- Immutable Append-Only Hash-Chained audit_ledger ---

    /// Atomically appends a new row to `audit_ledger` with monotonic `seq_no` and SHA-256 chain link.
    fn append_audit_entry(&self, entry: NewAuditEntry) -> Result<AuditEntry, StorageError>;

    /// Looks up a single `audit_ledger` entry by its `audit_id`.
    fn get_audit_entry(&self, audit_id: &str) -> Result<Option<AuditEntry>, StorageError>;

    /// Executes a multi-filter, keyset-paginated (`seq_no DESC`) query on `audit_ledger`.
    fn query_audit_ledger(&self, filter: &AuditQueryFilter) -> Result<AuditPage, StorageError>;

    /// Performs a streaming O(1)-RAM cryptographic & sequence integrity check across the full chain.
    fn verify_audit_chain(&self) -> Result<AuditChainVerification, StorageError>;

    /// Computes a structural field-by-field diff of `before_json` vs `after_json` for an audit entry.
    fn diff_audit_entry(&self, audit_id: &str) -> Result<Vec<AuditDiffField>, StorageError> {
        let entry = self
            .get_audit_entry(audit_id)?
            .ok_or_else(|| StorageError::NotFound(format!("audit entry not found: {audit_id}")))?;
        diff_json_values(&entry.before_json, &entry.after_json)
    }

    // --- OTA Snapshots ---

    /// Persists an OTA baseline/timeline snapshot and its package states.
    fn save_ota_snapshot(&self, snapshot: &OtaSnapshot) -> Result<(), StorageError>;

    /// Loads a full OTA snapshot by ID.
    fn get_ota_snapshot(&self, snapshot_id: &str) -> Result<Option<OtaSnapshot>, StorageError>;

    /// Lists all saved OTA snapshot summaries ordered newest-first.
    fn list_ota_snapshots(&self) -> Result<Vec<OtaSnapshotSummary>, StorageError>;

    // --- apk_audit_cache Incremental Fingerprint Store ---

    /// Returns cached APK audit JSON iff ALL 5 fingerprint fields match exactly.
    fn get_apk_audit_cache(
        &self,
        fingerprint: &ApkFingerprint,
    ) -> Result<Option<ApkAuditCacheEntry>, StorageError>;

    /// Inserts or replaces an incremental `apk_audit_cache` entry for `entry.fingerprint.package_name`.
    fn put_apk_audit_cache(&self, entry: &ApkAuditCacheEntry) -> Result<(), StorageError>;

    /// Removes the cached entry for `package_name`, returning `true` if one existed.
    fn invalidate_apk_audit_cache(&self, package_name: &str) -> Result<bool, StorageError>;
}
