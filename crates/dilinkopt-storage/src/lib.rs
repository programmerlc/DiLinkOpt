//! Persistence layer: SQLite WAL (`sqlite` feature), pure-Rust [`FileJournalStore`],
//! append-only SHA-256 hash-chained `audit_ledger`, 2PC power-loss transaction state,
//! self-upgrade What's New merger, OTA snapshots, `apk_audit_cache`, and POSIX 4-step
//! atomic `rollback.txt`.

mod file_store;
mod ledger;
mod models;
mod rollback;
#[cfg(feature = "sqlite")]
mod sqlite_store;
mod store;
mod whats_new;

use dilinkopt_log::LogModule;
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub use file_store::FileJournalStore;
pub use ledger::{ChainVerifierState, compute_entry_hash, diff_json_values};
pub use models::{
    ActorMode, ApkAuditCacheEntry, ApkFingerprint, AppMeta, AuditActionType,
    AuditChainVerification, AuditDiffField, AuditDiffKind, AuditEntry, AuditPage, AuditQueryFilter,
    ChainViolation, ChainViolationKind, ChangelogCategory, ChangelogItem, ChangelogRelease,
    InterruptedBatchReport, NewAuditEntry, OtaSnapshot, OtaSnapshotPackage, OtaSnapshotSummary,
    PendingSelfUpgrade, PendingWhatsNew, PrivilegeChannel, TxnBatch, TxnOperation, TxnState,
    TxnStatus, UpdateSourcePolicy, VerifyStatus,
};
pub use rollback::{
    RollbackFileContent, RollbackHeader, RollbackVerification, backup_path_for,
    parse_verified_rollback_file, verify_rollback_file, write_rollback_file,
};
#[cfg(feature = "sqlite")]
pub use sqlite_store::SqliteJournalStore;
pub use store::JournalStore;
pub use whats_new::compute_pending_whats_new;

/// Logging module tag for storage operations.
pub const LOG_MODULE: LogModule = LogModule::Core;

/// Deterministic genesis seed for the `audit_ledger` SHA-256 chain.
pub const AUDIT_GENESIS_SEED: &str = "DILINKOPT_AUDIT_GENESIS_V1|io.dilinkopt.car";

/// Current SQLite schema `PRAGMA user_version`.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Alias for [`CURRENT_SCHEMA_VERSION`].
pub const SCHEMA_VERSION: u32 = CURRENT_SCHEMA_VERSION;

/// Storage and ledger verification errors.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("I/O error in storage engine: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("audit chain integrity violation: {0}")]
    IntegrityViolation(String),
    #[error("database backend unavailable or failed: {0}")]
    Database(String),
    #[error("record not found: {0}")]
    NotFound(String),
    #[error("invalid storage input: {0}")]
    InvalidInput(String),
}

/// Computes the deterministic 64-char hex genesis hash for `audit_ledger`.
#[must_use]
pub fn genesis_hash_hex() -> String {
    let mut hasher = Sha256::new();
    hasher.update(AUDIT_GENESIS_SEED.as_bytes());
    hex::encode(hasher.finalize())
}

/// Generates a time-ordered UUIDv7 identifier for audit ledger entries.
#[must_use]
pub fn new_audit_id() -> String {
    Uuid::now_v7().to_string()
}

/// Returns whether the native SQLite (`rusqlite`) backend feature is compiled in.
#[must_use]
pub const fn sqlite_backend_enabled() -> bool {
    cfg!(feature = "sqlite")
}

/// Returns crate metadata version for diagnostics.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
