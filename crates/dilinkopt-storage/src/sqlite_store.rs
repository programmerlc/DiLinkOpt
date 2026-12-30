//! SQLite WAL (`rusqlite 0.44`) [`JournalStore`] implementation behind `#[cfg(feature = "sqlite")]`.
//!
//! Implements §4.3 & §6:
//! - `PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA quick_check(1);`
//! - Exact 17-column `audit_ledger` DDL + `BEFORE UPDATE`/`BEFORE DELETE` abort triggers + 5 indexes
//! - `BEGIN IMMEDIATE` strictly monotonic `seq_no` SHA-256 hash chaining
//! - Streaming 256-row O(1)-RAM `verify_audit_chain()`
//! - `PRAGMA wal_checkpoint(TRUNCATE)` pre-upgrade fence & `PRAGMA user_version` forward migration
//!   with atomic `.pre_upgrade_vN.bak` hot backup and automatic restore on failure.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::ledger::{ChainVerifierState, compute_entry_hash, matches_audit_filter};
use crate::models::{
    ActorMode, ApkAuditCacheEntry, ApkFingerprint, AppMeta, AuditActionType,
    AuditChainVerification, AuditEntry, AuditPage, AuditQueryFilter, InterruptedBatchReport,
    NewAuditEntry, OtaSnapshot, OtaSnapshotPackage, OtaSnapshotSummary, PendingSelfUpgrade,
    PrivilegeChannel, TxnBatch, TxnOperation, TxnState, UpdateSourcePolicy, VerifyStatus,
};
use crate::rollback::copy_synced;
use crate::store::JournalStore;
use crate::{CURRENT_SCHEMA_VERSION, StorageError, genesis_hash_hex, new_audit_id};

const META_KEY_LAST_SEEN_VERSION: &str = "last_seen_version_code";
const META_KEY_UPDATE_POLICY: &str = "update_source_policy";
const META_KEY_UPDATE_MIRRORS: &str = "update_github_mirrors_json";
const META_KEY_PENDING_UPGRADE: &str = "pending_self_upgrade";

const VERIFY_BATCH_SIZE: i64 = 256;

const SCHEMA_V1_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS app_meta (
    meta_key   TEXT PRIMARY KEY,
    meta_value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS txn_batches (
    batch_id       TEXT PRIMARY KEY,
    session_id     TEXT NOT NULL,
    title          TEXT NOT NULL,
    active_uid     INTEGER NOT NULL,
    state          TEXT NOT NULL,
    created_utc_ms INTEGER NOT NULL,
    updated_utc_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS txn_operations (
    op_id           TEXT PRIMARY KEY,
    batch_id        TEXT NOT NULL REFERENCES txn_batches(batch_id) ON DELETE CASCADE,
    seq_index       INTEGER NOT NULL,
    action_type     TEXT NOT NULL,
    target          TEXT NOT NULL,
    command_summary TEXT NOT NULL,
    rollback_cmd    TEXT,
    state           TEXT NOT NULL,
    before_json     TEXT NOT NULL,
    after_json      TEXT NOT NULL,
    error_message   TEXT,
    updated_utc_ms  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_txn_ops_batch ON txn_operations (batch_id, seq_index ASC);

CREATE TABLE IF NOT EXISTS audit_ledger (
    audit_id          TEXT    PRIMARY KEY,
    seq_no            INTEGER NOT NULL UNIQUE,
    ts_utc_ms         INTEGER NOT NULL,
    session_id        TEXT    NOT NULL,
    actor_mode        TEXT    NOT NULL CHECK (actor_mode IN ('PLAIN_UI','GEEK_UI','SCENARIO_PACK','CLI','AUTO_WATCHDOG','POWER_RECOVERY')),
    action_type       TEXT    NOT NULL CHECK (action_type IN (
                          'TIER_A_DISABLE','TIER_B_DEBLOAT','ENABLE_RESTORE','APPOPS_SET','STANDBY_BUCKET',
                          'SETTINGS_PUT','WM_DENSITY','AOT_COMPILE','CLEANER_DELETE','APK_INSTALL',
                          'OTA_RESTORE','ECOSYSTEM_HEAL','CLUB_PROFILE_APPLY','ROLLBACK_SINGLE',
                          'EXPORT_BLACKBOX','SELF_UPGRADE','CHAIN_VERIFY'
                      )),
    target            TEXT    NOT NULL,
    privilege_channel TEXT    NOT NULL CHECK (privilege_channel IN ('ZERO_PERM','SHIZUKU_UID2000','LIBADB_UID2000','CLI_ADB')),
    active_uid        INTEGER NOT NULL,
    command_summary   TEXT    NOT NULL,
    before_json       TEXT    NOT NULL,
    after_json        TEXT    NOT NULL,
    verify_status     TEXT    NOT NULL CHECK (verify_status IN ('VERIFIED','FAILED_ISOLATED','INTERRUPTED','RECONCILED_VERIFIED','ROLLED_BACK','AUTO_REVERTED','DRY_RUN_ONLY')),
    duration_ms       INTEGER NOT NULL CHECK (duration_ms >= 0),
    rollback_cmd      TEXT,
    prev_hash         TEXT    NOT NULL CHECK (length(prev_hash) = 64),
    entry_hash        TEXT    NOT NULL CHECK (length(entry_hash) = 64)
);

CREATE TRIGGER IF NOT EXISTS trg_audit_ledger_no_update BEFORE UPDATE ON audit_ledger
BEGIN SELECT RAISE(ABORT, 'E_AUDIT_IMMUTABLE: audit_ledger is append-only'); END;

CREATE TRIGGER IF NOT EXISTS trg_audit_ledger_no_delete BEFORE DELETE ON audit_ledger
BEGIN SELECT RAISE(ABORT, 'E_AUDIT_IMMUTABLE: audit_ledger cannot be deleted row-by-row'); END;

CREATE INDEX IF NOT EXISTS idx_audit_ts_seq    ON audit_ledger (ts_utc_ms DESC, seq_no DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action_ts ON audit_ledger (action_type, ts_utc_ms DESC);
CREATE INDEX IF NOT EXISTS idx_audit_target_ts ON audit_ledger (target, ts_utc_ms DESC);
CREATE INDEX IF NOT EXISTS idx_audit_status_ts ON audit_ledger (verify_status, ts_utc_ms DESC);
CREATE INDEX IF NOT EXISTS idx_audit_session   ON audit_ledger (session_id, seq_no ASC);

CREATE TABLE IF NOT EXISTS ota_snapshots (
    snapshot_id      TEXT PRIMARY KEY,
    label            TEXT NOT NULL,
    firmware_version TEXT NOT NULL,
    active_uid       INTEGER NOT NULL,
    created_utc_ms   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ota_snapshot_packages (
    snapshot_id       TEXT NOT NULL REFERENCES ota_snapshots(snapshot_id) ON DELETE CASCADE,
    package_name      TEXT NOT NULL,
    version_code      INTEGER NOT NULL,
    enabled           INTEGER NOT NULL,
    is_system         INTEGER NOT NULL,
    is_updated_system INTEGER NOT NULL,
    appops_summary    TEXT NOT NULL,
    standby_bucket    TEXT,
    PRIMARY KEY (snapshot_id, package_name)
);

CREATE TABLE IF NOT EXISTS apk_audit_cache (
    package_name     TEXT PRIMARY KEY,
    source_dir       TEXT NOT NULL,
    version_code     INTEGER NOT NULL,
    last_update_time INTEGER NOT NULL,
    apk_size         INTEGER NOT NULL,
    audit_json       TEXT NOT NULL,
    cached_utc_ms    INTEGER NOT NULL
);
"#;

/// SQLite WAL-backed [`JournalStore`] enforcing `BEFORE UPDATE`/`BEFORE DELETE` immutability triggers.
pub struct SqliteJournalStore {
    db_path: PathBuf,
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for SqliteJournalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteJournalStore")
            .field("db_path", &self.db_path)
            .finish_non_exhaustive()
    }
}

impl SqliteJournalStore {
    /// Opens or creates the SQLite WAL database at `db_path`, runs `PRAGMA quick_check(1)`,
    /// and applies transactional forward `PRAGMA user_version` migrations with `.pre_upgrade_vN.bak`.
    pub fn open(db_path: impl Into<PathBuf>) -> Result<Self, StorageError> {
        let db_path = db_path.into();
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let mut conn = Connection::open(&db_path).map_err(map_sql_err)?;
        configure_connection(&conn)?;
        run_quick_check(&conn)?;

        let existing_version = read_user_version(&conn)?;
        if existing_version > CURRENT_SCHEMA_VERSION {
            return Err(StorageError::Database(format!(
                "unsupported future SQLite user_version {existing_version} (current {CURRENT_SCHEMA_VERSION})"
            )));
        }

        if existing_version == 0 {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql_err)?;
            tx.execute_batch(SCHEMA_V1_DDL).map_err(map_sql_err)?;
            tx.pragma_update(None, "user_version", CURRENT_SCHEMA_VERSION)
                .map_err(map_sql_err)?;
            tx.commit().map_err(map_sql_err)?;
        } else if existing_version < CURRENT_SCHEMA_VERSION {
            conn = migrate_sqlite_with_backup(
                &db_path,
                conn,
                existing_version,
                CURRENT_SCHEMA_VERSION,
                |tx| {
                    tx.execute_batch(SCHEMA_V1_DDL).map_err(map_sql_err)?;
                    Ok(())
                },
            )?;
        }

        Ok(Self {
            db_path,
            conn: Mutex::new(conn),
        })
    }

    /// Returns the filesystem path to the SQLite database file.
    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Executes a transactional forward migration to `target_version` with an atomic
    /// `.pre_upgrade_vN.bak` hot backup and automatic restore if `migrate_sql` fails.
    pub fn migrate_forward<F>(
        &self,
        target_version: u32,
        migrate_sql: F,
    ) -> Result<PathBuf, StorageError>
    where
        F: FnOnce(&rusqlite::Transaction<'_>) -> Result<(), StorageError>,
    {
        let mut guard = self.lock_conn()?;
        let old_v = read_user_version(&guard)?;
        if target_version <= old_v {
            return Err(StorageError::InvalidInput(format!(
                "forward migration requires target_version ({target_version}) > current ({old_v})"
            )));
        }

        wal_checkpoint_truncate(&guard)?;
        let bak_path = pre_upgrade_backup_path(&self.db_path, old_v);
        copy_synced(&self.db_path, &bak_path)?;

        let migration_result: Result<(), StorageError> = (|| {
            let tx = guard
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql_err)?;
            migrate_sql(&tx)?;
            tx.pragma_update(None, "user_version", target_version)
                .map_err(map_sql_err)?;
            tx.commit().map_err(map_sql_err)?;
            Ok(())
        })();

        if let Err(err) = migration_result {
            // Release live DB handles and clear WAL/SHM sidecars before restoring backup.
            if let Ok(dummy) = Connection::open_in_memory() {
                *guard = dummy;
            }
            let _ = remove_wal_sidecars(&self.db_path);
            let _ = copy_synced(&bak_path, &self.db_path);
            let restored = Connection::open(&self.db_path).map_err(map_sql_err)?;
            configure_connection(&restored)?;
            *guard = restored;
            return Err(err);
        }

        Ok(bak_path)
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StorageError> {
        self.conn
            .lock()
            .map_err(|_| StorageError::Database("sqlite mutex poisoned".to_owned()))
    }
}

impl JournalStore for SqliteJournalStore {
    fn quick_check(&self) -> Result<(), StorageError> {
        let conn = self.lock_conn()?;
        run_quick_check(&conn)
    }

    fn schema_version(&self) -> Result<u32, StorageError> {
        let conn = self.lock_conn()?;
        read_user_version(&conn)
    }

    fn get_app_meta(&self) -> Result<AppMeta, StorageError> {
        let conn = self.lock_conn()?;
        let schema_version = read_user_version(&conn)?;
        let mut stmt = conn
            .prepare("SELECT meta_key, meta_value FROM app_meta")
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(map_sql_err)?;

        let mut meta = AppMeta {
            schema_version,
            ..AppMeta::default()
        };
        let mut extra = BTreeMap::new();
        for pair in rows {
            let (k, v) = pair.map_err(map_sql_err)?;
            match k.as_str() {
                META_KEY_LAST_SEEN_VERSION => {
                    meta.last_seen_version_code = v.parse::<u32>().unwrap_or(0);
                }
                META_KEY_UPDATE_POLICY => {
                    meta.update_source_policy = UpdateSourcePolicy::from_sql_str(&v)?;
                }
                META_KEY_UPDATE_MIRRORS => {
                    meta.update_github_mirrors_json = v;
                }
                META_KEY_PENDING_UPGRADE => {
                    if !v.trim().is_empty() {
                        meta.pending_self_upgrade = Some(serde_json::from_str(&v)?);
                    }
                }
                _ => {
                    extra.insert(k, v);
                }
            }
        }
        meta.extra = extra;
        Ok(meta)
    }

    fn set_last_seen_version_code(&self, version_code: u32) -> Result<(), StorageError> {
        let conn = self.lock_conn()?;
        upsert_meta(&conn, META_KEY_LAST_SEEN_VERSION, &version_code.to_string())
    }

    fn set_update_source_config(
        &self,
        policy: UpdateSourcePolicy,
        mirrors_json: &str,
    ) -> Result<(), StorageError> {
        let _: serde_json::Value = serde_json::from_str(mirrors_json)?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        tx.execute(
            "INSERT INTO app_meta (meta_key, meta_value) VALUES (?1, ?2)
             ON CONFLICT(meta_key) DO UPDATE SET meta_value = excluded.meta_value",
            params![META_KEY_UPDATE_POLICY, policy.as_sql_str()],
        )
        .map_err(map_sql_err)?;
        tx.execute(
            "INSERT INTO app_meta (meta_key, meta_value) VALUES (?1, ?2)
             ON CONFLICT(meta_key) DO UPDATE SET meta_value = excluded.meta_value",
            params![META_KEY_UPDATE_MIRRORS, mirrors_json],
        )
        .map_err(map_sql_err)?;
        tx.commit().map_err(map_sql_err)?;
        Ok(())
    }

    fn set_pending_self_upgrade(
        &self,
        pending: Option<&PendingSelfUpgrade>,
    ) -> Result<(), StorageError> {
        let conn = self.lock_conn()?;
        match pending {
            Some(p) => {
                let json = serde_json::to_string(p)?;
                upsert_meta(&conn, META_KEY_PENDING_UPGRADE, &json)
            }
            None => {
                conn.execute(
                    "DELETE FROM app_meta WHERE meta_key = ?1",
                    params![META_KEY_PENDING_UPGRADE],
                )
                .map_err(map_sql_err)?;
                Ok(())
            }
        }
    }

    fn prepare_for_self_upgrade(&self, pending: &PendingSelfUpgrade) -> Result<(), StorageError> {
        let conn = self.lock_conn()?;
        let json = serde_json::to_string(pending)?;
        upsert_meta(&conn, META_KEY_PENDING_UPGRADE, &json)?;
        wal_checkpoint_truncate(&conn)?;
        Ok(())
    }

    fn create_txn_batch(&self, batch: &TxnBatch) -> Result<(), StorageError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        tx.execute(
            "INSERT OR REPLACE INTO txn_batches
             (batch_id, session_id, title, active_uid, state, created_utc_ms, updated_utc_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                batch.batch_id,
                batch.session_id,
                batch.title,
                batch.active_uid,
                batch.state.as_sql_str(),
                batch.created_utc_ms,
                batch.updated_utc_ms,
            ],
        )
        .map_err(map_sql_err)?;

        tx.execute(
            "DELETE FROM txn_operations WHERE batch_id = ?1",
            params![batch.batch_id],
        )
        .map_err(map_sql_err)?;

        for op in &batch.operations {
            tx.execute(
                "INSERT INTO txn_operations
                 (op_id, batch_id, seq_index, action_type, target, command_summary, rollback_cmd,
                  state, before_json, after_json, error_message, updated_utc_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    op.op_id,
                    op.batch_id,
                    op.seq_index,
                    op.action_type.as_sql_str(),
                    op.target,
                    op.command_summary,
                    op.rollback_cmd,
                    op.state.as_sql_str(),
                    op.before_json,
                    op.after_json,
                    op.error_message,
                    op.updated_utc_ms,
                ],
            )
            .map_err(map_sql_err)?;
        }

        tx.commit().map_err(map_sql_err)?;
        Ok(())
    }

    fn update_txn_batch_state(
        &self,
        batch_id: &str,
        state: TxnState,
        updated_utc_ms: i64,
    ) -> Result<(), StorageError> {
        let conn = self.lock_conn()?;
        let affected = conn
            .execute(
                "UPDATE txn_batches SET state = ?1, updated_utc_ms = ?2 WHERE batch_id = ?3",
                params![state.as_sql_str(), updated_utc_ms, batch_id],
            )
            .map_err(map_sql_err)?;
        if affected == 0 {
            return Err(StorageError::NotFound(format!(
                "txn batch not found: {batch_id}"
            )));
        }
        Ok(())
    }

    fn update_txn_operation_state(
        &self,
        batch_id: &str,
        op_id: &str,
        state: TxnState,
        after_json: Option<&str>,
        error_message: Option<&str>,
        updated_utc_ms: i64,
    ) -> Result<(), StorageError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let affected = if let Some(after) = after_json {
            tx.execute(
                "UPDATE txn_operations
                 SET state = ?1, after_json = ?2, error_message = ?3, updated_utc_ms = ?4
                 WHERE batch_id = ?5 AND op_id = ?6",
                params![
                    state.as_sql_str(),
                    after,
                    error_message,
                    updated_utc_ms,
                    batch_id,
                    op_id
                ],
            )
            .map_err(map_sql_err)?
        } else {
            tx.execute(
                "UPDATE txn_operations
                 SET state = ?1, error_message = ?2, updated_utc_ms = ?3
                 WHERE batch_id = ?4 AND op_id = ?5",
                params![
                    state.as_sql_str(),
                    error_message,
                    updated_utc_ms,
                    batch_id,
                    op_id
                ],
            )
            .map_err(map_sql_err)?
        };
        if affected == 0 {
            return Err(StorageError::NotFound(format!(
                "txn operation not found: {batch_id}/{op_id}"
            )));
        }
        tx.execute(
            "UPDATE txn_batches SET updated_utc_ms = ?1 WHERE batch_id = ?2",
            params![updated_utc_ms, batch_id],
        )
        .map_err(map_sql_err)?;
        tx.commit().map_err(map_sql_err)?;
        Ok(())
    }

    fn get_txn_batch(&self, batch_id: &str) -> Result<Option<TxnBatch>, StorageError> {
        let conn = self.lock_conn()?;
        load_txn_batch(&conn, batch_id)
    }

    fn detect_interrupted_batches(&self) -> Result<Vec<InterruptedBatchReport>, StorageError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;

        tx.execute(
            "UPDATE txn_operations SET state = 'INTERRUPTED' WHERE state = 'EXECUTING'",
            [],
        )
        .map_err(map_sql_err)?;
        tx.execute(
            "UPDATE txn_batches SET state = 'INTERRUPTED'
             WHERE state = 'EXECUTING'
                OR batch_id IN (SELECT DISTINCT batch_id FROM txn_operations WHERE state = 'INTERRUPTED')",
            [],
        )
        .map_err(map_sql_err)?;

        let mut stmt = tx
            .prepare(
                "SELECT batch_id FROM txn_batches WHERE state = 'INTERRUPTED' ORDER BY created_utc_ms ASC",
            )
            .map_err(map_sql_err)?;
        let ids: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(map_sql_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_sql_err)?;
        drop(stmt);

        let mut reports = Vec::with_capacity(ids.len());
        for batch_id in ids {
            if let Some(batch) = load_txn_batch(&tx, &batch_id)? {
                let interrupted_ops = batch
                    .operations
                    .iter()
                    .filter(|o| o.state == TxnState::Interrupted)
                    .cloned()
                    .collect();
                let pending_ops = batch
                    .operations
                    .iter()
                    .filter(|o| o.state == TxnState::Pending)
                    .cloned()
                    .collect();
                reports.push(InterruptedBatchReport {
                    batch,
                    interrupted_ops,
                    pending_ops,
                });
            }
        }

        tx.commit().map_err(map_sql_err)?;
        Ok(reports)
    }

    fn append_audit_entry(&self, new_entry: NewAuditEntry) -> Result<AuditEntry, StorageError> {
        if new_entry.duration_ms < 0 {
            return Err(StorageError::InvalidInput(
                "duration_ms must be >= 0".to_owned(),
            ));
        }

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;

        let tail: Option<(i64, String)> = tx
            .query_row(
                "SELECT seq_no, entry_hash FROM audit_ledger ORDER BY seq_no DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(map_sql_err)?;

        let (seq_no, prev_hash) = match tail {
            Some((prev_seq, hash)) => (prev_seq.saturating_add(1), hash),
            None => (1, genesis_hash_hex()),
        };

        let audit_id = new_entry.audit_id.unwrap_or_else(new_audit_id);
        let mut entry = AuditEntry {
            audit_id,
            seq_no,
            ts_utc_ms: new_entry.ts_utc_ms,
            session_id: new_entry.session_id,
            actor_mode: new_entry.actor_mode,
            action_type: new_entry.action_type,
            target: new_entry.target,
            privilege_channel: new_entry.privilege_channel,
            active_uid: new_entry.active_uid,
            command_summary: new_entry.command_summary,
            before_json: new_entry.before_json,
            after_json: new_entry.after_json,
            verify_status: new_entry.verify_status,
            duration_ms: new_entry.duration_ms,
            rollback_cmd: new_entry.rollback_cmd,
            prev_hash,
            entry_hash: String::new(),
        };
        entry.entry_hash = compute_entry_hash(&entry);

        tx.execute(
            "INSERT INTO audit_ledger (
                audit_id, seq_no, ts_utc_ms, session_id, actor_mode, action_type, target,
                privilege_channel, active_uid, command_summary, before_json, after_json,
                verify_status, duration_ms, rollback_cmd, prev_hash, entry_hash
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
            params![
                entry.audit_id,
                entry.seq_no,
                entry.ts_utc_ms,
                entry.session_id,
                entry.actor_mode.as_sql_str(),
                entry.action_type.as_sql_str(),
                entry.target,
                entry.privilege_channel.as_sql_str(),
                entry.active_uid,
                entry.command_summary,
                entry.before_json,
                entry.after_json,
                entry.verify_status.as_sql_str(),
                entry.duration_ms,
                entry.rollback_cmd,
                entry.prev_hash,
                entry.entry_hash,
            ],
        )
        .map_err(map_sql_err)?;

        tx.commit().map_err(map_sql_err)?;
        Ok(entry)
    }

    fn get_audit_entry(&self, audit_id: &str) -> Result<Option<AuditEntry>, StorageError> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT audit_id, seq_no, ts_utc_ms, session_id, actor_mode, action_type, target,
                        privilege_channel, active_uid, command_summary, before_json, after_json,
                        verify_status, duration_ms, rollback_cmd, prev_hash, entry_hash
                 FROM audit_ledger WHERE audit_id = ?1",
                params![audit_id],
                row_to_audit_entry,
            )
            .optional()
            .map_err(map_sql_err)?;
        match row {
            Some(parsed) => Ok(Some(parsed?)),
            None => Ok(None),
        }
    }

    fn query_audit_ledger(&self, filter: &AuditQueryFilter) -> Result<AuditPage, StorageError> {
        if filter.limit == 0 {
            return Ok(AuditPage {
                entries: Vec::new(),
                next_before_seq_no: None,
                has_more: false,
                total_matched: 0,
            });
        }

        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT audit_id, seq_no, ts_utc_ms, session_id, actor_mode, action_type, target,
                        privilege_channel, active_uid, command_summary, before_json, after_json,
                        verify_status, duration_ms, rollback_cmd, prev_hash, entry_hash
                 FROM audit_ledger ORDER BY seq_no DESC",
            )
            .map_err(map_sql_err)?;

        let mut rows = stmt.query([]).map_err(map_sql_err)?;
        let mut total_matched = 0u64;
        let mut entries = Vec::with_capacity(filter.limit.min(64));
        let mut has_more = false;

        while let Some(row) = rows.next().map_err(map_sql_err)? {
            let entry = row_to_audit_entry(row).map_err(map_sql_err)??;
            if !matches_audit_filter(&entry, filter) {
                continue;
            }
            total_matched = total_matched.saturating_add(1);
            if filter.before_seq_no.is_some_and(|cur| entry.seq_no >= cur) {
                continue;
            }
            if entries.len() < filter.limit {
                entries.push(entry);
            } else {
                has_more = true;
            }
        }

        let next_before_seq_no = if has_more {
            entries.last().map(|e| e.seq_no)
        } else {
            None
        };

        Ok(AuditPage {
            entries,
            next_before_seq_no,
            has_more,
            total_matched,
        })
    }

    fn verify_audit_chain(&self) -> Result<AuditChainVerification, StorageError> {
        let conn = self.lock_conn()?;
        let mut verifier = ChainVerifierState::new();
        let mut last_seq = 0i64;

        let mut stmt = conn
            .prepare(
                "SELECT audit_id, seq_no, ts_utc_ms, session_id, actor_mode, action_type, target,
                        privilege_channel, active_uid, command_summary, before_json, after_json,
                        verify_status, duration_ms, rollback_cmd, prev_hash, entry_hash
                 FROM audit_ledger WHERE seq_no > ?1 ORDER BY seq_no ASC LIMIT ?2",
            )
            .map_err(map_sql_err)?;

        loop {
            let mut batch_count = 0i64;
            let mut rows = stmt
                .query(params![last_seq, VERIFY_BATCH_SIZE])
                .map_err(map_sql_err)?;
            while let Some(row) = rows.next().map_err(map_sql_err)? {
                let entry = row_to_audit_entry(row).map_err(map_sql_err)??;
                last_seq = entry.seq_no;
                verifier.feed(&entry);
                batch_count = batch_count.saturating_add(1);
            }
            if batch_count < VERIFY_BATCH_SIZE {
                break;
            }
        }

        Ok(verifier.finish())
    }

    fn save_ota_snapshot(&self, snapshot: &OtaSnapshot) -> Result<(), StorageError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        tx.execute(
            "INSERT OR REPLACE INTO ota_snapshots
             (snapshot_id, label, firmware_version, active_uid, created_utc_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                snapshot.snapshot_id,
                snapshot.label,
                snapshot.firmware_version,
                snapshot.active_uid,
                snapshot.created_utc_ms,
            ],
        )
        .map_err(map_sql_err)?;
        tx.execute(
            "DELETE FROM ota_snapshot_packages WHERE snapshot_id = ?1",
            params![snapshot.snapshot_id],
        )
        .map_err(map_sql_err)?;
        for pkg in &snapshot.packages {
            tx.execute(
                "INSERT INTO ota_snapshot_packages
                 (snapshot_id, package_name, version_code, enabled, is_system, is_updated_system,
                  appops_summary, standby_bucket)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    snapshot.snapshot_id,
                    pkg.package_name,
                    pkg.version_code,
                    i32::from(pkg.enabled),
                    i32::from(pkg.is_system),
                    i32::from(pkg.is_updated_system),
                    pkg.appops_summary,
                    pkg.standby_bucket,
                ],
            )
            .map_err(map_sql_err)?;
        }
        tx.commit().map_err(map_sql_err)?;
        Ok(())
    }

    fn get_ota_snapshot(&self, snapshot_id: &str) -> Result<Option<OtaSnapshot>, StorageError> {
        let conn = self.lock_conn()?;
        let header: Option<(String, String, String, i32, i64)> = conn
            .query_row(
                "SELECT snapshot_id, label, firmware_version, active_uid, created_utc_ms
                 FROM ota_snapshots WHERE snapshot_id = ?1",
                params![snapshot_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
            )
            .optional()
            .map_err(map_sql_err)?;

        let Some((id, label, firmware_version, active_uid, created_utc_ms)) = header else {
            return Ok(None);
        };

        let mut stmt = conn
            .prepare(
                "SELECT package_name, version_code, enabled, is_system, is_updated_system,
                        appops_summary, standby_bucket
                 FROM ota_snapshot_packages WHERE snapshot_id = ?1 ORDER BY package_name ASC",
            )
            .map_err(map_sql_err)?;
        let packages = stmt
            .query_map(params![snapshot_id], |row| {
                Ok(OtaSnapshotPackage {
                    package_name: row.get(0)?,
                    version_code: row.get(1)?,
                    enabled: row.get::<_, i32>(2)? != 0,
                    is_system: row.get::<_, i32>(3)? != 0,
                    is_updated_system: row.get::<_, i32>(4)? != 0,
                    appops_summary: row.get(5)?,
                    standby_bucket: row.get(6)?,
                })
            })
            .map_err(map_sql_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_sql_err)?;

        Ok(Some(OtaSnapshot {
            snapshot_id: id,
            label,
            firmware_version,
            active_uid,
            created_utc_ms,
            packages,
        }))
    }

    fn list_ota_snapshots(&self) -> Result<Vec<OtaSnapshotSummary>, StorageError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT s.snapshot_id, s.label, s.firmware_version, s.active_uid, s.created_utc_ms,
                        COUNT(p.package_name)
                 FROM ota_snapshots s
                 LEFT JOIN ota_snapshot_packages p ON p.snapshot_id = s.snapshot_id
                 GROUP BY s.snapshot_id
                 ORDER BY s.created_utc_ms DESC",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                let cnt: i64 = row.get(5)?;
                Ok(OtaSnapshotSummary {
                    snapshot_id: row.get(0)?,
                    label: row.get(1)?,
                    firmware_version: row.get(2)?,
                    active_uid: row.get(3)?,
                    created_utc_ms: row.get(4)?,
                    package_count: usize::try_from(cnt).unwrap_or(0),
                })
            })
            .map_err(map_sql_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_sql_err)?;
        Ok(rows)
    }

    fn get_apk_audit_cache(
        &self,
        fingerprint: &ApkFingerprint,
    ) -> Result<Option<ApkAuditCacheEntry>, StorageError> {
        let conn = self.lock_conn()?;
        let apk_size_i64 = i64::try_from(fingerprint.apk_size)
            .map_err(|_| StorageError::InvalidInput("apk_size exceeds i64::MAX".to_owned()))?;
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT audit_json, cached_utc_ms FROM apk_audit_cache
                 WHERE package_name = ?1
                   AND source_dir = ?2
                   AND version_code = ?3
                   AND last_update_time = ?4
                   AND apk_size = ?5",
                params![
                    fingerprint.package_name,
                    fingerprint.source_dir,
                    fingerprint.version_code,
                    fingerprint.last_update_time,
                    apk_size_i64,
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(map_sql_err)?;

        Ok(row.map(|(audit_json, cached_utc_ms)| ApkAuditCacheEntry {
            fingerprint: fingerprint.clone(),
            audit_json,
            cached_utc_ms,
        }))
    }

    fn put_apk_audit_cache(&self, entry: &ApkAuditCacheEntry) -> Result<(), StorageError> {
        let conn = self.lock_conn()?;
        let apk_size_i64 = i64::try_from(entry.fingerprint.apk_size)
            .map_err(|_| StorageError::InvalidInput("apk_size exceeds i64::MAX".to_owned()))?;
        conn.execute(
            "INSERT OR REPLACE INTO apk_audit_cache
             (package_name, source_dir, version_code, last_update_time, apk_size, audit_json, cached_utc_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                entry.fingerprint.package_name,
                entry.fingerprint.source_dir,
                entry.fingerprint.version_code,
                entry.fingerprint.last_update_time,
                apk_size_i64,
                entry.audit_json,
                entry.cached_utc_ms,
            ],
        )
        .map_err(map_sql_err)?;
        Ok(())
    }

    fn invalidate_apk_audit_cache(&self, package_name: &str) -> Result<bool, StorageError> {
        let conn = self.lock_conn()?;
        let affected = conn
            .execute(
                "DELETE FROM apk_audit_cache WHERE package_name = ?1",
                params![package_name],
            )
            .map_err(map_sql_err)?;
        Ok(affected > 0)
    }
}

fn configure_connection(conn: &Connection) -> Result<(), StorageError> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )
    .map_err(map_sql_err)
}

fn run_quick_check(conn: &Connection) -> Result<(), StorageError> {
    let status: String = conn
        .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
        .map_err(map_sql_err)?;
    if status.eq_ignore_ascii_case("ok") {
        Ok(())
    } else {
        Err(StorageError::IntegrityViolation(format!(
            "SQLite quick_check failed: {status}"
        )))
    }
}

fn read_user_version(conn: &Connection) -> Result<u32, StorageError> {
    conn.query_row("PRAGMA user_version", [], |row| row.get::<_, u32>(0))
        .map_err(map_sql_err)
}

fn wal_checkpoint_truncate(conn: &Connection) -> Result<(), StorageError> {
    let mut stmt = conn
        .prepare("PRAGMA wal_checkpoint(TRUNCATE)")
        .map_err(map_sql_err)?;
    let _ = stmt
        .query_row([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })
        .map_err(map_sql_err)?;
    Ok(())
}

fn upsert_meta(conn: &Connection, key: &str, value: &str) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO app_meta (meta_key, meta_value) VALUES (?1, ?2)
         ON CONFLICT(meta_key) DO UPDATE SET meta_value = excluded.meta_value",
        params![key, value],
    )
    .map_err(map_sql_err)?;
    Ok(())
}

fn pre_upgrade_backup_path(db_path: &Path, old_version: u32) -> PathBuf {
    let parent = db_path.parent().unwrap_or_else(|| Path::new("."));
    let name = db_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("dilinkopt.db");
    parent.join(format!("{name}.pre_upgrade_v{old_version}.bak"))
}

fn migrate_sqlite_with_backup<F>(
    db_path: &Path,
    mut conn: Connection,
    old_version: u32,
    target_version: u32,
    migrate_fn: F,
) -> Result<Connection, StorageError>
where
    F: FnOnce(&rusqlite::Transaction<'_>) -> Result<(), StorageError>,
{
    wal_checkpoint_truncate(&conn)?;
    let bak_path = pre_upgrade_backup_path(db_path, old_version);
    copy_synced(db_path, &bak_path)?;

    let res: Result<(), StorageError> = (|| {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        migrate_fn(&tx)?;
        tx.pragma_update(None, "user_version", target_version)
            .map_err(map_sql_err)?;
        tx.commit().map_err(map_sql_err)?;
        Ok(())
    })();

    if let Err(err) = res {
        drop(conn);
        let _ = remove_wal_sidecars(db_path);
        let _ = copy_synced(&bak_path, db_path);
        return Err(err);
    }

    Ok(conn)
}

fn remove_wal_sidecars(db_path: &Path) -> Result<(), StorageError> {
    let mut wal = db_path.as_os_str().to_os_string();
    wal.push("-wal");
    let mut shm = db_path.as_os_str().to_os_string();
    shm.push("-shm");
    for sidecar in [PathBuf::from(wal), PathBuf::from(shm)] {
        match fs::remove_file(&sidecar) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(StorageError::Io(e)),
        }
    }
    Ok(())
}

fn load_txn_batch(conn: &Connection, batch_id: &str) -> Result<Option<TxnBatch>, StorageError> {
    let header: Option<(String, String, String, i32, String, i64, i64)> = conn
        .query_row(
            "SELECT batch_id, session_id, title, active_uid, state, created_utc_ms, updated_utc_ms
             FROM txn_batches WHERE batch_id = ?1",
            params![batch_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            },
        )
        .optional()
        .map_err(map_sql_err)?;

    let Some((id, session_id, title, active_uid, state_s, created_utc_ms, updated_utc_ms)) = header
    else {
        return Ok(None);
    };

    let mut stmt = conn
        .prepare(
            "SELECT op_id, batch_id, seq_index, action_type, target, command_summary, rollback_cmd,
                    state, before_json, after_json, error_message, updated_utc_ms
             FROM txn_operations WHERE batch_id = ?1 ORDER BY seq_index ASC",
        )
        .map_err(map_sql_err)?;
    let raw_ops = stmt
        .query_map(params![batch_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, u32>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, String>(9)?,
                row.get::<_, Option<String>>(10)?,
                row.get::<_, i64>(11)?,
            ))
        })
        .map_err(map_sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_sql_err)?;

    let mut operations = Vec::with_capacity(raw_ops.len());
    for (
        op_id,
        op_batch_id,
        seq_index,
        action_s,
        target,
        command_summary,
        rollback_cmd,
        op_state_s,
        before_json,
        after_json,
        error_message,
        op_updated,
    ) in raw_ops
    {
        operations.push(TxnOperation {
            op_id,
            batch_id: op_batch_id,
            seq_index,
            action_type: AuditActionType::from_sql_str(&action_s)?,
            target,
            command_summary,
            rollback_cmd,
            state: TxnState::from_sql_str(&op_state_s)?,
            before_json,
            after_json,
            error_message,
            updated_utc_ms: op_updated,
        });
    }

    Ok(Some(TxnBatch {
        batch_id: id,
        session_id,
        title,
        active_uid,
        state: TxnState::from_sql_str(&state_s)?,
        created_utc_ms,
        updated_utc_ms,
        operations,
    }))
}

fn row_to_audit_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<AuditEntry, StorageError>> {
    let audit_id: String = row.get(0)?;
    let seq_no: i64 = row.get(1)?;
    let ts_utc_ms: i64 = row.get(2)?;
    let session_id: String = row.get(3)?;
    let actor_s: String = row.get(4)?;
    let action_s: String = row.get(5)?;
    let target: String = row.get(6)?;
    let priv_s: String = row.get(7)?;
    let active_uid: i32 = row.get(8)?;
    let command_summary: String = row.get(9)?;
    let before_json: String = row.get(10)?;
    let after_json: String = row.get(11)?;
    let verify_s: String = row.get(12)?;
    let duration_ms: i64 = row.get(13)?;
    let rollback_cmd: Option<String> = row.get(14)?;
    let prev_hash: String = row.get(15)?;
    let entry_hash: String = row.get(16)?;

    Ok((|| {
        Ok(AuditEntry {
            audit_id,
            seq_no,
            ts_utc_ms,
            session_id,
            actor_mode: ActorMode::from_sql_str(&actor_s)?,
            action_type: AuditActionType::from_sql_str(&action_s)?,
            target,
            privilege_channel: PrivilegeChannel::from_sql_str(&priv_s)?,
            active_uid,
            command_summary,
            before_json,
            after_json,
            verify_status: VerifyStatus::from_sql_str(&verify_s)?,
            duration_ms,
            rollback_cmd,
            prev_hash,
            entry_hash,
        })
    })())
}

fn map_sql_err(err: rusqlite::Error) -> StorageError {
    StorageError::Database(err.to_string())
}
