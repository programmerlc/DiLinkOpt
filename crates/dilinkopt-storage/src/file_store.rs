//! Pure-Rust file-backed [`JournalStore`] implementation (`FileJournalStore`).
//!
//! Always compiled (zero C/SQLite dependency) so full storage, 2PC power-loss recovery,
//! hash-chain tamper detection, and self-upgrade migration tests run natively on every host.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::ledger::{ChainVerifierState, compute_entry_hash, matches_audit_filter};
use crate::models::{
    ApkAuditCacheEntry, ApkFingerprint, AppMeta, AuditChainVerification, AuditEntry, AuditPage,
    AuditQueryFilter, InterruptedBatchReport, NewAuditEntry, OtaSnapshot, OtaSnapshotSummary,
    PendingSelfUpgrade, TxnBatch, TxnState, UpdateSourcePolicy,
};
use crate::rollback::{atomic_write_bytes, copy_synced, sync_dir};
use crate::store::JournalStore;
use crate::{CURRENT_SCHEMA_VERSION, StorageError, genesis_hash_hex, new_audit_id};

const STATE_FILE_NAME: &str = "state.json";
const LEDGER_FILE_NAME: &str = "audit_ledger.jsonl";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedState {
    schema_version: u32,
    app_meta: AppMeta,
    txn_batches: BTreeMap<String, TxnBatch>,
    ota_snapshots: BTreeMap<String, OtaSnapshot>,
    apk_audit_cache: BTreeMap<String, ApkAuditCacheEntry>,
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            app_meta: AppMeta::default(),
            txn_batches: BTreeMap::new(),
            ota_snapshots: BTreeMap::new(),
            apk_audit_cache: BTreeMap::new(),
        }
    }
}

struct FileStoreInner {
    state: PersistedState,
    last_seq_no: i64,
    last_entry_hash: String,
}

/// Pure-Rust atomic JSON + append-only JSONL implementation of [`JournalStore`].
pub struct FileJournalStore {
    base_dir: PathBuf,
    inner: Mutex<FileStoreInner>,
}

impl std::fmt::Debug for FileJournalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileJournalStore")
            .field("base_dir", &self.base_dir)
            .finish_non_exhaustive()
    }
}

impl FileJournalStore {
    /// Opens or initializes a [`FileJournalStore`] rooted at `base_dir`.
    ///
    /// Automatically performs forward schema migration with an atomic `.pre_upgrade_vN.bak`
    /// hot backup if the persisted `schema_version` is older than [`CURRENT_SCHEMA_VERSION`].
    pub fn open(base_dir: impl Into<PathBuf>) -> Result<Self, StorageError> {
        let base_dir = base_dir.into();
        fs::create_dir_all(&base_dir)?;

        let state_path = base_dir.join(STATE_FILE_NAME);
        let ledger_path = base_dir.join(LEDGER_FILE_NAME);

        let mut state = if state_path.exists() {
            let raw = fs::read_to_string(&state_path)?;
            serde_json::from_str::<PersistedState>(&raw)?
        } else {
            let fresh = PersistedState::default();
            persist_state_file(&state_path, &fresh)?;
            fresh
        };

        if state.schema_version > CURRENT_SCHEMA_VERSION {
            return Err(StorageError::Database(format!(
                "unsupported future schema version {} (current {})",
                state.schema_version, CURRENT_SCHEMA_VERSION
            )));
        }

        if state.schema_version < CURRENT_SCHEMA_VERSION {
            let old_v = state.schema_version;
            let bak_path = pre_upgrade_backup_path(&state_path, old_v);
            copy_synced(&state_path, &bak_path)?;
            state.schema_version = CURRENT_SCHEMA_VERSION;
            state.app_meta.schema_version = CURRENT_SCHEMA_VERSION;
            if let Err(err) = persist_state_file(&state_path, &state) {
                let _ = copy_synced(&bak_path, &state_path);
                return Err(err);
            }
        }

        let (last_seq_no, last_entry_hash) = scan_ledger_tail(&ledger_path)?;

        Ok(Self {
            base_dir,
            inner: Mutex::new(FileStoreInner {
                state,
                last_seq_no,
                last_entry_hash,
            }),
        })
    }

    /// Returns the base directory storing `state.json` and `audit_ledger.jsonl`.
    #[must_use]
    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    /// Returns the path to `state.json`.
    #[must_use]
    pub fn state_path(&self) -> PathBuf {
        self.base_dir.join(STATE_FILE_NAME)
    }

    /// Returns the path to the append-only `audit_ledger.jsonl`.
    #[must_use]
    pub fn ledger_path(&self) -> PathBuf {
        self.base_dir.join(LEDGER_FILE_NAME)
    }

    /// Runs a transactional forward schema migration to `target_version` with an atomic
    /// `.pre_upgrade_vN.bak` hot backup and automatic restore on failure.
    pub fn migrate_forward<F>(
        &self,
        target_version: u32,
        migrate_fn: F,
    ) -> Result<PathBuf, StorageError>
    where
        F: FnOnce(&mut AppMeta) -> Result<(), StorageError>,
    {
        let mut guard = self.lock_inner()?;
        let old_v = guard.state.schema_version;
        if target_version <= old_v {
            return Err(StorageError::InvalidInput(format!(
                "forward migration requires target_version ({target_version}) > current ({old_v})"
            )));
        }

        let state_path = self.state_path();
        let bak_path = pre_upgrade_backup_path(&state_path, old_v);
        copy_synced(&state_path, &bak_path)?;

        let mut candidate = guard.state.clone();
        if let Err(err) = migrate_fn(&mut candidate.app_meta) {
            // Restore hot backup so on-disk state remains untouched.
            copy_synced(&bak_path, &state_path)?;
            return Err(err);
        }

        candidate.schema_version = target_version;
        candidate.app_meta.schema_version = target_version;
        if let Err(err) = persist_state_file(&state_path, &candidate) {
            let _ = copy_synced(&bak_path, &state_path);
            return Err(err);
        }

        guard.state = candidate;
        Ok(bak_path)
    }

    fn lock_inner(&self) -> Result<std::sync::MutexGuard<'_, FileStoreInner>, StorageError> {
        self.inner
            .lock()
            .map_err(|_| StorageError::Database("file store mutex poisoned".to_owned()))
    }
}

impl JournalStore for FileJournalStore {
    fn quick_check(&self) -> Result<(), StorageError> {
        let _guard = self.lock_inner()?;
        let state_path = self.state_path();
        let raw = fs::read_to_string(&state_path)?;
        let _parsed: PersistedState = serde_json::from_str(&raw)?;

        let ledger_path = self.ledger_path();
        if ledger_path.exists() {
            let file = File::open(&ledger_path)?;
            let reader = BufReader::new(file);
            for line_res in reader.lines() {
                let line = line_res?;
                if line.trim().is_empty() {
                    continue;
                }
                let _entry: AuditEntry = serde_json::from_str(&line)?;
            }
        }
        Ok(())
    }

    fn schema_version(&self) -> Result<u32, StorageError> {
        let guard = self.lock_inner()?;
        Ok(guard.state.schema_version)
    }

    fn get_app_meta(&self) -> Result<AppMeta, StorageError> {
        let guard = self.lock_inner()?;
        Ok(guard.state.app_meta.clone())
    }

    fn set_last_seen_version_code(&self, version_code: u32) -> Result<(), StorageError> {
        let mut guard = self.lock_inner()?;
        guard.state.app_meta.last_seen_version_code = version_code;
        persist_state_file(&self.state_path(), &guard.state)
    }

    fn set_update_source_config(
        &self,
        policy: UpdateSourcePolicy,
        mirrors_json: &str,
    ) -> Result<(), StorageError> {
        // Validate mirrors JSON array syntax before persisting.
        let _: serde_json::Value = serde_json::from_str(mirrors_json)?;
        let mut guard = self.lock_inner()?;
        guard.state.app_meta.update_source_policy = policy;
        guard.state.app_meta.update_github_mirrors_json = mirrors_json.to_owned();
        persist_state_file(&self.state_path(), &guard.state)
    }

    fn set_pending_self_upgrade(
        &self,
        pending: Option<&PendingSelfUpgrade>,
    ) -> Result<(), StorageError> {
        let mut guard = self.lock_inner()?;
        guard.state.app_meta.pending_self_upgrade = pending.cloned();
        persist_state_file(&self.state_path(), &guard.state)
    }

    fn prepare_for_self_upgrade(&self, pending: &PendingSelfUpgrade) -> Result<(), StorageError> {
        let mut guard = self.lock_inner()?;
        guard.state.app_meta.pending_self_upgrade = Some(pending.clone());
        persist_state_file(&self.state_path(), &guard.state)?;
        let ledger_path = self.ledger_path();
        if ledger_path.exists() {
            let f = OpenOptions::new().read(true).open(&ledger_path)?;
            f.sync_all()?;
        }
        sync_dir(&self.base_dir)?;
        Ok(())
    }

    fn create_txn_batch(&self, batch: &TxnBatch) -> Result<(), StorageError> {
        let mut guard = self.lock_inner()?;
        guard
            .state
            .txn_batches
            .insert(batch.batch_id.clone(), batch.clone());
        persist_state_file(&self.state_path(), &guard.state)
    }

    fn update_txn_batch_state(
        &self,
        batch_id: &str,
        state: TxnState,
        updated_utc_ms: i64,
    ) -> Result<(), StorageError> {
        let mut guard = self.lock_inner()?;
        let batch = guard
            .state
            .txn_batches
            .get_mut(batch_id)
            .ok_or_else(|| StorageError::NotFound(format!("txn batch not found: {batch_id}")))?;
        batch.state = state;
        batch.updated_utc_ms = updated_utc_ms;
        persist_state_file(&self.state_path(), &guard.state)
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
        let mut guard = self.lock_inner()?;
        let batch = guard
            .state
            .txn_batches
            .get_mut(batch_id)
            .ok_or_else(|| StorageError::NotFound(format!("txn batch not found: {batch_id}")))?;
        let op = batch
            .operations
            .iter_mut()
            .find(|o| o.op_id == op_id)
            .ok_or_else(|| StorageError::NotFound(format!("txn operation not found: {op_id}")))?;
        op.state = state;
        if let Some(after) = after_json {
            op.after_json = after.to_owned();
        }
        op.error_message = error_message.map(str::to_owned);
        op.updated_utc_ms = updated_utc_ms;
        batch.updated_utc_ms = updated_utc_ms;
        persist_state_file(&self.state_path(), &guard.state)
    }

    fn get_txn_batch(&self, batch_id: &str) -> Result<Option<TxnBatch>, StorageError> {
        let guard = self.lock_inner()?;
        Ok(guard.state.txn_batches.get(batch_id).cloned())
    }

    fn detect_interrupted_batches(&self) -> Result<Vec<InterruptedBatchReport>, StorageError> {
        let mut guard = self.lock_inner()?;
        let mut mutated = false;
        let mut reports = Vec::new();

        for batch in guard.state.txn_batches.values_mut() {
            let has_executing_op = batch
                .operations
                .iter()
                .any(|o| o.state == TxnState::Executing);
            let has_interrupted_op = batch
                .operations
                .iter()
                .any(|o| o.state == TxnState::Interrupted);

            if batch.state == TxnState::Executing || has_executing_op {
                batch.state = TxnState::Interrupted;
                for op in &mut batch.operations {
                    if op.state == TxnState::Executing {
                        op.state = TxnState::Interrupted;
                    }
                }
                mutated = true;
            }

            if batch.state == TxnState::Interrupted || has_interrupted_op {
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
                    batch: batch.clone(),
                    interrupted_ops,
                    pending_ops,
                });
            }
        }

        if mutated {
            persist_state_file(&self.state_path(), &guard.state)?;
        }

        reports.sort_by_key(|a| a.batch.created_utc_ms);
        Ok(reports)
    }

    fn append_audit_entry(&self, new_entry: NewAuditEntry) -> Result<AuditEntry, StorageError> {
        if new_entry.duration_ms < 0 {
            return Err(StorageError::InvalidInput(
                "duration_ms must be >= 0".to_owned(),
            ));
        }

        let mut guard = self.lock_inner()?;
        let seq_no = guard.last_seq_no.saturating_add(1);
        let prev_hash = guard.last_entry_hash.clone();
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

        let mut line = serde_json::to_string(&entry)?;
        line.push('\n');

        let ledger_path = self.ledger_path();
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&ledger_path)?;
        file.write_all(line.as_bytes())?;
        file.flush()?;
        file.sync_data()?;

        guard.last_seq_no = entry.seq_no;
        guard.last_entry_hash = entry.entry_hash.clone();
        Ok(entry)
    }

    fn get_audit_entry(&self, audit_id: &str) -> Result<Option<AuditEntry>, StorageError> {
        let _guard = self.lock_inner()?;
        let ledger_path = self.ledger_path();
        if !ledger_path.exists() {
            return Ok(None);
        }
        let file = File::open(&ledger_path)?;
        let reader = BufReader::new(file);
        for line_res in reader.lines() {
            let line = line_res?;
            if line.trim().is_empty() {
                continue;
            }
            let entry: AuditEntry = serde_json::from_str(&line)?;
            if entry.audit_id == audit_id {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }

    fn query_audit_ledger(&self, filter: &AuditQueryFilter) -> Result<AuditPage, StorageError> {
        let _guard = self.lock_inner()?;
        let ledger_path = self.ledger_path();
        if !ledger_path.exists() || filter.limit == 0 {
            return Ok(AuditPage {
                entries: Vec::new(),
                next_before_seq_no: None,
                has_more: false,
                total_matched: 0,
            });
        }

        let file = File::open(&ledger_path)?;
        let reader = BufReader::new(file);
        let mut all_matched = Vec::new();
        for line_res in reader.lines() {
            let line = line_res?;
            if line.trim().is_empty() {
                continue;
            }
            let entry: AuditEntry = serde_json::from_str(&line)?;
            if matches_audit_filter(&entry, filter) {
                all_matched.push(entry);
            }
        }

        let total_matched = all_matched.len() as u64;
        // Order newest-first (`seq_no DESC`).
        all_matched.sort_by_key(|a| std::cmp::Reverse(a.seq_no));

        let filtered_after_cursor: Vec<AuditEntry> = all_matched
            .into_iter()
            .filter(|e| filter.before_seq_no.is_none_or(|cur| e.seq_no < cur))
            .collect();

        let has_more = filtered_after_cursor.len() > filter.limit;
        let entries: Vec<AuditEntry> = filtered_after_cursor
            .into_iter()
            .take(filter.limit)
            .collect();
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
        let _guard = self.lock_inner()?;
        let ledger_path = self.ledger_path();
        let mut verifier = ChainVerifierState::new();
        if !ledger_path.exists() {
            return Ok(verifier.finish());
        }

        let file = File::open(&ledger_path)?;
        let reader = BufReader::new(file);
        for line_res in reader.lines() {
            let line = line_res?;
            if line.trim().is_empty() {
                continue;
            }
            let entry: AuditEntry = serde_json::from_str(&line)?;
            verifier.feed(&entry);
        }
        Ok(verifier.finish())
    }

    fn save_ota_snapshot(&self, snapshot: &OtaSnapshot) -> Result<(), StorageError> {
        let mut guard = self.lock_inner()?;
        guard
            .state
            .ota_snapshots
            .insert(snapshot.snapshot_id.clone(), snapshot.clone());
        persist_state_file(&self.state_path(), &guard.state)
    }

    fn get_ota_snapshot(&self, snapshot_id: &str) -> Result<Option<OtaSnapshot>, StorageError> {
        let guard = self.lock_inner()?;
        Ok(guard.state.ota_snapshots.get(snapshot_id).cloned())
    }

    fn list_ota_snapshots(&self) -> Result<Vec<OtaSnapshotSummary>, StorageError> {
        let guard = self.lock_inner()?;
        let mut out: Vec<OtaSnapshotSummary> = guard
            .state
            .ota_snapshots
            .values()
            .map(|s| OtaSnapshotSummary {
                snapshot_id: s.snapshot_id.clone(),
                label: s.label.clone(),
                firmware_version: s.firmware_version.clone(),
                active_uid: s.active_uid,
                created_utc_ms: s.created_utc_ms,
                package_count: s.packages.len(),
            })
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.created_utc_ms));
        Ok(out)
    }

    fn get_apk_audit_cache(
        &self,
        fingerprint: &ApkFingerprint,
    ) -> Result<Option<ApkAuditCacheEntry>, StorageError> {
        let guard = self.lock_inner()?;
        Ok(guard
            .state
            .apk_audit_cache
            .get(&fingerprint.package_name)
            .filter(|entry| entry.fingerprint == *fingerprint)
            .cloned())
    }

    fn put_apk_audit_cache(&self, entry: &ApkAuditCacheEntry) -> Result<(), StorageError> {
        let mut guard = self.lock_inner()?;
        guard
            .state
            .apk_audit_cache
            .insert(entry.fingerprint.package_name.clone(), entry.clone());
        persist_state_file(&self.state_path(), &guard.state)
    }

    fn invalidate_apk_audit_cache(&self, package_name: &str) -> Result<bool, StorageError> {
        let mut guard = self.lock_inner()?;
        let removed = guard.state.apk_audit_cache.remove(package_name).is_some();
        if removed {
            persist_state_file(&self.state_path(), &guard.state)?;
        }
        Ok(removed)
    }
}

fn persist_state_file(path: &Path, state: &PersistedState) -> Result<(), StorageError> {
    let bytes = serde_json::to_vec_pretty(state)?;
    atomic_write_bytes(path, &bytes, true)
}

fn pre_upgrade_backup_path(path: &Path, old_version: u32) -> PathBuf {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state.json");
    parent.join(format!("{name}.pre_upgrade_v{old_version}.bak"))
}

fn scan_ledger_tail(ledger_path: &Path) -> Result<(i64, String), StorageError> {
    if !ledger_path.exists() {
        return Ok((0, genesis_hash_hex()));
    }
    let file = File::open(ledger_path)?;
    let reader = BufReader::new(file);
    let mut last_seq = 0i64;
    let mut last_hash = genesis_hash_hex();
    for line_res in reader.lines() {
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: AuditEntry = serde_json::from_str(&line)?;
        last_seq = entry.seq_no;
        last_hash = entry.entry_hash;
    }
    Ok((last_seq, last_hash))
}
