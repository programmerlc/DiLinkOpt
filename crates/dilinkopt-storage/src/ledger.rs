//! Cryptographic SHA-256 hash chaining, streaming O(1)-RAM verifier, JSON diff, and filter helpers.

use std::collections::BTreeSet;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::models::{
    AuditChainVerification, AuditDiffField, AuditDiffKind, AuditEntry, AuditQueryFilter,
    ChainViolation, ChainViolationKind,
};
use crate::{StorageError, genesis_hash_hex};

/// Feeds a single length-prefixed canonical field `<byte_len>:<utf8>|` into `hasher`.
fn update_canonical_field(hasher: &mut Sha256, value: &str) {
    let len_str = value.len().to_string();
    hasher.update(len_str.as_bytes());
    hasher.update(b":");
    hasher.update(value.as_bytes());
    hasher.update(b"|");
}

/// Computes the deterministic SHA-256 `entry_hash` over all 16 pre-hash columns of an
/// [`AuditEntry`] using unambiguous length-prefixed canonical encoding `<byte_len>:<utf8>|`.
#[must_use]
pub fn compute_entry_hash(entry: &AuditEntry) -> String {
    let mut hasher = Sha256::new();
    let seq_s = entry.seq_no.to_string();
    let ts_s = entry.ts_utc_ms.to_string();
    let uid_s = entry.active_uid.to_string();
    let dur_s = entry.duration_ms.to_string();

    update_canonical_field(&mut hasher, &entry.audit_id);
    update_canonical_field(&mut hasher, &seq_s);
    update_canonical_field(&mut hasher, &ts_s);
    update_canonical_field(&mut hasher, &entry.session_id);
    update_canonical_field(&mut hasher, entry.actor_mode.as_sql_str());
    update_canonical_field(&mut hasher, entry.action_type.as_sql_str());
    update_canonical_field(&mut hasher, &entry.target);
    update_canonical_field(&mut hasher, entry.privilege_channel.as_sql_str());
    update_canonical_field(&mut hasher, &uid_s);
    update_canonical_field(&mut hasher, &entry.command_summary);
    update_canonical_field(&mut hasher, &entry.before_json);
    update_canonical_field(&mut hasher, &entry.after_json);
    update_canonical_field(&mut hasher, entry.verify_status.as_sql_str());
    update_canonical_field(&mut hasher, &dur_s);
    update_canonical_field(&mut hasher, entry.rollback_cmd.as_deref().unwrap_or(""));
    update_canonical_field(&mut hasher, &entry.prev_hash);

    hex::encode(hasher.finalize())
}

/// Streaming O(1)-RAM state machine for verifying `audit_ledger` integrity row-by-row.
///
/// Detects:
/// - [`ChainViolationKind::SequenceGap`] (deleted / skipped / non-monotonic `seq_no`)
/// - [`ChainViolationKind::PrevHashMismatch`] (broken link to predecessor or genesis hash)
/// - [`ChainViolationKind::HashMismatch`] (tampered column values vs `entry_hash`)
#[derive(Debug)]
pub struct ChainVerifierState {
    expected_seq_no: i64,
    expected_prev_hash: String,
    checked_entries: u64,
    head_seq_no: i64,
    head_hash: String,
    violations: Vec<ChainViolation>,
}

impl Default for ChainVerifierState {
    fn default() -> Self {
        Self::new()
    }
}

impl ChainVerifierState {
    /// Creates a fresh streaming verifier anchored at [`genesis_hash_hex`].
    #[must_use]
    pub fn new() -> Self {
        let genesis = genesis_hash_hex();
        Self {
            expected_seq_no: 1,
            expected_prev_hash: genesis.clone(),
            checked_entries: 0,
            head_seq_no: 0,
            head_hash: genesis,
            violations: Vec::new(),
        }
    }

    /// Feeds the next entry in ascending `seq_no` order.
    pub fn feed(&mut self, entry: &AuditEntry) {
        if entry.seq_no != self.expected_seq_no {
            self.violations.push(ChainViolation {
                seq_no: entry.seq_no,
                audit_id: entry.audit_id.clone(),
                kind: ChainViolationKind::SequenceGap,
                expected: self.expected_seq_no.to_string(),
                actual: entry.seq_no.to_string(),
            });
        }

        if entry.prev_hash != self.expected_prev_hash {
            self.violations.push(ChainViolation {
                seq_no: entry.seq_no,
                audit_id: entry.audit_id.clone(),
                kind: ChainViolationKind::PrevHashMismatch,
                expected: self.expected_prev_hash.clone(),
                actual: entry.prev_hash.clone(),
            });
        }

        let recomputed = compute_entry_hash(entry);
        if recomputed != entry.entry_hash {
            self.violations.push(ChainViolation {
                seq_no: entry.seq_no,
                audit_id: entry.audit_id.clone(),
                kind: ChainViolationKind::HashMismatch,
                expected: recomputed,
                actual: entry.entry_hash.clone(),
            });
        }

        self.checked_entries = self.checked_entries.saturating_add(1);
        self.expected_seq_no = entry.seq_no.saturating_add(1);
        self.expected_prev_hash = entry.entry_hash.clone();
        self.head_seq_no = entry.seq_no;
        self.head_hash = entry.entry_hash.clone();
    }

    /// Finalizes verification and returns the structured report.
    #[must_use]
    pub fn finish(self) -> AuditChainVerification {
        AuditChainVerification {
            valid: self.violations.is_empty(),
            checked_entries: self.checked_entries,
            head_seq_no: self.head_seq_no,
            head_hash: self.head_hash,
            violations: self.violations,
        }
    }
}

/// Computes a deterministic structural diff between `before_json` and `after_json`.
pub fn diff_json_values(
    before_json: &str,
    after_json: &str,
) -> Result<Vec<AuditDiffField>, StorageError> {
    let before = parse_optional_json(before_json)?;
    let after = parse_optional_json(after_json)?;
    let mut out = Vec::new();
    collect_diff("", &before, &after, &mut out);
    Ok(out)
}

fn parse_optional_json(raw: &str) -> Result<Value, StorageError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(Value::Null)
    } else {
        Ok(serde_json::from_str(trimmed)?)
    }
}

fn collect_diff(path: &str, before: &Value, after: &Value, out: &mut Vec<AuditDiffField>) {
    if before == after {
        return;
    }

    match (before, after) {
        (Value::Object(b_map), Value::Object(a_map)) => {
            let mut keys: BTreeSet<&str> = BTreeSet::new();
            for k in b_map.keys() {
                keys.insert(k.as_str());
            }
            for k in a_map.keys() {
                keys.insert(k.as_str());
            }

            for k in keys {
                let child_path = if path.is_empty() {
                    k.to_owned()
                } else {
                    format!("{path}.{k}")
                };
                match (b_map.get(k), a_map.get(k)) {
                    (Some(bv), Some(av)) => collect_diff(&child_path, bv, av, out),
                    (None, Some(av)) => out.push(AuditDiffField {
                        path: child_path,
                        before: None,
                        after: Some(format_json_leaf(av)),
                        kind: AuditDiffKind::Added,
                    }),
                    (Some(bv), None) => out.push(AuditDiffField {
                        path: child_path,
                        before: Some(format_json_leaf(bv)),
                        after: None,
                        kind: AuditDiffKind::Removed,
                    }),
                    (None, None) => {}
                }
            }
        }
        (Value::Null, av) => out.push(AuditDiffField {
            path: if path.is_empty() {
                "$".to_owned()
            } else {
                path.to_owned()
            },
            before: None,
            after: Some(format_json_leaf(av)),
            kind: AuditDiffKind::Added,
        }),
        (bv, Value::Null) => out.push(AuditDiffField {
            path: if path.is_empty() {
                "$".to_owned()
            } else {
                path.to_owned()
            },
            before: Some(format_json_leaf(bv)),
            after: None,
            kind: AuditDiffKind::Removed,
        }),
        (bv, av) => out.push(AuditDiffField {
            path: if path.is_empty() {
                "$".to_owned()
            } else {
                path.to_owned()
            },
            before: Some(format_json_leaf(bv)),
            after: Some(format_json_leaf(av)),
            kind: AuditDiffKind::Changed,
        }),
    }
}

fn format_json_leaf(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Evaluates whether an [`AuditEntry`] matches all non-cursor predicates of [`AuditQueryFilter`].
#[must_use]
pub(crate) fn matches_audit_filter(entry: &AuditEntry, filter: &AuditQueryFilter) -> bool {
    if let Some(actions) = &filter.action_types
        && !actions.is_empty()
        && !actions.contains(&entry.action_type)
    {
        return false;
    }

    if let Some(statuses) = &filter.verify_statuses
        && !statuses.is_empty()
        && !statuses.contains(&entry.verify_status)
    {
        return false;
    }

    if let Some(target_sub) = &filter.target_contains {
        let needle = target_sub.trim();
        if !needle.is_empty() && !entry.target.to_lowercase().contains(&needle.to_lowercase()) {
            return false;
        }
    }

    if let Some(sess) = &filter.session_id
        && entry.session_id != *sess
    {
        return false;
    }

    if let Some(since) = filter.since_utc_ms
        && entry.ts_utc_ms < since
    {
        return false;
    }

    if let Some(until) = filter.until_utc_ms
        && entry.ts_utc_ms > until
    {
        return false;
    }

    if let Some(kw) = &filter.keyword {
        let needle = kw.trim().to_lowercase();
        if !needle.is_empty() {
            let hit = entry.target.to_lowercase().contains(&needle)
                || entry.command_summary.to_lowercase().contains(&needle)
                || entry.before_json.to_lowercase().contains(&needle)
                || entry.after_json.to_lowercase().contains(&needle)
                || entry
                    .rollback_cmd
                    .as_deref()
                    .is_some_and(|c| c.to_lowercase().contains(&needle));
            if !hit {
                return false;
            }
        }
    }

    true
}
