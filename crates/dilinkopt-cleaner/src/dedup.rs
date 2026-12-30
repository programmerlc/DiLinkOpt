//! 3-Stage Lightning Duplicate Finder (`walkdir` + `blake3`) with `< 256 KB` streaming RAM.
//!
//! - Stage 1: Exact file-size bucketing (ignoring symlinks, files `< min_size_bytes`, and `FileSieve` paths).
//! - Stage 2: 4 KiB head + 4 KiB tail BLAKE3 pre-hash bucketing.
//! - Stage 3: Full streaming BLAKE3 hash via a single reusable 64 KiB buffer + smart retention arbiter.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::sieve::{FileSieve, normalize_path};
use crate::{CleanerError, CleanupReport, DuplicateGroup};

/// Pre-hash head/tail window size (4 KiB each).
pub const PREHASH_EDGE_BYTES: usize = 4_096;
/// Fixed streaming hash buffer size (64 KiB -> total streaming heap < 256 KB).
pub const STREAM_HASH_BUFFER_BYTES: usize = 65_536;

/// Policy for choosing which copy in a duplicate group to retain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RetentionStrategy {
    /// Keep the most recently modified file (tie-break: shallowest path, then lexicographical).
    #[default]
    KeepNewest,
    /// Keep the file with the shallowest directory depth (tie-break: newest mtime, then lexicographical).
    KeepShallowest,
}

/// Configuration for the 3-stage duplicate finder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DedupConfig {
    /// Minimum regular file size in bytes to consider (default: 1 byte).
    pub min_size_bytes: u64,
    /// Strategy selecting which copy is kept vs marked deletable.
    pub retention_strategy: RetentionStrategy,
}

impl Default for DedupConfig {
    fn default() -> Self {
        Self {
            min_size_bytes: 1,
            retention_strategy: RetentionStrategy::KeepNewest,
        }
    }
}

/// Duplicate group enriched with retention arbitration results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateCandidateGroup {
    pub blake3_hex: String,
    pub size_bytes: u64,
    pub retained_path: PathBuf,
    pub deletable_paths: Vec<PathBuf>,
}

impl DuplicateCandidateGroup {
    /// Converts into the compact serializable `DuplicateGroup` representation.
    #[must_use]
    pub fn to_summary(&self) -> DuplicateGroup {
        let mut paths = Vec::with_capacity(self.deletable_paths.len().saturating_add(1));
        paths.push(normalize_path(&self.retained_path));
        for p in &self.deletable_paths {
            paths.push(normalize_path(p));
        }
        DuplicateGroup {
            blake3_hex: self.blake3_hex.clone(),
            size_bytes: self.size_bytes,
            paths,
        }
    }

    /// Total bytes reclaimable by removing `deletable_paths` while preserving `retained_path`.
    #[must_use]
    pub fn reclaimable_bytes(&self) -> u64 {
        self.size_bytes
            .saturating_mul(self.deletable_paths.len() as u64)
    }
}

/// Telemetry & candidates returned by the 3-stage duplicate finder.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DedupScanResult {
    pub files_inspected: usize,
    pub skipped_exempt_count: usize,
    pub stage1_size_candidates: usize,
    pub stage2_prehash_candidates: usize,
    pub groups: Vec<DuplicateCandidateGroup>,
    pub total_reclaimable_bytes: u64,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone)]
struct FileCandidate {
    path: PathBuf,
    mtime_nanos: u128,
    depth: usize,
}

/// Executes the 3-stage lightning duplicate finder across `roots` under `FileSieve` protection.
pub fn scan_duplicates(
    roots: &[&Path],
    config: &DedupConfig,
    sieve: &FileSieve,
) -> DedupScanResult {
    let mut result = DedupScanResult::default();
    let mut by_size: HashMap<u64, Vec<FileCandidate>> = HashMap::new();

    // Stage 1: Group regular files >= min_size_bytes by exact size (never follow symlinks).
    for &root in roots {
        for entry_res in WalkDir::new(root).follow_links(false) {
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    result.errors.push(format!("walk error: {err}"));
                    continue;
                }
            };
            let path = entry.path();
            if entry.file_type().is_symlink() {
                continue;
            }
            if sieve.is_protected(path) {
                if entry.file_type().is_file() {
                    result.skipped_exempt_count = result.skipped_exempt_count.saturating_add(1);
                }
                continue;
            }
            if !entry.file_type().is_file() {
                continue;
            }

            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(err) => {
                    result
                        .errors
                        .push(format!("metadata failed for {}: {err}", normalize_path(path)));
                    continue;
                }
            };
            result.files_inspected = result.files_inspected.saturating_add(1);

            let size = meta.len();
            if size < config.min_size_bytes {
                continue;
            }

            let mtime_nanos = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            let depth = path.components().count();

            by_size.entry(size).or_default().push(FileCandidate {
                path: path.to_path_buf(),
                mtime_nanos,
                depth,
            });
        }
    }

    // Stage 2: 4 KiB head + 4 KiB tail BLAKE3 pre-hash for size buckets with >= 2 files.
    let mut edge_buf = vec![0u8; PREHASH_EDGE_BYTES];
    let mut by_prehash: HashMap<(u64, [u8; 32]), Vec<FileCandidate>> = HashMap::new();

    for (size, candidates) in by_size {
        if candidates.len() < 2 {
            continue;
        }
        result.stage1_size_candidates = result
            .stage1_size_candidates
            .saturating_add(candidates.len());

        for cand in candidates {
            match compute_edge_prehash(&cand.path, size, &mut edge_buf) {
                Ok(prehash) => {
                    by_prehash.entry((size, prehash)).or_default().push(cand);
                }
                Err(err) => {
                    result.errors.push(format!(
                        "prehash failed for {}: {err}",
                        normalize_path(&cand.path)
                    ));
                }
            }
        }
    }

    // Stage 3: Full streaming BLAKE3 with single reusable 64 KiB buffer (< 256 KB RAM).
    let mut stream_buf = vec![0u8; STREAM_HASH_BUFFER_BYTES];
    let mut by_full_hash: HashMap<(u64, String), Vec<FileCandidate>> = HashMap::new();

    for ((size, _), candidates) in by_prehash {
        if candidates.len() < 2 {
            continue;
        }
        result.stage2_prehash_candidates = result
            .stage2_prehash_candidates
            .saturating_add(candidates.len());

        for cand in candidates {
            match compute_full_blake3(&cand.path, &mut stream_buf) {
                Ok(hex_digest) => {
                    by_full_hash
                        .entry((size, hex_digest))
                        .or_default()
                        .push(cand);
                }
                Err(err) => {
                    result.errors.push(format!(
                        "full hash failed for {}: {err}",
                        normalize_path(&cand.path)
                    ));
                }
            }
        }
    }

    // Smart retention arbitration per verified duplicate group.
    for ((size_bytes, blake3_hex), mut candidates) in by_full_hash {
        if candidates.len() < 2 {
            continue;
        }
        sort_for_retention(&mut candidates, config.retention_strategy);
        let mut iter = candidates.into_iter();
        if let Some(retained) = iter.next() {
            let deletable_paths: Vec<PathBuf> = iter.map(|c| c.path).collect();
            let group = DuplicateCandidateGroup {
                blake3_hex,
                size_bytes,
                retained_path: retained.path,
                deletable_paths,
            };
            result.total_reclaimable_bytes = result
                .total_reclaimable_bytes
                .saturating_add(group.reclaimable_bytes());
            result.groups.push(group);
        }
    }

    // Deterministic descending sort by reclaimable bytes, then hash.
    result.groups.sort_by(|a, b| {
        b.reclaimable_bytes()
            .cmp(&a.reclaimable_bytes())
            .then_with(|| a.blake3_hex.cmp(&b.blake3_hex))
    });

    result
}

/// Deletes duplicate candidates selected by `scan_duplicates`, strictly respecting `dry_run`
/// and re-verifying `FileSieve` before every single `fs::remove_file`.
pub fn clean_duplicates(
    scan: &DedupScanResult,
    sieve: &FileSieve,
    dry_run: bool,
) -> CleanupReport {
    let mut report = CleanupReport {
        dry_run,
        skipped_exempt_count: scan.skipped_exempt_count,
        ..CleanupReport::default()
    };

    for group in &scan.groups {
        for path in &group.deletable_paths {
            if sieve.is_protected(path) {
                report.skipped_exempt_count = report.skipped_exempt_count.saturating_add(1);
                continue;
            }
            let file_size = fs::symlink_metadata(path)
                .map(|m| m.len())
                .unwrap_or(group.size_bytes);

            report.candidate_count = report.candidate_count.saturating_add(1);
            report.estimated_reclaim_bytes =
                report.estimated_reclaim_bytes.saturating_add(file_size);

            if dry_run {
                continue;
            }

            if let Err(err) = sieve.ensure_deletable(path) {
                report.skipped_exempt_count = report.skipped_exempt_count.saturating_add(1);
                report.errors.push(err.to_string());
                continue;
            }

            match fs::remove_file(path) {
                Ok(()) => {
                    report.deleted_count = report.deleted_count.saturating_add(1);
                    report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(file_size);
                }
                Err(err) => {
                    report.errors.push(format!(
                        "failed to remove duplicate {}: {err}",
                        normalize_path(path)
                    ));
                }
            }
        }
    }

    report
}

fn sort_for_retention(candidates: &mut [FileCandidate], strategy: RetentionStrategy) {
    candidates.sort_by(|a, b| match strategy {
        RetentionStrategy::KeepNewest => b
            .mtime_nanos
            .cmp(&a.mtime_nanos)
            .then_with(|| a.depth.cmp(&b.depth))
            .then_with(|| a.path.cmp(&b.path)),
        RetentionStrategy::KeepShallowest => a
            .depth
            .cmp(&b.depth)
            .then_with(|| b.mtime_nanos.cmp(&a.mtime_nanos))
            .then_with(|| a.path.cmp(&b.path)),
    });
}

fn compute_edge_prehash(
    path: &Path,
    size: u64,
    edge_buf: &mut [u8],
) -> Result<[u8; 32], CleanerError> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();

    if size <= (PREHASH_EDGE_BYTES.saturating_mul(2)) as u64 {
        loop {
            let n = file.read(edge_buf)?;
            if n == 0 {
                break;
            }
            if let Some(chunk) = edge_buf.get(0..n) {
                hasher.update(chunk);
            }
        }
    } else {
        // Head 4 KiB
        let head_len = PREHASH_EDGE_BYTES.min(edge_buf.len());
        if let Some(head_slice) = edge_buf.get_mut(0..head_len) {
            file.read_exact(head_slice)?;
            hasher.update(head_slice);
        }
        // Tail 4 KiB
        let tail_offset = size.saturating_sub(PREHASH_EDGE_BYTES as u64);
        file.seek(SeekFrom::Start(tail_offset))?;
        if let Some(tail_slice) = edge_buf.get_mut(0..head_len) {
            file.read_exact(tail_slice)?;
            hasher.update(tail_slice);
        }
    }

    Ok(*hasher.finalize().as_bytes())
}

fn compute_full_blake3(path: &Path, stream_buf: &mut [u8]) -> Result<String, CleanerError> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    loop {
        let n = file.read(stream_buf)?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = stream_buf.get(0..n) {
            hasher.update(chunk);
        }
    }
    Ok(hasher.finalize().to_hex().to_string())
}
