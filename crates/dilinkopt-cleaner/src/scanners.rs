//! Large-file, empty-directory, orphan-cache, broken-APK scanners, and storage treemap analyzer.
//!
//! Every mutating operation enforces mandatory `dry_run: bool` (zero deletions when `true`),
//! permanent `FileSieve` protection, and structured `CleanupReport` telemetry.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::CleanupReport;
use crate::sieve::{FileSieve, normalize_path};

const ZIP_LOCAL_HEADER_MAGIC: [u8; 4] = [0x50, 0x4b, 0x03, 0x04];
const ZIP_EOCD_MAGIC: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
const ZIP_TAIL_WINDOW: u64 = 65_568;

/// Large file candidate returned by `scan_large_files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LargeFileCandidate {
    pub path: PathBuf,
    pub size_bytes: u64,
}

/// Result of scanning for large files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LargeFileScanResult {
    pub files: Vec<LargeFileCandidate>,
    pub skipped_exempt_count: usize,
    pub errors: Vec<String>,
}

/// Scans `roots` for regular files `>= min_size_bytes` (descending by size, bounded by `limit`),
/// strictly skipping symlinks and `FileSieve`-protected paths.
pub fn scan_large_files(
    roots: &[&Path],
    min_size_bytes: u64,
    limit: usize,
    sieve: &FileSieve,
) -> LargeFileScanResult {
    let mut res = LargeFileScanResult::default();
    for &root in roots {
        for entry_res in WalkDir::new(root).follow_links(false) {
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    res.errors.push(format!("walk error: {err}"));
                    continue;
                }
            };
            if entry.file_type().is_symlink() || !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            if sieve.is_protected(path) {
                res.skipped_exempt_count = res.skipped_exempt_count.saturating_add(1);
                continue;
            }
            match entry.metadata() {
                Ok(meta) if meta.len() >= min_size_bytes => {
                    res.files.push(LargeFileCandidate {
                        path: path.to_path_buf(),
                        size_bytes: meta.len(),
                    });
                }
                Ok(_) => {}
                Err(err) => res
                    .errors
                    .push(format!("metadata failed for {}: {err}", normalize_path(path))),
            }
        }
    }
    res.files.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    if limit > 0 && res.files.len() > limit {
        res.files.truncate(limit);
    }
    res
}

/// Deletes a list of regular files under `FileSieve` protection and mandatory `dry_run`.
pub fn clean_files(paths: &[PathBuf], sieve: &FileSieve, dry_run: bool) -> CleanupReport {
    let mut report = CleanupReport {
        dry_run,
        ..CleanupReport::default()
    };

    for path in paths {
        if sieve.is_protected(path) {
            report.skipped_exempt_count = report.skipped_exempt_count.saturating_add(1);
            continue;
        }
        let size = fs::symlink_metadata(path).map(|m| m.len()).unwrap_or(0);
        report.candidate_count = report.candidate_count.saturating_add(1);
        report.estimated_reclaim_bytes = report.estimated_reclaim_bytes.saturating_add(size);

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
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(size);
            }
            Err(err) => report.errors.push(format!(
                "failed to delete {}: {err}",
                normalize_path(path)
            )),
        }
    }

    report
}

/// Result of scanning for empty directories.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmptyDirScanResult {
    /// Empty directories ordered deepest-first for safe bottom-up removal.
    pub empty_dirs: Vec<PathBuf>,
    pub skipped_exempt_count: usize,
    pub errors: Vec<String>,
}

/// Finds empty directories (including nested empty directory trees) under `roots`,
/// never returning `roots` themselves and never returning `FileSieve`-protected directories.
pub fn scan_empty_dirs(roots: &[&Path], sieve: &FileSieve) -> EmptyDirScanResult {
    let mut res = EmptyDirScanResult::default();
    let mut known_empty: HashSet<PathBuf> = HashSet::new();

    for &root in roots {
        let mut dirs: Vec<PathBuf> = Vec::new();
        for entry_res in WalkDir::new(root).follow_links(false) {
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    res.errors.push(format!("walk error: {err}"));
                    continue;
                }
            };
            if entry.file_type().is_symlink() || !entry.file_type().is_dir() {
                continue;
            }
            let path = entry.path();
            if path == root {
                continue;
            }
            if sieve.is_protected(path) {
                res.skipped_exempt_count = res.skipped_exempt_count.saturating_add(1);
                continue;
            }
            dirs.push(path.to_path_buf());
        }

        // Evaluate bottom-up (deepest first) so parents containing only empty removable dirs are found.
        dirs.sort_by(|a, b| {
            b.components()
                .count()
                .cmp(&a.components().count())
                .then_with(|| a.cmp(b))
        });

        for dir in dirs {
            let read_dir = match fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(err) => {
                    res.errors
                        .push(format!("read_dir failed for {}: {err}", normalize_path(&dir)));
                    continue;
                }
            };
            let mut is_empty = true;
            for child_res in read_dir {
                match child_res {
                    Ok(child) => {
                        let child_path = child.path();
                        if !known_empty.contains(&child_path) {
                            is_empty = false;
                            break;
                        }
                    }
                    Err(err) => {
                        res.errors.push(format!(
                            "dir entry error in {}: {err}",
                            normalize_path(&dir)
                        ));
                        is_empty = false;
                        break;
                    }
                }
            }
            if is_empty {
                known_empty.insert(dir.clone());
                res.empty_dirs.push(dir);
            }
        }
    }

    res
}

/// Removes empty directories deepest-first, strictly honoring `dry_run` and `FileSieve`.
pub fn clean_empty_dirs(
    scan: &EmptyDirScanResult,
    sieve: &FileSieve,
    dry_run: bool,
) -> CleanupReport {
    let mut report = CleanupReport {
        dry_run,
        skipped_exempt_count: scan.skipped_exempt_count,
        ..CleanupReport::default()
    };

    for dir in &scan.empty_dirs {
        if sieve.is_protected(dir) {
            report.skipped_exempt_count = report.skipped_exempt_count.saturating_add(1);
            continue;
        }
        report.candidate_count = report.candidate_count.saturating_add(1);
        if dry_run {
            continue;
        }
        if let Err(err) = sieve.ensure_deletable(dir) {
            report.skipped_exempt_count = report.skipped_exempt_count.saturating_add(1);
            report.errors.push(err.to_string());
            continue;
        }
        match fs::remove_dir(dir) {
            Ok(()) => {
                report.deleted_count = report.deleted_count.saturating_add(1);
            }
            Err(err) => report.errors.push(format!(
                "failed to remove empty dir {}: {err}",
                normalize_path(dir)
            )),
        }
    }

    report
}

/// Orphan cache directory left behind by an uninstalled Android package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanCacheCandidate {
    pub package_name: String,
    pub path: PathBuf,
    pub total_bytes: u64,
    pub file_count: usize,
}

/// Result of scanning an Android `Android/data` (or cache) directory for orphan caches.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanCacheScanResult {
    pub orphans: Vec<OrphanCacheCandidate>,
    pub skipped_exempt_count: usize,
    pub errors: Vec<String>,
}

/// Scans `android_data_root` for `<package_id>` directories absent from `installed_packages`,
/// skipping any `FileSieve`-protected directory or file.
pub fn scan_orphan_caches(
    android_data_root: &Path,
    installed_packages: &HashSet<String>,
    sieve: &FileSieve,
) -> OrphanCacheScanResult {
    let mut res = OrphanCacheScanResult::default();
    let entries = match fs::read_dir(android_data_root) {
        Ok(rd) => rd,
        Err(err) => {
            res.errors.push(format!(
                "failed to read orphan cache root {}: {err}",
                normalize_path(android_data_root)
            ));
            return res;
        }
    };

    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                res.errors.push(format!("read_dir entry error: {err}"));
                continue;
            }
        };
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let dir_name = entry.file_name().to_string_lossy().into_owned();
        // Only treat Android-package-shaped names (containing '.') as app data dirs.
        if !dir_name.contains('.') {
            continue;
        }
        if installed_packages.contains(&dir_name) {
            continue;
        }
        if sieve.is_protected(&path) {
            res.skipped_exempt_count = res.skipped_exempt_count.saturating_add(1);
            continue;
        }

        // Check if any nested path inside is protected by FileSieve (e.g., `.indexeddb.leveldb`).
        let mut total_bytes = 0u64;
        let mut file_count = 0usize;
        let mut contains_protected_child = false;
        for sub_res in WalkDir::new(&path).follow_links(false) {
            let Ok(sub) = sub_res else {
                continue;
            };
            if sieve.is_protected(sub.path()) {
                contains_protected_child = true;
                res.skipped_exempt_count = res.skipped_exempt_count.saturating_add(1);
                break;
            }
            if sub.file_type().is_file() {
                file_count = file_count.saturating_add(1);
                if let Ok(m) = sub.metadata() {
                    total_bytes = total_bytes.saturating_add(m.len());
                }
            }
        }
        if contains_protected_child {
            continue;
        }

        res.orphans.push(OrphanCacheCandidate {
            package_name: dir_name,
            path,
            total_bytes,
            file_count,
        });
    }

    res.orphans.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| a.package_name.cmp(&b.package_name))
    });
    res
}

/// Cleans discovered orphan cache directories while strictly enforcing `dry_run` and `FileSieve`.
pub fn clean_orphan_caches(
    scan: &OrphanCacheScanResult,
    sieve: &FileSieve,
    dry_run: bool,
) -> CleanupReport {
    let mut report = CleanupReport {
        dry_run,
        skipped_exempt_count: scan.skipped_exempt_count,
        ..CleanupReport::default()
    };

    for orphan in &scan.orphans {
        if sieve.is_protected(&orphan.path) {
            report.skipped_exempt_count = report.skipped_exempt_count.saturating_add(1);
            continue;
        }
        // Double-check no protected descendants appeared before removal.
        let mut blocked = false;
        for sub in WalkDir::new(&orphan.path).follow_links(false).into_iter().flatten() {
            if sieve.is_protected(sub.path()) {
                blocked = true;
                break;
            }
        }
        if blocked {
            report.skipped_exempt_count = report.skipped_exempt_count.saturating_add(1);
            continue;
        }

        report.candidate_count = report.candidate_count.saturating_add(1);
        report.estimated_reclaim_bytes = report
            .estimated_reclaim_bytes
            .saturating_add(orphan.total_bytes);

        if dry_run {
            continue;
        }

        match fs::remove_dir_all(&orphan.path) {
            Ok(()) => {
                report.deleted_count = report.deleted_count.saturating_add(1);
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(orphan.total_bytes);
            }
            Err(err) => report.errors.push(format!(
                "failed to remove orphan cache {}: {err}",
                normalize_path(&orphan.path)
            )),
        }
    }

    report
}

/// Reason an `.apk` file is flagged as broken/incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BrokenApkReason {
    EmptyOrTruncated,
    InvalidZipMagic,
    MissingEocd,
    Unreadable,
}

/// Broken or incomplete `.apk` candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokenApkCandidate {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub reason: BrokenApkReason,
}

/// Result of scanning for broken/corrupted `.apk` files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokenApkScanResult {
    pub broken_apks: Vec<BrokenApkCandidate>,
    pub skipped_exempt_count: usize,
    pub errors: Vec<String>,
}

/// Scans `roots` for corrupted/truncated `.apk` files (missing `PK\x03\x04` or tail EOCD),
/// strictly skipping `FileSieve`-protected paths.
pub fn scan_broken_apks(roots: &[&Path], sieve: &FileSieve) -> BrokenApkScanResult {
    let mut res = BrokenApkScanResult::default();
    for &root in roots {
        for entry_res in WalkDir::new(root).follow_links(false) {
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    res.errors.push(format!("walk error: {err}"));
                    continue;
                }
            };
            if entry.file_type().is_symlink() || !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let is_apk = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("apk"));
            if !is_apk {
                continue;
            }
            if sieve.is_protected(path) {
                res.skipped_exempt_count = res.skipped_exempt_count.saturating_add(1);
                continue;
            }
            let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if let Some(reason) = inspect_apk_integrity(path, size_bytes) {
                res.broken_apks.push(BrokenApkCandidate {
                    path: path.to_path_buf(),
                    size_bytes,
                    reason,
                });
            }
        }
    }
    res.broken_apks.sort_by(|a, b| a.path.cmp(&b.path));
    res
}

/// Deletes broken `.apk` candidates under `FileSieve` protection and mandatory `dry_run`.
pub fn clean_broken_apks(
    scan: &BrokenApkScanResult,
    sieve: &FileSieve,
    dry_run: bool,
) -> CleanupReport {
    let paths: Vec<PathBuf> = scan.broken_apks.iter().map(|c| c.path.clone()).collect();
    let mut report = clean_files(&paths, sieve, dry_run);
    report.skipped_exempt_count = report
        .skipped_exempt_count
        .saturating_add(scan.skipped_exempt_count);
    report
}

fn inspect_apk_integrity(path: &Path, size_bytes: u64) -> Option<BrokenApkReason> {
    if size_bytes < 22 {
        return Some(BrokenApkReason::EmptyOrTruncated);
    }
    let Ok(mut file) = File::open(path) else {
        return Some(BrokenApkReason::Unreadable);
    };
    let mut head = [0u8; 4];
    if file.read_exact(&mut head).is_err() {
        return Some(BrokenApkReason::Unreadable);
    }
    if head != ZIP_LOCAL_HEADER_MAGIC {
        return Some(BrokenApkReason::InvalidZipMagic);
    }
    let tail_len = usize::try_from(size_bytes.min(ZIP_TAIL_WINDOW)).unwrap_or(65_568);
    let tail_start = size_bytes.saturating_sub(tail_len as u64);
    if file.seek(SeekFrom::Start(tail_start)).is_err() {
        return Some(BrokenApkReason::Unreadable);
    }
    let mut tail = vec![0u8; tail_len];
    if file.read_exact(&mut tail).is_err() {
        return Some(BrokenApkReason::Unreadable);
    }
    let has_eocd = tail.windows(4).rev().any(|w| w == ZIP_EOCD_MAGIC);
    if has_eocd {
        None
    } else {
        Some(BrokenApkReason::MissingEocd)
    }
}

/// Treemap node aggregating storage usage per directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageTreeNode {
    pub name: String,
    pub path: String,
    pub total_bytes: u64,
    pub file_count: usize,
    pub protected: bool,
    pub children: Vec<StorageTreeNode>,
}

/// Builds a bounded-depth storage treemap summary for `root` without following symlinks.
#[must_use]
pub fn build_storage_treemap(root: &Path, max_depth: usize, sieve: &FileSieve) -> StorageTreeNode {
    let mut dir_sizes: HashMap<PathBuf, (u64, usize)> = HashMap::new();

    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if entry.file_type().is_symlink() || !entry.file_type().is_file() {
            continue;
        }
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        let mut cur = entry.path().parent();
        while let Some(dir) = cur {
            if !dir.starts_with(root) {
                break;
            }
            let slot = dir_sizes.entry(dir.to_path_buf()).or_insert((0, 0));
            slot.0 = slot.0.saturating_add(size);
            slot.1 = slot.1.saturating_add(1);
            if dir == root {
                break;
            }
            cur = dir.parent();
        }
    }

    build_tree_node(root, 0, max_depth, &dir_sizes, sieve)
}

fn build_tree_node(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    dir_sizes: &HashMap<PathBuf, (u64, usize)>,
    sieve: &FileSieve,
) -> StorageTreeNode {
    let (total_bytes, file_count) = dir_sizes.get(dir).copied().unwrap_or((0, 0));
    let name = dir
        .file_name()
        .map_or_else(|| normalize_path(dir), |n| n.to_string_lossy().into_owned());
    let mut children = Vec::new();
    if depth < max_depth
        && let Ok(entries) = fs::read_dir(dir)
    {
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() && !ft.is_symlink() {
                children.push(build_tree_node(
                    &entry.path(),
                    depth.saturating_add(1),
                    max_depth,
                    dir_sizes,
                    sieve,
                ));
            }
        }
        children.sort_by(|a, b| {
            b.total_bytes
                .cmp(&a.total_bytes)
                .then_with(|| a.name.cmp(&b.name))
        });
    }
    StorageTreeNode {
        name,
        path: normalize_path(dir),
        total_bytes,
        file_count,
        protected: sieve.is_protected(dir),
        children,
    }
}
