//! Pure-Rust 3-stage lightning duplicate finder (`walkdir` + `blake3`),
//! permanent `FileSieve` vehicle-safety exemption firewall, large/empty/orphan/broken-APK
//! scanners with mandatory `dry_run`, and storage treemap analyzer.

pub mod dedup;
pub mod scanners;
pub mod sieve;

use std::path::Path;

use dilinkopt_log::LogModule;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use walkdir::WalkDir;

pub use crate::dedup::{
    DedupConfig, DedupScanResult, DuplicateCandidateGroup, PREHASH_EDGE_BYTES, RetentionStrategy,
    STREAM_HASH_BUFFER_BYTES, clean_duplicates, scan_duplicates,
};
pub use crate::scanners::{
    BrokenApkCandidate, BrokenApkReason, BrokenApkScanResult, EmptyDirScanResult,
    LargeFileCandidate, LargeFileScanResult, OrphanCacheCandidate, OrphanCacheScanResult,
    StorageTreeNode, build_storage_treemap, clean_broken_apks, clean_empty_dirs, clean_files,
    clean_orphan_caches, scan_broken_apks, scan_empty_dirs, scan_large_files, scan_orphan_caches,
};
pub use crate::sieve::{ExemptionMatch, FileSieve, FileSieveConfig};

/// Logging module tag for storage cleaner operations.
pub const LOG_MODULE: LogModule = LogModule::Cleaner;

/// Permanent vehicle-data protection keywords that must never be deleted.
pub const PROTECTED_PATH_SEGMENTS: &[&str] = &[
    "Emergency",
    "Lock",
    "Event",
    "Sentry",
    "byd",
    "autonavi",
    "amap",
    ".indexeddb.leveldb",
    "DiLinkOpt",
];

/// Duplicate file candidate group produced by the 3-stage scanner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub blake3_hex: String,
    pub size_bytes: u64,
    pub paths: Vec<String>,
}

/// Structured outcome of any cleanup execution (or `dry_run` preview).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupReport {
    pub dry_run: bool,
    pub candidate_count: usize,
    pub estimated_reclaim_bytes: u64,
    pub reclaimed_bytes: u64,
    pub deleted_count: usize,
    pub skipped_exempt_count: usize,
    pub errors: Vec<String>,
}

impl CleanupReport {
    /// Serializes this report to compact JSON for audit ledger / telemetry logging.
    pub fn to_json(&self) -> Result<String, CleanerError> {
        serde_json::to_string(self)
            .map_err(|err| CleanerError::Serialization(err.to_string()))
    }
}

/// Errors produced by storage scanning and cleaning routines.
#[derive(Debug, Error)]
pub enum CleanerError {
    #[error("I/O error during storage scan: {0}")]
    Io(#[from] std::io::Error),
    #[error("operation blocked by FileSieve protection: {0}")]
    ProtectedPath(String),
    #[error("invalid cleaner configuration: {0}")]
    InvalidConfig(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

/// Computes lowercase hexadecimal BLAKE3 digest for duplicate content verification.
#[must_use]
pub fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

/// Counts accessible regular files under `root` without following symlinks.
#[must_use]
pub fn count_regular_files(root: &Path) -> usize {
    WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_file())
        .count()
}

/// Returns crate metadata version for diagnostics.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::fs::{self, File};
    use std::io::Write;
    use std::path::PathBuf;

    fn write_bytes(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut f = File::create(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    }

    #[test]
    fn filesieve_protects_all_critical_vehicle_and_app_paths() -> Result<(), Box<dyn std::error::Error>> {
        let sieve = FileSieve::new();

        let protected_cases = [
            "sdcard/Dashcam/Emergency/clip_001.mp4",
            "sdcard/Dashcam/LOCK/clip_002.mp4",
            "sdcard/Dashcam/Event/clip_003.mp4",
            "sdcard/Sentry/2026/front.mp4",
            "sdcard/sentry_clips/front.mp4",
            "sdcard/Android/data/com.byd.avm/cache/a.bin",
            "sdcard/byd/settings.dat",
            "sdcard/Android/data/com.autonavi.amapauto/files/map.dat",
            "sdcard/autonavi/offline/beijing.map",
            "sdcard/amap/cache/tile.bin",
            "data/app_webview/Default/IndexedDB/https_x.indexeddb.leveldb/000005.ldb",
            "sdcard/Download/DiLinkOpt/rollback.txt",
            "sdcard/DCIM/Camera/IMG_20261229.jpg",
            "sdcard\\dcim\\camera\\VID_001.mp4",
        ];

        for case in protected_cases {
            let p = Path::new(case);
            assert!(sieve.is_protected(p), "expected FileSieve to protect {case}");
            assert!(sieve.ensure_deletable(p).is_err());
        }

        // Normal user downloads / music duplicates are allowed
        assert!(!sieve.is_protected(Path::new("sdcard/Download/Music/song_copy.flac")));
        assert!(!sieve.is_protected(Path::new("sdcard/Download/old_app.apk")));

        // Explicit opt-out for DCIM/Camera only affects DCIM/Camera, never the 9 permanent rules!
        let relaxed = FileSieve::with_config(&FileSieveConfig {
            allow_dcim_camera: true,
            extra_exempt_prefixes: vec!["sdcard/KeepMe".to_owned()],
            extra_exempt_regexes: vec![r"\.flac\.keep$".to_owned()],
        })?;
        assert!(!relaxed.is_protected(Path::new("sdcard/DCIM/Camera/IMG_1.jpg")));
        assert!(relaxed.is_protected(Path::new("sdcard/KeepMe/doc.pdf")));
        assert!(relaxed.is_protected(Path::new("sdcard/Music/track.flac.keep")));
        assert!(relaxed.is_protected(Path::new("sdcard/Sentry/clip.mp4")));
        assert!(relaxed.is_protected(Path::new("sdcard/Download/DiLinkOpt/rollback.txt")));

        Ok(())
    }

    #[test]
    fn three_stage_dedup_accuracy_dry_run_and_exemption_protection() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();

        // Build > 12 KiB payloads to exercise Stage 1 (size), Stage 2 (head+tail 4 KiB), and Stage 3 (full middle bytes)!
        let mut payload_a = vec![b'A'; 16_384];
        let mut payload_same_edges_diff_mid = payload_a.clone();
        if let Some(mid) = payload_same_edges_diff_mid.get_mut(8_192) {
            *mid = b'Z';
        }
        // Make payload_a distinct from a third file with different tail
        let mut payload_diff_tail = payload_a.clone();
        if let Some(last) = payload_diff_tail.last_mut() {
            *last = b'X';
        }
        if let Some(first) = payload_a.first_mut() {
            *first = b'H';
        }
        if let Some(first) = payload_same_edges_diff_mid.first_mut() {
            *first = b'H';
        }
        if let Some(first) = payload_diff_tail.first_mut() {
            *first = b'H';
        }

        let dup_shallow = root.join("music/track.flac");
        let dup_deep = root.join("music/backup/nested/track_copy.flac");
        let same_edges_unique = root.join("music/same_edges_diff_mid.flac");
        let diff_tail_unique = root.join("music/diff_tail.flac");

        // Protected files containing identical bytes to dup_shallow MUST NEVER be touched!
        let protected_sentry = root.join("Sentry/track.flac");
        let protected_autonavi = root.join("autonavi/track.flac");
        let protected_dilinkopt = root.join("DiLinkOpt/track.flac");
        let protected_leveldb = root.join("webview/app.indexeddb.leveldb/000001.ldb");

        write_bytes(&dup_shallow, &payload_a)?;
        write_bytes(&dup_deep, &payload_a)?;
        write_bytes(&same_edges_unique, &payload_same_edges_diff_mid)?;
        write_bytes(&diff_tail_unique, &payload_diff_tail)?;
        write_bytes(&protected_sentry, &payload_a)?;
        write_bytes(&protected_autonavi, &payload_a)?;
        write_bytes(&protected_dilinkopt, &payload_a)?;
        write_bytes(&protected_leveldb, &payload_a)?;

        let sieve = FileSieve::new();
        let scan = scan_duplicates(
            &[root],
            &DedupConfig {
                min_size_bytes: 1024,
                retention_strategy: RetentionStrategy::KeepShallowest,
            },
            &sieve,
        );

        assert_eq!(scan.skipped_exempt_count, 4);
        assert_eq!(scan.stage1_size_candidates, 4); // 4 non-protected 16 KiB files
        assert_eq!(scan.stage2_prehash_candidates, 3); // diff_tail eliminated at Stage 2!
        assert_eq!(scan.groups.len(), 1); // same_edges_diff_mid eliminated at Stage 3!
        let Some(group) = scan.groups.first() else {
            return Err("expected 1 duplicate group".into());
        };
        assert_eq!(group.retained_path, dup_shallow);
        assert_eq!(group.deletable_paths, vec![dup_deep.clone()]);
        assert_eq!(group.size_bytes, 16_384);
        assert_eq!(group.to_summary().paths.len(), 2);

        // dry_run = true MUST delete ZERO files!
        let dry_report = clean_duplicates(&scan, &sieve, true);
        assert!(dry_report.dry_run);
        assert_eq!(dry_report.deleted_count, 0);
        assert_eq!(dry_report.reclaimed_bytes, 0);
        assert_eq!(dry_report.candidate_count, 1);
        assert_eq!(dry_report.estimated_reclaim_bytes, 16_384);
        assert!(dup_deep.exists());
        assert!(dup_shallow.exists());

        // dry_run = false deletes ONLY dup_deep, leaving retained + all protected files untouched!
        let real_report = clean_duplicates(&scan, &sieve, false);
        assert!(!real_report.dry_run);
        assert_eq!(real_report.deleted_count, 1);
        assert_eq!(real_report.reclaimed_bytes, 16_384);
        assert_eq!(real_report.skipped_exempt_count, 4);
        assert!(real_report.errors.is_empty());
        assert!(!real_report.to_json()?.is_empty());

        assert!(!dup_deep.exists());
        assert!(dup_shallow.exists());
        assert!(same_edges_unique.exists());
        assert!(diff_tail_unique.exists());
        assert!(protected_sentry.exists());
        assert!(protected_autonavi.exists());
        assert!(protected_dilinkopt.exists());
        assert!(protected_leveldb.exists());

        Ok(())
    }

    #[test]
    fn large_files_empty_dirs_orphan_cache_broken_apk_and_treemap() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let sieve = FileSieve::new();

        // 1. Large files
        let big_ok = root.join("downloads/movie.mp4");
        let big_protected = root.join("Sentry/big_clip.mp4");
        write_bytes(&big_ok, &vec![1u8; 4096])?;
        write_bytes(&big_protected, &vec![2u8; 8192])?;

        let large_scan = scan_large_files(&[root], 2048, 10, &sieve);
        assert_eq!(large_scan.files.len(), 1);
        assert_eq!(large_scan.skipped_exempt_count, 1);
        let dry_large = clean_files(&[big_ok.clone(), big_protected.clone()], &sieve, true);
        assert_eq!(dry_large.deleted_count, 0);
        assert_eq!(dry_large.skipped_exempt_count, 1);
        assert!(big_ok.exists());
        assert!(big_protected.exists());

        // 2. Empty directories (nested empty + protected empty)
        let empty_parent = root.join("empty_outer");
        let empty_child = empty_parent.join("empty_inner");
        let protected_empty = root.join("DiLinkOpt/empty_protected");
        fs::create_dir_all(&empty_child)?;
        fs::create_dir_all(&protected_empty)?;

        let empty_scan = scan_empty_dirs(&[root], &sieve);
        assert!(empty_scan.empty_dirs.contains(&empty_child));
        assert!(empty_scan.empty_dirs.contains(&empty_parent));
        assert!(!empty_scan.empty_dirs.contains(&protected_empty));

        let dry_empty = clean_empty_dirs(&empty_scan, &sieve, true);
        assert_eq!(dry_empty.deleted_count, 0);
        assert!(empty_child.exists());

        let real_empty = clean_empty_dirs(&empty_scan, &sieve, false);
        assert_eq!(real_empty.deleted_count, 2);
        assert!(!empty_child.exists());
        assert!(!empty_parent.exists());
        assert!(protected_empty.exists());

        // 3. Orphan caches
        let android_data = root.join("Android/data");
        write_bytes(&android_data.join("com.installed.app/cache/a.tmp"), b"keep")?;
        write_bytes(&android_data.join("com.uninstalled.bloat/cache/b.tmp"), b"orphan1234")?;
        write_bytes(&android_data.join("com.autonavi.amapauto/cache/map.bin"), b"nav")?;
        write_bytes(
            &android_data.join("com.uninstalled.web/app.indexeddb.leveldb/001.ldb"),
            b"db",
        )?;

        let mut installed = HashSet::new();
        installed.insert("com.installed.app".to_owned());
        let orphan_scan = scan_orphan_caches(&android_data, &installed, &sieve);
        assert_eq!(orphan_scan.orphans.len(), 1);
        assert_eq!(
            orphan_scan.orphans.first().map(|o| o.package_name.as_str()),
            Some("com.uninstalled.bloat")
        );
        // Both com.autonavi.amapauto and the dir containing .indexeddb.leveldb were exempted!
        assert_eq!(orphan_scan.skipped_exempt_count, 2);

        let dry_orphan = clean_orphan_caches(&orphan_scan, &sieve, true);
        assert_eq!(dry_orphan.deleted_count, 0);
        assert!(android_data.join("com.uninstalled.bloat").exists());

        let real_orphan = clean_orphan_caches(&orphan_scan, &sieve, false);
        assert_eq!(real_orphan.deleted_count, 1);
        assert_eq!(real_orphan.reclaimed_bytes, 10);
        assert!(!android_data.join("com.uninstalled.bloat").exists());
        assert!(android_data.join("com.autonavi.amapauto/cache/map.bin").exists());
        assert!(
            android_data
                .join("com.uninstalled.web/app.indexeddb.leveldb/001.ldb")
                .exists()
        );

        // 4. Broken APKs
        let broken_zero = root.join("apks/empty.apk");
        let broken_magic = root.join("apks/notzip.apk");
        let broken_no_eocd = root.join("apks/truncated.apk");
        let valid_apk = root.join("apks/valid.apk");
        let protected_broken = root.join("DiLinkOpt/broken_protected.apk");

        write_bytes(&broken_zero, b"")?;
        write_bytes(&broken_magic, &[0u8; 64])?;
        let mut trunc = Vec::from([0x50u8, 0x4b, 0x03, 0x04]);
        trunc.extend_from_slice(&[0u8; 64]);
        write_bytes(&broken_no_eocd, &trunc)?;

        let mut valid = Vec::from([0x50u8, 0x4b, 0x03, 0x04]);
        valid.extend_from_slice(&[0u8; 32]);
        valid.extend_from_slice(&[0x50u8, 0x4b, 0x05, 0x06]);
        valid.extend_from_slice(&[0u8; 18]);
        write_bytes(&valid_apk, &valid)?;
        write_bytes(&protected_broken, b"")?;

        let apk_scan = scan_broken_apks(&[root], &sieve);
        assert_eq!(apk_scan.broken_apks.len(), 3);
        assert_eq!(apk_scan.skipped_exempt_count, 1);
        let reasons: Vec<BrokenApkReason> = apk_scan.broken_apks.iter().map(|c| c.reason).collect();
        assert!(reasons.contains(&BrokenApkReason::EmptyOrTruncated));
        assert!(reasons.contains(&BrokenApkReason::InvalidZipMagic));
        assert!(reasons.contains(&BrokenApkReason::MissingEocd));

        let dry_apk = clean_broken_apks(&apk_scan, &sieve, true);
        assert_eq!(dry_apk.deleted_count, 0);
        assert!(broken_zero.exists());

        let real_apk = clean_broken_apks(&apk_scan, &sieve, false);
        assert_eq!(real_apk.deleted_count, 3);
        assert!(valid_apk.exists());
        assert!(protected_broken.exists());

        // 5. Treemap
        let tree = build_storage_treemap(root, 2, &sieve);
        assert!(tree.total_bytes >= 4096);
        assert!(!tree.children.is_empty());

        // Explicit FileSieve direct block verification on clean_files
        let blocked_paths: Vec<PathBuf> = vec![protected_broken];
        let blocked_rep = clean_files(&blocked_paths, &sieve, false);
        assert_eq!(blocked_rep.deleted_count, 0);
        assert_eq!(blocked_rep.skipped_exempt_count, 1);

        Ok(())
    }

    #[test]
    fn dedup_keep_newest_retains_most_recently_modified_file() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let older = root.join("a_older.bin");
        let newer = root.join("nested/b_newer.bin");
        let content = vec![0x5Au8; 10_000];

        write_bytes(&older, &content)?;
        // Sleep briefly so filesystem mtime differs cleanly across Windows/Unix.
        std::thread::sleep(std::time::Duration::from_millis(50));
        write_bytes(&newer, &content)?;

        let sieve = FileSieve::new();
        let scan = scan_duplicates(
            &[root],
            &DedupConfig {
                min_size_bytes: 100,
                retention_strategy: RetentionStrategy::KeepNewest,
            },
            &sieve,
        );
        assert_eq!(scan.groups.len(), 1);
        let Some(group) = scan.groups.first() else {
            return Err("expected duplicate group".into());
        };
        assert_eq!(group.retained_path, newer);
        assert_eq!(group.deletable_paths, vec![older]);
        Ok(())
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(256))]

        #[test]
        fn fuzz_filesieve_never_panics_and_always_protects_critical_segments(
            prefix in "[a-zA-Z0-9_/-]{0,40}",
            suffix in "[a-zA-Z0-9_.-]{1,30}",
            seg_idx in 0usize..4usize
        ) {
            let sieve = FileSieve::new();
            let critical = [".indexeddb.leveldb", "autonavi", "Sentry", "DiLinkOpt"];
            let chosen = critical.get(seg_idx).copied().unwrap_or("DiLinkOpt");
            let full = format!("{prefix}/{chosen}/{suffix}");
            proptest::prop_assert!(sieve.is_protected(Path::new(&full)));
        }
    }
}
