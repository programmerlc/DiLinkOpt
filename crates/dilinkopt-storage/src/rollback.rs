//! POSIX 4-step atomic `rollback.txt` writer & SHA-256 integrity verifier.
//!
//! 4-Step atomic protocol (§4.3 & §6):
//! 1. Compute canonical body + `# SHA256: <hex>` header; write to sibling `.tmp.<uuid>`.
//! 2. `tmp.sync_all()` and close handle.
//! 3. Preserve previous valid file as `.bak` (synced), then atomically rename `.tmp.<uuid>` -> target.
//! 4. Sync parent directory metadata (`dir.sync_all()` on POSIX).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::StorageError;

const HEADER_VERSION_LINE: &str = "# DiLinkOpt Rollback Journal v3.1";
const SHA256_PREFIX: &str = "# SHA256: ";
const ACTIVE_USER_PREFIX: &str = "# ActiveUser: ";

/// Header metadata embedded into `rollback.txt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackHeader {
    pub active_uid: i32,
    pub vehicle: String,
    pub boot_id: String,
}

/// Parsed content of a `rollback.txt` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackFileContent {
    pub sha256_hex: String,
    pub active_uid: Option<i32>,
    pub commands: Vec<String>,
}

/// Integrity verification report emitted by [`verify_rollback_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackVerification {
    pub valid: bool,
    pub expected_sha256: String,
    pub actual_sha256: String,
    pub command_count: usize,
    pub active_uid: Option<i32>,
}

/// Atomically writes `rollback.txt` using the POSIX 4-step protocol with a `# SHA256:` header.
pub fn write_rollback_file(
    path: &Path,
    header: &RollbackHeader,
    commands: &[String],
) -> Result<RollbackVerification, StorageError> {
    let body = build_canonical_body(header, commands);
    let digest = sha256_hex(body.as_bytes());
    let full_text = format!("{HEADER_VERSION_LINE}\n{SHA256_PREFIX}{digest}\n{body}");

    atomic_write_bytes(path, full_text.as_bytes(), true)?;

    let command_count = commands
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .count();

    Ok(RollbackVerification {
        valid: true,
        expected_sha256: digest.clone(),
        actual_sha256: digest,
        command_count,
        active_uid: Some(header.active_uid),
    })
}

/// Reads and verifies the `# SHA256:` header of a `rollback.txt` file.
pub fn verify_rollback_file(path: &Path) -> Result<RollbackVerification, StorageError> {
    let raw = fs::read_to_string(path)?;
    let normalized = raw.replace("\r\n", "\n");

    let mut lines = normalized.splitn(3, '\n');
    let first = lines.next().unwrap_or("");
    let second = lines.next().unwrap_or("");
    let body = lines.next().unwrap_or("");

    let expected_sha256 = if let Some(hash) = second.strip_prefix(SHA256_PREFIX) {
        hash.trim().to_owned()
    } else if let Some(hash) = first.strip_prefix(SHA256_PREFIX) {
        hash.trim().to_owned()
    } else {
        return Err(StorageError::IntegrityViolation(
            "missing `# SHA256: ` header in rollback.txt".to_owned(),
        ));
    };

    let actual_sha256 = sha256_hex(body.as_bytes());
    let active_uid = extract_active_uid(body);
    let command_count = extract_commands(body).len();

    Ok(RollbackVerification {
        valid: expected_sha256.len() == 64 && expected_sha256 == actual_sha256,
        expected_sha256,
        actual_sha256,
        command_count,
        active_uid,
    })
}

/// Parses a `rollback.txt` file after verifying its SHA-256 integrity.
pub fn parse_verified_rollback_file(path: &Path) -> Result<RollbackFileContent, StorageError> {
    let verification = verify_rollback_file(path)?;
    if !verification.valid {
        return Err(StorageError::IntegrityViolation(format!(
            "rollback.txt SHA-256 mismatch: expected {}, actual {}",
            verification.expected_sha256, verification.actual_sha256
        )));
    }
    let raw = fs::read_to_string(path)?.replace("\r\n", "\n");
    let mut lines = raw.splitn(3, '\n');
    let _first = lines.next();
    let _second = lines.next();
    let body = lines.next().unwrap_or("");

    Ok(RollbackFileContent {
        sha256_hex: verification.actual_sha256,
        active_uid: verification.active_uid,
        commands: extract_commands(body),
    })
}

/// Reusable 4-step atomic file writer (`.tmp.<uuid>` -> `sync_all` -> optional `.bak` -> rename -> dir sync).
pub(crate) fn atomic_write_bytes(
    target: &Path,
    bytes: &[u8],
    keep_backup: bool,
) -> Result<(), StorageError> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)?;
    }

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = parent.join(format!("{file_name}.tmp.{}", Uuid::now_v7()));
    let bak_path = parent.join(format!("{file_name}.bak"));

    // Step 1 & 2: write temp file and fsync before touching target.
    {
        let mut tmp = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        tmp.write_all(bytes)?;
        tmp.flush()?;
        tmp.sync_all()?;
    }

    // Step 3: preserve previous valid target into `.bak` if requested.
    if keep_backup && target.exists() {
        copy_synced(target, &bak_path)?;
    }

    // Step 4: atomic rename `.tmp.<uuid>` -> target (with Windows-safe replace fallback).
    if let Err(rename_err) = fs::rename(&tmp_path, target) {
        if target.exists() {
            // Ensure backup exists before replacing on Windows where rename may fail on existing dst.
            if !keep_backup {
                copy_synced(target, &bak_path)?;
            }
            fs::remove_file(target)?;
            if let Err(second_err) = fs::rename(&tmp_path, target) {
                // Attempt rollback from `.bak` to leave target intact.
                if bak_path.exists() {
                    let _ = fs::copy(&bak_path, target);
                }
                let _ = fs::remove_file(&tmp_path);
                return Err(StorageError::Io(second_err));
            }
            if !keep_backup {
                let _ = fs::remove_file(&bak_path);
            }
        } else {
            let _ = fs::remove_file(&tmp_path);
            return Err(StorageError::Io(rename_err));
        }
    }

    // Step 4b: sync parent directory entries.
    sync_dir(parent)?;
    Ok(())
}

/// Copies `src` to `dst` atomically via a temporary sibling file and calls `sync_all()`.
pub(crate) fn copy_synced(src: &Path, dst: &Path) -> Result<(), StorageError> {
    let bytes = fs::read(src)?;
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)?;
    }
    let name = dst.file_name().and_then(|n| n.to_str()).unwrap_or("bak");
    let tmp = parent.join(format!("{name}.tmp.{}", Uuid::now_v7()));
    {
        let mut f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        f.write_all(&bytes)?;
        f.flush()?;
        f.sync_all()?;
    }
    if fs::rename(&tmp, dst).is_err() {
        if dst.exists() {
            fs::remove_file(dst)?;
        }
        fs::rename(&tmp, dst)?;
    }
    sync_dir(parent)?;
    Ok(())
}

/// Returns the sibling `.bak` path corresponding to `path`.
#[must_use]
pub fn backup_path_for(path: &Path) -> PathBuf {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    parent.join(format!("{name}.bak"))
}

pub(crate) fn sync_dir(dir: &Path) -> Result<(), StorageError> {
    #[cfg(unix)]
    {
        let d = std::fs::File::open(dir)?;
        d.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

fn build_canonical_body(header: &RollbackHeader, commands: &[String]) -> String {
    let mut body = format!(
        "{ACTIVE_USER_PREFIX}{} | Vehicle: {} | BootId: {}\n\n",
        header.active_uid, header.vehicle, header.boot_id
    );
    for cmd in commands {
        let line = cmd.trim();
        if !line.is_empty() {
            body.push_str(line);
            body.push('\n');
        }
    }
    body
}

fn extract_active_uid(body: &str) -> Option<i32> {
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix(ACTIVE_USER_PREFIX) {
            let uid_part = rest.split('|').next().unwrap_or("").trim();
            if let Ok(uid) = uid_part.parse::<i32>() {
                return Some(uid);
            }
        }
    }
    None
}

fn extract_commands(body: &str) -> Vec<String> {
    body.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}
