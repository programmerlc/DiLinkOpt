//! DiLinkOpt bounded ring logger (`3 x 5 MiB = 15 MiB` cap) and 7-class PII redactor.
//!
//! Replaces heavy `tracing-subscriber` / `tracing-appender` dependencies to keep
//! Android APK footprint minimal while guaranteeing PII-free, crash-safe logs.

mod pii;
mod reader;
mod ring;

use regex_lite::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use pii::{PiiScrubber, RedactionReceipt};
pub use reader::{LogPage, MAX_SCAN_BYTES_PER_CALL, READ_CHUNK_BYTES, read_log_page};
pub use ring::{RingLogger, RingLoggerConfig, generation_path};

/// Maximum bytes per ring log generation file (5 MiB).
pub const MAX_LOG_FILE_BYTES: u64 = 5 * 1024 * 1024;
/// Number of ring generations (`dilinkopt.0..2.jsonl`, total cap 15 MiB).
pub const MAX_LOG_GENERATIONS: usize = 3;
/// Maximum single log entry length in bytes (8 KiB).
pub const MAX_LOG_ENTRY_BYTES: usize = 8 * 1024;

/// Bitmask matching all 4 [`LogLevel`] variants.
pub const LEVEL_MASK_ALL: u8 = (LogLevel::Error as u8)
    | (LogLevel::Warn as u8)
    | (LogLevel::Info as u8)
    | (LogLevel::Debug as u8);

/// Bitmask matching all 8 [`LogModule`] variants.
pub const MODULE_MASK_ALL: u16 = (LogModule::Core as u16)
    | (LogModule::Adb as u16)
    | (LogModule::Shizuku as u16)
    | (LogModule::Audit as u16)
    | (LogModule::Cleaner as u16)
    | (LogModule::Diag as u16)
    | (LogModule::Lan as u16)
    | (LogModule::Upgrade as u16);

/// Severity level bitmask values matching the 4-level UI filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum LogLevel {
    Error = 1 << 0,
    Warn = 1 << 1,
    Info = 1 << 2,
    Debug = 1 << 3,
}

impl LogLevel {
    /// Returns the bitmask bit for this level.
    #[must_use]
    pub const fn as_bit(self) -> u8 {
        self as u8
    }
}

/// Module tag bitmask values matching the 8-module UI filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
pub enum LogModule {
    Core = 1 << 0,
    Adb = 1 << 1,
    Shizuku = 1 << 2,
    Audit = 1 << 3,
    Cleaner = 1 << 4,
    Diag = 1 << 5,
    Lan = 1 << 6,
    Upgrade = 1 << 7,
}

impl LogModule {
    /// Returns the bitmask bit for this module.
    #[must_use]
    pub const fn as_bit(self) -> u16 {
        self as u16
    }
}

/// Opaque reverse-pagination cursor anchored by file generation and inode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogCursor {
    pub file_gen: u8,
    pub byte_offset: u64,
    pub file_inode: u64,
}

/// Structured single JSONL log record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogRecord {
    pub ts_utc_ms: i64,
    pub level: LogLevel,
    pub module: LogModule,
    pub message: String,
}

/// Errors produced by the bounded ring logger.
#[derive(Debug, Error)]
pub enum LogError {
    #[error("I/O error in ring logger: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("regex compilation error: {0}")]
    Regex(#[from] regex_lite::Error),
    #[error("invalid ring logger configuration: {0}")]
    InvalidConfig(String),
    #[error("ring logger mutex poisoned")]
    LockPoisoned,
}

/// Encodes a single `LogRecord` into a compact JSONL string.
pub fn encode_record_json(record: &LogRecord) -> Result<String, LogError> {
    Ok(serde_json::to_string(record)?)
}

/// Applies a regex redaction rule to text before writing to disk.
pub fn redact_with_pattern(input: &str, pattern: &str, replacement: &str) -> Result<String, LogError> {
    let re = Regex::new(pattern)?;
    Ok(re.replace_all(input, replacement).into_owned())
}

/// Returns crate metadata version for diagnostics.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
