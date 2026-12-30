//! Bounded 3x5MiB POSIX-style atomic ring logger with pre-write 7-class PII scrubbing.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::pii::{PiiScrubber, RedactionReceipt};
use crate::reader::{LogPage, read_log_page};
use crate::{
    LogCursor, LogError, LogLevel, LogModule, LogRecord, MAX_LOG_ENTRY_BYTES, MAX_LOG_FILE_BYTES,
    MAX_LOG_GENERATIONS, encode_record_json,
};

const TRUNCATION_SUFFIX: &str = "...[truncated]";

/// Configuration for [`RingLogger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingLoggerConfig {
    /// Directory storing `dilinkopt.0.jsonl .. dilinkopt.<N-1>.jsonl`.
    pub log_dir: PathBuf,
    /// Maximum bytes per generation file before rotating (default: 5 MiB).
    pub max_file_bytes: u64,
    /// Number of ring generations to keep (default: 3 -> 15 MiB total cap).
    pub max_generations: usize,
    /// Maximum encoded JSONL record size in bytes including trailing newline (default: 8 KiB).
    pub max_entry_bytes: usize,
}

impl RingLoggerConfig {
    /// Creates a production default configuration (`3 x 5 MiB = 15 MiB`, `8 KiB` max entry).
    #[must_use]
    pub fn new(log_dir: impl Into<PathBuf>) -> Self {
        Self {
            log_dir: log_dir.into(),
            max_file_bytes: MAX_LOG_FILE_BYTES,
            max_generations: MAX_LOG_GENERATIONS,
            max_entry_bytes: MAX_LOG_ENTRY_BYTES,
        }
    }
}

struct RingWriterState {
    active_file: Option<File>,
    current_size: u64,
}

/// Thread-safe, PII-scrubbed, power-loss-resilient bounded ring logger.
pub struct RingLogger {
    config: RingLoggerConfig,
    scrubber: PiiScrubber,
    state: Mutex<RingWriterState>,
}

impl std::fmt::Debug for RingLogger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RingLogger")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl RingLogger {
    /// Opens or creates a bounded ring logger with the given configuration.
    pub fn open(config: RingLoggerConfig) -> Result<Self, LogError> {
        if config.max_file_bytes == 0 {
            return Err(LogError::InvalidConfig(
                "max_file_bytes must be > 0".to_owned(),
            ));
        }
        if config.max_generations == 0 {
            return Err(LogError::InvalidConfig(
                "max_generations must be >= 1".to_owned(),
            ));
        }
        if config.max_entry_bytes < 128 {
            return Err(LogError::InvalidConfig(
                "max_entry_bytes must be >= 128".to_owned(),
            ));
        }

        fs::create_dir_all(&config.log_dir)?;
        let scrubber = PiiScrubber::new()?;
        let gen0_path = generation_path(&config.log_dir, 0);
        let (active_file, current_size) = open_and_heal_gen0(&gen0_path)?;

        Ok(Self {
            config,
            scrubber,
            state: Mutex::new(RingWriterState {
                active_file: Some(active_file),
                current_size,
            }),
        })
    }

    /// Opens a ring logger using production defaults (`3 x 5 MiB`, `8 KiB` entry cap).
    pub fn open_default(log_dir: impl Into<PathBuf>) -> Result<Self, LogError> {
        Self::open(RingLoggerConfig::new(log_dir))
    }

    /// Returns the directory containing the ring log files.
    #[must_use]
    pub fn log_dir(&self) -> &Path {
        &self.config.log_dir
    }

    /// Returns the active logger configuration.
    #[must_use]
    pub const fn config(&self) -> &RingLoggerConfig {
        &self.config
    }

    /// Logs a message using the current UTC millisecond timestamp.
    pub fn log(
        &self,
        level: LogLevel,
        module: LogModule,
        message: &str,
    ) -> Result<RedactionReceipt, LogError> {
        self.log_with_ts(now_utc_ms(), level, module, message)
    }

    /// Logs a message with an explicit UTC millisecond timestamp.
    pub fn log_with_ts(
        &self,
        ts_utc_ms: i64,
        level: LogLevel,
        module: LogModule,
        message: &str,
    ) -> Result<RedactionReceipt, LogError> {
        let record = LogRecord {
            ts_utc_ms,
            level,
            module,
            message: message.to_owned(),
        };
        self.log_record(&record)
    }

    /// Scrubs, bounds (`<= max_entry_bytes` UTF-8 safe), and appends a [`LogRecord`].
    ///
    /// `ERROR` and `WARN` records are flushed to durable storage (`sync_data`) immediately.
    pub fn log_record(&self, record: &LogRecord) -> Result<RedactionReceipt, LogError> {
        let (scrubbed_msg, receipt) = self.scrubber.scrub(&record.message);
        let encoded_line = encode_bounded_jsonl(
            record.ts_utc_ms,
            record.level,
            record.module,
            &scrubbed_msg,
            self.config.max_entry_bytes,
        )?;
        let line_bytes = encoded_line.as_bytes();
        let line_len = line_bytes.len() as u64;

        let mut guard = self
            .state
            .lock()
            .map_err(|_| LogError::LockPoisoned)?;

        if guard.current_size > 0
            && guard.current_size.saturating_add(line_len) > self.config.max_file_bytes
        {
            rotate_generations(&mut guard, &self.config)?;
        }

        let file = ensure_active_file(&mut guard, &self.config)?;
        file.write_all(line_bytes)?;

        if matches!(record.level, LogLevel::Error | LogLevel::Warn) {
            file.flush()?;
            file.sync_data()?;
        }

        guard.current_size = guard.current_size.saturating_add(line_len);

        Ok(receipt)
    }

    /// Flushes and syncs the active generation file to storage.
    pub fn flush(&self) -> Result<(), LogError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| LogError::LockPoisoned)?;
        if let Some(file) = guard.active_file.as_mut() {
            file.flush()?;
            file.sync_data()?;
        }
        Ok(())
    }

    /// Reads a reverse-chronological page of records from this logger's directory.
    pub fn read_page(
        &self,
        cursor: Option<LogCursor>,
        level_mask: u8,
        module_mask: u16,
        keyword: Option<&str>,
        limit: usize,
    ) -> Result<LogPage, LogError> {
        read_log_page(
            &self.config.log_dir,
            cursor,
            level_mask,
            module_mask,
            keyword,
            limit,
        )
    }
}

/// Builds the canonical filename `dilinkopt.<gen>.jsonl` inside `log_dir`.
#[must_use]
pub fn generation_path(log_dir: &Path, gen_idx: usize) -> PathBuf {
    log_dir.join(format!("dilinkopt.{gen_idx}.jsonl"))
}

/// Opens `dilinkopt.0.jsonl` in append mode, appending a newline delimiter if an
/// interrupted power-loss write left an unterminated partial tail line.
fn open_and_heal_gen0(path: &Path) -> Result<(File, u64), LogError> {
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)?;

    let mut len = file.metadata()?.len();
    if len > 0 {
        let last_pos = len.saturating_sub(1);
        file.seek(SeekFrom::Start(last_pos))?;
        let mut last_byte = [0u8; 1];
        if file.read(&mut last_byte)? == 1 && last_byte != *b"\n" {
            file.seek(SeekFrom::End(0))?;
            file.write_all(b"\n")?;
            file.sync_data()?;
            len = len.saturating_add(1);
        } else {
            file.seek(SeekFrom::End(0))?;
        }
    }

    Ok((file, len))
}

fn ensure_active_file<'a>(
    guard: &'a mut RingWriterState,
    config: &RingLoggerConfig,
) -> Result<&'a mut File, LogError> {
    if guard.active_file.is_none() {
        let gen0_path = generation_path(&config.log_dir, 0);
        let (file, len) = open_and_heal_gen0(&gen0_path)?;
        guard.active_file = Some(file);
        guard.current_size = len;
    }
    guard
        .active_file
        .as_mut()
        .ok_or(LogError::LockPoisoned)
}

/// POSIX-style atomic ring rotation:
/// `sync_data -> close gen0 -> remove gen(N-1) -> rename gen(k)->gen(k+1) -> create gen0 -> dir sync`.
fn rotate_generations(
    guard: &mut RingWriterState,
    config: &RingLoggerConfig,
) -> Result<(), LogError> {
    if let Some(mut file) = guard.active_file.take() {
        file.flush()?;
        file.sync_data()?;
        drop(file);
    }

    let oldest_gen = config.max_generations.saturating_sub(1);
    let oldest_path = generation_path(&config.log_dir, oldest_gen);
    match fs::remove_file(&oldest_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(LogError::Io(e)),
    }

    // Shift generations backwards: gen(N-2)->gen(N-1), ..., gen0->gen1.
    let mut g = oldest_gen;
    while g > 0 {
        let src_gen = g.saturating_sub(1);
        let src_path = generation_path(&config.log_dir, src_gen);
        let dst_path = generation_path(&config.log_dir, g);
        if src_path.exists() {
            fs::rename(&src_path, &dst_path)?;
        }
        g = src_gen;
    }

    let gen0_path = generation_path(&config.log_dir, 0);
    let fresh_gen0 = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&gen0_path)?;
    fresh_gen0.sync_data()?;
    sync_dir(&config.log_dir)?;

    guard.active_file = Some(fresh_gen0);
    guard.current_size = 0;
    Ok(())
}

/// Encodes a [`LogRecord`] as a single `\n`-terminated JSONL line guaranteed to fit
/// within `max_entry_bytes` while strictly preserving UTF-8 char boundaries.
pub(crate) fn encode_bounded_jsonl(
    ts_utc_ms: i64,
    level: LogLevel,
    module: LogModule,
    message: &str,
    max_entry_bytes: usize,
) -> Result<String, LogError> {
    let mut rec = LogRecord {
        ts_utc_ms,
        level,
        module,
        message: message.to_owned(),
    };
    let encoded = encode_record_json(&rec)?;
    if encoded.len().saturating_add(1) <= max_entry_bytes {
        let mut line = encoded;
        line.push('\n');
        return Ok(line);
    }

    // Compute shell overhead for empty message + truncation suffix.
    rec.message = TRUNCATION_SUFFIX.to_owned();
    let min_encoded = encode_record_json(&rec)?;
    let budget_for_prefix = max_entry_bytes
        .saturating_sub(min_encoded.len())
        .saturating_sub(1);

    // Binary search largest valid UTF-8 byte boundary prefix of `message` whose
    // JSON-encoded record + '\n' fits within `max_entry_bytes`.
    let mut hi = message.len().min(budget_for_prefix);
    hi = floor_char_boundary(message, hi);

    // Check if `hi` already fits (fast path when message is mostly unescaped ASCII/UTF-8).
    rec.message = build_truncated_message(message, hi);
    let mut candidate = encode_record_json(&rec)?;
    if candidate.len().saturating_add(1) <= max_entry_bytes {
        candidate.push('\n');
        return Ok(candidate);
    }

    // Narrow down via binary search over byte offsets when JSON escaping expands length.
    let mut lo = 0usize;
    let mut best = min_encoded;
    while lo <= hi {
        let mid_raw = lo.saturating_add(hi.saturating_sub(lo) / 2);
        let mid = floor_char_boundary(message, mid_raw);
        rec.message = build_truncated_message(message, mid);
        let try_enc = encode_record_json(&rec)?;
        if try_enc.len().saturating_add(1) <= max_entry_bytes {
            best = try_enc;
            // Advance lo past this char so the loop always makes progress.
            match next_char_boundary(message, mid) {
                Some(next) if next <= hi => lo = next,
                _ => break,
            }
        } else {
            if mid == 0 {
                break;
            }
            hi = prev_char_boundary(message, mid);
        }
    }

    best.push('\n');
    Ok(best)
}

fn build_truncated_message(message: &str, byte_end: usize) -> String {
    let prefix = message.get(..byte_end).unwrap_or("");
    let mut out = String::with_capacity(prefix.len().saturating_add(TRUNCATION_SUFFIX.len()));
    out.push_str(prefix);
    out.push_str(TRUNCATION_SUFFIX);
    out
}

fn floor_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i = i.saturating_sub(1);
    }
    i
}

fn prev_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.saturating_sub(1);
    while i > 0 && !s.is_char_boundary(i) {
        i = i.saturating_sub(1);
    }
    i
}

fn next_char_boundary(s: &str, idx: usize) -> Option<usize> {
    if idx >= s.len() {
        return None;
    }
    let mut i = idx.saturating_add(1);
    while i < s.len() && !s.is_char_boundary(i) {
        i = i.saturating_add(1);
    }
    Some(i)
}

/// Syncs a directory's metadata entries to durable storage (POSIX).
pub(crate) fn sync_dir(dir: &Path) -> Result<(), LogError> {
    #[cfg(unix)]
    {
        let d = File::open(dir)?;
        d.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

fn now_utc_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}
