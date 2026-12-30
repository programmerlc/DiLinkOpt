//! Reverse-tail 64 KiB chunked log reader (`< 256 KB` peak RAM, `<= 2 MiB` scan cap).

use std::fs::File;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::ring::generation_path;
use crate::{LogCursor, LogError, LogRecord, MAX_LOG_ENTRY_BYTES, MAX_LOG_GENERATIONS};

/// Reverse `pread` / `seek_read` chunk size (64 KiB).
pub const READ_CHUNK_BYTES: usize = 64 * 1024;
/// Maximum bytes scanned in a single [`read_log_page`] invocation (2 MiB).
pub const MAX_SCAN_BYTES_PER_CALL: u64 = 2 * 1024 * 1024;
/// Maximum carried-over partial line bytes across chunk boundaries (keeps peak RAM `< 256 KB`).
const MAX_CARRY_BYTES: usize = MAX_LOG_ENTRY_BYTES.saturating_mul(2);

/// Result of a reverse-tail paginated log query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogPage {
    /// Matching records ordered newest-first.
    pub records: Vec<LogRecord>,
    /// Opaque cursor for fetching the next (older) page, if more data remains.
    pub next_cursor: Option<LogCursor>,
    /// Whether additional older data may exist beyond this page.
    pub has_more: bool,
    /// Total raw bytes scanned during this call (bounded by [`MAX_SCAN_BYTES_PER_CALL`]).
    pub scanned_bytes: u64,
    /// Number of truncated or corrupt JSONL lines safely skipped (power-loss resilience).
    pub skipped_corrupt_lines: u64,
    /// True if the `2 MiB` per-call scan cap was reached before collecting `limit` records.
    pub scan_cap_reached: bool,
}

/// Reads a reverse-chronological page of structured log records from `log_dir`.
///
/// - Reads backwards in `64 KiB` chunks using positional reads (`read_at` / `seek_read`).
/// - Bounds per-call scan work to `<= 2 MiB` (`< 256 KB` peak working RAM).
/// - Anchors pagination with `(file_gen, byte_offset, file_inode)` and follows rotated
///   generations if rotation occurred between pages.
/// - Safely skips truncated or corrupt tail lines left by sudden power loss.
pub fn read_log_page(
    log_dir: &Path,
    cursor: Option<LogCursor>,
    level_mask: u8,
    module_mask: u16,
    keyword: Option<&str>,
    limit: usize,
) -> Result<LogPage, LogError> {
    if limit == 0 || !log_dir.exists() {
        return Ok(LogPage {
            records: Vec::new(),
            next_cursor: None,
            has_more: false,
            scanned_bytes: 0,
            skipped_corrupt_lines: 0,
            scan_cap_reached: false,
        });
    }

    let kw_lower = keyword
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);

    let (start_gen, start_offset_opt) = match resolve_cursor(log_dir, cursor.as_ref())? {
        CursorResolution::StartAt { gen_idx, offset } => (gen_idx, offset),
        CursorResolution::Exhausted => {
            return Ok(LogPage {
                records: Vec::new(),
                next_cursor: None,
                has_more: false,
                scanned_bytes: 0,
                skipped_corrupt_lines: 0,
                scan_cap_reached: false,
            });
        }
    };

    let mut records = Vec::with_capacity(limit.min(64));
    let mut scanned_bytes = 0u64;
    let mut skipped_corrupt_lines = 0u64;
    let mut chunk_buf = vec![0u8; READ_CHUNK_BYTES];

    for gen_idx in start_gen..MAX_LOG_GENERATIONS {
        let path = generation_path(log_dir, gen_idx);
        let Ok(file) = File::open(&path) else {
            continue;
        };
        let file_len = file.metadata()?.len();
        if file_len == 0 {
            continue;
        }
        let file_inode = compute_file_identity(&file)?;

        let mut pos = if gen_idx == start_gen {
            start_offset_opt.map_or(file_len, |o| o.min(file_len))
        } else {
            file_len
        };

        if pos == 0 {
            continue;
        }

        let mut carry: Vec<u8> = Vec::new();
        let mut combined: Vec<u8> = Vec::new();

        while pos > 0 {
            if scanned_bytes >= MAX_SCAN_BYTES_PER_CALL {
                let next_cursor = Some(LogCursor {
                    file_gen: u8::try_from(gen_idx).unwrap_or(u8::MAX),
                    byte_offset: pos,
                    file_inode,
                });
                return Ok(LogPage {
                    records,
                    next_cursor,
                    has_more: true,
                    scanned_bytes,
                    skipped_corrupt_lines,
                    scan_cap_reached: true,
                });
            }

            let remaining_budget = MAX_SCAN_BYTES_PER_CALL.saturating_sub(scanned_bytes);
            let want = (pos as usize)
                .min(READ_CHUNK_BYTES)
                .min(usize::try_from(remaining_budget).unwrap_or(READ_CHUNK_BYTES));
            if want == 0 {
                let next_cursor = Some(LogCursor {
                    file_gen: u8::try_from(gen_idx).unwrap_or(u8::MAX),
                    byte_offset: pos,
                    file_inode,
                });
                return Ok(LogPage {
                    records,
                    next_cursor,
                    has_more: true,
                    scanned_bytes,
                    skipped_corrupt_lines,
                    scan_cap_reached: true,
                });
            }

            let chunk_start = pos.saturating_sub(want as u64);
            let Some(chunk_slice) = chunk_buf.get_mut(..want) else {
                break;
            };
            let n = read_full_at(&file, chunk_start, chunk_slice)?;
            if n == 0 {
                break;
            }
            scanned_bytes = scanned_bytes.saturating_add(n as u64);

            combined.clear();
            combined.reserve(n.saturating_add(carry.len()));
            if let Some(read_bytes) = chunk_buf.get(..n) {
                combined.extend_from_slice(read_bytes);
            }
            combined.extend_from_slice(&carry);
            carry.clear();

            // Determine boundary between incomplete leading prefix (if chunk_start > 0)
            // and complete lines in `combined`.
            let first_nl = combined.iter().position(|&b| b == b'\n');
            let complete_start = if chunk_start > 0 {
                match first_nl {
                    Some(nl_idx) => {
                        if let Some(prefix) = combined.get(..nl_idx) {
                            if prefix.len() <= MAX_CARRY_BYTES {
                                carry.extend_from_slice(prefix);
                            } else {
                                // Oversized corrupt run with no newline: drop safely.
                                skipped_corrupt_lines = skipped_corrupt_lines.saturating_add(1);
                            }
                        }
                        nl_idx.saturating_add(1)
                    }
                    None => {
                        // Entire chunk had no newline; keep bounded carry and continue backwards.
                        if combined.len() <= MAX_CARRY_BYTES {
                            carry.extend_from_slice(&combined);
                        } else {
                            skipped_corrupt_lines = skipped_corrupt_lines.saturating_add(1);
                        }
                        pos = chunk_start;
                        continue;
                    }
                }
            } else {
                0
            };

            // Walk complete lines from right to left (newest -> oldest).
            let mut seg_end = combined.len();
            while seg_end > complete_start {
                let search_slice = combined.get(complete_start..seg_end).unwrap_or(&[]);
                let rel_nl = search_slice.iter().rposition(|&b| b == b'\n');
                let (line_start, next_seg_end) = match rel_nl {
                    Some(rel) => {
                        let nl_abs = complete_start.saturating_add(rel);
                        (nl_abs.saturating_add(1), nl_abs)
                    }
                    None => (complete_start, complete_start),
                };

                let raw_line = combined.get(line_start..seg_end).unwrap_or(&[]);
                let trimmed = trim_cr(raw_line);
                if !trimmed.is_empty() {
                    match serde_json::from_slice::<LogRecord>(trimmed) {
                        Ok(rec) => {
                            if record_matches(&rec, level_mask, module_mask, kw_lower.as_deref()) {
                                records.push(rec);
                                if records.len() >= limit {
                                    let resume_offset =
                                        chunk_start.saturating_add(line_start as u64);
                                    let next_cursor = build_next_cursor(
                                        log_dir,
                                        gen_idx,
                                        resume_offset,
                                        file_inode,
                                    )?;
                                    return Ok(LogPage {
                                        records,
                                        has_more: next_cursor.is_some(),
                                        next_cursor,
                                        scanned_bytes,
                                        skipped_corrupt_lines,
                                        scan_cap_reached: false,
                                    });
                                }
                            }
                        }
                        Err(_) => {
                            skipped_corrupt_lines = skipped_corrupt_lines.saturating_add(1);
                        }
                    }
                }

                seg_end = next_seg_end;
            }

            pos = chunk_start;
        }
    }

    Ok(LogPage {
        records,
        next_cursor: None,
        has_more: false,
        scanned_bytes,
        skipped_corrupt_lines,
        scan_cap_reached: false,
    })
}

enum CursorResolution {
    StartAt {
        gen_idx: usize,
        offset: Option<u64>,
    },
    Exhausted,
}

fn resolve_cursor(
    log_dir: &Path,
    cursor: Option<&LogCursor>,
) -> Result<CursorResolution, LogError> {
    let Some(cur) = cursor else {
        return Ok(CursorResolution::StartAt {
            gen_idx: 0,
            offset: None,
        });
    };

    let nominal_gen = usize::from(cur.file_gen);
    if nominal_gen >= MAX_LOG_GENERATIONS {
        return Ok(CursorResolution::Exhausted);
    }

    // Check nominal generation first, then higher generations in case rotation shifted it.
    for gen_idx in nominal_gen..MAX_LOG_GENERATIONS {
        let path = generation_path(log_dir, gen_idx);
        let Ok(file) = File::open(&path) else {
            continue;
        };
        let inode = compute_file_identity(&file)?;
        if inode == cur.file_inode {
            if cur.byte_offset == 0 {
                let next_gen = gen_idx.saturating_add(1);
                if next_gen >= MAX_LOG_GENERATIONS {
                    return Ok(CursorResolution::Exhausted);
                }
                return Ok(CursorResolution::StartAt {
                    gen_idx: next_gen,
                    offset: None,
                });
            }
            return Ok(CursorResolution::StartAt {
                gen_idx,
                offset: Some(cur.byte_offset),
            });
        }
    }

    // The anchored file rotated past MAX_LOG_GENERATIONS.
    Ok(CursorResolution::Exhausted)
}

fn build_next_cursor(
    log_dir: &Path,
    gen_idx: usize,
    resume_offset: u64,
    file_inode: u64,
) -> Result<Option<LogCursor>, LogError> {
    if resume_offset > 0 {
        return Ok(Some(LogCursor {
            file_gen: u8::try_from(gen_idx).unwrap_or(u8::MAX),
            byte_offset: resume_offset,
            file_inode,
        }));
    }

    // Current generation exhausted; probe older generations for remaining data.
    let next_start = gen_idx.saturating_add(1);
    for older_gen in next_start..MAX_LOG_GENERATIONS {
        let path = generation_path(log_dir, older_gen);
        let Ok(file) = File::open(&path) else {
            continue;
        };
        let len = file.metadata()?.len();
        if len > 0 {
            let older_inode = compute_file_identity(&file)?;
            return Ok(Some(LogCursor {
                file_gen: u8::try_from(older_gen).unwrap_or(u8::MAX),
                byte_offset: len,
                file_inode: older_inode,
            }));
        }
    }

    Ok(None)
}

fn record_matches(
    rec: &LogRecord,
    level_mask: u8,
    module_mask: u16,
    kw_lower: Option<&str>,
) -> bool {
    if (rec.level.as_bit() & level_mask) == 0 {
        return false;
    }
    if (rec.module.as_bit() & module_mask) == 0 {
        return false;
    }
    if let Some(kw) = kw_lower
        && !rec.message.to_lowercase().contains(kw)
    {
        return false;
    }
    true
}

fn trim_cr(line: &[u8]) -> &[u8] {
    match line.last() {
        Some(b'\r') => line.get(..line.len().saturating_sub(1)).unwrap_or(line),
        _ => line,
    }
}

/// Computes a stable 64-bit file identity anchored across appends and invalidated across rotations.
///
/// - On Unix, uses `MetadataExt::ino()`.
/// - On Windows (without `unsafe`), hashes file creation time + first 64 bytes via FNV-1a so
///   the identity remains constant while new lines append to gen0 yet changes on rotation.
pub(crate) fn compute_file_identity(file: &File) -> Result<u64, LogError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(file.metadata()?.ino())
    }
    #[cfg(not(unix))]
    {
        let meta = file.metadata()?;
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        let prime: u64 = 0x0100_0000_01b3;

        let created_nanos = meta
            .created()
            .or_else(|_| meta.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0u128, |d| d.as_nanos());

        for b in created_nanos.to_le_bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(prime);
        }

        let mut head = [0u8; 64];
        let n = read_full_at(file, 0, &mut head)?;
        if let Some(prefix) = head.get(..n) {
            for &b in prefix {
                hash ^= u64::from(b);
                hash = hash.wrapping_mul(prime);
            }
        }
        Ok(hash)
    }
}

fn read_full_at(file: &File, offset: u64, buf: &mut [u8]) -> Result<usize, std::io::Error> {
    let mut total = 0usize;
    while total < buf.len() {
        let Some(dst) = buf.get_mut(total..) else {
            break;
        };
        let n = read_once_at(file, offset.saturating_add(total as u64), dst)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n);
    }
    Ok(total)
}

#[cfg(unix)]
fn read_once_at(file: &File, offset: u64, buf: &mut [u8]) -> Result<usize, std::io::Error> {
    use std::os::unix::fs::FileExt;
    file.read_at(buf, offset)
}

#[cfg(windows)]
fn read_once_at(file: &File, offset: u64, buf: &mut [u8]) -> Result<usize, std::io::Error> {
    use std::os::windows::fs::FileExt;
    file.seek_read(buf, offset)
}

#[cfg(not(any(unix, windows)))]
fn read_once_at(file: &File, offset: u64, buf: &mut [u8]) -> Result<usize, std::io::Error> {
    use std::io::{Read, Seek, SeekFrom};
    let mut cloned = file.try_clone()?;
    cloned.seek(SeekFrom::Start(offset))?;
    cloned.read(buf)
}
