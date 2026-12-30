//! Tail 64 KiB EOCD + Central Directory streaming extractor using safe `pread`/`seek_read`.
//!
//! Skips thousands of unrelated APK resource entries, enforces strict anti-zip-bomb
//! uncompressed caps, and exposes `cd_offset` for `APK Sig Block 42` inspection.

use crate::inflate::{inflate_prefix_bounded, inflate_raw_bounded};
use crate::io_pread::RandomAccessReader;
use crate::{AuditError, EOCD_TAIL_WINDOW_BYTES};

const EOCD_SIGNATURE: u32 = 0x0605_4b50;
const CD_ENTRY_SIGNATURE: u32 = 0x0201_4b50;
const LOCAL_HEADER_SIGNATURE: u32 = 0x0403_4b50;

const EOCD_MIN_LEN: usize = 22;
const CD_HEADER_FIXED_LEN: usize = 46;
const LOCAL_HEADER_FIXED_LEN: usize = 30;
const CD_SLIDING_WINDOW_BYTES: usize = 65_536;

/// Hard Central Directory size cap (16 MiB) against malformed archives.
pub const MAX_CENTRAL_DIR_BYTES: u64 = 16 * 1024 * 1024;
/// Hard Central Directory entry count cap against zip-bomb directory floods.
pub const MAX_CENTRAL_DIR_ENTRIES: usize = 100_000;
/// Hard uncompressed cap for `AndroidManifest.xml` (4 MiB).
pub const MAX_MANIFEST_UNCOMPRESSED_BYTES: usize = 4 * 1024 * 1024;
/// Hard uncompressed cap for DEX scanning per file (16 MiB).
pub const MAX_DEX_UNCOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
/// Hard compressed input cap when reading a compressed entry (16 MiB).
pub const MAX_COMPRESSED_ENTRY_READ_BYTES: usize = 16 * 1024 * 1024;
/// Hard prefix size for ELF header + program header inspection (64 KiB).
pub const MAX_ELF_INSPECT_BYTES: usize = 64 * 1024;

/// Compression method values supported for APK entries.
pub const METHOD_STORED: u16 = 0;
pub const METHOD_DEFLATED: u16 = 8;

/// Parsed ZIP End of Central Directory metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipEocd {
    pub file_len: u64,
    pub eocd_offset: u64,
    pub cd_offset: u64,
    pub cd_size: u64,
    pub total_entries: u16,
    pub comment_len: u16,
}

/// Filtered Central Directory entry relevant to APK static auditing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntryInfo {
    pub name: String,
    pub compression_method: u16,
    pub compressed_size: u32,
    pub uncompressed_size: u32,
    pub local_header_offset: u32,
    pub crc32: u32,
}

/// Summary of an APK's ZIP structure extracted via tail EOCD + sliding CD scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipAuditIndex {
    pub eocd: ZipEocd,
    pub total_entries_scanned: usize,
    pub manifest_entry: Option<ZipEntryInfo>,
    pub dex_entries: Vec<ZipEntryInfo>,
    pub native_lib_entries: Vec<ZipEntryInfo>,
}

fn read_u16_le(buf: &[u8], offset: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// Locates and validates the ZIP End of Central Directory in the last 64 KiB of the stream.
pub fn parse_tail_eocd<R: RandomAccessReader>(reader: &R) -> Result<ZipEocd, AuditError> {
    let file_len = reader.len()?;
    if file_len < EOCD_MIN_LEN as u64 {
        return Err(AuditError::Malformed(
            "archive smaller than minimum 22-byte ZIP EOCD".to_owned(),
        ));
    }

    let window_len = usize::try_from(file_len.min(EOCD_TAIL_WINDOW_BYTES as u64))
        .unwrap_or(EOCD_TAIL_WINDOW_BYTES);
    let window_start = file_len.saturating_sub(window_len as u64);
    let mut tail = vec![0u8; window_len];
    reader.read_exact_at(window_start, &mut tail)?;

    let max_pos = window_len.saturating_sub(EOCD_MIN_LEN);
    let mut pos = max_pos;
    loop {
        if read_u32_le(&tail, pos) == Some(EOCD_SIGNATURE) {
            let comment_len = read_u16_le(&tail, pos.saturating_add(20)).unwrap_or(0);
            let expected_end = pos
                .saturating_add(EOCD_MIN_LEN)
                .saturating_add(usize::from(comment_len));
            if expected_end == window_len {
                let total_entries = read_u16_le(&tail, pos.saturating_add(10)).unwrap_or(0);
                let cd_size = u64::from(read_u32_le(&tail, pos.saturating_add(12)).unwrap_or(0));
                let cd_offset = u64::from(read_u32_le(&tail, pos.saturating_add(16)).unwrap_or(0));
                let eocd_offset = window_start.saturating_add(pos as u64);

                let cd_end = cd_offset
                    .checked_add(cd_size)
                    .ok_or_else(|| AuditError::Malformed("ZIP CD offset+size overflow".to_owned()))?;
                if cd_end > eocd_offset {
                    return Err(AuditError::Malformed(
                        "ZIP Central Directory extends past EOCD".to_owned(),
                    ));
                }
                if cd_size > MAX_CENTRAL_DIR_BYTES {
                    return Err(AuditError::Malformed(
                        "ZIP Central Directory exceeds 16 MiB safety cap".to_owned(),
                    ));
                }

                return Ok(ZipEocd {
                    file_len,
                    eocd_offset,
                    cd_offset,
                    cd_size,
                    total_entries,
                    comment_len,
                });
            }
        }
        if pos == 0 {
            break;
        }
        pos = pos.saturating_sub(1);
    }

    Err(AuditError::Malformed(
        "ZIP End of Central Directory signature not found in tail 64 KiB".to_owned(),
    ))
}

fn is_dex_entry(name: &str) -> bool {
    if name == "classes.dex" {
        return true;
    }
    if let Some(rest) = name.strip_prefix("classes")
        && let Some(digits) = rest.strip_suffix(".dex")
    {
        return !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn is_native_lib_entry(name: &str) -> bool {
    name.starts_with("lib/") && name.ends_with(".so") && name.matches('/').count() == 2
}

/// Scans Central Directory via a bounded `64 KiB` sliding buffer and keeps only
/// `AndroidManifest.xml`, `classes*.dex`, and `lib/<abi>/*.so` entries.
pub fn scan_apk_zip_index<R: RandomAccessReader>(reader: &R) -> Result<ZipAuditIndex, AuditError> {
    let eocd = parse_tail_eocd(reader)?;
    let cd_end = eocd.cd_offset.saturating_add(eocd.cd_size);

    let mut manifest_entry = None;
    let mut dex_entries = Vec::new();
    let mut native_lib_entries = Vec::new();

    let mut window = vec![0u8; CD_SLIDING_WINDOW_BYTES];
    let mut cursor = eocd.cd_offset;
    let mut total_entries_scanned = 0usize;

    while cursor < cd_end {
        total_entries_scanned = total_entries_scanned.saturating_add(1);
        if total_entries_scanned > MAX_CENTRAL_DIR_ENTRIES {
            return Err(AuditError::Malformed(
                "ZIP Central Directory exceeds maximum entry cap".to_owned(),
            ));
        }

        let remaining = cd_end.saturating_sub(cursor);
        let chunk_len = usize::try_from(remaining.min(CD_SLIDING_WINDOW_BYTES as u64))
            .unwrap_or(CD_SLIDING_WINDOW_BYTES);
        if chunk_len < CD_HEADER_FIXED_LEN {
            return Err(AuditError::Malformed(
                "truncated ZIP Central Directory header".to_owned(),
            ));
        }
        let Some(chunk) = window.get_mut(0..chunk_len) else {
            return Err(AuditError::Malformed("CD buffer slice failed".to_owned()));
        };
        reader.read_exact_at(cursor, chunk)?;

        let mut pos = 0usize;
        let mut advanced_any = false;
        while pos.saturating_add(CD_HEADER_FIXED_LEN) <= chunk_len {
            if read_u32_le(chunk, pos) != Some(CD_ENTRY_SIGNATURE) {
                return Err(AuditError::Malformed(
                    "invalid ZIP Central Directory entry signature".to_owned(),
                ));
            }
            let method = read_u16_le(chunk, pos.saturating_add(10)).unwrap_or(0);
            let crc32 = read_u32_le(chunk, pos.saturating_add(16)).unwrap_or(0);
            let comp_size = read_u32_le(chunk, pos.saturating_add(20)).unwrap_or(0);
            let uncomp_size = read_u32_le(chunk, pos.saturating_add(24)).unwrap_or(0);
            let name_len = usize::from(read_u16_le(chunk, pos.saturating_add(28)).unwrap_or(0));
            let extra_len = usize::from(read_u16_le(chunk, pos.saturating_add(30)).unwrap_or(0));
            let comment_len = usize::from(read_u16_le(chunk, pos.saturating_add(32)).unwrap_or(0));
            let local_off = read_u32_le(chunk, pos.saturating_add(42)).unwrap_or(0);

            let entry_len = CD_HEADER_FIXED_LEN
                .saturating_add(name_len)
                .saturating_add(extra_len)
                .saturating_add(comment_len);

            if pos.saturating_add(entry_len) > chunk_len {
                if pos == 0 {
                    // Single CD entry larger than 64 KiB window: read name cleanly via cursor.
                    let name_start = cursor.saturating_add(CD_HEADER_FIXED_LEN as u64);
                    if name_len <= 4096 && name_start.saturating_add(name_len as u64) <= cd_end {
                        let mut name_buf = vec![0u8; name_len];
                        reader.read_exact_at(name_start, &mut name_buf)?;
                        if let Ok(name) = std::str::from_utf8(&name_buf) {
                            classify_cd_entry(
                                name,
                                method,
                                comp_size,
                                uncomp_size,
                                local_off,
                                crc32,
                                &mut manifest_entry,
                                &mut dex_entries,
                                &mut native_lib_entries,
                            );
                        }
                    }
                    cursor = cursor.saturating_add(entry_len as u64);
                    advanced_any = true;
                }
                break;
            }

            let name_start = pos.saturating_add(CD_HEADER_FIXED_LEN);
            let name_end = name_start.saturating_add(name_len);
            if let Some(name_bytes) = chunk.get(name_start..name_end)
                && let Ok(name) = std::str::from_utf8(name_bytes)
            {
                classify_cd_entry(
                    name,
                    method,
                    comp_size,
                    uncomp_size,
                    local_off,
                    crc32,
                    &mut manifest_entry,
                    &mut dex_entries,
                    &mut native_lib_entries,
                );
            }

            pos = pos.saturating_add(entry_len);
            advanced_any = true;
            if cursor.saturating_add(pos as u64) < cd_end {
                total_entries_scanned = total_entries_scanned.saturating_add(1);
                if total_entries_scanned > MAX_CENTRAL_DIR_ENTRIES {
                    return Err(AuditError::Malformed(
                        "ZIP Central Directory exceeds maximum entry cap".to_owned(),
                    ));
                }
            }
        }

        if !advanced_any {
            return Err(AuditError::Malformed(
                "unable to advance ZIP Central Directory parser".to_owned(),
            ));
        }
        if pos > 0 {
            cursor = cursor.saturating_add(pos as u64);
        }
    }

    Ok(ZipAuditIndex {
        eocd,
        total_entries_scanned,
        manifest_entry,
        dex_entries,
        native_lib_entries,
    })
}

#[allow(clippy::too_many_arguments)]
fn classify_cd_entry(
    name: &str,
    compression_method: u16,
    compressed_size: u32,
    uncompressed_size: u32,
    local_header_offset: u32,
    crc32: u32,
    manifest_entry: &mut Option<ZipEntryInfo>,
    dex_entries: &mut Vec<ZipEntryInfo>,
    native_lib_entries: &mut Vec<ZipEntryInfo>,
) {
    let make_info = || ZipEntryInfo {
        name: name.to_owned(),
        compression_method,
        compressed_size,
        uncompressed_size,
        local_header_offset,
        crc32,
    };

    if name == "AndroidManifest.xml" {
        if manifest_entry.is_none() {
            *manifest_entry = Some(make_info());
        }
    } else if is_dex_entry(name) {
        if dex_entries.len() < 64 {
            dex_entries.push(make_info());
        }
    } else if is_native_lib_entry(name) && native_lib_entries.len() < 512 {
        native_lib_entries.push(make_info());
    }
}

fn locate_local_data_offset<R: RandomAccessReader>(
    reader: &R,
    entry: &ZipEntryInfo,
    file_len: u64,
) -> Result<u64, AuditError> {
    let local_off = u64::from(entry.local_header_offset);
    let header_end = local_off
        .checked_add(LOCAL_HEADER_FIXED_LEN as u64)
        .ok_or_else(|| AuditError::Malformed("local header offset overflow".to_owned()))?;
    if header_end > file_len {
        return Err(AuditError::Malformed(
            "local file header out of archive bounds".to_owned(),
        ));
    }
    let mut header = [0u8; LOCAL_HEADER_FIXED_LEN];
    reader.read_exact_at(local_off, &mut header)?;
    if read_u32_le(&header, 0) != Some(LOCAL_HEADER_SIGNATURE) {
        return Err(AuditError::Malformed(
            "invalid ZIP local file header signature".to_owned(),
        ));
    }
    let name_len = u64::from(read_u16_le(&header, 26).unwrap_or(0));
    let extra_len = u64::from(read_u16_le(&header, 28).unwrap_or(0));
    let data_offset = header_end
        .checked_add(name_len)
        .and_then(|v| v.checked_add(extra_len))
        .ok_or_else(|| AuditError::Malformed("local data offset overflow".to_owned()))?;
    if data_offset > file_len {
        return Err(AuditError::Malformed(
            "local file data offset past EOF".to_owned(),
        ));
    }
    Ok(data_offset)
}

/// Extracts a complete ZIP entry (Stored or Deflate) with a hard uncompressed byte cap.
pub fn extract_entry_bounded<R: RandomAccessReader>(
    reader: &R,
    entry: &ZipEntryInfo,
    max_uncompressed_bytes: usize,
) -> Result<Vec<u8>, AuditError> {
    let file_len = reader.len()?;
    if usize::try_from(entry.uncompressed_size).unwrap_or(usize::MAX) > max_uncompressed_bytes {
        return Err(AuditError::Malformed(format!(
            "zip-bomb guard: entry '{}' declared size {} exceeds cap {}",
            entry.name, entry.uncompressed_size, max_uncompressed_bytes
        )));
    }
    let comp_len = usize::try_from(entry.compressed_size).map_err(|_| {
        AuditError::Malformed("compressed entry size overflow".to_owned())
    })?;
    if comp_len > MAX_COMPRESSED_ENTRY_READ_BYTES {
        return Err(AuditError::Malformed(format!(
            "entry '{}' compressed size {} exceeds safety cap",
            entry.name, comp_len
        )));
    }

    let data_offset = locate_local_data_offset(reader, entry, file_len)?;
    let data_end = data_offset
        .checked_add(comp_len as u64)
        .ok_or_else(|| AuditError::Malformed("entry data end overflow".to_owned()))?;
    if data_end > file_len {
        return Err(AuditError::Malformed(
            "entry compressed payload extends past archive EOF".to_owned(),
        ));
    }

    let mut raw = vec![0u8; comp_len];
    reader.read_exact_at(data_offset, &mut raw)?;

    match entry.compression_method {
        METHOD_STORED => {
            if raw.len() > max_uncompressed_bytes {
                return Err(AuditError::Malformed(
                    "stored entry exceeds uncompressed cap".to_owned(),
                ));
            }
            Ok(raw)
        }
        METHOD_DEFLATED => inflate_raw_bounded(&raw, max_uncompressed_bytes),
        other => Err(AuditError::Malformed(format!(
            "unsupported ZIP compression method {other}"
        ))),
    }
}

/// Reads at most `max_prefix_bytes` of an entry (for stored `.so` files, performs only a tiny
/// positioned read without touching the full multi-MB library; for deflated `.so`, stops
/// inflating as soon as `max_prefix_bytes` are produced).
pub fn extract_entry_prefix<R: RandomAccessReader>(
    reader: &R,
    entry: &ZipEntryInfo,
    max_prefix_bytes: usize,
) -> Result<Vec<u8>, AuditError> {
    let file_len = reader.len()?;
    let data_offset = locate_local_data_offset(reader, entry, file_len)?;
    let avail_in_file = file_len.saturating_sub(data_offset);

    match entry.compression_method {
        METHOD_STORED => {
            let entry_len = u64::from(entry.compressed_size).min(avail_in_file);
            let to_read = usize::try_from(entry_len.min(max_prefix_bytes as u64))
                .unwrap_or(max_prefix_bytes);
            let mut buf = vec![0u8; to_read];
            reader.read_exact_at(data_offset, &mut buf)?;
            Ok(buf)
        }
        METHOD_DEFLATED => {
            // Read up to 256 KiB of compressed stream (more than enough to yield 64 KiB prefix).
            let comp_cap = u64::from(entry.compressed_size)
                .min(avail_in_file)
                .min(256 * 1024);
            let to_read = usize::try_from(comp_cap).unwrap_or(256 * 1024);
            let mut raw = vec![0u8; to_read];
            reader.read_exact_at(data_offset, &mut raw)?;
            inflate_prefix_bounded(&raw, max_prefix_bytes)
        }
        other => Err(AuditError::Malformed(format!(
            "unsupported ZIP compression method {other}"
        ))),
    }
}
