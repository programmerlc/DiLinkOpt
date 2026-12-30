use std::fs::{self, OpenOptions};
use std::io::Write;

use dilinkopt_log::{
    LEVEL_MASK_ALL, LogLevel, LogModule, LogRecord, MODULE_MASK_ALL, PiiScrubber, RingLogger,
    RingLoggerConfig, crate_version, encode_record_json, generation_path, read_log_page,
    redact_with_pattern,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn legacy_public_helpers_remain_compatible() -> TestResult {
    assert!(!crate_version().is_empty());
    let rec = LogRecord {
        ts_utc_ms: 1_735_517_371_000,
        level: LogLevel::Info,
        module: LogModule::Core,
        message: "hello".to_owned(),
    };
    let json = encode_record_json(&rec)?;
    assert!(json.contains("\"message\":\"hello\""));
    let masked = redact_with_pattern("pin=123456", r"\d{6}", "******")?;
    assert_eq!(masked, "pin=******");
    Ok(())
}

#[test]
fn pii_scrubber_redacts_all_seven_classes_and_preserves_rfc1918() -> TestResult {
    let scrubber = PiiScrubber::new()?;
    let input = concat!(
        "vin=LGXCE6CB0R0123456 backup_vin 1HGCM82633A123456 ",
        "phone=+86-13812345678 alt=18600112233 ",
        "mac=AA:BB:CC:DD:EE:FF ",
        "ssid=\"SongUltra_5G\" psk=MySecretWifi99 ",
        "pub4=203.0.113.42 pub6=2408:8207:1912::1 ",
        "lan1=192.168.1.100 lan2=10.0.0.5 lan3=172.20.10.2 loop=127.0.0.1 ll=fe80::1 ",
        "lat=22.543099 lon=114.057868 pos=39.9042,116.4074 ",
        "Authorization: Bearer abcdefghij1234567890 ",
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.signature_payload_xyz ",
        "ro.serialno=BYD99887766 imei=861234567890123 raw_imei=869876543210987 ",
        "ts=1735517371000 sha=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    let (redacted, receipt) = scrubber.scrub(input);

    // All sensitive tokens must be gone.
    for forbidden in [
        "LGXCE6CB0R0123456",
        "1HGCM82633A123456",
        "13812345678",
        "18600112233",
        "AA:BB:CC:DD:EE:FF",
        "SongUltra_5G",
        "MySecretWifi99",
        "203.0.113.42",
        "2408:8207:1912::1",
        "22.543099",
        "114.057868",
        "39.9042",
        "abcdefghij1234567890",
        "signature_payload_xyz",
        "BYD99887766",
        "861234567890123",
        "869876543210987",
    ] {
        assert!(
            !redacted.contains(forbidden),
            "forbidden token leaked: {forbidden} in {redacted}"
        );
    }

    // RFC1918 LAN IPs, loopback, link-local IPv6, timestamps, and SHA-256 hashes must be preserved!
    for preserved in [
        "192.168.1.100",
        "10.0.0.5",
        "172.20.10.2",
        "127.0.0.1",
        "fe80::1",
        "1735517371000",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ] {
        assert!(
            redacted.contains(preserved),
            "expected preserved token missing: {preserved} in {redacted}"
        );
    }

    assert_eq!(receipt.vin, 2);
    assert_eq!(receipt.cn_phone, 2);
    assert_eq!(receipt.mac_bssid, 1);
    assert_eq!(receipt.wifi_ssid_psk, 2);
    assert_eq!(receipt.public_ip, 2);
    assert_eq!(receipt.gps_coords, 3);
    assert!(receipt.auth_tokens_serials >= 5);
    assert!(receipt.total() >= 17);
    Ok(())
}

#[test]
fn ring_logger_enforces_three_generation_cap_and_scrubs_pre_write() -> TestResult {
    let dir = TempDir::new()?;
    let cfg = RingLoggerConfig {
        log_dir: dir.path().to_path_buf(),
        max_file_bytes: 512,
        max_generations: 3,
        max_entry_bytes: 256,
    };
    let logger = RingLogger::open(cfg)?;

    for i in 0..40u64 {
        let ts = 1_700_000_000_000i64.saturating_add(i64::try_from(i).unwrap_or(0));
        let msg = format!("entry #{i} vin=LGXCE6CB0R0123456 phone=13900139000");
        let receipt = logger.log_with_ts(ts, LogLevel::Info, LogModule::Core, &msg)?;
        assert_eq!(receipt.vin, 1);
        assert_eq!(receipt.cn_phone, 1);
    }
    logger.flush()?;

    // Generations 0, 1, 2 must exist; generation 3 must NEVER exist.
    assert!(generation_path(dir.path(), 0).exists());
    assert!(generation_path(dir.path(), 1).exists());
    assert!(generation_path(dir.path(), 2).exists());
    assert!(!generation_path(dir.path(), 3).exists());

    // Total on-disk size must stay within 3 * 512 bytes and contain zero raw PII.
    let mut total_size = 0u64;
    for g in 0..3usize {
        let content = fs::read_to_string(generation_path(dir.path(), g))?;
        assert!(!content.contains("LGXCE6CB0R0123456"));
        assert!(!content.contains("13900139000"));
        assert!(content.contains("[REDACTED_VIN]"));
        assert!(content.contains("[REDACTED_PHONE]"));
        total_size = total_size.saturating_add(content.len() as u64);
    }
    assert!(total_size <= 3u64.saturating_mul(512));
    Ok(())
}

#[test]
fn ring_logger_truncates_utf8_cjk_safely_within_max_entry_bytes() -> TestResult {
    let dir = TempDir::new()?;
    let cfg = RingLoggerConfig {
        log_dir: dir.path().to_path_buf(),
        max_file_bytes: 64 * 1024,
        max_generations: 3,
        max_entry_bytes: 256,
    };
    let logger = RingLogger::open(cfg)?;

    let long_cjk = "比亚迪宋UltraEV座舱优化日志测试\"引号转义\"".repeat(30);
    logger.log_with_ts(1_700_000_000_100, LogLevel::Warn, LogModule::Diag, &long_cjk)?;

    let raw = fs::read_to_string(generation_path(dir.path(), 0))?;
    assert!(raw.len() <= 256, "encoded line len {} > 256", raw.len());
    let rec: LogRecord = serde_json::from_str(raw.trim())?;
    assert!(rec.message.ends_with("...[truncated]"));
    Ok(())
}

#[test]
fn power_loss_corrupt_tail_is_healed_and_skipped_safely() -> TestResult {
    let dir = TempDir::new()?;
    let logger = RingLogger::open_default(dir.path())?;
    logger.log_with_ts(1000, LogLevel::Info, LogModule::Core, "before crash")?;
    logger.flush()?;
    drop(logger);

    // Simulate sudden power loss mid-write leaving an unterminated, corrupt JSON tail.
    let gen0 = generation_path(dir.path(), 0);
    let mut f = OpenOptions::new().append(true).open(&gen0)?;
    f.write_all(br#"{"ts_utc_ms":1001,"level":"Error","module":"Core","mes"#)?;
    f.sync_all()?;
    drop(f);

    // Reopen logger after crash: it heals the newline and accepts new records cleanly.
    let logger2 = RingLogger::open_default(dir.path())?;
    logger2.log_with_ts(2000, LogLevel::Error, LogModule::Core, "after recovery")?;

    let page = read_log_page(
        dir.path(),
        None,
        LEVEL_MASK_ALL,
        MODULE_MASK_ALL,
        None,
        10,
    )?;
    assert_eq!(page.records.len(), 2);
    assert_eq!(page.skipped_corrupt_lines, 1);
    assert_eq!(
        page.records.first().map(|r| r.message.as_str()),
        Some("after recovery")
    );
    assert_eq!(
        page.records.get(1).map(|r| r.message.as_str()),
        Some("before crash")
    );
    Ok(())
}

#[test]
fn reverse_tail_pagination_across_generations_and_filters() -> TestResult {
    let dir = TempDir::new()?;
    let cfg = RingLoggerConfig {
        log_dir: dir.path().to_path_buf(),
        max_file_bytes: 900,
        max_generations: 3,
        max_entry_bytes: 512,
    };
    let logger = RingLogger::open(cfg)?;

    for i in 0..24i64 {
        let level = match i % 4 {
            0 => LogLevel::Error,
            1 => LogLevel::Warn,
            2 => LogLevel::Info,
            _ => LogLevel::Debug,
        };
        let module = if i % 2 == 0 {
            LogModule::Audit
        } else {
            LogModule::Lan
        };
        let tag = if i % 3 == 0 { "watchdog" } else { "routine" };
        logger.log_with_ts(10_000i64.saturating_add(i), level, module, &format!("{tag} event-{i:02}"))?;
    }
    logger.flush()?;

    // Paginate all records in pages of 5 and verify strict descending timestamp order with zero duplicates.
    let mut all_ts = Vec::new();
    let mut cursor = None;
    let mut pages = 0usize;
    loop {
        let page = read_log_page(
            dir.path(),
            cursor,
            LEVEL_MASK_ALL,
            MODULE_MASK_ALL,
            None,
            5,
        )?;
        pages = pages.saturating_add(1);
        for rec in &page.records {
            all_ts.push(rec.ts_utc_ms);
        }
        if !page.has_more {
            break;
        }
        cursor = page.next_cursor;
        assert!(cursor.is_some());
        assert!(pages < 20, "pagination loop safeguard");
    }

    assert!(all_ts.len() >= 10, "expected records across generations");
    for win in all_ts.windows(2) {
        let newer = win.first().copied().unwrap_or(0);
        let older = win.get(1).copied().unwrap_or(0);
        assert!(newer > older, "expected strictly descending order: {newer} > {older}");
    }

    // Filtered query: Error | Warn, Audit module only, keyword "WATCHDOG" (case-insensitive).
    let level_mask = LogLevel::Error.as_bit() | LogLevel::Warn.as_bit();
    let module_mask = LogModule::Audit.as_bit();
    let filtered = read_log_page(
        dir.path(),
        None,
        level_mask,
        module_mask,
        Some("WATCHDOG"),
        50,
    )?;
    assert!(!filtered.records.is_empty());
    for rec in &filtered.records {
        assert!((rec.level.as_bit() & level_mask) != 0);
        assert_eq!(rec.module, LogModule::Audit);
        assert!(rec.message.to_lowercase().contains("watchdog"));
    }
    Ok(())
}

#[test]
fn reverse_tail_reader_handles_multi_chunk_64kib_boundaries() -> TestResult {
    let dir = TempDir::new()?;
    let cfg = RingLoggerConfig {
        log_dir: dir.path().to_path_buf(),
        max_file_bytes: 512 * 1024,
        max_generations: 3,
        max_entry_bytes: 1024,
    };
    let logger = RingLogger::open(cfg)?;

    // Write > 140 KiB into gen0 so reverse reading spans multiple 64 KiB chunks.
    let pad = "x".repeat(200);
    for i in 0..600i64 {
        logger.log_with_ts(
            50_000i64.saturating_add(i),
            LogLevel::Info,
            LogModule::Core,
            &format!("chunk-test-{i:04}-{pad}"),
        )?;
    }
    logger.flush()?;

    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let page = read_log_page(
            dir.path(),
            cursor,
            LEVEL_MASK_ALL,
            MODULE_MASK_ALL,
            None,
            75,
        )?;
        for rec in page.records {
            seen.push(rec.ts_utc_ms);
        }
        if !page.has_more {
            break;
        }
        cursor = page.next_cursor;
    }

    assert_eq!(seen.len(), 600);
    assert_eq!(seen.first().copied(), Some(50_599));
    assert_eq!(seen.last().copied(), Some(50_000));
    Ok(())
}

#[test]
fn cursor_follows_generation_rotation_without_duplicates() -> TestResult {
    let dir = TempDir::new()?;
    let cfg = RingLoggerConfig {
        log_dir: dir.path().to_path_buf(),
        max_file_bytes: 500,
        max_generations: 3,
        max_entry_bytes: 256,
    };
    let logger = RingLogger::open(cfg)?;

    for i in 0..6i64 {
        logger.log_with_ts(
            70_000i64.saturating_add(i),
            LogLevel::Info,
            LogModule::Upgrade,
            &format!("phase1-{i:02}-padding-text-to-grow"),
        )?;
    }
    logger.flush()?;

    // Read first 2 records from gen0 and capture cursor anchored by inode.
    let p1 = read_log_page(dir.path(), None, LEVEL_MASK_ALL, MODULE_MASK_ALL, None, 2)?;
    assert_eq!(p1.records.len(), 2);
    let cursor = p1.next_cursor;
    assert!(cursor.is_some());

    // Force a rotation while holding `cursor` so gen0 shifts to gen1!
    for i in 10..20i64 {
        logger.log_with_ts(
            70_000i64.saturating_add(i),
            LogLevel::Info,
            LogModule::Upgrade,
            &format!("phase2-{i:02}-padding-text-to-force-rotation"),
        )?;
    }
    logger.flush()?;

    // Continuing with the old cursor should smoothly follow the shifted inode without panicking or looping.
    let p2 = read_log_page(dir.path(), cursor, LEVEL_MASK_ALL, MODULE_MASK_ALL, None, 10)?;
    for rec in &p2.records {
        assert!(rec.ts_utc_ms < p1.records.last().map_or(i64::MAX, |r| r.ts_utc_ms));
    }
    Ok(())
}

#[test]
fn reverse_tail_enforces_two_mib_scan_cap() -> TestResult {
    let dir = TempDir::new()?;
    let cfg = RingLoggerConfig {
        log_dir: dir.path().to_path_buf(),
        max_file_bytes: 3 * 1024 * 1024,
        max_generations: 3,
        max_entry_bytes: 6 * 1024,
    };
    let logger = RingLogger::open(cfg)?;

    // Write ~2.3 MiB of non-matching DEBUG records so a filtered scan hits the 2 MiB cap.
    let body = "a".repeat(4096);
    for i in 0..600i64 {
        logger.log_with_ts(
            80_000i64.saturating_add(i),
            LogLevel::Debug,
            LogModule::Cleaner,
            &body,
        )?;
    }
    logger.flush()?;

    let page = read_log_page(
        dir.path(),
        None,
        LogLevel::Error.as_bit(),
        MODULE_MASK_ALL,
        None,
        10,
    )?;
    assert!(page.records.is_empty());
    assert!(page.scan_cap_reached);
    assert!(page.has_more);
    assert!(page.next_cursor.is_some());
    assert!(page.scanned_bytes <= dilinkopt_log::MAX_SCAN_BYTES_PER_CALL);
    Ok(())
}
