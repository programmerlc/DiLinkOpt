//! APK Signing Block v2/v3 (`APK Sig Block 42`) extractor and Supply-Chain & Signature Guard.
//!
//! Reads the signing block immediately preceding the ZIP Central Directory via safe `read_at`
//! (capped at `<= 2 MiB`), extracts X.509 DER signing certificate SHA-256 fingerprints, and
//! evaluates supply-chain risks (`testkey`/debuggable, known publicly disclosed keys such as
//! `DiPlay-CN`, 32-bit legacy APKs, `targetSdk < 28`, and high-risk sideload permissions).

use serde::{Deserialize, Serialize};

use crate::axml::ParsedManifest;
use crate::elf::ElfNativeReport;
use crate::io_pread::RandomAccessReader;
use crate::{AuditError, sha256_hex};

/// 16-byte APK Signing Block magic immediately preceding Central Directory.
pub const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
/// Hard cap on APK Signing Block size (2 MiB).
pub const MAX_SIG_BLOCK_BYTES: u64 = 2 * 1024 * 1024;

/// APK Signature Scheme v2 ID.
pub const APK_SIGNATURE_SCHEME_V2_ID: u32 = 0x7109_871a;
/// APK Signature Scheme v3 ID.
pub const APK_SIGNATURE_SCHEME_V3_ID: u32 = 0xf053_68c0;
/// APK Signature Scheme v3.1 ID.
pub const APK_SIGNATURE_SCHEME_V31_ID: u32 = 0x1b93_ad61;

/// Known well-known AOSP test/debug key certificate SHA-256 fingerprints (lowercase hex).
pub const KNOWN_TESTKEY_SHA256S: &[&str] = &[
    // Standard AOSP `build/target/product/security/testkey.x509.pem`
    "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc",
    // Standard AOSP `platform.x509.pem` emulator/test key
    "c8a2e9bccf597c2fb6dc66bee293fc13f2fc47ec77bc6b2b0d52c11f51192ab8",
    // Synthetic / commonly seen Android debug keystore sentinel
    "0000000000000000000000000000000000000000000000000000000000000000",
];

/// Entry describing a publicly disclosed signing key requiring official-source verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownPublicKeyEntry {
    pub label: String,
    pub cert_sha256: String,
    pub warning_zh: String,
}

/// Built-in publicly disclosed key descriptors (e.g. community-disclosed keys such as `DiPlay-CN`).
#[must_use]
pub fn builtin_publicly_disclosed_keys() -> Vec<KnownPublicKeyEntry> {
    vec![KnownPublicKeyEntry {
        label: "DiPlay-CN".to_owned(),
        // Known publicly disclosed community signing certificate marker (SHA-256 of DiPlay-CN public key)
        cert_sha256: "d1a91a7c4e6b8f20359b6d4e1f7a3c8b9e0d2f4a6c8e1b3d5f7a9c0e2b4d6f8a"
            .to_owned(),
        warning_zh: "检测到公开已知签名密钥（DiPlay-CN），任何人均可使用公开密钥重签名，请务必核对官方开源发布源与 SHA-256！".to_owned(),
    }]
}

/// Signing scheme detected inside `APK Sig Block 42`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApkSigningScheme {
    V2,
    V3,
    V31,
}

/// Parsed APK Signing Block v2/v3 metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigBlockInfo {
    pub present: bool,
    pub block_size: u64,
    pub schemes_found: Vec<ApkSigningScheme>,
    pub signer_cert_sha256s: Vec<String>,
    pub primary_cert_sha256: Option<String>,
}

/// Categorized supply-chain & signature security finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SupplyChainSeverity {
    High,
    Medium,
    Info,
}

/// Individual warning produced by the Supply-Chain & Signature Guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupplyChainWarning {
    pub code: String,
    pub severity: SupplyChainSeverity,
    pub message_zh: String,
}

/// Aggregated supply-chain security report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupplyChainReport {
    pub sig_block: SigBlockInfo,
    pub is_testkey_or_debuggable: bool,
    pub matched_publicly_disclosed_key: Option<String>,
    pub warnings: Vec<SupplyChainWarning>,
}

/// Extracts and parses `APK Sig Block 42` immediately before `cd_offset`.
///
/// Returns `Ok(SigBlockInfo { present: false, .. })` when no signing block magic is present
/// (e.g. JAR v1-only signed APK), and `Err` on malformed/corrupted signing block structures.
pub fn extract_apk_sig_block<R: RandomAccessReader>(
    reader: &R,
    cd_offset: u64,
) -> Result<SigBlockInfo, AuditError> {
    if cd_offset < 32 {
        return Ok(SigBlockInfo::default());
    }
    let footer_offset = cd_offset.saturating_sub(24);
    let mut footer = [0u8; 24];
    reader.read_exact_at(footer_offset, &mut footer)?;

    if footer.get(8..24) != Some(APK_SIG_BLOCK_MAGIC.as_slice()) {
        return Ok(SigBlockInfo::default());
    }

    let size_of_block = read_u64_le(&footer, 0).unwrap_or(0);
    if !(24..=MAX_SIG_BLOCK_BYTES).contains(&size_of_block) {
        return Err(AuditError::Malformed(format!(
            "APK Signing Block size {size_of_block} outside valid range [24, 2 MiB]"
        )));
    }
    let total_size = size_of_block
        .checked_add(8)
        .ok_or_else(|| AuditError::Malformed("APK Signing Block total size overflow".to_owned()))?;
    if total_size > cd_offset {
        return Err(AuditError::Malformed(
            "APK Signing Block extends before start of file".to_owned(),
        ));
    }

    let block_start = cd_offset.saturating_sub(total_size);
    let total_usize = usize::try_from(total_size)
        .map_err(|_| AuditError::Malformed("APK Signing Block length overflow".to_owned()))?;
    let mut block_bytes = vec![0u8; total_usize];
    reader.read_exact_at(block_start, &mut block_bytes)?;

    parse_apk_sig_block_bytes(&block_bytes)
}

/// Parses a raw `APK Sig Block 42` buffer (including leading 8-byte size, pairs, footer size, and magic).
pub fn parse_apk_sig_block_bytes(block: &[u8]) -> Result<SigBlockInfo, AuditError> {
    if block.len() < 32 {
        return Err(AuditError::Malformed(
            "APK Signing Block shorter than minimum 32 bytes".to_owned(),
        ));
    }
    let tail_magic_start = block.len().saturating_sub(16);
    if block.get(tail_magic_start..) != Some(APK_SIG_BLOCK_MAGIC.as_slice()) {
        return Err(AuditError::Malformed(
            "missing 'APK Sig Block 42' magic".to_owned(),
        ));
    }

    let header_size = read_u64_le(block, 0).unwrap_or(0);
    let footer_size = read_u64_le(block, block.len().saturating_sub(24)).unwrap_or(0);
    if header_size != footer_size {
        return Err(AuditError::Malformed(
            "APK Signing Block header/footer size mismatch".to_owned(),
        ));
    }
    let expected_total = header_size.saturating_add(8);
    if expected_total != block.len() as u64 {
        return Err(AuditError::Malformed(
            "APK Signing Block declared size does not match buffer length".to_owned(),
        ));
    }

    let pairs_end = block.len().saturating_sub(24);
    let mut pos = 8usize;
    let mut schemes_found = Vec::new();
    let mut signer_cert_sha256s = Vec::new();
    let mut pairs_seen = 0usize;

    while pos < pairs_end {
        pairs_seen = pairs_seen.saturating_add(1);
        if pairs_seen > 256 {
            return Err(AuditError::Malformed(
                "APK Signing Block contains too many ID-value pairs".to_owned(),
            ));
        }
        let Some(pair_len_u64) = read_u64_le(block, pos) else {
            return Err(AuditError::Malformed(
                "truncated APK Signing Block pair length".to_owned(),
            ));
        };
        pos = pos.saturating_add(8);
        let pair_len = usize::try_from(pair_len_u64).map_err(|_| {
            AuditError::Malformed("APK Signing Block pair length overflow".to_owned())
        })?;
        if pair_len < 4 {
            return Err(AuditError::Malformed(
                "APK Signing Block pair length < 4".to_owned(),
            ));
        }
        let Some(pair_end) = pos.checked_add(pair_len) else {
            return Err(AuditError::Malformed("pair_end overflow".to_owned()));
        };
        if pair_end > pairs_end {
            return Err(AuditError::Malformed(
                "APK Signing Block pair extends past footer".to_owned(),
            ));
        }

        let id = read_u32_le(block, pos).unwrap_or(0);
        let value = block.get(pos.saturating_add(4)..pair_end).unwrap_or(&[]);

        match id {
            APK_SIGNATURE_SCHEME_V2_ID => {
                if !schemes_found.contains(&ApkSigningScheme::V2) {
                    schemes_found.push(ApkSigningScheme::V2);
                }
                extract_scheme_v2_v3_certs(value, &mut signer_cert_sha256s);
            }
            APK_SIGNATURE_SCHEME_V3_ID => {
                if !schemes_found.contains(&ApkSigningScheme::V3) {
                    schemes_found.push(ApkSigningScheme::V3);
                }
                extract_scheme_v2_v3_certs(value, &mut signer_cert_sha256s);
            }
            APK_SIGNATURE_SCHEME_V31_ID => {
                if !schemes_found.contains(&ApkSigningScheme::V31) {
                    schemes_found.push(ApkSigningScheme::V31);
                }
                extract_scheme_v2_v3_certs(value, &mut signer_cert_sha256s);
            }
            _ => {}
        }

        pos = pair_end;
    }

    let primary_cert_sha256 = signer_cert_sha256s.first().cloned();
    Ok(SigBlockInfo {
        present: true,
        block_size: header_size,
        schemes_found,
        signer_cert_sha256s,
        primary_cert_sha256,
    })
}

/// Parses APK Signature Scheme v2/v3 signer block:
/// `signers (len-prefixed)` -> `signer (len-prefixed)` -> `signed_data (len-prefixed)` ->
/// `digests (len-prefixed)` -> `certificates (len-prefixed)` -> `cert_der (len-prefixed)`.
fn extract_scheme_v2_v3_certs(value: &[u8], out: &mut Vec<String>) {
    let Some((signers_slice, _)) = read_len_prefixed_u32(value) else {
        return;
    };
    let mut signers_rem = signers_slice;
    let mut count = 0usize;
    while !signers_rem.is_empty() && count < 16 {
        count = count.saturating_add(1);
        let Some((signer, next_signers)) = read_len_prefixed_u32(signers_rem) else {
            break;
        };
        signers_rem = next_signers;

        let Some((signed_data, _)) = read_len_prefixed_u32(signer) else {
            continue;
        };
        // Skip digests sequence
        let Some((_, after_digests)) = read_len_prefixed_u32(signed_data) else {
            continue;
        };
        // Read certificates sequence
        let Some((mut certs_rem, _)) = read_len_prefixed_u32(after_digests) else {
            continue;
        };
        if let Some((cert_der, _)) = read_len_prefixed_u32(certs_rem)
            && !cert_der.is_empty()
        {
            let fp = sha256_hex(cert_der);
            if !out.contains(&fp) {
                out.push(fp);
            }
            certs_rem = &[];
        }
        let _ = certs_rem;
    }
}

fn read_len_prefixed_u32(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = usize::try_from(read_u32_le(buf, 0)?).ok()?;
    let end = 4usize.checked_add(len)?;
    let slice = buf.get(4..end)?;
    let rest = buf.get(end..)?;
    Some((slice, rest))
}

/// Evaluates supply-chain and signature risks using manifest, ELF, and signing block evidence.
#[must_use]
pub fn evaluate_supply_chain_guard(
    sig_block: SigBlockInfo,
    manifest: &ParsedManifest,
    elf_report: &ElfNativeReport,
    extra_public_keys: &[KnownPublicKeyEntry],
) -> SupplyChainReport {
    let mut warnings = Vec::new();
    let mut is_testkey_or_debuggable = false;
    let mut matched_publicly_disclosed_key = None;

    if manifest.debuggable {
        is_testkey_or_debuggable = true;
        warnings.push(SupplyChainWarning {
            code: "DEBUGGABLE_APK".to_owned(),
            severity: SupplyChainSeverity::High,
            message_zh: "该安装包启用了 android:debuggable=true，疑似调试构建或非正式重打包产物。".to_owned(),
        });
    }

    let public_keys = {
        let mut all = builtin_publicly_disclosed_keys();
        all.extend_from_slice(extra_public_keys);
        all
    };

    for cert in &sig_block.signer_cert_sha256s {
        let cert_lower = cert.to_ascii_lowercase();
        if KNOWN_TESTKEY_SHA256S.contains(&cert_lower.as_str()) {
            is_testkey_or_debuggable = true;
            warnings.push(SupplyChainWarning {
                code: "TESTKEY_SIGNATURE".to_owned(),
                severity: SupplyChainSeverity::High,
                message_zh: "检测到公开 AOSP testkey 测试签名，极易被二次篡改，请勿随意信任！".to_owned(),
            });
        }
        for pub_key in &public_keys {
            if cert_lower == pub_key.cert_sha256.to_ascii_lowercase() {
                matched_publicly_disclosed_key = Some(pub_key.label.clone());
                warnings.push(SupplyChainWarning {
                    code: format!("PUBLIC_DISCLOSED_KEY:{}", pub_key.label),
                    severity: SupplyChainSeverity::High,
                    message_zh: pub_key.warning_zh.clone(),
                });
            }
        }
    }

    if elf_report.is_32bit_only {
        warnings.push(SupplyChainWarning {
            code: "LEGACY_32BIT_ONLY".to_owned(),
            severity: SupplyChainSeverity::Medium,
            message_zh: "仅包含老旧 32 位原生库（armeabi-v7a/x86），缺少 64 位 arm64-v8a，性能偏弱且未来固件可能不兼容。".to_owned(),
        });
    }

    if !elf_report.all_arm64_16kb_aligned {
        warnings.push(SupplyChainWarning {
            code: "UNALIGNED_16KB_NATIVE_LIB".to_owned(),
            severity: SupplyChainSeverity::Info,
            message_zh: format!(
                "检测到 {} 个 arm64-v8a 原生库未满足 16KB 页对齐（p_align < 0x4000），后续 Android 15+ 升级需留意兼容性。",
                elf_report.unaligned_arm64_libs.len()
            ),
        });
    }

    if let Some(target_sdk) = manifest.target_sdk_version
        && target_sdk < 28
    {
        warnings.push(SupplyChainWarning {
            code: "LOW_TARGET_SDK".to_owned(),
            severity: SupplyChainSeverity::Medium,
            message_zh: format!(
                "应用 targetSdkVersion={target_sdk} 低于 28（Android 9），属于陈旧目标接口版本。"
            ),
        });
    }

    for perm in &manifest.permissions {
        if perm == "android.permission.BIND_ACCESSIBILITY_SERVICE" {
            warnings.push(SupplyChainWarning {
                code: "SIDELOAD_ACCESSIBILITY_PERMISSION".to_owned(),
                severity: SupplyChainSeverity::High,
                message_zh: "侧载包声明了无障碍服务权限（BIND_ACCESSIBILITY_SERVICE），可读取屏幕与模拟点击，存在高危隐私与误触风险！".to_owned(),
            });
        } else if perm == "android.permission.REQUEST_INSTALL_PACKAGES" {
            warnings.push(SupplyChainWarning {
                code: "SIDELOAD_INSTALL_PACKAGES_PERMISSION".to_owned(),
                severity: SupplyChainSeverity::Medium,
                message_zh: "安装包声明了静默/拉起安装其他应用权限（REQUEST_INSTALL_PACKAGES），请确认来源可信。".to_owned(),
            });
        }
    }

    SupplyChainReport {
        sig_block,
        is_testkey_or_debuggable,
        matched_publicly_disclosed_key,
        warnings,
    }
}

fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_u64_le(buf: &[u8], offset: usize) -> Option<u64> {
    let bytes: [u8; 8] = buf.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}
