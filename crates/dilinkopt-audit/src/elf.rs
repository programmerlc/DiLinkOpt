//! ELF64 16KB page-alignment (`PT_LOAD p_align >= 0x4000`) & ABI inspector,
//! paired with Apache-2.0 `LibChecker-Rules` `.so` SDK identification.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::AuditError;
use crate::rules::{SdkSoCatalog, SdkSoRule};

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS32: u8 = 1;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ELFDATA2MSB: u8 = 2;
const PT_LOAD: u32 = 1;
const MAX_PHDRS: usize = 128;

/// Android 15+ 16KB memory page size alignment requirement (`0x4000`).
pub const PAGE_SIZE_16KB: u64 = 0x4000;

/// ELF bitness class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ElfClass {
    Elf32,
    Elf64,
}

/// Inspection result for a single `.so` shared library header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfLibraryInfo {
    pub path: String,
    pub abi: String,
    pub file_name: String,
    pub elf_class: Option<ElfClass>,
    pub pt_load_count: usize,
    pub min_pt_load_align: Option<u64>,
    pub is_16kb_aligned: bool,
    pub matched_sdk: Option<SdkSoRule>,
}

/// Aggregated native-library & ABI report for an APK.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfNativeReport {
    pub abis: Vec<String>,
    pub has_64bit: bool,
    pub has_32bit: bool,
    pub is_32bit_only: bool,
    pub all_arm64_16kb_aligned: bool,
    pub unaligned_arm64_libs: Vec<String>,
    pub libraries: Vec<ElfLibraryInfo>,
    pub detected_sdks: Vec<SdkSoRule>,
}

/// Inspects an individual ELF binary slice (`>= 52` bytes for ELF32, `>= 64` bytes for ELF64)
/// and checks `PT_LOAD` segment `p_align >= 0x4000`.
pub fn inspect_elf_bytes(
    entry_path: &str,
    data: &[u8],
    catalog: Option<&SdkSoCatalog>,
) -> Result<ElfLibraryInfo, AuditError> {
    let (abi, file_name) = parse_lib_abi_and_name(entry_path);
    let matched_sdk = catalog.and_then(|c| c.match_so_name(&file_name)).cloned();

    if data.len() < 16 || data.get(0..4) != Some(&ELF_MAGIC) {
        return Err(AuditError::Malformed(format!(
            "invalid ELF magic for '{entry_path}'"
        )));
    }

    let class_byte = data.get(4).copied().unwrap_or(0);
    let endian_byte = data.get(5).copied().unwrap_or(0);
    let is_le = match endian_byte {
        ELFDATA2LSB => true,
        ELFDATA2MSB => false,
        _ => {
            return Err(AuditError::Malformed(format!(
                "invalid ELF endianness byte {endian_byte}"
            )));
        }
    };

    match class_byte {
        ELFCLASS32 => {
            if data.len() < 52 {
                return Err(AuditError::Malformed("truncated ELF32 header".to_owned()));
            }
            let e_phoff = usize::try_from(read_u32(data, 28, is_le).unwrap_or(0)).unwrap_or(0);
            let e_phentsize = usize::from(read_u16(data, 42, is_le).unwrap_or(0));
            let e_phnum = usize::from(read_u16(data, 44, is_le).unwrap_or(0)).min(MAX_PHDRS);

            let mut pt_load_count = 0usize;
            let mut min_align: Option<u64> = None;

            if e_phentsize >= 32 {
                for idx in 0..e_phnum {
                    let Some(off) = idx
                        .checked_mul(e_phentsize)
                        .and_then(|s| e_phoff.checked_add(s))
                    else {
                        break;
                    };
                    if off.saturating_add(32) > data.len() {
                        break;
                    }
                    let p_type = read_u32(data, off, is_le).unwrap_or(0);
                    if p_type == PT_LOAD {
                        let p_align = u64::from(read_u32(data, off.saturating_add(28), is_le).unwrap_or(0));
                        pt_load_count = pt_load_count.saturating_add(1);
                        min_align = Some(match min_align {
                            Some(cur) => cur.min(p_align),
                            None => p_align,
                        });
                    }
                }
            }

            Ok(ElfLibraryInfo {
                path: entry_path.to_owned(),
                abi,
                file_name,
                elf_class: Some(ElfClass::Elf32),
                pt_load_count,
                min_pt_load_align: min_align,
                is_16kb_aligned: false,
                matched_sdk,
            })
        }
        ELFCLASS64 => {
            if data.len() < 64 {
                return Err(AuditError::Malformed("truncated ELF64 header".to_owned()));
            }
            let e_phoff = usize::try_from(read_u64(data, 32, is_le).unwrap_or(0))
                .map_err(|_| AuditError::Malformed("ELF64 e_phoff overflow".to_owned()))?;
            let e_phentsize = usize::from(read_u16(data, 54, is_le).unwrap_or(0));
            let e_phnum = usize::from(read_u16(data, 56, is_le).unwrap_or(0)).min(MAX_PHDRS);

            let mut pt_load_count = 0usize;
            let mut min_align: Option<u64> = None;

            if e_phentsize >= 56 {
                for idx in 0..e_phnum {
                    let Some(off) = idx
                        .checked_mul(e_phentsize)
                        .and_then(|s| e_phoff.checked_add(s))
                    else {
                        break;
                    };
                    if off.saturating_add(56) > data.len() {
                        break;
                    }
                    let p_type = read_u32(data, off, is_le).unwrap_or(0);
                    if p_type == PT_LOAD {
                        let p_align = read_u64(data, off.saturating_add(48), is_le).unwrap_or(0);
                        pt_load_count = pt_load_count.saturating_add(1);
                        min_align = Some(match min_align {
                            Some(cur) => cur.min(p_align),
                            None => p_align,
                        });
                    }
                }
            }

            let is_16kb_aligned =
                pt_load_count > 0 && min_align.is_some_and(|align| align >= PAGE_SIZE_16KB);

            Ok(ElfLibraryInfo {
                path: entry_path.to_owned(),
                abi,
                file_name,
                elf_class: Some(ElfClass::Elf64),
                pt_load_count,
                min_pt_load_align: min_align,
                is_16kb_aligned,
                matched_sdk,
            })
        }
        other => Err(AuditError::Malformed(format!(
            "unsupported ELF class {other}"
        ))),
    }
}

/// Summarizes a collection of inspected native libraries into `ElfNativeReport`.
#[must_use]
pub fn summarize_native_libraries(libraries: Vec<ElfLibraryInfo>) -> ElfNativeReport {
    let mut abi_set = BTreeSet::new();
    let mut unaligned_arm64_libs = Vec::new();
    let mut seen_sdks = BTreeSet::new();
    let mut detected_sdks = Vec::new();
    let mut saw_arm64 = false;

    for lib in &libraries {
        if !lib.abi.is_empty() {
            abi_set.insert(lib.abi.clone());
        }
        if lib.abi == "arm64-v8a" {
            saw_arm64 = true;
            if !lib.is_16kb_aligned {
                unaligned_arm64_libs.push(lib.file_name.clone());
            }
        }
        if let Some(sdk) = &lib.matched_sdk
            && seen_sdks.insert(sdk.name.clone())
        {
            detected_sdks.push(sdk.clone());
        }
    }

    let has_64bit = abi_set.contains("arm64-v8a") || abi_set.contains("x86_64");
    let has_32bit =
        abi_set.contains("armeabi-v7a") || abi_set.contains("armeabi") || abi_set.contains("x86");
    let is_32bit_only = has_32bit && !has_64bit;
    let all_arm64_16kb_aligned = !saw_arm64 || unaligned_arm64_libs.is_empty();

    ElfNativeReport {
        abis: abi_set.into_iter().collect(),
        has_64bit,
        has_32bit,
        is_32bit_only,
        all_arm64_16kb_aligned,
        unaligned_arm64_libs,
        libraries,
        detected_sdks,
    }
}

fn parse_lib_abi_and_name(entry_path: &str) -> (String, String) {
    let mut parts = entry_path.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some("lib"), Some(abi), Some(name)) => (abi.to_owned(), name.to_owned()),
        _ => {
            let name = entry_path.rsplit('/').next().unwrap_or(entry_path);
            ("unknown".to_owned(), name.to_owned())
        }
    }
}

fn read_u16(buf: &[u8], offset: usize, is_le: bool) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(if is_le {
        u16::from_le_bytes(bytes)
    } else {
        u16::from_be_bytes(bytes)
    })
}

fn read_u32(buf: &[u8], offset: usize, is_le: bool) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(if is_le {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    })
}

fn read_u64(buf: &[u8], offset: usize, is_le: bool) -> Option<u64> {
    let bytes: [u8; 8] = buf.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
    Some(if is_le {
        u64::from_le_bytes(bytes)
    } else {
        u64::from_be_bytes(bytes)
    })
}
