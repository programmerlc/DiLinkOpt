//! Clean-room zero-copy Android Binary XML (`AndroidManifest.xml`) parser.
//!
//! Parses `0x0003` XML root, `0x0001` UTF-8/UTF-16 StringPool, `0x0180` ResourceMap,
//! `0x0102` StartElement, and `0x0103` EndElement chunks with strict bounds checking
//! and zero panics on arbitrary malformed or truncated byte streams.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};

use crate::AuditError;

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_TYPE: u16 = 0x0003;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;

const UTF8_FLAG: u32 = 0x0000_0100;

const TYPE_STRING: u8 = 0x03;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_INT_BOOLEAN: u8 = 0x12;

// Standard Android framework `R.attr.*` resource IDs for fallback attribute resolution.
const ATTR_NAME: u32 = 0x0101_0003;
const ATTR_SHARED_USER_ID: u32 = 0x0101_000b;
const ATTR_PERSISTENT: u32 = 0x0101_000d;
const ATTR_DEBUGGABLE: u32 = 0x0101_000f;
const ATTR_EXPORTED: u32 = 0x0101_0010;
const ATTR_MIN_SDK_VERSION: u32 = 0x0101_020c;
const ATTR_VERSION_CODE: u32 = 0x0101_021b;
const ATTR_VERSION_NAME: u32 = 0x0101_021c;
const ATTR_TARGET_SDK_VERSION: u32 = 0x0101_0270;
const ATTR_ALLOW_BACKUP: u32 = 0x0101_0280;

const MAX_STRINGS: usize = 100_000;
const MAX_CHUNKS: usize = 100_000;
const MAX_ATTRS_PER_ELEMENT: usize = 512;
const MAX_STACK_DEPTH: usize = 64;

/// Structured security-relevant metadata extracted from binary `AndroidManifest.xml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedManifest {
    pub package: Option<String>,
    pub version_code: Option<i64>,
    pub version_name: Option<String>,
    pub shared_user_id: Option<String>,
    pub min_sdk_version: Option<u32>,
    pub target_sdk_version: Option<u32>,
    pub persistent: bool,
    pub debuggable: bool,
    pub allow_backup: Option<bool>,
    pub permissions: Vec<String>,
    pub exported_components: usize,
}

#[derive(Debug, Clone, Copy)]
struct StringPool<'a> {
    chunk: &'a [u8],
    header_size: usize,
    string_count: usize,
    strings_start: usize,
    is_utf8: bool,
}

impl<'a> StringPool<'a> {
    fn parse(chunk: &'a [u8], header_size: usize) -> Result<Self, AuditError> {
        if header_size < 28 || chunk.len() < header_size {
            return Err(AuditError::Malformed(
                "AXML StringPool header truncated".to_owned(),
            ));
        }
        let string_count = usize::try_from(read_u32_le(chunk, 8).unwrap_or(0)).unwrap_or(0);
        if string_count > MAX_STRINGS {
            return Err(AuditError::Malformed(
                "AXML StringPool string_count exceeds safety cap".to_owned(),
            ));
        }
        let flags = read_u32_le(chunk, 16).unwrap_or(0);
        let strings_start = usize::try_from(read_u32_le(chunk, 20).unwrap_or(0)).unwrap_or(0);
        if strings_start > chunk.len() {
            return Err(AuditError::Malformed(
                "AXML StringPool strings_start out of bounds".to_owned(),
            ));
        }
        Ok(Self {
            chunk,
            header_size,
            string_count,
            strings_start,
            is_utf8: (flags & UTF8_FLAG) != 0,
        })
    }

    fn get(&self, idx: i32) -> Option<Cow<'a, str>> {
        let idx = usize::try_from(idx).ok()?;
        if idx >= self.string_count {
            return None;
        }
        let offset_pos = self.header_size.checked_add(idx.checked_mul(4)?)?;
        let rel_off = usize::try_from(read_u32_le(self.chunk, offset_pos)?).ok()?;
        let pos = self.strings_start.checked_add(rel_off)?;
        if self.is_utf8 {
            self.decode_utf8(pos)
        } else {
            self.decode_utf16(pos)
        }
    }

    fn decode_utf8(&self, mut pos: usize) -> Option<Cow<'a, str>> {
        // Skip UTF-16 char length (1 or 2 bytes)
        let first = *self.chunk.get(pos)?;
        pos = pos.checked_add(if (first & 0x80) != 0 { 2 } else { 1 })?;
        // Read UTF-8 byte length (1 or 2 bytes)
        let b0 = *self.chunk.get(pos)?;
        let byte_len = if (b0 & 0x80) != 0 {
            let b1 = *self.chunk.get(pos.checked_add(1)?)?;
            pos = pos.checked_add(2)?;
            (usize::from(b0 & 0x7f) << 8) | usize::from(b1)
        } else {
            pos = pos.checked_add(1)?;
            usize::from(b0)
        };
        let end = pos.checked_add(byte_len)?;
        let bytes = self.chunk.get(pos..end)?;
        Some(String::from_utf8_lossy(bytes))
    }

    fn decode_utf16(&self, mut pos: usize) -> Option<Cow<'a, str>> {
        let u0 = read_u16_le(self.chunk, pos)?;
        let code_units = if (u0 & 0x8000) != 0 {
            let u1 = read_u16_le(self.chunk, pos.checked_add(2)?)?;
            pos = pos.checked_add(4)?;
            (usize::from(u0 & 0x7fff) << 16) | usize::from(u1)
        } else {
            pos = pos.checked_add(2)?;
            usize::from(u0)
        };
        // Bound individual decoded string length against memory abuse.
        let bounded_units = code_units.min(8192);
        let byte_len = bounded_units.checked_mul(2)?;
        let end = pos.checked_add(byte_len)?;
        let raw = self.chunk.get(pos..end)?;
        let mut units = Vec::with_capacity(bounded_units);
        let mut off = 0usize;
        while off.saturating_add(2) <= raw.len() {
            if let Some(u) = read_u16_le(raw, off) {
                units.push(u);
            }
            off = off.saturating_add(2);
        }
        Some(Cow::Owned(String::from_utf16_lossy(&units)))
    }
}

#[derive(Debug, Clone, Copy)]
struct StackFrame {
    is_component: bool,
    explicit_exported: Option<bool>,
    has_intent_filter: bool,
}

/// Parses an Android binary XML (`AndroidManifest.xml`) buffer into `ParsedManifest`.
pub fn parse_binary_axml(data: &[u8]) -> Result<ParsedManifest, AuditError> {
    if data.len() < 8 {
        return Err(AuditError::Malformed(
            "AXML input shorter than 8-byte header".to_owned(),
        ));
    }
    let root_type = read_u16_le(data, 0).unwrap_or(0);
    let root_hdr_size = usize::from(read_u16_le(data, 2).unwrap_or(0));
    let root_size = usize::try_from(read_u32_le(data, 4).unwrap_or(0)).unwrap_or(0);
    if root_type != RES_XML_TYPE || root_hdr_size < 8 || root_hdr_size > data.len() {
        return Err(AuditError::Malformed(
            "invalid AXML root chunk header (expected 0x0003)".to_owned(),
        ));
    }
    let limit = root_size.min(data.len()).max(root_hdr_size);

    let mut manifest = ParsedManifest::default();
    let mut string_pool: Option<StringPool<'_>> = None;
    let mut res_map: Vec<u32> = Vec::new();
    let mut stack: Vec<StackFrame> = Vec::new();

    let mut cursor = root_hdr_size;
    let mut chunks_seen = 0usize;

    while cursor.saturating_add(8) <= limit {
        chunks_seen = chunks_seen.saturating_add(1);
        if chunks_seen > MAX_CHUNKS {
            return Err(AuditError::Malformed(
                "AXML chunk count exceeded safety limit".to_owned(),
            ));
        }
        let chunk_type = read_u16_le(data, cursor).unwrap_or(0);
        let header_size = usize::from(read_u16_le(data, cursor.saturating_add(2)).unwrap_or(0));
        let chunk_size =
            usize::try_from(read_u32_le(data, cursor.saturating_add(4)).unwrap_or(0)).unwrap_or(0);

        if chunk_size < 8 || header_size < 8 || header_size > chunk_size {
            return Err(AuditError::Malformed(
                "malformed AXML chunk dimensions".to_owned(),
            ));
        }
        let Some(chunk_end) = cursor.checked_add(chunk_size) else {
            return Err(AuditError::Malformed("AXML chunk end overflow".to_owned()));
        };
        if chunk_end > limit {
            break;
        }
        let Some(chunk) = data.get(cursor..chunk_end) else {
            break;
        };

        match chunk_type {
            RES_STRING_POOL_TYPE => {
                if string_pool.is_none() {
                    string_pool = Some(StringPool::parse(chunk, header_size)?);
                }
            }
            RES_XML_RESOURCE_MAP_TYPE => {
                let mut off = header_size;
                while off.saturating_add(4) <= chunk.len() && res_map.len() < MAX_STRINGS {
                    if let Some(id) = read_u32_le(chunk, off) {
                        res_map.push(id);
                    }
                    off = off.saturating_add(4);
                }
            }
            RES_XML_START_ELEMENT_TYPE => {
                if let Some(pool) = string_pool {
                    parse_start_element(
                        chunk,
                        header_size,
                        pool,
                        &res_map,
                        &mut manifest,
                        &mut stack,
                    );
                }
            }
            RES_XML_END_ELEMENT_TYPE => {
                if let Some(frame) = stack.pop()
                    && frame.is_component
                {
                    let is_exported = match frame.explicit_exported {
                        Some(v) => v,
                        None => frame.has_intent_filter,
                    };
                    if is_exported {
                        manifest.exported_components =
                            manifest.exported_components.saturating_add(1);
                    }
                }
            }
            _ => {}
        }

        cursor = chunk_end;
    }

    Ok(manifest)
}

fn parse_start_element(
    chunk: &[u8],
    header_size: usize,
    pool: StringPool<'_>,
    res_map: &[u32],
    manifest: &mut ParsedManifest,
    stack: &mut Vec<StackFrame>,
) {
    let Some(body) = chunk.get(header_size..) else {
        return;
    };
    if body.len() < 20 {
        return;
    }
    let name_idx = read_i32_le(body, 4).unwrap_or(-1);
    let attr_start = usize::from(read_u16_le(body, 8).unwrap_or(0));
    let attr_size = usize::from(read_u16_le(body, 10).unwrap_or(20));
    let attr_count = usize::from(read_u16_le(body, 12).unwrap_or(0)).min(MAX_ATTRS_PER_ELEMENT);
    if attr_size < 20 {
        return;
    }

    let Some(tag_name) = pool.get(name_idx) else {
        return;
    };

    if tag_name == "intent-filter"
        && let Some(parent) = stack.last_mut()
        && parent.is_component
    {
        parent.has_intent_filter = true;
    }

    let is_component = matches!(
        tag_name.as_ref(),
        "activity" | "activity-alias" | "service" | "receiver" | "provider"
    );
    let mut explicit_exported: Option<bool> = None;

    for i in 0..attr_count {
        let Some(step) = i.checked_mul(attr_size) else {
            break;
        };
        let Some(off) = attr_start.checked_add(step) else {
            break;
        };
        let Some(end) = off.checked_add(20) else {
            break;
        };
        let Some(attr) = body.get(off..end) else {
            break;
        };

        let attr_name_idx = read_i32_le(attr, 4).unwrap_or(-1);
        let raw_val_idx = read_i32_le(attr, 8).unwrap_or(-1);
        let data_type = attr.get(15).copied().unwrap_or(0);
        let data = read_u32_le(attr, 16).unwrap_or(0);

        let attr_name = pool.get(attr_name_idx);
        let attr_res_id = usize::try_from(attr_name_idx)
            .ok()
            .and_then(|idx| res_map.get(idx).copied());

        let get_str_val = || -> Option<String> {
            if raw_val_idx >= 0
                && let Some(s) = pool.get(raw_val_idx)
            {
                return Some(s.into_owned());
            }
            if data_type == TYPE_STRING {
                return pool.get(data as i32).map(Cow::into_owned);
            }
            None
        };

        let get_int_val = || -> Option<i64> {
            match data_type {
                TYPE_INT_DEC | TYPE_INT_HEX => Some(i64::from(data as i32)),
                TYPE_STRING => get_str_val().and_then(|s| s.parse::<i64>().ok()),
                _ => None,
            }
        };

        let get_bool_val = || -> Option<bool> {
            match data_type {
                TYPE_INT_BOOLEAN | TYPE_INT_DEC | TYPE_INT_HEX => Some(data != 0),
                TYPE_STRING => get_str_val().and_then(|s| match s.as_str() {
                    "true" | "1" => Some(true),
                    "false" | "0" => Some(false),
                    _ => None,
                }),
                _ => None,
            }
        };

        let name_ref = attr_name.as_deref().unwrap_or("");
        match tag_name.as_ref() {
            "manifest" => {
                if name_ref == "package" {
                    manifest.package = get_str_val();
                } else if name_ref == "versionCode" || attr_res_id == Some(ATTR_VERSION_CODE) {
                    manifest.version_code = get_int_val();
                } else if name_ref == "versionName" || attr_res_id == Some(ATTR_VERSION_NAME) {
                    manifest.version_name = get_str_val();
                } else if name_ref == "sharedUserId" || attr_res_id == Some(ATTR_SHARED_USER_ID) {
                    manifest.shared_user_id = get_str_val();
                }
            }
            "uses-sdk" => {
                if name_ref == "minSdkVersion" || attr_res_id == Some(ATTR_MIN_SDK_VERSION) {
                    manifest.min_sdk_version = get_int_val().and_then(|v| u32::try_from(v).ok());
                } else if name_ref == "targetSdkVersion"
                    || attr_res_id == Some(ATTR_TARGET_SDK_VERSION)
                {
                    manifest.target_sdk_version =
                        get_int_val().and_then(|v| u32::try_from(v).ok());
                }
            }
            "application" => {
                if name_ref == "persistent" || attr_res_id == Some(ATTR_PERSISTENT) {
                    if let Some(v) = get_bool_val() {
                        manifest.persistent = v;
                    }
                } else if name_ref == "debuggable" || attr_res_id == Some(ATTR_DEBUGGABLE) {
                    if let Some(v) = get_bool_val() {
                        manifest.debuggable = v;
                    }
                } else if name_ref == "allowBackup" || attr_res_id == Some(ATTR_ALLOW_BACKUP) {
                    manifest.allow_backup = get_bool_val();
                }
            }
            "uses-permission" | "uses-permission-sdk-23" => {
                if (name_ref == "name" || attr_res_id == Some(ATTR_NAME))
                    && let Some(perm) = get_str_val()
                    && !perm.is_empty()
                    && manifest.permissions.len() < 1024
                    && !manifest.permissions.contains(&perm)
                {
                    manifest.permissions.push(perm);
                }
            }
            _ if is_component
                && (name_ref == "exported" || attr_res_id == Some(ATTR_EXPORTED)) =>
            {
                explicit_exported = get_bool_val();
            }
            _ => {}
        }
    }

    if stack.len() < MAX_STACK_DEPTH {
        stack.push(StackFrame {
            is_component,
            explicit_exported,
            has_intent_filter: false,
        });
    }
}

fn read_u16_le(buf: &[u8], offset: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_i32_le(buf: &[u8], offset: usize) -> Option<i32> {
    let bytes: [u8; 4] = buf.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(i32::from_le_bytes(bytes))
}
