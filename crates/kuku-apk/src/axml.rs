//! Pure-Rust Android Binary XML (`AXML`, chunk `0x0003`) parser.
//!
//! Decodes `AndroidManifest.xml` and adaptive icon XML drawables (`res/**/*.xml`) directly from
//! compiled APK bytes without `aapt2`, handling both UTF-8 and UTF-16LE string pools as well as
//! `RES_XML_RESOURCE_MAP_TYPE` (`0x0180`) attribute ID resolution for R8-optimized APKs.

use crate::ApkInspectError;
use crate::zip_reader::{read_u16_le, read_u32_le};

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_TYPE: u16 = 0x0003;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;

const UTF8_FLAG: u32 = 1 << 8;

// Well-known `android.R.attr.*` resource IDs for attributes whose names may be stripped by R8/aapt2.
const ATTR_LABEL: u32 = 0x0101_0001;
const ATTR_ICON: u32 = 0x0101_0002;
const ATTR_NAME: u32 = 0x0101_0003;
const ATTR_PERMISSION: u32 = 0x0101_0010;
const ATTR_SCREEN_ORIENTATION: u32 = 0x0101_001e;
const ATTR_DRAWABLE: u32 = 0x0101_0199;
const ATTR_MIN_SDK_VERSION: u32 = 0x0101_020c;
const ATTR_VERSION_CODE: u32 = 0x0101_021b;
const ATTR_VERSION_NAME: u32 = 0x0101_021c;
const ATTR_TARGET_SDK_VERSION: u32 = 0x0101_0270;
const ATTR_IS_GAME: u32 = 0x0101_03f2;
const ATTR_ROUND_ICON: u32 = 0x0101_052c;
const ATTR_APP_CATEGORY: u32 = 0x0101_0545;
const ATTR_FOREGROUND_SERVICE_TYPE: u32 = 0x0101_058c;

// Android TypedValue data types.
const TYPE_REFERENCE: u8 = 0x01;
const TYPE_STRING: u8 = 0x03;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_INT_BOOLEAN: u8 = 0x12;

#[derive(Debug, Clone)]
pub enum AttrVal {
    String(String),
    ResourceRef(u32),
    Int(u32),
    Bool(bool),
}

impl AttrVal {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            AttrVal::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_u32(&self) -> Option<u32> {
        match self {
            AttrVal::Int(v) | AttrVal::ResourceRef(v) => Some(*v),
            AttrVal::Bool(b) => Some(u32::from(*b)),
            AttrVal::String(s) => s.parse::<u32>().ok(),
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            AttrVal::Bool(b) => Some(*b),
            AttrVal::Int(v) => Some(*v != 0),
            AttrVal::String(s) => match s.to_ascii_lowercase().as_str() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }
}

/// Extracted manifest data prior to `resources.arsc` resolution.
#[derive(Debug, Clone, Default)]
pub struct ParsedManifest {
    pub package_name: Option<String>,
    pub version_code: Option<u32>,
    pub version_name: Option<AttrVal>,
    pub min_sdk: Option<u32>,
    pub target_sdk: Option<u32>,
    pub app_label: Option<AttrVal>,
    pub app_icon: Option<AttrVal>,
    pub round_icon: Option<AttrVal>,
    pub is_game_flag: bool,
    pub launcher_orientation: Option<u32>,
    pub uses_permissions: Vec<String>,
    pub binds_accessibility_service: bool,
    pub declares_media_projection_fgs: bool,
}

/// Decodes a `ResStringPool` chunk starting at `chunk_offset` inside `buf`.
pub(crate) fn parse_string_pool(buf: &[u8], chunk_offset: usize) -> Result<Vec<String>, ApkInspectError> {
    let chunk_type = read_u16_le(buf, chunk_offset)
        .ok_or_else(|| ApkInspectError::InvalidManifest("truncated string pool type".into()))?;
    if chunk_type != RES_STRING_POOL_TYPE {
        return Err(ApkInspectError::InvalidManifest(format!(
            "expected RES_STRING_POOL_TYPE (0x0001), got 0x{chunk_type:04x}"
        )));
    }
    let header_size = read_u16_le(buf, chunk_offset + 2).unwrap_or(0) as usize;
    let chunk_size = read_u32_le(buf, chunk_offset + 4).unwrap_or(0) as usize;
    let string_count = read_u32_le(buf, chunk_offset + 8).unwrap_or(0) as usize;
    let flags = read_u32_le(buf, chunk_offset + 16).unwrap_or(0);
    let strings_start = read_u32_le(buf, chunk_offset + 20).unwrap_or(0) as usize;

    let chunk_end = chunk_offset
        .checked_add(chunk_size)
        .filter(|&end| end <= buf.len())
        .ok_or_else(|| ApkInspectError::InvalidManifest("string pool chunk out of bounds".into()))?;
    if string_count > 500_000 {
        return Err(ApkInspectError::InvalidManifest("unreasonable string pool count".into()));
    }

    let offsets_base = chunk_offset + header_size;
    let pool_data_base = chunk_offset + strings_start;
    let is_utf8 = (flags & UTF8_FLAG) != 0;

    let mut out = Vec::with_capacity(string_count.min(4096));
    for idx in 0..string_count {
        let off_pos = offsets_base + idx * 4;
        if off_pos + 4 > chunk_end {
            break;
        }
        let rel = read_u32_le(buf, off_pos).unwrap_or(0) as usize;
        let str_pos = pool_data_base.saturating_add(rel);
        if str_pos >= chunk_end {
            out.push(String::new());
            continue;
        }
        let decoded = if is_utf8 {
            decode_utf8_pool_entry(&buf[str_pos..chunk_end])
        } else {
            decode_utf16_pool_entry(&buf[str_pos..chunk_end])
        };
        out.push(decoded);
    }
    Ok(out)
}

fn decode_utf8_pool_entry(slice: &[u8]) -> String {
    if slice.is_empty() {
        return String::new();
    }
    // 1. Skip UTF-16 length varint (1 or 2 bytes)
    let mut p = if (slice[0] & 0x80) != 0 { 2 } else { 1 };
    if p >= slice.len() {
        return String::new();
    }
    // 2. Read UTF-8 byte length varint (1 or 2 bytes)
    let byte_len = if (slice[p] & 0x80) != 0 {
        if p + 1 >= slice.len() {
            return String::new();
        }
        let len = (((slice[p] & 0x7f) as usize) << 8) | (slice[p + 1] as usize);
        p += 2;
        len
    } else {
        let len = slice[p] as usize;
        p += 1;
        len
    };
    let end = (p + byte_len).min(slice.len());
    String::from_utf8_lossy(&slice[p..end]).into_owned()
}

fn decode_utf16_pool_entry(slice: &[u8]) -> String {
    if slice.len() < 2 {
        return String::new();
    }
    let u0 = u16::from_le_bytes([slice[0], slice[1]]);
    let (char_len, mut p) = if (u0 & 0x8000) != 0 {
        if slice.len() < 4 {
            return String::new();
        }
        let u1 = u16::from_le_bytes([slice[2], slice[3]]);
        ((((u0 & 0x7fff) as usize) << 16) | (u1 as usize), 4usize)
    } else {
        (u0 as usize, 2usize)
    };
    let max_chars = (slice.len().saturating_sub(p)) / 2;
    let count = char_len.min(max_chars);
    let mut units = Vec::with_capacity(count);
    for _ in 0..count {
        units.push(u16::from_le_bytes([slice[p], slice[p + 1]]));
        p += 2;
    }
    String::from_utf16_lossy(&units)
}

/// Parses compiled `AndroidManifest.xml` bytes.
pub fn parse_android_manifest(axml: &[u8]) -> Result<ParsedManifest, ApkInspectError> {
    if axml.len() < 8 || read_u16_le(axml, 0) != Some(RES_XML_TYPE) {
        return Err(ApkInspectError::InvalidManifest(
            "not a valid binary AndroidManifest.xml (RES_XML_TYPE 0x0003 missing)".into(),
        ));
    }
    let header_size = read_u16_le(axml, 2).unwrap_or(8) as usize;
    let total_size = (read_u32_le(axml, 4).unwrap_or(axml.len() as u32) as usize).min(axml.len());

    let mut strings: Vec<String> = Vec::new();
    let mut res_ids: Vec<u32> = Vec::new();
    let mut out = ParsedManifest::default();

    let mut tag_stack: Vec<String> = Vec::new();
    let mut current_activity_orientation: Option<u32> = None;
    let mut current_activity_is_launcher = false;

    let mut cur = header_size;
    while cur + 8 <= total_size {
        let c_type = read_u16_le(axml, cur).unwrap_or(0);
        let c_hdr = read_u16_le(axml, cur + 2).unwrap_or(8) as usize;
        let c_size = read_u32_le(axml, cur + 4).unwrap_or(0) as usize;
        if c_size < 8 || cur + c_size > total_size {
            break;
        }

        match c_type {
            RES_STRING_POOL_TYPE => {
                strings = parse_string_pool(axml, cur)?;
            }
            RES_XML_RESOURCE_MAP_TYPE => {
                let count = c_size.saturating_sub(c_hdr) / 4;
                res_ids.clear();
                for i in 0..count {
                    if let Some(id) = read_u32_le(axml, cur + c_hdr + i * 4) {
                        res_ids.push(id);
                    }
                }
            }
            RES_XML_START_ELEMENT_TYPE if cur + 36 <= cur + c_size => {
                let name_idx = read_u32_le(axml, cur + 20).unwrap_or(u32::MAX) as usize;
                let elem_name = strings.get(name_idx).cloned().unwrap_or_default();
                let attr_start = read_u16_le(axml, cur + 24).unwrap_or(20) as usize;
                let attr_size = (read_u16_le(axml, cur + 26).unwrap_or(20) as usize).max(20);
                let attr_count = read_u16_le(axml, cur + 28).unwrap_or(0) as usize;

                if elem_name == "activity" || elem_name == "activity-alias" {
                    current_activity_orientation = None;
                    current_activity_is_launcher = false;
                }

                let attrs_base = cur + 16 + attr_start;
                for a in 0..attr_count {
                    let apos = attrs_base + a * attr_size;
                    if apos + 20 > cur + c_size {
                        break;
                    }
                    let a_name_idx = read_u32_le(axml, apos + 4).unwrap_or(u32::MAX) as usize;
                    let a_raw_idx = read_u32_le(axml, apos + 8).unwrap_or(u32::MAX) as usize;
                    let a_type = axml[apos + 15];
                    let a_data = read_u32_le(axml, apos + 16).unwrap_or(0);

                    let a_name = strings.get(a_name_idx).map(String::as_str).unwrap_or("");
                    let a_res_id = res_ids.get(a_name_idx).copied().unwrap_or(0);
                    let val = decode_attr_val(a_type, a_data, a_raw_idx, &strings);

                    match elem_name.as_str() {
                        "manifest" => {
                            if a_name == "package" {
                                out.package_name = val.as_str().map(str::to_owned);
                            } else if a_res_id == ATTR_VERSION_CODE || a_name == "versionCode" {
                                out.version_code = val.as_u32();
                            } else if a_res_id == ATTR_VERSION_NAME || a_name == "versionName" {
                                out.version_name = Some(val);
                            }
                        }
                        "uses-sdk" => {
                            if a_res_id == ATTR_MIN_SDK_VERSION || a_name == "minSdkVersion" {
                                out.min_sdk = val.as_u32();
                            } else if a_res_id == ATTR_TARGET_SDK_VERSION || a_name == "targetSdkVersion" {
                                out.target_sdk = val.as_u32();
                            }
                        }
                        "uses-permission" | "uses-permission-sdk-23" => {
                            if a_res_id == ATTR_NAME || a_name == "name" {
                                if let Some(p) = val.as_str() {
                                    if !p.is_empty() && !out.uses_permissions.iter().any(|x| x == p) {
                                        out.uses_permissions.push(p.to_owned());
                                    }
                                }
                            }
                        }
                        "application" => {
                            if a_res_id == ATTR_LABEL || a_name == "label" {
                                out.app_label = Some(val);
                            } else if a_res_id == ATTR_ICON || a_name == "icon" {
                                out.app_icon = Some(val);
                            } else if a_res_id == ATTR_ROUND_ICON || a_name == "roundIcon" {
                                out.round_icon = Some(val);
                            } else if a_res_id == ATTR_IS_GAME || a_name == "isGame" {
                                if val.as_bool() == Some(true) {
                                    out.is_game_flag = true;
                                }
                            } else if a_res_id == ATTR_APP_CATEGORY || a_name == "appCategory" {
                                // Android ApplicationInfo.CATEGORY_GAME == 0
                                if matches!(val, AttrVal::Int(0)) {
                                    out.is_game_flag = true;
                                }
                            }
                        }
                        "service" => {
                            if (a_res_id == ATTR_PERMISSION || a_name == "permission")
                                && val.as_str() == Some("android.permission.BIND_ACCESSIBILITY_SERVICE")
                            {
                                out.binds_accessibility_service = true;
                            } else if a_res_id == ATTR_FOREGROUND_SERVICE_TYPE || a_name == "foregroundServiceType" {
                                // FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION == 0x20 (32)
                                if val.as_u32().is_some_and(|bits| (bits & 0x20) != 0)
                                    || val.as_str().is_some_and(|s| s.contains("mediaProjection"))
                                {
                                    out.declares_media_projection_fgs = true;
                                }
                            }
                        }
                        "activity" | "activity-alias" => {
                            if a_res_id == ATTR_SCREEN_ORIENTATION || a_name == "screenOrientation" {
                                current_activity_orientation = val.as_u32();
                            }
                        }
                        "category" => {
                            if (a_res_id == ATTR_NAME || a_name == "name") && tag_stack.iter().any(|t| t == "activity" || t == "activity-alias") {
                                if let Some(cat) = val.as_str() {
                                    if cat == "android.intent.category.LAUNCHER" {
                                        current_activity_is_launcher = true;
                                    } else if cat == "android.intent.category.LEANBACK_LAUNCHER" {
                                        current_activity_is_launcher = true;
                                        out.is_game_flag = true;
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                tag_stack.push(elem_name);
            }
            RES_XML_END_ELEMENT_TYPE => {
                if let Some(popped) = tag_stack.pop() {
                    if (popped == "activity" || popped == "activity-alias")
                        && current_activity_is_launcher
                        && out.launcher_orientation.is_none()
                    {
                        out.launcher_orientation = current_activity_orientation;
                    }
                }
            }
            _ => {}
        }

        cur += c_size;
    }

    Ok(out)
}

/// Extracts `android:drawable` resource/string references inside an `<adaptive-icon>` or `<layer-list>` XML.
pub fn parse_xml_drawable_refs(axml: &[u8]) -> Vec<AttrVal> {
    let mut refs = Vec::new();
    if axml.len() < 8 || read_u16_le(axml, 0) != Some(RES_XML_TYPE) {
        return refs;
    }
    let header_size = read_u16_le(axml, 2).unwrap_or(8) as usize;
    let total_size = (read_u32_le(axml, 4).unwrap_or(axml.len() as u32) as usize).min(axml.len());

    let mut strings: Vec<String> = Vec::new();
    let mut res_ids: Vec<u32> = Vec::new();
    let mut cur = header_size;

    while cur + 8 <= total_size {
        let c_type = read_u16_le(axml, cur).unwrap_or(0);
        let c_hdr = read_u16_le(axml, cur + 2).unwrap_or(8) as usize;
        let c_size = read_u32_le(axml, cur + 4).unwrap_or(0) as usize;
        if c_size < 8 || cur + c_size > total_size {
            break;
        }
        match c_type {
            RES_STRING_POOL_TYPE => {
                if let Ok(pool) = parse_string_pool(axml, cur) {
                    strings = pool;
                }
            }
            RES_XML_RESOURCE_MAP_TYPE => {
                let count = c_size.saturating_sub(c_hdr) / 4;
                for i in 0..count {
                    if let Some(id) = read_u32_le(axml, cur + c_hdr + i * 4) {
                        res_ids.push(id);
                    }
                }
            }
            RES_XML_START_ELEMENT_TYPE if cur + 36 <= cur + c_size => {
                let name_idx = read_u32_le(axml, cur + 20).unwrap_or(u32::MAX) as usize;
                let elem = strings.get(name_idx).map(String::as_str).unwrap_or("");
                let attr_start = read_u16_le(axml, cur + 24).unwrap_or(20) as usize;
                let attr_size = (read_u16_le(axml, cur + 26).unwrap_or(20) as usize).max(20);
                let attr_count = read_u16_le(axml, cur + 28).unwrap_or(0) as usize;
                let attrs_base = cur + 16 + attr_start;

                if matches!(elem, "foreground" | "monochrome" | "background" | "item" | "bitmap") {
                    for a in 0..attr_count {
                        let apos = attrs_base + a * attr_size;
                        if apos + 20 > cur + c_size {
                            break;
                        }
                        let a_name_idx = read_u32_le(axml, apos + 4).unwrap_or(u32::MAX) as usize;
                        let a_raw_idx = read_u32_le(axml, apos + 8).unwrap_or(u32::MAX) as usize;
                        let a_type = axml[apos + 15];
                        let a_data = read_u32_le(axml, apos + 16).unwrap_or(0);
                        let a_name = strings.get(a_name_idx).map(String::as_str).unwrap_or("");
                        let a_res_id = res_ids.get(a_name_idx).copied().unwrap_or(0);
                        if a_res_id == ATTR_DRAWABLE || a_name == "drawable" || a_name == "src" {
                            refs.push(decode_attr_val(a_type, a_data, a_raw_idx, &strings));
                        }
                    }
                }
            }
            _ => {}
        }
        cur += c_size;
    }
    refs
}

fn decode_attr_val(data_type: u8, data: u32, raw_idx: usize, strings: &[String]) -> AttrVal {
    match data_type {
        TYPE_STRING => {
            let s = strings
                .get(data as usize)
                .or_else(|| strings.get(raw_idx))
                .cloned()
                .unwrap_or_default();
            AttrVal::String(s)
        }
        TYPE_REFERENCE => AttrVal::ResourceRef(data),
        TYPE_INT_BOOLEAN => AttrVal::Bool(data != 0),
        TYPE_INT_DEC | TYPE_INT_HEX => AttrVal::Int(data),
        _ => {
            if let Some(s) = strings.get(raw_idx) {
                AttrVal::String(s.clone())
            } else {
                AttrVal::Int(data)
            }
        }
    }
}
