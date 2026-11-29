//! Pure-Rust Android `resources.arsc` (`RES_TABLE_TYPE`, `0x0002`) resolver.
//!
//! Resolves `@0x7f......` resource IDs into localized strings (`zh-CN`, `en-US`, default) and
//! highest-density icon file paths (`res/mipmap-xxxhdpi/...png`), supporting classic 32-bit entry
//! offsets as well as modern `aapt2` `FLAG_OFFSET16`, `FLAG_SPARSE`, and `FLAG_COMPACT` tables.

use std::collections::HashMap;

use crate::axml::parse_string_pool;
use crate::zip_reader::{read_u16_le, read_u32_le};

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_TABLE_TYPE: u16 = 0x0002;
const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
const RES_TABLE_TYPE_TYPE: u16 = 0x0201;

const TYPE_FLAG_SPARSE: u8 = 0x01;
const TYPE_FLAG_OFFSET16: u8 = 0x02;

const ENTRY_FLAG_COMPLEX: u16 = 0x0001;
const ENTRY_FLAG_COMPACT: u16 = 0x0008;

const VAL_TYPE_REFERENCE: u8 = 0x01;
const VAL_TYPE_STRING: u8 = 0x03;

#[derive(Debug, Clone)]
struct CandidateValue {
    score: i32,
    locale_code: String,
    val: ResolvedEntry,
}

#[derive(Debug, Clone)]
enum ResolvedEntry {
    Str(String),
    Ref(u32),
}

/// Indexed lookup view over compiled `resources.arsc`.
#[derive(Debug, Default)]
pub struct ArscIndex {
    /// Maps `res_id` -> all config variants (locale/density).
    entries: HashMap<u32, Vec<CandidateValue>>,
}

impl ArscIndex {
    pub fn parse(arsc: &[u8]) -> Self {
        let mut index = Self::default();
        if arsc.len() < 12 || read_u16_le(arsc, 0) != Some(RES_TABLE_TYPE) {
            return index;
        }
        let header_size = read_u16_le(arsc, 2).unwrap_or(12) as usize;
        let total_size = (read_u32_le(arsc, 4).unwrap_or(arsc.len() as u32) as usize).min(arsc.len());

        let mut global_strings: Vec<String> = Vec::new();
        let mut cur = header_size;

        while cur + 8 <= total_size {
            let c_type = read_u16_le(arsc, cur).unwrap_or(0);
            let c_hdr = read_u16_le(arsc, cur + 2).unwrap_or(8) as usize;
            let c_size = read_u32_le(arsc, cur + 4).unwrap_or(0) as usize;
            if c_size < 8 || cur + c_size > total_size {
                break;
            }

            match c_type {
                RES_STRING_POOL_TYPE => {
                    if let Ok(pool) = parse_string_pool(arsc, cur) {
                        global_strings = pool;
                    }
                }
                RES_TABLE_PACKAGE_TYPE if cur + 284 <= cur + c_size => {
                    let pkg_id = (read_u32_le(arsc, cur + 8).unwrap_or(0x7f) & 0xff) as u32;
                    parse_package_chunk(
                        arsc,
                        cur + c_hdr,
                        cur + c_size,
                        pkg_id,
                        &global_strings,
                        &mut index,
                    );
                }
                _ => {}
            }
            cur += c_size;
        }
        index
    }

    /// Resolves a string resource ID (`0x7f...`), preferring `preferred_lang` (e.g. `"zh"` or `"en"`),
    /// then default config (`""`), then any non-empty translation.
    pub fn resolve_string(&self, mut res_id: u32, preferred_lang: Option<&str>) -> Option<String> {
        let pref = preferred_lang
            .unwrap_or("")
            .split(['-', '_'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();

        for _depth in 0..6 {
            let list = self.entries.get(&res_id)?;
            let mut best: Option<(i32, &ResolvedEntry)> = None;
            for cand in list {
                let mut weight = cand.score;
                if !pref.is_empty() && cand.locale_code == pref {
                    weight += 10_000;
                } else if cand.locale_code.is_empty() {
                    weight += 5_000;
                } else if cand.locale_code == "en" {
                    weight += 3_000;
                } else if cand.locale_code == "zh" {
                    weight += 2_000;
                }
                if best.as_ref().is_none_or(|(b, _)| weight > *b) {
                    best = Some((weight, &cand.val));
                }
            }
            match best?.1 {
                ResolvedEntry::Str(s) if !s.is_empty() => return Some(s.clone()),
                ResolvedEntry::Str(_) => return None,
                ResolvedEntry::Ref(next_id) if *next_id != 0 && *next_id != res_id => {
                    res_id = *next_id;
                }
                _ => return None,
            }
        }
        None
    }

    /// Resolves all localized labels (`locale -> label`) for a string resource ID.
    pub fn resolve_localized_labels(&self, mut res_id: u32) -> HashMap<String, String> {
        let mut out = HashMap::new();
        for _depth in 0..4 {
            let Some(list) = self.entries.get(&res_id) else {
                break;
            };
            let mut followed_ref = None;
            for cand in list {
                match &cand.val {
                    ResolvedEntry::Str(s) if !s.trim().is_empty() => {
                        let key = if cand.locale_code.is_empty() {
                            "default".to_owned()
                        } else {
                            cand.locale_code.clone()
                        };
                        out.entry(key).or_insert_with(|| s.clone());
                    }
                    ResolvedEntry::Ref(next) if *next != 0 && *next != res_id => {
                        followed_ref = Some(*next);
                    }
                    _ => {}
                }
            }
            if !out.is_empty() {
                break;
            }
            if let Some(next) = followed_ref {
                res_id = next;
            } else {
                break;
            }
        }
        out
    }

    /// Resolves a drawable/mipmap icon resource ID (`0x7f...`), strongly preferring high-density
    /// raster images (`.png` / `.webp`) over `.xml` adaptive/vector drawables when both exist.
    pub fn resolve_best_icon_path(&self, mut res_id: u32) -> Option<String> {
        for _depth in 0..6 {
            let list = self.entries.get(&res_id)?;
            let mut best: Option<(i32, &ResolvedEntry)> = None;
            for cand in list {
                let mut weight = cand.score;
                if let ResolvedEntry::Str(path) = &cand.val {
                    let lower = path.to_ascii_lowercase();
                    if lower.ends_with(".png") || lower.ends_with(".webp") {
                        weight += 100_000;
                    } else if lower.ends_with(".xml") {
                        weight += 1_000;
                    } else {
                        continue;
                    }
                }
                if best.as_ref().is_none_or(|(b, _)| weight > *b) {
                    best = Some((weight, &cand.val));
                }
            }
            match best?.1 {
                ResolvedEntry::Str(s) => return Some(s.clone()),
                ResolvedEntry::Ref(next_id) if *next_id != 0 && *next_id != res_id => {
                    res_id = *next_id;
                }
                _ => return None,
            }
        }
        None
    }
}

fn parse_package_chunk(
    arsc: &[u8],
    start: usize,
    end: usize,
    pkg_id: u32,
    global_strings: &[String],
    out: &mut ArscIndex,
) {
    let mut cur = start;
    while cur + 8 <= end {
        let c_type = read_u16_le(arsc, cur).unwrap_or(0);
        let c_hdr = read_u16_le(arsc, cur + 2).unwrap_or(8) as usize;
        let c_size = read_u32_le(arsc, cur + 4).unwrap_or(0) as usize;
        if c_size < 8 || cur + c_size > end {
            break;
        }
        if c_type == RES_TABLE_TYPE_TYPE && cur + 24 <= cur + c_size && c_hdr >= 20 {
            parse_type_chunk(arsc, cur, c_hdr, cur + c_size, pkg_id, global_strings, out);
        }
        cur += c_size;
    }
}

fn parse_type_chunk(
    arsc: &[u8],
    chunk_start: usize,
    header_size: usize,
    chunk_end: usize,
    pkg_id: u32,
    global_strings: &[String],
    out: &mut ArscIndex,
) {
    let type_id = arsc[chunk_start + 8] as u32;
    let type_flags = arsc[chunk_start + 9];
    let entry_count = read_u32_le(arsc, chunk_start + 12).unwrap_or(0) as usize;
    let entries_start = read_u32_le(arsc, chunk_start + 16).unwrap_or(0) as usize;

    // Extract locale (`language[2]` at config +8) & DPI (`density` u16 at config +14) from `ResTable_config` at +20.
    let cfg_pos = chunk_start + 20;
    let cfg_size = read_u32_le(arsc, cfg_pos).unwrap_or(0) as usize;
    let locale_code = if cfg_size >= 12 && cfg_pos + 12 <= chunk_start + header_size {
        decode_config_language([arsc[cfg_pos + 8], arsc[cfg_pos + 9]])
    } else {
        String::new()
    };
    let density = if cfg_size >= 16 && cfg_pos + 16 <= chunk_start + header_size {
        read_u16_le(arsc, cfg_pos + 14).unwrap_or(0)
    } else {
        0
    };
    // Score DPI: xxxhdpi (640) > xxhdpi (480) > xhdpi (320) > anydpi (0xfffe -> 200) > default (160)
    let density_score: i32 = match density {
        0xffff => 0,
        0xfffe => 220,
        0 => 160,
        d => i32::from(d).min(1000),
    };

    let offsets_pos = chunk_start + header_size;
    let data_base = chunk_start + entries_start;
    if offsets_pos > chunk_end || data_base > chunk_end {
        return;
    }

    let is_sparse = (type_flags & TYPE_FLAG_SPARSE) != 0;
    let is_offset16 = (type_flags & TYPE_FLAG_OFFSET16) != 0;

    for i in 0..entry_count.min(200_000) {
        let (entry_idx, byte_off) = if is_sparse {
            let p = offsets_pos + i * 4;
            if p + 4 > data_base {
                break;
            }
            let idx = read_u16_le(arsc, p).unwrap_or(0) as u32;
            let off16 = read_u16_le(arsc, p + 2).unwrap_or(u16::MAX);
            if off16 == u16::MAX {
                continue;
            }
            (idx, (off16 as usize) * 4)
        } else if is_offset16 {
            let p = offsets_pos + i * 2;
            if p + 2 > data_base {
                break;
            }
            let off16 = read_u16_le(arsc, p).unwrap_or(u16::MAX);
            if off16 == u16::MAX {
                continue;
            }
            (i as u32, (off16 as usize) * 4)
        } else {
            let p = offsets_pos + i * 4;
            if p + 4 > data_base {
                break;
            }
            let off32 = read_u32_le(arsc, p).unwrap_or(u32::MAX);
            if off32 == u32::MAX {
                continue;
            }
            (i as u32, off32 as usize)
        };

        let epos = data_base.saturating_add(byte_off);
        if epos + 8 > chunk_end {
            continue;
        }
        let e_flags = read_u16_le(arsc, epos + 2).unwrap_or(0);
        if (e_flags & ENTRY_FLAG_COMPLEX) != 0 {
            continue;
        }

        let (val_type, val_data) = if (e_flags & ENTRY_FLAG_COMPACT) != 0 {
            let vt = (e_flags >> 8) as u8;
            let vd = read_u32_le(arsc, epos + 4).unwrap_or(0);
            (vt, vd)
        } else {
            let e_size = read_u16_le(arsc, epos).unwrap_or(8) as usize;
            let vpos = epos + e_size;
            if vpos + 8 > chunk_end {
                continue;
            }
            let vt = arsc[vpos + 3];
            let vd = read_u32_le(arsc, vpos + 4).unwrap_or(0);
            (vt, vd)
        };

        let resolved = match val_type {
            VAL_TYPE_STRING => {
                let Some(s) = global_strings.get(val_data as usize) else {
                    continue;
                };
                ResolvedEntry::Str(s.clone())
            }
            VAL_TYPE_REFERENCE => ResolvedEntry::Ref(val_data),
            _ => continue,
        };

        let res_id = (pkg_id << 24) | (type_id << 16) | (entry_idx & 0xffff);
        out.entries.entry(res_id).or_default().push(CandidateValue {
            score: density_score,
            locale_code: locale_code.clone(),
            val: resolved,
        });
    }
}

fn decode_config_language(lang: [u8; 2]) -> String {
    if lang == [0, 0] {
        return String::new();
    }
    if (lang[0] & 0x80) != 0 {
        // Packed 3-letter ISO-639-2 code (BCP-47)
        let first = (lang[1] & 0x1f) + b'a';
        let second = (((lang[1] & 0xe0) >> 5) | ((lang[0] & 0x03) << 3)) + b'a';
        let third = ((lang[0] & 0x7c) >> 2) + b'a';
        String::from_utf8_lossy(&[first, second, third]).into_owned()
    } else if lang[0].is_ascii_alphabetic() && lang[1].is_ascii_alphabetic() {
        String::from_utf8_lossy(&[lang[0].to_ascii_lowercase(), lang[1].to_ascii_lowercase()])
            .into_owned()
    } else {
        String::new()
    }
}
