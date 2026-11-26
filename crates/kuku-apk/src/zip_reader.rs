//! Minimal, safe, zero-external-binary ZIP reader supporting `STORED` (0) and `DEFLATE` (8)
//! entries for `.apk` and `.apks` archives in memory or via random-access files.

use std::collections::HashMap;
use std::io::Read;

use flate2::read::DeflateDecoder;

use crate::ApkInspectError;

const EOCD_SIG: u32 = 0x0605_4b50;
const CD_FILE_SIG: u32 = 0x0201_4b50;
const LOCAL_FILE_SIG: u32 = 0x0403_4b50;

/// Guard ceiling (64 MiB) per extracted metadata/icon/manifest entry to prevent zip-bomb OOM.
const MAX_SINGLE_ENTRY_UNCOMPRESSED: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ZipEntryMeta {
    pub name: String,
    pub compression_method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
}

/// In-memory indexed ZIP archive view over a byte slice.
pub struct ZipSliceIndex<'a> {
    data: &'a [u8],
    entries: Vec<ZipEntryMeta>,
    by_name: HashMap<String, usize>,
}

impl<'a> ZipSliceIndex<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, ApkInspectError> {
        if data.len() < 22 {
            return Err(ApkInspectError::InvalidArchive("file shorter than 22-byte ZIP EOCD".into()));
        }

        let max_comment = 65_535usize;
        let min_pos = data.len().saturating_sub(22 + max_comment);
        let mut eocd_pos = None;
        let mut pos = data.len() - 22;
        loop {
            if read_u32_le(data, pos) == Some(EOCD_SIG) {
                let comment_len = read_u16_le(data, pos + 20).unwrap_or(0) as usize;
                if pos + 22 + comment_len <= data.len() {
                    eocd_pos = Some(pos);
                    break;
                }
            }
            if pos == min_pos {
                break;
            }
            pos -= 1;
        }

        let eocd = eocd_pos.ok_or_else(|| {
            ApkInspectError::InvalidArchive("End-Of-Central-Directory signature not found".into())
        })?;

        let cd_size = read_u32_le(data, eocd + 12)
            .ok_or_else(|| ApkInspectError::InvalidArchive("truncated EOCD cd_size".into()))?
            as usize;
        let cd_offset = read_u32_le(data, eocd + 16)
            .ok_or_else(|| ApkInspectError::InvalidArchive("truncated EOCD cd_offset".into()))?
            as usize;

        let cd_end = cd_offset.checked_add(cd_size).ok_or_else(|| {
            ApkInspectError::InvalidArchive("central directory offset overflow".into())
        })?;
        if cd_end > data.len() {
            return Err(ApkInspectError::InvalidArchive(
                "central directory extends past end of archive".into(),
            ));
        }

        let mut entries = Vec::new();
        let mut by_name = HashMap::new();
        let mut cur = cd_offset;
        while cur + 46 <= cd_end {
            if read_u32_le(data, cur) != Some(CD_FILE_SIG) {
                break;
            }
            let method = read_u16_le(data, cur + 10).unwrap_or(0);
            let comp_size = read_u32_le(data, cur + 20).unwrap_or(0) as u64;
            let uncomp_size = read_u32_le(data, cur + 24).unwrap_or(0) as u64;
            let name_len = read_u16_le(data, cur + 28).unwrap_or(0) as usize;
            let extra_len = read_u16_le(data, cur + 30).unwrap_or(0) as usize;
            let comment_len = read_u16_le(data, cur + 32).unwrap_or(0) as usize;
            let local_off = read_u32_le(data, cur + 42).unwrap_or(0) as u64;

            let name_start = cur + 46;
            let next = name_start
                .checked_add(name_len)
                .and_then(|v| v.checked_add(extra_len))
                .and_then(|v| v.checked_add(comment_len))
                .ok_or_else(|| ApkInspectError::InvalidArchive("CD header length overflow".into()))?;
            if next > cd_end {
                break;
            }

            let name = String::from_utf8_lossy(&data[name_start..name_start + name_len]).into_owned();
            let idx = entries.len();
            by_name.insert(name.clone(), idx);
            entries.push(ZipEntryMeta {
                name,
                compression_method: method,
                compressed_size: comp_size,
                uncompressed_size: uncomp_size,
                local_header_offset: local_off,
            });
            cur = next;
        }

        Ok(Self {
            data,
            entries,
            by_name,
        })
    }

    pub fn entries(&self) -> &[ZipEntryMeta] {
        &self.entries
    }

    pub fn contains(&self, name: &str) -> bool {
        self.by_name.contains_key(name)
    }

    /// Reads and decompresses an entry by exact name, enforcing `max_bytes`.
    pub fn read_entry_capped(&self, name: &str, max_bytes: usize) -> Result<Vec<u8>, ApkInspectError> {
        let &idx = self
            .by_name
            .get(name)
            .ok_or_else(|| ApkInspectError::MissingEntry(name.to_owned()))?;
        self.read_by_index_capped(idx, max_bytes)
    }

    pub fn read_entry(&self, name: &str) -> Result<Vec<u8>, ApkInspectError> {
        self.read_entry_capped(name, MAX_SINGLE_ENTRY_UNCOMPRESSED)
    }

    pub fn read_by_index_capped(&self, idx: usize, max_bytes: usize) -> Result<Vec<u8>, ApkInspectError> {
        let meta = self
            .entries
            .get(idx)
            .ok_or_else(|| ApkInspectError::InvalidArchive("entry index out of bounds".into()))?;
        if meta.uncompressed_size > max_bytes as u64 {
            return Err(ApkInspectError::InvalidArchive(format!(
                "entry '{}' uncompressed size ({}) exceeds safety cap ({max_bytes})",
                meta.name, meta.uncompressed_size
            )));
        }

        let lh = meta.local_header_offset as usize;
        if lh.checked_add(30).is_none_or(|end| end > self.data.len()) {
            return Err(ApkInspectError::InvalidArchive("local header offset out of bounds".into()));
        }
        if read_u32_le(self.data, lh) != Some(LOCAL_FILE_SIG) {
            return Err(ApkInspectError::InvalidArchive("invalid local file header signature".into()));
        }
        let l_name_len = read_u16_le(self.data, lh + 26).unwrap_or(0) as usize;
        let l_extra_len = read_u16_le(self.data, lh + 28).unwrap_or(0) as usize;
        let payload_start = lh
            .checked_add(30)
            .and_then(|v| v.checked_add(l_name_len))
            .and_then(|v| v.checked_add(l_extra_len))
            .ok_or_else(|| ApkInspectError::InvalidArchive("local header overflow".into()))?;
        let payload_end = payload_start
            .checked_add(meta.compressed_size as usize)
            .ok_or_else(|| ApkInspectError::InvalidArchive("compressed payload overflow".into()))?;
        if payload_end > self.data.len() {
            return Err(ApkInspectError::InvalidArchive("compressed payload truncated".into()));
        }

        let raw_slice = &self.data[payload_start..payload_end];
        match meta.compression_method {
            0 => Ok(raw_slice.to_vec()),
            8 => {
                let cap_hint = (meta.uncompressed_size as usize).min(max_bytes);
                let mut out = Vec::with_capacity(cap_hint);
                let decoder = DeflateDecoder::new(raw_slice);
                decoder
                    .take((max_bytes as u64) + 1)
                    .read_to_end(&mut out)
                    .map_err(|err| {
                        ApkInspectError::InvalidArchive(format!(
                            "deflate error in '{}': {err}",
                            meta.name
                        ))
                    })?;
                if out.len() > max_bytes {
                    return Err(ApkInspectError::InvalidArchive(format!(
                        "decompressed entry '{}' exceeded safety cap ({max_bytes})",
                        meta.name
                    )));
                }
                Ok(out)
            }
            other => Err(ApkInspectError::InvalidArchive(format!(
                "unsupported ZIP compression method {other} in '{}'",
                meta.name
            ))),
        }
    }
}

#[inline]
pub(crate) fn read_u16_le(buf: &[u8], offset: usize) -> Option<u16> {
    let bytes = buf.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

#[inline]
pub(crate) fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let bytes = buf.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}
