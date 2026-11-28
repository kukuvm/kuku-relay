//! Minimal, safe, zero-external-binary ZIP reader supporting `STORED` (0) and `DEFLATE` (8)
//! entries for `.apk` and `.apks` archives in memory or via streaming random-access files,
//! including ZIP64 EOCD/extra fields so >4 GiB or large `.apks` bundles never OOM.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use flate2::read::DeflateDecoder;

use crate::ApkInspectError;

const EOCD_SIG: u32 = 0x0605_4b50;
const ZIP64_EOCD_LOCATOR_SIG: u32 = 0x0706_4b50;
const ZIP64_EOCD_SIG: u32 = 0x0606_4b50;
const CD_FILE_SIG: u32 = 0x0201_4b50;
const LOCAL_FILE_SIG: u32 = 0x0403_4b50;

/// Guard ceiling (64 MiB) per extracted metadata/icon/manifest entry to prevent zip-bomb OOM.
const MAX_SINGLE_ENTRY_UNCOMPRESSED: usize = 64 * 1024 * 1024;
const MAX_CENTRAL_DIR_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ZipEntryMeta {
    pub name: String,
    pub compression_method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
}

/// Shared interface over in-memory slices (`ZipSliceIndex`) and file-backed archives (`ZipFileIndex`).
pub trait ZipSource {
    fn entries(&self) -> &[ZipEntryMeta];
    fn contains(&self, name: &str) -> bool;
    fn read_by_index_capped(&self, idx: usize, max_bytes: usize) -> Result<Vec<u8>, ApkInspectError>;

    fn read_entry(&self, name: &str) -> Result<Vec<u8>, ApkInspectError> {
        self.read_entry_capped(name, MAX_SINGLE_ENTRY_UNCOMPRESSED)
    }

    fn read_entry_capped(&self, name: &str, max_bytes: usize) -> Result<Vec<u8>, ApkInspectError>;
}

/// In-memory indexed ZIP archive view over a byte slice.
pub struct ZipSliceIndex<'a> {
    data: &'a [u8],
    entries: Vec<ZipEntryMeta>,
    by_name: HashMap<String, usize>,
}

/// Random-access file-backed ZIP index reading only the tail, central directory, and requested entries.
pub struct ZipFileIndex {
    path: std::path::PathBuf,
    file_len: u64,
    entries: Vec<ZipEntryMeta>,
    by_name: HashMap<String, usize>,
}

fn find_eocd_offset(tail: &[u8], tail_base_offset: u64, total_len: u64) -> Result<(usize, u64, u64), ApkInspectError> {
    if tail.len() < 22 {
        return Err(ApkInspectError::InvalidArchive("file shorter than 22-byte ZIP EOCD".into()));
    }
    let mut eocd_idx = None;
    let mut pos = tail.len() - 22;
    loop {
        if read_u32_le(tail, pos) == Some(EOCD_SIG) {
            let comment_len = read_u16_le(tail, pos + 20).unwrap_or(0) as usize;
            if tail_base_offset + (pos as u64) + 22 + (comment_len as u64) <= total_len {
                eocd_idx = Some(pos);
                break;
            }
        }
        if pos == 0 {
            break;
        }
        pos -= 1;
    }

    let eocd = eocd_idx.ok_or_else(|| {
        ApkInspectError::InvalidArchive("End-Of-Central-Directory signature not found".into())
    })?;

    let mut cd_size = read_u32_le(tail, eocd + 12)
        .ok_or_else(|| ApkInspectError::InvalidArchive("truncated EOCD cd_size".into()))?
        as u64;
    let mut cd_offset = read_u32_le(tail, eocd + 16)
        .ok_or_else(|| ApkInspectError::InvalidArchive("truncated EOCD cd_offset".into()))?
        as u64;

    if (cd_size == u32::MAX as u64 || cd_offset == u32::MAX as u64) && eocd >= 20 {
        let loc_pos = eocd - 20;
        if read_u32_le(tail, loc_pos) == Some(ZIP64_EOCD_LOCATOR_SIG) {
            let z64_off = read_u64_le(tail, loc_pos + 8).ok_or_else(|| {
                ApkInspectError::InvalidArchive("truncated ZIP64 EOCD locator".into())
            })?;
            if z64_off >= tail_base_offset {
                let rel = (z64_off - tail_base_offset) as usize;
                if read_u32_le(tail, rel) == Some(ZIP64_EOCD_SIG) {
                    if let (Some(sz), Some(off)) = (read_u64_le(tail, rel + 40), read_u64_le(tail, rel + 48)) {
                        cd_size = sz;
                        cd_offset = off;
                    }
                }
            }
        }
    }

    Ok((eocd, cd_offset, cd_size))
}

fn parse_central_directory(cd: &[u8]) -> Result<(Vec<ZipEntryMeta>, HashMap<String, usize>), ApkInspectError> {
    let mut entries = Vec::new();
    let mut by_name = HashMap::new();
    let mut cur = 0usize;

    while cur + 46 <= cd.len() {
        if read_u32_le(cd, cur) != Some(CD_FILE_SIG) {
            break;
        }
        let method = read_u16_le(cd, cur + 10).unwrap_or(0);
        let mut comp_size = read_u32_le(cd, cur + 20).unwrap_or(0) as u64;
        let mut uncomp_size = read_u32_le(cd, cur + 24).unwrap_or(0) as u64;
        let name_len = read_u16_le(cd, cur + 28).unwrap_or(0) as usize;
        let extra_len = read_u16_le(cd, cur + 30).unwrap_or(0) as usize;
        let comment_len = read_u16_le(cd, cur + 32).unwrap_or(0) as usize;
        let mut local_off = read_u32_le(cd, cur + 42).unwrap_or(0) as u64;

        let name_start = cur + 46;
        let extra_start = name_start + name_len;
        let next = extra_start
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| ApkInspectError::InvalidArchive("CD header length overflow".into()))?;
        if next > cd.len() {
            break;
        }

        if (comp_size == u32::MAX as u64
            || uncomp_size == u32::MAX as u64
            || local_off == u32::MAX as u64)
            && extra_len >= 4
        {
            let extra = &cd[extra_start..extra_start + extra_len];
            let mut ep = 0usize;
            while ep + 4 <= extra.len() {
                let hdr_id = read_u16_le(extra, ep).unwrap_or(0);
                let hdr_sz = read_u16_le(extra, ep + 2).unwrap_or(0) as usize;
                let data_start = ep + 4;
                if data_start + hdr_sz > extra.len() {
                    break;
                }
                if hdr_id == 0x0001 {
                    let z = &extra[data_start..data_start + hdr_sz];
                    let mut zp = 0usize;
                    if uncomp_size == u32::MAX as u64 && zp + 8 <= z.len() {
                        uncomp_size = read_u64_le(z, zp).unwrap_or(uncomp_size);
                        zp += 8;
                    }
                    if comp_size == u32::MAX as u64 && zp + 8 <= z.len() {
                        comp_size = read_u64_le(z, zp).unwrap_or(comp_size);
                        zp += 8;
                    }
                    if local_off == u32::MAX as u64 && zp + 8 <= z.len() {
                        local_off = read_u64_le(z, zp).unwrap_or(local_off);
                    }
                    break;
                }
                ep = data_start + hdr_sz;
            }
        }

        let name = String::from_utf8_lossy(&cd[name_start..name_start + name_len]).into_owned();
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

    Ok((entries, by_name))
}

fn decompress_entry(
    method: u16,
    name: &str,
    uncomp_size: u64,
    max_bytes: usize,
    raw_slice: &[u8],
) -> Result<Vec<u8>, ApkInspectError> {
    match method {
        0 => Ok(raw_slice.to_vec()),
        8 => {
            let cap_hint = (uncomp_size as usize).min(max_bytes);
            let mut out = Vec::with_capacity(cap_hint);
            let decoder = DeflateDecoder::new(raw_slice);
            decoder
                .take((max_bytes as u64) + 1)
                .read_to_end(&mut out)
                .map_err(|err| ApkInspectError::InvalidArchive(format!("deflate error in '{name}': {err}")))?;
            if out.len() > max_bytes {
                return Err(ApkInspectError::InvalidArchive(format!(
                    "decompressed entry '{name}' exceeded safety cap ({max_bytes})"
                )));
            }
            Ok(out)
        }
        other => Err(ApkInspectError::InvalidArchive(format!(
            "unsupported ZIP compression method {other} in '{name}'"
        ))),
    }
}

impl<'a> ZipSliceIndex<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, ApkInspectError> {
        let total = data.len() as u64;
        let tail_start = data.len().saturating_sub(22 + 65_535 + 128);
        let (_, cd_offset_u64, cd_size_u64) =
            find_eocd_offset(&data[tail_start..], tail_start as u64, total)?;
        let cd_offset = usize::try_from(cd_offset_u64)
            .map_err(|_| ApkInspectError::InvalidArchive("central directory offset overflow".into()))?;
        let cd_size = usize::try_from(cd_size_u64)
            .map_err(|_| ApkInspectError::InvalidArchive("central directory size overflow".into()))?;
        let cd_end = cd_offset
            .checked_add(cd_size)
            .ok_or_else(|| ApkInspectError::InvalidArchive("central directory offset overflow".into()))?;
        if cd_end > data.len() {
            return Err(ApkInspectError::InvalidArchive(
                "central directory extends past end of archive".into(),
            ));
        }

        let (entries, by_name) = parse_central_directory(&data[cd_offset..cd_end])?;
        Ok(Self {
            data,
            entries,
            by_name,
        })
    }
}

impl<'a> ZipSource for ZipSliceIndex<'a> {
    fn entries(&self) -> &[ZipEntryMeta] {
        &self.entries
    }

    fn contains(&self, name: &str) -> bool {
        self.by_name.contains_key(name)
    }

    fn read_entry_capped(&self, name: &str, max_bytes: usize) -> Result<Vec<u8>, ApkInspectError> {
        let &idx = self
            .by_name
            .get(name)
            .ok_or_else(|| ApkInspectError::MissingEntry(name.to_owned()))?;
        self.read_by_index_capped(idx, max_bytes)
    }

    fn read_by_index_capped(&self, idx: usize, max_bytes: usize) -> Result<Vec<u8>, ApkInspectError> {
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
        let lh = usize::try_from(meta.local_header_offset)
            .map_err(|_| ApkInspectError::InvalidArchive("local header offset overflow".into()))?;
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
        let comp_sz = usize::try_from(meta.compressed_size)
            .map_err(|_| ApkInspectError::InvalidArchive("compressed size overflow".into()))?;
        let payload_end = payload_start
            .checked_add(comp_sz)
            .ok_or_else(|| ApkInspectError::InvalidArchive("compressed payload overflow".into()))?;
        if payload_end > self.data.len() {
            return Err(ApkInspectError::InvalidArchive("compressed payload truncated".into()));
        }
        decompress_entry(
            meta.compression_method,
            &meta.name,
            meta.uncompressed_size,
            max_bytes,
            &self.data[payload_start..payload_end],
        )
    }
}

impl ZipFileIndex {
    pub fn open(path: &Path) -> Result<(Self, u64), ApkInspectError> {
        let mut f = File::open(path)?;
        let file_len = f.metadata()?.len();
        let tail_len = file_len.min((22 + 65_535 + 128) as u64) as usize;
        let tail_start = file_len.saturating_sub(tail_len as u64);
        f.seek(SeekFrom::Start(tail_start))?;
        let mut tail = vec![0u8; tail_len];
        f.read_exact(&mut tail)?;

        let (_, mut cd_offset, mut cd_size) = find_eocd_offset(&tail, tail_start, file_len)?;
        // Handle ZIP64 EOCD sitting before the 66 KiB comment tail
        if cd_offset == u32::MAX as u64 || cd_size == u32::MAX as u64 {
            let eocd_tail_off = tail.len().saturating_sub(22);
            if eocd_tail_off >= 20 {
                // Rescan specifically for ZIP64 locator right before EOCD
                let (eocd_idx, _, _) = find_eocd_offset(&tail, tail_start, file_len)?;
                if eocd_idx >= 20 && read_u32_le(&tail, eocd_idx - 20) == Some(ZIP64_EOCD_LOCATOR_SIG) {
                    if let Some(z64_off) = read_u64_le(&tail, eocd_idx - 12) {
                        if z64_off + 56 <= file_len {
                            f.seek(SeekFrom::Start(z64_off))?;
                            let mut z64 = [0u8; 56];
                            f.read_exact(&mut z64)?;
                            if read_u32_le(&z64, 0) == Some(ZIP64_EOCD_SIG) {
                                cd_size = read_u64_le(&z64, 40).unwrap_or(cd_size);
                                cd_offset = read_u64_le(&z64, 48).unwrap_or(cd_offset);
                            }
                        }
                    }
                }
            }
        }

        if cd_size > MAX_CENTRAL_DIR_BYTES {
            return Err(ApkInspectError::InvalidArchive(
                "central directory exceeds 64 MiB limit".into(),
            ));
        }
        let cd_end = cd_offset
            .checked_add(cd_size)
            .ok_or_else(|| ApkInspectError::InvalidArchive("central directory overflow".into()))?;
        if cd_end > file_len {
            return Err(ApkInspectError::InvalidArchive(
                "central directory extends past end of archive".into(),
            ));
        }
        f.seek(SeekFrom::Start(cd_offset))?;
        let mut cd = vec![0u8; cd_size as usize];
        f.read_exact(&mut cd)?;
        let (entries, by_name) = parse_central_directory(&cd)?;

        Ok((
            Self {
                path: path.to_path_buf(),
                file_len,
                entries,
                by_name,
            },
            file_len,
        ))
    }
}

impl ZipSource for ZipFileIndex {
    fn entries(&self) -> &[ZipEntryMeta] {
        &self.entries
    }

    fn contains(&self, name: &str) -> bool {
        self.by_name.contains_key(name)
    }

    fn read_entry_capped(&self, name: &str, max_bytes: usize) -> Result<Vec<u8>, ApkInspectError> {
        let &idx = self
            .by_name
            .get(name)
            .ok_or_else(|| ApkInspectError::MissingEntry(name.to_owned()))?;
        self.read_by_index_capped(idx, max_bytes)
    }

    fn read_by_index_capped(&self, idx: usize, max_bytes: usize) -> Result<Vec<u8>, ApkInspectError> {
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
        if meta.compressed_size > (max_bytes as u64).saturating_mul(2).max(16 * 1024 * 1024) {
            return Err(ApkInspectError::InvalidArchive(format!(
                "entry '{}' compressed size exceeds safety cap",
                meta.name
            )));
        }

        let mut f = File::open(&self.path)?;
        if meta.local_header_offset + 30 > self.file_len {
            return Err(ApkInspectError::InvalidArchive("local header offset out of bounds".into()));
        }
        f.seek(SeekFrom::Start(meta.local_header_offset))?;
        let mut lh = [0u8; 30];
        f.read_exact(&mut lh)?;
        if read_u32_le(&lh, 0) != Some(LOCAL_FILE_SIG) {
            return Err(ApkInspectError::InvalidArchive("invalid local file header signature".into()));
        }
        let l_name_len = read_u16_le(&lh, 26).unwrap_or(0) as u64;
        let l_extra_len = read_u16_le(&lh, 28).unwrap_or(0) as u64;
        let payload_start = meta
            .local_header_offset
            .checked_add(30)
            .and_then(|v| v.checked_add(l_name_len))
            .and_then(|v| v.checked_add(l_extra_len))
            .ok_or_else(|| ApkInspectError::InvalidArchive("local header overflow".into()))?;
        let payload_end = payload_start
            .checked_add(meta.compressed_size)
            .ok_or_else(|| ApkInspectError::InvalidArchive("compressed payload overflow".into()))?;
        if payload_end > self.file_len {
            return Err(ApkInspectError::InvalidArchive("compressed payload truncated".into()));
        }

        f.seek(SeekFrom::Start(payload_start))?;
        let mut raw = vec![0u8; meta.compressed_size as usize];
        f.read_exact(&mut raw)?;
        decompress_entry(
            meta.compression_method,
            &meta.name,
            meta.uncompressed_size,
            max_bytes,
            &raw,
        )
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

#[inline]
pub(crate) fn read_u64_le(buf: &[u8], offset: usize) -> Option<u64> {
    let bytes = buf.get(offset..offset + 8)?;
    Some(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}
