//! Strict zip reader for a `tracekit.bundle.v2` file.
//!
//! The layout rules are those in format v2 section 9: one contiguous layout,
//! no zip64, no extra fields, stored or deflate, matching local headers, and
//! a CRC-32 check. A violation makes the bundle unusable.

use std::collections::BTreeMap;

const MAX_ENTRIES: usize = 10_000;
const MAX_ENTRY: u64 = 64 * 1024 * 1024;
const MAX_TOTAL: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ZipFile {
    pub files: BTreeMap<String, Vec<u8>>,
}

pub fn read_bundle(bytes: &[u8]) -> Result<ZipFile, String> {
    if bytes.len() < 22 {
        return Err("the bundle file is damaged: too short to be a zip".to_string());
    }
    let eocd = bytes.len() - 22;
    if &bytes[eocd..eocd + 4] != b"PK\x05\x06" {
        return Err(
            "the bundle file is damaged: the end-of-central-directory record is not the last 22 bytes"
                .to_string(),
        );
    }
    let disk = u16_at(bytes, eocd + 4)?;
    let cd_disk = u16_at(bytes, eocd + 6)?;
    let disk_entries = u16_at(bytes, eocd + 8)?;
    let total_entries = u16_at(bytes, eocd + 10)?;
    let cd_size = u32_at(bytes, eocd + 12)? as usize;
    let cd_offset = u32_at(bytes, eocd + 16)? as usize;
    let comment_len = u16_at(bytes, eocd + 20)?;
    if comment_len != 0 {
        return Err("the bundle file is damaged: archive comment is not allowed".to_string());
    }
    if disk != 0 || cd_disk != 0 {
        return Err("the bundle file is damaged: multi-disk zip".to_string());
    }
    if disk_entries != total_entries {
        return Err("the bundle file is damaged: entry counts differ".to_string());
    }
    if total_entries as usize > MAX_ENTRIES {
        return Err("the bundle file is damaged: more than 10000 entries".to_string());
    }
    if cd_offset.checked_add(cd_size) != Some(eocd) {
        return Err(
            "the bundle file is damaged: central directory does not end at the end record"
                .to_string(),
        );
    }
    if cd_offset > bytes.len() {
        return Err("the bundle file is damaged: central directory offset".to_string());
    }

    let mut entries = Vec::new();
    let mut cursor = cd_offset;
    for _ in 0..total_entries {
        if cursor + 46 > eocd || &bytes[cursor..cursor + 4] != b"PK\x01\x02" {
            return Err("the bundle file is damaged: bad central directory entry".to_string());
        }
        let flags = u16_at(bytes, cursor + 8)?;
        let method = u16_at(bytes, cursor + 10)?;
        let crc = u32_at(bytes, cursor + 16)?;
        let compressed = u32_at(bytes, cursor + 20)? as u64;
        let uncompressed = u32_at(bytes, cursor + 24)? as u64;
        let name_len = u16_at(bytes, cursor + 28)? as usize;
        let extra_len = u16_at(bytes, cursor + 30)? as usize;
        let comment = u16_at(bytes, cursor + 32)? as usize;
        let disk_start = u16_at(bytes, cursor + 34)?;
        let external = u32_at(bytes, cursor + 38)?;
        let local_offset = u32_at(bytes, cursor + 42)? as usize;
        if extra_len != 0 || comment != 0 {
            return Err("the bundle file is damaged: extra or comment field".to_string());
        }
        if flags != 0 {
            return Err("the bundle file is damaged: general-purpose flags must be 0".to_string());
        }
        if method != 0 && method != 8 {
            return Err(
                "the bundle file is damaged: compression method is not stored or deflate"
                    .to_string(),
            );
        }
        if disk_start != 0 {
            return Err("the bundle file is damaged: entry is not on disk 0".to_string());
        }
        if compressed == 0xffff_ffff || uncompressed == 0xffff_ffff || local_offset == 0xffff_ffff {
            return Err("the bundle file is damaged: zip64 is not allowed".to_string());
        }
        let name_start = cursor + 46;
        let name_end = name_start + name_len;
        if name_end > eocd {
            return Err("the bundle file is damaged: truncated entry name".to_string());
        }
        let name = std::str::from_utf8(&bytes[name_start..name_end])
            .map_err(|_| "the bundle file is damaged: entry name is not UTF-8".to_string())?
            .to_string();
        if !valid_name(&name) {
            return Err(format!(
                "the bundle file is damaged: unsafe entry name {name:?}"
            ));
        }
        // Unix symlink: the high 16 bits of the external attributes hold the mode.
        let mode = external >> 16;
        if mode & 0o170000 == 0o120000 {
            return Err("the bundle file is damaged: symlink entry".to_string());
        }
        if uncompressed > MAX_ENTRY {
            return Err("the bundle file is damaged: entry larger than 64 MiB".to_string());
        }
        entries.push(Central {
            name,
            flags,
            method,
            crc,
            compressed,
            uncompressed,
            local_offset,
        });
        cursor = name_end;
    }
    if cursor != eocd {
        return Err("the bundle file is damaged: central directory size mismatch".to_string());
    }

    let mut files = BTreeMap::new();
    let mut expect_offset = 0usize;
    let mut total = 0u64;
    // Entries must appear in central-directory order, starting at offset 0,
    // with no gap. The local offset in each central entry must match.
    for entry in &entries {
        if entry.local_offset != expect_offset {
            return Err(
                "the bundle file is damaged: entries are not contiguous from offset 0".to_string(),
            );
        }
        let data = read_local(bytes, entry, cd_offset)?;
        total = total.saturating_add(data.len() as u64);
        if total > MAX_TOTAL {
            return Err("the bundle file is damaged: bundle larger than 512 MiB".to_string());
        }
        if files.insert(entry.name.clone(), data).is_some() {
            return Err("the bundle file is damaged: duplicate entry name".to_string());
        }
        let name_len = entry.name.len();
        let payload = if entry.method == 0 {
            entry.uncompressed
        } else {
            entry.compressed
        };
        expect_offset = entry
            .local_offset
            .checked_add(30 + name_len + payload as usize)
            .ok_or_else(|| "the bundle file is damaged: entry offset overflow".to_string())?;
    }
    if expect_offset != cd_offset {
        return Err(
            "the bundle file is damaged: a gap or overlap before the central directory".to_string(),
        );
    }
    Ok(ZipFile { files })
}

struct Central {
    name: String,
    flags: u16,
    method: u16,
    crc: u32,
    compressed: u64,
    uncompressed: u64,
    local_offset: usize,
}

fn read_local(bytes: &[u8], entry: &Central, cd_offset: usize) -> Result<Vec<u8>, String> {
    let offset = entry.local_offset;
    if offset + 30 > cd_offset || &bytes[offset..offset + 4] != b"PK\x03\x04" {
        return Err("the bundle file is damaged: bad local header".to_string());
    }
    let flags = u16_at(bytes, offset + 6)?;
    let method = u16_at(bytes, offset + 8)?;
    let crc = u32_at(bytes, offset + 14)?;
    let compressed = u32_at(bytes, offset + 18)? as u64;
    let uncompressed = u32_at(bytes, offset + 22)? as u64;
    let name_len = u16_at(bytes, offset + 26)? as usize;
    let extra_len = u16_at(bytes, offset + 28)? as usize;
    if extra_len != 0 {
        return Err("the bundle file is damaged: local extra field".to_string());
    }
    let name_start = offset + 30;
    let name_end = name_start + name_len;
    if name_end > cd_offset {
        return Err("the bundle file is damaged: truncated local name".to_string());
    }
    let name = std::str::from_utf8(&bytes[name_start..name_end])
        .map_err(|_| "the bundle file is damaged: local name is not UTF-8".to_string())?;
    if name != entry.name
        || flags != entry.flags
        || method != entry.method
        || crc != entry.crc
        || compressed != entry.compressed
        || uncompressed != entry.uncompressed
    {
        return Err(
            "the bundle file is damaged: local header does not match the central directory"
                .to_string(),
        );
    }
    if entry.method == 0 && entry.compressed != entry.uncompressed {
        return Err("the bundle file is damaged: stored entry sizes differ".to_string());
    }
    let data_end = name_end
        .checked_add(compressed as usize)
        .ok_or_else(|| "the bundle file is damaged: entry size overflow".to_string())?;
    if data_end > cd_offset {
        return Err(
            "the bundle file is damaged: entry data runs past the central directory".to_string(),
        );
    }
    let payload = &bytes[name_end..data_end];
    let data = if entry.method == 0 {
        payload.to_vec()
    } else {
        miniz_oxide::inflate::decompress_to_vec_with_limit(payload, MAX_ENTRY as usize).map_err(
            |_| "the bundle file is damaged: deflate stream does not inflate".to_string(),
        )?
    };
    if data.len() as u64 != entry.uncompressed {
        return Err("the bundle file is damaged: inflated size does not match".to_string());
    }
    if crc32(&data) != entry.crc {
        return Err("the bundle file is damaged: CRC-32 mismatch".to_string());
    }
    Ok(data)
}

fn valid_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') || name.contains('\\') {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() && first != '_' && first != '-' {
        // The pattern is [A-Za-z0-9_-] for the first character.
        return false;
    }
    for segment in name.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
        if !segment
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
        {
            return false;
        }
    }
    // First segment's first character already checked; later segments allow
    // the same alphabet, which the loop enforces.
    true
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, String> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| "the bundle file is damaged: truncated field".to_string())?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| "the bundle file is damaged: truncated field".to_string())?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}
