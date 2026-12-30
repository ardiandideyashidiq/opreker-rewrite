//! Android Logical Partition (LP) metadata parser.

use std::fs::File;

use crate::fs_utils::Sha256;
use crate::sparse::ImageMap;
use crate::{Error, Result};

/// LP metadata geometry magic (`"gDla"`).
pub const LP_METADATA_GEOMETRY_MAGIC: u32 = 0x616C_4467;
/// LP metadata header magic (`"0PLA"`).
pub const LP_METADATA_HEADER_MAGIC: u32 = 0x414C_5030;
/// Standard Android reserved sector size for LP partition extents.
pub const LP_SECTOR_SIZE: u64 = 512;

const LP_PARTITION_RESERVED_BYTES: u64 = 4096;
const LP_METADATA_GEOMETRY_SIZE: u64 = 4096;
const LP_METADATA_GEOMETRY_STRUCT_SIZE: usize = 52;
const LP_METADATA_HEADER_V1_0_SIZE: usize = 128;
const LP_METADATA_HEADER_V1_2_SIZE: usize = 256;

const LP_TARGET_TYPE_LINEAR: u32 = 0;
const LP_TARGET_TYPE_ZERO: u32 = 1;

/// Parsed LP metadata geometry block.
#[derive(Debug, Clone, Copy)]
pub struct LpGeometry {
    pub metadata_max_size: u32,
    pub metadata_slot_count: u32,
    pub logical_block_size: u32,
}

/// An extent belonging to a logical partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LpExtent {
    /// Linear mapping to `physical_offset` (bytes) in the super image.
    Linear {
        length: u64,
        physical_offset: u64,
        source_index: u32,
    },
    /// Zero-filled extent.
    Zero { length: u64 },
}

/// A logical partition entry from LP metadata.
#[derive(Debug, Clone)]
pub struct LpPartition {
    pub name: String,
    pub attributes: u32,
    pub group_index: u32,
    pub extents: Vec<LpExtent>,
    pub size_bytes: u64,
}

/// Parsed LP metadata table.
#[derive(Debug, Clone)]
pub struct LpMetadata {
    pub major_version: u16,
    pub minor_version: u16,
    pub geometry: LpGeometry,
    pub partitions: Vec<LpPartition>,
}

impl LpMetadata {
    /// Read and parse LP metadata from `file` using the given virtual [`ImageMap`].
    pub fn parse(file: &File, map: &ImageMap) -> Result<Self> {
        let geometry = find_geometry(file, map)?;
        let slot_count = u64::from(geometry.metadata_slot_count.max(1));
        let max_size = u64::from(geometry.metadata_max_size);
        let base_off = LP_PARTITION_RESERVED_BYTES + LP_METADATA_GEOMETRY_SIZE * 2;

        // Try primary slots first, then backup slots.
        let mut candidates = Vec::new();
        if max_size > 0 {
            for slot in 0..slot_count {
                if let Some(off) = slot.checked_mul(max_size).and_then(|d| base_off.checked_add(d)) {
                    candidates.push(off);
                }
            }
            for slot in 0..slot_count {
                if let Some(off) = slot_count
                    .checked_add(slot)
                    .and_then(|s| s.checked_mul(max_size))
                    .and_then(|d| base_off.checked_add(d))
                {
                    candidates.push(off);
                }
            }
        } else {
            candidates.push(base_off);
        }

        let mut last_err = None;
        for header_offset in candidates {
            match parse_metadata_at(file, map, geometry, header_offset) {
                Ok(meta) => return Ok(meta),
                Err(e) => last_err = Some(e),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            Error::InvalidFormat("no valid LP metadata header slot found".into())
        }))
    }
}

fn parse_metadata_at(
    file: &File,
    map: &ImageMap,
    geometry: LpGeometry,
    header_offset: u64,
) -> Result<LpMetadata> {
    let hdr_end = header_offset
        .checked_add(LP_METADATA_HEADER_V1_0_SIZE as u64)
        .ok_or_else(|| Error::InvalidFormat("LP header offset overflow".into()))?;
    if hdr_end > map.virtual_size {
        return Err(Error::InvalidFormat(format!(
            "LP header at {header_offset:#x} exceeds image size"
        )));
    }

    let mut hdr_min = [0u8; LP_METADATA_HEADER_V1_0_SIZE];
    map.read_exact_at(file, header_offset, &mut hdr_min)?;

    let magic = read_u32_le(&hdr_min, 0);
    if magic != LP_METADATA_HEADER_MAGIC {
        return Err(Error::InvalidFormat(format!(
            "invalid LP metadata header magic at {header_offset:#x}: {magic:#x}"
        )));
    }

    let major_version = read_u16_le(&hdr_min, 4);
    let minor_version = read_u16_le(&hdr_min, 6);
    let header_size = read_u32_le(&hdr_min, 8) as usize;
    let tables_size = read_u32_le(&hdr_min, 44) as usize;

    if header_size < LP_METADATA_HEADER_V1_0_SIZE
        || (major_version == 10 && minor_version >= 2 && header_size < LP_METADATA_HEADER_V1_2_SIZE)
    {
        return Err(Error::InvalidFormat(format!(
            "invalid LP header size {header_size} for version {major_version}.{minor_version}"
        )));
    }

    if geometry.metadata_max_size > 0 {
        let total = header_size
            .checked_add(tables_size)
            .ok_or_else(|| Error::InvalidFormat("LP metadata size overflow".into()))?;
        if total > geometry.metadata_max_size as usize {
            return Err(Error::InvalidFormat(format!(
                "LP metadata ({total} bytes) exceeds metadata_max_size ({})",
                geometry.metadata_max_size
            )));
        }
    }

    let tables_off = header_offset
        .checked_add(header_size as u64)
        .ok_or_else(|| Error::InvalidFormat("LP tables offset overflow".into()))?;
    let tables_end = tables_off
        .checked_add(tables_size as u64)
        .ok_or_else(|| Error::InvalidFormat("LP tables end overflow".into()))?;
    if tables_end > map.virtual_size {
        return Err(Error::InvalidFormat(format!(
            "LP tables [{tables_off:#x}, {tables_end:#x}) exceed image size {:#x}",
            map.virtual_size
        )));
    }

    // Read full header for checksum verification if present.
    let mut full_hdr = vec![0u8; header_size];
    map.read_exact_at(file, header_offset, &mut full_hdr)?;
    let stored_hdr_csum = &full_hdr[12..44];
    if !is_all_zero(stored_hdr_csum) {
        let mut hdr_for_hash = full_hdr.clone();
        hdr_for_hash[12..44].fill(0);
        let computed = Sha256::digest(&hdr_for_hash);
        if computed.as_slice() != stored_hdr_csum {
            return Err(Error::InvalidFormat(format!(
                "LP metadata header SHA-256 checksum mismatch at {header_offset:#x}"
            )));
        }
    }

    let part_desc = TableDesc::parse(&hdr_min, 80);
    let ext_desc = TableDesc::parse(&hdr_min, 92);

    let mut tables = vec![0u8; tables_size];
    map.read_exact_at(file, tables_off, &mut tables)?;

    let stored_tables_csum = &hdr_min[48..80];
    if !is_all_zero(stored_tables_csum) {
        let computed = Sha256::digest(&tables);
        if computed.as_slice() != stored_tables_csum {
            return Err(Error::InvalidFormat(format!(
                "LP metadata tables SHA-256 checksum mismatch at {header_offset:#x}"
            )));
        }
    }

    let partitions = parse_partitions(&tables, part_desc, ext_desc)?;

    Ok(LpMetadata {
        major_version,
        minor_version,
        geometry,
        partitions,
    })
}

#[inline]
fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

#[derive(Debug, Clone, Copy)]
struct TableDesc {
    offset: usize,
    num_entries: usize,
    entry_size: usize,
}

impl TableDesc {
    fn parse(buf: &[u8], off: usize) -> Self {
        Self {
            offset: read_u32_le(buf, off) as usize,
            num_entries: read_u32_le(buf, off + 4) as usize,
            entry_size: read_u32_le(buf, off + 8) as usize,
        }
    }

    fn slice<'a>(&self, tables: &'a [u8], idx: usize, min_entry_size: usize) -> Result<&'a [u8]> {
        if idx >= self.num_entries || self.entry_size < min_entry_size {
            return Err(Error::InvalidFormat(format!(
                "table index {idx} out of bounds (count={}, entry_size={})",
                self.num_entries, self.entry_size
            )));
        }
        let start = self
            .offset
            .checked_add(idx.checked_mul(self.entry_size).ok_or_else(|| {
                Error::InvalidFormat("table entry offset overflow".into())
            })?)
            .ok_or_else(|| Error::InvalidFormat("table offset overflow".into()))?;
        let end = start
            .checked_add(self.entry_size)
            .ok_or_else(|| Error::InvalidFormat("table entry end overflow".into()))?;
        tables
            .get(start..end)
            .ok_or_else(|| Error::InvalidFormat("LP metadata table truncated".into()))
    }
}

fn find_geometry(file: &File, map: &ImageMap) -> Result<LpGeometry> {
    // Primary geometry at 0x1000 (after 4 KiB reserved region), backup at 0x2000.
    let candidates = [
        LP_PARTITION_RESERVED_BYTES,
        LP_PARTITION_RESERVED_BYTES + LP_METADATA_GEOMETRY_SIZE,
    ];

    let mut geom_buf = [0u8; LP_METADATA_GEOMETRY_STRUCT_SIZE];
    for geom_off in candidates {
        if geom_off + geom_buf.len() as u64 > map.virtual_size {
            continue;
        }
        map.read_exact_at(file, geom_off, &mut geom_buf)?;
        if read_u32_le(&geom_buf, 0) != LP_METADATA_GEOMETRY_MAGIC {
            continue;
        }
        let stored_csum = &geom_buf[8..40];
        if !is_all_zero(stored_csum) {
            let mut geom_for_hash = geom_buf;
            geom_for_hash[8..40].fill(0);
            let computed = Sha256::digest(&geom_for_hash);
            if computed.as_slice() != stored_csum {
                continue;
            }
        }
        return Ok(LpGeometry {
            metadata_max_size: read_u32_le(&geom_buf, 40),
            metadata_slot_count: read_u32_le(&geom_buf, 44),
            logical_block_size: read_u32_le(&geom_buf, 48),
        });
    }

    Err(Error::InvalidFormat(
        "LP metadata geometry magic not found or checksum invalid in image".into(),
    ))
}

fn validate_partition_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(Error::InvalidFormat(format!(
            "invalid LP partition name: {name:?}"
        )));
    }
    Ok(())
}

fn parse_partitions(
    tables: &[u8],
    part_desc: TableDesc,
    ext_desc: TableDesc,
) -> Result<Vec<LpPartition>> {
    if part_desc.num_entries > 0 {
        if part_desc.entry_size < 52 {
            return Err(Error::InvalidFormat(format!(
                "LP partition entry size {} too small",
                part_desc.entry_size
            )));
        }
        let max_parts = tables.len().saturating_sub(part_desc.offset) / part_desc.entry_size;
        if part_desc.num_entries > max_parts {
            return Err(Error::InvalidFormat(format!(
                "LP partition table entry count {} exceeds table bounds (max {max_parts})",
                part_desc.num_entries
            )));
        }
    }
    if ext_desc.num_entries > 0 {
        if ext_desc.entry_size < 24 {
            return Err(Error::InvalidFormat(format!(
                "LP extent entry size {} too small",
                ext_desc.entry_size
            )));
        }
        let max_exts = tables.len().saturating_sub(ext_desc.offset) / ext_desc.entry_size;
        if ext_desc.num_entries > max_exts {
            return Err(Error::InvalidFormat(format!(
                "LP extent table entry count {} exceeds table bounds (max {max_exts})",
                ext_desc.num_entries
            )));
        }
    }

    let mut partitions = Vec::with_capacity(part_desc.num_entries);

    for i in 0..part_desc.num_entries {
        let rec = part_desc.slice(tables, i, 52)?;
        let name_bytes = &rec[..36];
        let name_end = name_bytes.iter().position(|&b| b == 0).unwrap_or(36);
        let name = String::from_utf8_lossy(&name_bytes[..name_end]).into_owned();
        validate_partition_name(&name)?;
        let attributes = read_u32_le(rec, 36);
        let first_extent = read_u32_le(rec, 40) as usize;
        let num_extents = read_u32_le(rec, 44) as usize;
        let group_index = read_u32_le(rec, 48);

        let end_extent = first_extent
            .checked_add(num_extents)
            .ok_or_else(|| Error::InvalidFormat("LP extent range overflow".into()))?;
        if end_extent > ext_desc.num_entries {
            return Err(Error::InvalidFormat(format!(
                "partition '{name}' extent range [{first_extent}, {end_extent}) exceeds extent count {}",
                ext_desc.num_entries
            )));
        }

        let mut extents = Vec::with_capacity(num_extents);
        let mut size_bytes = 0u64;

        for j in 0..num_extents {
            let erec = ext_desc.slice(tables, first_extent + j, 24)?;
            let num_sectors = read_u64_le(erec, 0);
            let target_type = read_u32_le(erec, 8);
            let target_data = read_u64_le(erec, 12);
            let target_source = read_u32_le(erec, 20);

            let length = num_sectors
                .checked_mul(LP_SECTOR_SIZE)
                .ok_or_else(|| Error::InvalidFormat("extent byte length overflow".into()))?;

            let extent = match target_type {
                LP_TARGET_TYPE_LINEAR => {
                    let physical_offset = target_data
                        .checked_mul(LP_SECTOR_SIZE)
                        .ok_or_else(|| Error::InvalidFormat("extent offset overflow".into()))?;
                    LpExtent::Linear {
                        length,
                        physical_offset,
                        source_index: target_source,
                    }
                }
                LP_TARGET_TYPE_ZERO => LpExtent::Zero { length },
                other => {
                    return Err(Error::InvalidFormat(format!(
                        "unsupported LP extent target type {other} in partition '{name}'"
                    )));
                }
            };

            size_bytes = size_bytes
                .checked_add(length)
                .ok_or_else(|| Error::InvalidFormat("partition size overflow".into()))?;
            extents.push(extent);
        }

        partitions.push(LpPartition {
            name,
            attributes,
            group_index,
            extents,
            size_bytes,
        });
    }

    Ok(partitions)
}

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_partitions_handles_linear_and_zero_extents() {
        let mut tables = vec![0u8; 52 + 48];
        // Partition "system_a"
        tables[..8].copy_from_slice(b"system_a");
        tables[36..40].copy_from_slice(&1u32.to_le_bytes()); // attrs
        tables[40..44].copy_from_slice(&0u32.to_le_bytes()); // first_extent
        tables[44..48].copy_from_slice(&2u32.to_le_bytes()); // num_extents
        tables[48..52].copy_from_slice(&1u32.to_le_bytes()); // group_index

        // Extent 0: linear 8 sectors at sector 16
        let e0 = 52;
        tables[e0..e0 + 8].copy_from_slice(&8u64.to_le_bytes());
        tables[e0 + 8..e0 + 12].copy_from_slice(&LP_TARGET_TYPE_LINEAR.to_le_bytes());
        tables[e0 + 12..e0 + 20].copy_from_slice(&16u64.to_le_bytes());
        tables[e0 + 20..e0 + 24].copy_from_slice(&0u32.to_le_bytes());

        // Extent 1: zero 4 sectors
        let e1 = 52 + 24;
        tables[e1..e1 + 8].copy_from_slice(&4u64.to_le_bytes());
        tables[e1 + 8..e1 + 12].copy_from_slice(&LP_TARGET_TYPE_ZERO.to_le_bytes());

        let parts = parse_partitions(
            &tables,
            TableDesc {
                offset: 0,
                num_entries: 1,
                entry_size: 52,
            },
            TableDesc {
                offset: 52,
                num_entries: 2,
                entry_size: 24,
            },
        )
        .unwrap();

        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].name, "system_a");
        assert_eq!(parts[0].size_bytes, 12 * 512);
        assert_eq!(
            parts[0].extents,
            vec![
                LpExtent::Linear {
                    length: 8 * 512,
                    physical_offset: 16 * 512,
                    source_index: 0,
                },
                LpExtent::Zero { length: 4 * 512 },
            ]
        );
    }
}
