//! Android Logical Partition (LP) metadata parser.

use std::fs::File;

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
        let (geometry, header_offset) = find_geometry_and_header_offset(file, map)?;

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

        let part_desc = TableDesc::parse(&hdr_min, 80);
        let ext_desc = TableDesc::parse(&hdr_min, 92);

        let mut tables = vec![0u8; tables_size];
        map.read_exact_at(file, header_offset + header_size as u64, &mut tables)?;

        let partitions = parse_partitions(&tables, part_desc, ext_desc)?;

        Ok(Self {
            major_version,
            minor_version,
            geometry,
            partitions,
        })
    }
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

fn find_geometry_and_header_offset(file: &File, map: &ImageMap) -> Result<(LpGeometry, u64)> {
    // Primary geometry at 0x1000 (after 4 KiB reserved region), backup at 0x2000.
    let candidates = [
        (
            LP_PARTITION_RESERVED_BYTES,
            LP_PARTITION_RESERVED_BYTES + LP_METADATA_GEOMETRY_SIZE * 2,
        ),
        (
            LP_PARTITION_RESERVED_BYTES + LP_METADATA_GEOMETRY_SIZE,
            LP_PARTITION_RESERVED_BYTES + LP_METADATA_GEOMETRY_SIZE * 2,
        ),
    ];

    let mut geom_buf = [0u8; LP_METADATA_GEOMETRY_STRUCT_SIZE];
    for (geom_off, hdr_off) in candidates {
        if geom_off + geom_buf.len() as u64 > map.virtual_size {
            continue;
        }
        map.read_exact_at(file, geom_off, &mut geom_buf)?;
        if read_u32_le(&geom_buf, 0) == LP_METADATA_GEOMETRY_MAGIC {
            let geometry = LpGeometry {
                metadata_max_size: read_u32_le(&geom_buf, 40),
                metadata_slot_count: read_u32_le(&geom_buf, 44),
                logical_block_size: read_u32_le(&geom_buf, 48),
            };
            return Ok((geometry, hdr_off));
        }
    }

    Err(Error::InvalidFormat(
        "LP metadata geometry magic not found in image".into(),
    ))
}

fn parse_partitions(
    tables: &[u8],
    part_desc: TableDesc,
    ext_desc: TableDesc,
) -> Result<Vec<LpPartition>> {
    let mut partitions = Vec::with_capacity(part_desc.num_entries);

    for i in 0..part_desc.num_entries {
        let rec = part_desc.slice(tables, i, 52)?;
        let name_bytes = &rec[..36];
        let name_end = name_bytes.iter().position(|&b| b == 0).unwrap_or(36);
        let name = String::from_utf8_lossy(&name_bytes[..name_end]).into_owned();
        let attributes = read_u32_le(rec, 36);
        let first_extent = read_u32_le(rec, 40) as usize;
        let num_extents = read_u32_le(rec, 44) as usize;
        let group_index = read_u32_le(rec, 48);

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
