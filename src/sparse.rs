//! Android sparse image parser and virtual-to-physical range mapping.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::FileExt;

use crate::{Error, Result};

/// Magic number for Android sparse image headers (`0xED26FF3A`).
pub const SPARSE_MAGIC: u32 = 0xED26_FF3A;

const CHUNK_TYPE_RAW: u16 = 0xCAC1;
const CHUNK_TYPE_FILL: u16 = 0xCAC2;
const CHUNK_TYPE_DONT_CARE: u16 = 0xCAC3;
const CHUNK_TYPE_CRC32: u16 = 0xCAC4;

const MIN_FILE_HDR_SZ: u16 = 28;
const MIN_CHUNK_HDR_SZ: u16 = 12;

/// Backing data kind for a sparse chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkKind {
    /// Raw bytes stored verbatim in the image file at `file_offset`.
    Raw { file_offset: u64 },
    /// 4-byte pattern repeated to fill the virtual range.
    Fill { pattern: [u8; 4] },
    /// Unspecified/zero region (sparse hole).
    DontCare,
}

/// A single mapped chunk covering `[virt_offset, virt_offset + virt_len)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SparseChunk {
    pub virt_offset: u64,
    pub virt_len: u64,
    pub kind: ChunkKind,
}

/// A resolved physical/synthetic span within an image mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappedSpan {
    /// Copy `len` bytes from backing file at `src_offset` to `dst_offset`.
    Raw {
        src_offset: u64,
        dst_offset: u64,
        len: u64,
    },
    /// Fill `len` bytes at `dst_offset` with repeating 4-byte `pattern`.
    Fill {
        pattern: [u8; 4],
        dst_offset: u64,
        len: u64,
    },
    /// Leave a `len`-byte zero hole at `dst_offset`.
    Zero { dst_offset: u64, len: u64 },
}

/// Parsed virtual layout of either an Android sparse image or a raw image.
#[derive(Debug, Clone)]
pub struct ImageMap {
    pub is_sparse: bool,
    pub block_size: u64,
    pub virtual_size: u64,
    chunks: Vec<SparseChunk>,
}

impl ImageMap {
    /// Open and parse the sparse header/chunk index, or treat as raw if magic does not match.
    pub fn parse(file: &mut File) -> Result<Self> {
        let file_len = file.metadata()?.len();
        file.seek(SeekFrom::Start(0))?;

        let mut magic_buf = [0u8; 4];
        if file_len >= 4 {
            file.read_exact(&mut magic_buf)?;
        }
        let magic = u32::from_le_bytes(magic_buf);

        if magic != SPARSE_MAGIC {
            return Ok(Self {
                is_sparse: false,
                block_size: 4096,
                virtual_size: file_len,
                chunks: vec![SparseChunk {
                    virt_offset: 0,
                    virt_len: file_len,
                    kind: ChunkKind::Raw { file_offset: 0 },
                }],
            });
        }

        file.seek(SeekFrom::Start(0))?;
        let mut hdr = [0u8; 28];
        file.read_exact(&mut hdr)?;

        let major = u16::from_le_bytes([hdr[4], hdr[5]]);
        if major != 1 {
            return Err(Error::InvalidFormat(format!(
                "unsupported sparse major version: {major}"
            )));
        }

        let file_hdr_sz = u16::from_le_bytes([hdr[8], hdr[9]]);
        let chunk_hdr_sz = u16::from_le_bytes([hdr[10], hdr[11]]);
        let block_size = u64::from(u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]));
        let total_blocks = u64::from(u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]));
        let total_chunks = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]) as usize;

        if file_hdr_sz < MIN_FILE_HDR_SZ || chunk_hdr_sz < MIN_CHUNK_HDR_SZ {
            return Err(Error::InvalidFormat(
                "sparse header or chunk header size too small".into(),
            ));
        }
        if block_size == 0 {
            return Err(Error::InvalidFormat("sparse block size is zero".into()));
        }

        let mut cursor = u64::from(file_hdr_sz);
        let mut virt_offset = 0u64;
        let max_chunks = file_len
            .saturating_sub(u64::from(file_hdr_sz))
            / u64::from(chunk_hdr_sz);
        let prealloc = (total_chunks as u64).min(max_chunks).min(1_048_576) as usize;
        let mut chunks = Vec::with_capacity(prealloc);
        let mut chdr = [0u8; 12];

        for idx in 0..total_chunks {
            file.seek(SeekFrom::Start(cursor))?;
            file.read_exact(&mut chdr)?;

            let chunk_type = u16::from_le_bytes([chdr[0], chdr[1]]);
            let chunk_sz_blks = u64::from(u32::from_le_bytes([chdr[4], chdr[5], chdr[6], chdr[7]]));
            let total_sz = u64::from(u32::from_le_bytes([chdr[8], chdr[9], chdr[10], chdr[11]]));

            if total_sz < u64::from(chunk_hdr_sz) {
                return Err(Error::InvalidFormat(format!(
                    "chunk {idx} total_sz {total_sz} smaller than chunk header {chunk_hdr_sz}"
                )));
            }

            let data_offset = cursor
                .checked_add(u64::from(chunk_hdr_sz))
                .ok_or_else(|| Error::InvalidFormat("sparse offset overflow".into()))?;
            let data_len = total_sz - u64::from(chunk_hdr_sz);
            let virt_len = chunk_sz_blks
                .checked_mul(block_size)
                .ok_or_else(|| Error::InvalidFormat("sparse virtual length overflow".into()))?;

            let kind = match chunk_type {
                CHUNK_TYPE_RAW => {
                    if data_len != virt_len {
                        return Err(Error::InvalidFormat(format!(
                            "raw chunk {idx} data_len ({data_len}) != virt_len ({virt_len})"
                        )));
                    }
                    ChunkKind::Raw {
                        file_offset: data_offset,
                    }
                }
                CHUNK_TYPE_FILL => {
                    if data_len != 4 {
                        return Err(Error::InvalidFormat(format!(
                            "fill chunk {idx} data_len ({data_len}) != 4"
                        )));
                    }
                    let mut pattern = [0u8; 4];
                    file.read_exact_at(&mut pattern, data_offset)?;
                    if pattern == [0, 0, 0, 0] {
                        ChunkKind::DontCare
                    } else {
                        ChunkKind::Fill { pattern }
                    }
                }
                CHUNK_TYPE_DONT_CARE => {
                    if data_len != 0 {
                        return Err(Error::InvalidFormat(format!(
                            "dont_care chunk {idx} has unexpected data_len ({data_len})"
                        )));
                    }
                    ChunkKind::DontCare
                }
                CHUNK_TYPE_CRC32 => {
                    if data_len != 4 {
                        return Err(Error::InvalidFormat(format!(
                            "crc32 chunk {idx} data_len ({data_len}) != 4"
                        )));
                    }
                    // Verify the 4-byte CRC32 payload is present and advance with checked arithmetic.
                    let mut crc_bytes = [0u8; 4];
                    file.read_exact_at(&mut crc_bytes, data_offset)?;
                    cursor = data_offset
                        .checked_add(data_len)
                        .ok_or_else(|| Error::InvalidFormat("sparse cursor overflow".into()))?;
                    continue;
                }
                other => {
                    return Err(Error::InvalidFormat(format!(
                        "unknown sparse chunk type: {other:#x}"
                    )));
                }
            };

            if virt_len > 0 {
                chunks.push(SparseChunk {
                    virt_offset,
                    virt_len,
                    kind,
                });
                virt_offset = virt_offset
                    .checked_add(virt_len)
                    .ok_or_else(|| Error::InvalidFormat("sparse virtual size overflow".into()))?;
            }

            cursor = data_offset
                .checked_add(data_len)
                .ok_or_else(|| Error::InvalidFormat("sparse cursor overflow".into()))?;
        }

        let declared_size = total_blocks
            .checked_mul(block_size)
            .ok_or_else(|| Error::InvalidFormat("sparse declared size overflow".into()))?;

        if virt_offset != declared_size {
            return Err(Error::InvalidFormat(format!(
                "sparse output size mismatch: chunks={virt_offset}, header={declared_size}"
            )));
        }

        Ok(Self {
            is_sparse: true,
            block_size,
            virtual_size: declared_size,
            chunks,
        })
    }

    /// Read `buf.len()` bytes starting at virtual offset `virt_off`.
    pub fn read_exact_at(&self, file: &File, virt_off: u64, buf: &mut [u8]) -> Result<()> {
        let end = virt_off
            .checked_add(buf.len() as u64)
            .ok_or_else(|| Error::InvalidFormat("virtual read overflow".into()))?;
        if end > self.virtual_size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "virtual read past end of image",
            )
            .into());
        }

        let start_idx = self.first_chunk_for(virt_off);
        let mut remaining = buf;
        let mut cur_virt = virt_off;

        for chunk in &self.chunks[start_idx..] {
            if remaining.is_empty() {
                break;
            }
            if chunk.virt_offset >= end {
                break;
            }
            let chunk_end = chunk.virt_offset + chunk.virt_len;
            if chunk_end <= cur_virt {
                continue;
            }

            let take = (chunk_end - cur_virt).min(remaining.len() as u64) as usize;
            let (dst, rest) = remaining.split_at_mut(take);
            let within = cur_virt - chunk.virt_offset;

            match chunk.kind {
                ChunkKind::Raw { file_offset } => {
                    file.read_exact_at(dst, file_offset + within)?;
                }
                ChunkKind::Fill { pattern } => {
                    let phase = (within % 4) as usize;
                    for (i, byte) in dst.iter_mut().enumerate() {
                        *byte = pattern[(phase + i) % 4];
                    }
                }
                ChunkKind::DontCare => {
                    dst.fill(0);
                }
            }

            cur_virt += take as u64;
            remaining = rest;
        }

        if !remaining.is_empty() {
            remaining.fill(0);
        }

        Ok(())
    }

    /// Append resolved spans for `[virt_off, virt_off + len)` mapped to `dst_base`.
    pub fn resolve_range(
        &self,
        virt_off: u64,
        len: u64,
        dst_base: u64,
        out: &mut Vec<MappedSpan>,
    ) -> Result<()> {
        let end = virt_off
            .checked_add(len)
            .ok_or_else(|| Error::InvalidFormat("virtual range overflow".into()))?;
        if end > self.virtual_size {
            return Err(Error::InvalidFormat(format!(
                "extent range [{virt_off:#x}, {end:#x}) exceeds image size {:#x}",
                self.virtual_size
            )));
        }

        let start_idx = self.first_chunk_for(virt_off);
        let mut cur_virt = virt_off;

        for chunk in &self.chunks[start_idx..] {
            if cur_virt >= end {
                break;
            }
            let chunk_end = chunk.virt_offset + chunk.virt_len;
            if chunk_end <= cur_virt {
                continue;
            }

            let seg_len = chunk_end.min(end) - cur_virt;
            let within = cur_virt - chunk.virt_offset;
            let dst_offset = dst_base + (cur_virt - virt_off);

            let span = match chunk.kind {
                ChunkKind::Raw { file_offset } => MappedSpan::Raw {
                    src_offset: file_offset + within,
                    dst_offset,
                    len: seg_len,
                },
                ChunkKind::Fill { mut pattern } => {
                    let phase = (within % 4) as usize;
                    pattern.rotate_left(phase);
                    MappedSpan::Fill {
                        pattern,
                        dst_offset,
                        len: seg_len,
                    }
                }
                ChunkKind::DontCare => MappedSpan::Zero {
                    dst_offset,
                    len: seg_len,
                },
            };

            out.push(span);
            cur_virt += seg_len;
        }

        Ok(())
    }

    /// Number of indexed chunks.
    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    fn first_chunk_for(&self, virt_off: u64) -> usize {
        self.chunks.partition_point(|c| c.virt_offset + c.virt_len <= virt_off)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_range_rotates_fill_pattern_and_splits_chunks() {
        let map = ImageMap {
            is_sparse: true,
            block_size: 4096,
            virtual_size: 16384,
            chunks: vec![
                SparseChunk {
                    virt_offset: 0,
                    virt_len: 4096,
                    kind: ChunkKind::Fill {
                        pattern: [1, 2, 3, 4],
                    },
                },
                SparseChunk {
                    virt_offset: 4096,
                    virt_len: 4096,
                    kind: ChunkKind::DontCare,
                },
                SparseChunk {
                    virt_offset: 8192,
                    virt_len: 8192,
                    kind: ChunkKind::Raw { file_offset: 128 },
                },
            ],
        };

        let mut spans = Vec::new();
        map.resolve_range(4094, 4102, 512, &mut spans).unwrap();

        assert_eq!(
            spans,
            vec![
                MappedSpan::Fill {
                    pattern: [3, 4, 1, 2],
                    dst_offset: 512,
                    len: 2,
                },
                MappedSpan::Zero {
                    dst_offset: 514,
                    len: 4096,
                },
                MappedSpan::Raw {
                    src_offset: 128,
                    dst_offset: 4610,
                    len: 4,
                },
            ]
        );
        let _ = spans;
    }

    #[test]
    fn parse_fill_chunk_with_extended_chunk_header() {
        let dir = std::env::temp_dir().join(format!("opreker_sparse_fill_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fill.simg");

        let mut buf = Vec::new();
        // File header (28 bytes), chunk_hdr_sz = 16 (> 12).
        buf.extend_from_slice(&SPARSE_MAGIC.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes()); // major
        buf.extend_from_slice(&0u16.to_le_bytes()); // minor
        buf.extend_from_slice(&28u16.to_le_bytes()); // file_hdr_sz
        buf.extend_from_slice(&16u16.to_le_bytes()); // chunk_hdr_sz
        buf.extend_from_slice(&4096u32.to_le_bytes()); // block_size
        buf.extend_from_slice(&2u32.to_le_bytes()); // total_blocks
        buf.extend_from_slice(&1u32.to_le_bytes()); // total_chunks
        buf.extend_from_slice(&0u32.to_le_bytes()); // checksum

        // Chunk header (16 bytes: 12 standard + 4 padding) + 4-byte fill pattern.
        buf.extend_from_slice(&CHUNK_TYPE_FILL.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes()); // reserved
        buf.extend_from_slice(&2u32.to_le_bytes()); // chunk_sz_blks
        buf.extend_from_slice(&(16u32 + 4).to_le_bytes()); // total_sz
        buf.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]); // extra header bytes (must be skipped!)
        buf.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]); // actual fill pattern

        std::fs::write(&path, &buf).unwrap();
        let mut f = File::open(&path).unwrap();
        let map = ImageMap::parse(&mut f).unwrap();
        assert!(map.is_sparse);
        assert_eq!(map.virtual_size, 8192);
        let mut out = [0u8; 4];
        map.read_exact_at(&f, 0, &mut out).unwrap();
        assert_eq!(out, [0x11, 0x22, 0x33, 0x44]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_huge_total_chunks_does_not_oom() {
        let dir = std::env::temp_dir().join(format!("opreker_sparse_oom_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bad.simg");

        let mut buf = Vec::new();
        buf.extend_from_slice(&SPARSE_MAGIC.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&28u16.to_le_bytes());
        buf.extend_from_slice(&12u16.to_le_bytes());
        buf.extend_from_slice(&4096u32.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&u32::MAX.to_le_bytes()); // crafted huge total_chunks
        buf.extend_from_slice(&0u32.to_le_bytes());

        std::fs::write(&path, &buf).unwrap();
        let mut f = File::open(&path).unwrap();
        assert!(ImageMap::parse(&mut f).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
