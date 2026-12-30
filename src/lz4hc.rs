//! Pure-Rust LZ4HC block encoder (hash-chain + lazy matching).
//!
//! Produces standard LZ4 raw block streams fully compatible with
//! `lz4_flex::block::decompress_into` and Linux kernel `lz4_decompress_safe`.

const MIN_MATCH: usize = 4;
const MAX_DISTANCE: usize = 65_535;
const MFLIMIT: usize = 12;
const LAST_LITERALS: usize = 5;
const HASH_BITS: u32 = 15;
const HASH_SIZE: usize = 1 << HASH_BITS;
const CHAIN_SIZE: usize = 1 << 16;
const CHAIN_MASK: usize = CHAIN_SIZE - 1;
const NIL: u32 = u32::MAX;
/// Stop searching the hash chain once a match is already this long.
const NICE_MATCH_LEN: usize = 48;
/// Skip lazy lookahead when a match is already at least this long.
const LAZY_SKIP_LEN: usize = 24;
/// On incompressible runs, step forward faster after this many misses without a match.
const SKIP_STRENGTH: u32 = 4;

/// Reusable hash-chain state for encoding multiple blocks without reallocating tables.
pub struct Lz4HcState {
    head: Vec<u32>,
    chain: Vec<u32>,
    max_attempts: usize,
}

impl Default for Lz4HcState {
    fn default() -> Self {
        Self::new(96)
    }
}

impl Lz4HcState {
    /// Create a new encoder state with `max_attempts` hash-chain probes per position.
    pub fn new(max_attempts: usize) -> Self {
        Self {
            head: vec![NIL; HASH_SIZE],
            chain: vec![NIL; CHAIN_SIZE],
            max_attempts: max_attempts.max(4),
        }
    }

    /// Reset the hash table once at the start of a new file.
    #[inline]
    pub fn reset(&mut self) {
        self.head.fill(NIL);
    }

    /// Single-pass LZ4HC pcluster encoder starting at `start_pos` inside `src`.
    /// Keeps the hash table warm across pclusters while clamping match candidates to
    /// `>= start_pos` so each output pcluster decompresses independently in the kernel.
    ///
    /// Returns `(is_compressed, consumed_input_bytes, written_output_bytes)`.
    pub fn compress_pcluster(
        &mut self,
        src: &[u8],
        start_pos: usize,
        indexed_up_to: &mut usize,
        dst: &mut [u8],
    ) -> (bool, usize, usize) {
        let max_out = dst.len();
        let remain = src.len() - start_pos;
        if remain <= MFLIMIT {
            return (false, remain, remain);
        }

        // Only consider matches strictly within the current independent pcluster (`>= start_pos`).
        let hard_end = src.len().min(start_pos + 64 * 1024);
        let match_limit = hard_end - LAST_LITERALS;
        let mf_limit = hard_end - MFLIMIT;

        let mut ip = start_pos;
        let mut anchor = start_pos;
        let mut op = 0usize;
        let mut miss_count: u32 = 0;

        while ip <= mf_limit {
            if miss_count >= (1 << SKIP_STRENGTH) {
                // Incompressible run: insert only the sampled position instead of every byte.
                self.insert_pos(src, ip);
                if *indexed_up_to <= ip {
                    *indexed_up_to = ip + 1;
                }
            } else {
                self.insert_up_to(src, indexed_up_to, ip);
            }
            let (mut ml, mut offset) =
                self.find_best_match_bounded(src, ip, start_pos, match_limit);

            if ml < MIN_MATCH {
                // Accelerate past incompressible runs instead of probing every byte.
                let step = 1 + (miss_count >> SKIP_STRENGTH) as usize;
                miss_count = miss_count.saturating_add(1);
                ip += step;
                // Early exit if pure literals already exceed one output pcluster.
                let lit_len = ip.min(mf_limit + 1) - anchor;
                if op + last_literals_encoded_len(lit_len) > max_out {
                    break;
                }
                continue;
            }
            miss_count = 0;

            // Lazy matching (1-step) with warm hash chain; skip when match is already good.
            if ml < LAZY_SKIP_LEN && ip < mf_limit {
                self.insert_up_to(src, indexed_up_to, ip + 1);
                let (ml2, off2) =
                    self.find_best_match_bounded(src, ip + 1, start_pos, match_limit);
                if ml2 > ml {
                    ip += 1;
                    ml = ml2;
                    offset = off2;
                }
            }

            let lit_len = ip - anchor;
            let seq_len = sequence_encoded_len(lit_len, ml);
            // Enforce both LZ4 block invariants for liblz4 `LZ4_decompress_safe`:
            // 1. At least `LAST_LITERALS` (5) trailing literal bytes.
            // 2. Last match must start at least `MFLIMIT` (12) bytes before end of output,
            //    i.e. `ml + tail_in >= MFLIMIT`.
            let min_tail = MFLIMIT.saturating_sub(ml).max(LAST_LITERALS);
            let need_trailer = last_literals_encoded_len(min_tail);
            if op + seq_len + need_trailer > max_out || ip + ml + min_tail > hard_end {
                break;
            }
            let Some(new_op) = emit_sequence(&src[anchor..ip], offset, ml, dst, op) else {
                break;
            };
            op = new_op;
            ip += ml;
            anchor = ip;
        }

        // Fill remaining output budget with trailing literals from `anchor`.
        let avail_out = max_out.saturating_sub(op);
        let max_tail_in = hard_end - anchor;
        let tail_in = max_literals_fitting(avail_out).min(max_tail_in);
        let consumed = (anchor - start_pos) + tail_in;

        // If we couldn't beat a plain block (including chunk/file tails where `remain < max_out`,
        // which would otherwise emit two extents inside the same 4 KiB lcluster), fall back to PLAIN.
        if consumed <= max_out.min(remain) {
            let plain_len = remain.min(max_out);
            return (false, plain_len, plain_len);
        }

        let Some(final_op) = emit_last_literals(&src[anchor..anchor + tail_in], dst, op) else {
            let plain_len = remain.min(max_out);
            return (false, plain_len, plain_len);
        };

        // Ensure strict LZ4 last-literals invariant: if EOF not reached, tail >= 5 bytes.
        if start_pos + consumed < src.len() && tail_in < LAST_LITERALS {
            let plain_len = remain.min(max_out);
            return (false, plain_len, plain_len);
        }

        // When consuming EOF in fewer bytes than plain, still store compressed!
        if start_pos + consumed == src.len() && final_op >= remain {
            return (false, remain, remain);
        }

        (true, consumed, final_op)
    }

    /// Compress `src` into `dst`, returning `Some(written_bytes)` if it fits in `dst`,
    /// or `None` if the output would exceed `dst.len()`.
    #[cfg(test)]
    pub fn compress_into(&mut self, src: &[u8], dst: &mut [u8]) -> Option<usize> {
        let len = src.len();
        if len == 0 {
            if dst.is_empty() {
                return None;
            }
            dst[0] = 0;
            return Some(1);
        }
        if len <= MFLIMIT {
            return emit_last_literals(src, dst, 0);
        }

        self.head.fill(NIL);

        let match_limit = len - LAST_LITERALS;
        let mf_limit = len - MFLIMIT;
        let mut ip = 0usize;
        let mut anchor = 0usize;
        let mut op = 0usize;
        let mut indexed_up_to = 0usize;

        while ip <= mf_limit {
            self.insert_up_to(src, &mut indexed_up_to, ip);
            let (mut ml, mut offset) = self.find_best_match(src, ip, match_limit);

            if ml < MIN_MATCH {
                ip += 1;
                continue;
            }

            // Lazy matching: check if pos + 1 (or pos + 2) yields a strictly better match.
            while ip < mf_limit {
                self.insert_up_to(src, &mut indexed_up_to, ip + 1);
                let (ml2, off2) = self.find_best_match(src, ip + 1, match_limit);
                if ml2 > ml {
                    ip += 1;
                    ml = ml2;
                    offset = off2;
                } else if ip + 2 <= mf_limit && ml2 >= MIN_MATCH {
                    // Two-step lookahead for extra compression ratio on structured data.
                    self.insert_up_to(src, &mut indexed_up_to, ip + 2);
                    let (ml3, off3) = self.find_best_match(src, ip + 2, match_limit);
                    if ml3 > ml + 1 {
                        ip += 2;
                        ml = ml3;
                        offset = off3;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }

            op = emit_sequence(&src[anchor..ip], offset, ml, dst, op)?;
            ip += ml;
            anchor = ip;
        }

        emit_last_literals(&src[anchor..], dst, op)
    }

    #[inline]
    fn insert_pos(&mut self, src: &[u8], pos: usize) {
        if pos < NIL as usize && pos + MIN_MATCH <= src.len() {
            let h = hash4(src, pos);
            let prev = self.head[h];
            self.chain[pos & CHAIN_MASK] = prev;
            self.head[h] = pos as u32;
        }
    }

    #[inline]
    fn insert_up_to(&mut self, src: &[u8], indexed_up_to: &mut usize, target: usize) {
        let limit = src.len().saturating_sub(MIN_MATCH).min((NIL as usize) - 1);
        let end = target.min(limit);
        while *indexed_up_to <= end {
            let pos = *indexed_up_to;
            let h = hash4(src, pos);
            let prev = self.head[h];
            self.chain[pos & CHAIN_MASK] = prev;
            self.head[h] = pos as u32;
            *indexed_up_to += 1;
        }
    }

    #[cfg(test)]
    #[inline]
    fn find_best_match(&self, src: &[u8], pos: usize, match_limit: usize) -> (usize, usize) {
        self.find_best_match_bounded(src, pos, 0, match_limit)
    }

    #[inline]
    fn find_best_match_bounded(
        &self,
        src: &[u8],
        pos: usize,
        window_floor: usize,
        match_limit: usize,
    ) -> (usize, usize) {
        let h = hash4(src, pos);
        let mut cand = self.head[h];
        let min_pos = pos.saturating_sub(MAX_DISTANCE).max(window_floor);
        let max_len = match_limit.saturating_sub(pos);
        if max_len < MIN_MATCH {
            return (0, 0);
        }

        let target_head = read_u32_le(src, pos);
        let mut best_len = MIN_MATCH - 1;
        let mut best_off = 0usize;
        let mut reject_byte = src[pos + best_len];
        let mut attempts = 0usize;
        let nice_len = NICE_MATCH_LEN.min(max_len);
        let target_slice = &src[pos..pos + max_len];

        while cand != NIL && attempts < self.max_attempts {
            let c = cand as usize;
            if c < min_pos {
                break;
            }
            if c < pos {
                // Fast reject on the byte at `best_len` before checking full header/match.
                if src[c + best_len] == reject_byte && read_u32_le(src, c) == target_head {
                    let mlen = common_prefix_len(&src[c..c + max_len], target_slice, MIN_MATCH);
                    if mlen > best_len {
                        best_len = mlen;
                        best_off = pos - c;
                        if best_len >= nice_len {
                            break;
                        }
                        reject_byte = src[pos + best_len];
                    }
                }
            }
            cand = self.chain[c & CHAIN_MASK];
            attempts += 1;
        }

        if best_len >= MIN_MATCH {
            (best_len, best_off)
        } else {
            (0, 0)
        }
    }
}

#[inline]
fn varlen_bytes(rem: usize) -> usize {
    rem / 255 + 1
}

#[inline]
fn sequence_encoded_len(lit_len: usize, match_len: usize) -> usize {
    let mut n = 1 + lit_len + 2;
    if lit_len >= 15 {
        n += varlen_bytes(lit_len - 15);
    }
    let ml_code = match_len - MIN_MATCH;
    if ml_code >= 15 {
        n += varlen_bytes(ml_code - 15);
    }
    n
}

#[inline]
fn last_literals_encoded_len(lit_len: usize) -> usize {
    let mut n = 1 + lit_len;
    if lit_len >= 15 {
        n += varlen_bytes(lit_len - 15);
    }
    n
}

#[inline]
fn max_literals_fitting(avail_out: usize) -> usize {
    if avail_out <= 1 {
        return 0;
    }
    let body = avail_out - 1;
    if body < 15 {
        return body;
    }
    // Each extra 255 literal bytes adds 1 length-extension byte (256 out per 255 in).
    let extra = body - 15;
    let mut lits = 14 + extra.saturating_sub(extra / 256 + 1);
    while last_literals_encoded_len(lits + 1) <= avail_out {
        lits += 1;
    }
    while lits > 0 && last_literals_encoded_len(lits) > avail_out {
        lits -= 1;
    }
    lits
}

/// Convenience one-shot LZ4HC block compression.
#[cfg(test)]
pub fn compress_into(src: &[u8], dst: &mut [u8], max_attempts: usize) -> Option<usize> {
    let mut state = Lz4HcState::new(max_attempts);
    state.compress_into(src, dst)
}

#[inline]
fn common_prefix_len(a: &[u8], b: &[u8], start: usize) -> usize {
    let max_len = a.len().min(b.len());
    let mut i = start;
    while i + 8 <= max_len {
        let wa = u64::from_le_bytes(a[i..i + 8].try_into().unwrap());
        let wb = u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        let diff = wa ^ wb;
        if diff != 0 {
            return i + (diff.trailing_zeros() as usize >> 3);
        }
        i += 8;
    }
    while i < max_len && a[i] == b[i] {
        i += 1;
    }
    i
}

#[inline]
fn read_u32_le(src: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes(src[pos..pos + 4].try_into().unwrap())
}

#[inline]
fn hash4(src: &[u8], pos: usize) -> usize {
    let v = read_u32_le(src, pos);
    ((v.wrapping_mul(2_654_435_761)) >> (32 - HASH_BITS)) as usize
}

#[inline]
fn emit_sequence(
    literals: &[u8],
    offset: usize,
    match_len: usize,
    dst: &mut [u8],
    mut op: usize,
) -> Option<usize> {
    let lit_len = literals.len();
    let ml_code = match_len - MIN_MATCH;
    let tok_lit = lit_len.min(15) as u8;
    let tok_ml = ml_code.min(15) as u8;
    if op >= dst.len() {
        return None;
    }
    dst[op] = (tok_lit << 4) | tok_ml;
    op += 1;

    if lit_len >= 15 {
        op = write_varlen(lit_len - 15, dst, op)?;
    }
    if op + lit_len > dst.len() {
        return None;
    }
    dst[op..op + lit_len].copy_from_slice(literals);
    op += lit_len;

    // 16-bit little-endian match distance.
    if op + 2 > dst.len() {
        return None;
    }
    let off_u16 = offset as u16;
    dst[op..op + 2].copy_from_slice(&off_u16.to_le_bytes());
    op += 2;

    if ml_code >= 15 {
        op = write_varlen(ml_code - 15, dst, op)?;
    }
    Some(op)
}

#[inline]
fn emit_last_literals(literals: &[u8], dst: &mut [u8], mut op: usize) -> Option<usize> {
    let lit_len = literals.len();
    if op >= dst.len() {
        return None;
    }
    dst[op] = (lit_len.min(15) as u8) << 4;
    op += 1;
    if lit_len >= 15 {
        op = write_varlen(lit_len - 15, dst, op)?;
    }
    if op + lit_len > dst.len() {
        return None;
    }
    dst[op..op + lit_len].copy_from_slice(literals);
    op += lit_len;
    Some(op)
}

#[inline]
fn write_varlen(mut rem: usize, dst: &mut [u8], mut op: usize) -> Option<usize> {
    while rem >= 255 {
        if op >= dst.len() {
            return None;
        }
        dst[op] = 255;
        op += 1;
        rem -= 255;
    }
    if op >= dst.len() {
        return None;
    }
    dst[op] = rem as u8;
    Some(op + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_empty_tiny_and_repetitive() {
        let mut comp = vec![0u8; 128 * 1024];
        let mut decomp = vec![0u8; 128 * 1024];
        let mut state = Lz4HcState::new(96);

        let repetitive = "ro.product.device=Infinix-X670\nro.optical_fingerprint_support=0\n"
            .repeat(500)
            .into_bytes();
        for case in [b"".as_slice(), b"abc".as_slice(), b"hello world 12345".as_slice(), &repetitive] {
            let clen = state.compress_into(case, &mut comp).unwrap();
            let dlen = lz4_flex::block::decompress_into(&comp[..clen], &mut decomp).unwrap();
            assert_eq!(&decomp[..dlen], case);
        }
    }

    #[test]
    fn beats_fast_lz4_on_real_build_prop() {
        let prop = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("workspace/x670/extracted/product_a/etc/build.prop");
        if !prop.is_file() {
            return;
        }
        let data = std::fs::read(prop).unwrap();
        let mut hc_out = vec![0u8; data.len() + 4096];
        let mut fast_out = vec![0u8; lz4_flex::block::get_maximum_output_size(data.len())];
        let mut decomp = vec![0u8; data.len()];

        let hc_len = compress_into(&data, &mut hc_out, 128).unwrap();
        let fast_len = lz4_flex::block::compress_into(&data, &mut fast_out).unwrap();
        let dlen = lz4_flex::block::decompress_into(&hc_out[..hc_len], &mut decomp).unwrap();

        assert_eq!(&decomp[..dlen], data.as_slice());
        assert!(hc_len <= fast_len, "hc={hc_len} should be <= fast={fast_len}");
    }

    #[test]
    fn compress_pcluster_round_trips_build_prop_and_large_file() {
        let mut comp = vec![0u8; 4096];
        let mut decomp = vec![0u8; 65536];
        let data = "ro.product.device=Infinix-X670\nro.optical_fingerprint_support=0\n"
            .repeat(1000)
            .into_bytes();
        let mut state = Lz4HcState::new(96);
        let mut indexed = 0usize;
        let mut pos = 0usize;
        while pos < data.len() {
            let (is_comp, consumed, clen) = state.compress_pcluster(&data, pos, &mut indexed, &mut comp);
            if is_comp {
                let first_nz = comp[..clen].iter().position(|&b| b != 0).unwrap_or(clen);
                let dlen = lz4_flex::block::decompress_into(&comp[first_nz..clen], &mut decomp).unwrap();
                assert_eq!(&decomp[..dlen], &data[pos..pos + consumed]);
            }
            pos += consumed;
        }
    }

    #[test]
    fn compress_pcluster_enforces_mflimit_for_liblz4() {
        // Craft a stream that hits near the 4096-byte output limit with a short 4-byte match
        // right before the trailer so liblz4's MFLIMIT (12) invariant is exercised.
        let mut data = Vec::with_capacity(12_000);
        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        for i in 0..12_000 {
            if i >= 12 && i % 7 == 0 {
                let back = data[i - 12];
                data.push(back);
            } else {
                rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                data.push((rng >> 33) as u8);
            }
        }
        let mut comp = vec![0u8; 4096];
        let mut decomp = vec![0u8; 65536];
        let mut state = Lz4HcState::new(96);
        let mut indexed = 0usize;
        let mut pos = 0usize;
        while pos < data.len() {
            let (is_comp, consumed, clen) = state.compress_pcluster(&data, pos, &mut indexed, &mut comp);
            if is_comp {
                let dlen = lz4_flex::block::decompress_into(&comp[..clen], &mut decomp).unwrap();
                assert_eq!(&decomp[..dlen], &data[pos..pos + consumed]);
                // Parse sequences to verify last match starts >= MFLIMIT bytes from end of output.
                let mut ip = 0usize;
                let mut out_len = 0usize;
                let mut last_match_start = None;
                while ip < clen {
                    let tok = comp[ip];
                    ip += 1;
                    let mut ll = (tok >> 4) as usize;
                    if ll == 15 {
                        loop {
                            let x = comp[ip] as usize;
                            ip += 1;
                            ll += x;
                            if x != 255 {
                                break;
                            }
                        }
                    }
                    ip += ll;
                    out_len += ll;
                    if ip == clen {
                        assert!(ll >= LAST_LITERALS || pos + consumed == data.len());
                        break;
                    }
                    last_match_start = Some(out_len);
                    ip += 2;
                    let mut ml = (tok & 15) as usize + MIN_MATCH;
                    if (tok & 15) == 15 {
                        loop {
                            let x = comp[ip] as usize;
                            ip += 1;
                            ml += x;
                            if x != 255 {
                                break;
                            }
                        }
                    }
                    out_len += ml;
                }
                if let Some(ms) = last_match_start {
                    assert!(
                        out_len - ms >= MFLIMIT,
                        "last match at {ms} too close to end {out_len} (< {MFLIMIT})"
                    );
                }
            }
            pos += consumed;
        }
    }

    #[test]
    fn handles_incompressible_and_long_distance() {
        let mut state = Lz4HcState::new(64);
        let mut rng = 0x1234_5678_9abc_def0u64;
        let mut noise = vec![0u8; 8192];
        for b in &mut noise {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (rng >> 33) as u8;
        }
        let mut comp = vec![0u8; 16384];
        let mut decomp = vec![0u8; 16384];
        let clen = state.compress_into(&noise, &mut comp).unwrap();
        let dlen = lz4_flex::block::decompress_into(&comp[..clen], &mut decomp).unwrap();
        assert_eq!(&decomp[..dlen], noise.as_slice());
    }

    #[test]
    fn incompressible_tail_under_4096_falls_back_to_plain_single_extent() {
        let mut data = vec![0u8; 4093];
        let mut x: u32 = 0x1234_5678;
        for b in &mut data {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = (x & 0xFF) as u8;
        }
        let mut comp = vec![0u8; 4096];
        let mut state = Lz4HcState::new(16);
        let mut indexed = 0usize;
        let (is_comp, consumed, clen) = state.compress_pcluster(&data, 0, &mut indexed, &mut comp);
        assert!(!is_comp, "expected PLAIN fallback for 4093-byte incompressible tail");
        assert_eq!(consumed, 4093);
        assert_eq!(clen, 4093);
    }
}
