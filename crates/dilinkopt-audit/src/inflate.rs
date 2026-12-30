//! Clean-room, bounds-checked, zero-`unsafe` RFC 1951 raw DEFLATE decompressor
//! with hard anti-zip-bomb output caps.

use crate::AuditError;

const MAX_BITS: usize = 15;
const MAX_LCODES: usize = 286;
const MAX_DCODES: usize = 30;
const MAX_CODES: usize = MAX_LCODES + MAX_DCODES;
const CODE_LEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
    131, 163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
    13, 13,
];

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    fn ensure_bits(&mut self, needed: u32) -> Result<(), AuditError> {
        while self.bit_cnt < needed {
            let Some(&byte) = self.data.get(self.pos) else {
                return Err(AuditError::Malformed(
                    "unexpected EOF in deflate bitstream".to_owned(),
                ));
            };
            self.pos = self.pos.saturating_add(1);
            self.bit_buf |= u64::from(byte) << self.bit_cnt;
            self.bit_cnt = self.bit_cnt.saturating_add(8);
        }
        Ok(())
    }

    fn read_bits(&mut self, count: u32) -> Result<u32, AuditError> {
        if count == 0 {
            return Ok(0);
        }
        if count > 24 {
            return Err(AuditError::Malformed(
                "invalid deflate bit read width".to_owned(),
            ));
        }
        self.ensure_bits(count)?;
        let mask = (1u64 << count).saturating_sub(1);
        let val = (self.bit_buf & mask) as u32;
        self.bit_buf >>= count;
        self.bit_cnt = self.bit_cnt.saturating_sub(count);
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop_bits = self.bit_cnt & 7;
        self.bit_buf >>= drop_bits;
        self.bit_cnt = self.bit_cnt.saturating_sub(drop_bits);
    }

    fn read_aligned_u16(&mut self) -> Result<u16, AuditError> {
        let lo = self.read_bits(8)?;
        let hi = self.read_bits(8)?;
        Ok((lo as u16) | ((hi as u16) << 8))
    }

    fn read_aligned_bytes(&mut self, len: usize, out: &mut Vec<u8>) -> Result<(), AuditError> {
        let mut remaining = len;
        while remaining > 0 && self.bit_cnt >= 8 {
            let b = self.read_bits(8)? as u8;
            out.push(b);
            remaining = remaining.saturating_sub(1);
        }
        if remaining > 0 {
            let end = self
                .pos
                .checked_add(remaining)
                .ok_or_else(|| AuditError::Malformed("stored block overflow".to_owned()))?;
            let slice = self
                .data
                .get(self.pos..end)
                .ok_or_else(|| AuditError::Malformed("truncated stored block".to_owned()))?;
            out.extend_from_slice(slice);
            self.pos = end;
        }
        Ok(())
    }
}

struct HuffmanTree {
    counts: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffmanTree {
    fn build(lengths: &[u8]) -> Result<Self, AuditError> {
        let mut counts = [0u16; MAX_BITS + 1];
        for &len in lengths {
            let idx = usize::from(len);
            if idx > MAX_BITS {
                return Err(AuditError::Malformed(
                    "huffman code length exceeds 15 bits".to_owned(),
                ));
            }
            if let Some(slot) = counts.get_mut(idx) {
                *slot = slot.saturating_add(1);
            }
        }

        // Check for oversubscribed tree (non-zero lengths).
        let mut left: i32 = 1;
        for bits in 1..=MAX_BITS {
            left = left.saturating_mul(2);
            let cnt = counts.get(bits).copied().unwrap_or(0);
            left = left.saturating_sub(i32::from(cnt));
            if left < 0 {
                return Err(AuditError::Malformed(
                    "oversubscribed deflate huffman tree".to_owned(),
                ));
            }
        }

        let mut offsets = [0u16; MAX_BITS + 1];
        for bits in 1..MAX_BITS {
            let prev_off = offsets.get(bits).copied().unwrap_or(0);
            let prev_cnt = counts.get(bits).copied().unwrap_or(0);
            if let Some(next_slot) = offsets.get_mut(bits.saturating_add(1)) {
                *next_slot = prev_off.saturating_add(prev_cnt);
            }
        }

        let mut symbols = vec![0u16; lengths.len()];
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                let len_idx = usize::from(len);
                let Some(off_slot) = offsets.get_mut(len_idx) else {
                    return Err(AuditError::Malformed("invalid code length".to_owned()));
                };
                let dst_idx = usize::from(*off_slot);
                *off_slot = off_slot.saturating_add(1);
                if let Some(sym_slot) = symbols.get_mut(dst_idx) {
                    *sym_slot = sym as u16;
                }
            }
        }

        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, AuditError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;

        for bits in 1..=MAX_BITS {
            let bit = reader.read_bits(1)? as i32;
            code |= bit;
            let count = i32::from(self.counts.get(bits).copied().unwrap_or(0));
            if code.saturating_sub(count) < first {
                let sym_idx = index.saturating_add(code.saturating_sub(first));
                let sym_usize = usize::try_from(sym_idx).map_err(|_| {
                    AuditError::Malformed("negative huffman symbol index".to_owned())
                })?;
                return self.symbols.get(sym_usize).copied().ok_or_else(|| {
                    AuditError::Malformed("huffman symbol index out of range".to_owned())
                });
            }
            index = index.saturating_add(count);
            first = first.saturating_add(count).saturating_mul(2);
            code = code.saturating_mul(2);
        }
        Err(AuditError::Malformed(
            "invalid huffman code in deflate stream".to_owned(),
        ))
    }
}

fn fixed_trees() -> Result<(HuffmanTree, HuffmanTree), AuditError> {
    let mut lit_lens = [0u8; 288];
    for (i, slot) in lit_lens.iter_mut().enumerate() {
        *slot = if i <= 143 {
            8
        } else if i <= 255 {
            9
        } else if i <= 279 {
            7
        } else {
            8
        };
    }
    let dist_lens = [5u8; 32];
    Ok((
        HuffmanTree::build(&lit_lens)?,
        HuffmanTree::build(&dist_lens)?,
    ))
}

fn dynamic_trees(reader: &mut BitReader<'_>) -> Result<(HuffmanTree, HuffmanTree), AuditError> {
    let hlit = usize::try_from(reader.read_bits(5)?).unwrap_or(0).saturating_add(257);
    let hdist = usize::try_from(reader.read_bits(5)?).unwrap_or(0).saturating_add(1);
    let hclen = usize::try_from(reader.read_bits(4)?).unwrap_or(0).saturating_add(4);

    if hlit > MAX_LCODES || hdist > MAX_DCODES {
        return Err(AuditError::Malformed(
            "dynamic huffman table size out of RFC 1951 bounds".to_owned(),
        ));
    }

    let mut code_len_lens = [0u8; 19];
    for i in 0..hclen {
        let Some(&order_idx) = CODE_LEN_ORDER.get(i) else {
            return Err(AuditError::Malformed("hclen out of bounds".to_owned()));
        };
        let val = reader.read_bits(3)? as u8;
        if let Some(slot) = code_len_lens.get_mut(order_idx) {
            *slot = val;
        }
    }
    let code_len_tree = HuffmanTree::build(&code_len_lens)?;

    let total = hlit.saturating_add(hdist);
    if total > MAX_CODES {
        return Err(AuditError::Malformed(
            "total huffman code count exceeds maximum".to_owned(),
        ));
    }

    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = code_len_tree.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let Some(&prev) = lengths.last() else {
                    return Err(AuditError::Malformed(
                        "repeat code 16 with no previous length".to_owned(),
                    ));
                };
                let repeat = usize::try_from(reader.read_bits(2)?)
                    .unwrap_or(0)
                    .saturating_add(3);
                if lengths.len().saturating_add(repeat) > total {
                    return Err(AuditError::Malformed(
                        "huffman length repeat exceeds table size".to_owned(),
                    ));
                }
                for _ in 0..repeat {
                    lengths.push(prev);
                }
            }
            17 => {
                let repeat = usize::try_from(reader.read_bits(3)?)
                    .unwrap_or(0)
                    .saturating_add(3);
                if lengths.len().saturating_add(repeat) > total {
                    return Err(AuditError::Malformed(
                        "huffman zero repeat exceeds table size".to_owned(),
                    ));
                }
                lengths.extend(std::iter::repeat_n(0, repeat));
            }
            18 => {
                let repeat = usize::try_from(reader.read_bits(7)?)
                    .unwrap_or(0)
                    .saturating_add(11);
                if lengths.len().saturating_add(repeat) > total {
                    return Err(AuditError::Malformed(
                        "huffman long zero repeat exceeds table size".to_owned(),
                    ));
                }
                lengths.extend(std::iter::repeat_n(0, repeat));
            }
            _ => {
                return Err(AuditError::Malformed(
                    "invalid code length symbol in deflate stream".to_owned(),
                ));
            }
        }
    }

    let (lit_slice, dist_slice) = lengths
        .split_at_checked(hlit)
        .ok_or_else(|| AuditError::Malformed("huffman length split failed".to_owned()))?;
    if lit_slice.get(256).copied().unwrap_or(0) == 0 {
        return Err(AuditError::Malformed(
            "dynamic deflate block missing end-of-block symbol 256".to_owned(),
        ));
    }

    Ok((
        HuffmanTree::build(lit_slice)?,
        HuffmanTree::build(dist_slice)?,
    ))
}

/// Decompresses a raw RFC 1951 DEFLATE stream, strictly rejecting output larger than
/// `max_output_bytes` (zip-bomb defense).
pub fn inflate_raw_bounded(input: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, AuditError> {
    inflate_internal(input, max_output_bytes, false)
}

/// Decompresses at most `prefix_bytes` from a raw RFC 1951 DEFLATE stream, stopping early
/// once `prefix_bytes` have been produced (ideal for inspecting ELF headers of compressed `.so`).
pub fn inflate_prefix_bounded(input: &[u8], prefix_bytes: usize) -> Result<Vec<u8>, AuditError> {
    inflate_internal(input, prefix_bytes, true)
}

fn inflate_internal(
    input: &[u8],
    limit_bytes: usize,
    stop_early_at_limit: bool,
) -> Result<Vec<u8>, AuditError> {
    let mut reader = BitReader::new(input);
    let initial_cap = input.len().min(limit_bytes).min(65_536);
    let mut out = Vec::with_capacity(initial_cap);

    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;

        match btype {
            0 => {
                reader.align_byte();
                let len = reader.read_aligned_u16()?;
                let nlen = reader.read_aligned_u16()?;
                if len != !nlen {
                    return Err(AuditError::Malformed(
                        "stored deflate block LEN/NLEN mismatch".to_owned(),
                    ));
                }
                let len_usize = usize::from(len);
                let available = limit_bytes.saturating_sub(out.len());
                if len_usize > available {
                    if stop_early_at_limit {
                        reader.read_aligned_bytes(available, &mut out)?;
                        return Ok(out);
                    }
                    return Err(AuditError::Malformed(format!(
                        "zip-bomb guard: stored block exceeds {limit_bytes} byte cap"
                    )));
                }
                reader.read_aligned_bytes(len_usize, &mut out)?;
            }
            1 | 2 => {
                let (lit_tree, dist_tree) = if btype == 1 {
                    fixed_trees()?
                } else {
                    dynamic_trees(&mut reader)?
                };

                loop {
                    let sym = lit_tree.decode(&mut reader)?;
                    if sym < 256 {
                        if out.len() >= limit_bytes {
                            if stop_early_at_limit {
                                return Ok(out);
                            }
                            return Err(AuditError::Malformed(format!(
                                "zip-bomb guard: inflated output exceeds {limit_bytes} bytes"
                            )));
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let len_idx = usize::from(sym.saturating_sub(257));
                        let Some(&base_len) = LEN_BASE.get(len_idx) else {
                            return Err(AuditError::Malformed(
                                "invalid deflate length symbol".to_owned(),
                            ));
                        };
                        let extra_len_bits = LEN_EXTRA.get(len_idx).copied().unwrap_or(0);
                        let extra_len = reader.read_bits(u32::from(extra_len_bits))? as usize;
                        let match_len = usize::from(base_len).saturating_add(extra_len);

                        let dist_sym = usize::from(dist_tree.decode(&mut reader)?);
                        let Some(&base_dist) = DIST_BASE.get(dist_sym) else {
                            return Err(AuditError::Malformed(
                                "invalid deflate distance symbol".to_owned(),
                            ));
                        };
                        let extra_dist_bits = DIST_EXTRA.get(dist_sym).copied().unwrap_or(0);
                        let extra_dist = reader.read_bits(u32::from(extra_dist_bits))? as usize;
                        let distance = usize::from(base_dist).saturating_add(extra_dist);

                        if distance == 0 || distance > out.len() {
                            return Err(AuditError::Malformed(
                                "deflate back-reference distance exceeds output window".to_owned(),
                            ));
                        }

                        let remaining = limit_bytes.saturating_sub(out.len());
                        let copy_len = if match_len > remaining {
                            if stop_early_at_limit {
                                remaining
                            } else {
                                return Err(AuditError::Malformed(format!(
                                    "zip-bomb guard: inflated output exceeds {limit_bytes} bytes"
                                )));
                            }
                        } else {
                            match_len
                        };

                        for _ in 0..copy_len {
                            let src_idx = out.len().saturating_sub(distance);
                            let Some(&byte) = out.get(src_idx) else {
                                return Err(AuditError::Malformed(
                                    "deflate window lookup failed".to_owned(),
                                ));
                            };
                            out.push(byte);
                        }

                        if stop_early_at_limit && out.len() >= limit_bytes {
                            return Ok(out);
                        }
                    }
                }
            }
            _ => {
                return Err(AuditError::Malformed(
                    "reserved deflate block type 3".to_owned(),
                ));
            }
        }

        if bfinal == 1 {
            break;
        }
    }

    Ok(out)
}
