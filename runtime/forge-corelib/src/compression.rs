//! Pure-safe RFC 1951 DEFLATE & RFC 1952 `GZip` codec and `System.IO.Compression.GZipStream`
//! / `DeflateStream` BCL intrinsics (`#![forbid(unsafe_code)]`, zero external crates).

use forge_eh::BuiltInExceptionKind;
use forge_foundation::Result;
use forge_gc::{CompressionModeKind, CompressionStreamKind};
use forge_metadata::{ElementType, MethodSig};

use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

// ============================================================================
// IEEE 802.3 CRC-32 (RFC 1952)
// ============================================================================

/// Computes the IEEE 802.3 CRC-32 checksum used by RFC 1952 `GZip` framing.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        let mut cur = (crc ^ u32::from(b)) & 0xFF;
        for _ in 0..8 {
            if (cur & 1) != 0 {
                cur = (cur >> 1) ^ 0xEDB8_8320;
            } else {
                cur >>= 1;
            }
        }
        crc = (crc >> 8) ^ cur;
    }
    !crc
}

// ============================================================================
// RFC 1951 DEFLATE Tables & Canonical Huffman Decoder
// ============================================================================

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];

const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn read_bit(&mut self) -> core::result::Result<u32, String> {
        if self.bit_count == 0 {
            let Some(&b) = self.data.get(self.byte_pos) else {
                return Err(String::from("Unexpected end of DEFLATE stream."));
            };
            self.byte_pos += 1;
            self.bit_buf = u32::from(b);
            self.bit_count = 8;
        }
        let bit = self.bit_buf & 1;
        self.bit_buf >>= 1;
        self.bit_count -= 1;
        Ok(bit)
    }

    fn read_bits(&mut self, count: u8) -> core::result::Result<u32, String> {
        while self.bit_count < count {
            let Some(&b) = self.data.get(self.byte_pos) else {
                return Err(String::from("Unexpected end of DEFLATE stream."));
            };
            self.byte_pos += 1;
            self.bit_buf |= u32::from(b) << self.bit_count;
            self.bit_count += 8;
        }
        let mask = if count == 32 {
            u32::MAX
        } else {
            (1u32 << count) - 1
        };
        let val = self.bit_buf & mask;
        self.bit_buf >>= count;
        self.bit_count -= count;
        Ok(val)
    }

    fn align_to_byte(&mut self) {
        self.bit_buf = 0;
        self.bit_count = 0;
    }

    fn read_u16_le_aligned(&mut self) -> core::result::Result<u16, String> {
        let Some(slice) = self.data.get(self.byte_pos..self.byte_pos + 2) else {
            return Err(String::from("Unexpected end of stored DEFLATE block."));
        };
        self.byte_pos += 2;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    fn read_bytes_aligned(&mut self, len: usize) -> core::result::Result<&'a [u8], String> {
        let Some(slice) = self.data.get(self.byte_pos..self.byte_pos + len) else {
            return Err(String::from("Truncated stored DEFLATE block."));
        };
        self.byte_pos += len;
        Ok(slice)
    }

    /// Number of whole bytes consumed from the underlying input slice.
    const fn consumed_bytes(&self) -> usize {
        self.byte_pos - (self.bit_count as usize / 8)
    }
}

struct CanonicalHuffman {
    counts: [u16; 16],
    first_code: [i32; 16],
    first_sym: [usize; 16],
    symbols: Vec<u16>,
}

impl CanonicalHuffman {
    fn from_lengths(lengths: &[u8]) -> core::result::Result<Self, String> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(String::from("Huffman code length exceeds 15 bits."));
            }
            if len > 0 {
                counts[usize::from(len)] += 1;
            }
        }

        // Validate tree is not oversubscribed.
        let mut left: i32 = 1;
        for &c in &counts[1..] {
            left = (left << 1) - i32::from(c);
            if left < 0 {
                return Err(String::from("Oversubscribed Huffman tree."));
            }
        }

        let mut first_code = [0i32; 16];
        let mut first_sym = [0usize; 16];
        let mut code = 0i32;
        let mut total = 0usize;
        for len in 1..=15 {
            first_code[len] = code;
            first_sym[len] = total;
            code = (code + i32::from(counts[len])) << 1;
            total += usize::from(counts[len]);
        }

        let mut symbols = vec![0u16; total];
        let mut offsets = first_sym;
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let l = usize::from(len);
                #[allow(clippy::cast_possible_truncation)]
                {
                    symbols[offsets[l]] = sym as u16;
                }
                offsets[l] += 1;
            }
        }

        Ok(Self {
            counts,
            first_code,
            first_sym,
            symbols,
        })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> core::result::Result<u16, String> {
        let mut code: i32 = 0;
        for len in 1..=15 {
            let bit = reader.read_bit()?.cast_signed();
            code = (code << 1) | bit;
            let count = i32::from(self.counts[len]);
            let diff = code - self.first_code[len];
            if diff >= 0 && diff < count {
                let idx = self.first_sym[len] + usize::try_from(diff).unwrap_or(0);
                return Ok(self.symbols[idx]);
            }
        }
        Err(String::from("Invalid Huffman code in DEFLATE stream."))
    }
}

fn fixed_huffman_tables() -> core::result::Result<(CanonicalHuffman, CanonicalHuffman), String> {
    let mut litlen = [0u8; 288];
    for len in &mut litlen[0..=143] {
        *len = 8;
    }
    for len in &mut litlen[144..=255] {
        *len = 9;
    }
    for len in &mut litlen[256..=279] {
        *len = 7;
    }
    for len in &mut litlen[280..=287] {
        *len = 8;
    }
    let dist = [5u8; 32];
    Ok((
        CanonicalHuffman::from_lengths(&litlen)?,
        CanonicalHuffman::from_lengths(&dist)?,
    ))
}

fn read_dynamic_tables(
    reader: &mut BitReader<'_>,
) -> core::result::Result<(CanonicalHuffman, CanonicalHuffman), String> {
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 32 {
        return Err(String::from("Invalid dynamic Huffman header counts."));
    }

    let mut cl_lengths = [0u8; 19];
    for &idx in &CL_ORDER[..hclen] {
        #[allow(clippy::cast_possible_truncation)]
        {
            cl_lengths[idx] = reader.read_bits(3)? as u8;
        }
    }
    let cl_table = CanonicalHuffman::from_lengths(&cl_lengths)?;

    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = cl_table.decode(reader)?;
        match sym {
            0..=15 => {
                #[allow(clippy::cast_possible_truncation)]
                lengths.push(sym as u8);
            }
            16 => {
                let Some(&prev) = lengths.last() else {
                    return Err(String::from("Repeat code length with no preceding length."));
                };
                let repeat = reader.read_bits(2)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(String::from("Code length repeat exceeds table size."));
                }
                for _ in 0..repeat {
                    lengths.push(prev);
                }
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(String::from("Zero code length repeat exceeds table size."));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                if lengths.len() + repeat > total {
                    return Err(String::from(
                        "Long zero code length repeat exceeds table size.",
                    ));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => {
                return Err(String::from("Invalid code-length symbol."));
            }
        }
    }

    if lengths.get(256).copied().unwrap_or(0) == 0 {
        return Err(String::from(
            "Dynamic Huffman table missing EOB symbol 256.",
        ));
    }

    let litlen = CanonicalHuffman::from_lengths(&lengths[..hlit])?;
    let dist = CanonicalHuffman::from_lengths(&lengths[hlit..])?;
    Ok((litlen, dist))
}

fn decode_huffman_block(
    reader: &mut BitReader<'_>,
    litlen: &CanonicalHuffman,
    dist: &CanonicalHuffman,
    out: &mut Vec<u8>,
) -> core::result::Result<(), String> {
    loop {
        let sym = litlen.decode(reader)?;
        match sym {
            0..=255 => {
                #[allow(clippy::cast_possible_truncation)]
                out.push(sym as u8);
            }
            256 => return Ok(()),
            257..=285 => {
                let len_idx = usize::from(sym - 257);
                let extra_len = reader.read_bits(LEN_EXTRA[len_idx])? as usize;
                let length = usize::from(LEN_BASE[len_idx]) + extra_len;

                let dist_sym = dist.decode(reader)?;
                if dist_sym >= 30 {
                    return Err(String::from("Invalid DEFLATE distance symbol."));
                }
                let dist_idx = usize::from(dist_sym);
                let extra_dist = reader.read_bits(DIST_EXTRA[dist_idx])? as usize;
                let distance = usize::from(DIST_BASE[dist_idx]) + extra_dist;

                if distance == 0 || distance > out.len() {
                    return Err(String::from(
                        "DEFLATE backreference distance out of bounds.",
                    ));
                }
                out.reserve(length);
                for _ in 0..length {
                    let b = out[out.len() - distance];
                    out.push(b);
                }
            }
            _ => {
                return Err(String::from("Invalid DEFLATE literal/length symbol."));
            }
        }
    }
}

/// Decompresses a raw RFC 1951 DEFLATE stream, returning `(decompressed_bytes, consumed_input_bytes)`.
pub(crate) fn inflate_raw_with_consumed(
    data: &[u8],
) -> core::result::Result<(Vec<u8>, usize), String> {
    let mut reader = BitReader::new(data);
    let mut out = Vec::new();
    loop {
        let bfinal = reader.read_bit()?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                reader.align_to_byte();
                let len = reader.read_u16_le_aligned()?;
                let nlen = reader.read_u16_le_aligned()?;
                if len != !nlen {
                    return Err(String::from("Corrupt stored DEFLATE block length check."));
                }
                let raw = reader.read_bytes_aligned(usize::from(len))?;
                out.extend_from_slice(raw);
            }
            1 => {
                let (litlen, dist) = fixed_huffman_tables()?;
                decode_huffman_block(&mut reader, &litlen, &dist, &mut out)?;
            }
            2 => {
                let (litlen, dist) = read_dynamic_tables(&mut reader)?;
                decode_huffman_block(&mut reader, &litlen, &dist, &mut out)?;
            }
            _ => {
                return Err(String::from("Reserved DEFLATE block type 3 is invalid."));
            }
        }
        if bfinal != 0 {
            break;
        }
    }
    Ok((out, reader.consumed_bytes()))
}

/// Decompresses a raw RFC 1951 DEFLATE stream (empty input yields empty output).
///
/// # Errors
///
/// Returns an error string if the DEFLATE bitstream is truncated or malformed.
pub fn inflate_raw(data: &[u8]) -> core::result::Result<Vec<u8>, String> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let (out, _) = inflate_raw_with_consumed(data)?;
    Ok(out)
}

// ============================================================================
// RFC 1951 DEFLATE Compressor (LZ77 + Fixed Huffman, pure safe Rust)
// ============================================================================

struct BitWriter {
    out: Vec<u8>,
    bit_buf: u32,
    bit_count: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn write_bits_lsb(&mut self, val: u32, count: u8) {
        self.bit_buf |= val << self.bit_count;
        self.bit_count += count;
        while self.bit_count >= 8 {
            #[allow(clippy::cast_possible_truncation)]
            self.out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
        }
    }

    fn write_bits_msb(&mut self, code: u32, count: u8) {
        let mut rev = 0u32;
        for i in 0..count {
            rev = (rev << 1) | ((code >> i) & 1);
        }
        self.write_bits_lsb(rev, count);
    }

    fn write_fixed_litlen(&mut self, sym: u16) {
        match sym {
            0..=143 => self.write_bits_msb(0x30 + u32::from(sym), 8),
            144..=255 => self.write_bits_msb(0x190 + u32::from(sym - 144), 9),
            256..=279 => self.write_bits_msb(u32::from(sym - 256), 7),
            280..=287 => self.write_bits_msb(0xC0 + u32::from(sym - 280), 8),
            _ => {}
        }
    }

    fn write_fixed_match(&mut self, length: usize, distance: usize) {
        // Encode length (3..=258).
        let mut len_idx = 28usize;
        for i in 0..28 {
            let base = usize::from(LEN_BASE[i]);
            let max = base + (1usize << LEN_EXTRA[i]) - 1;
            if length >= base && length <= max {
                len_idx = i;
                break;
            }
        }
        #[allow(clippy::cast_possible_truncation)]
        self.write_fixed_litlen(257 + len_idx as u16);
        let len_extra = LEN_EXTRA[len_idx];
        if len_extra > 0 {
            #[allow(clippy::cast_possible_truncation)]
            let extra_val = (length - usize::from(LEN_BASE[len_idx])) as u32;
            self.write_bits_lsb(extra_val, len_extra);
        }

        // Encode distance (1..=32768).
        let mut dist_idx = 0usize;
        for i in 0..30 {
            let base = usize::from(DIST_BASE[i]);
            let max = base + (1usize << DIST_EXTRA[i]) - 1;
            if distance >= base && distance <= max {
                dist_idx = i;
                break;
            }
        }
        #[allow(clippy::cast_possible_truncation)]
        self.write_bits_msb(dist_idx as u32, 5);
        let dist_extra = DIST_EXTRA[dist_idx];
        if dist_extra > 0 {
            #[allow(clippy::cast_possible_truncation)]
            let extra_val = (distance - usize::from(DIST_BASE[dist_idx])) as u32;
            self.write_bits_lsb(extra_val, dist_extra);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bit_count > 0 {
            #[allow(clippy::cast_possible_truncation)]
            self.out.push((self.bit_buf & 0xFF) as u8);
        }
        self.out
    }
}

const HASH_SIZE: usize = 32_768;
const WINDOW_SIZE: usize = 32_768;

fn hash3(data: &[u8], pos: usize) -> usize {
    let h = (usize::from(data[pos]) << 10)
        ^ (usize::from(data[pos + 1]) << 5)
        ^ usize::from(data[pos + 2]);
    h & (HASH_SIZE - 1)
}

/// Compresses `input` into a valid RFC 1951 raw DEFLATE stream using LZ77 + Fixed Huffman.
pub fn deflate_raw(input: &[u8]) -> Vec<u8> {
    let mut writer = BitWriter::new();
    // Single final Fixed Huffman block: BFINAL = 1, BTYPE = 01 (fixed Huffman).
    writer.write_bits_lsb(1, 1);
    writer.write_bits_lsb(1, 2);

    if input.len() < 3 {
        for &b in input {
            writer.write_fixed_litlen(u16::from(b));
        }
        writer.write_fixed_litlen(256);
        return writer.finish();
    }

    let mut head = vec![-1i32; HASH_SIZE];
    let mut prev = vec![-1i32; input.len()];
    let mut pos = 0usize;

    while pos < input.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;

        if pos + 3 <= input.len() {
            let h = hash3(input, pos);
            let mut candidate = head[h];
            prev[pos] = candidate;
            #[allow(clippy::cast_possible_truncation)]
            {
                head[h] = pos.cast_signed() as i32;
            }

            let mut steps = 0usize;
            while candidate >= 0 && steps < 64 {
                let cpos = usize::try_from(candidate).unwrap_or(0);
                let dist = pos - cpos;
                if dist == 0 || dist > WINDOW_SIZE {
                    break;
                }
                let max_len = (input.len() - pos).min(258);
                if max_len > best_len
                    && input[cpos] == input[pos]
                    && input[cpos + best_len] == input[pos + best_len]
                {
                    let mut mlen = 0usize;
                    while mlen < max_len && input[cpos + mlen] == input[pos + mlen] {
                        mlen += 1;
                    }
                    if mlen >= 3 && mlen > best_len {
                        best_len = mlen;
                        best_dist = dist;
                        if best_len == 258 {
                            break;
                        }
                    }
                }
                candidate = prev[cpos];
                steps += 1;
            }
        }

        if best_len >= 3 {
            writer.write_fixed_match(best_len, best_dist);
            // Insert intermediate positions into the hash chain.
            let end = (pos + best_len).min(input.len());
            for (k, prev_slot) in prev.iter_mut().enumerate().take(end).skip(pos + 1) {
                if k + 3 <= input.len() {
                    let hk = hash3(input, k);
                    *prev_slot = head[hk];
                    #[allow(clippy::cast_possible_truncation)]
                    {
                        head[hk] = k.cast_signed() as i32;
                    }
                }
            }
            pos += best_len;
        } else {
            writer.write_fixed_litlen(u16::from(input[pos]));
            pos += 1;
        }
    }

    writer.write_fixed_litlen(256);
    writer.finish()
}

// ============================================================================
// RFC 1952 GZip Framing
// ============================================================================

/// Compresses `input` into a valid RFC 1952 `GZip` stream (header + DEFLATE + CRC32 + ISIZE).
pub fn gzip_compress(input: &[u8]) -> Vec<u8> {
    let deflated = deflate_raw(input);
    let mut out = Vec::with_capacity(10 + deflated.len() + 8);
    // ID1=0x1F, ID2=0x8B, CM=8 (DEFLATE), FLG=0, MTIME=0, XFL=0, OS=10 (NTFS)
    out.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0A]);
    out.extend_from_slice(&deflated);
    let checksum = crc32(input);
    #[allow(clippy::cast_possible_truncation)]
    let isize_val = input.len() as u32;
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&isize_val.to_le_bytes());
    out
}

/// Decompresses an RFC 1952 `GZip` stream (supports optional header fields and concatenated
/// members; validates magic bytes, flags, CRC32, and ISIZE).
///
/// # Errors
///
/// Returns an error string if the `GZip` header, DEFLATE payload, CRC32, or ISIZE trailer is invalid.
pub fn gzip_decompress(data: &[u8]) -> core::result::Result<Vec<u8>, String> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let mut pos = 0usize;
    let mut total_out = Vec::new();

    while pos < data.len() {
        let member_start = pos;
        if data.len() - pos < 18 {
            return Err(String::from("Truncated GZip stream header or trailer."));
        }
        if data[pos] != 0x1F || data[pos + 1] != 0x8B {
            return Err(String::from("Invalid GZip magic header bytes."));
        }
        if data[pos + 2] != 0x08 {
            return Err(String::from("Unsupported GZip compression method."));
        }
        let flg = data[pos + 3];
        if (flg & 0xE0) != 0 {
            return Err(String::from("Reserved GZip header flag bits are set."));
        }
        pos += 10;

        // FEXTRA
        if (flg & 0x04) != 0 {
            if pos + 2 > data.len() {
                return Err(String::from("Truncated GZip FEXTRA length."));
            }
            let xlen = usize::from(u16::from_le_bytes([data[pos], data[pos + 1]]));
            pos += 2;
            if pos + xlen > data.len() {
                return Err(String::from("Truncated GZip FEXTRA payload."));
            }
            pos += xlen;
        }
        // FNAME
        if (flg & 0x08) != 0 {
            while pos < data.len() && data[pos] != 0 {
                pos += 1;
            }
            if pos >= data.len() {
                return Err(String::from("Unterminated GZip FNAME field."));
            }
            pos += 1;
        }
        // FCOMMENT
        if (flg & 0x10) != 0 {
            while pos < data.len() && data[pos] != 0 {
                pos += 1;
            }
            if pos >= data.len() {
                return Err(String::from("Unterminated GZip FCOMMENT field."));
            }
            pos += 1;
        }
        // FHCRC
        if (flg & 0x02) != 0 {
            if pos + 2 > data.len() {
                return Err(String::from("Truncated GZip FHCRC field."));
            }
            let expected_hcrc = u16::from_le_bytes([data[pos], data[pos + 1]]);
            #[allow(clippy::cast_possible_truncation)]
            let actual_hcrc = (crc32(&data[member_start..pos]) & 0xFFFF) as u16;
            if expected_hcrc != actual_hcrc {
                return Err(String::from("GZip header CRC16 mismatch."));
            }
            pos += 2;
        }

        let (member_bytes, consumed) = inflate_raw_with_consumed(&data[pos..])?;
        pos += consumed;
        if pos + 8 > data.len() {
            return Err(String::from("Truncated GZip CRC32/ISIZE trailer."));
        }
        let expected_crc =
            u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        let expected_isize =
            u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]);
        pos += 8;

        let actual_crc = crc32(&member_bytes);
        if actual_crc != expected_crc {
            return Err(format!(
                "GZip CRC32 mismatch: expected 0x{expected_crc:08X}, computed 0x{actual_crc:08X}."
            ));
        }
        #[allow(clippy::cast_possible_truncation)]
        let actual_isize = member_bytes.len() as u32;
        if actual_isize != expected_isize {
            return Err(format!(
                "GZip ISIZE mismatch: expected {expected_isize}, actual {actual_isize}."
            ));
        }
        total_out.extend_from_slice(&member_bytes);
    }

    Ok(total_out)
}

// ============================================================================
// CoreLib Dispatch: GZipStream & DeflateStream Constructors
// ============================================================================

/// Dispatches `newobj` for `System.IO.Compression.GZipStream` / `DeflateStream`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if arguments mismatch or heap allocation fails.
pub fn dispatch_compression_stream_newobj(
    ctx: &mut CoreLibContext<'_>,
    kind: CompressionStreamKind,
    is_compression_level: bool,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        // (Stream, CompressionMode) or (Stream, CompressionLevel)
        [ElementType::Class(_), ElementType::ValueType(_)] => {
            let stream_arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(base_stream) = stream_arg else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'stream')",
                ));
            };
            let raw_enum =
                require_arg(args, 1)?.expect_i32("CompressionStream..ctor mode/level")?;
            let mode = if is_compression_level {
                CompressionModeKind::Compress
            } else {
                match raw_enum {
                    0 => CompressionModeKind::Decompress,
                    1 => CompressionModeKind::Compress,
                    _ => {
                        return Ok(CoreLibOutcome::throw_with_message(
                            BuiltInExceptionKind::ArgumentException,
                            "Invalid CompressionMode value.",
                        ));
                    }
                }
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_compression_stream(kind, mode, base_stream, false)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        // (Stream, CompressionMode, bool leaveOpen) or (Stream, CompressionLevel, bool leaveOpen)
        [
            ElementType::Class(_),
            ElementType::ValueType(_),
            ElementType::Boolean,
        ] => {
            let stream_arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(base_stream) = stream_arg else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'stream')",
                ));
            };
            let raw_enum =
                require_arg(args, 1)?.expect_i32("CompressionStream..ctor mode/level, bool")?;
            let leave_open =
                require_arg(args, 2)?.expect_i32("CompressionStream..ctor leaveOpen")? != 0;
            let mode = if is_compression_level {
                CompressionModeKind::Compress
            } else {
                match raw_enum {
                    0 => CompressionModeKind::Decompress,
                    1 => CompressionModeKind::Compress,
                    _ => {
                        return Ok(CoreLibOutcome::throw_with_message(
                            BuiltInExceptionKind::ArgumentException,
                            "Invalid CompressionMode value.",
                        ));
                    }
                }
            };
            ctx.maybe_gc(&roots)?;
            let r = ctx
                .heap
                .alloc_compression_stream(kind, mode, base_stream, leave_open)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Compresses `data` according to `kind` (`GZip` or `Deflate`).
pub(crate) fn compress_bytes(kind: CompressionStreamKind, data: &[u8]) -> Vec<u8> {
    match kind {
        CompressionStreamKind::GZip => gzip_compress(data),
        CompressionStreamKind::Deflate => deflate_raw(data),
    }
}

/// Decompresses `data` according to `kind` (`GZip` or `Deflate`), mapping errors to
/// `System.IO.InvalidDataException`.
pub(crate) fn decompress_bytes(
    kind: CompressionStreamKind,
    data: &[u8],
) -> core::result::Result<Vec<u8>, CoreLibOutcome> {
    let res = match kind {
        CompressionStreamKind::GZip => gzip_decompress(data),
        CompressionStreamKind::Deflate => inflate_raw(data),
    };
    res.map_err(|msg| {
        CoreLibOutcome::throw_with_message(BuiltInExceptionKind::InvalidDataException, msg)
    })
}
