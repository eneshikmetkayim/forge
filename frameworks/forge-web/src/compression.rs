//! Pure-safe RFC 1951/1952 (`gzip`) and RFC 1950 (`deflate`) HTTP response
//! compression middleware for `forge-web`.
//!
//! Provides:
//! - Self-contained pure-safe IEEE 802.3 CRC-32 ([`crc32`]), Adler-32
//!   ([`adler32`]), RFC 1951 DEFLATE (LZ77 + Fixed Huffman encoder and full
//!   stored/fixed/dynamic Huffman decoder), RFC 1952 `gzip`
//!   ([`gzip_compress`], [`gzip_decompress`]), and RFC 1950 `deflate`
//!   ([`deflate_compress`], [`deflate_decompress`]) with `#![forbid(unsafe_code)]`
//!   and zero external compression crates.
//! - RFC 9110 Section 12.5.3 `Accept-Encoding` quality-value negotiation
//!   ([`ContentEncoding`], [`negotiate_encoding`]).
//! - [`CompressionConfig`], [`CompressionMiddleware`], [`CompressionService`],
//!   and [`compress_response`] handling `HEAD`/`204`/`304`/already-encoded/
//!   excluded-MIME/min-bytes exclusions, `Content-Encoding`, `Content-Length`,
//!   deduplicated `Vary: Accept-Encoding`, and RFC 9110 Section 8.8.3.3 strong
//!   `ETag` weakening (`"abc"` -> `W/"abc"`).

use core::task::{Context, Poll};

use forge_foundation::{ForgeError, Result};
use forge_http::{
    BoxHttpFuture, Bytes, HeaderMap, HeaderValue, HttpRequest, HttpResponse, Method, StatusCode,
    header,
};
use tower::{Layer, Service};

use crate::ERR_WEB_COMPRESSION;
use crate::etag::ETag;

/// Default minimum response body size in bytes eligible for compression.
pub const DEFAULT_COMPRESSION_MIN_BYTES: usize = 256;

/// Default excluded MIME types (already compressed or streaming media types).
pub const DEFAULT_EXCLUDED_CONTENT_TYPES: &[&str] = &[
    "text/event-stream",
    "image/*",
    "video/*",
    "audio/*",
    "application/gzip",
    "application/x-gzip",
    "application/zip",
    "application/zstd",
    "application/br",
    "application/octet-stream",
];

// ============================================================================
// Pure-safe Checksums (IEEE 802.3 CRC-32 & RFC 1950 Adler-32)
// ============================================================================

/// Computes the IEEE 802.3 CRC-32 checksum used by RFC 1952 `gzip` framing.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        let mut cur = (crc ^ u32::from(byte)) & 0xFF;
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

/// Computes the RFC 1950 Adler-32 checksum used by zlib `deflate` framing.
pub fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &byte in data {
        s1 = (s1 + u32::from(byte)) % MOD_ADLER;
        s2 = (s2 + s1) % MOD_ADLER;
    }
    (s2 << 16) | s1
}

// ============================================================================
// RFC 1951 DEFLATE Tables, Encoder (LZ77 + Fixed Huffman) & Full Decoder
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

const HASH_SIZE: usize = 32_768;
const WINDOW_SIZE: usize = 32_768;

fn compression_err(msg: impl Into<String>) -> ForgeError {
    ForgeError::new(ERR_WEB_COMPRESSION, msg)
}

struct BitWriter {
    out: Vec<u8>,
    bit_buf: u32,
    bit_count: u8,
}

impl BitWriter {
    const fn new() -> Self {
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
        let mut rev = 0_u32;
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
        let mut len_idx = 28_usize;
        for i in 0..28 {
            let base = usize::from(LEN_BASE[i]);
            let max = base + (1_usize << LEN_EXTRA[i]) - 1;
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

        let mut dist_idx = 0_usize;
        for i in 0..30 {
            let base = usize::from(DIST_BASE[i]);
            let max = base + (1_usize << DIST_EXTRA[i]) - 1;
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

fn hash3(data: &[u8], pos: usize) -> usize {
    let h = (usize::from(data[pos]) << 10)
        ^ (usize::from(data[pos + 1]) << 5)
        ^ usize::from(data[pos + 2]);
    h & (HASH_SIZE - 1)
}

/// Compresses `input` into a raw RFC 1951 DEFLATE bitstream using LZ77 matching
/// and Fixed Huffman (`BTYPE=01`) coding.
pub fn deflate_raw(input: &[u8]) -> Vec<u8> {
    let mut writer = BitWriter::new();
    // Single final Fixed Huffman block: BFINAL = 1, BTYPE = 01.
    writer.write_bits_lsb(1, 1);
    writer.write_bits_lsb(1, 2);

    if input.len() < 3 {
        for &byte in input {
            writer.write_fixed_litlen(u16::from(byte));
        }
        writer.write_fixed_litlen(256);
        return writer.finish();
    }

    let mut head = vec![-1_i32; HASH_SIZE];
    let mut prev = vec![-1_i32; input.len()];
    let mut pos = 0_usize;

    while pos < input.len() {
        let mut best_len = 0_usize;
        let mut best_dist = 0_usize;

        if pos + 3 <= input.len() {
            let h = hash3(input, pos);
            let mut candidate = head[h];
            prev[pos] = candidate;
            if let Ok(pos_i32) = i32::try_from(pos) {
                head[h] = pos_i32;
            }

            let mut steps = 0_usize;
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
                    let mut mlen = 0_usize;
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
            let end = (pos + best_len).min(input.len());
            for (k, prev_slot) in prev.iter_mut().enumerate().take(end).skip(pos + 1) {
                if k + 3 <= input.len() {
                    let hk = hash3(input, k);
                    *prev_slot = head[hk];
                    if let Ok(k_i32) = i32::try_from(k) {
                        head[hk] = k_i32;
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

    fn read_bit(&mut self) -> Result<u32> {
        if self.bit_count == 0 {
            let Some(&byte) = self.data.get(self.byte_pos) else {
                return Err(compression_err("unexpected end of DEFLATE stream"));
            };
            self.byte_pos += 1;
            self.bit_buf = u32::from(byte);
            self.bit_count = 8;
        }
        let bit = self.bit_buf & 1;
        self.bit_buf >>= 1;
        self.bit_count -= 1;
        Ok(bit)
    }

    fn read_bits(&mut self, count: u8) -> Result<u32> {
        while self.bit_count < count {
            let Some(&byte) = self.data.get(self.byte_pos) else {
                return Err(compression_err("unexpected end of DEFLATE stream"));
            };
            self.byte_pos += 1;
            self.bit_buf |= u32::from(byte) << self.bit_count;
            self.bit_count += 8;
        }
        let mask = if count == 32 {
            u32::MAX
        } else {
            (1_u32 << count) - 1
        };
        let val = self.bit_buf & mask;
        self.bit_buf >>= count;
        self.bit_count -= count;
        Ok(val)
    }

    const fn align_to_byte(&mut self) {
        self.bit_buf = 0;
        self.bit_count = 0;
    }

    fn read_u16_le_aligned(&mut self) -> Result<u16> {
        let end = self
            .byte_pos
            .checked_add(2)
            .ok_or_else(|| compression_err("DEFLATE stored block offset overflow"))?;
        let Some(slice) = self.data.get(self.byte_pos..end) else {
            return Err(compression_err("unexpected end of stored DEFLATE block"));
        };
        self.byte_pos = end;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    fn read_bytes_aligned(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .byte_pos
            .checked_add(len)
            .ok_or_else(|| compression_err("DEFLATE stored block length overflow"))?;
        let Some(slice) = self.data.get(self.byte_pos..end) else {
            return Err(compression_err("truncated stored DEFLATE block"));
        };
        self.byte_pos = end;
        Ok(slice)
    }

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
    fn from_lengths(lengths: &[u8]) -> Result<Self> {
        let mut counts = [0_u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(compression_err("Huffman code length exceeds 15 bits"));
            }
            if len > 0 {
                counts[usize::from(len)] += 1;
            }
        }

        let mut left: i32 = 1;
        for &count in &counts[1..] {
            left = (left << 1) - i32::from(count);
            if left < 0 {
                return Err(compression_err("oversubscribed Huffman tree"));
            }
        }

        let mut first_code = [0_i32; 16];
        let mut first_sym = [0_usize; 16];
        let mut code = 0_i32;
        let mut total = 0_usize;
        for len in 1..=15 {
            first_code[len] = code;
            first_sym[len] = total;
            code = (code + i32::from(counts[len])) << 1;
            total += usize::from(counts[len]);
        }

        let mut symbols = vec![0_u16; total];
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

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16> {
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
        Err(compression_err("invalid Huffman code in DEFLATE stream"))
    }
}

fn fixed_huffman_tables() -> Result<(CanonicalHuffman, CanonicalHuffman)> {
    let mut litlen = [0_u8; 288];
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
    let dist = [5_u8; 32];
    Ok((
        CanonicalHuffman::from_lengths(&litlen)?,
        CanonicalHuffman::from_lengths(&dist)?,
    ))
}

fn read_dynamic_tables(reader: &mut BitReader<'_>) -> Result<(CanonicalHuffman, CanonicalHuffman)> {
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 32 {
        return Err(compression_err("invalid dynamic Huffman header counts"));
    }

    let mut cl_lengths = [0_u8; 19];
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
                    return Err(compression_err(
                        "repeat code length with no preceding length",
                    ));
                };
                let repeat = reader.read_bits(2)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(compression_err("code length repeat exceeds table size"));
                }
                for _ in 0..repeat {
                    lengths.push(prev);
                }
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(compression_err(
                        "zero code length repeat exceeds table size",
                    ));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                if lengths.len() + repeat > total {
                    return Err(compression_err(
                        "long zero code length repeat exceeds table size",
                    ));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => return Err(compression_err("invalid code-length symbol")),
        }
    }

    if lengths.get(256).copied().unwrap_or(0) == 0 {
        return Err(compression_err(
            "dynamic Huffman table missing EOB symbol 256",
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
) -> Result<()> {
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
                    return Err(compression_err("invalid DEFLATE distance symbol"));
                }
                let dist_idx = usize::from(dist_sym);
                let extra_dist = reader.read_bits(DIST_EXTRA[dist_idx])? as usize;
                let distance = usize::from(DIST_BASE[dist_idx]) + extra_dist;

                if distance == 0 || distance > out.len() {
                    return Err(compression_err(
                        "DEFLATE backreference distance out of bounds",
                    ));
                }
                out.reserve(length);
                for _ in 0..length {
                    let byte = out[out.len() - distance];
                    out.push(byte);
                }
            }
            _ => return Err(compression_err("invalid DEFLATE literal/length symbol")),
        }
    }
}

fn inflate_raw_with_consumed(data: &[u8]) -> Result<(Vec<u8>, usize)> {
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
                    return Err(compression_err("corrupt stored DEFLATE block length check"));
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
            _ => return Err(compression_err("reserved DEFLATE block type 3 is invalid")),
        }
        if bfinal != 0 {
            break;
        }
    }
    Ok((out, reader.consumed_bytes()))
}

// ============================================================================
// RFC 1952 GZip & RFC 1950 Zlib (Deflate) Framing
// ============================================================================

/// Compresses `input` into a valid RFC 1952 `gzip` stream (10-byte header +
/// RFC 1951 DEFLATE body + 8-byte IEEE CRC-32 & `ISIZE` trailer).
pub fn gzip_compress(input: &[u8]) -> Vec<u8> {
    let deflated = deflate_raw(input);
    let mut out = Vec::with_capacity(10 + deflated.len() + 8);
    // ID1=0x1F, ID2=0x8B, CM=8 (DEFLATE), FLG=0, MTIME=0, XFL=0, OS=255 (unknown)
    out.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF]);
    out.extend_from_slice(&deflated);
    let checksum = crc32(input);
    #[allow(clippy::cast_possible_truncation)]
    let isize_val = input.len() as u32;
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&isize_val.to_le_bytes());
    out
}

/// Decompresses an RFC 1952 `gzip` stream (validating magic bytes, optional
/// header flags, DEFLATE payload, IEEE CRC-32 checksum, and `ISIZE`, including
/// concatenated gzip members).
///
/// # Errors
///
/// Returns [`ERR_WEB_COMPRESSION`] if the stream is truncated, malformed, or
/// fails CRC-32 / `ISIZE` verification.
pub fn gzip_decompress(data: &[u8]) -> Result<Vec<u8>> {
    if data.is_empty() {
        return Err(compression_err("empty gzip stream"));
    }

    let mut pos = 0_usize;
    let mut result = Vec::new();

    while pos < data.len() {
        let header_end = pos
            .checked_add(10)
            .ok_or_else(|| compression_err("gzip header offset overflow"))?;
        if header_end > data.len() {
            return Err(compression_err("truncated RFC 1952 gzip header"));
        }
        if data[pos] != 0x1F || data[pos + 1] != 0x8B {
            return Err(compression_err("invalid gzip magic bytes (expected 1f 8b)"));
        }
        if data[pos + 2] != 0x08 {
            return Err(compression_err("unsupported gzip compression method"));
        }
        let flg = data[pos + 3];
        if (flg & 0xE0) != 0 {
            return Err(compression_err("reserved gzip header flag bits set"));
        }
        pos = header_end;

        // FEXTRA
        if (flg & 0x04) != 0 {
            if pos + 2 > data.len() {
                return Err(compression_err("truncated gzip FEXTRA length"));
            }
            let xlen = usize::from(u16::from_le_bytes([data[pos], data[pos + 1]]));
            pos += 2;
            if pos + xlen > data.len() {
                return Err(compression_err("truncated gzip FEXTRA payload"));
            }
            pos += xlen;
        }

        // FNAME (NUL-terminated)
        if (flg & 0x08) != 0 {
            let Some(nul) = data[pos..].iter().position(|&b| b == 0) else {
                return Err(compression_err("unterminated gzip FNAME field"));
            };
            pos += nul + 1;
        }

        // FCOMMENT (NUL-terminated)
        if (flg & 0x10) != 0 {
            let Some(nul) = data[pos..].iter().position(|&b| b == 0) else {
                return Err(compression_err("unterminated gzip FCOMMENT field"));
            };
            pos += nul + 1;
        }

        // FHCRC
        if (flg & 0x02) != 0 {
            if pos + 2 > data.len() {
                return Err(compression_err("truncated gzip FHCRC field"));
            }
            pos += 2;
        }

        let (member_out, consumed) = inflate_raw_with_consumed(&data[pos..])?;
        pos += consumed;

        let trailer_end = pos
            .checked_add(8)
            .ok_or_else(|| compression_err("gzip trailer offset overflow"))?;
        if trailer_end > data.len() {
            return Err(compression_err("truncated RFC 1952 gzip trailer"));
        }

        let expected_crc =
            u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        let expected_isize =
            u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]);
        pos = trailer_end;

        let actual_crc = crc32(&member_out);
        if actual_crc != expected_crc {
            return Err(compression_err(format!(
                "gzip CRC-32 mismatch: expected 0x{expected_crc:08x}, computed 0x{actual_crc:08x}"
            )));
        }

        #[allow(clippy::cast_possible_truncation)]
        let actual_isize = member_out.len() as u32;
        if actual_isize != expected_isize {
            return Err(compression_err(format!(
                "gzip ISIZE mismatch: expected {expected_isize}, actual {actual_isize}"
            )));
        }

        result.extend_from_slice(&member_out);
    }

    Ok(result)
}

/// Compresses `input` into a valid RFC 1950 zlib (`deflate` HTTP `Content-Encoding`)
/// stream: 2-byte zlib header (`0x78 0x9C`) + RFC 1951 DEFLATE body + 4-byte
/// big-endian Adler-32 checksum.
pub fn deflate_compress(input: &[u8]) -> Vec<u8> {
    let deflated = deflate_raw(input);
    let mut out = Vec::with_capacity(2 + deflated.len() + 4);
    // CMF = 0x78 (DEFLATE, 32 KiB window), FLG = 0x9C (default level, FCHECK valid: 0x789C % 31 == 0)
    out.extend_from_slice(&[0x78, 0x9C]);
    out.extend_from_slice(&deflated);
    let checksum = adler32(input);
    out.extend_from_slice(&checksum.to_be_bytes());
    out
}

/// Decompresses an RFC 1950 zlib (`deflate` HTTP `Content-Encoding`) stream,
/// validating the header checksum and trailing Adler-32 checksum.
///
/// # Errors
///
/// Returns [`ERR_WEB_COMPRESSION`] if the stream is truncated, malformed, or
/// fails Adler-32 verification.
pub fn deflate_decompress(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 6 {
        return Err(compression_err("truncated RFC 1950 zlib stream"));
    }
    let cmf = data[0];
    let flg = data[1];
    if (cmf & 0x0F) != 8 {
        return Err(compression_err("unsupported zlib compression method"));
    }
    if (cmf >> 4) > 7 {
        return Err(compression_err("invalid zlib window size"));
    }
    if ((u16::from(cmf) << 8) | u16::from(flg)) % 31 != 0 {
        return Err(compression_err("invalid zlib header FCHECK"));
    }
    if (flg & 0x20) != 0 {
        return Err(compression_err(
            "preset zlib dictionaries are not supported",
        ));
    }

    let (decompressed, consumed) = inflate_raw_with_consumed(&data[2..])?;
    let trailer_pos = 2 + consumed;
    if trailer_pos + 4 > data.len() {
        return Err(compression_err("truncated RFC 1950 Adler-32 trailer"));
    }
    let expected_adler = u32::from_be_bytes([
        data[trailer_pos],
        data[trailer_pos + 1],
        data[trailer_pos + 2],
        data[trailer_pos + 3],
    ]);
    let actual_adler = adler32(&decompressed);
    if actual_adler != expected_adler {
        return Err(compression_err(format!(
            "zlib Adler-32 mismatch: expected 0x{expected_adler:08x}, computed 0x{actual_adler:08x}"
        )));
    }
    Ok(decompressed)
}

// ============================================================================
// HTTP Content-Encoding Negotiation & Middleware
// ============================================================================

/// Supported HTTP `Content-Encoding` algorithms negotiated by
/// [`CompressionMiddleware`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContentEncoding {
    /// RFC 1952 `gzip` encoding.
    Gzip,
    /// RFC 1950 zlib `deflate` encoding.
    Deflate,
}

impl ContentEncoding {
    /// Returns the canonical HTTP `Content-Encoding` header token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
        }
    }

    /// Compresses `input` using this encoding.
    pub fn compress(self, input: &[u8]) -> Vec<u8> {
        match self {
            Self::Gzip => gzip_compress(input),
            Self::Deflate => deflate_compress(input),
        }
    }
}

/// Configuration for [`CompressionMiddleware`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressionConfig {
    /// Minimum uncompressed body length in bytes required to attempt
    /// compression (default: [`DEFAULT_COMPRESSION_MIN_BYTES`]).
    pub min_bytes: usize,
    /// Enables RFC 1952 `gzip` compression (default: `true`).
    pub enable_gzip: bool,
    /// Enables RFC 1950 `deflate` compression (default: `true`).
    pub enable_deflate: bool,
    /// MIME types (exact or `type/*` prefix wildcards) excluded from
    /// compression (default: [`DEFAULT_EXCLUDED_CONTENT_TYPES`]).
    pub excluded_content_types: Vec<String>,
    /// When `true` (default), only replaces the response body if the
    /// compressed representation is strictly smaller than the original body.
    pub only_when_smaller: bool,
}

impl Default for CompressionConfig {
    fn default() -> Self {
        Self {
            min_bytes: DEFAULT_COMPRESSION_MIN_BYTES,
            enable_gzip: true,
            enable_deflate: true,
            excluded_content_types: DEFAULT_EXCLUDED_CONTENT_TYPES
                .iter()
                .map(|ct| (*ct).to_owned())
                .collect(),
            only_when_smaller: true,
        }
    }
}

impl CompressionConfig {
    /// Creates a [`CompressionConfig`] with production-safe defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the minimum uncompressed body size in bytes.
    #[must_use]
    pub const fn with_min_bytes(mut self, min_bytes: usize) -> Self {
        self.min_bytes = min_bytes;
        self
    }

    /// Enables or disables `gzip` encoding.
    #[must_use]
    pub const fn with_gzip(mut self, enable: bool) -> Self {
        self.enable_gzip = enable;
        self
    }

    /// Enables or disables `deflate` encoding.
    #[must_use]
    pub const fn with_deflate(mut self, enable: bool) -> Self {
        self.enable_deflate = enable;
        self
    }

    /// Replaces the excluded `Content-Type` pattern list.
    #[must_use]
    pub fn with_excluded_content_types<I, S>(mut self, patterns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.excluded_content_types = patterns.into_iter().map(Into::into).collect();
        self
    }

    /// Appends an additional excluded `Content-Type` pattern (exact or `type/*`).
    #[must_use]
    pub fn add_excluded_content_type(mut self, pattern: impl Into<String>) -> Self {
        self.excluded_content_types.push(pattern.into());
        self
    }

    /// Configures whether compression is skipped if the compressed output is
    /// not strictly smaller than the original body.
    #[must_use]
    pub const fn with_only_when_smaller(mut self, only_when_smaller: bool) -> Self {
        self.only_when_smaller = only_when_smaller;
        self
    }

    /// Returns `true` if `content_type` matches any configured exclusion rule.
    pub fn is_content_type_excluded(&self, content_type: Option<&str>) -> bool {
        let Some(raw) = content_type else {
            return false;
        };
        let mime = raw
            .split(';')
            .next()
            .map_or("", str::trim)
            .to_ascii_lowercase();
        if mime.is_empty() {
            return false;
        }
        self.excluded_content_types.iter().any(|pattern| {
            let pat = pattern.trim().to_ascii_lowercase();
            if let Some(prefix) = pat.strip_suffix("/*") {
                mime.starts_with(prefix) && mime.as_bytes().get(prefix.len()) == Some(&b'/')
            } else {
                mime == pat
            }
        })
    }
}

/// Parses one or more RFC 9110 `Accept-Encoding` header values and selects the
/// highest-preference enabled [`ContentEncoding`].
///
/// Respects quality weights (`q=0.0..=1.0`), explicitly rejects `q=0` encodings
/// (for example `gzip;q=0`), treats `x-gzip` as an alias for `gzip`, and breaks
/// quality ties in favor of `gzip` over `deflate`.
pub fn negotiate_encoding(
    accept_encoding: Option<&str>,
    config: &CompressionConfig,
) -> Option<ContentEncoding> {
    let raw = accept_encoding?;
    negotiate_encoding_values([raw], config)
}

fn negotiate_encoding_from_headers(
    headers: &HeaderMap,
    config: &CompressionConfig,
) -> Option<ContentEncoding> {
    let values = headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok());
    negotiate_encoding_values(values, config)
}

fn negotiate_encoding_values<'a>(
    values: impl IntoIterator<Item = &'a str>,
    config: &CompressionConfig,
) -> Option<ContentEncoding> {
    // Quality values scaled to integer thousandths (0..=1000).
    let mut gzip_q: Option<u16> = None;
    let mut deflate_q: Option<u16> = None;
    let mut wildcard_q: Option<u16> = None;

    for raw in values {
        for item in raw.split(',') {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut parts = trimmed.split(';');
            let token = parts.next().map_or("", str::trim).to_ascii_lowercase();
            if token.is_empty() {
                continue;
            }

            let mut q_val: Option<u16> = Some(1000);
            for param in parts {
                let param = param.trim();
                if let Some((k, v)) = param.split_once('=')
                    && k.trim().eq_ignore_ascii_case("q")
                {
                    q_val = parse_qvalue(v.trim());
                }
            }
            let Some(q) = q_val else {
                continue;
            };

            match token.as_str() {
                "gzip" | "x-gzip" => {
                    gzip_q = Some(gzip_q.map_or(q, |prev| prev.min(q)));
                }
                "deflate" => {
                    deflate_q = Some(deflate_q.map_or(q, |prev| prev.min(q)));
                }
                "*" => {
                    wildcard_q = Some(wildcard_q.map_or(q, |prev| prev.min(q)));
                }
                _ => {}
            }
        }
    }

    let effective_gzip = if config.enable_gzip {
        gzip_q.or(wildcard_q).unwrap_or(0)
    } else {
        0
    };
    let effective_deflate = if config.enable_deflate {
        deflate_q.or(wildcard_q).unwrap_or(0)
    } else {
        0
    };

    if effective_gzip == 0 && effective_deflate == 0 {
        None
    } else if effective_gzip >= effective_deflate {
        Some(ContentEncoding::Gzip)
    } else {
        Some(ContentEncoding::Deflate)
    }
}

/// Parses an RFC 9110 Section 12.4.2 quality value (`0`..=`1` with up to 3
/// fractional digits) into integer thousandths (`0..=1000`).
fn parse_qvalue(raw: &str) -> Option<u16> {
    if raw.is_empty() || raw.len() > 5 {
        return None;
    }
    let mut parts = raw.split('.');
    let whole = parts.next()?;
    let frac = parts.next();
    if parts.next().is_some() {
        return None;
    }

    match whole {
        "1" => {
            if let Some(f) = frac
                && (f.len() > 3 || !f.bytes().all(|b| b == b'0'))
            {
                return None;
            }
            Some(1000)
        }
        "0" => {
            let Some(f) = frac else {
                return Some(0);
            };
            if f.is_empty() || f.len() > 3 || !f.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let mut scaled = 0_u16;
            let mut factor = 100_u16;
            for b in f.bytes() {
                scaled += u16::from(b - b'0') * factor;
                factor /= 10;
            }
            Some(scaled)
        }
        _ => None,
    }
}

/// Applies HTTP response compression according to `request` headers and
/// `config`.
///
/// Skips compression for `HEAD`, `1xx`/`204`/`304`, already-encoded responses,
/// `Cache-Control: no-transform`, bodies smaller than `config.min_bytes`, and
/// excluded `Content-Type` values. When compression succeeds, sets
/// `Content-Encoding`, updates `Content-Length`, appends `Vary: Accept-Encoding`
/// without duplicating tokens, and weakens any strong `ETag` per RFC 9110
/// Section 8.8.3.3.
pub fn compress_response(
    request: &HttpRequest,
    mut response: HttpResponse,
    config: &CompressionConfig,
) -> HttpResponse {
    if *request.method() == Method::HEAD {
        return response;
    }

    let status = response.status();
    if status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
    {
        return response;
    }

    if response.headers().contains_key(header::CONTENT_ENCODING) {
        return response;
    }

    if has_no_transform_cache_control(response.headers()) {
        return response;
    }

    let raw_body = response.body();
    if raw_body.is_empty() || raw_body.len() < config.min_bytes {
        return response;
    }

    if config.is_content_type_excluded(response.header("content-type")) {
        return response;
    }

    let Some(encoding) = negotiate_encoding_from_headers(request.headers(), config) else {
        return response;
    };

    let compressed = encoding.compress(raw_body);
    if config.only_when_smaller && compressed.len() >= raw_body.len() {
        return response;
    }

    let compressed_len = compressed.len();
    response.set_body(Bytes::from(compressed));
    response.headers_mut().insert(
        header::CONTENT_ENCODING,
        HeaderValue::from_static(encoding.as_str()),
    );
    if let Ok(len_val) = HeaderValue::from_str(&compressed_len.to_string()) {
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, len_val);
    }
    append_vary_accept_encoding(response.headers_mut());
    weaken_strong_etag(response.headers_mut());

    response
}

fn has_no_transform_cache_control(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::CACHE_CONTROL)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|raw| raw.split(','))
        .any(|directive| directive.trim().eq_ignore_ascii_case("no-transform"))
}

fn append_vary_accept_encoding(headers: &mut HeaderMap) {
    let mut existing_tokens: Vec<String> = Vec::new();
    let mut has_accept_encoding = false;
    let mut has_wildcard = false;

    for val in headers.get_all(header::VARY) {
        if let Ok(raw) = val.to_str() {
            for token in raw.split(',') {
                let trimmed = token.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if trimmed == "*" {
                    has_wildcard = true;
                } else if trimmed.eq_ignore_ascii_case("accept-encoding") {
                    has_accept_encoding = true;
                }
                if !existing_tokens
                    .iter()
                    .any(|t| t.eq_ignore_ascii_case(trimmed))
                {
                    existing_tokens.push(trimmed.to_owned());
                }
            }
        }
    }

    if has_wildcard || has_accept_encoding {
        return;
    }

    existing_tokens.push("Accept-Encoding".to_owned());
    let joined = existing_tokens.join(", ");
    if let Ok(header_val) = HeaderValue::from_str(&joined) {
        headers.insert(header::VARY, header_val);
    }
}

fn weaken_strong_etag(headers: &mut HeaderMap) {
    let Some(raw) = headers.get(header::ETAG).and_then(|v| v.to_str().ok()) else {
        return;
    };
    let Ok(parsed) = ETag::parse(raw) else {
        return;
    };
    if parsed.is_weak() {
        return;
    }
    if let Ok(weak) = ETag::weak(parsed.opaque_tag().to_owned())
        && let Ok(header_val) = HeaderValue::from_str(&weak.to_header_value())
    {
        headers.insert(header::ETAG, header_val);
    }
}

/// Composable Tower [`Layer`] applying pure-safe RFC 1952 `gzip` / RFC 1950
/// `deflate` HTTP response compression according to [`CompressionConfig`].
#[derive(Debug, Clone, Default)]
pub struct CompressionMiddleware {
    config: CompressionConfig,
}

impl CompressionMiddleware {
    /// Creates a [`CompressionMiddleware`] using `config`.
    pub const fn new(config: CompressionConfig) -> Self {
        Self { config }
    }

    /// Returns a reference to the active [`CompressionConfig`].
    pub const fn config(&self) -> &CompressionConfig {
        &self.config
    }
}

impl<S> Layer<S> for CompressionMiddleware {
    type Service = CompressionService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        CompressionService {
            inner,
            config: self.config.clone(),
        }
    }
}

/// Tower [`Service`] produced by [`CompressionMiddleware`].
#[derive(Debug, Clone)]
pub struct CompressionService<S> {
    inner: S,
    config: CompressionConfig,
}

impl<S> Service<HttpRequest> for CompressionService<S>
where
    S: Service<HttpRequest, Response = HttpResponse, Error = ForgeError> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = HttpResponse;
    type Error = ForgeError;
    type Future = BoxHttpFuture;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: HttpRequest) -> Self::Future {
        let snapshot = req.clone();
        let config = self.config.clone();
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);

        Box::pin(async move {
            let response = inner.call(req).await?;
            Ok(compress_response(&snapshot, response, &config))
        })
    }
}

#[cfg(test)]
mod tests {
    use tower::{ServiceBuilder, ServiceExt, service_fn};

    use super::*;

    #[test]
    fn gzip_and_deflate_roundtrip_and_checksum_validation() -> Result<()> {
        // Known IEEE CRC-32 test vector: "123456789" -> 0xCBF43926
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        // Known Adler-32 test vector: "Wikipedia" -> 0x11E60398
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);

        let samples: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"hi".to_vec(),
            b"FORGE pure-safe gzip compression payload ".repeat(64),
            (0..=255_u8).cycle().take(4096).collect(),
        ];

        for sample in &samples {
            let gz = gzip_compress(sample);
            assert_eq!(&gz[..3], &[0x1F, 0x8B, 0x08]);
            assert_eq!(gzip_decompress(&gz)?, *sample);

            let df = deflate_compress(sample);
            assert_eq!(&df[..2], &[0x78, 0x9C]);
            assert_eq!(deflate_decompress(&df)?, *sample);
        }

        // Verify repetitive JSON compresses significantly smaller.
        let json_payload =
            r#"{"service":"forge-web","status":"healthy","items":["alpha","beta","gamma"]}"#
                .repeat(20);
        let compressed = gzip_compress(json_payload.as_bytes());
        assert!(compressed.len() < json_payload.len() / 4);
        assert_eq!(gzip_decompress(&compressed)?, json_payload.as_bytes());

        // Corrupt CRC-32 byte -> error.
        let mut bad_crc = compressed.clone();
        let last = bad_crc.len() - 5;
        bad_crc[last] ^= 0xFF;
        assert_eq!(
            gzip_decompress(&bad_crc).err().map(|e| e.code()),
            Some(ERR_WEB_COMPRESSION)
        );

        // Corrupt Adler-32 byte -> error.
        let mut bad_adler = deflate_compress(json_payload.as_bytes());
        let last_a = bad_adler.len() - 1;
        bad_adler[last_a] ^= 0x01;
        assert_eq!(
            deflate_decompress(&bad_adler).err().map(|e| e.code()),
            Some(ERR_WEB_COMPRESSION)
        );
        Ok(())
    }

    #[test]
    fn accept_encoding_negotiation_respects_q_values_and_exclusions() {
        let cfg = CompressionConfig::new();
        assert_eq!(
            negotiate_encoding(Some("gzip, deflate"), &cfg),
            Some(ContentEncoding::Gzip)
        );
        assert_eq!(
            negotiate_encoding(Some("gzip;q=0.5, deflate;q=0.9"), &cfg),
            Some(ContentEncoding::Deflate)
        );
        assert_eq!(
            negotiate_encoding(Some("gzip;q=0, deflate;q=0.8"), &cfg),
            Some(ContentEncoding::Deflate)
        );
        assert_eq!(negotiate_encoding(Some("gzip;q=0"), &cfg), None);
        assert_eq!(negotiate_encoding(Some("br, zstd"), &cfg), None);
        assert_eq!(
            negotiate_encoding(Some("*;q=0.5, gzip;q=0"), &cfg),
            Some(ContentEncoding::Deflate)
        );
        assert_eq!(
            negotiate_encoding(Some("x-gzip;q=0.8"), &cfg),
            Some(ContentEncoding::Gzip)
        );
        assert_eq!(negotiate_encoding(None, &cfg), None);

        let gzip_only = CompressionConfig::new().with_deflate(false);
        assert_eq!(negotiate_encoding(Some("deflate"), &gzip_only), None);
        assert_eq!(
            negotiate_encoding(Some("deflate, gzip;q=0.2"), &gzip_only),
            Some(ContentEncoding::Gzip)
        );
    }

    #[tokio::test]
    async fn compression_middleware_handles_etag_weakening_vary_dedup_and_skips() -> Result<()> {
        let large_json = serde_json::json!({
            "message": "compressible payload ".repeat(40),
            "items": (0..25).map(|i| format!("item-{i:02}")).collect::<Vec<_>>()
        });
        let large_json_bytes = serde_json::to_vec(&large_json)
            .map_err(|err| ForgeError::foundation(790, err.to_string()))?;

        let base_svc = service_fn({
            let large_json = large_json.clone();
            move |req: HttpRequest| {
                let large_json = large_json.clone();
                async move {
                    match req.path() {
                        "/json" => {
                            let resp = HttpResponse::json(StatusCode::OK, &large_json)?
                                .try_with_header("etag", "\"strong-tag-1\"")?
                                .try_with_header("vary", "Origin")?;
                            Ok::<HttpResponse, ForgeError>(resp)
                        }
                        "/already-vary" => {
                            let resp = HttpResponse::json(StatusCode::OK, &large_json)?
                                .try_with_header("vary", "Accept-Encoding, Origin")?;
                            Ok(resp)
                        }
                        "/sse" => {
                            let resp = HttpResponse::text(StatusCode::OK, "data: ".repeat(100))
                                .try_with_header("content-type", "text/event-stream")?;
                            Ok(resp)
                        }
                        "/small" => Ok(HttpResponse::text(StatusCode::OK, "tiny")),
                        "/no-content" => Ok(HttpResponse::new(StatusCode::NO_CONTENT)),
                        "/already-encoded" => {
                            let resp = HttpResponse::text(StatusCode::OK, "x".repeat(512))
                                .try_with_header("content-encoding", "br")?;
                            Ok(resp)
                        }
                        _ => Ok(HttpResponse::new(StatusCode::NOT_FOUND)),
                    }
                }
            }
        });

        let mut stack = ServiceBuilder::new()
            .layer(CompressionMiddleware::new(
                CompressionConfig::new().with_min_bytes(64),
            ))
            .service(base_svc);

        // 1. Compressible JSON with strong ETag + existing Vary: Origin
        let req = HttpRequest::get("/json")?.try_with_header("accept-encoding", "gzip;q=0.9")?;
        let resp = stack.ready().await?.call(req).await?;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.header("content-encoding"), Some("gzip"));
        assert_eq!(resp.header("vary"), Some("Origin, Accept-Encoding"));
        assert_eq!(resp.header("etag"), Some("W/\"strong-tag-1\""));
        assert_eq!(
            resp.header("content-length"),
            Some(resp.body().len().to_string().as_str())
        );
        assert!(resp.body().len() < large_json_bytes.len());
        assert_eq!(gzip_decompress(resp.body())?, large_json_bytes);

        // 2. Existing Vary: Accept-Encoding is not duplicated
        let req_vary =
            HttpRequest::get("/already-vary")?.try_with_header("accept-encoding", "gzip")?;
        let resp_vary = stack.ready().await?.call(req_vary).await?;
        assert_eq!(resp_vary.header("vary"), Some("Accept-Encoding, Origin"));

        // 3. HEAD request is never compressed
        let head_req = HttpRequest::builder(Method::HEAD, "/json")?
            .try_with_header("accept-encoding", "gzip")?;
        let head_resp = stack.ready().await?.call(head_req).await?;
        assert_eq!(head_resp.header("content-encoding"), None);
        assert_eq!(head_resp.header("etag"), Some("\"strong-tag-1\""));

        // 4. Excluded MIME (text/event-stream) is skipped
        let sse_req = HttpRequest::get("/sse")?.try_with_header("accept-encoding", "gzip")?;
        let sse_resp = stack.ready().await?.call(sse_req).await?;
        assert_eq!(sse_resp.header("content-encoding"), None);

        // 5. Small body (< min_bytes) is skipped
        let small_req = HttpRequest::get("/small")?.try_with_header("accept-encoding", "gzip")?;
        let small_resp = stack.ready().await?.call(small_req).await?;
        assert_eq!(small_resp.header("content-encoding"), None);

        // 6. 204 No Content is skipped
        let nc_req = HttpRequest::get("/no-content")?.try_with_header("accept-encoding", "gzip")?;
        let nc_resp = stack.ready().await?.call(nc_req).await?;
        assert_eq!(nc_resp.header("content-encoding"), None);

        // 7. Already-encoded response is left untouched
        let enc_req =
            HttpRequest::get("/already-encoded")?.try_with_header("accept-encoding", "gzip")?;
        let enc_resp = stack.ready().await?.call(enc_req).await?;
        assert_eq!(enc_resp.header("content-encoding"), Some("br"));

        // 8. Accept-Encoding: gzip;q=0 is respected
        let reject_req =
            HttpRequest::get("/json")?.try_with_header("accept-encoding", "gzip;q=0")?;
        let reject_resp = stack.ready().await?.call(reject_req).await?;
        assert_eq!(reject_resp.header("content-encoding"), None);
        assert_eq!(reject_resp.body().as_ref(), large_json_bytes.as_slice());

        Ok(())
    }
}
