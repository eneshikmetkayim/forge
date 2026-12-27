//! Pure-safe `System.Security.Cryptography` (`SHA256`, `HMACSHA256`,
//! `CryptographicOperations`, `RandomNumberGenerator`) and `System.Random`
//! BCL intrinsics (`#![forbid(unsafe_code)]`, zero external crypto crates).

use core::hash::{BuildHasher, Hasher};
use core::sync::atomic::{AtomicU64, Ordering};
use std::collections::hash_map::RandomState;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{GcRef, HeapObject, ManagedValue, RandomStateKind, SpanBacking};
use forge_metadata::{ElementType, MethodSig};

use crate::encoding::{alloc_byte_array, read_byte_array};
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

// ============================================================================
// Pure-Safe FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256
// ============================================================================

const SHA256_H0: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const SHA256_K: [u32; 64] = [
    0x428A_2F98,
    0x7137_4491,
    0xB5C0_FBCF,
    0xE9B5_DBA5,
    0x3956_C25B,
    0x59F1_11F1,
    0x923F_82A4,
    0xAB1C_5ED5,
    0xD807_AA98,
    0x1283_5B01,
    0x2431_85BE,
    0x550C_7DC3,
    0x72BE_5D74,
    0x80DE_B1FE,
    0x9BDC_06A7,
    0xC19B_F174,
    0xE49B_69C1,
    0xEFBE_4786,
    0x0FC1_9DC6,
    0x240C_A1CC,
    0x2DE9_2C6F,
    0x4A74_84AA,
    0x5CB0_A9DC,
    0x76F9_88DA,
    0x983E_5152,
    0xA831_C66D,
    0xB003_27C8,
    0xBF59_7FC7,
    0xC6E0_0BF3,
    0xD5A7_9147,
    0x06CA_6351,
    0x1429_2967,
    0x27B7_0A85,
    0x2E1B_2138,
    0x4D2C_6DFC,
    0x5338_0D13,
    0x650A_7354,
    0x766A_0ABB,
    0x81C2_C92E,
    0x9272_2C85,
    0xA2BF_E8A1,
    0xA81A_664B,
    0xC24B_8B70,
    0xC76C_51A3,
    0xD192_E819,
    0xD699_0624,
    0xF40E_3585,
    0x106A_A070,
    0x19A4_C116,
    0x1E37_6C08,
    0x2748_774C,
    0x34B0_BCB5,
    0x391C_0CB3,
    0x4ED8_AA4A,
    0x5B9C_CA4F,
    0x682E_6FF3,
    0x748F_82EE,
    0x78A5_636F,
    0x84C8_7814,
    0x8CC7_0208,
    0x90BE_FFFA,
    0xA450_6CEB,
    0xBEF9_A3F7,
    0xC671_78F2,
];

/// Computes a FIPS 180-4 SHA-256 digest over `data` in pure safe Rust.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = SHA256_H0;

    let full_blocks = data.len() / 64;
    for b in 0..full_blocks {
        let block = &data[b * 64..(b + 1) * 64];
        sha256_compress(&mut state, block);
    }

    // Merkle-Damgård padding: 0x80, zero pad to 56 mod 64, 64-bit big-endian bit length.
    let rem = &data[full_blocks * 64..];
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_len = if rem.len() < 56 { 64 } else { 128 };
    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[total_len - 8..total_len].copy_from_slice(&bit_len.to_be_bytes());

    sha256_compress(&mut state, &tail[..64]);
    if total_len == 128 {
        sha256_compress(&mut state, &tail[64..128]);
    }

    let mut digest = [0u8; 32];
    for (i, &word) in state.iter().enumerate() {
        digest[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

#[allow(clippy::many_single_char_names)]
fn sha256_compress(state: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Computes an RFC 2104 HMAC-SHA256 message authentication code in pure safe Rust.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner_input = Vec::with_capacity(64 + data.len());
    for &b in &k_block {
        inner_input.push(b ^ 0x36);
    }
    inner_input.extend_from_slice(data);
    let inner_hash = sha256(&inner_input);

    let mut outer_input = [0u8; 96];
    for i in 0..64 {
        outer_input[i] = k_block[i] ^ 0x5C;
    }
    outer_input[64..96].copy_from_slice(&inner_hash);
    sha256(&outer_input)
}

/// Constant-time byte slice equality matching `CryptographicOperations.FixedTimeEquals`.
pub fn fixed_time_equals(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

// ============================================================================
// Pure-Safe Entropy-Seeded SHA-256 CTR Random Bytes & Xoshiro256** / Knuth PRNG
// ============================================================================

static ENTROPY_COUNTER: AtomicU64 = AtomicU64::new(1);

fn fill_secure_random_bytes(out: &mut [u8]) {
    let mut offset = 0usize;
    while offset < out.len() {
        let ctr = ENTROPY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let rs1 = RandomState::new();
        let rs2 = RandomState::new();
        let mut h1 = rs1.build_hasher();
        h1.write_u64(ctr);
        let mut h2 = rs2.build_hasher();
        h2.write_u64(ctr.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0u128, |d| d.as_nanos());

        let mut seed_buf = [0u8; 40];
        seed_buf[0..8].copy_from_slice(&ctr.to_le_bytes());
        seed_buf[8..16].copy_from_slice(&h1.finish().to_le_bytes());
        seed_buf[16..24].copy_from_slice(&h2.finish().to_le_bytes());
        seed_buf[24..40].copy_from_slice(&nanos.to_le_bytes());

        let block = sha256(&seed_buf);
        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&block[..take]);
        offset += take;
    }
}

fn new_unseeded_xoshiro_state() -> [u64; 4] {
    let mut raw = [0u8; 32];
    fill_secure_random_bytes(&mut raw);
    let mut s = [
        u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]),
        u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]),
        u64::from_le_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]),
        u64::from_le_bytes([
            raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
        ]),
    ];
    if s == [0, 0, 0, 0] {
        s[0] = 0x9E37_79B9_7F4A_7C15;
    }
    s
}

fn xoshiro_next_u64(s: &mut [u64; 4]) -> u64 {
    let result = s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
    let t = s[1] << 17;
    s[2] ^= s[0];
    s[3] ^= s[1];
    s[1] ^= s[2];
    s[0] ^= s[3];
    s[2] ^= t;
    s[3] = s[3].rotate_left(45);
    result
}

/// Initializes a `.NET`-compatible Knuth subtractive generator (`Net5CompatSeedImpl`)
/// for deterministic `new Random(int seed)` instances.
fn new_seeded_random_state(seed: i32) -> RandomStateKind {
    const MSEED: i32 = 161_803_398;
    const MBIG: i32 = i32::MAX;

    let mut seed_array = vec![0i32; 56];
    let subtraction = if seed == i32::MIN {
        i32::MAX
    } else {
        seed.abs()
    };
    let mut mj = MSEED - subtraction;
    seed_array[55] = mj;
    let mut mk = 1i32;
    for i in 1..55 {
        let ii = (21 * i) % 55;
        seed_array[ii] = mk;
        mk = mj - mk;
        if mk < 0 {
            mk += MBIG;
        }
        mj = seed_array[ii];
    }
    for _ in 1..5 {
        for i in 1..56 {
            let mut n = i + 30;
            if n >= 55 {
                n -= 55;
            }
            seed_array[i] = seed_array[i].wrapping_sub(seed_array[1 + n]);
            if seed_array[i] < 0 {
                seed_array[i] = seed_array[i].wrapping_add(MBIG);
            }
        }
    }
    RandomStateKind::Seeded {
        seed_array,
        inext: 0,
        inextp: 21,
    }
}

fn knuth_internal_sample(seed_array: &mut [i32], inext: &mut usize, inextp: &mut usize) -> i32 {
    *inext += 1;
    if *inext >= 56 {
        *inext = 1;
    }
    *inextp += 1;
    if *inextp >= 56 {
        *inextp = 1;
    }
    let mut ret = seed_array[*inext] - seed_array[*inextp];
    if ret == i32::MAX {
        ret -= 1;
    }
    if ret < 0 {
        ret += i32::MAX;
    }
    seed_array[*inext] = ret;
    ret
}

fn shared_next_u64() -> u64 {
    let mut raw = [0u8; 8];
    fill_secure_random_bytes(&mut raw);
    u64::from_le_bytes(raw)
}

fn random_next_u64(kind: &mut RandomStateKind) -> u64 {
    match kind {
        RandomStateKind::Unseeded { state } => xoshiro_next_u64(state),
        RandomStateKind::Shared => shared_next_u64(),
        RandomStateKind::Seeded {
            seed_array,
            inext,
            inextp,
        } => {
            let hi = u64::from(knuth_internal_sample(seed_array, inext, inextp).cast_unsigned());
            let lo = u64::from(knuth_internal_sample(seed_array, inext, inextp).cast_unsigned());
            (hi << 33) | (lo << 2) ^ (hi >> 29)
        }
    }
}

fn random_next_double(kind: &mut RandomStateKind) -> f64 {
    match kind {
        RandomStateKind::Seeded {
            seed_array,
            inext,
            inextp,
        } => {
            let s = knuth_internal_sample(seed_array, inext, inextp);
            f64::from(s) * (1.0 / f64::from(i32::MAX))
        }
        RandomStateKind::Unseeded { .. } | RandomStateKind::Shared => {
            // 53-bit uniform double in [0.0, 1.0) matching .NET XoshiroImpl.
            #[allow(clippy::cast_precision_loss)]
            let bits = (random_next_u64(kind) >> 11) as f64;
            bits * (1.0 / 9_007_199_254_740_992.0_f64)
        }
    }
}

fn random_next_i32(kind: &mut RandomStateKind) -> i32 {
    match kind {
        RandomStateKind::Seeded {
            seed_array,
            inext,
            inextp,
        } => knuth_internal_sample(seed_array, inext, inextp),
        RandomStateKind::Unseeded { .. } | RandomStateKind::Shared => loop {
            #[allow(clippy::cast_possible_truncation)]
            let v = ((random_next_u64(kind) >> 33) as u32).cast_signed();
            if v < i32::MAX {
                return v;
            }
        },
    }
}

#[allow(clippy::cast_possible_truncation)]
fn random_next_i32_max(kind: &mut RandomStateKind, max_value: i32) -> i32 {
    if max_value <= 1 {
        return 0;
    }
    match kind {
        RandomStateKind::Seeded { .. } => (random_next_double(kind) * f64::from(max_value)) as i32,
        RandomStateKind::Unseeded { .. } | RandomStateKind::Shared => {
            let max_u64 = max_value.cast_unsigned();
            let v = (random_next_u64(kind) % u64::from(max_u64)) as u32;
            v.cast_signed()
        }
    }
}

#[allow(clippy::cast_possible_truncation)]
fn random_next_i32_range(kind: &mut RandomStateKind, min_value: i32, max_value: i32) -> i32 {
    if min_value == max_value {
        return min_value;
    }
    let range = i64::from(max_value) - i64::from(min_value);
    match kind {
        RandomStateKind::Seeded {
            seed_array,
            inext,
            inextp,
        } => {
            if range <= i64::from(i32::MAX) {
                let s = knuth_internal_sample(seed_array, inext, inextp);
                let d = f64::from(s) * (1.0 / f64::from(i32::MAX));
                #[allow(clippy::cast_precision_loss)]
                let off = (d * (range as f64)) as i32;
                min_value.wrapping_add(off)
            } else {
                let mut r = knuth_internal_sample(seed_array, inext, inextp);
                let neg = (knuth_internal_sample(seed_array, inext, inextp) & 1) == 0;
                if neg {
                    r = -r;
                }
                let mut d = f64::from(r);
                d += f64::from(i32::MAX - 1);
                d /= 2.0 * f64::from(i32::MAX - 1);
                #[allow(clippy::cast_precision_loss)]
                let val = (d * (range as f64)) as i64 + i64::from(min_value);
                val as i32
            }
        }
        RandomStateKind::Unseeded { .. } | RandomStateKind::Shared => {
            let span = range.cast_unsigned();
            let off = (random_next_u64(kind) % span).cast_signed();
            (i64::from(min_value) + off) as i32
        }
    }
}

fn random_fill_bytes(kind: &mut RandomStateKind, buf: &mut [u8]) {
    match kind {
        RandomStateKind::Seeded {
            seed_array,
            inext,
            inextp,
        } => {
            for b in buf.iter_mut() {
                #[allow(clippy::cast_possible_truncation)]
                {
                    *b = (knuth_internal_sample(seed_array, inext, inextp).cast_unsigned() & 0xFF)
                        as u8;
                }
            }
        }
        RandomStateKind::Unseeded { state } => {
            let mut i = 0usize;
            while i < buf.len() {
                let word = xoshiro_next_u64(state).to_le_bytes();
                let take = (buf.len() - i).min(8);
                buf[i..i + take].copy_from_slice(&word[..take]);
                i += take;
            }
        }
        RandomStateKind::Shared => fill_secure_random_bytes(buf),
    }
}

// ============================================================================
// Span / Array Byte Extraction Helpers
// ============================================================================

fn read_span_bytes(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<Vec<u8>> {
    let resolved = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match resolved {
        CoreValue::Null => Ok(Vec::new()),
        CoreValue::ObjectRef(r) => {
            let (_, _, _, backing, offset, length) = ctx.heap.span_info(r)?;
            if length == 0 {
                return Ok(Vec::new());
            }
            match backing {
                SpanBacking::Empty => Ok(Vec::new()),
                SpanBacking::Array(arr_ref) => {
                    let all = read_byte_array(ctx, arr_ref)?;
                    Ok(all[offset..offset + length].to_vec())
                }
                SpanBacking::String(_) => Err(ForgeError::runtime(
                    509,
                    "ReadOnlySpan<byte> cannot be backed by System.String",
                )),
            }
        }
        other => Err(ForgeError::runtime(
            509,
            format!("expected ReadOnlySpan<byte>, found {other}"),
        )),
    }
}

fn write_span_bytes(ctx: &mut CoreLibContext<'_>, span_val: CoreValue, bytes: &[u8]) -> Result<()> {
    let resolved = match span_val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    let CoreValue::ObjectRef(r) = resolved else {
        return Ok(());
    };
    let (_, _, _, backing, offset, length) = ctx.heap.span_info(r)?;
    if length == 0 {
        return Ok(());
    }
    if let SpanBacking::Array(arr_ref) = backing {
        let count = length.min(bytes.len());
        for (i, &b) in bytes[..count].iter().enumerate() {
            ctx.heap
                .set_array_element(arr_ref, offset + i, ManagedValue::I32(i32::from(b)))?;
        }
    }
    Ok(())
}

fn span_length(ctx: &CoreLibContext<'_>, span_val: CoreValue) -> Result<usize> {
    let resolved = match span_val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match resolved {
        CoreValue::Null => Ok(0),
        CoreValue::ObjectRef(r) => {
            let (_, _, _, _, _, length) = ctx.heap.span_info(r)?;
            Ok(length)
        }
        other => Err(ForgeError::runtime(
            509,
            format!("expected Span<byte>, found {other}"),
        )),
    }
}

// ============================================================================
// CoreLib Dispatch: SHA256, HMACSHA256, CryptographicOperations, RNG, Random
// ============================================================================

pub(crate) fn dispatch_sha256_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("HashData", [ElementType::SzArray(_)]) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = arg else {
                if arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'source')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("SHA256.HashData expected byte[], found {arg}"),
                ));
            };
            let raw = read_byte_array(ctx, arr_ref)?;
            let digest = sha256(&raw);
            let out_ref = alloc_byte_array(ctx, &digest, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        ("HashData", [ElementType::GenericInst { .. }]) => {
            let raw = read_span_bytes(ctx, require_arg(args, 0)?)?;
            let digest = sha256(&raw);
            let out_ref = alloc_byte_array(ctx, &digest, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        ("Create", []) => {
            ctx.maybe_gc(&roots)?;
            let h = ctx.heap.alloc_sha256()?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(h))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_hmac_sha256_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [] => {
            let mut key = vec![0u8; 64];
            fill_secure_random_bytes(&mut key);
            ctx.maybe_gc(&roots)?;
            let h = ctx.heap.alloc_hmac_sha256(key)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(h))))
        }
        [ElementType::SzArray(_)] => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = arg else {
                if arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'key')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("HMACSHA256..ctor(byte[]) expected byte[], found {arg}"),
                ));
            };
            let key = read_byte_array(ctx, arr_ref)?;
            ctx.maybe_gc(&roots)?;
            let h = ctx.heap.alloc_hmac_sha256(key)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(h))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_hmac_sha256_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("HashData", [ElementType::SzArray(_), ElementType::SzArray(_)]) => {
            let key_arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(key_ref) = key_arg else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'key')",
                ));
            };
            let src_arg = require_arg(args, 1)?;
            let CoreValue::ObjectRef(src_ref) = src_arg else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'source')",
                ));
            };
            let key = read_byte_array(ctx, key_ref)?;
            let src = read_byte_array(ctx, src_ref)?;
            let mac = hmac_sha256(&key, &src);
            let out_ref = alloc_byte_array(ctx, &mac, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        (
            "HashData",
            [
                ElementType::GenericInst { .. },
                ElementType::GenericInst { .. },
            ],
        ) => {
            let key = read_span_bytes(ctx, require_arg(args, 0)?)?;
            let src = read_span_bytes(ctx, require_arg(args, 1)?)?;
            let mac = hmac_sha256(&key, &src);
            let out_ref = alloc_byte_array(ctx, &mac, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_hash_algorithm_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(hash_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("HashAlgorithm::{method_name} expected object receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.as_slice()) {
        ("ComputeHash", [ElementType::SzArray(_)]) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = arg else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'buffer')",
                ));
            };
            let raw = read_byte_array(ctx, arr_ref)?;
            compute_hash_bytes(ctx, hash_ref, &raw, &roots)
        }
        ("ComputeHash", [ElementType::SzArray(_), ElementType::I4, ElementType::I4]) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = arg else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'buffer')",
                ));
            };
            let offset = require_arg(args, 1)?.expect_i32("HashAlgorithm.ComputeHash offset")?;
            let count = require_arg(args, 2)?.expect_i32("HashAlgorithm.ComputeHash count")?;
            let raw = read_byte_array(ctx, arr_ref)?;
            let Ok(off) = usize::try_from(offset) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Ok(cnt) = usize::try_from(count) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Some(end) = off.checked_add(cnt) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            };
            if end > raw.len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            compute_hash_bytes(ctx, hash_ref, &raw[off..end], &roots)
        }
        ("ComputeHash", [ElementType::Class(_)]) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(stream_ref) = arg else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'inputStream')",
                ));
            };
            let bytes = match crate::streams::read_all_from_managed_stream(ctx, stream_ref)? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            compute_hash_bytes(ctx, hash_ref, &bytes, &roots)
        }
        ("get_Key", []) => match ctx.heap.get(hash_ref)? {
            HeapObject::HmacSha256 { key, disposed } => {
                if *disposed {
                    return Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::ObjectDisposedException,
                    ));
                }
                let copy = key.clone();
                let arr_ref = alloc_byte_array(ctx, &copy, &roots)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                    arr_ref,
                ))))
            }
            other => Err(ForgeError::runtime(
                506,
                format!("expected HMACSHA256, found {}", other.runtime_type_id()),
            )),
        },
        ("get_HashSize", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(256)))),
        ("Dispose" | "Clear", []) => {
            dispose_crypto_object(ctx, hash_ref)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn compute_hash_bytes(
    ctx: &mut CoreLibContext<'_>,
    hash_ref: GcRef,
    data: &[u8],
    roots: &[GcRef],
) -> Result<CoreLibOutcome> {
    let digest = match ctx.heap.get(hash_ref)? {
        HeapObject::Sha256 { disposed } => {
            if *disposed {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                ));
            }
            sha256(data)
        }
        HeapObject::HmacSha256 { key, disposed } => {
            if *disposed {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                ));
            }
            hmac_sha256(key, data)
        }
        other => {
            return Err(ForgeError::runtime(
                506,
                format!("expected HashAlgorithm, found {}", other.runtime_type_id()),
            ));
        }
    };
    let arr_ref = alloc_byte_array(ctx, &digest, roots)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        arr_ref,
    ))))
}

/// Disposes a managed `SHA256`, `HMACSHA256`, or `RandomNumberGenerator` object.
pub(crate) fn dispose_crypto_object(ctx: &mut CoreLibContext<'_>, obj_ref: GcRef) -> Result<()> {
    match ctx.heap.get_mut(obj_ref)? {
        HeapObject::Sha256 { disposed } | HeapObject::RandomNumberGenerator { disposed } => {
            *disposed = true;
        }
        HeapObject::HmacSha256 { key, disposed } => {
            for b in key.iter_mut() {
                *b = 0;
            }
            *disposed = true;
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn dispatch_crypto_ops_static(
    ctx: &CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice()) {
        (
            "FixedTimeEquals",
            [
                ElementType::GenericInst { .. },
                ElementType::GenericInst { .. },
            ],
        ) => {
            let lhs = read_span_bytes(ctx, require_arg(args, 0)?)?;
            let rhs = read_span_bytes(ctx, require_arg(args, 1)?)?;
            let eq = fixed_time_equals(&lhs, &rhs);
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_rng_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("GetBytes", [ElementType::I4]) => {
            let count = require_arg(args, 0)?.expect_i32("RandomNumberGenerator.GetBytes(int)")?;
            let Ok(len) = usize::try_from(count) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let mut bytes = vec![0u8; len];
            fill_secure_random_bytes(&mut bytes);
            let arr_ref = alloc_byte_array(ctx, &bytes, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                arr_ref,
            ))))
        }
        ("Fill", [ElementType::GenericInst { .. }]) => {
            let span_arg = require_arg(args, 0)?;
            let len = span_length(ctx, span_arg)?;
            let mut bytes = vec![0u8; len];
            fill_secure_random_bytes(&mut bytes);
            write_span_bytes(ctx, span_arg, &bytes)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Create", []) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_rng()?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_rng_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(rng_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("RandomNumberGenerator::{method_name} requires object receiver"),
        ));
    };

    if matches!(method_name, "Dispose") && sig.params.is_empty() {
        dispose_crypto_object(ctx, rng_ref)?;
        return Ok(CoreLibOutcome::Returned(None));
    }

    if let HeapObject::RandomNumberGenerator { disposed: true } = ctx.heap.get(rng_ref)? {
        return Ok(CoreLibOutcome::throw(
            BuiltInExceptionKind::ObjectDisposedException,
        ));
    }

    match (method_name, sig.params.as_slice()) {
        ("GetBytes", [ElementType::SzArray(_)]) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = arg else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'data')",
                ));
            };
            let (_, len) = ctx.heap.array_info(arr_ref)?;
            let mut bytes = vec![0u8; len];
            fill_secure_random_bytes(&mut bytes);
            for (i, &b) in bytes.iter().enumerate() {
                ctx.heap
                    .set_array_element(arr_ref, i, ManagedValue::I32(i32::from(b)))?;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("GetBytes", [ElementType::SzArray(_), ElementType::I4, ElementType::I4]) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = arg else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'data')",
                ));
            };
            let offset = require_arg(args, 1)?.expect_i32("RNG.GetBytes offset")?;
            let count = require_arg(args, 2)?.expect_i32("RNG.GetBytes count")?;
            let (_, arr_len) = ctx.heap.array_info(arr_ref)?;
            let Ok(off) = usize::try_from(offset) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let Ok(cnt) = usize::try_from(count) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            if off.checked_add(cnt).is_none_or(|e| e > arr_len) {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            let mut bytes = vec![0u8; cnt];
            fill_secure_random_bytes(&mut bytes);
            for (i, &b) in bytes.iter().enumerate() {
                ctx.heap
                    .set_array_element(arr_ref, off + i, ManagedValue::I32(i32::from(b)))?;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("GetBytes", [ElementType::GenericInst { .. }]) => {
            let span_arg = require_arg(args, 0)?;
            let len = span_length(ctx, span_arg)?;
            let mut bytes = vec![0u8; len];
            fill_secure_random_bytes(&mut bytes);
            write_span_bytes(ctx, span_arg, &bytes)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_random_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [] => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_random(RandomStateKind::Unseeded {
                state: new_unseeded_xoshiro_state(),
            })?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        [ElementType::I4] => {
            let seed = require_arg(args, 0)?.expect_i32("Random..ctor(int)")?;
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_random(new_seeded_random_state(seed))?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_random_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    _args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match (method_name, sig.params.as_slice()) {
        ("get_Shared", []) => {
            ctx.maybe_gc(&[])?;
            let r = ctx.heap.alloc_random(RandomStateKind::Shared)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_random_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(rand_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("Random::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    match (method_name, sig.params.as_slice()) {
        ("Next", []) => match ctx.heap.get_mut(rand_ref)? {
            HeapObject::Random { kind } => {
                let v = random_next_i32(kind);
                Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(v))))
            }
            other => Err(ForgeError::runtime(
                506,
                format!("expected Random, found {}", other.runtime_type_id()),
            )),
        },
        ("Next", [ElementType::I4]) => {
            let max_val = require_arg(args, 0)?.expect_i32("Random.Next(int)")?;
            if max_val < 0 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            match ctx.heap.get_mut(rand_ref)? {
                HeapObject::Random { kind } => {
                    let v = random_next_i32_max(kind, max_val);
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(v))))
                }
                other => Err(ForgeError::runtime(
                    506,
                    format!("expected Random, found {}", other.runtime_type_id()),
                )),
            }
        }
        ("Next", [ElementType::I4, ElementType::I4]) => {
            let min_val = require_arg(args, 0)?.expect_i32("Random.Next(int, int)")?;
            let max_val = require_arg(args, 1)?.expect_i32("Random.Next(int, int)")?;
            if min_val > max_val {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            match ctx.heap.get_mut(rand_ref)? {
                HeapObject::Random { kind } => {
                    let v = random_next_i32_range(kind, min_val, max_val);
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(v))))
                }
                other => Err(ForgeError::runtime(
                    506,
                    format!("expected Random, found {}", other.runtime_type_id()),
                )),
            }
        }
        ("NextDouble", []) => match ctx.heap.get_mut(rand_ref)? {
            HeapObject::Random { kind } => {
                let v = random_next_double(kind);
                Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f64(v))))
            }
            other => Err(ForgeError::runtime(
                506,
                format!("expected Random, found {}", other.runtime_type_id()),
            )),
        },
        ("NextSingle", []) => match ctx.heap.get_mut(rand_ref)? {
            HeapObject::Random { kind } => {
                #[allow(clippy::cast_possible_truncation)]
                let v = random_next_double(kind) as f32;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::from_f32(v))))
            }
            other => Err(ForgeError::runtime(
                506,
                format!("expected Random, found {}", other.runtime_type_id()),
            )),
        },
        ("NextBytes", [ElementType::SzArray(_)]) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = arg else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'buffer')",
                ));
            };
            let (_, len) = ctx.heap.array_info(arr_ref)?;
            let mut bytes = vec![0u8; len];
            match ctx.heap.get_mut(rand_ref)? {
                HeapObject::Random { kind } => random_fill_bytes(kind, &mut bytes),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected Random, found {}", other.runtime_type_id()),
                    ));
                }
            }
            for (i, &b) in bytes.iter().enumerate() {
                ctx.heap
                    .set_array_element(arr_ref, i, ManagedValue::I32(i32::from(b)))?;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("NextBytes", [ElementType::GenericInst { .. }]) => {
            let span_arg = require_arg(args, 0)?;
            let len = span_length(ctx, span_arg)?;
            let mut bytes = vec![0u8; len];
            match ctx.heap.get_mut(rand_ref)? {
                HeapObject::Random { kind } => random_fill_bytes(kind, &mut bytes),
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected Random, found {}", other.runtime_type_id()),
                    ));
                }
            }
            write_span_bytes(ctx, span_arg, &bytes)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
