//! Pure-safe `System.Security.Cryptography` (`SHA256`, `SHA384`, `SHA512`,
//! `HMACSHA256`, `HMACSHA384`, `HMACSHA512`, `Rfc2898DeriveBytes`, `HKDF`,
//! `CryptographicOperations`, `RandomNumberGenerator`) and `System.Random`
//! BCL intrinsics (`#![forbid(unsafe_code)]`).
//!
//! # Cryptographic Randomness (`F-14`)
//!
//! All `RandomNumberGenerator` overloads and default parameterless `HMACSHA*`
//! key generators delegate exclusively to the shared fail-closed OS CSPRNG in
//! [`forge_foundation::fill_os_random_bytes`] (via [`forge_foundation::EntropySource`]).
//! There is zero fallback to `RandomState`, wall-clock timestamps, counters, or
//! hash-DRBG mixing on entropy failure. Non-cryptographic `System.Random`
//! (`new Random()`, `new Random(int)`, `Random.Shared`) remains strictly
//! separate from `RandomNumberGenerator`.
//!
//! # Secret Buffer Zeroization (`F-18`)
//!
//! Temporary Rust-side secret-bearing buffers (HMAC key blocks, `ipad`/`opad`
//! staging buffers, intermediate inner hashes, SHA compression schedules/states
//! when invoked over keyed material, PBKDF2 `U`/`T`/output scratch buffers,
//! HKDF `PRK`/`T`/output scratch buffers, and temporary CSPRNG staging slices)
//! are wrapped in [`zeroize::Zeroizing`], which issues volatile zero writes on
//! drop to inhibit dead-store elimination of those Rust buffers. This provides
//! best-effort Rust heap/stack hygiene and does **not** claim elimination of
//! CPU registers, OS swap/pagefile copies, or managed GC heap arrays.

use std::sync::Mutex;

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{EntropySource, ForgeError, OsEntropySource, Result};
use forge_gc::{
    ArrayElementKind, GcRef, HeapObject, ManagedValue, RandomStateKind, SpanBacking, TypeId,
};
use forge_metadata::{ElementType, MethodSig};
use zeroize::{Zeroize, Zeroizing};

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
    let mut state = Zeroizing::new(SHA256_H0);

    let full_blocks = data.len() / 64;
    for b in 0..full_blocks {
        let block = &data[b * 64..(b + 1) * 64];
        sha256_compress(&mut state, block);
    }

    // Merkle-Damgård padding: 0x80, zero pad to 56 mod 64, 64-bit big-endian bit length.
    let rem = &data[full_blocks * 64..];
    let mut tail = Zeroizing::new([0u8; 128]);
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
    let mut w = Zeroizing::new([0u32; 64]);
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
    let mut k_block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let hashed = Zeroizing::new(sha256(key));
        k_block[..32].copy_from_slice(&hashed[..]);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner_input = Zeroizing::new(Vec::with_capacity(64 + data.len()));
    for &b in k_block.iter() {
        inner_input.push(b ^ 0x36);
    }
    inner_input.extend_from_slice(data);
    let inner_hash = Zeroizing::new(sha256(&inner_input));

    let mut outer_input = Zeroizing::new([0u8; 96]);
    for i in 0..64 {
        outer_input[i] = k_block[i] ^ 0x5C;
    }
    outer_input[64..96].copy_from_slice(&inner_hash[..]);
    sha256(&outer_input[..])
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
// Pure-Safe FIPS 180-4 SHA-384 / SHA-512, RFC 2104 HMAC-SHA384/512,
// RFC 2898 PBKDF2, and RFC 5869 HKDF
// ============================================================================

const SHA512_H0: [u64; 8] = [
    0x6A09_E667_F3BC_C908,
    0xBB67_AE85_84CA_A73B,
    0x3C6E_F372_FE94_F82B,
    0xA54F_F53A_5F1D_36F1,
    0x510E_527F_ADE6_82D1,
    0x9B05_688C_2B3E_6C1F,
    0x1F83_D9AB_FB41_BD6B,
    0x5BE0_CD19_137E_2179,
];

const SHA384_H0: [u64; 8] = [
    0xCBBB_9D5D_C105_9ED8,
    0x629A_292A_367C_D507,
    0x9159_015A_3070_DD17,
    0x152F_ECD8_F70E_5939,
    0x6733_2667_FFC0_0B31,
    0x8EB4_4A87_6858_1511,
    0xDB0C_2E0D_64F9_8FA7,
    0x47B5_481D_BEFA_4FA4,
];

const SHA512_K: [u64; 80] = [
    0x428A_2F98_D728_AE22,
    0x7137_4491_23EF_65CD,
    0xB5C0_FBCF_EC4D_3B2F,
    0xE9B5_DBA5_8189_DBBC,
    0x3956_C25B_F348_B538,
    0x59F1_11F1_B605_D019,
    0x923F_82A4_AF19_4F9B,
    0xAB1C_5ED5_DA6D_8118,
    0xD807_AA98_A303_0242,
    0x1283_5B01_4570_6FBE,
    0x2431_85BE_4EE4_B28C,
    0x550C_7DC3_D5FF_B4E2,
    0x72BE_5D74_F27B_896F,
    0x80DE_B1FE_3B16_96B1,
    0x9BDC_06A7_25C7_1235,
    0xC19B_F174_CF69_2694,
    0xE49B_69C1_9EF1_4AD2,
    0xEFBE_4786_384F_25E3,
    0x0FC1_9DC6_8B8C_D5B5,
    0x240C_A1CC_77AC_9C65,
    0x2DE9_2C6F_592B_0275,
    0x4A74_84AA_6EA6_E483,
    0x5CB0_A9DC_BD41_FBD4,
    0x76F9_88DA_8311_53B5,
    0x983E_5152_EE66_DFAB,
    0xA831_C66D_2DB4_3210,
    0xB003_27C8_98FB_213F,
    0xBF59_7FC7_BEEF_0EE4,
    0xC6E0_0BF3_3DA8_8FC2,
    0xD5A7_9147_930A_A725,
    0x06CA_6351_E003_826F,
    0x1429_2967_0A0E_6E70,
    0x27B7_0A85_46D2_2FFC,
    0x2E1B_2138_5C26_C926,
    0x4D2C_6DFC_5AC4_2AED,
    0x5338_0D13_9D95_B3DF,
    0x650A_7354_8BAF_63DE,
    0x766A_0ABB_3C77_B2A8,
    0x81C2_C92E_47ED_AEE6,
    0x9272_2C85_1482_353B,
    0xA2BF_E8A1_4CF1_0364,
    0xA81A_664B_BC42_3001,
    0xC24B_8B70_D0F8_9791,
    0xC76C_51A3_0654_BE30,
    0xD192_E819_D6EF_5218,
    0xD699_0624_5565_A910,
    0xF40E_3585_5771_202A,
    0x106A_A070_32BB_D1B8,
    0x19A4_C116_B8D2_D0C8,
    0x1E37_6C08_5141_AB53,
    0x2748_774C_DF8E_EB99,
    0x34B0_BCB5_E19B_48A8,
    0x391C_0CB3_C5C9_5A63,
    0x4ED8_AA4A_E341_8ACB,
    0x5B9C_CA4F_7763_E373,
    0x682E_6FF3_D6B2_B8A3,
    0x748F_82EE_5DEF_B2FC,
    0x78A5_636F_4317_2F60,
    0x84C8_7814_A1F0_AB72,
    0x8CC7_0208_1A64_39EC,
    0x90BE_FFFA_2363_1E28,
    0xA450_6CEB_DE82_BDE9,
    0xBEF9_A3F7_B2C6_7915,
    0xC671_78F2_E372_532B,
    0xCA27_3ECE_EA26_619C,
    0xD186_B8C7_21C0_C207,
    0xEADA_7DD6_CDE0_EB1E,
    0xF57D_4F7F_EE6E_D178,
    0x06F0_67AA_7217_6FBA,
    0x0A63_7DC5_A2C8_98A6,
    0x113F_9804_BEF9_0DAE,
    0x1B71_0B35_131C_471B,
    0x28DB_77F5_2304_7D84,
    0x32CA_AB7B_40C7_2493,
    0x3C9E_BE0A_15C9_BEBC,
    0x431D_67C4_9C10_0D4C,
    0x4CC5_D4BE_CB3E_42B6,
    0x597F_299C_FC65_7E2A,
    0x5FCB_6FAB_3AD6_FAEC,
    0x6C44_198C_4A47_5817,
];

#[allow(clippy::many_single_char_names)]
fn sha512_compress(state: &mut [u64; 8], block: &[u8]) {
    let mut w = Zeroizing::new([0u64; 80]);
    for (i, slot) in w.iter_mut().take(16).enumerate() {
        let base = i * 8;
        *slot = u64::from_be_bytes([
            block[base],
            block[base + 1],
            block[base + 2],
            block[base + 3],
            block[base + 4],
            block[base + 5],
            block[base + 6],
            block[base + 7],
        ]);
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA512_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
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

fn sha512_family(init: [u64; 8], data: &[u8]) -> Zeroizing<[u64; 8]> {
    let mut state = Zeroizing::new(init);
    let full_blocks = data.len() / 128;
    for b in 0..full_blocks {
        sha512_compress(&mut state, &data[b * 128..(b + 1) * 128]);
    }

    let rem = &data[full_blocks * 128..];
    let mut tail = Zeroizing::new([0u8; 256]);
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_len = if rem.len() < 112 { 128 } else { 256 };
    let bit_len = u128::from(data.len() as u64).wrapping_mul(8);
    tail[total_len - 16..total_len].copy_from_slice(&bit_len.to_be_bytes());

    sha512_compress(&mut state, &tail[..128]);
    if total_len == 256 {
        sha512_compress(&mut state, &tail[128..256]);
    }
    state
}

/// Computes a FIPS 180-4 SHA-384 digest over `data` in pure safe Rust.
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let state = sha512_family(SHA384_H0, data);
    let mut digest = [0u8; 48];
    for (i, &word) in state.iter().take(6).enumerate() {
        digest[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

/// Computes a FIPS 180-4 SHA-512 digest over `data` in pure safe Rust.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let state = sha512_family(SHA512_H0, data);
    let mut digest = [0u8; 64];
    for (i, &word) in state.iter().enumerate() {
        digest[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

/// Computes an RFC 2104 HMAC-SHA384 message authentication code in pure safe Rust.
pub fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
    let mut k_block = Zeroizing::new([0u8; 128]);
    if key.len() > 128 {
        let hashed = Zeroizing::new(sha384(key));
        k_block[..48].copy_from_slice(&hashed[..]);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner_input = Zeroizing::new(Vec::with_capacity(128 + data.len()));
    for &b in k_block.iter() {
        inner_input.push(b ^ 0x36);
    }
    inner_input.extend_from_slice(data);
    let inner_hash = Zeroizing::new(sha384(&inner_input));

    let mut outer_input = Zeroizing::new([0u8; 176]);
    for i in 0..128 {
        outer_input[i] = k_block[i] ^ 0x5C;
    }
    outer_input[128..176].copy_from_slice(&inner_hash[..]);
    sha384(&outer_input[..])
}

/// Computes an RFC 2104 HMAC-SHA512 message authentication code in pure safe Rust.
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut k_block = Zeroizing::new([0u8; 128]);
    if key.len() > 128 {
        let hashed = Zeroizing::new(sha512(key));
        k_block[..64].copy_from_slice(&hashed[..]);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner_input = Zeroizing::new(Vec::with_capacity(128 + data.len()));
    for &b in k_block.iter() {
        inner_input.push(b ^ 0x36);
    }
    inner_input.extend_from_slice(data);
    let inner_hash = Zeroizing::new(sha512(&inner_input));

    let mut outer_input = Zeroizing::new([0u8; 192]);
    for i in 0..128 {
        outer_input[i] = k_block[i] ^ 0x5C;
    }
    outer_input[128..192].copy_from_slice(&inner_hash[..]);
    sha512(&outer_input[..])
}

/// Supported FIPS hash algorithms for PBKDF2 and HKDF key derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CryptoHashKind {
    /// FIPS 180-4 SHA-256 (32-byte digest).
    Sha256,
    /// FIPS 180-4 SHA-384 (48-byte digest).
    Sha384,
    /// FIPS 180-4 SHA-512 (64-byte digest).
    Sha512,
}

impl CryptoHashKind {
    /// Parses a `.NET` `HashAlgorithmName.Name` string (`"SHA256"`, `"SHA384"`, `"SHA512"`).
    pub fn from_name(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("SHA256") {
            Some(Self::Sha256)
        } else if name.eq_ignore_ascii_case("SHA384") {
            Some(Self::Sha384)
        } else if name.eq_ignore_ascii_case("SHA512") {
            Some(Self::Sha512)
        } else {
            None
        }
    }

    /// Digest length in bytes (`HashLen`).
    pub const fn hash_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// Computes HMAC with this algorithm.
    pub fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => hmac_sha256(key, data).to_vec(),
            Self::Sha384 => hmac_sha384(key, data).to_vec(),
            Self::Sha512 => hmac_sha512(key, data).to_vec(),
        }
    }
}

/// Fallible helper reserving a zero-initialized temporary byte buffer strictly within
/// `max_bytes` using [`Vec::try_reserve_exact`] (`F-12`).
fn try_alloc_zeroed_bytes(
    len: usize,
    max_bytes: usize,
    op: &str,
) -> core::result::Result<Vec<u8>, CoreLibOutcome> {
    if len > max_bytes {
        return Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::OutOfMemoryException,
            format!("{op}: requested {len} bytes exceeds configured limit ({max_bytes} bytes)."),
        ));
    }
    let mut buf = Vec::new();
    if buf.try_reserve_exact(len).is_err() {
        return Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::OutOfMemoryException,
            format!("{op}: failed to reserve {len} bytes."),
        ));
    }
    buf.resize(len, 0u8);
    Ok(buf)
}

/// Fallible helper reserving a typed temporary `Vec<T>` strictly within both element-count
/// and byte-count limits using [`Vec::try_reserve_exact`] (`F-12`).
fn try_reserve_temp_vec<T>(
    len: usize,
    max_elements: usize,
    max_temp_bytes: usize,
    op: &str,
) -> core::result::Result<Vec<T>, CoreLibOutcome> {
    if len > max_elements {
        return Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::OutOfMemoryException,
            format!(
                "{op}: requested {len} elements exceeds configured limit ({max_elements} elements)."
            ),
        ));
    }
    let Some(byte_len) = len.checked_mul(size_of::<T>()) else {
        return Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::OutOfMemoryException,
            format!("{op}: requested byte size overflows platform usize."),
        ));
    };
    if byte_len > max_temp_bytes {
        return Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::OutOfMemoryException,
            format!(
                "{op}: requested temporary buffer of {byte_len} bytes exceeds configured limit ({max_temp_bytes} bytes)."
            ),
        ));
    }
    let mut buf = Vec::new();
    if buf.try_reserve_exact(len).is_err() {
        return Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::OutOfMemoryException,
            format!("{op}: failed to reserve temporary buffer for {len} elements."),
        ));
    }
    Ok(buf)
}

/// Validates a cryptographic output byte length against configured limits (`F-12`).
pub(crate) fn validate_crypto_output_len(
    ctx: &CoreLibContext<'_>,
    len: usize,
    op: &str,
) -> core::result::Result<(), CoreLibOutcome> {
    let limits = ctx.resource_limits();
    let effective_max = limits
        .max_crypto_output_bytes
        .min(limits.max_temp_alloc_bytes)
        .min(limits.max_array_elements);
    if len > effective_max {
        return Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::OutOfMemoryException,
            format!(
                "{op}: requested {len} bytes exceeds configured cryptographic output limit ({effective_max} bytes)."
            ),
        ));
    }
    Ok(())
}

/// Fallible PBKDF2 derivation using [`Vec::try_reserve_exact`] (`F-12`) with
/// [`Zeroizing`] intermediate and scratch output buffers (`F-18`).
fn try_pbkdf2(
    alg: CryptoHashKind,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    output_len: usize,
) -> core::result::Result<Zeroizing<Vec<u8>>, CoreLibOutcome> {
    if output_len == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let h_len = alg.hash_len();
    let block_count = output_len.div_ceil(h_len);
    let mut out = Zeroizing::new(Vec::new());
    if out.try_reserve_exact(output_len).is_err() {
        return Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::OutOfMemoryException,
            format!("PBKDF2: failed to reserve {output_len} output bytes."),
        ));
    }
    let mut salt_block = Zeroizing::new(Vec::new());
    let Some(salt_cap) = salt.len().checked_add(4) else {
        return Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::OutOfMemoryException,
            "PBKDF2: salt buffer length overflow.",
        ));
    };
    if salt_block.try_reserve_exact(salt_cap).is_err() {
        return Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::OutOfMemoryException,
            "PBKDF2: failed to reserve salt scratch buffer.",
        ));
    }
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&[0u8; 4]);

    for block_idx in 1..=block_count {
        #[allow(clippy::cast_possible_truncation)]
        let be = (block_idx as u32).to_be_bytes();
        let salt_len = salt.len();
        salt_block[salt_len..salt_len + 4].copy_from_slice(&be);

        let mut u = Zeroizing::new(alg.hmac(password, &salt_block));
        let mut t = Zeroizing::new(u.to_vec());
        for _ in 1..iterations {
            u = Zeroizing::new(alg.hmac(password, &u));
            for (ti, &ui) in t.iter_mut().zip(u.iter()) {
                *ti ^= ui;
            }
        }
        let take = (output_len - out.len()).min(h_len);
        out.extend_from_slice(&t[..take]);
    }
    Ok(out)
}

/// Derives a key using RFC 2898 PBKDF2-HMAC with `alg` (`SHA256`, `SHA384`, or `SHA512`).
pub fn pbkdf2(
    alg: CryptoHashKind,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    output_len: usize,
) -> Vec<u8> {
    if output_len == 0 {
        return Vec::new();
    }
    let h_len = alg.hash_len();
    let block_count = output_len.div_ceil(h_len);
    let mut out = Vec::with_capacity(output_len);
    let mut salt_block = Zeroizing::new(Vec::with_capacity(salt.len() + 4));
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&[0u8; 4]);

    for block_idx in 1..=block_count {
        #[allow(clippy::cast_possible_truncation)]
        let be = (block_idx as u32).to_be_bytes();
        let salt_len = salt.len();
        salt_block[salt_len..salt_len + 4].copy_from_slice(&be);

        let mut u = Zeroizing::new(alg.hmac(password, &salt_block));
        let mut t = Zeroizing::new(u.to_vec());
        for _ in 1..iterations {
            u = Zeroizing::new(alg.hmac(password, &u));
            for (ti, &ui) in t.iter_mut().zip(u.iter()) {
                *ti ^= ui;
            }
        }
        let take = (output_len - out.len()).min(h_len);
        out.extend_from_slice(&t[..take]);
    }
    out
}

/// RFC 5869 `HKDF-Extract(salt, ikm)` producing a pseudorandom key (`PRK`) of `alg.hash_len()` bytes.
pub fn hkdf_extract(alg: CryptoHashKind, ikm: &[u8], salt: Option<&[u8]>) -> Vec<u8> {
    let salt_bytes = salt.unwrap_or(&[]);
    alg.hmac(salt_bytes, ikm)
}

/// RFC 5869 `HKDF-Expand(prk, info, L)` deriving `output_len` bytes from `prk`.
///
/// # Errors
///
/// Returns `Err(BuiltInExceptionKind)` matching `.NET 10` (`ArgumentException` when
/// `prk.len() < hash_len`, `ArgumentOutOfRangeException` when `output_len == 0` or
/// `output_len > 255 * hash_len`).
pub fn hkdf_expand(
    alg: CryptoHashKind,
    prk: &[u8],
    output_len: usize,
    info: Option<&[u8]>,
) -> core::result::Result<Vec<u8>, BuiltInExceptionKind> {
    let h_len = alg.hash_len();
    if prk.len() < h_len {
        return Err(BuiltInExceptionKind::ArgumentException);
    }
    if output_len == 0 || output_len > 255 * h_len {
        return Err(BuiltInExceptionKind::ArgumentOutOfRangeException);
    }
    let info_bytes = info.unwrap_or(&[]);
    let n = output_len.div_ceil(h_len);
    let mut okm = Vec::new();
    if okm.try_reserve_exact(output_len).is_err() {
        return Err(BuiltInExceptionKind::OutOfMemoryException);
    }
    let mut prev: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    let Some(buf_cap) = h_len
        .checked_add(info_bytes.len())
        .and_then(|v| v.checked_add(1))
    else {
        return Err(BuiltInExceptionKind::OutOfMemoryException);
    };
    if buf.try_reserve_exact(buf_cap).is_err() {
        return Err(BuiltInExceptionKind::OutOfMemoryException);
    }

    for i in 1..=n {
        buf.clear();
        buf.extend_from_slice(&prev);
        buf.extend_from_slice(info_bytes);
        #[allow(clippy::cast_possible_truncation)]
        buf.push(i as u8);
        prev = Zeroizing::new(alg.hmac(prk, &buf));
        let take = (output_len - okm.len()).min(h_len);
        okm.extend_from_slice(&prev[..take]);
    }
    Ok(okm)
}

/// RFC 5869 `HKDF.DeriveKey` (`Extract` followed by `Expand`).
///
/// # Errors
///
/// Returns `Err(BuiltInExceptionKind::ArgumentOutOfRangeException)` if `output_len == 0` or
/// `output_len > 255 * alg.hash_len()`.
pub fn hkdf_derive_key(
    alg: CryptoHashKind,
    ikm: &[u8],
    output_len: usize,
    salt: Option<&[u8]>,
    info: Option<&[u8]>,
) -> core::result::Result<Vec<u8>, BuiltInExceptionKind> {
    let prk = Zeroizing::new(hkdf_extract(alg, ikm, salt));
    hkdf_expand(alg, &prk, output_len, info)
}

// ============================================================================
// Fail-Closed OS CSPRNG (`F-14`) & Separate Non-Cryptographic `System.Random`
// ============================================================================

/// Fills `out` with cryptographically secure random bytes from the shared
/// operating-system CSPRNG ([`forge_foundation::fill_os_random_bytes`]).
///
/// # Errors
///
/// Fails closed with a structured [`ForgeError`]
/// ([`forge_foundation::ERR_OS_ENTROPY_FAILED`]) if the OS CSPRNG fails.
/// Never falls back to `RandomState`, timestamps, counters, or hashes.
pub fn fill_secure_random_bytes(out: &mut [u8]) -> Result<()> {
    fill_secure_random_bytes_with_entropy(out, &OsEntropySource)
}

/// Fills `out` with cryptographically secure random bytes from `entropy`.
///
/// # Errors
///
/// Fails closed with the structured [`ForgeError`] returned by `entropy`.
/// An empty slice succeeds immediately without querying the entropy source.
pub fn fill_secure_random_bytes_with_entropy(
    out: &mut [u8],
    entropy: &dyn EntropySource,
) -> Result<()> {
    if out.is_empty() {
        return Ok(());
    }
    entropy.fill_bytes(out)
}

/// Unbiased uniform `i32` in `[from_inclusive, to_exclusive)` drawn exclusively
/// from `entropy` using rejection sampling (`RandomNumberGenerator.GetInt32`).
fn rng_get_int32_range(
    from_inclusive: i32,
    to_exclusive: i32,
    entropy: &dyn EntropySource,
) -> Result<i32> {
    let span = to_exclusive.wrapping_sub(from_inclusive).cast_unsigned();
    let range = span - 1;
    if range == 0 {
        return Ok(from_inclusive);
    }
    let mut mask = range;
    mask |= mask >> 1;
    mask |= mask >> 2;
    mask |= mask >> 4;
    mask |= mask >> 8;
    mask |= mask >> 16;
    loop {
        let mut raw = Zeroizing::new([0u8; 4]);
        fill_secure_random_bytes_with_entropy(&mut raw[..], entropy)?;
        let candidate = u32::from_le_bytes(*raw) & mask;
        if candidate <= range {
            return Ok(from_inclusive.wrapping_add(candidate.cast_signed()));
        }
    }
}

/// Non-cryptographic shared `Xoshiro256**` PRNG backing `System.Random.Shared`.
/// Kept strictly separate from `System.Security.Cryptography.RandomNumberGenerator`.
static SHARED_RANDOM_STATE: Mutex<Option<[u64; 4]>> = Mutex::new(None);

fn new_unseeded_xoshiro_state(entropy: &dyn EntropySource) -> Result<[u64; 4]> {
    let mut raw = Zeroizing::new([0u8; 32]);
    fill_secure_random_bytes_with_entropy(&mut raw[..], entropy)?;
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
    Ok(s)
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

fn shared_next_u64() -> Result<u64> {
    let mut guard = match SHARED_RANDOM_STATE.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let state = if let Some(s) = guard.as_mut() {
        s
    } else {
        let seeded = new_unseeded_xoshiro_state(&OsEntropySource)?;
        guard.insert(seeded)
    };
    Ok(xoshiro_next_u64(state))
}

fn random_next_u64(kind: &mut RandomStateKind) -> Result<u64> {
    match kind {
        RandomStateKind::Unseeded { state } => Ok(xoshiro_next_u64(state)),
        RandomStateKind::Shared => shared_next_u64(),
        RandomStateKind::Seeded {
            seed_array,
            inext,
            inextp,
        } => {
            let hi = u64::from(knuth_internal_sample(seed_array, inext, inextp).cast_unsigned());
            let lo = u64::from(knuth_internal_sample(seed_array, inext, inextp).cast_unsigned());
            Ok((hi << 33) | (lo << 2) ^ (hi >> 29))
        }
    }
}

fn random_next_double(kind: &mut RandomStateKind) -> Result<f64> {
    match kind {
        RandomStateKind::Seeded {
            seed_array,
            inext,
            inextp,
        } => {
            let s = knuth_internal_sample(seed_array, inext, inextp);
            Ok(f64::from(s) * (1.0 / f64::from(i32::MAX)))
        }
        RandomStateKind::Unseeded { .. } | RandomStateKind::Shared => {
            // 53-bit uniform double in [0.0, 1.0) matching .NET XoshiroImpl.
            #[allow(clippy::cast_precision_loss)]
            let bits = (random_next_u64(kind)? >> 11) as f64;
            Ok(bits * (1.0 / 9_007_199_254_740_992.0_f64))
        }
    }
}

fn random_next_i32(kind: &mut RandomStateKind) -> Result<i32> {
    match kind {
        RandomStateKind::Seeded {
            seed_array,
            inext,
            inextp,
        } => Ok(knuth_internal_sample(seed_array, inext, inextp)),
        RandomStateKind::Unseeded { .. } | RandomStateKind::Shared => loop {
            #[allow(clippy::cast_possible_truncation)]
            let v = ((random_next_u64(kind)? >> 33) as u32).cast_signed();
            if v < i32::MAX {
                return Ok(v);
            }
        },
    }
}

#[allow(clippy::cast_possible_truncation)]
fn random_next_i32_max(kind: &mut RandomStateKind, max_value: i32) -> Result<i32> {
    if max_value <= 1 {
        return Ok(0);
    }
    match kind {
        RandomStateKind::Seeded { .. } => {
            Ok((random_next_double(kind)? * f64::from(max_value)) as i32)
        }
        RandomStateKind::Unseeded { .. } | RandomStateKind::Shared => {
            let max_u64 = max_value.cast_unsigned();
            let v = (random_next_u64(kind)? % u64::from(max_u64)) as u32;
            Ok(v.cast_signed())
        }
    }
}

#[allow(clippy::cast_possible_truncation)]
fn random_next_i32_range(
    kind: &mut RandomStateKind,
    min_value: i32,
    max_value: i32,
) -> Result<i32> {
    if min_value == max_value {
        return Ok(min_value);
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
                Ok(min_value.wrapping_add(off))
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
                Ok(val as i32)
            }
        }
        RandomStateKind::Unseeded { .. } | RandomStateKind::Shared => {
            let span = range.cast_unsigned();
            let off = (random_next_u64(kind)? % span).cast_signed();
            Ok((i64::from(min_value) + off) as i32)
        }
    }
}

fn random_fill_bytes(kind: &mut RandomStateKind, buf: &mut [u8]) -> Result<()> {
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
            Ok(())
        }
        RandomStateKind::Unseeded { state } => {
            let mut i = 0usize;
            while i < buf.len() {
                let word = xoshiro_next_u64(state).to_le_bytes();
                let take = (buf.len() - i).min(8);
                buf[i..i + take].copy_from_slice(&word[..take]);
                i += take;
            }
            Ok(())
        }
        RandomStateKind::Shared => {
            let mut i = 0usize;
            while i < buf.len() {
                let word = shared_next_u64()?.to_le_bytes();
                let take = (buf.len() - i).min(8);
                buf[i..i + take].copy_from_slice(&word[..take]);
                i += take;
            }
            Ok(())
        }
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
            let mut key = Zeroizing::new(vec![0u8; 64]);
            fill_secure_random_bytes_with_entropy(&mut key, ctx.entropy_source())?;
            ctx.maybe_gc(&roots)?;
            let h = ctx.heap.alloc_hmac_sha256(key.to_vec())?;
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
            let key = Zeroizing::new(read_byte_array(ctx, key_ref)?);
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
            let key = Zeroizing::new(read_span_bytes(ctx, require_arg(args, 0)?)?);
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
            HeapObject::HmacSha256 { key, disposed }
            | HeapObject::HmacSha384 { key, disposed }
            | HeapObject::HmacSha512 { key, disposed } => {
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
                format!("expected HMAC, found {}", other.runtime_type_id()),
            )),
        },
        ("get_HashSize", []) => {
            let bits = match ctx.heap.get(hash_ref)? {
                HeapObject::Sha256 { .. } | HeapObject::HmacSha256 { .. } => 256,
                HeapObject::Sha384 { .. } | HeapObject::HmacSha384 { .. } => 384,
                HeapObject::Sha512 { .. } | HeapObject::HmacSha512 { .. } => 512,
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!("expected HashAlgorithm, found {}", other.runtime_type_id()),
                    ));
                }
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(bits))))
        }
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
    let digest: Vec<u8> = match ctx.heap.get(hash_ref)? {
        HeapObject::Sha256 { disposed } => {
            if *disposed {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                ));
            }
            sha256(data).to_vec()
        }
        HeapObject::Sha384 { disposed } => {
            if *disposed {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                ));
            }
            sha384(data).to_vec()
        }
        HeapObject::Sha512 { disposed } => {
            if *disposed {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                ));
            }
            sha512(data).to_vec()
        }
        HeapObject::HmacSha256 { key, disposed } => {
            if *disposed {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                ));
            }
            hmac_sha256(key, data).to_vec()
        }
        HeapObject::HmacSha384 { key, disposed } => {
            if *disposed {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                ));
            }
            hmac_sha384(key, data).to_vec()
        }
        HeapObject::HmacSha512 { key, disposed } => {
            if *disposed {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ObjectDisposedException,
                ));
            }
            hmac_sha512(key, data).to_vec()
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

/// Disposes a managed `SHA256`, `SHA384`, `SHA512`, `HMACSHA256`, `HMACSHA384`, `HMACSHA512`,
/// `AesGcm`, or `RandomNumberGenerator` object, zeroizing secret key material via [`Zeroize`].
///
/// # Errors
///
/// Returns a [`ForgeError`] if `obj_ref` is invalid.
pub fn dispose_crypto_object(ctx: &mut CoreLibContext<'_>, obj_ref: GcRef) -> Result<()> {
    match ctx.heap.get_mut(obj_ref)? {
        HeapObject::Sha256 { disposed }
        | HeapObject::Sha384 { disposed }
        | HeapObject::Sha512 { disposed }
        | HeapObject::RandomNumberGenerator { disposed } => {
            *disposed = true;
        }
        HeapObject::HmacSha256 { key, disposed }
        | HeapObject::HmacSha384 { key, disposed }
        | HeapObject::HmacSha512 { key, disposed } => {
            key.zeroize();
            *disposed = true;
        }
        HeapObject::AesGcm {
            round_keys,
            h_subkey,
            disposed,
            ..
        } => {
            round_keys.zeroize();
            h_subkey.zeroize();
            *disposed = true;
        }
        HeapObject::ChaCha20Poly1305 { key, disposed } => {
            key.zeroize();
            *disposed = true;
        }
        _ => {}
    }
    Ok(())
}

// ============================================================================
// CoreLib Dispatch: SHA384, SHA512, HMACSHA384, HMACSHA512, HashAlgorithmName,
// Rfc2898DeriveBytes.Pbkdf2, and HKDF
// ============================================================================

pub(crate) fn dispatch_sha384_static(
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
                    format!("SHA384.HashData expected byte[], found {arg}"),
                ));
            };
            let raw = read_byte_array(ctx, arr_ref)?;
            let digest = sha384(&raw);
            let out_ref = alloc_byte_array(ctx, &digest, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        ("HashData", [ElementType::GenericInst { .. }]) => {
            let raw = read_span_bytes(ctx, require_arg(args, 0)?)?;
            let digest = sha384(&raw);
            let out_ref = alloc_byte_array(ctx, &digest, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        ("Create", []) => {
            ctx.maybe_gc(&roots)?;
            let h = ctx.heap.alloc_sha384()?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(h))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_sha512_static(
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
                    format!("SHA512.HashData expected byte[], found {arg}"),
                ));
            };
            let raw = read_byte_array(ctx, arr_ref)?;
            let digest = sha512(&raw);
            let out_ref = alloc_byte_array(ctx, &digest, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        ("HashData", [ElementType::GenericInst { .. }]) => {
            let raw = read_span_bytes(ctx, require_arg(args, 0)?)?;
            let digest = sha512(&raw);
            let out_ref = alloc_byte_array(ctx, &digest, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        ("Create", []) => {
            ctx.maybe_gc(&roots)?;
            let h = ctx.heap.alloc_sha512()?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(h))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_hmac_sha384_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [] => {
            let mut key = Zeroizing::new(vec![0u8; 128]);
            fill_secure_random_bytes_with_entropy(&mut key, ctx.entropy_source())?;
            ctx.maybe_gc(&roots)?;
            let h = ctx.heap.alloc_hmac_sha384(key.to_vec())?;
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
                    format!("HMACSHA384..ctor(byte[]) expected byte[], found {arg}"),
                ));
            };
            let key = read_byte_array(ctx, arr_ref)?;
            ctx.maybe_gc(&roots)?;
            let h = ctx.heap.alloc_hmac_sha384(key)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(h))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_hmac_sha384_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("HashData", [ElementType::SzArray(_), ElementType::SzArray(_)]) => {
            let CoreValue::ObjectRef(key_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'key')",
                ));
            };
            let CoreValue::ObjectRef(src_ref) = require_arg(args, 1)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'source')",
                ));
            };
            let key = Zeroizing::new(read_byte_array(ctx, key_ref)?);
            let src = read_byte_array(ctx, src_ref)?;
            let mac = hmac_sha384(&key, &src);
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
            let key = Zeroizing::new(read_span_bytes(ctx, require_arg(args, 0)?)?);
            let src = read_span_bytes(ctx, require_arg(args, 1)?)?;
            let mac = hmac_sha384(&key, &src);
            let out_ref = alloc_byte_array(ctx, &mac, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_hmac_sha512_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [] => {
            let mut key = Zeroizing::new(vec![0u8; 128]);
            fill_secure_random_bytes_with_entropy(&mut key, ctx.entropy_source())?;
            ctx.maybe_gc(&roots)?;
            let h = ctx.heap.alloc_hmac_sha512(key.to_vec())?;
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
                    format!("HMACSHA512..ctor(byte[]) expected byte[], found {arg}"),
                ));
            };
            let key = read_byte_array(ctx, arr_ref)?;
            ctx.maybe_gc(&roots)?;
            let h = ctx.heap.alloc_hmac_sha512(key)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(h))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_hmac_sha512_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("HashData", [ElementType::SzArray(_), ElementType::SzArray(_)]) => {
            let CoreValue::ObjectRef(key_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'key')",
                ));
            };
            let CoreValue::ObjectRef(src_ref) = require_arg(args, 1)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'source')",
                ));
            };
            let key = Zeroizing::new(read_byte_array(ctx, key_ref)?);
            let src = read_byte_array(ctx, src_ref)?;
            let mac = hmac_sha512(&key, &src);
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
            let key = Zeroizing::new(read_span_bytes(ctx, require_arg(args, 0)?)?);
            let src = read_span_bytes(ctx, require_arg(args, 1)?)?;
            let mac = hmac_sha512(&key, &src);
            let out_ref = alloc_byte_array(ctx, &mac, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn alloc_hash_algorithm_name(
    ctx: &mut CoreLibContext<'_>,
    name: Option<&str>,
    roots: &[GcRef],
) -> Result<GcRef> {
    ctx.maybe_gc(roots)?;
    let name_val = match name {
        Some(s) => {
            let sr = ctx.heap.alloc_string(s)?;
            ManagedValue::Object(sr)
        }
        None => ManagedValue::Null,
    };
    ctx.heap
        .alloc_instance(TypeId::HASH_ALGORITHM_NAME, vec![name_val])
}

fn read_hash_algorithm_name(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<Option<String>> {
    let resolved = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match resolved {
        CoreValue::Null => Ok(None),
        CoreValue::ObjectRef(r) => match ctx.heap.get_field(r, 0)? {
            ManagedValue::Null => Ok(None),
            ManagedValue::Object(sr) => Ok(Some(ctx.heap.get_string(sr)?.to_owned())),
            other => Err(ForgeError::runtime(
                509,
                format!("HashAlgorithmName._name expected string/null, found {other}"),
            )),
        },
        other => Err(ForgeError::runtime(
            509,
            format!("expected HashAlgorithmName, found {other}"),
        )),
    }
}

pub(crate) fn dispatch_hash_algorithm_name_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [ElementType::String] => {
            let name = match require_arg(args, 0)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(r) => Some(ctx.heap.get_string(r)?.to_owned()),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("HashAlgorithmName..ctor(string) expected string, found {other}"),
                    ));
                }
            };
            let inst = alloc_hash_algorithm_name(ctx, name.as_deref(), &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(inst))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_hash_algorithm_name_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        ("get_SHA256", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_hash_algorithm_name(ctx, Some("SHA256"), &roots)?,
        )))),
        ("get_SHA384", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_hash_algorithm_name(ctx, Some("SHA384"), &roots)?,
        )))),
        ("get_SHA512", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_hash_algorithm_name(ctx, Some("SHA512"), &roots)?,
        )))),
        ("get_SHA1", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_hash_algorithm_name(ctx, Some("SHA1"), &roots)?,
        )))),
        ("get_MD5", []) => Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            alloc_hash_algorithm_name(ctx, Some("MD5"), &roots)?,
        )))),
        ("op_Equality", [_, _]) => {
            let a = read_hash_algorithm_name(ctx, require_arg(args, 0)?)?;
            let b = read_hash_algorithm_name(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                a == b,
            )))))
        }
        ("op_Inequality", [_, _]) => {
            let a = read_hash_algorithm_name(ctx, require_arg(args, 0)?)?;
            let b = read_hash_algorithm_name(ctx, require_arg(args, 1)?)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                a != b,
            )))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_hash_algorithm_name_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if method_name == ".ctor" {
        let target = receiver.expect_byref("HashAlgorithmName..ctor")?;
        let outcome = dispatch_hash_algorithm_name_ctor(ctx, sig, args)?;
        return match outcome {
            CoreLibOutcome::Returned(Some(val)) => {
                ctx.store_byref(target, val)?;
                Ok(CoreLibOutcome::Returned(None))
            }
            other => Ok(other),
        };
    }

    let roots = collect_roots(Some(receiver), args);
    let name = read_hash_algorithm_name(ctx, receiver)?;
    match (method_name, sig.params.len()) {
        ("get_Name", 0) => match name {
            Some(s) => {
                ctx.maybe_gc(&roots)?;
                let sr = ctx.heap.alloc_string(s)?;
                Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
            }
            None => Ok(CoreLibOutcome::Returned(Some(CoreValue::Null))),
        },
        ("ToString", 0) => {
            ctx.maybe_gc(&roots)?;
            let sr = ctx.heap.alloc_string(name.unwrap_or_default())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(sr))))
        }
        ("Equals", 1) => {
            let arg = require_arg(args, 0)?;
            let eq = if sig.params.first() == Some(&ElementType::Object) {
                match arg {
                    CoreValue::ObjectRef(r)
                        if ctx.heap.object_type_id(r).ok() == Some(TypeId::HASH_ALGORITHM_NAME) =>
                    {
                        read_hash_algorithm_name(ctx, arg)? == name
                    }
                    _ => false,
                }
            } else {
                read_hash_algorithm_name(ctx, arg)? == name
            };
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(i32::from(
                eq,
            )))))
        }
        ("GetHashCode", 0) => {
            let mut h = 0u32;
            if let Some(ref s) = name {
                for b in s.as_bytes() {
                    h = h.wrapping_mul(31).wrapping_add(u32::from(*b));
                }
            }
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
                h.cast_signed(),
            ))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn resolve_crypto_hash_arg(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
) -> Result<core::result::Result<CryptoHashKind, CoreLibOutcome>> {
    let name = read_hash_algorithm_name(ctx, val)?;
    let Some(s) = name else {
        return Ok(Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentException,
            "The hash algorithm name cannot be null or empty.",
        )));
    };
    if s.is_empty() {
        return Ok(Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentException,
            "The hash algorithm name cannot be null or empty.",
        )));
    }
    match CryptoHashKind::from_name(&s) {
        Some(kind) => Ok(Ok(kind)),
        None => Ok(Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentException,
            format!("Unsupported hash algorithm '{s}'."),
        ))),
    }
}

fn read_span_chars_utf8(ctx: &CoreLibContext<'_>, val: CoreValue) -> Result<Vec<u8>> {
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
            let units: Vec<u16> = match backing {
                SpanBacking::Empty => Vec::new(),
                SpanBacking::String(sr) => ctx
                    .heap
                    .get_string(sr)?
                    .encode_utf16()
                    .skip(offset)
                    .take(length)
                    .collect(),
                SpanBacking::Array(arr_ref) => {
                    let mut out = Vec::with_capacity(length);
                    for i in 0..length {
                        let (_, mv) = ctx.heap.get_array_element(arr_ref, offset + i)?;
                        if let ManagedValue::I32(ch) = mv {
                            #[allow(clippy::cast_possible_truncation)]
                            out.push((ch.cast_unsigned() & 0xFFFF) as u16);
                        }
                    }
                    out
                }
            };
            Ok(String::from_utf16_lossy(&units).into_bytes())
        }
        other => Err(ForgeError::runtime(
            509,
            format!("expected ReadOnlySpan<char>, found {other}"),
        )),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_rfc2898_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    if method_name != "Pbkdf2" {
        return Ok(CoreLibOutcome::NotHandled);
    }
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        // Pbkdf2(byte[] password, byte[] salt, int iterations, HashAlgorithmName hashAlgorithm, int outputLength)
        [
            ElementType::SzArray(_),
            ElementType::SzArray(_),
            ElementType::I4,
            ElementType::ValueType(_),
            ElementType::I4,
        ] => {
            let CoreValue::ObjectRef(pw_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'password')",
                ));
            };
            let CoreValue::ObjectRef(salt_ref) = require_arg(args, 1)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'salt')",
                ));
            };
            let iterations = require_arg(args, 2)?.expect_i32("Pbkdf2 iterations")?;
            let alg_val = require_arg(args, 3)?;
            let output_len = require_arg(args, 4)?.expect_i32("Pbkdf2 outputLength")?;
            if iterations <= 0 {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                    "Positive number required. (Parameter 'iterations')",
                ));
            }
            if output_len < 0 {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                    "Non-negative number required. (Parameter 'outputLength')",
                ));
            }
            let out_len = usize::try_from(output_len).unwrap_or(0);
            if let Err(outcome) =
                validate_crypto_output_len(ctx, out_len, "Rfc2898DeriveBytes.Pbkdf2")
            {
                return Ok(outcome);
            }
            let alg = match resolve_crypto_hash_arg(ctx, alg_val)? {
                Ok(a) => a,
                Err(outcome) => return Ok(outcome),
            };
            let pw = Zeroizing::new(read_byte_array(ctx, pw_ref)?);
            let salt = read_byte_array(ctx, salt_ref)?;
            let derived = match try_pbkdf2(alg, &pw, &salt, iterations.cast_unsigned(), out_len) {
                Ok(buf) => buf,
                Err(outcome) => return Ok(outcome),
            };
            let out_ref = alloc_byte_array(ctx, &derived, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        // Pbkdf2(string password, byte[] salt, int iterations, HashAlgorithmName hashAlgorithm, int outputLength)
        [
            ElementType::String,
            ElementType::SzArray(_),
            ElementType::I4,
            ElementType::ValueType(_),
            ElementType::I4,
        ] => {
            let CoreValue::ObjectRef(pw_ref) = require_arg(args, 0)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'password')",
                ));
            };
            let CoreValue::ObjectRef(salt_ref) = require_arg(args, 1)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'salt')",
                ));
            };
            let iterations = require_arg(args, 2)?.expect_i32("Pbkdf2 iterations")?;
            let alg_val = require_arg(args, 3)?;
            let output_len = require_arg(args, 4)?.expect_i32("Pbkdf2 outputLength")?;
            if iterations <= 0 {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                    "Positive number required. (Parameter 'iterations')",
                ));
            }
            if output_len < 0 {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                    "Non-negative number required. (Parameter 'outputLength')",
                ));
            }
            let out_len = usize::try_from(output_len).unwrap_or(0);
            if let Err(outcome) =
                validate_crypto_output_len(ctx, out_len, "Rfc2898DeriveBytes.Pbkdf2")
            {
                return Ok(outcome);
            }
            let alg = match resolve_crypto_hash_arg(ctx, alg_val)? {
                Ok(a) => a,
                Err(outcome) => return Ok(outcome),
            };
            let pw = Zeroizing::new(ctx.heap.get_string(pw_ref)?.as_bytes().to_vec());
            let salt = read_byte_array(ctx, salt_ref)?;
            let derived = match try_pbkdf2(alg, &pw, &salt, iterations.cast_unsigned(), out_len) {
                Ok(buf) => buf,
                Err(outcome) => return Ok(outcome),
            };
            let out_ref = alloc_byte_array(ctx, &derived, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        // Pbkdf2(ReadOnlySpan<byte|char> password, ReadOnlySpan<byte> salt, int iterations, HashAlgorithmName, int outputLength)
        [
            ElementType::GenericInst {
                type_args: pw_ta, ..
            },
            ElementType::GenericInst { .. },
            ElementType::I4,
            ElementType::ValueType(_),
            ElementType::I4,
        ] => {
            let pw_arg = require_arg(args, 0)?;
            let salt_arg = require_arg(args, 1)?;
            let iterations = require_arg(args, 2)?.expect_i32("Pbkdf2 iterations")?;
            let alg_val = require_arg(args, 3)?;
            let output_len = require_arg(args, 4)?.expect_i32("Pbkdf2 outputLength")?;
            if iterations <= 0 {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                    "Positive number required. (Parameter 'iterations')",
                ));
            }
            if output_len < 0 {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                    "Non-negative number required. (Parameter 'outputLength')",
                ));
            }
            let out_len = usize::try_from(output_len).unwrap_or(0);
            if let Err(outcome) =
                validate_crypto_output_len(ctx, out_len, "Rfc2898DeriveBytes.Pbkdf2")
            {
                return Ok(outcome);
            }
            let alg = match resolve_crypto_hash_arg(ctx, alg_val)? {
                Ok(a) => a,
                Err(outcome) => return Ok(outcome),
            };
            let pw = Zeroizing::new(if pw_ta.first() == Some(&ElementType::Char) {
                read_span_chars_utf8(ctx, pw_arg)?
            } else {
                read_span_bytes(ctx, pw_arg)?
            });
            let salt = read_span_bytes(ctx, salt_arg)?;
            let derived = match try_pbkdf2(alg, &pw, &salt, iterations.cast_unsigned(), out_len) {
                Ok(buf) => buf,
                Err(outcome) => return Ok(outcome),
            };
            let out_ref = alloc_byte_array(ctx, &derived, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        // Pbkdf2(ReadOnlySpan<byte|char> password, ReadOnlySpan<byte> salt, Span<byte> destination, int iterations, HashAlgorithmName)
        [
            ElementType::GenericInst {
                type_args: pw_ta, ..
            },
            ElementType::GenericInst { .. },
            ElementType::GenericInst { .. },
            ElementType::I4,
            ElementType::ValueType(_),
        ] => {
            let pw_arg = require_arg(args, 0)?;
            let salt_arg = require_arg(args, 1)?;
            let dest_arg = require_arg(args, 2)?;
            let iterations = require_arg(args, 3)?.expect_i32("Pbkdf2 iterations")?;
            let alg_val = require_arg(args, 4)?;
            if iterations <= 0 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let alg = match resolve_crypto_hash_arg(ctx, alg_val)? {
                Ok(a) => a,
                Err(outcome) => return Ok(outcome),
            };
            let pw = Zeroizing::new(if pw_ta.first() == Some(&ElementType::Char) {
                read_span_chars_utf8(ctx, pw_arg)?
            } else {
                read_span_bytes(ctx, pw_arg)?
            });
            let salt = read_span_bytes(ctx, salt_arg)?;
            let dest_len = span_length(ctx, dest_arg)?;
            if let Err(outcome) =
                validate_crypto_output_len(ctx, dest_len, "Rfc2898DeriveBytes.Pbkdf2")
            {
                return Ok(outcome);
            }
            let derived = match try_pbkdf2(alg, &pw, &salt, iterations.cast_unsigned(), dest_len) {
                Ok(buf) => buf,
                Err(outcome) => return Ok(outcome),
            };
            write_span_bytes(ctx, dest_arg, &derived)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_hkdf_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match (method_name, sig.params.as_slice()) {
        // Extract(HashAlgorithmName, byte[] ikm, byte[]? salt = null) -> byte[]
        (
            "Extract",
            [
                ElementType::ValueType(_),
                ElementType::SzArray(_),
                ElementType::SzArray(_),
            ],
        ) => {
            let alg = match resolve_crypto_hash_arg(ctx, require_arg(args, 0)?)? {
                Ok(a) => a,
                Err(outcome) => return Ok(outcome),
            };
            let CoreValue::ObjectRef(ikm_ref) = require_arg(args, 1)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'ikm')",
                ));
            };
            let ikm = Zeroizing::new(read_byte_array(ctx, ikm_ref)?);
            let salt = match require_arg(args, 2)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(salt_ref) => Some(read_byte_array(ctx, salt_ref)?),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("HKDF.Extract expected byte[] salt, found {other}"),
                    ));
                }
            };
            let prk = Zeroizing::new(hkdf_extract(alg, &ikm, salt.as_deref()));
            let out_ref = alloc_byte_array(ctx, &prk, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_ref,
            ))))
        }
        // Extract(HashAlgorithmName, ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> salt, Span<byte> prk) -> int
        (
            "Extract",
            [
                ElementType::ValueType(_),
                ElementType::GenericInst { .. },
                ElementType::GenericInst { .. },
                ElementType::GenericInst { .. },
            ],
        ) => {
            let alg = match resolve_crypto_hash_arg(ctx, require_arg(args, 0)?)? {
                Ok(a) => a,
                Err(outcome) => return Ok(outcome),
            };
            let ikm = Zeroizing::new(read_span_bytes(ctx, require_arg(args, 1)?)?);
            let salt = read_span_bytes(ctx, require_arg(args, 2)?)?;
            let dest_arg = require_arg(args, 3)?;
            let dest_len = span_length(ctx, dest_arg)?;
            if dest_len < alg.hash_len() {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentException,
                ));
            }
            let prk = Zeroizing::new(hkdf_extract(alg, &ikm, Some(&salt)));
            write_span_bytes(ctx, dest_arg, &prk)?;
            #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(
                prk.len() as i32
            ))))
        }
        // Expand(HashAlgorithmName, byte[] prk, int outputLength, byte[]? info = null) -> byte[]
        (
            "Expand",
            [
                ElementType::ValueType(_),
                ElementType::SzArray(_),
                ElementType::I4,
                ElementType::SzArray(_),
            ],
        ) => {
            let alg = match resolve_crypto_hash_arg(ctx, require_arg(args, 0)?)? {
                Ok(a) => a,
                Err(outcome) => return Ok(outcome),
            };
            let CoreValue::ObjectRef(prk_ref) = require_arg(args, 1)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'prk')",
                ));
            };
            let output_len = require_arg(args, 2)?.expect_i32("HKDF.Expand outputLength")?;
            if output_len <= 0 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let out_len = usize::try_from(output_len).unwrap_or(0);
            if let Err(outcome) = validate_crypto_output_len(ctx, out_len, "HKDF.Expand") {
                return Ok(outcome);
            }
            let prk = Zeroizing::new(read_byte_array(ctx, prk_ref)?);
            let info = match require_arg(args, 3)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(info_ref) => Some(read_byte_array(ctx, info_ref)?),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("HKDF.Expand expected byte[] info, found {other}"),
                    ));
                }
            };
            match hkdf_expand(alg, &prk, out_len, info.as_deref()) {
                Ok(okm) => {
                    let okm = Zeroizing::new(okm);
                    let out_ref = alloc_byte_array(ctx, &okm, &roots)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        out_ref,
                    ))))
                }
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        // Expand(HashAlgorithmName, ReadOnlySpan<byte> prk, Span<byte> output, ReadOnlySpan<byte> info) -> void
        (
            "Expand",
            [
                ElementType::ValueType(_),
                ElementType::GenericInst { .. },
                ElementType::GenericInst { .. },
                ElementType::GenericInst { .. },
            ],
        ) => {
            let alg = match resolve_crypto_hash_arg(ctx, require_arg(args, 0)?)? {
                Ok(a) => a,
                Err(outcome) => return Ok(outcome),
            };
            let prk = Zeroizing::new(read_span_bytes(ctx, require_arg(args, 1)?)?);
            let out_arg = require_arg(args, 2)?;
            let out_len = span_length(ctx, out_arg)?;
            if let Err(outcome) = validate_crypto_output_len(ctx, out_len, "HKDF.Expand") {
                return Ok(outcome);
            }
            let info = read_span_bytes(ctx, require_arg(args, 3)?)?;
            match hkdf_expand(alg, &prk, out_len, Some(&info)) {
                Ok(okm) => {
                    let okm = Zeroizing::new(okm);
                    write_span_bytes(ctx, out_arg, &okm)?;
                    Ok(CoreLibOutcome::Returned(None))
                }
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        // DeriveKey(HashAlgorithmName, byte[] ikm, int outputLength, byte[]? salt = null, byte[]? info = null) -> byte[]
        (
            "DeriveKey",
            [
                ElementType::ValueType(_),
                ElementType::SzArray(_),
                ElementType::I4,
                ElementType::SzArray(_),
                ElementType::SzArray(_),
            ],
        ) => {
            let alg = match resolve_crypto_hash_arg(ctx, require_arg(args, 0)?)? {
                Ok(a) => a,
                Err(outcome) => return Ok(outcome),
            };
            let CoreValue::ObjectRef(ikm_ref) = require_arg(args, 1)? else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentNullException,
                    "Value cannot be null. (Parameter 'ikm')",
                ));
            };
            let output_len = require_arg(args, 2)?.expect_i32("HKDF.DeriveKey outputLength")?;
            if output_len <= 0 {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            }
            let out_len = usize::try_from(output_len).unwrap_or(0);
            if let Err(outcome) = validate_crypto_output_len(ctx, out_len, "HKDF.DeriveKey") {
                return Ok(outcome);
            }
            let ikm = Zeroizing::new(read_byte_array(ctx, ikm_ref)?);
            let salt = match require_arg(args, 3)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(r) => Some(read_byte_array(ctx, r)?),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("HKDF.DeriveKey expected byte[] salt, found {other}"),
                    ));
                }
            };
            let info = match require_arg(args, 4)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(r) => Some(read_byte_array(ctx, r)?),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("HKDF.DeriveKey expected byte[] info, found {other}"),
                    ));
                }
            };
            match hkdf_derive_key(alg, &ikm, out_len, salt.as_deref(), info.as_deref()) {
                Ok(okm) => {
                    let okm = Zeroizing::new(okm);
                    let out_ref = alloc_byte_array(ctx, &okm, &roots)?;
                    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                        out_ref,
                    ))))
                }
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        // DeriveKey(HashAlgorithmName, ReadOnlySpan<byte> ikm, Span<byte> output, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> info) -> void
        (
            "DeriveKey",
            [
                ElementType::ValueType(_),
                ElementType::GenericInst { .. },
                ElementType::GenericInst { .. },
                ElementType::GenericInst { .. },
                ElementType::GenericInst { .. },
            ],
        ) => {
            let alg = match resolve_crypto_hash_arg(ctx, require_arg(args, 0)?)? {
                Ok(a) => a,
                Err(outcome) => return Ok(outcome),
            };
            let ikm = Zeroizing::new(read_span_bytes(ctx, require_arg(args, 1)?)?);
            let out_arg = require_arg(args, 2)?;
            let out_len = span_length(ctx, out_arg)?;
            if let Err(outcome) = validate_crypto_output_len(ctx, out_len, "HKDF.DeriveKey") {
                return Ok(outcome);
            }
            let salt = read_span_bytes(ctx, require_arg(args, 3)?)?;
            let info = read_span_bytes(ctx, require_arg(args, 4)?)?;
            match hkdf_derive_key(alg, &ikm, out_len, Some(&salt), Some(&info)) {
                Ok(okm) => {
                    let okm = Zeroizing::new(okm);
                    write_span_bytes(ctx, out_arg, &okm)?;
                    Ok(CoreLibOutcome::Returned(None))
                }
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_crypto_ops_static(
    ctx: &mut CoreLibContext<'_>,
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
        ("ZeroMemory", [ElementType::GenericInst { .. }]) => {
            crate::aes_gcm::zero_managed_span_bytes(ctx, require_arg(args, 0)?)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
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
            let limits = ctx.resource_limits();
            let max_bytes = limits
                .max_crypto_output_bytes
                .min(limits.max_temp_alloc_bytes)
                .min(limits.max_array_elements);
            let mut bytes = Zeroizing::new(
                match try_alloc_zeroed_bytes(len, max_bytes, "RandomNumberGenerator.GetBytes") {
                    Ok(buf) => buf,
                    Err(outcome) => return Ok(outcome),
                },
            );
            fill_secure_random_bytes_with_entropy(&mut bytes, ctx.entropy_source())?;
            let arr_ref = alloc_byte_array(ctx, &bytes, &roots)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                arr_ref,
            ))))
        }
        ("Fill", [ElementType::GenericInst { .. }]) => {
            let span_arg = require_arg(args, 0)?;
            let len = span_length(ctx, span_arg)?;
            let limits = ctx.resource_limits();
            let max_bytes = limits
                .max_crypto_output_bytes
                .min(limits.max_temp_alloc_bytes);
            let mut bytes = Zeroizing::new(
                match try_alloc_zeroed_bytes(len, max_bytes, "RandomNumberGenerator.Fill") {
                    Ok(buf) => buf,
                    Err(outcome) => return Ok(outcome),
                },
            );
            fill_secure_random_bytes_with_entropy(&mut bytes, ctx.entropy_source())?;
            write_span_bytes(ctx, span_arg, &bytes)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        ("GetInt32", [ElementType::I4]) => {
            let to_exclusive =
                require_arg(args, 0)?.expect_i32("RandomNumberGenerator.GetInt32(int)")?;
            if to_exclusive <= 0 {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                    "Positive number required. (Parameter 'toExclusive')",
                ));
            }
            let value = rng_get_int32_range(0, to_exclusive, ctx.entropy_source())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(value))))
        }
        ("GetInt32", [ElementType::I4, ElementType::I4]) => {
            let from_inclusive =
                require_arg(args, 0)?.expect_i32("RandomNumberGenerator.GetInt32(int, int)")?;
            let to_exclusive =
                require_arg(args, 1)?.expect_i32("RandomNumberGenerator.GetInt32(int, int)")?;
            if from_inclusive >= to_exclusive {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Range of random number does not contain at least one possibility.",
                ));
            }
            let value = rng_get_int32_range(from_inclusive, to_exclusive, ctx.entropy_source())?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(value))))
        }
        ("Create", []) => {
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_rng()?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))))
        }
        ("GetHexString", [ElementType::I4, ElementType::Boolean]) => {
            let string_len = require_arg(args, 0)?
                .expect_i32("RandomNumberGenerator.GetHexString(int, bool)")?;
            let lowercase = require_arg(args, 1)?
                .expect_i32("RandomNumberGenerator.GetHexString lowercase")?
                != 0;
            let Ok(out_len) = usize::try_from(string_len) else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                    "Non-negative number required. (Parameter 'stringLength')",
                ));
            };
            let limits = ctx.resource_limits();
            let max_chars = limits
                .max_crypto_output_bytes
                .min(limits.max_temp_alloc_bytes)
                .min(limits.max_array_elements);
            if out_len > max_chars {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::OutOfMemoryException,
                    format!(
                        "RandomNumberGenerator.GetHexString length {out_len} exceeds policy limit ({max_chars})."
                    ),
                ));
            }
            let byte_len = out_len.div_ceil(2);
            let mut raw = Zeroizing::new(
                match try_alloc_zeroed_bytes(
                    byte_len,
                    max_chars,
                    "RandomNumberGenerator.GetHexString",
                ) {
                    Ok(buf) => buf,
                    Err(outcome) => return Ok(outcome),
                },
            );
            fill_secure_random_bytes_with_entropy(&mut raw, ctx.entropy_source())?;
            let hex_alphabet: &[u8; 16] = if lowercase {
                b"0123456789abcdef"
            } else {
                b"0123456789ABCDEF"
            };
            let mut s = String::new();
            if s.try_reserve_exact(out_len).is_err() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::OutOfMemoryException,
                    "RandomNumberGenerator.GetHexString: failed to reserve string buffer.",
                ));
            }
            for &b in raw.iter() {
                if s.len() < out_len {
                    s.push(char::from(hex_alphabet[usize::from(b >> 4)]));
                }
                if s.len() < out_len {
                    s.push(char::from(hex_alphabet[usize::from(b & 0x0F)]));
                }
            }
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        ("GetHexString", [ElementType::GenericInst { .. }, ElementType::Boolean]) => {
            let dst_arg = require_arg(args, 0)?;
            let lowercase = require_arg(args, 1)?
                .expect_i32("RandomNumberGenerator.GetHexString lowercase")?
                != 0;
            let resolved = match dst_arg {
                CoreValue::ByRef(t) => ctx.load_byref(t)?,
                other => other,
            };
            let CoreValue::ObjectRef(dst_span_ref) = resolved else {
                return Ok(CoreLibOutcome::Returned(None));
            };
            let (_, is_ro, _, backing, offset, dst_len) = ctx.heap.span_info(dst_span_ref)?;
            if is_ro {
                return Err(ForgeError::runtime(
                    509,
                    "RandomNumberGenerator.GetHexString(Span<char>, bool) cannot write to ReadOnlySpan<char>",
                ));
            }
            if dst_len == 0 {
                return Ok(CoreLibOutcome::Returned(None));
            }
            let SpanBacking::Array(arr_ref) = backing else {
                return Ok(CoreLibOutcome::Returned(None));
            };
            let limits = ctx.resource_limits();
            let max_bytes = limits
                .max_crypto_output_bytes
                .min(limits.max_temp_alloc_bytes);
            let byte_len = dst_len.div_ceil(2);
            let mut raw = Zeroizing::new(
                match try_alloc_zeroed_bytes(
                    byte_len,
                    max_bytes,
                    "RandomNumberGenerator.GetHexString",
                ) {
                    Ok(buf) => buf,
                    Err(outcome) => return Ok(outcome),
                },
            );
            fill_secure_random_bytes_with_entropy(&mut raw, ctx.entropy_source())?;
            let hex_alphabet: &[u8; 16] = if lowercase {
                b"0123456789abcdef"
            } else {
                b"0123456789ABCDEF"
            };
            let mut idx = 0usize;
            for &b in raw.iter() {
                if idx < dst_len {
                    ctx.heap.set_array_element(
                        arr_ref,
                        offset + idx,
                        ManagedValue::I32(i32::from(hex_alphabet[usize::from(b >> 4)])),
                    )?;
                    idx += 1;
                }
                if idx < dst_len {
                    ctx.heap.set_array_element(
                        arr_ref,
                        offset + idx,
                        ManagedValue::I32(i32::from(hex_alphabet[usize::from(b & 0x0F)])),
                    )?;
                    idx += 1;
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("GetString", [ElementType::GenericInst { .. }, ElementType::I4]) => {
            let choices = read_span_managed_elements(ctx, require_arg(args, 0)?)?;
            if choices.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Choices cannot be empty.",
                ));
            }
            let length =
                require_arg(args, 1)?.expect_i32("RandomNumberGenerator.GetString length")?;
            let Ok(out_len) = usize::try_from(length) else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                    "Non-negative number required. (Parameter 'length')",
                ));
            };
            let limits = ctx.resource_limits();
            let max_chars = limits
                .max_crypto_output_bytes
                .min(limits.max_temp_alloc_bytes / 2)
                .min(limits.max_array_elements);
            let mut units = match try_reserve_temp_vec::<u16>(
                out_len,
                max_chars,
                limits.max_temp_alloc_bytes,
                "RandomNumberGenerator.GetString",
            ) {
                Ok(buf) => buf,
                Err(outcome) => return Ok(outcome),
            };
            let choice_len_i32 = i32::try_from(choices.len()).map_err(|_| {
                ForgeError::runtime(
                    541,
                    "RandomNumberGenerator.GetString choices length exceeds i32::MAX",
                )
            })?;
            for _ in 0..out_len {
                let idx_i32 = rng_get_int32_range(0, choice_len_i32, ctx.entropy_source())?;
                let idx = usize::try_from(idx_i32).unwrap_or(0);
                let ManagedValue::I32(ch) = choices[idx] else {
                    return Err(ForgeError::runtime(
                        506,
                        "RandomNumberGenerator.GetString expected char element",
                    ));
                };
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                units.push((ch & 0xFFFF) as u16);
            }
            let s = String::from_utf16_lossy(&units);
            ctx.maybe_gc(&roots)?;
            let s_ref = ctx.heap.alloc_string(s)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_ref))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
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
            let limits = ctx.resource_limits();
            let max_bytes = limits
                .max_crypto_output_bytes
                .min(limits.max_temp_alloc_bytes);
            let mut bytes = Zeroizing::new(
                match try_alloc_zeroed_bytes(len, max_bytes, "RandomNumberGenerator.GetBytes") {
                    Ok(buf) => buf,
                    Err(outcome) => return Ok(outcome),
                },
            );
            fill_secure_random_bytes_with_entropy(&mut bytes, ctx.entropy_source())?;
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
            let limits = ctx.resource_limits();
            let max_bytes = limits
                .max_crypto_output_bytes
                .min(limits.max_temp_alloc_bytes);
            let mut bytes = Zeroizing::new(
                match try_alloc_zeroed_bytes(cnt, max_bytes, "RandomNumberGenerator.GetBytes") {
                    Ok(buf) => buf,
                    Err(outcome) => return Ok(outcome),
                },
            );
            fill_secure_random_bytes_with_entropy(&mut bytes, ctx.entropy_source())?;
            for (i, &b) in bytes.iter().enumerate() {
                ctx.heap
                    .set_array_element(arr_ref, off + i, ManagedValue::I32(i32::from(b)))?;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("GetBytes", [ElementType::GenericInst { .. }]) => {
            let span_arg = require_arg(args, 0)?;
            let len = span_length(ctx, span_arg)?;
            let limits = ctx.resource_limits();
            let max_bytes = limits
                .max_crypto_output_bytes
                .min(limits.max_temp_alloc_bytes);
            let mut bytes = Zeroizing::new(
                match try_alloc_zeroed_bytes(len, max_bytes, "RandomNumberGenerator.GetBytes") {
                    Ok(buf) => buf,
                    Err(outcome) => return Ok(outcome),
                },
            );
            fill_secure_random_bytes_with_entropy(&mut bytes, ctx.entropy_source())?;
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
            let state = new_unseeded_xoshiro_state(ctx.entropy_source())?;
            ctx.maybe_gc(&roots)?;
            let r = ctx.heap.alloc_random(RandomStateKind::Unseeded { state })?;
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
            let r = ctx.host.shared_random_instance(ctx.heap)?;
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
                let v = random_next_i32(kind)?;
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
                    let v = random_next_i32_max(kind, max_val)?;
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
                    let v = random_next_i32_range(kind, min_val, max_val)?;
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
                let v = random_next_double(kind)?;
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
                let v = random_next_double(kind)? as f32;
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
            let limits = ctx.resource_limits();
            let mut bytes = match try_alloc_zeroed_bytes(
                len,
                limits.max_temp_alloc_bytes,
                "Random.NextBytes",
            ) {
                Ok(buf) => buf,
                Err(outcome) => return Ok(outcome),
            };
            match ctx.heap.get_mut(rand_ref)? {
                HeapObject::Random { kind } => random_fill_bytes(kind, &mut bytes)?,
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
            let limits = ctx.resource_limits();
            let mut bytes = match try_alloc_zeroed_bytes(
                len,
                limits.max_temp_alloc_bytes,
                "Random.NextBytes",
            ) {
                Ok(buf) => buf,
                Err(outcome) => return Ok(outcome),
            };
            match ctx.heap.get_mut(rand_ref)? {
                HeapObject::Random { kind } => random_fill_bytes(kind, &mut bytes)?,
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

fn read_span_managed_elements(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
) -> Result<Vec<ManagedValue>> {
    let resolved = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match resolved {
        CoreValue::Null => Ok(Vec::new()),
        CoreValue::ObjectRef(span_ref) => {
            let (_, _, _, backing, offset, length) = ctx.heap.span_info(span_ref)?;
            if length == 0 {
                return Ok(Vec::new());
            }
            match backing {
                SpanBacking::Empty => Ok(Vec::new()),
                SpanBacking::Array(arr_ref) => {
                    let mut out = Vec::with_capacity(length);
                    for i in 0..length {
                        let (_, mv) = ctx.heap.get_array_element(arr_ref, offset + i)?;
                        out.push(mv);
                    }
                    Ok(out)
                }
                SpanBacking::String(str_ref) => {
                    let units: Vec<ManagedValue> = ctx
                        .heap
                        .get_string(str_ref)?
                        .encode_utf16()
                        .skip(offset)
                        .take(length)
                        .map(|u| ManagedValue::I32(i32::from(u)))
                        .collect();
                    Ok(units)
                }
            }
        }
        other => Err(ForgeError::runtime(
            509,
            format!("expected ReadOnlySpan<T>, found {other}"),
        )),
    }
}

/// Dispatches generic static methods on `System.Security.Cryptography.RandomNumberGenerator`
/// (`GetItems<T>(ReadOnlySpan<T>, int)`, `GetItems<T>(ReadOnlySpan<T>, Span<T>)`, and
/// `Shuffle<T>(Span<T>)`) backed strictly by the shared OS CSPRNG entropy source.
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument conversion, entropy generation, or heap access fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_rng_generic_static(
    ctx: &mut CoreLibContext<'_>,
    elem_kind: ArrayElementKind,
    method_name: &str,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);

    match (method_name, sig.params.as_slice()) {
        ("Shuffle", [ElementType::GenericInst { .. }]) => {
            let resolved = match require_arg(args, 0)? {
                CoreValue::ByRef(t) => ctx.load_byref(t)?,
                other => other,
            };
            let CoreValue::ObjectRef(span_ref) = resolved else {
                return Ok(CoreLibOutcome::Returned(None));
            };
            let (_, is_ro, _, backing, offset, len) = ctx.heap.span_info(span_ref)?;
            if is_ro {
                return Err(ForgeError::runtime(
                    509,
                    "RandomNumberGenerator.Shuffle<T>(Span<T>) cannot mutate a ReadOnlySpan<T>",
                ));
            }
            if len <= 1 {
                return Ok(CoreLibOutcome::Returned(None));
            }
            let SpanBacking::Array(arr_ref) = backing else {
                return Ok(CoreLibOutcome::Returned(None));
            };
            let len_i32 = i32::try_from(len).map_err(|_| {
                ForgeError::runtime(
                    541,
                    "RandomNumberGenerator.Shuffle span length exceeds i32::MAX",
                )
            })?;
            for i in 0..(len - 1) {
                let i_i32 = i32::try_from(i).unwrap_or(0);
                let j_i32 = rng_get_int32_range(i_i32, len_i32, ctx.entropy_source())?;
                let j = usize::try_from(j_i32).unwrap_or(i);
                if j != i {
                    let (_, vi) = ctx.heap.get_array_element(arr_ref, offset + i)?;
                    let (_, vj) = ctx.heap.get_array_element(arr_ref, offset + j)?;
                    ctx.heap.set_array_element(arr_ref, offset + i, vj)?;
                    ctx.heap.set_array_element(arr_ref, offset + j, vi)?;
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("GetItems", [ElementType::GenericInst { .. }, ElementType::I4]) => {
            let choices = read_span_managed_elements(ctx, require_arg(args, 0)?)?;
            if choices.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Choices cannot be empty.",
                ));
            }
            let length =
                require_arg(args, 1)?.expect_i32("RandomNumberGenerator.GetItems length")?;
            let Ok(out_len) = usize::try_from(length) else {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                    "Non-negative number required. (Parameter 'length')",
                ));
            };
            let limits = ctx.resource_limits();
            let max_items = limits
                .max_array_elements
                .min(limits.max_crypto_output_bytes);
            let mut result = match try_reserve_temp_vec::<ManagedValue>(
                out_len,
                max_items,
                limits.max_temp_alloc_bytes,
                "RandomNumberGenerator.GetItems",
            ) {
                Ok(buf) => buf,
                Err(outcome) => return Ok(outcome),
            };
            let choice_len_i32 = i32::try_from(choices.len()).map_err(|_| {
                ForgeError::runtime(
                    541,
                    "RandomNumberGenerator.GetItems choices length exceeds i32::MAX",
                )
            })?;
            for _ in 0..out_len {
                let idx_i32 = rng_get_int32_range(0, choice_len_i32, ctx.entropy_source())?;
                let idx = usize::try_from(idx_i32).unwrap_or(0);
                result.push(choices[idx]);
            }
            ctx.maybe_gc(&roots)?;
            let out_arr = ctx.heap.alloc_array_with_elements(elem_kind, result)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_arr,
            ))))
        }
        (
            "GetItems",
            [
                ElementType::GenericInst { .. },
                ElementType::GenericInst { .. },
            ],
        ) => {
            let choices = read_span_managed_elements(ctx, require_arg(args, 0)?)?;
            if choices.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Choices cannot be empty.",
                ));
            }
            let dst_resolved = match require_arg(args, 1)? {
                CoreValue::ByRef(t) => ctx.load_byref(t)?,
                other => other,
            };
            let CoreValue::ObjectRef(dst_span_ref) = dst_resolved else {
                return Ok(CoreLibOutcome::Returned(None));
            };
            let (_, is_ro, _, backing, offset, dst_len) = ctx.heap.span_info(dst_span_ref)?;
            if is_ro {
                return Err(ForgeError::runtime(
                    509,
                    "RandomNumberGenerator.GetItems<T>(ReadOnlySpan<T>, Span<T>) cannot write to ReadOnlySpan<T>",
                ));
            }
            if dst_len == 0 {
                return Ok(CoreLibOutcome::Returned(None));
            }
            let SpanBacking::Array(arr_ref) = backing else {
                return Ok(CoreLibOutcome::Returned(None));
            };
            let choice_len_i32 = i32::try_from(choices.len()).map_err(|_| {
                ForgeError::runtime(
                    541,
                    "RandomNumberGenerator.GetItems choices length exceeds i32::MAX",
                )
            })?;
            for i in 0..dst_len {
                let idx_i32 = rng_get_int32_range(0, choice_len_i32, ctx.entropy_source())?;
                let idx = usize::try_from(idx_i32).unwrap_or(0);
                ctx.heap
                    .set_array_element(arr_ref, offset + i, choices[idx])?;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

/// Dispatches generic instance methods on `System.Random` (`Shuffle<T>(T[])`,
/// `Shuffle<T>(Span<T>)`, `GetItems<T>(T[], int)`, `GetItems<T>(ReadOnlySpan<T>, int)`,
/// and `GetItems<T>(ReadOnlySpan<T>, Span<T>)`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if argument conversion or heap access fails.
#[allow(clippy::too_many_lines)]
pub fn dispatch_random_generic_instance(
    ctx: &mut CoreLibContext<'_>,
    elem_kind: ArrayElementKind,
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
            format!("Random::{method_name}<T> requires object receiver, found {receiver}"),
        ));
    };
    let roots = collect_roots(Some(receiver), args);

    match (method_name, sig.params.as_slice()) {
        ("Shuffle", [ElementType::SzArray(_)]) => {
            let arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = arg else {
                if arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'values')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("Random.Shuffle<T>(T[]) expected array, found {arg}"),
                ));
            };
            let (_, len) = ctx.heap.array_info(arr_ref)?;
            if len <= 1 {
                return Ok(CoreLibOutcome::Returned(None));
            }
            let len_i32 = i32::try_from(len).map_err(|_| {
                ForgeError::runtime(541, "Random.Shuffle array length exceeds i32::MAX")
            })?;
            for i in 0..(len - 1) {
                let i_i32 = i32::try_from(i).unwrap_or(0);
                let j_i32 = match ctx.heap.get_mut(rand_ref)? {
                    HeapObject::Random { kind } => random_next_i32_range(kind, i_i32, len_i32)?,
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!("expected Random, found {}", other.runtime_type_id()),
                        ));
                    }
                };
                let j = usize::try_from(j_i32).unwrap_or(i);
                if j != i {
                    let (_, vi) = ctx.heap.get_array_element(arr_ref, i)?;
                    let (_, vj) = ctx.heap.get_array_element(arr_ref, j)?;
                    ctx.heap.set_array_element(arr_ref, i, vj)?;
                    ctx.heap.set_array_element(arr_ref, j, vi)?;
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("Shuffle", [ElementType::GenericInst { .. }]) => {
            let resolved = match require_arg(args, 0)? {
                CoreValue::ByRef(t) => ctx.load_byref(t)?,
                other => other,
            };
            let CoreValue::ObjectRef(span_ref) = resolved else {
                return Ok(CoreLibOutcome::Returned(None));
            };
            let (_, is_ro, _, backing, offset, len) = ctx.heap.span_info(span_ref)?;
            if is_ro {
                return Err(ForgeError::runtime(
                    509,
                    "Random.Shuffle<T>(Span<T>) cannot mutate a ReadOnlySpan<T>",
                ));
            }
            if len <= 1 {
                return Ok(CoreLibOutcome::Returned(None));
            }
            let SpanBacking::Array(arr_ref) = backing else {
                return Ok(CoreLibOutcome::Returned(None));
            };
            let len_i32 = i32::try_from(len).map_err(|_| {
                ForgeError::runtime(541, "Random.Shuffle span length exceeds i32::MAX")
            })?;
            for i in 0..(len - 1) {
                let i_i32 = i32::try_from(i).unwrap_or(0);
                let j_i32 = match ctx.heap.get_mut(rand_ref)? {
                    HeapObject::Random { kind } => random_next_i32_range(kind, i_i32, len_i32)?,
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!("expected Random, found {}", other.runtime_type_id()),
                        ));
                    }
                };
                let j = usize::try_from(j_i32).unwrap_or(i);
                if j != i {
                    let (_, vi) = ctx.heap.get_array_element(arr_ref, offset + i)?;
                    let (_, vj) = ctx.heap.get_array_element(arr_ref, offset + j)?;
                    ctx.heap.set_array_element(arr_ref, offset + i, vj)?;
                    ctx.heap.set_array_element(arr_ref, offset + j, vi)?;
                }
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        ("GetItems", [ElementType::SzArray(_), ElementType::I4]) => {
            let choices_arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(arr_ref) = choices_arg else {
                if choices_arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'choices')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("Random.GetItems<T>(T[], int) expected array, found {choices_arg}"),
                ));
            };
            let length = require_arg(args, 1)?.expect_i32("Random.GetItems length")?;
            let Ok(out_len) = usize::try_from(length) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let (arr_kind, choice_len) = ctx.heap.array_info(arr_ref)?;
            if choice_len == 0 {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Choices cannot be empty.",
                ));
            }
            let choice_len_i32 = i32::try_from(choice_len).map_err(|_| {
                ForgeError::runtime(541, "Random.GetItems choices length exceeds i32::MAX")
            })?;
            let limits = ctx.resource_limits();
            let mut result = match try_reserve_temp_vec::<ManagedValue>(
                out_len,
                limits.max_array_elements,
                limits.max_temp_alloc_bytes,
                "Random.GetItems",
            ) {
                Ok(buf) => buf,
                Err(outcome) => return Ok(outcome),
            };
            let mut choices = match try_reserve_temp_vec::<ManagedValue>(
                choice_len,
                limits.max_array_elements,
                limits.max_temp_alloc_bytes,
                "Random.GetItems(choices)",
            ) {
                Ok(buf) => buf,
                Err(outcome) => return Ok(outcome),
            };
            for i in 0..choice_len {
                let (_, mv) = ctx.heap.get_array_element(arr_ref, i)?;
                choices.push(mv);
            }
            for _ in 0..out_len {
                let idx_i32 = match ctx.heap.get_mut(rand_ref)? {
                    HeapObject::Random { kind } => random_next_i32_max(kind, choice_len_i32)?,
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!("expected Random, found {}", other.runtime_type_id()),
                        ));
                    }
                };
                let idx = usize::try_from(idx_i32).unwrap_or(0);
                result.push(choices[idx]);
            }
            ctx.maybe_gc(&roots)?;
            let out_arr = ctx.heap.alloc_array_with_elements(arr_kind, result)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_arr,
            ))))
        }
        ("GetItems", [ElementType::GenericInst { .. }, ElementType::I4]) => {
            let length = require_arg(args, 1)?.expect_i32("Random.GetItems length")?;
            let Ok(out_len) = usize::try_from(length) else {
                return Ok(CoreLibOutcome::throw(
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                ));
            };
            let limits = ctx.resource_limits();
            let mut result = match try_reserve_temp_vec::<ManagedValue>(
                out_len,
                limits.max_array_elements,
                limits.max_temp_alloc_bytes,
                "Random.GetItems",
            ) {
                Ok(buf) => buf,
                Err(outcome) => return Ok(outcome),
            };
            let choices = read_span_managed_elements(ctx, require_arg(args, 0)?)?;
            if choices.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Choices cannot be empty.",
                ));
            }
            let choice_len_i32 = i32::try_from(choices.len()).map_err(|_| {
                ForgeError::runtime(541, "Random.GetItems choices length exceeds i32::MAX")
            })?;
            for _ in 0..out_len {
                let idx_i32 = match ctx.heap.get_mut(rand_ref)? {
                    HeapObject::Random { kind } => random_next_i32_max(kind, choice_len_i32)?,
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!("expected Random, found {}", other.runtime_type_id()),
                        ));
                    }
                };
                let idx = usize::try_from(idx_i32).unwrap_or(0);
                result.push(choices[idx]);
            }
            ctx.maybe_gc(&roots)?;
            let out_arr = ctx.heap.alloc_array_with_elements(elem_kind, result)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
                out_arr,
            ))))
        }
        (
            "GetItems",
            [
                ElementType::GenericInst { .. },
                ElementType::GenericInst { .. },
            ],
        ) => {
            let choices = read_span_managed_elements(ctx, require_arg(args, 0)?)?;
            if choices.is_empty() {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "Choices cannot be empty.",
                ));
            }
            let dst_resolved = match require_arg(args, 1)? {
                CoreValue::ByRef(t) => ctx.load_byref(t)?,
                other => other,
            };
            let CoreValue::ObjectRef(dst_span_ref) = dst_resolved else {
                return Ok(CoreLibOutcome::Returned(None));
            };
            let (_, is_ro, _, backing, offset, dst_len) = ctx.heap.span_info(dst_span_ref)?;
            if is_ro {
                return Err(ForgeError::runtime(
                    509,
                    "Random.GetItems<T>(ReadOnlySpan<T>, Span<T>) cannot write to ReadOnlySpan<T>",
                ));
            }
            if dst_len == 0 {
                return Ok(CoreLibOutcome::Returned(None));
            }
            let SpanBacking::Array(arr_ref) = backing else {
                return Ok(CoreLibOutcome::Returned(None));
            };
            let choice_len_i32 = i32::try_from(choices.len()).map_err(|_| {
                ForgeError::runtime(541, "Random.GetItems choices length exceeds i32::MAX")
            })?;
            for i in 0..dst_len {
                let idx_i32 = match ctx.heap.get_mut(rand_ref)? {
                    HeapObject::Random { kind } => random_next_i32_max(kind, choice_len_i32)?,
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!("expected Random, found {}", other.runtime_type_id()),
                        ));
                    }
                };
                let idx = usize::try_from(idx_i32).unwrap_or(0);
                ctx.heap
                    .set_array_element(arr_ref, offset + i, choices[idx])?;
            }
            Ok(CoreLibOutcome::Returned(None))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
