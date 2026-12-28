//! Pure-safe NIST SP 800-38D `System.Security.Cryptography.AesGcm` (FIPS 197 AES-128/192/256,
//! constant-time GF(2^128) GHASH, and GCTR) and `System.Security.Cryptography.KeySizes`
//! (`#![forbid(unsafe_code)]`).
//!
//! # Secret Buffer Hygiene (`F-18`)
//!
//! All AES round-key schedules, GHASH authentication subkeys (`H`), `J0` counter blocks,
//! keystream blocks, and temporary plaintext/key staging buffers are wrapped in
//! [`zeroize::Zeroizing`] (and explicitly zeroized via [`zeroize::Zeroize`] on
//! `AesGcm.Dispose()`). On authentication tag verification failure, `Decrypt` verifies the
//! tag in constant time ([`crate::crypto::fixed_time_equals`]), zeroes the caller's managed
//! `plaintext` buffer completely, and throws
//! `System.Security.Cryptography.AuthenticationTagMismatchException`.
//!
//! # Resource Policy Enforcement (`F-06`, `F-12`)
//!
//! All temporary scratch allocations enforce [`crate::CoreLibResourceLimits`]
//! (`max_crypto_output_bytes`, `max_temp_alloc_bytes`, `max_array_elements`) and use
//! [`Vec::try_reserve_exact`] so adversarial sizes fail cleanly with `OutOfMemoryException`.

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{GcRef, HeapObject, ManagedValue, SpanBacking, TypeId};
use forge_metadata::{ElementType, MethodSig};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{fixed_time_equals, validate_crypto_output_len};
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Canonical AES-GCM nonce size enforced by `.NET 10` (`96 bits` / `12 bytes`).
pub const AES_GCM_NONCE_LEN: usize = 12;
/// Minimum supported AES-GCM authentication tag length in bytes (`96 bits`).
pub const AES_GCM_MIN_TAG_LEN: usize = 12;
/// Maximum supported AES-GCM authentication tag length in bytes (`128 bits`).
pub const AES_GCM_MAX_TAG_LEN: usize = 16;

/// FIPS 197 forward AES S-box (`SubBytes` / `SubWord`).
#[rustfmt::skip]
const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// FIPS 197 round constants `Rcon[1..=10]`.
const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36];

/// GF(2^128) reducing polynomial `R = 0xE1 || 0^120` (NIST SP 800-38D Section 6.3).
const GHASH_R_POLY: u128 = 0xE100_0000_0000_0000_0000_0000_0000_0000;

/// Expanded FIPS 197 AES key schedule paired with the NIST SP 800-38D GHASH subkey `H`.
///
/// All secret material is automatically zeroized on drop via [`Zeroizing`].
#[derive(Clone)]
pub struct AesGcmKeySchedule {
    round_keys: Zeroizing<Vec<u32>>,
    rounds: u8,
    h_subkey: Zeroizing<[u8; 16]>,
}

impl core::fmt::Debug for AesGcmKeySchedule {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AesGcmKeySchedule")
            .field("rounds", &self.rounds)
            .field("key_material", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl AesGcmKeySchedule {
    /// Expands a 128-bit (16-byte), 192-bit (24-byte), or 256-bit (32-byte) AES key and
    /// precomputes the GHASH subkey `H = AES_K(0^128)`.
    ///
    /// # Errors
    ///
    /// Returns [`BuiltInExceptionKind::CryptographicException`] if `key.len()` is not in
    /// `{16, 24, 32}`.
    pub fn new(key: &[u8]) -> core::result::Result<Self, BuiltInExceptionKind> {
        let (nk, nr): (usize, u8) = match key.len() {
            16 => (4, 10),
            24 => (6, 12),
            32 => (8, 14),
            _ => return Err(BuiltInExceptionKind::CryptographicException),
        };
        let total_words = 4 * (usize::from(nr) + 1);
        let mut w = Zeroizing::new(Vec::new());
        if w.try_reserve_exact(total_words).is_err() {
            return Err(BuiltInExceptionKind::OutOfMemoryException);
        }
        w.resize(total_words, 0u32);

        for i in 0..nk {
            let base = i * 4;
            w[i] = u32::from_be_bytes([key[base], key[base + 1], key[base + 2], key[base + 3]]);
        }
        for i in nk..total_words {
            let mut temp = w[i - 1];
            if i % nk == 0 {
                let rcon = u32::from(AES_RCON[(i / nk) - 1]) << 24;
                temp = sub_word(temp.rotate_left(8)) ^ rcon;
            } else if nk > 6 && i % nk == 4 {
                temp = sub_word(temp);
            }
            w[i] = w[i - nk] ^ temp;
        }

        let h = Zeroizing::new(aes_encrypt_block(&w, nr, [0u8; 16]));
        Ok(Self {
            round_keys: w,
            rounds: nr,
            h_subkey: h,
        })
    }

    /// Returns the number of AES rounds (`10`, `12`, or `14`).
    pub const fn rounds(&self) -> u8 {
        self.rounds
    }

    /// Returns the expanded round-key words.
    pub fn round_keys(&self) -> &[u32] {
        &self.round_keys
    }

    /// Returns the precomputed GHASH subkey `H = AES_K(0^128)`.
    pub fn h_subkey(&self) -> &[u8; 16] {
        &self.h_subkey
    }

    /// Encrypts `plaintext` with `nonce` (12 bytes) and `aad`, producing `(ciphertext, tag)`
    /// where `tag.len() == tag_len` (`12..=16`).
    ///
    /// # Errors
    ///
    /// Returns [`BuiltInExceptionKind::ArgumentException`] for invalid nonce or tag lengths,
    /// or [`BuiltInExceptionKind::OutOfMemoryException`] on reservation failure.
    pub fn encrypt(
        &self,
        nonce: &[u8],
        plaintext: &[u8],
        aad: &[u8],
        tag_len: usize,
    ) -> core::result::Result<(Vec<u8>, Vec<u8>), BuiltInExceptionKind> {
        let mut ciphertext = Vec::new();
        if ciphertext.try_reserve_exact(plaintext.len()).is_err() {
            return Err(BuiltInExceptionKind::OutOfMemoryException);
        }
        ciphertext.resize(plaintext.len(), 0u8);

        let mut tag = Vec::new();
        if tag.try_reserve_exact(tag_len).is_err() {
            return Err(BuiltInExceptionKind::OutOfMemoryException);
        }
        tag.resize(tag_len, 0u8);

        aes_gcm_encrypt_into(
            &self.round_keys,
            self.rounds,
            &self.h_subkey,
            nonce,
            plaintext,
            aad,
            &mut ciphertext,
            &mut tag,
        )?;
        Ok((ciphertext, tag))
    }

    /// Authenticates and decrypts `ciphertext` with `nonce` (12 bytes), `tag` (`12..=16` bytes),
    /// and `aad`.
    ///
    /// # Errors
    ///
    /// Returns [`BuiltInExceptionKind::ArgumentException`] for invalid nonce/tag lengths,
    /// [`BuiltInExceptionKind::AuthenticationTagMismatchException`] on tag mismatch, or
    /// [`BuiltInExceptionKind::OutOfMemoryException`] on reservation failure.
    pub fn decrypt(
        &self,
        nonce: &[u8],
        ciphertext: &[u8],
        tag: &[u8],
        aad: &[u8],
    ) -> core::result::Result<Vec<u8>, BuiltInExceptionKind> {
        let mut plaintext = Vec::new();
        if plaintext.try_reserve_exact(ciphertext.len()).is_err() {
            return Err(BuiltInExceptionKind::OutOfMemoryException);
        }
        plaintext.resize(ciphertext.len(), 0u8);

        aes_gcm_decrypt_into(
            &self.round_keys,
            self.rounds,
            &self.h_subkey,
            nonce,
            ciphertext,
            tag,
            aad,
            &mut plaintext,
        )?;
        Ok(plaintext)
    }
}

#[inline]
fn sub_word(word: u32) -> u32 {
    let [b0, b1, b2, b3] = word.to_be_bytes();
    u32::from_be_bytes([
        AES_SBOX[usize::from(b0)],
        AES_SBOX[usize::from(b1)],
        AES_SBOX[usize::from(b2)],
        AES_SBOX[usize::from(b3)],
    ])
}

#[inline]
const fn xtime(x: u8) -> u8 {
    // Branchless multiplication by 2 in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 (0x1B).
    let mask = 0u8.wrapping_sub(x >> 7);
    (x << 1) ^ (0x1B & mask)
}

#[inline]
fn add_round_key(state: &mut [u8; 16], round_keys: &[u32], round: usize) {
    let base = round * 4;
    for col in 0..4 {
        let rk = round_keys[base + col].to_be_bytes();
        let offset = col * 4;
        state[offset] ^= rk[0];
        state[offset + 1] ^= rk[1];
        state[offset + 2] ^= rk[2];
        state[offset + 3] ^= rk[3];
    }
}

#[inline]
fn sub_bytes(state: &mut [u8; 16]) {
    for b in state.iter_mut() {
        *b = AES_SBOX[usize::from(*b)];
    }
}

#[inline]
fn shift_rows(s: &mut [u8; 16]) {
    // Column-major 4x4 state: index = row + 4 * col.
    // Row 1: left shift by 1
    let t1 = s[1];
    s[1] = s[5];
    s[5] = s[9];
    s[9] = s[13];
    s[13] = t1;

    // Row 2: left shift by 2
    s.swap(2, 10);
    s.swap(6, 14);

    // Row 3: left shift by 3 (right shift by 1)
    let t3 = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7] = s[3];
    s[3] = t3;
}

#[inline]
fn mix_columns(s: &mut [u8; 16]) {
    for col in 0..4 {
        let i = col * 4;
        let a0 = s[i];
        let a1 = s[i + 1];
        let a2 = s[i + 2];
        let a3 = s[i + 3];
        let t = a0 ^ a1 ^ a2 ^ a3;
        s[i] = a0 ^ t ^ xtime(a0 ^ a1);
        s[i + 1] = a1 ^ t ^ xtime(a1 ^ a2);
        s[i + 2] = a2 ^ t ^ xtime(a2 ^ a3);
        s[i + 3] = a3 ^ t ^ xtime(a3 ^ a0);
    }
}

/// FIPS 197 AES single-block encryption (`Cipher`).
fn aes_encrypt_block(round_keys: &[u32], rounds: u8, input: [u8; 16]) -> [u8; 16] {
    let mut state = Zeroizing::new(input);
    let nr = usize::from(rounds);
    add_round_key(&mut state, round_keys, 0);
    for round in 1..nr {
        sub_bytes(&mut state);
        shift_rows(&mut state);
        mix_columns(&mut state);
        add_round_key(&mut state, round_keys, round);
    }
    sub_bytes(&mut state);
    shift_rows(&mut state);
    add_round_key(&mut state, round_keys, nr);
    *state
}

/// Constant-time GF(2^128) multiplication (NIST SP 800-38D Algorithm 1).
#[inline]
fn gf128_mul(x_bytes: [u8; 16], h_bytes: [u8; 16]) -> [u8; 16] {
    let x = u128::from_be_bytes(x_bytes);
    let mut v = u128::from_be_bytes(h_bytes);
    let mut z: u128 = 0;

    for i in 0..128u32 {
        let bit = (x >> (127 - i)) & 1;
        let x_mask = 0u128.wrapping_sub(bit);
        z ^= v & x_mask;
        let lsb_mask = 0u128.wrapping_sub(v & 1);
        v = (v >> 1) ^ (GHASH_R_POLY & lsb_mask);
    }
    z.to_be_bytes()
}

/// NIST SP 800-38D Algorithm 2 (`GHASH_H`) over `(aad, ciphertext)` and their 64-bit bit lengths.
fn ghash(h_subkey: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut y = Zeroizing::new([0u8; 16]);
    let mut block = Zeroizing::new([0u8; 16]);

    // Process AAD in 16-byte blocks (zero-padded right).
    for chunk in aad.chunks(16) {
        block.fill(0);
        block[..chunk.len()].copy_from_slice(chunk);
        for (yi, &bi) in y.iter_mut().zip(block.iter()) {
            *yi ^= bi;
        }
        *y = gf128_mul(*y, *h_subkey);
    }

    // Process Ciphertext in 16-byte blocks (zero-padded right).
    for chunk in ciphertext.chunks(16) {
        block.fill(0);
        block[..chunk.len()].copy_from_slice(chunk);
        for (yi, &bi) in y.iter_mut().zip(block.iter()) {
            *yi ^= bi;
        }
        *y = gf128_mul(*y, *h_subkey);
    }

    // Final length block: len(A)_64 || len(C)_64 in bits (big-endian).
    let aad_bits = (aad.len() as u64).wrapping_mul(8);
    let ct_bits = (ciphertext.len() as u64).wrapping_mul(8);
    block[..8].copy_from_slice(&aad_bits.to_be_bytes());
    block[8..16].copy_from_slice(&ct_bits.to_be_bytes());
    for (yi, &bi) in y.iter_mut().zip(block.iter()) {
        *yi ^= bi;
    }
    *y = gf128_mul(*y, *h_subkey);
    *y
}

#[inline]
fn build_j0(nonce: &[u8]) -> Zeroizing<[u8; 16]> {
    let mut j0 = Zeroizing::new([0u8; 16]);
    j0[..12].copy_from_slice(&nonce[..12]);
    j0[15] = 1;
    j0
}

#[inline]
fn inc32(counter_block: &mut [u8; 16]) {
    let ctr = u32::from_be_bytes([
        counter_block[12],
        counter_block[13],
        counter_block[14],
        counter_block[15],
    ]);
    let next = ctr.wrapping_add(1).to_be_bytes();
    counter_block[12..16].copy_from_slice(&next);
}

/// NIST SP 800-38D Algorithm 3 (`GCTR_K(ICB, X)`).
fn gctr(
    round_keys: &[u32],
    rounds: u8,
    mut counter: Zeroizing<[u8; 16]>,
    input: &[u8],
    output: &mut [u8],
) {
    let mut keystream = Zeroizing::new([0u8; 16]);
    for (in_chunk, out_chunk) in input.chunks(16).zip(output.chunks_mut(16)) {
        *keystream = aes_encrypt_block(round_keys, rounds, *counter);
        for ((o, &i), &k) in out_chunk
            .iter_mut()
            .zip(in_chunk.iter())
            .zip(keystream.iter())
        {
            *o = i ^ k;
        }
        inc32(&mut counter);
    }
}

/// Encrypts `plaintext` into `ciphertext_out` and writes the authentication tag into `tag_out`
/// using an expanded AES key schedule (`round_keys`, `rounds`, `h_subkey`).
///
/// # Errors
///
/// Returns [`BuiltInExceptionKind::ArgumentException`] if `nonce.len() != 12`,
/// `plaintext.len() != ciphertext_out.len()`, or `tag_out.len()` is outside `12..=16`.
#[allow(clippy::too_many_arguments)]
pub fn aes_gcm_encrypt_into(
    round_keys: &[u32],
    rounds: u8,
    h_subkey: &[u8; 16],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    ciphertext_out: &mut [u8],
    tag_out: &mut [u8],
) -> core::result::Result<(), BuiltInExceptionKind> {
    if nonce.len() != AES_GCM_NONCE_LEN
        || plaintext.len() != ciphertext_out.len()
        || !(AES_GCM_MIN_TAG_LEN..=AES_GCM_MAX_TAG_LEN).contains(&tag_out.len())
    {
        return Err(BuiltInExceptionKind::ArgumentException);
    }

    let j0 = build_j0(nonce);
    let mut icb = j0.clone();
    inc32(&mut icb);
    gctr(round_keys, rounds, icb, plaintext, ciphertext_out);

    let s = Zeroizing::new(ghash(h_subkey, aad, ciphertext_out));
    let e_j0 = Zeroizing::new(aes_encrypt_block(round_keys, rounds, *j0));
    let mut full_tag = Zeroizing::new([0u8; 16]);
    for i in 0..16 {
        full_tag[i] = s[i] ^ e_j0[i];
    }
    tag_out.copy_from_slice(&full_tag[..tag_out.len()]);
    Ok(())
}

/// Verifies `tag` in constant time and decrypts `ciphertext` into `plaintext_out`.
///
/// On tag mismatch, `plaintext_out` is explicitly zeroized before returning
/// [`BuiltInExceptionKind::AuthenticationTagMismatchException`].
///
/// # Errors
///
/// Returns [`BuiltInExceptionKind::ArgumentException`] for invalid buffer/nonce/tag sizes,
/// or [`BuiltInExceptionKind::AuthenticationTagMismatchException`] if authentication fails.
#[allow(clippy::too_many_arguments)]
pub fn aes_gcm_decrypt_into(
    round_keys: &[u32],
    rounds: u8,
    h_subkey: &[u8; 16],
    nonce: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
    aad: &[u8],
    plaintext_out: &mut [u8],
) -> core::result::Result<(), BuiltInExceptionKind> {
    if nonce.len() != AES_GCM_NONCE_LEN
        || ciphertext.len() != plaintext_out.len()
        || !(AES_GCM_MIN_TAG_LEN..=AES_GCM_MAX_TAG_LEN).contains(&tag.len())
    {
        return Err(BuiltInExceptionKind::ArgumentException);
    }

    let j0 = build_j0(nonce);
    let s = Zeroizing::new(ghash(h_subkey, aad, ciphertext));
    let e_j0 = Zeroizing::new(aes_encrypt_block(round_keys, rounds, *j0));
    let mut expected_tag = Zeroizing::new([0u8; 16]);
    for i in 0..16 {
        expected_tag[i] = s[i] ^ e_j0[i];
    }

    if !fixed_time_equals(tag, &expected_tag[..tag.len()]) {
        plaintext_out.zeroize();
        return Err(BuiltInExceptionKind::AuthenticationTagMismatchException);
    }

    let mut icb = j0;
    inc32(&mut icb);
    gctr(round_keys, rounds, icb, ciphertext, plaintext_out);
    Ok(())
}

// ============================================================================
// Managed Buffer Helpers (Bounded by RuntimeResourcePolicy + Zeroizing)
// ============================================================================

pub(crate) fn try_read_managed_byte_array_bounded(
    ctx: &CoreLibContext<'_>,
    arr_ref: GcRef,
    op: &str,
) -> Result<core::result::Result<Zeroizing<Vec<u8>>, CoreLibOutcome>> {
    let (_, len) = ctx.heap.array_info(arr_ref)?;
    if let Err(outcome) = validate_crypto_output_len(ctx, len, op) {
        return Ok(Err(outcome));
    }
    let mut out = Zeroizing::new(Vec::new());
    if out.try_reserve_exact(len).is_err() {
        return Ok(Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::OutOfMemoryException,
            format!("{op}: failed to reserve {len} bytes."),
        )));
    }
    for i in 0..len {
        let (_, mv) = ctx.heap.get_array_element(arr_ref, i)?;
        let ManagedValue::I32(v) = mv else {
            return Err(ForgeError::runtime(
                506,
                format!("{op}: expected byte array element, found {mv:?}"),
            ));
        };
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        out.push((v & 0xFF) as u8);
    }
    Ok(Ok(out))
}

pub(crate) fn try_read_managed_span_bytes_bounded(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
    op: &str,
) -> Result<core::result::Result<Zeroizing<Vec<u8>>, CoreLibOutcome>> {
    let resolved = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match resolved {
        CoreValue::Null => Ok(Ok(Zeroizing::new(Vec::new()))),
        CoreValue::ObjectRef(span_ref) => {
            let (_, _, _, backing, offset, length) = ctx.heap.span_info(span_ref)?;
            if length == 0 {
                return Ok(Ok(Zeroizing::new(Vec::new())));
            }
            if let Err(outcome) = validate_crypto_output_len(ctx, length, op) {
                return Ok(Err(outcome));
            }
            match backing {
                SpanBacking::Empty => Ok(Ok(Zeroizing::new(Vec::new()))),
                SpanBacking::Array(arr_ref) => {
                    let mut out = Zeroizing::new(Vec::new());
                    if out.try_reserve_exact(length).is_err() {
                        return Ok(Err(CoreLibOutcome::throw_with_message(
                            BuiltInExceptionKind::OutOfMemoryException,
                            format!("{op}: failed to reserve {length} bytes."),
                        )));
                    }
                    for i in 0..length {
                        let (_, mv) = ctx.heap.get_array_element(arr_ref, offset + i)?;
                        let ManagedValue::I32(v) = mv else {
                            return Err(ForgeError::runtime(
                                506,
                                format!("{op}: expected byte span element, found {mv:?}"),
                            ));
                        };
                        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                        out.push((v & 0xFF) as u8);
                    }
                    Ok(Ok(out))
                }
                SpanBacking::String(_) => Err(ForgeError::runtime(
                    509,
                    format!("{op}: ReadOnlySpan<byte> cannot be backed by System.String"),
                )),
            }
        }
        other => Err(ForgeError::runtime(
            509,
            format!("{op}: expected ReadOnlySpan<byte>, found {other}"),
        )),
    }
}

pub(crate) fn managed_span_len(
    ctx: &CoreLibContext<'_>,
    val: CoreValue,
    op: &str,
) -> Result<usize> {
    let resolved = match val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    match resolved {
        CoreValue::Null => Ok(0),
        CoreValue::ObjectRef(span_ref) => {
            let (_, _, _, _, _, length) = ctx.heap.span_info(span_ref)?;
            Ok(length)
        }
        other => Err(ForgeError::runtime(
            509,
            format!("{op}: expected Span<byte>, found {other}"),
        )),
    }
}

pub(crate) fn write_managed_byte_array(
    ctx: &mut CoreLibContext<'_>,
    arr_ref: GcRef,
    bytes: &[u8],
) -> Result<()> {
    for (i, &b) in bytes.iter().enumerate() {
        ctx.heap
            .set_array_element(arr_ref, i, ManagedValue::I32(i32::from(b)))?;
    }
    Ok(())
}

pub(crate) fn zero_managed_byte_array(ctx: &mut CoreLibContext<'_>, arr_ref: GcRef) -> Result<()> {
    let (_, len) = ctx.heap.array_info(arr_ref)?;
    for i in 0..len {
        ctx.heap
            .set_array_element(arr_ref, i, ManagedValue::I32(0))?;
    }
    Ok(())
}

pub(crate) fn write_managed_span_bytes(
    ctx: &mut CoreLibContext<'_>,
    span_val: CoreValue,
    bytes: &[u8],
) -> Result<()> {
    let resolved = match span_val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    let CoreValue::ObjectRef(span_ref) = resolved else {
        return Ok(());
    };
    let (_, _, _, backing, offset, length) = ctx.heap.span_info(span_ref)?;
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

pub(crate) fn zero_managed_span_bytes(
    ctx: &mut CoreLibContext<'_>,
    span_val: CoreValue,
) -> Result<()> {
    let resolved = match span_val {
        CoreValue::ByRef(target) => ctx.load_byref(target)?,
        other => other,
    };
    let CoreValue::ObjectRef(span_ref) = resolved else {
        return Ok(());
    };
    let (_, _, _, backing, offset, length) = ctx.heap.span_info(span_ref)?;
    if length == 0 {
        return Ok(());
    }
    if let SpanBacking::Array(arr_ref) = backing {
        for i in 0..length {
            ctx.heap
                .set_array_element(arr_ref, offset + i, ManagedValue::I32(0))?;
        }
    }
    Ok(())
}

fn validate_tag_len_for_instance(
    configured_tag_size: Option<u8>,
    actual_tag_len: usize,
) -> core::result::Result<(), CoreLibOutcome> {
    match configured_tag_size {
        Some(expected) => {
            if actual_tag_len != usize::from(expected) {
                return Err(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "The specified tag is not a valid size for this algorithm.",
                ));
            }
        }
        None => {
            if !(AES_GCM_MIN_TAG_LEN..=AES_GCM_MAX_TAG_LEN).contains(&actual_tag_len) {
                return Err(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "The specified tag is not a valid size for this algorithm.",
                ));
            }
        }
    }
    Ok(())
}

fn validate_aes_gcm_lengths(
    configured_tag_size: Option<u8>,
    nonce_len: usize,
    input_len: usize,
    output_len: usize,
    tag_len: usize,
) -> core::result::Result<(), CoreLibOutcome> {
    if input_len != output_len {
        return Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentException,
            "Plaintext and ciphertext must have the same length.",
        ));
    }
    if nonce_len != AES_GCM_NONCE_LEN {
        return Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentException,
            "The specified nonce is not a valid size for this algorithm.",
        ));
    }
    validate_tag_len_for_instance(configured_tag_size, tag_len)
}

pub(crate) fn try_alloc_zeroizing_scratch(
    ctx: &CoreLibContext<'_>,
    len: usize,
    op: &str,
) -> core::result::Result<Zeroizing<Vec<u8>>, CoreLibOutcome> {
    validate_crypto_output_len(ctx, len, op)?;
    let mut buf = Zeroizing::new(Vec::new());
    if buf.try_reserve_exact(len).is_err() {
        return Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::OutOfMemoryException,
            format!("{op}: failed to reserve {len} bytes."),
        ));
    }
    buf.resize(len, 0u8);
    Ok(buf)
}

// ============================================================================
// CoreLib Dispatch: KeySizes & AesGcm
// ============================================================================

pub(crate) fn dispatch_key_sizes_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    match sig.params.as_slice() {
        [ElementType::I4, ElementType::I4, ElementType::I4] => {
            let min_size = require_arg(args, 0)?.expect_i32("KeySizes.minSize")?;
            let max_size = require_arg(args, 1)?.expect_i32("KeySizes.maxSize")?;
            let skip_size = require_arg(args, 2)?.expect_i32("KeySizes.skipSize")?;
            ctx.maybe_gc(&[])?;
            let ks_ref = ctx.heap.alloc_key_sizes(min_size, max_size, skip_size)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ks_ref))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_key_sizes_instance(
    ctx: &CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(ks_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("KeySizes::{method_name} requires object receiver, found {receiver}"),
        ));
    };
    let HeapObject::KeySizes {
        min_size,
        max_size,
        skip_size,
    } = ctx.heap.get(ks_ref)?
    else {
        return Ok(CoreLibOutcome::NotHandled);
    };
    if !sig.params.is_empty() {
        return Ok(CoreLibOutcome::NotHandled);
    }
    match method_name {
        "get_MinSize" => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(*min_size)))),
        "get_MaxSize" => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(*max_size)))),
        "get_SkipSize" => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(*skip_size)))),
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

fn construct_aes_gcm(
    ctx: &mut CoreLibContext<'_>,
    roots: &[GcRef],
    key: &[u8],
    tag_size: Option<i32>,
) -> Result<CoreLibOutcome> {
    let validated_tag = match tag_size {
        Some(ts) => {
            if !(12..=16).contains(&ts) {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ArgumentException,
                    "The specified tag is not a valid size for this algorithm.",
                ));
            }
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            Some(ts as u8)
        }
        None => None,
    };

    let schedule = match AesGcmKeySchedule::new(key) {
        Ok(sched) => sched,
        Err(BuiltInExceptionKind::CryptographicException) => {
            return Ok(CoreLibOutcome::throw_with_message(
                BuiltInExceptionKind::CryptographicException,
                "Specified key is not a valid size for this algorithm.",
            ));
        }
        Err(kind) => return Ok(CoreLibOutcome::throw(kind)),
    };

    let mut round_keys = Vec::new();
    if round_keys
        .try_reserve_exact(schedule.round_keys().len())
        .is_err()
    {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::OutOfMemoryException,
            "AesGcm..ctor: failed to reserve key schedule.",
        ));
    }
    round_keys.extend_from_slice(schedule.round_keys());
    let rounds = schedule.rounds();
    let h_subkey = *schedule.h_subkey();

    ctx.maybe_gc(roots)?;
    let aes_ref = ctx
        .heap
        .alloc_aes_gcm(round_keys, rounds, h_subkey, validated_tag)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        aes_ref,
    ))))
}

pub(crate) fn dispatch_aes_gcm_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
        [ElementType::SzArray(inner), ElementType::I4]
            if matches!(inner.as_ref(), ElementType::U1) =>
        {
            let key_arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(key_ref) = key_arg else {
                if key_arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'key')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("AesGcm..ctor(byte[], int) expected byte[], found {key_arg}"),
                ));
            };
            let tag_size = require_arg(args, 1)?.expect_i32("AesGcm..ctor tagSizeInBytes")?;
            let key = match try_read_managed_byte_array_bounded(ctx, key_ref, "AesGcm..ctor")? {
                Ok(k) => k,
                Err(outcome) => return Ok(outcome),
            };
            construct_aes_gcm(ctx, &roots, &key, Some(tag_size))
        }
        [ElementType::GenericInst { .. }, ElementType::I4] => {
            let key = match try_read_managed_span_bytes_bounded(
                ctx,
                require_arg(args, 0)?,
                "AesGcm..ctor",
            )? {
                Ok(k) => k,
                Err(outcome) => return Ok(outcome),
            };
            let tag_size = require_arg(args, 1)?.expect_i32("AesGcm..ctor tagSizeInBytes")?;
            construct_aes_gcm(ctx, &roots, &key, Some(tag_size))
        }
        [ElementType::SzArray(inner)] if matches!(inner.as_ref(), ElementType::U1) => {
            let key_arg = require_arg(args, 0)?;
            let CoreValue::ObjectRef(key_ref) = key_arg else {
                if key_arg == CoreValue::Null {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'key')",
                    ));
                }
                return Err(ForgeError::runtime(
                    509,
                    format!("AesGcm..ctor(byte[]) expected byte[], found {key_arg}"),
                ));
            };
            let key = match try_read_managed_byte_array_bounded(ctx, key_ref, "AesGcm..ctor")? {
                Ok(k) => k,
                Err(outcome) => return Ok(outcome),
            };
            construct_aes_gcm(ctx, &roots, &key, None)
        }
        [ElementType::GenericInst { .. }] => {
            let key = match try_read_managed_span_bytes_bounded(
                ctx,
                require_arg(args, 0)?,
                "AesGcm..ctor",
            )? {
                Ok(k) => k,
                Err(outcome) => return Ok(outcome),
            };
            construct_aes_gcm(ctx, &roots, &key, None)
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_aes_gcm_static(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
) -> Result<CoreLibOutcome> {
    if !sig.params.is_empty() {
        return Ok(CoreLibOutcome::NotHandled);
    }
    match method_name {
        "get_IsSupported" => Ok(CoreLibOutcome::Returned(Some(CoreValue::I32(1)))),
        "get_NonceByteSizes" => {
            ctx.maybe_gc(&[])?;
            let ks_ref = ctx.heap.alloc_key_sizes(12, 12, 1)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ks_ref))))
        }
        "get_TagByteSizes" => {
            ctx.maybe_gc(&[])?;
            let ks_ref = ctx.heap.alloc_key_sizes(12, 16, 1)?;
            Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(ks_ref))))
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_aes_gcm_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(aes_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("AesGcm::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    if method_name == "Dispose" && sig.params.is_empty() {
        crate::crypto::dispose_crypto_object(ctx, aes_ref)?;
        return Ok(CoreLibOutcome::Returned(None));
    }

    if method_name == "get_TagSizeInBytes" && sig.params.is_empty() {
        let tag_size = match ctx.heap.get(aes_ref)? {
            HeapObject::AesGcm { tag_size, .. } => *tag_size,
            other => {
                return Err(ForgeError::runtime(
                    506,
                    format!("expected AesGcm, found {}", other.runtime_type_id()),
                ));
            }
        };
        ctx.maybe_gc(&[aes_ref])?;
        let nullable_ref = ctx.heap.alloc_nullable(
            TypeId::INT32,
            tag_size.is_some(),
            tag_size.map_or(ManagedValue::I32(0), |t| ManagedValue::I32(i32::from(t))),
        )?;
        return Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
            nullable_ref,
        ))));
    }

    // Snapshot key schedule metadata (wrapped in Zeroizing) and disposed state.
    let (round_keys, rounds, h_subkey, configured_tag_size, disposed) =
        match ctx.heap.get(aes_ref)? {
            HeapObject::AesGcm {
                round_keys,
                rounds,
                h_subkey,
                tag_size,
                disposed,
            } => {
                let mut rk_copy = Zeroizing::new(Vec::new());
                if rk_copy.try_reserve_exact(round_keys.len()).is_err() {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::OutOfMemoryException,
                        "AesGcm: failed to reserve round key scratch buffer.",
                    ));
                }
                rk_copy.extend_from_slice(round_keys);
                (
                    rk_copy,
                    *rounds,
                    Zeroizing::new(*h_subkey),
                    *tag_size,
                    *disposed,
                )
            }
            other => {
                return Err(ForgeError::runtime(
                    506,
                    format!("expected AesGcm, found {}", other.runtime_type_id()),
                ));
            }
        };

    match (method_name, sig.params.as_slice()) {
        // Encrypt(byte[] nonce, byte[] plaintext, byte[] ciphertext, byte[] tag, byte[]? associatedData = null)
        (
            "Encrypt",
            [
                ElementType::SzArray(_),
                ElementType::SzArray(_),
                ElementType::SzArray(_),
                ElementType::SzArray(_),
                ElementType::SzArray(_),
            ],
        ) => {
            let nonce_ref = match require_arg(args, 0)? {
                CoreValue::ObjectRef(r) => r,
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'nonce')",
                    ));
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("AesGcm.Encrypt expected byte[] nonce, found {other}"),
                    ));
                }
            };
            let pt_ref = match require_arg(args, 1)? {
                CoreValue::ObjectRef(r) => r,
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'plaintext')",
                    ));
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("AesGcm.Encrypt expected byte[] plaintext, found {other}"),
                    ));
                }
            };
            let ct_ref = match require_arg(args, 2)? {
                CoreValue::ObjectRef(r) => r,
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'ciphertext')",
                    ));
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("AesGcm.Encrypt expected byte[] ciphertext, found {other}"),
                    ));
                }
            };
            let tag_ref = match require_arg(args, 3)? {
                CoreValue::ObjectRef(r) => r,
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'tag')",
                    ));
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("AesGcm.Encrypt expected byte[] tag, found {other}"),
                    ));
                }
            };
            let aad_opt = match require_arg(args, 4)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(r) => Some(r),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("AesGcm.Encrypt expected byte[]? associatedData, found {other}"),
                    ));
                }
            };

            let (_, nonce_len) = ctx.heap.array_info(nonce_ref)?;
            let (_, pt_len) = ctx.heap.array_info(pt_ref)?;
            let (_, ct_len) = ctx.heap.array_info(ct_ref)?;
            let (_, tag_len) = ctx.heap.array_info(tag_ref)?;

            if let Err(outcome) =
                validate_aes_gcm_lengths(configured_tag_size, nonce_len, pt_len, ct_len, tag_len)
            {
                return Ok(outcome);
            }
            if disposed {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ObjectDisposedException,
                    "Cannot access a disposed object. Object name: 'AesGcm'.",
                ));
            }

            let nonce = match try_read_managed_byte_array_bounded(ctx, nonce_ref, "AesGcm.Encrypt")?
            {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            let pt = match try_read_managed_byte_array_bounded(ctx, pt_ref, "AesGcm.Encrypt")? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            let aad = match aad_opt {
                Some(r) => match try_read_managed_byte_array_bounded(ctx, r, "AesGcm.Encrypt")? {
                    Ok(b) => b,
                    Err(outcome) => return Ok(outcome),
                },
                None => Zeroizing::new(Vec::new()),
            };

            let mut ct_buf = match try_alloc_zeroizing_scratch(ctx, ct_len, "AesGcm.Encrypt") {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            let mut tag_buf = match try_alloc_zeroizing_scratch(ctx, tag_len, "AesGcm.Encrypt") {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };

            if let Err(kind) = aes_gcm_encrypt_into(
                &round_keys,
                rounds,
                &h_subkey,
                &nonce,
                &pt,
                &aad,
                &mut ct_buf,
                &mut tag_buf,
            ) {
                return Ok(CoreLibOutcome::throw(kind));
            }
            write_managed_byte_array(ctx, ct_ref, &ct_buf)?;
            write_managed_byte_array(ctx, tag_ref, &tag_buf)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        // Encrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> associatedData = default)
        (
            "Encrypt",
            [
                ElementType::GenericInst { .. },
                ElementType::GenericInst { .. },
                ElementType::GenericInst { .. },
                ElementType::GenericInst { .. },
                ElementType::GenericInst { .. },
            ],
        ) => {
            let nonce_arg = require_arg(args, 0)?;
            let pt_arg = require_arg(args, 1)?;
            let ct_arg = require_arg(args, 2)?;
            let tag_arg = require_arg(args, 3)?;
            let aad_arg = require_arg(args, 4)?;

            let nonce_len = managed_span_len(ctx, nonce_arg, "AesGcm.Encrypt")?;
            let pt_len = managed_span_len(ctx, pt_arg, "AesGcm.Encrypt")?;
            let ct_len = managed_span_len(ctx, ct_arg, "AesGcm.Encrypt")?;
            let tag_len = managed_span_len(ctx, tag_arg, "AesGcm.Encrypt")?;

            if let Err(outcome) =
                validate_aes_gcm_lengths(configured_tag_size, nonce_len, pt_len, ct_len, tag_len)
            {
                return Ok(outcome);
            }
            if disposed {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ObjectDisposedException,
                    "Cannot access a disposed object. Object name: 'AesGcm'.",
                ));
            }

            let nonce = match try_read_managed_span_bytes_bounded(ctx, nonce_arg, "AesGcm.Encrypt")?
            {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            let pt = match try_read_managed_span_bytes_bounded(ctx, pt_arg, "AesGcm.Encrypt")? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            let aad = match try_read_managed_span_bytes_bounded(ctx, aad_arg, "AesGcm.Encrypt")? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };

            let mut ct_buf = match try_alloc_zeroizing_scratch(ctx, ct_len, "AesGcm.Encrypt") {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            let mut tag_buf = match try_alloc_zeroizing_scratch(ctx, tag_len, "AesGcm.Encrypt") {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };

            if let Err(kind) = aes_gcm_encrypt_into(
                &round_keys,
                rounds,
                &h_subkey,
                &nonce,
                &pt,
                &aad,
                &mut ct_buf,
                &mut tag_buf,
            ) {
                return Ok(CoreLibOutcome::throw(kind));
            }
            write_managed_span_bytes(ctx, ct_arg, &ct_buf)?;
            write_managed_span_bytes(ctx, tag_arg, &tag_buf)?;
            Ok(CoreLibOutcome::Returned(None))
        }
        // Decrypt(byte[] nonce, byte[] ciphertext, byte[] tag, byte[] plaintext, byte[]? associatedData = null)
        (
            "Decrypt",
            [
                ElementType::SzArray(_),
                ElementType::SzArray(_),
                ElementType::SzArray(_),
                ElementType::SzArray(_),
                ElementType::SzArray(_),
            ],
        ) => {
            let nonce_ref = match require_arg(args, 0)? {
                CoreValue::ObjectRef(r) => r,
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'nonce')",
                    ));
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("AesGcm.Decrypt expected byte[] nonce, found {other}"),
                    ));
                }
            };
            let ct_ref = match require_arg(args, 1)? {
                CoreValue::ObjectRef(r) => r,
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'ciphertext')",
                    ));
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("AesGcm.Decrypt expected byte[] ciphertext, found {other}"),
                    ));
                }
            };
            let tag_ref = match require_arg(args, 2)? {
                CoreValue::ObjectRef(r) => r,
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'tag')",
                    ));
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("AesGcm.Decrypt expected byte[] tag, found {other}"),
                    ));
                }
            };
            let pt_ref = match require_arg(args, 3)? {
                CoreValue::ObjectRef(r) => r,
                CoreValue::Null => {
                    return Ok(CoreLibOutcome::throw_with_message(
                        BuiltInExceptionKind::ArgumentNullException,
                        "Value cannot be null. (Parameter 'plaintext')",
                    ));
                }
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("AesGcm.Decrypt expected byte[] plaintext, found {other}"),
                    ));
                }
            };
            let aad_opt = match require_arg(args, 4)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(r) => Some(r),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!("AesGcm.Decrypt expected byte[]? associatedData, found {other}"),
                    ));
                }
            };

            let (_, nonce_len) = ctx.heap.array_info(nonce_ref)?;
            let (_, ct_len) = ctx.heap.array_info(ct_ref)?;
            let (_, tag_len) = ctx.heap.array_info(tag_ref)?;
            let (_, pt_len) = ctx.heap.array_info(pt_ref)?;

            if let Err(outcome) =
                validate_aes_gcm_lengths(configured_tag_size, nonce_len, ct_len, pt_len, tag_len)
            {
                return Ok(outcome);
            }
            if disposed {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ObjectDisposedException,
                    "Cannot access a disposed object. Object name: 'AesGcm'.",
                ));
            }

            let nonce = match try_read_managed_byte_array_bounded(ctx, nonce_ref, "AesGcm.Decrypt")?
            {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            let ct = match try_read_managed_byte_array_bounded(ctx, ct_ref, "AesGcm.Decrypt")? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            let tag = match try_read_managed_byte_array_bounded(ctx, tag_ref, "AesGcm.Decrypt")? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            let aad = match aad_opt {
                Some(r) => match try_read_managed_byte_array_bounded(ctx, r, "AesGcm.Decrypt")? {
                    Ok(b) => b,
                    Err(outcome) => return Ok(outcome),
                },
                None => Zeroizing::new(Vec::new()),
            };

            let mut pt_buf = match try_alloc_zeroizing_scratch(ctx, pt_len, "AesGcm.Decrypt") {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };

            match aes_gcm_decrypt_into(
                &round_keys,
                rounds,
                &h_subkey,
                &nonce,
                &ct,
                &tag,
                &aad,
                &mut pt_buf,
            ) {
                Ok(()) => {
                    write_managed_byte_array(ctx, pt_ref, &pt_buf)?;
                    Ok(CoreLibOutcome::Returned(None))
                }
                Err(BuiltInExceptionKind::AuthenticationTagMismatchException) => {
                    zero_managed_byte_array(ctx, pt_ref)?;
                    Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::AuthenticationTagMismatchException,
                    ))
                }
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        // Decrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData = default)
        (
            "Decrypt",
            [
                ElementType::GenericInst { .. },
                ElementType::GenericInst { .. },
                ElementType::GenericInst { .. },
                ElementType::GenericInst { .. },
                ElementType::GenericInst { .. },
            ],
        ) => {
            let nonce_arg = require_arg(args, 0)?;
            let ct_arg = require_arg(args, 1)?;
            let tag_arg = require_arg(args, 2)?;
            let pt_arg = require_arg(args, 3)?;
            let aad_arg = require_arg(args, 4)?;

            let nonce_len = managed_span_len(ctx, nonce_arg, "AesGcm.Decrypt")?;
            let ct_len = managed_span_len(ctx, ct_arg, "AesGcm.Decrypt")?;
            let tag_len = managed_span_len(ctx, tag_arg, "AesGcm.Decrypt")?;
            let pt_len = managed_span_len(ctx, pt_arg, "AesGcm.Decrypt")?;

            if let Err(outcome) =
                validate_aes_gcm_lengths(configured_tag_size, nonce_len, ct_len, pt_len, tag_len)
            {
                return Ok(outcome);
            }
            if disposed {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ObjectDisposedException,
                    "Cannot access a disposed object. Object name: 'AesGcm'.",
                ));
            }

            let nonce = match try_read_managed_span_bytes_bounded(ctx, nonce_arg, "AesGcm.Decrypt")?
            {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            let ct = match try_read_managed_span_bytes_bounded(ctx, ct_arg, "AesGcm.Decrypt")? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            let tag = match try_read_managed_span_bytes_bounded(ctx, tag_arg, "AesGcm.Decrypt")? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            let aad = match try_read_managed_span_bytes_bounded(ctx, aad_arg, "AesGcm.Decrypt")? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };

            let mut pt_buf = match try_alloc_zeroizing_scratch(ctx, pt_len, "AesGcm.Decrypt") {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };

            match aes_gcm_decrypt_into(
                &round_keys,
                rounds,
                &h_subkey,
                &nonce,
                &ct,
                &tag,
                &aad,
                &mut pt_buf,
            ) {
                Ok(()) => {
                    write_managed_span_bytes(ctx, pt_arg, &pt_buf)?;
                    Ok(CoreLibOutcome::Returned(None))
                }
                Err(BuiltInExceptionKind::AuthenticationTagMismatchException) => {
                    zero_managed_span_bytes(ctx, pt_arg)?;
                    Ok(CoreLibOutcome::throw(
                        BuiltInExceptionKind::AuthenticationTagMismatchException,
                    ))
                }
                Err(kind) => Ok(CoreLibOutcome::throw(kind)),
            }
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}
