//! Pure-safe RFC 8439 `System.Security.Cryptography.ChaCha20Poly1305` AEAD cipher
//! (`ChaCha20` stream cipher + `Poly1305` MAC, 0 external crypto crates, `#![forbid(unsafe_code)]`).
//!
//! Security & resource invariants:
//! - All secret key copies, `ChaCha20` block states, keystream blocks, and `Poly1305` one-time
//!   keys `(r, s)` are wrapped in [`zeroize::Zeroizing`] and wiped on drop (and on `Dispose()`).
//! - `Poly1305` 16-byte authentication tags are verified in constant time via
//!   [`crate::crypto::fixed_time_equals`].
//! - On authentication tag verification failure, `Decrypt` zeroizes the destination `plaintext`
//!   buffer and throws `AuthenticationTagMismatchException` (subclass of `CryptographicException`).
//! - All scratch allocations enforce `RuntimeResourcePolicy` bounds (`max_crypto_output_bytes`
//!   and `max_temp_alloc_bytes`) with fallible `Vec::try_reserve_exact`.

use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::HeapObject;
use forge_metadata::{ElementType, MethodSig};
use zeroize::Zeroizing;

use crate::aes_gcm::{
    managed_span_len, try_alloc_zeroizing_scratch, try_read_managed_byte_array_bounded,
    try_read_managed_span_bytes_bounded, write_managed_byte_array, write_managed_span_bytes,
    zero_managed_byte_array, zero_managed_span_bytes,
};
use crate::crypto::fixed_time_equals;
use crate::{CoreLibContext, CoreLibOutcome, CoreValue, collect_roots, require_arg};

/// Required RFC 8439 `ChaCha20-Poly1305` key size in bytes (256 bits).
pub const CHACHA20_POLY1305_KEY_LEN: usize = 32;
/// Required RFC 8439 `ChaCha20-Poly1305` nonce size in bytes (96 bits).
pub const CHACHA20_POLY1305_NONCE_LEN: usize = 12;
/// Required RFC 8439 `ChaCha20-Poly1305` authentication tag size in bytes (128 bits).
pub const CHACHA20_POLY1305_TAG_LEN: usize = 16;

const CHACHA20_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline]
const fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

/// Computes a single 64-byte RFC 8439 §2.3 `ChaCha20` block for `(key, counter, nonce)`.
fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> Zeroizing<[u8; 64]> {
    let mut initial = Zeroizing::new([0u32; 16]);
    initial[0] = CHACHA20_CONSTANTS[0];
    initial[1] = CHACHA20_CONSTANTS[1];
    initial[2] = CHACHA20_CONSTANTS[2];
    initial[3] = CHACHA20_CONSTANTS[3];
    for i in 0..8 {
        let base = i * 4;
        initial[4 + i] =
            u32::from_le_bytes([key[base], key[base + 1], key[base + 2], key[base + 3]]);
    }
    initial[12] = counter;
    for i in 0..3 {
        let base = i * 4;
        initial[13 + i] = u32::from_le_bytes([
            nonce[base],
            nonce[base + 1],
            nonce[base + 2],
            nonce[base + 3],
        ]);
    }

    let mut working = Zeroizing::new(*initial);
    for _ in 0..10 {
        // Column rounds
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = Zeroizing::new([0u8; 64]);
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]).to_le_bytes();
        let base = i * 4;
        out[base..base + 4].copy_from_slice(&word);
    }
    out
}

/// Applies `ChaCha20` XOR stream encryption/decryption starting at `initial_counter`.
fn chacha20_xor(
    key: &[u8; 32],
    initial_counter: u32,
    nonce: &[u8; 12],
    input: &[u8],
    output: &mut [u8],
) -> core::result::Result<(), BuiltInExceptionKind> {
    if input.len() != output.len() {
        return Err(BuiltInExceptionKind::ArgumentException);
    }
    let mut counter = initial_counter;
    for (in_chunk, out_chunk) in input.chunks(64).zip(output.chunks_mut(64)) {
        let block = chacha20_block(key, counter, nonce);
        for (o, (&i, &k)) in out_chunk.iter_mut().zip(in_chunk.iter().zip(block.iter())) {
            *o = i ^ k;
        }
        counter = counter
            .checked_add(1)
            .ok_or(BuiltInExceptionKind::CryptographicException)?;
    }
    Ok(())
}

/// Constant-time pure-safe RFC 8439 §2.5 `Poly1305` state (`radix-2^44` over `u128`).
struct Poly1305State {
    r0: u64,
    r1: u64,
    r2: u64,
    s1: u64,
    s2: u64,
    h0: u64,
    h1: u64,
    h2: u64,
    pad: Zeroizing<[u8; 16]>,
    buf: Zeroizing<[u8; 16]>,
    buf_len: usize,
}

impl Drop for Poly1305State {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.r0.zeroize();
        self.r1.zeroize();
        self.r2.zeroize();
        self.s1.zeroize();
        self.s2.zeroize();
        self.h0.zeroize();
        self.h1.zeroize();
        self.h2.zeroize();
    }
}

impl Poly1305State {
    const MASK44: u64 = 0x0FFF_FFFF_FFFF;
    const MASK42: u64 = 0x03FF_FFFF_FFFF;

    fn new(otk: &[u8; 32]) -> Self {
        let t0 = u64::from_le_bytes([
            otk[0], otk[1], otk[2], otk[3], otk[4], otk[5], otk[6], otk[7],
        ]) & 0x0FFF_FFFC_0FFF_FFFF;
        let t1 = u64::from_le_bytes([
            otk[8], otk[9], otk[10], otk[11], otk[12], otk[13], otk[14], otk[15],
        ]) & 0x0FFF_FFFC_0FFF_FFFC;

        let r0 = t0 & Self::MASK44;
        let r1 = ((t0 >> 44) | (t1 << 20)) & Self::MASK44;
        let r2 = (t1 >> 24) & Self::MASK42;
        let s1 = r1.wrapping_mul(20);
        let s2 = r2.wrapping_mul(20);

        let mut pad = Zeroizing::new([0u8; 16]);
        pad.copy_from_slice(&otk[16..32]);

        Self {
            r0,
            r1,
            r2,
            s1,
            s2,
            h0: 0,
            h1: 0,
            h2: 0,
            pad,
            buf: Zeroizing::new([0u8; 16]),
            buf_len: 0,
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    fn process_block(&mut self, block: &[u8; 16], is_final_partial: bool) {
        let hibit: u64 = if is_final_partial { 0 } else { 1u64 << 40 };
        let t0 = u64::from_le_bytes([
            block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
        ]);
        let t1 = u64::from_le_bytes([
            block[8], block[9], block[10], block[11], block[12], block[13], block[14], block[15],
        ]);

        let h0 = self.h0.wrapping_add(t0 & Self::MASK44);
        let h1 = self
            .h1
            .wrapping_add(((t0 >> 44) | (t1 << 20)) & Self::MASK44);
        let h2 = self.h2.wrapping_add((t1 >> 24) | hibit);

        let d0 = u128::from(h0) * u128::from(self.r0)
            + u128::from(h1) * u128::from(self.s2)
            + u128::from(h2) * u128::from(self.s1);
        let d1 = u128::from(h0) * u128::from(self.r1)
            + u128::from(h1) * u128::from(self.r0)
            + u128::from(h2) * u128::from(self.s2);
        let d2 = u128::from(h0) * u128::from(self.r2)
            + u128::from(h1) * u128::from(self.r1)
            + u128::from(h2) * u128::from(self.r0);

        let c0 = d0 >> 44;
        let mut nh0 = (d0 as u64) & Self::MASK44;
        let d1 = d1 + c0;
        let c1 = d1 >> 44;
        let mut nh1 = (d1 as u64) & Self::MASK44;
        let d2 = d2 + c1;
        let c2 = d2 >> 42;
        let nh2 = (d2 as u64) & Self::MASK42;

        nh0 = nh0.wrapping_add((c2 as u64).wrapping_mul(5));
        let c0 = nh0 >> 44;
        nh0 &= Self::MASK44;
        nh1 = nh1.wrapping_add(c0);

        self.h0 = nh0;
        self.h1 = nh1;
        self.h2 = nh2;
    }

    fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 16 {
                let block = *self.buf;
                self.buf_len = 0;
                self.process_block(&block, false);
            }
        }
        while data.len() >= 16 {
            let mut block = [0u8; 16];
            block.copy_from_slice(&data[..16]);
            self.process_block(&block, false);
            data = &data[16..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn update_pad16(&mut self, len: usize) {
        let rem = len & 15;
        if rem != 0 {
            let zeros = [0u8; 16];
            self.update(&zeros[..(16 - rem)]);
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            let mut block = [0u8; 16];
            block[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            block[self.buf_len] = 1;
            self.buf_len = 0;
            self.process_block(&block, true);
        }

        // Full carry propagation
        let mut h0 = self.h0;
        let mut h1 = self.h1;
        let mut h2 = self.h2;

        let mut c = h1 >> 44;
        h1 &= Self::MASK44;
        h2 = h2.wrapping_add(c);
        c = h2 >> 42;
        h2 &= Self::MASK42;
        h0 = h0.wrapping_add(c.wrapping_mul(5));
        c = h0 >> 44;
        h0 &= Self::MASK44;
        h1 = h1.wrapping_add(c);
        c = h1 >> 44;
        h1 &= Self::MASK44;
        h2 = h2.wrapping_add(c);
        c = h2 >> 42;
        h2 &= Self::MASK42;
        h0 = h0.wrapping_add(c.wrapping_mul(5));

        // Constant-time conditional subtraction of p = 2^130 - 5
        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 44;
        g0 &= Self::MASK44;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 44;
        g1 &= Self::MASK44;
        let g2 = h2.wrapping_add(c);

        let mask = (g2 >> 42).wrapping_neg();
        h0 = (h0 & !mask) | (g0 & mask);
        h1 = (h1 & !mask) | (g1 & mask);
        h2 = (h2 & !mask) | ((g2 & Self::MASK42) & mask);

        let f: u128 = u128::from(h0) | (u128::from(h1) << 44) | (u128::from(h2) << 88);
        let s: u128 = u128::from_le_bytes(*self.pad);
        f.wrapping_add(s).to_le_bytes()
    }
}

fn poly1305_aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let block0 = chacha20_block(key, 0, nonce);
    let mut otk = Zeroizing::new([0u8; 32]);
    otk.copy_from_slice(&block0[..32]);

    let mut mac = Poly1305State::new(&otk);
    mac.update(aad);
    mac.update_pad16(aad.len());
    mac.update(ciphertext);
    mac.update_pad16(ciphertext.len());
    mac.update(&(aad.len() as u64).to_le_bytes());
    mac.update(&(ciphertext.len() as u64).to_le_bytes());
    mac.finalize()
}

/// Encrypts `plaintext` with RFC 8439 `ChaCha20-Poly1305` into `ciphertext_out` and `tag_out`.
///
/// # Errors
///
/// Returns `BuiltInExceptionKind::ArgumentException` on invalid buffer lengths.
pub fn chacha20_poly1305_encrypt_into(
    key: &[u8; 32],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    ciphertext_out: &mut [u8],
    tag_out: &mut [u8],
) -> core::result::Result<(), BuiltInExceptionKind> {
    if plaintext.len() != ciphertext_out.len()
        || nonce.len() != CHACHA20_POLY1305_NONCE_LEN
        || tag_out.len() != CHACHA20_POLY1305_TAG_LEN
    {
        return Err(BuiltInExceptionKind::ArgumentException);
    }
    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(nonce);
    chacha20_xor(key, 1, &nonce_arr, plaintext, ciphertext_out)?;
    let tag = poly1305_aead_tag(key, &nonce_arr, aad, ciphertext_out);
    tag_out.copy_from_slice(&tag);
    Ok(())
}

/// Verifies `tag` in constant time and decrypts `ciphertext` with RFC 8439 `ChaCha20-Poly1305`
/// into `plaintext_out`. On tag mismatch, zeroes `plaintext_out` and returns
/// `BuiltInExceptionKind::AuthenticationTagMismatchException`.
///
/// # Errors
///
/// Returns `BuiltInExceptionKind::ArgumentException` on invalid buffer lengths or
/// `BuiltInExceptionKind::AuthenticationTagMismatchException` if the authentication tag fails.
pub fn chacha20_poly1305_decrypt_into(
    key: &[u8; 32],
    nonce: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
    aad: &[u8],
    plaintext_out: &mut [u8],
) -> core::result::Result<(), BuiltInExceptionKind> {
    if ciphertext.len() != plaintext_out.len()
        || nonce.len() != CHACHA20_POLY1305_NONCE_LEN
        || tag.len() != CHACHA20_POLY1305_TAG_LEN
    {
        return Err(BuiltInExceptionKind::ArgumentException);
    }
    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(nonce);
    let expected_tag = poly1305_aead_tag(key, &nonce_arr, aad, ciphertext);
    if !fixed_time_equals(&expected_tag, tag) {
        plaintext_out.fill(0);
        return Err(BuiltInExceptionKind::AuthenticationTagMismatchException);
    }
    chacha20_xor(key, 1, &nonce_arr, ciphertext, plaintext_out)
}

fn validate_chacha20_lengths(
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
    if nonce_len != CHACHA20_POLY1305_NONCE_LEN {
        return Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentException,
            "The specified nonce is not a valid size for this algorithm.",
        ));
    }
    if tag_len != CHACHA20_POLY1305_TAG_LEN {
        return Err(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::ArgumentException,
            "The specified tag is not a valid size for this algorithm.",
        ));
    }
    Ok(())
}

// ============================================================================
// CoreLib Dispatch: ChaCha20Poly1305
// ============================================================================

fn construct_chacha20_poly1305(
    ctx: &mut CoreLibContext<'_>,
    roots: &[forge_gc::GcRef],
    key: &[u8],
) -> Result<CoreLibOutcome> {
    if key.len() != CHACHA20_POLY1305_KEY_LEN {
        return Ok(CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::CryptographicException,
            "Specified key is not a valid size for this algorithm.",
        ));
    }
    let mut key_arr = Zeroizing::new([0u8; 32]);
    key_arr.copy_from_slice(key);
    ctx.maybe_gc(roots)?;
    let obj_ref = ctx.heap.alloc_chacha20_poly1305(*key_arr)?;
    Ok(CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(
        obj_ref,
    ))))
}

pub(crate) fn dispatch_chacha20_poly1305_ctor(
    ctx: &mut CoreLibContext<'_>,
    sig: &MethodSig,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let roots = collect_roots(None, args);
    match sig.params.as_slice() {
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
                    format!("ChaCha20Poly1305..ctor(byte[]) expected byte[], found {key_arg}"),
                ));
            };
            let key = match try_read_managed_byte_array_bounded(
                ctx,
                key_ref,
                "ChaCha20Poly1305..ctor",
            )? {
                Ok(k) => k,
                Err(outcome) => return Ok(outcome),
            };
            construct_chacha20_poly1305(ctx, &roots, &key)
        }
        [ElementType::GenericInst { .. }] => {
            let key = match try_read_managed_span_bytes_bounded(
                ctx,
                require_arg(args, 0)?,
                "ChaCha20Poly1305..ctor",
            )? {
                Ok(k) => k,
                Err(outcome) => return Ok(outcome),
            };
            construct_chacha20_poly1305(ctx, &roots, &key)
        }
        _ => Ok(CoreLibOutcome::NotHandled),
    }
}

pub(crate) fn dispatch_chacha20_poly1305_static(
    method_name: &str,
    sig: &MethodSig,
) -> CoreLibOutcome {
    if sig.params.is_empty() && method_name == "get_IsSupported" {
        return CoreLibOutcome::Returned(Some(CoreValue::I32(1)));
    }
    CoreLibOutcome::NotHandled
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_chacha20_poly1305_instance(
    ctx: &mut CoreLibContext<'_>,
    method_name: &str,
    sig: &MethodSig,
    receiver: CoreValue,
    args: &[CoreValue],
) -> Result<CoreLibOutcome> {
    let CoreValue::ObjectRef(cipher_ref) = receiver else {
        if receiver == CoreValue::Null {
            return Ok(CoreLibOutcome::throw(
                BuiltInExceptionKind::NullReferenceException,
            ));
        }
        return Err(ForgeError::runtime(
            509,
            format!("ChaCha20Poly1305::{method_name} requires object receiver, found {receiver}"),
        ));
    };

    if method_name == "Dispose" && sig.params.is_empty() {
        crate::crypto::dispose_crypto_object(ctx, cipher_ref)?;
        return Ok(CoreLibOutcome::Returned(None));
    }

    let (key, disposed) = match ctx.heap.get(cipher_ref)? {
        HeapObject::ChaCha20Poly1305 { key, disposed } => (Zeroizing::new(*key), *disposed),
        other => {
            return Err(ForgeError::runtime(
                506,
                format!(
                    "expected ChaCha20Poly1305, found {}",
                    other.runtime_type_id()
                ),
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
                        format!("ChaCha20Poly1305.Encrypt expected byte[] nonce, found {other}"),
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
                        format!(
                            "ChaCha20Poly1305.Encrypt expected byte[] plaintext, found {other}"
                        ),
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
                        format!(
                            "ChaCha20Poly1305.Encrypt expected byte[] ciphertext, found {other}"
                        ),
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
                        format!("ChaCha20Poly1305.Encrypt expected byte[] tag, found {other}"),
                    ));
                }
            };
            let aad_opt = match require_arg(args, 4)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(r) => Some(r),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "ChaCha20Poly1305.Encrypt expected byte[]? associatedData, found {other}"
                        ),
                    ));
                }
            };

            let (_, nonce_len) = ctx.heap.array_info(nonce_ref)?;
            let (_, pt_len) = ctx.heap.array_info(pt_ref)?;
            let (_, ct_len) = ctx.heap.array_info(ct_ref)?;
            let (_, tag_len) = ctx.heap.array_info(tag_ref)?;

            if let Err(outcome) = validate_chacha20_lengths(nonce_len, pt_len, ct_len, tag_len) {
                return Ok(outcome);
            }
            if disposed {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ObjectDisposedException,
                    "Cannot access a disposed object. Object name: 'ChaCha20Poly1305'.",
                ));
            }

            let nonce = match try_read_managed_byte_array_bounded(
                ctx,
                nonce_ref,
                "ChaCha20Poly1305.Encrypt",
            )? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            let pt =
                match try_read_managed_byte_array_bounded(ctx, pt_ref, "ChaCha20Poly1305.Encrypt")?
                {
                    Ok(b) => b,
                    Err(outcome) => return Ok(outcome),
                };
            let aad = match aad_opt {
                Some(r) => {
                    match try_read_managed_byte_array_bounded(ctx, r, "ChaCha20Poly1305.Encrypt")? {
                        Ok(b) => b,
                        Err(outcome) => return Ok(outcome),
                    }
                }
                None => Zeroizing::new(Vec::new()),
            };

            let mut ct_buf =
                match try_alloc_zeroizing_scratch(ctx, ct_len, "ChaCha20Poly1305.Encrypt") {
                    Ok(b) => b,
                    Err(outcome) => return Ok(outcome),
                };
            let mut tag_buf =
                match try_alloc_zeroizing_scratch(ctx, tag_len, "ChaCha20Poly1305.Encrypt") {
                    Ok(b) => b,
                    Err(outcome) => return Ok(outcome),
                };

            if let Err(kind) =
                chacha20_poly1305_encrypt_into(&key, &nonce, &pt, &aad, &mut ct_buf, &mut tag_buf)
            {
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

            let nonce_len = managed_span_len(ctx, nonce_arg, "ChaCha20Poly1305.Encrypt")?;
            let pt_len = managed_span_len(ctx, pt_arg, "ChaCha20Poly1305.Encrypt")?;
            let ct_len = managed_span_len(ctx, ct_arg, "ChaCha20Poly1305.Encrypt")?;
            let tag_len = managed_span_len(ctx, tag_arg, "ChaCha20Poly1305.Encrypt")?;

            if let Err(outcome) = validate_chacha20_lengths(nonce_len, pt_len, ct_len, tag_len) {
                return Ok(outcome);
            }
            if disposed {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ObjectDisposedException,
                    "Cannot access a disposed object. Object name: 'ChaCha20Poly1305'.",
                ));
            }

            let nonce = match try_read_managed_span_bytes_bounded(
                ctx,
                nonce_arg,
                "ChaCha20Poly1305.Encrypt",
            )? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            let pt =
                match try_read_managed_span_bytes_bounded(ctx, pt_arg, "ChaCha20Poly1305.Encrypt")?
                {
                    Ok(b) => b,
                    Err(outcome) => return Ok(outcome),
                };
            let aad = match try_read_managed_span_bytes_bounded(
                ctx,
                aad_arg,
                "ChaCha20Poly1305.Encrypt",
            )? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };

            let mut ct_buf =
                match try_alloc_zeroizing_scratch(ctx, ct_len, "ChaCha20Poly1305.Encrypt") {
                    Ok(b) => b,
                    Err(outcome) => return Ok(outcome),
                };
            let mut tag_buf =
                match try_alloc_zeroizing_scratch(ctx, tag_len, "ChaCha20Poly1305.Encrypt") {
                    Ok(b) => b,
                    Err(outcome) => return Ok(outcome),
                };

            if let Err(kind) =
                chacha20_poly1305_encrypt_into(&key, &nonce, &pt, &aad, &mut ct_buf, &mut tag_buf)
            {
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
                        format!("ChaCha20Poly1305.Decrypt expected byte[] nonce, found {other}"),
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
                        format!(
                            "ChaCha20Poly1305.Decrypt expected byte[] ciphertext, found {other}"
                        ),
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
                        format!("ChaCha20Poly1305.Decrypt expected byte[] tag, found {other}"),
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
                        format!(
                            "ChaCha20Poly1305.Decrypt expected byte[] plaintext, found {other}"
                        ),
                    ));
                }
            };
            let aad_opt = match require_arg(args, 4)? {
                CoreValue::Null => None,
                CoreValue::ObjectRef(r) => Some(r),
                other => {
                    return Err(ForgeError::runtime(
                        509,
                        format!(
                            "ChaCha20Poly1305.Decrypt expected byte[]? associatedData, found {other}"
                        ),
                    ));
                }
            };

            let (_, nonce_len) = ctx.heap.array_info(nonce_ref)?;
            let (_, ct_len) = ctx.heap.array_info(ct_ref)?;
            let (_, tag_len) = ctx.heap.array_info(tag_ref)?;
            let (_, pt_len) = ctx.heap.array_info(pt_ref)?;

            if let Err(outcome) = validate_chacha20_lengths(nonce_len, ct_len, pt_len, tag_len) {
                return Ok(outcome);
            }
            if disposed {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ObjectDisposedException,
                    "Cannot access a disposed object. Object name: 'ChaCha20Poly1305'.",
                ));
            }

            let nonce = match try_read_managed_byte_array_bounded(
                ctx,
                nonce_ref,
                "ChaCha20Poly1305.Decrypt",
            )? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            let ct =
                match try_read_managed_byte_array_bounded(ctx, ct_ref, "ChaCha20Poly1305.Decrypt")?
                {
                    Ok(b) => b,
                    Err(outcome) => return Ok(outcome),
                };
            let tag = match try_read_managed_byte_array_bounded(
                ctx,
                tag_ref,
                "ChaCha20Poly1305.Decrypt",
            )? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            let aad = match aad_opt {
                Some(r) => {
                    match try_read_managed_byte_array_bounded(ctx, r, "ChaCha20Poly1305.Decrypt")? {
                        Ok(b) => b,
                        Err(outcome) => return Ok(outcome),
                    }
                }
                None => Zeroizing::new(Vec::new()),
            };

            let mut pt_buf =
                match try_alloc_zeroizing_scratch(ctx, pt_len, "ChaCha20Poly1305.Decrypt") {
                    Ok(b) => b,
                    Err(outcome) => return Ok(outcome),
                };

            match chacha20_poly1305_decrypt_into(&key, &nonce, &ct, &tag, &aad, &mut pt_buf) {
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

            let nonce_len = managed_span_len(ctx, nonce_arg, "ChaCha20Poly1305.Decrypt")?;
            let ct_len = managed_span_len(ctx, ct_arg, "ChaCha20Poly1305.Decrypt")?;
            let tag_len = managed_span_len(ctx, tag_arg, "ChaCha20Poly1305.Decrypt")?;
            let pt_len = managed_span_len(ctx, pt_arg, "ChaCha20Poly1305.Decrypt")?;

            if let Err(outcome) = validate_chacha20_lengths(nonce_len, ct_len, pt_len, tag_len) {
                return Ok(outcome);
            }
            if disposed {
                return Ok(CoreLibOutcome::throw_with_message(
                    BuiltInExceptionKind::ObjectDisposedException,
                    "Cannot access a disposed object. Object name: 'ChaCha20Poly1305'.",
                ));
            }

            let nonce = match try_read_managed_span_bytes_bounded(
                ctx,
                nonce_arg,
                "ChaCha20Poly1305.Decrypt",
            )? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            let ct =
                match try_read_managed_span_bytes_bounded(ctx, ct_arg, "ChaCha20Poly1305.Decrypt")?
                {
                    Ok(b) => b,
                    Err(outcome) => return Ok(outcome),
                };
            let tag = match try_read_managed_span_bytes_bounded(
                ctx,
                tag_arg,
                "ChaCha20Poly1305.Decrypt",
            )? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };
            let aad = match try_read_managed_span_bytes_bounded(
                ctx,
                aad_arg,
                "ChaCha20Poly1305.Decrypt",
            )? {
                Ok(b) => b,
                Err(outcome) => return Ok(outcome),
            };

            let mut pt_buf =
                match try_alloc_zeroizing_scratch(ctx, pt_len, "ChaCha20Poly1305.Decrypt") {
                    Ok(b) => b,
                    Err(outcome) => return Ok(outcome),
                };

            match chacha20_poly1305_decrypt_into(&key, &nonce, &ct, &tag, &aad, &mut pt_buf) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8439_section_2_3_2_chacha20_block_vector() {
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let nonce: [u8; 12] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let block = chacha20_block(&key, 1, &nonce);
        let expected: [u8; 64] = [
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20,
            0x71, 0xc4, 0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a,
            0xc3, 0xd4, 0x6c, 0x4e, 0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2,
            0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2, 0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9,
            0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e,
        ];
        assert_eq!(&block[..], &expected[..]);
    }

    #[test]
    fn rfc8439_section_2_5_2_poly1305_vector() {
        let otk: [u8; 32] = [
            0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5,
            0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf,
            0x41, 0x49, 0xf5, 0x1b,
        ];
        let msg = b"Cryptographic Forum Research Group";
        let mut mac = Poly1305State::new(&otk);
        mac.update(msg);
        let tag = mac.finalize();
        let expected: [u8; 16] = [
            0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01,
            0x27, 0xa9,
        ];
        assert_eq!(tag, expected);
    }

    #[test]
    fn rfc8439_section_2_8_2_aead_vector_and_tamper_zeroization() {
        let key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce: [u8; 12] = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct: [u8; 114] = [
            0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef,
            0x7e, 0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7,
            0x36, 0xee, 0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa,
            0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29,
            0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77,
            0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4,
            0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4,
            0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
            0x61, 0x16,
        ];
        let expected_tag: [u8; 16] = [
            0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60,
            0x06, 0x91,
        ];

        let mut ct = vec![0u8; plaintext.len()];
        let mut tag = [0u8; 16];
        assert!(
            chacha20_poly1305_encrypt_into(&key, &nonce, plaintext, &aad, &mut ct, &mut tag)
                .is_ok()
        );
        assert_eq!(ct.as_slice(), &expected_ct[..]);
        assert_eq!(tag, expected_tag);

        let mut pt = vec![0xAAu8; plaintext.len()];
        assert!(chacha20_poly1305_decrypt_into(&key, &nonce, &ct, &tag, &aad, &mut pt).is_ok());
        assert_eq!(pt.as_slice(), &plaintext[..]);

        // Tampered tag MUST fail with AuthenticationTagMismatchException and zeroize `pt`!
        let mut bad_tag = tag;
        bad_tag[15] ^= 0x01;
        pt.fill(0xCC);
        assert_eq!(
            chacha20_poly1305_decrypt_into(&key, &nonce, &ct, &bad_tag, &aad, &mut pt),
            Err(BuiltInExceptionKind::AuthenticationTagMismatchException)
        );
        assert!(
            pt.iter().all(|&b| b == 0),
            "plaintext output must be zeroized on tag failure"
        );
    }
}
