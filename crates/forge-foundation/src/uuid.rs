//! Pure-safe RFC 9562 UUID v4/v7 generation, monotonic v7 ordering, and strict parsing.
//!
//! All random bit acquisition flows strictly through FORGE's fail-closed operating-system
//! CSPRNG ([`crate::fill_os_random_bytes`] / [`crate::EntropySource`]). There is no weak
//! fallback PRNG.

use core::fmt;
use core::str::FromStr;
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use crate::entropy::{EntropySource, OsEntropySource, fill_os_random_bytes};
use crate::error::{ErrorCode, ErrorDomain, ForgeError};

/// Error code returned when parsing an invalid UUID string representation.
pub const ERR_INVALID_UUID: ErrorCode = ErrorCode::new(ErrorDomain::Foundation, 5);

/// Maximum 48-bit unsigned Unix millisecond timestamp representable in RFC 9562 UUID v7.
pub const MAX_V7_TIMESTAMP_MILLIS: u64 = 0x0000_FFFF_FFFF_FFFF;

const MAX_RAND_A: u16 = 0x0FFF;
const MAX_RAND_B: u64 = (1_u64 << 62) - 1;
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Fail-closed entropy error returned when the operating-system CSPRNG cannot supply
/// random bytes for UUID generation.
#[derive(Debug, Error)]
#[error("{inner}")]
pub struct EntropyError {
    inner: ForgeError,
}

impl EntropyError {
    /// Returns the underlying structured [`ForgeError`].
    pub const fn as_forge_error(&self) -> &ForgeError {
        &self.inner
    }

    /// Consumes this error and returns the underlying [`ForgeError`].
    pub fn into_forge_error(self) -> ForgeError {
        self.inner
    }

    /// Returns the FORGE [`ErrorCode`] (typically [`crate::ERR_OS_ENTROPY_FAILED`]).
    pub const fn code(&self) -> ErrorCode {
        self.inner.code()
    }
}

impl From<ForgeError> for EntropyError {
    fn from(inner: ForgeError) -> Self {
        Self { inner }
    }
}

impl From<EntropyError> for ForgeError {
    fn from(err: EntropyError) -> Self {
        err.inner
    }
}

/// Strict parsing error returned by [`Uuid::parse_str`] and [`FromStr`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UuidParseError {
    /// Input length was neither 36 (hyphenated) nor 32 (compact hex).
    #[error("invalid UUID length {actual}: expected 36 hyphenated or 32 compact hex characters")]
    InvalidLength {
        /// Actual byte length of the rejected input.
        actual: usize,
    },
    /// Hyphenated UUID did not have `'-'` at a canonical separator position.
    #[error("invalid UUID hyphen placement at byte index {index}")]
    InvalidHyphenPlacement {
        /// Zero-based byte index where a `'-'` separator was required.
        index: usize,
    },
    /// Input contained a non-hexadecimal character.
    #[error("invalid hexadecimal character (0x{byte:02x}) at byte index {index}")]
    InvalidHexCharacter {
        /// Zero-based byte index of the offending byte.
        index: usize,
        /// Offending raw byte value.
        byte: u8,
    },
}

impl From<UuidParseError> for ForgeError {
    fn from(err: UuidParseError) -> Self {
        Self::new(ERR_INVALID_UUID, err.to_string())
    }
}

/// RFC 9562 UUID variant field decoded from octet 8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UuidVariant {
    /// Reserved for NCS backward compatibility (`0xxx`).
    Ncs,
    /// RFC 9562 / RFC 4122 standard variant (`10xx`).
    Rfc9562,
    /// Reserved for Microsoft Corporation backward compatibility (`110x`).
    Microsoft,
    /// Reserved for future definition (`111x`).
    Future,
}

impl fmt::Display for UuidVariant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ncs => f.write_str("ncs"),
            Self::Rfc9562 => f.write_str("rfc9562"),
            Self::Microsoft => f.write_str("microsoft"),
            Self::Future => f.write_str("future"),
        }
    }
}

/// Pure-safe 128-bit RFC 9562 Universally Unique Identifier (`[u8; 16]`).
///
/// Big-endian byte ordering preserves natural chronological and lexicographical
/// ordering for RFC 9562 version 7 UUIDs.
///
/// # Examples
///
/// ```
/// use forge_foundation::{Uuid, UuidVariant};
///
/// let id = Uuid::new_v7(1_735_689_600_123)?;
/// assert_eq!(id.version(), 7);
/// assert_eq!(id.variant(), UuidVariant::Rfc9562);
/// assert_eq!(id.timestamp_millis_v7(), Some(1_735_689_600_123));
///
/// let parsed = Uuid::parse_str(&id.to_hyphenated_string())?;
/// assert_eq!(parsed, id);
/// # Ok::<(), forge_foundation::ForgeError>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Uuid([u8; 16]);

impl Uuid {
    /// The nil UUID (`00000000-0000-0000-0000-000000000000`).
    pub const NIL: Self = Self([0_u8; 16]);

    /// The max UUID (`ffffffff-ffff-ffff-ffff-ffffffffffff`).
    pub const MAX: Self = Self([0xFF_u8; 16]);

    /// Constructs a [`Uuid`] directly from its 16 raw big-endian bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Borrows the 16 raw big-endian bytes of this [`Uuid`].
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Consumes this [`Uuid`] and returns its 16 raw big-endian bytes.
    pub const fn into_bytes(self) -> [u8; 16] {
        self.0
    }

    /// Returns `true` if all 128 bits are zero ([`Self::NIL`]).
    pub const fn is_nil(self) -> bool {
        let mut i = 0;
        while i < 16 {
            if self.0[i] != 0 {
                return false;
            }
            i += 1;
        }
        true
    }

    /// Generates a new RFC 9562 version 4 (random) UUID using the fail-closed
    /// operating-system CSPRNG ([`fill_os_random_bytes`]).
    ///
    /// # Errors
    ///
    /// Returns [`EntropyError`] if the operating-system CSPRNG fails.
    pub fn new_v4() -> Result<Self, EntropyError> {
        let mut bytes = [0_u8; 16];
        fill_os_random_bytes(&mut bytes)?;
        Ok(apply_v4_bits(bytes))
    }

    /// Generates a new RFC 9562 version 4 UUID using a caller-supplied [`EntropySource`].
    ///
    /// # Errors
    ///
    /// Returns [`EntropyError`] if `source` fails to produce 16 random bytes.
    pub fn new_v4_with_source(source: &dyn EntropySource) -> Result<Self, EntropyError> {
        let mut bytes = [0_u8; 16];
        source.fill_bytes(&mut bytes)?;
        Ok(apply_v4_bits(bytes))
    }

    /// Generates a new RFC 9562 version 7 (Unix Epoch millisecond + 74-bit OS CSPRNG) UUID.
    ///
    /// Encodes the low 48 bits of `unix_millis` in big-endian byte order, sets version
    /// `7` and variant `10xx`, and fills all 74 random bits from [`fill_os_random_bytes`].
    ///
    /// # Errors
    ///
    /// Returns [`EntropyError`] if the operating-system CSPRNG fails.
    pub fn new_v7(unix_millis: u64) -> Result<Self, EntropyError> {
        let mut rand_bytes = [0_u8; 10];
        fill_os_random_bytes(&mut rand_bytes)?;
        Ok(assemble_v7(unix_millis, rand_bytes))
    }

    /// Generates a new RFC 9562 version 7 UUID using a caller-supplied [`EntropySource`].
    ///
    /// # Errors
    ///
    /// Returns [`EntropyError`] if `source` fails to produce 10 random bytes.
    pub fn new_v7_with_source(
        unix_millis: u64,
        source: &dyn EntropySource,
    ) -> Result<Self, EntropyError> {
        let mut rand_bytes = [0_u8; 10];
        source.fill_bytes(&mut rand_bytes)?;
        Ok(assemble_v7(unix_millis, rand_bytes))
    }

    /// Generates a new RFC 9562 version 7 UUID stamped with the current system UTC time.
    ///
    /// # Errors
    ///
    /// Returns [`EntropyError`] if the operating-system CSPRNG fails.
    pub fn new_v7_now() -> Result<Self, EntropyError> {
        Self::new_v7(current_unix_millis())
    }

    /// Parses a UUID from either canonical 36-character hyphenated format
    /// (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`) or compact 32-character hexadecimal
    /// format, case-insensitively.
    ///
    /// Strictly rejects any other length, misplaced hyphens, whitespace, braces,
    /// or non-hexadecimal characters.
    ///
    /// # Errors
    ///
    /// Returns [`UuidParseError`] describing the exact syntax violation.
    pub fn parse_str(input: &str) -> Result<Self, UuidParseError> {
        let raw = input.as_bytes();
        let mut out = [0_u8; 16];

        match raw.len() {
            32 => {
                for (byte_idx, slot) in out.iter_mut().enumerate() {
                    let hi_idx = byte_idx * 2;
                    let lo_idx = hi_idx + 1;
                    let hi = decode_hex_nibble(raw[hi_idx], hi_idx)?;
                    let lo = decode_hex_nibble(raw[lo_idx], lo_idx)?;
                    *slot = (hi << 4) | lo;
                }
                Ok(Self(out))
            }
            36 => {
                for &sep_idx in &[8_usize, 13, 18, 23] {
                    if raw[sep_idx] != b'-' {
                        return Err(UuidParseError::InvalidHyphenPlacement { index: sep_idx });
                    }
                }
                let mut src = 0_usize;
                for slot in &mut out {
                    if matches!(src, 8 | 13 | 18 | 23) {
                        src += 1;
                    }
                    let hi = decode_hex_nibble(raw[src], src)?;
                    let lo = decode_hex_nibble(raw[src + 1], src + 1)?;
                    *slot = (hi << 4) | lo;
                    src += 2;
                }
                Ok(Self(out))
            }
            actual => Err(UuidParseError::InvalidLength { actual }),
        }
    }

    /// Formats this UUID as a canonical 36-character lowercase hyphenated string.
    pub fn to_hyphenated_string(&self) -> String {
        let mut buf = [0_u8; 36];
        let mut dst = 0_usize;
        for (i, &byte) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                buf[dst] = b'-';
                dst += 1;
            }
            buf[dst] = HEX_LOWER[usize::from(byte >> 4)];
            buf[dst + 1] = HEX_LOWER[usize::from(byte & 0x0F)];
            dst += 2;
        }
        String::from_utf8(buf.to_vec()).unwrap_or_default()
    }

    /// Formats this UUID as a compact 32-character lowercase hexadecimal string.
    pub fn to_simple_string(&self) -> String {
        let mut buf = [0_u8; 32];
        for (i, &byte) in self.0.iter().enumerate() {
            buf[i * 2] = HEX_LOWER[usize::from(byte >> 4)];
            buf[i * 2 + 1] = HEX_LOWER[usize::from(byte & 0x0F)];
        }
        String::from_utf8(buf.to_vec()).unwrap_or_default()
    }

    /// Returns the 4-bit UUID version nibble from octet 6 (`4` for v4, `7` for v7).
    pub const fn version(&self) -> u8 {
        (self.0[6] >> 4) & 0x0F
    }

    /// Returns the decoded [`UuidVariant`] from octet 8.
    pub const fn variant(&self) -> UuidVariant {
        let octet = self.0[8];
        if (octet & 0x80) == 0x00 {
            UuidVariant::Ncs
        } else if (octet & 0xC0) == 0x80 {
            UuidVariant::Rfc9562
        } else if (octet & 0xE0) == 0xC0 {
            UuidVariant::Microsoft
        } else {
            UuidVariant::Future
        }
    }

    /// Extracts the 48-bit Unix millisecond timestamp if and only if this UUID is a
    /// valid RFC 9562 version 7 UUID (`version() == 7` and `variant() == UuidVariant::Rfc9562`).
    pub const fn timestamp_millis_v7(&self) -> Option<u64> {
        if self.version() != 7 || !matches!(self.variant(), UuidVariant::Rfc9562) {
            return None;
        }
        let ts_bytes = [
            0, 0, self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5],
        ];
        Some(u64::from_be_bytes(ts_bytes))
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hyphenated_string())
    }
}

impl fmt::Debug for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Uuid({})", self.to_hyphenated_string())
    }
}

impl FromStr for Uuid {
    type Err = UuidParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

impl Serialize for Uuid {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hyphenated_string())
    }
}

impl<'de> Deserialize<'de> for Uuid {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse_str(&raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Default)]
struct MonotonicV7State {
    ts_ms: Option<u64>,
    rand_a: u16,
    rand_b: u64,
}

/// Thread-safe RFC 9562 UUID v7 generator guaranteeing strictly increasing byte and
/// canonical string order even when many UUIDs are generated within the exact same
/// millisecond or when the supplied clock regresses.
///
/// Implements RFC 9562 Section 6.2 monotonic sub-millisecond counter progression
/// backed by FORGE's fail-closed operating-system CSPRNG.
///
/// # Examples
///
/// ```
/// use forge_foundation::MonotonicUuidV7Generator;
///
/// let generator = MonotonicUuidV7Generator::new();
/// let a = generator.next_v7(1_735_689_600_000)?;
/// let b = generator.next_v7(1_735_689_600_000)?;
/// let c = generator.next_v7(1_735_689_600_000)?;
///
/// assert!(a < b && b < c);
/// assert!(a.to_hyphenated_string() < b.to_hyphenated_string());
/// assert!(b.to_hyphenated_string() < c.to_hyphenated_string());
/// # Ok::<(), forge_foundation::ForgeError>(())
/// ```
#[derive(Debug, Default)]
pub struct MonotonicUuidV7Generator {
    state: Mutex<MonotonicV7State>,
}

impl MonotonicUuidV7Generator {
    /// Creates a new [`MonotonicUuidV7Generator`].
    pub const fn new() -> Self {
        Self {
            state: Mutex::new(MonotonicV7State {
                ts_ms: None,
                rand_a: 0,
                rand_b: 0,
            }),
        }
    }

    /// Generates the next strictly monotonic RFC 9562 UUID v7 for `unix_millis` using
    /// the fail-closed operating-system CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`EntropyError`] if the operating-system CSPRNG fails.
    pub fn next_v7(&self, unix_millis: u64) -> Result<Uuid, EntropyError> {
        self.next_v7_with_source(unix_millis, &OsEntropySource)
    }

    /// Generates the next strictly monotonic RFC 9562 UUID v7 for `unix_millis` using
    /// a caller-supplied [`EntropySource`].
    ///
    /// # Errors
    ///
    /// Returns [`EntropyError`] if `source` fails to supply cryptographically secure bytes.
    pub fn next_v7_with_source(
        &self,
        unix_millis: u64,
        source: &dyn EntropySource,
    ) -> Result<Uuid, EntropyError> {
        let mut rand_bytes = [0_u8; 10];
        source.fill_bytes(&mut rand_bytes)?;

        let requested_ts = unix_millis & MAX_V7_TIMESTAMP_MILLIS;
        let fresh_rand_a = u16::from_be_bytes([rand_bytes[0] & 0x0F, rand_bytes[1]]);
        let fresh_rand_b = u64::from_be_bytes([
            rand_bytes[2] & 0x3F,
            rand_bytes[3],
            rand_bytes[4],
            rand_bytes[5],
            rand_bytes[6],
            rand_bytes[7],
            rand_bytes[8],
            rand_bytes[9],
        ]);

        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (ts, rand_a, rand_b) = match guard.ts_ms {
            Some(last_ts) if requested_ts <= last_ts => {
                if guard.rand_a < MAX_RAND_A {
                    (last_ts, guard.rand_a + 1, fresh_rand_b)
                } else if guard.rand_b < MAX_RAND_B {
                    (last_ts, MAX_RAND_A, guard.rand_b + 1)
                } else {
                    let next_ts = last_ts.wrapping_add(1) & MAX_V7_TIMESTAMP_MILLIS;
                    (next_ts, 0, fresh_rand_b)
                }
            }
            _ => (requested_ts, fresh_rand_a, fresh_rand_b),
        };

        guard.ts_ms = Some(ts);
        guard.rand_a = rand_a;
        guard.rand_b = rand_b;
        drop(guard);

        Ok(encode_v7_parts(ts, rand_a, rand_b))
    }

    /// Generates the next strictly monotonic RFC 9562 UUID v7 stamped with the current
    /// system UTC time.
    ///
    /// # Errors
    ///
    /// Returns [`EntropyError`] if the operating-system CSPRNG fails.
    pub fn next_v7_now(&self) -> Result<Uuid, EntropyError> {
        self.next_v7(current_unix_millis())
    }
}

const fn apply_v4_bits(mut bytes: [u8; 16]) -> Uuid {
    bytes[6] = (bytes[6] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    Uuid(bytes)
}

const fn assemble_v7(unix_millis: u64, rand_bytes: [u8; 10]) -> Uuid {
    let ts_full = (unix_millis & MAX_V7_TIMESTAMP_MILLIS).to_be_bytes();
    let mut bytes = [0_u8; 16];
    bytes[0] = ts_full[2];
    bytes[1] = ts_full[3];
    bytes[2] = ts_full[4];
    bytes[3] = ts_full[5];
    bytes[4] = ts_full[6];
    bytes[5] = ts_full[7];
    bytes[6] = (rand_bytes[0] & 0x0F) | 0x70;
    bytes[7] = rand_bytes[1];
    bytes[8] = (rand_bytes[2] & 0x3F) | 0x80;
    bytes[9] = rand_bytes[3];
    bytes[10] = rand_bytes[4];
    bytes[11] = rand_bytes[5];
    bytes[12] = rand_bytes[6];
    bytes[13] = rand_bytes[7];
    bytes[14] = rand_bytes[8];
    bytes[15] = rand_bytes[9];
    Uuid(bytes)
}

const fn encode_v7_parts(unix_millis: u64, rand_a: u16, rand_b: u64) -> Uuid {
    let ts_full = (unix_millis & MAX_V7_TIMESTAMP_MILLIS).to_be_bytes();
    let ra = rand_a.to_be_bytes();
    let rb = rand_b.to_be_bytes();
    Uuid([
        ts_full[2],
        ts_full[3],
        ts_full[4],
        ts_full[5],
        ts_full[6],
        ts_full[7],
        (ra[0] & 0x0F) | 0x70,
        ra[1],
        (rb[0] & 0x3F) | 0x80,
        rb[1],
        rb[2],
        rb[3],
        rb[4],
        rb[5],
        rb[6],
        rb[7],
    ])
}

const fn decode_hex_nibble(byte: u8, index: usize) -> Result<u8, UuidParseError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(UuidParseError::InvalidHexCharacter { index, byte }),
    }
}

fn current_unix_millis() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    u64::try_from(millis).unwrap_or(MAX_V7_TIMESTAMP_MILLIS)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::entropy::ERR_OS_ENTROPY_FAILED;
    use crate::error::Result as ForgeResult;

    struct FixedEntropy(u8);

    impl EntropySource for FixedEntropy {
        fn fill_bytes(&self, dest: &mut [u8]) -> ForgeResult<()> {
            dest.fill(self.0);
            Ok(())
        }
    }

    struct FailingEntropy;

    impl EntropySource for FailingEntropy {
        fn fill_bytes(&self, dest: &mut [u8]) -> ForgeResult<()> {
            Err(
                ForgeError::new(ERR_OS_ENTROPY_FAILED, "simulated CSPRNG failure")
                    .with_context(format!("requested {} byte(s)", dest.len())),
            )
        }
    }

    #[test]
    fn uuid_v4_sets_rfc9562_version_and_variant_and_produces_unique_values() -> ForgeResult<()> {
        let mut seen = HashSet::new();
        for _ in 0..64 {
            let id = Uuid::new_v4()?;
            assert_eq!(id.version(), 4);
            assert_eq!(id.variant(), UuidVariant::Rfc9562);
            assert_eq!(id.timestamp_millis_v7(), None);
            assert!(!id.is_nil());
            assert!(seen.insert(id));
        }

        let err = Uuid::new_v4_with_source(&FailingEntropy).err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.code(), ERR_OS_ENTROPY_FAILED);
        }
        Ok(())
    }

    #[test]
    fn uuid_v7_encodes_48bit_timestamp_version_variant_and_round_trips() -> ForgeResult<()> {
        let ts = 1_735_689_600_987_u64;
        let id = Uuid::new_v7(ts)?;
        assert_eq!(id.version(), 7);
        assert_eq!(id.variant(), UuidVariant::Rfc9562);
        assert_eq!(id.timestamp_millis_v7(), Some(ts));

        let hyphenated = id.to_hyphenated_string();
        assert_eq!(hyphenated.len(), 36);
        assert_eq!(id.to_string(), hyphenated);

        let simple = id.to_simple_string();
        assert_eq!(simple.len(), 32);
        assert_eq!(hyphenated.replace('-', ""), simple);

        assert_eq!(Uuid::parse_str(&hyphenated)?, id);
        assert_eq!(Uuid::parse_str(&hyphenated.to_ascii_uppercase())?, id);
        assert_eq!(Uuid::parse_str(&simple)?, id);
        assert_eq!(Uuid::parse_str(&simple.to_ascii_uppercase())?, id);
        assert_eq!(hyphenated.parse::<Uuid>()?, id);

        let err = Uuid::new_v7_with_source(ts, &FailingEntropy).err();
        assert!(err.is_some());
        if let Some(err) = err {
            assert_eq!(err.code(), ERR_OS_ENTROPY_FAILED);
        }
        Ok(())
    }

    #[test]
    fn monotonic_v7_generator_strictly_increases_within_same_ms_and_across_rollover()
    -> ForgeResult<()> {
        let generator = MonotonicUuidV7Generator::new();
        let ts = 1_760_000_000_000_u64;

        let mut prev = generator.next_v7(ts)?;
        assert_eq!(prev.version(), 7);
        assert_eq!(prev.variant(), UuidVariant::Rfc9562);
        assert_eq!(prev.timestamp_millis_v7(), Some(ts));

        // 5,000 IDs within the exact same millisecond (exceeds 12-bit rand_a = 4096!).
        for _ in 0..5_000 {
            let next = generator.next_v7(ts)?;
            assert_eq!(next.version(), 7);
            assert_eq!(next.variant(), UuidVariant::Rfc9562);
            assert!(next > prev, "byte ordering violated: {next} <= {prev}");
            assert!(
                next.to_hyphenated_string() > prev.to_hyphenated_string(),
                "lexicographical ordering violated"
            );
            assert!(next.to_simple_string() > prev.to_simple_string());
            prev = next;
        }

        // Clock regression still remains strictly monotonic.
        let regressed = generator.next_v7(ts - 10_000)?;
        assert!(regressed > prev);

        // Saturated 74-bit counter carries cleanly into next millisecond.
        let sat_gen = MonotonicUuidV7Generator::new();
        let first = sat_gen.next_v7_with_source(ts, &FixedEntropy(0xFF))?;
        let second = sat_gen.next_v7_with_source(ts, &FixedEntropy(0xFF))?;
        assert!(second > first);
        assert_eq!(first.timestamp_millis_v7(), Some(ts));
        assert_eq!(second.timestamp_millis_v7(), Some(ts + 1));

        // Fail-closed on entropy failure.
        assert!(sat_gen.next_v7_with_source(ts, &FailingEntropy).is_err());
        Ok(())
    }

    #[test]
    fn uuid_parse_strictly_rejects_malformed_inputs_and_serde_round_trips()
    -> Result<(), Box<dyn std::error::Error>> {
        let valid = Uuid::parse_str("018F-6B22-7A10-7000-8000-000000000001");
        assert!(valid.is_err());

        for bad in [
            "",
            "1234",
            "018f6b227a107000800000000000000",     // 31 chars
            "018f6b227a10700080000000000000001",   // 33 chars
            "018f6b22-7a10-7000-8000-00000000000", // 35 chars
            "018f6b22-7a10-7000-8000-0000000000001",
            "018f6b22_7a10_7000_8000_000000000001",
            "018f6b22-7a10-7000-8000-00000000000g",
            " 018f6b22-7a10-7000-8000-000000000001",
            "{018f6b22-7a10-7000-8000-000000000001}",
        ] {
            assert!(
                Uuid::parse_str(bad).is_err(),
                "expected invalid UUID `{bad}` to be rejected"
            );
        }

        let canonical = "018f6b22-7a10-7abc-8def-0123456789ab";
        let parsed = Uuid::parse_str(canonical)?;
        assert_eq!(parsed.to_hyphenated_string(), canonical);
        assert_eq!(parsed.version(), 7);
        assert_eq!(parsed.variant(), UuidVariant::Rfc9562);

        let json = serde_json::to_string(&parsed)?;
        assert_eq!(json, format!("\"{canonical}\""));
        let decoded: Uuid = serde_json::from_str(&json)?;
        assert_eq!(decoded, parsed);
        Ok(())
    }

    #[test]
    fn variant_classification_covers_all_rfc9562_categories() {
        let mut b = [0_u8; 16];
        b[8] = 0x00;
        assert_eq!(Uuid::from_bytes(b).variant(), UuidVariant::Ncs);
        b[8] = 0x80;
        assert_eq!(Uuid::from_bytes(b).variant(), UuidVariant::Rfc9562);
        b[8] = 0xC0;
        assert_eq!(Uuid::from_bytes(b).variant(), UuidVariant::Microsoft);
        b[8] = 0xE0;
        assert_eq!(Uuid::from_bytes(b).variant(), UuidVariant::Future);
    }
}
