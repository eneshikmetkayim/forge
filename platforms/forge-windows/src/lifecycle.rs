//! Pure-safe Windows 11 single-instance activation, framed command-line forwarding codec,
//! and power/battery `EcoQoS` frame/polling budgets.
//!
//! All types in this module are strictly `#![forbid(unsafe_code)]`, deterministic, and
//! bounded in memory so malicious or oversized activation frames cannot exhaust memory.

use core::fmt;
use std::collections::VecDeque;

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use serde::{Deserialize, Serialize};

/// Platform error code for Windows 11 lifecycle, single-instance, or activation codec failures.
pub const PLATFORM_CODE_LIFECYCLE: u16 = 110;

/// Maximum byte length permitted for a validated [`AppInstanceId`].
pub const MAX_APP_INSTANCE_ID_LEN: usize = 128;

/// 4-byte wire magic prefix for framed [`ActivationPayload`] messages (`"FGAC"`).
pub const ACTIVATION_WIRE_MAGIC: [u8; 4] = *b"FGAC";

/// Current wire protocol version for [`ActivationPayload::encode`] / [`ActivationPayload::decode`].
pub const ACTIVATION_WIRE_VERSION: u16 = 1;

/// Fixed byte length of the framed activation header (`magic[4] + version[2] + body_len[4]`).
pub const ACTIVATION_WIRE_HEADER_LEN: usize = 10;

/// Hard upper bound (64 KiB) on any encoded [`ActivationPayload`] wire frame.
pub const MAX_ACTIVATION_FRAME_BYTES: usize = 64 * 1024;

/// Maximum number of command-line arguments permitted in a single [`ActivationPayload`].
pub const MAX_ACTIVATION_ARGS: usize = 256;

/// Maximum UTF-8 byte length of any single string field inside [`ActivationPayload`].
pub const MAX_ACTIVATION_STRING_BYTES: usize = 8 * 1024;

/// Maximum number of forwarded secondary activations retained in [`SingleInstanceCoordinator`].
pub const MAX_PENDING_FORWARDED_ACTIVATIONS: usize = 1024;

/// Validated canonical Windows named-object identifier for single-instance mutex (`Local\`)
/// and IPC named pipe (`\\.\pipe\`) namespaces.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AppInstanceId(String);

impl AppInstanceId {
    /// Validates and constructs an [`AppInstanceId`].
    ///
    /// Rejects empty or overlong (`> 128` bytes) identifiers, `\`, `/`, NUL/control
    /// characters, whitespace, path traversal (`..`), leading/trailing dots, and characters
    /// outside `[A-Za-z0-9._-]`. Must begin with an ASCII alphanumeric character.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] with [`PLATFORM_CODE_LIFECYCLE`]
    /// if `raw` fails validation.
    pub fn new(raw: impl Into<String>) -> Result<Self> {
        let value = raw.into();
        if value.is_empty() {
            return Err(lifecycle_error(
                "AppInstanceId::new",
                "application instance ID must not be empty",
            ));
        }
        if value.len() > MAX_APP_INSTANCE_ID_LEN {
            return Err(lifecycle_error(
                "AppInstanceId::new",
                format!(
                    "application instance ID length {} exceeds maximum {MAX_APP_INSTANCE_ID_LEN}",
                    value.len()
                ),
            ));
        }
        if value.contains("..") || value.ends_with('.') {
            return Err(lifecycle_error(
                "AppInstanceId::new",
                format!("application instance ID `{value}` contains disallowed dot sequence"),
            ));
        }
        let bytes = value.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() {
            return Err(lifecycle_error(
                "AppInstanceId::new",
                format!(
                    "application instance ID `{value}` must start with an ASCII alphanumeric character"
                ),
            ));
        }
        for ch in value.chars() {
            if ch == '\0' || ch.is_control() {
                return Err(lifecycle_error(
                    "AppInstanceId::new",
                    "application instance ID must not contain NUL or control characters",
                ));
            }
            if matches!(ch, '\\' | '/') {
                return Err(lifecycle_error(
                    "AppInstanceId::new",
                    format!("application instance ID `{value}` must not contain path separators"),
                ));
            }
            if !(ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_')) {
                return Err(lifecycle_error(
                    "AppInstanceId::new",
                    format!(
                        "application instance ID `{value}` contains disallowed character `{ch}`"
                    ),
                ));
            }
        }
        Ok(Self(value))
    }

    /// Returns the validated canonical instance identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the Windows session-local named mutex path (`Local\<id>.mutex`).
    pub fn mutex_name(&self) -> String {
        format!("Local\\{}.mutex", self.0)
    }

    /// Returns the Windows local IPC named pipe path (`\\.\pipe\<id>`).
    pub fn pipe_name(&self) -> String {
        format!("\\\\.\\pipe\\{}", self.0)
    }
}

impl fmt::Display for AppInstanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Command-line and protocol-activation payload forwarded from a secondary Windows 11
/// instance to the active primary instance.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ActivationPayload {
    /// Command-line arguments supplied to the activating process.
    pub args: Vec<String>,
    /// Working directory of the activating process.
    pub working_dir: String,
    /// Optional custom protocol activation URI (e.g. `forge://open/project`).
    pub protocol_uri: Option<String>,
    /// Activation timestamp in milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
}

impl ActivationPayload {
    /// Creates a new [`ActivationPayload`] without a protocol URI.
    pub fn new(args: Vec<String>, working_dir: impl Into<String>, timestamp_ms: u64) -> Self {
        Self {
            args,
            working_dir: working_dir.into(),
            protocol_uri: None,
            timestamp_ms,
        }
    }

    /// Attaches an optional custom protocol activation URI.
    #[must_use]
    pub fn with_protocol_uri(mut self, uri: impl Into<String>) -> Self {
        self.protocol_uri = Some(uri.into());
        self
    }

    /// Validates argument counts, string byte bounds, and absence of NUL characters.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] with [`PLATFORM_CODE_LIFECYCLE`]
    /// if any bound or invariant is violated.
    pub fn validate(&self) -> Result<()> {
        if self.args.len() > MAX_ACTIVATION_ARGS {
            return Err(lifecycle_error(
                "ActivationPayload::validate",
                format!(
                    "activation payload has {} args, exceeding limit {MAX_ACTIVATION_ARGS}",
                    self.args.len()
                ),
            ));
        }
        validate_payload_string("working_dir", &self.working_dir)?;
        if let Some(uri) = &self.protocol_uri {
            if uri.trim().is_empty() {
                return Err(lifecycle_error(
                    "ActivationPayload::validate",
                    "activation protocol_uri must not be empty when present",
                ));
            }
            validate_payload_string("protocol_uri", uri)?;
        }
        for arg in &self.args {
            validate_payload_string("arg", arg)?;
        }
        Ok(())
    }

    /// Encodes this payload into a deterministic length-prefixed binary wire frame bounded
    /// by [`MAX_ACTIVATION_FRAME_BYTES`].
    ///
    /// Wire layout (all integers little-endian):
    /// - `magic`: `[u8; 4]` = `b"FGAC"`
    /// - `version`: `u16` = `1`
    /// - `body_len`: `u32`
    /// - `timestamp_ms`: `u64`
    /// - `working_dir`: `u32` len + UTF-8 bytes
    /// - `has_protocol_uri`: `u8` (`0` or `1`) + optional (`u32` len + UTF-8 bytes)
    /// - `arg_count`: `u32` + repeated (`u32` len + UTF-8 bytes)
    ///
    /// # Errors
    ///
    /// Returns [`PLATFORM_CODE_LIFECYCLE`] if validation fails, the encoded frame exceeds
    /// [`MAX_ACTIVATION_FRAME_BYTES`], or memory reservation fails.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;

        let mut body_len: usize = 8 + 4 + self.working_dir.len() + 1 + 4;
        if let Some(uri) = &self.protocol_uri {
            body_len = body_len
                .checked_add(4)
                .and_then(|n| n.checked_add(uri.len()))
                .ok_or_else(|| {
                    lifecycle_error(
                        "ActivationPayload::encode",
                        "activation frame size overflow",
                    )
                })?;
        }
        for arg in &self.args {
            body_len = body_len
                .checked_add(4)
                .and_then(|n| n.checked_add(arg.len()))
                .ok_or_else(|| {
                    lifecycle_error(
                        "ActivationPayload::encode",
                        "activation frame size overflow",
                    )
                })?;
        }

        let total_len = ACTIVATION_WIRE_HEADER_LEN
            .checked_add(body_len)
            .ok_or_else(|| {
                lifecycle_error(
                    "ActivationPayload::encode",
                    "activation frame size overflow",
                )
            })?;
        if total_len > MAX_ACTIVATION_FRAME_BYTES {
            return Err(lifecycle_error(
                "ActivationPayload::encode",
                format!(
                    "encoded activation frame size {total_len} exceeds limit {MAX_ACTIVATION_FRAME_BYTES}"
                ),
            ));
        }

        let body_len_u32 = u32::try_from(body_len)
            .map_err(|_| lifecycle_error("ActivationPayload::encode", "body length exceeds u32"))?;

        let mut buf = Vec::new();
        buf.try_reserve_exact(total_len).map_err(|_| {
            lifecycle_error(
                "ActivationPayload::encode",
                "failed to reserve activation wire buffer",
            )
        })?;

        buf.extend_from_slice(&ACTIVATION_WIRE_MAGIC);
        buf.extend_from_slice(&ACTIVATION_WIRE_VERSION.to_le_bytes());
        buf.extend_from_slice(&body_len_u32.to_le_bytes());
        buf.extend_from_slice(&self.timestamp_ms.to_le_bytes());
        write_lp_str(&mut buf, &self.working_dir)?;
        match &self.protocol_uri {
            None => buf.push(0),
            Some(uri) => {
                buf.push(1);
                write_lp_str(&mut buf, uri)?;
            }
        }
        let arg_count = u32::try_from(self.args.len())
            .map_err(|_| lifecycle_error("ActivationPayload::encode", "arg count exceeds u32"))?;
        buf.extend_from_slice(&arg_count.to_le_bytes());
        for arg in &self.args {
            write_lp_str(&mut buf, arg)?;
        }

        Ok(buf)
    }

    /// Decodes a framed [`ActivationPayload`] from `bytes` with strict bounds checks and
    /// fallible `try_reserve_exact` allocations.
    ///
    /// # Errors
    ///
    /// Returns [`PLATFORM_CODE_LIFECYCLE`] on bad magic, unsupported version, oversized
    /// frame, truncated or trailing bytes, excessive argument counts, invalid UTF-8, or
    /// disallowed NUL characters.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        validate_activation_frame_header(bytes)?;

        let mut cursor = ACTIVATION_WIRE_HEADER_LEN;
        let timestamp_ms = read_u64_le(bytes, &mut cursor)?;
        let working_dir = read_lp_str(bytes, &mut cursor, "working_dir")?;
        let has_uri = read_u8(bytes, &mut cursor)?;
        let protocol_uri = match has_uri {
            0 => None,
            1 => Some(read_lp_str(bytes, &mut cursor, "protocol_uri")?),
            other => {
                return Err(lifecycle_error(
                    "ActivationPayload::decode",
                    format!("invalid protocol_uri presence tag `{other}` (expected 0 or 1)"),
                ));
            }
        };
        let arg_count = usize::try_from(read_u32_le(bytes, &mut cursor)?).map_err(|_| {
            lifecycle_error("ActivationPayload::decode", "arg count overflows usize")
        })?;
        if arg_count > MAX_ACTIVATION_ARGS {
            return Err(lifecycle_error(
                "ActivationPayload::decode",
                format!(
                    "decoded activation arg count {arg_count} exceeds maximum {MAX_ACTIVATION_ARGS}"
                ),
            ));
        }

        let mut args = Vec::new();
        args.try_reserve_exact(arg_count).map_err(|_| {
            lifecycle_error(
                "ActivationPayload::decode",
                "failed to reserve decoded argument vector",
            )
        })?;
        for _ in 0..arg_count {
            args.push(read_lp_str(bytes, &mut cursor, "arg")?);
        }

        if cursor != bytes.len() {
            return Err(lifecycle_error(
                "ActivationPayload::decode",
                format!(
                    "activation frame contains {} trailing unparsed bytes",
                    bytes.len() - cursor
                ),
            ));
        }

        let payload = Self {
            args,
            working_dir,
            protocol_uri,
            timestamp_ms,
        };
        payload.validate()?;
        Ok(payload)
    }
}

fn validate_activation_frame_header(bytes: &[u8]) -> Result<()> {
    if bytes.len() < ACTIVATION_WIRE_HEADER_LEN {
        return Err(lifecycle_error(
            "ActivationPayload::decode",
            "activation frame is shorter than 10-byte wire header",
        ));
    }
    if bytes.len() > MAX_ACTIVATION_FRAME_BYTES {
        return Err(lifecycle_error(
            "ActivationPayload::decode",
            format!(
                "activation frame size {} exceeds maximum {MAX_ACTIVATION_FRAME_BYTES}",
                bytes.len()
            ),
        ));
    }
    if bytes[0..4] != ACTIVATION_WIRE_MAGIC {
        return Err(lifecycle_error(
            "ActivationPayload::decode",
            "invalid activation frame magic header",
        ));
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != ACTIVATION_WIRE_VERSION {
        return Err(lifecycle_error(
            "ActivationPayload::decode",
            format!(
                "unsupported activation frame version {version} (expected {ACTIVATION_WIRE_VERSION})"
            ),
        ));
    }
    let declared_body_len =
        usize::try_from(u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]])).map_err(
            |_| {
                lifecycle_error(
                    "ActivationPayload::decode",
                    "activation body length overflows usize",
                )
            },
        )?;
    let expected_total = ACTIVATION_WIRE_HEADER_LEN
        .checked_add(declared_body_len)
        .ok_or_else(|| {
            lifecycle_error(
                "ActivationPayload::decode",
                "activation frame size overflow",
            )
        })?;
    if expected_total > MAX_ACTIVATION_FRAME_BYTES {
        return Err(lifecycle_error(
            "ActivationPayload::decode",
            format!(
                "declared activation frame size {expected_total} exceeds maximum {MAX_ACTIVATION_FRAME_BYTES}"
            ),
        ));
    }
    if bytes.len() != expected_total {
        return Err(lifecycle_error(
            "ActivationPayload::decode",
            format!(
                "activation frame length mismatch: declared {expected_total} bytes, got {}",
                bytes.len()
            ),
        ));
    }
    Ok(())
}

/// Ownership role decided by [`SingleInstanceCoordinator::try_acquire`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceRole {
    /// This process acquired the primary single-instance lock and should host the UI.
    Primary,
    /// An existing primary instance already owns the lock; this process's activation was
    /// framed and forwarded to the primary instance and the secondary should exit cleanly.
    SecondaryForwarded,
}

/// Pure-safe Windows 11 single-instance state machine coordinating primary ownership and
/// framed secondary command-line / protocol activation forwarding.
#[derive(Debug, Clone)]
pub struct SingleInstanceCoordinator {
    instance_id: AppInstanceId,
    primary_active: bool,
    initial_activation: Option<ActivationPayload>,
    forwarded_activations: VecDeque<ActivationPayload>,
    dropped_forwarded_count: u64,
}

impl SingleInstanceCoordinator {
    /// Creates an unclaimed [`SingleInstanceCoordinator`] for `instance_id`.
    pub const fn new(instance_id: AppInstanceId) -> Self {
        Self {
            instance_id,
            primary_active: false,
            initial_activation: None,
            forwarded_activations: VecDeque::new(),
            dropped_forwarded_count: 0,
        }
    }

    /// Returns the validated [`AppInstanceId`] owned by this coordinator.
    pub const fn instance_id(&self) -> &AppInstanceId {
        &self.instance_id
    }

    /// Returns `true` if a primary instance currently holds ownership.
    pub const fn is_primary_active(&self) -> bool {
        self.primary_active
    }

    /// Returns the activation payload captured when the current primary acquired ownership.
    pub const fn initial_activation(&self) -> Option<&ActivationPayload> {
        self.initial_activation.as_ref()
    }

    /// Returns the number of forwarded secondary activations currently queued for the primary.
    pub fn pending_forwarded_count(&self) -> usize {
        self.forwarded_activations.len()
    }

    /// Returns the number of oldest forwarded activations evicted due to queue bounds.
    pub const fn dropped_forwarded_count(&self) -> u64 {
        self.dropped_forwarded_count
    }

    /// Attempts to acquire primary single-instance ownership with `activation`.
    ///
    /// - If no primary is active, transitions to [`InstanceRole::Primary`], validates and
    ///   stores `activation`, and returns `Ok(InstanceRole::Primary)`.
    /// - If a primary is already active, encodes `activation` via
    ///   [`ActivationPayload::encode`], verifies wire decoding via
    ///   [`ActivationPayload::decode`], enqueues the forwarded activation for the primary
    ///   instance, and returns `Ok(InstanceRole::SecondaryForwarded)`.
    ///
    /// # Errors
    ///
    /// Returns [`PLATFORM_CODE_LIFECYCLE`] if `activation` fails validation or wire framing.
    pub fn try_acquire(&mut self, activation: ActivationPayload) -> Result<InstanceRole> {
        if !self.primary_active {
            activation.validate()?;
            self.primary_active = true;
            self.initial_activation = Some(activation);
            return Ok(InstanceRole::Primary);
        }

        let framed = activation.encode()?;
        let delivered = ActivationPayload::decode(&framed)?;
        if self.forwarded_activations.len() >= MAX_PENDING_FORWARDED_ACTIVATIONS {
            let _ = self.forwarded_activations.pop_front();
            self.dropped_forwarded_count = self.dropped_forwarded_count.saturating_add(1);
        }
        self.forwarded_activations.push_back(delivered);
        Ok(InstanceRole::SecondaryForwarded)
    }

    /// Drains all forwarded secondary [`ActivationPayload`]s in FIFO delivery order.
    pub fn drain_forwarded_activations(&mut self) -> Vec<ActivationPayload> {
        self.forwarded_activations.drain(..).collect()
    }

    /// Releases primary ownership (e.g., on clean shutdown) so a future launch may become
    /// [`InstanceRole::Primary`]. Returns `true` if primary ownership was active.
    pub fn release_primary(&mut self) -> bool {
        if !self.primary_active {
            return false;
        }
        self.primary_active = false;
        self.initial_activation = None;
        true
    }
}

/// Windows 11 power / thermal operating profile used to compute `EcoQoS` budgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerProfile {
    /// Plugged into AC power with full performance headroom (120 fps target).
    AcHighPerformance,
    /// Running on battery with balanced visual fidelity and efficiency (60 fps target).
    BatteryBalanced,
    /// Windows Battery Saver / `EcoQoS` active (30 fps target, reduced visual effects).
    BatterySaver,
    /// Device thermally throttled (15 fps target, minimal visual effects, aggressive backoff).
    ThermalThrottled,
}

impl PowerProfile {
    /// Returns all [`PowerProfile`] variants ordered from highest performance to lowest.
    pub const fn all() -> [Self; 4] {
        [
            Self::AcHighPerformance,
            Self::BatteryBalanced,
            Self::BatterySaver,
            Self::ThermalThrottled,
        ]
    }

    /// Returns the canonical snake-case identifier for this power profile.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AcHighPerformance => "ac_high_performance",
            Self::BatteryBalanced => "battery_balanced",
            Self::BatterySaver => "battery_saver",
            Self::ThermalThrottled => "thermal_throttled",
        }
    }

    /// Computes the deterministic [`PowerAwareBudget`] for this [`PowerProfile`].
    pub const fn budget(self) -> PowerAwareBudget {
        PowerAwareBudget::for_profile(self)
    }
}

impl fmt::Display for PowerProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deterministic Windows 11 `EcoQoS` frame rate, visual-effects reduction, and background
/// polling budget derived from a [`PowerProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PowerAwareBudget {
    /// Source power/thermal profile.
    pub profile: PowerProfile,
    /// Target presentation frame rate (`120`, `60`, `30`, or `15` fps).
    pub target_fps: u32,
    /// Target frame pacing interval in microseconds (`1_000_000 / target_fps`).
    pub frame_interval_us: u64,
    /// Whether Windows `EcoQoS` (`PROCESS_POWER_THROTTLING_EXECUTION_SPEED`) should be enabled.
    pub eco_qos_enabled: bool,
    /// Whether smooth UI transition animations remain enabled (`false` in saver/thermal modes).
    pub animations_enabled: bool,
    /// Whether translucent blur / Mica DWM backdrop effects remain enabled.
    pub blur_and_mica_enabled: bool,
    /// Multiplicative backoff factor applied to non-critical background polling timers.
    pub background_poll_multiplier: u32,
}

impl PowerAwareBudget {
    /// Computes the deterministic [`PowerAwareBudget`] corresponding to `profile`.
    pub const fn for_profile(profile: PowerProfile) -> Self {
        match profile {
            PowerProfile::AcHighPerformance => Self {
                profile,
                target_fps: 120,
                frame_interval_us: 8_333,
                eco_qos_enabled: false,
                animations_enabled: true,
                blur_and_mica_enabled: true,
                background_poll_multiplier: 1,
            },
            PowerProfile::BatteryBalanced => Self {
                profile,
                target_fps: 60,
                frame_interval_us: 16_666,
                eco_qos_enabled: false,
                animations_enabled: true,
                blur_and_mica_enabled: true,
                background_poll_multiplier: 2,
            },
            PowerProfile::BatterySaver => Self {
                profile,
                target_fps: 30,
                frame_interval_us: 33_333,
                eco_qos_enabled: true,
                animations_enabled: false,
                blur_and_mica_enabled: false,
                background_poll_multiplier: 4,
            },
            PowerProfile::ThermalThrottled => Self {
                profile,
                target_fps: 15,
                frame_interval_us: 66_666,
                eco_qos_enabled: true,
                animations_enabled: false,
                blur_and_mica_enabled: false,
                background_poll_multiplier: 8,
            },
        }
    }

    /// Scales a baseline background polling interval (in milliseconds) by
    /// [`Self::background_poll_multiplier`] using saturating arithmetic.
    pub const fn scaled_poll_interval_ms(self, base_interval_ms: u64) -> u64 {
        base_interval_ms.saturating_mul(self.background_poll_multiplier as u64)
    }
}

fn validate_payload_string(field: &str, value: &str) -> Result<()> {
    if value.len() > MAX_ACTIVATION_STRING_BYTES {
        return Err(lifecycle_error(
            "ActivationPayload::validate",
            format!(
                "activation `{field}` byte length {} exceeds limit {MAX_ACTIVATION_STRING_BYTES}",
                value.len()
            ),
        ));
    }
    if value.contains('\0') {
        return Err(lifecycle_error(
            "ActivationPayload::validate",
            format!("activation `{field}` must not contain NUL bytes"),
        ));
    }
    Ok(())
}

fn write_lp_str(buf: &mut Vec<u8>, s: &str) -> Result<()> {
    let len = u32::try_from(s.len())
        .map_err(|_| lifecycle_error("ActivationPayload::encode", "string length exceeds u32"))?;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

fn read_u8(bytes: &[u8], cursor: &mut usize) -> Result<u8> {
    let &val = bytes.get(*cursor).ok_or_else(|| {
        lifecycle_error(
            "ActivationPayload::decode",
            "unexpected EOF reading u8 from activation frame",
        )
    })?;
    *cursor += 1;
    Ok(val)
}

fn read_u32_le(bytes: &[u8], cursor: &mut usize) -> Result<u32> {
    let end = cursor.checked_add(4).ok_or_else(|| {
        lifecycle_error("ActivationPayload::decode", "cursor overflow reading u32")
    })?;
    let slice = bytes.get(*cursor..end).ok_or_else(|| {
        lifecycle_error(
            "ActivationPayload::decode",
            "unexpected EOF reading u32 from activation frame",
        )
    })?;
    *cursor = end;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], cursor: &mut usize) -> Result<u64> {
    let end = cursor.checked_add(8).ok_or_else(|| {
        lifecycle_error("ActivationPayload::decode", "cursor overflow reading u64")
    })?;
    let slice = bytes.get(*cursor..end).ok_or_else(|| {
        lifecycle_error(
            "ActivationPayload::decode",
            "unexpected EOF reading u64 from activation frame",
        )
    })?;
    *cursor = end;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_lp_str(bytes: &[u8], cursor: &mut usize, field: &str) -> Result<String> {
    let len = usize::try_from(read_u32_le(bytes, cursor)?).map_err(|_| {
        lifecycle_error(
            "ActivationPayload::decode",
            format!("`{field}` length overflows usize"),
        )
    })?;
    if len > MAX_ACTIVATION_STRING_BYTES {
        return Err(lifecycle_error(
            "ActivationPayload::decode",
            format!("decoded `{field}` length {len} exceeds maximum {MAX_ACTIVATION_STRING_BYTES}"),
        ));
    }
    let end = cursor.checked_add(len).ok_or_else(|| {
        lifecycle_error(
            "ActivationPayload::decode",
            format!("cursor overflow reading `{field}`"),
        )
    })?;
    let slice = bytes.get(*cursor..end).ok_or_else(|| {
        lifecycle_error(
            "ActivationPayload::decode",
            format!("unexpected EOF reading `{field}` from activation frame"),
        )
    })?;
    *cursor = end;

    let mut owned = Vec::new();
    owned.try_reserve_exact(len).map_err(|_| {
        lifecycle_error(
            "ActivationPayload::decode",
            format!("failed to reserve `{field}` string bytes"),
        )
    })?;
    owned.extend_from_slice(slice);

    let text = String::from_utf8(owned).map_err(|err| {
        lifecycle_error(
            "ActivationPayload::decode",
            format!("decoded `{field}` is not valid UTF-8"),
        )
        .with_source(err)
    })?;
    validate_payload_string(field, &text)?;
    Ok(text)
}

fn lifecycle_error(context: &str, message: impl Into<String>) -> ForgeError {
    ForgeError::new(
        ErrorCode::new(ErrorDomain::Platform, PLATFORM_CODE_LIFECYCLE),
        message,
    )
    .with_context(context)
}
