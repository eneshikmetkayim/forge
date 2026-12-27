//! Explicit platform, execution-plane, and compatibility contracts for FORGE.

use core::fmt;
use serde::{Deserialize, Serialize};

/// Identifies which of FORGE's two strictly separated execution environments owns a
/// component or operation.
///
/// FORGE enforces a hard architectural boundary between the Rust-native plane
/// (`crates/`, `platforms/`, `frameworks/`, `desktop/`, `tools/`) and the managed CLR
/// plane (`runtime/`). Crossings between planes MUST use explicit C ABI, COM ABI, or
/// P/Invoke boundaries and MUST NEVER unwind Rust panics or conflate Rust ownership
/// with CLR garbage collection.
///
/// # Examples
///
/// ```
/// use forge_foundation::ExecutionPlane;
///
/// assert!(ExecutionPlane::RustNative.is_rust_native());
/// assert!(ExecutionPlane::ForgeClr.is_managed_clr());
/// assert!(ExecutionPlane::RustNative.requires_explicit_ffi_boundary(ExecutionPlane::ForgeClr));
/// assert!(!ExecutionPlane::RustNative.requires_explicit_ffi_boundary(ExecutionPlane::RustNative));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionPlane {
    /// Deterministic ahead-of-time compiled Rust execution (`crates/`, `platforms/`,
    /// `frameworks/`, `desktop/`, `tools/`).
    RustNative,
    /// Managed ECMA-335 / `.NET 10 LTS` CLR execution (`runtime/`), running on the
    /// `ForgeCLR` interpreter (Phases 0–6) or custom Windows x64 JIT (Phase 7+).
    ForgeClr,
}

impl ExecutionPlane {
    /// Returns `true` if this plane is [`ExecutionPlane::RustNative`].
    pub const fn is_rust_native(self) -> bool {
        matches!(self, Self::RustNative)
    }

    /// Returns `true` if this plane is [`ExecutionPlane::ForgeClr`].
    pub const fn is_managed_clr(self) -> bool {
        matches!(self, Self::ForgeClr)
    }

    /// Returns `true` when transitioning between `self` and `other` crosses an
    /// execution-plane boundary and therefore requires an explicit C ABI, COM ABI,
    /// or P/Invoke contract.
    pub const fn requires_explicit_ffi_boundary(self, other: Self) -> bool {
        !matches!(
            (self, other),
            (Self::RustNative, Self::RustNative) | (Self::ForgeClr, Self::ForgeClr)
        )
    }

    /// Returns the canonical snake-case identifier for this execution plane.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RustNative => "rust_native",
            Self::ForgeClr => "forge_clr",
        }
    }
}

impl fmt::Display for ExecutionPlane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Compatibility tier measured against `.NET 10 LTS` and ECMA-335 6th Edition.
///
/// Tiers are strictly ordered from foundational CLI semantics (`L1Cli`) through
/// advanced runtime parity (`L4Advanced`).
///
/// # Examples
///
/// ```
/// use forge_foundation::CompatibilityLevel;
///
/// assert!(CompatibilityLevel::L1Cli < CompatibilityLevel::L2ModernDotNet);
/// assert!(CompatibilityLevel::L2ModernDotNet < CompatibilityLevel::L3Framework);
/// assert!(CompatibilityLevel::L3Framework < CompatibilityLevel::L4Advanced);
/// assert_eq!(CompatibilityLevel::L1Cli.code(), "L1");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatibilityLevel {
    /// Core ECMA-335 CLI metadata, types, CIL execution, managed objects, and
    /// structured exception handling.
    L1Cli,
    /// Modern `.NET 10 LTS` runtime semantics: reified generics, interfaces,
    /// delegates, precise GC, threading, `async`/`await`, `Span<T>`, core BCL,
    /// and P/Invoke.
    L2ModernDotNet,
    /// Ecosystem framework workloads (collections, I/O, JSON, networking/HTTP,
    /// dependency injection, and hosting).
    L3Framework,
    /// Advanced runtime capabilities (dynamic code/reflection emit, COM interop,
    /// custom Windows x64 JIT parity, diagnostics, and SIMD intrinsics).
    L4Advanced,
}

impl CompatibilityLevel {
    /// Returns all compatibility levels in ascending order (`L1` through `L4`).
    pub const fn all() -> [Self; 4] {
        [
            Self::L1Cli,
            Self::L2ModernDotNet,
            Self::L3Framework,
            Self::L4Advanced,
        ]
    }

    /// Returns the short tier code (`"L1"`, `"L2"`, `"L3"`, or `"L4"`).
    pub const fn code(self) -> &'static str {
        match self {
            Self::L1Cli => "L1",
            Self::L2ModernDotNet => "L2",
            Self::L3Framework => "L3",
            Self::L4Advanced => "L4",
        }
    }

    /// Returns a concise description of the compatibility tier's scope.
    pub const fn summary(self) -> &'static str {
        match self {
            Self::L1Cli => "Core ECMA-335 CLI metadata, CIL interpreter, objects, and exceptions",
            Self::L2ModernDotNet => {
                "Modern .NET 10 LTS semantics: generics, GC, async/await, core BCL, P/Invoke"
            }
            Self::L3Framework => {
                "Framework workloads: collections, I/O, JSON, networking, and hosting"
            }
            Self::L4Advanced => {
                "Advanced runtime: COM interop, custom x64 JIT parity, diagnostics, SIMD"
            }
        }
    }
}

impl fmt::Display for CompatibilityLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.summary())
    }
}

/// Verified differential compatibility status for a single [`CompatibilityLevel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CompatibilityStatus {
    level: CompatibilityLevel,
    verified_percent: u8,
}

impl CompatibilityStatus {
    /// Creates a compatibility status record, clamping `verified_percent` to `0..=100`.
    pub const fn new(level: CompatibilityLevel, verified_percent: u8) -> Self {
        let clamped = if verified_percent > 100 {
            100
        } else {
            verified_percent
        };
        Self {
            level,
            verified_percent: clamped,
        }
    }

    /// Returns the compatibility level represented by this record.
    pub const fn level(self) -> CompatibilityLevel {
        self.level
    }

    /// Returns the CI-verified differential pass percentage (`0..=100`).
    pub const fn verified_percent(self) -> u8 {
        self.verified_percent
    }
}

/// Operating system family for a [`PlatformTarget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetOs {
    /// Microsoft Windows (Windows 11 primary target).
    Windows,
    /// Linux operating systems.
    Linux,
    /// Apple macOS.
    MacOs,
    /// Another or unrecognized operating system.
    Other,
}

impl TargetOs {
    /// Returns the canonical lowercase identifier for this operating system.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::MacOs => "macos",
            Self::Other => "other",
        }
    }
}

impl fmt::Display for TargetOs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// CPU instruction set architecture for a [`PlatformTarget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetArch {
    /// 64-bit x86 (`x86_64` / AMD64).
    X86_64,
    /// 64-bit ARM (`aarch64`).
    Aarch64,
    /// Another or unrecognized CPU architecture.
    Other,
}

impl TargetArch {
    /// Returns the canonical Rust target architecture identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
            Self::Other => "other",
        }
    }
}

impl fmt::Display for TargetArch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Native platform ABI/toolchain environment for a [`PlatformTarget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetAbi {
    /// Microsoft Visual C++ ABI (`msvc`).
    Msvc,
    /// GNU toolchain ABI (`gnu`).
    Gnu,
    /// Another or unspecified ABI.
    Other,
}

impl TargetAbi {
    /// Returns the canonical Rust target environment/ABI identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Msvc => "msvc",
            Self::Gnu => "gnu",
            Self::Other => "other",
        }
    }
}

impl fmt::Display for TargetAbi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit description of an OS, CPU architecture, and native ABI target.
///
/// FORGE's primary supported target is Windows 11 x64 (`x86_64-pc-windows-msvc`).
///
/// # Examples
///
/// ```
/// use forge_foundation::{PlatformTarget, TargetAbi, TargetArch, TargetOs};
///
/// let primary = PlatformTarget::windows_x64();
/// assert!(primary.is_primary_forge_target());
/// assert_eq!(primary.os(), TargetOs::Windows);
/// assert_eq!(primary.arch(), TargetArch::X86_64);
/// assert_eq!(primary.abi(), TargetAbi::Msvc);
/// assert_eq!(primary.target_triple(), "x86_64-pc-windows-msvc");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PlatformTarget {
    os: TargetOs,
    arch: TargetArch,
    abi: TargetAbi,
}

impl PlatformTarget {
    /// Constructs a new [`PlatformTarget`] from its OS, architecture, and ABI components.
    pub const fn new(os: TargetOs, arch: TargetArch, abi: TargetAbi) -> Self {
        Self { os, arch, abi }
    }

    /// Returns FORGE's primary supported platform target (`x86_64-pc-windows-msvc`).
    pub const fn windows_x64() -> Self {
        Self {
            os: TargetOs::Windows,
            arch: TargetArch::X86_64,
            abi: TargetAbi::Msvc,
        }
    }

    /// Returns the [`PlatformTarget`] for which this crate was compiled.
    pub const fn current_compiled() -> Self {
        let os = if cfg!(target_os = "windows") {
            TargetOs::Windows
        } else if cfg!(target_os = "linux") {
            TargetOs::Linux
        } else if cfg!(target_os = "macos") {
            TargetOs::MacOs
        } else {
            TargetOs::Other
        };

        let arch = if cfg!(target_arch = "x86_64") {
            TargetArch::X86_64
        } else if cfg!(target_arch = "aarch64") {
            TargetArch::Aarch64
        } else {
            TargetArch::Other
        };

        let abi = if cfg!(target_env = "msvc") {
            TargetAbi::Msvc
        } else if cfg!(target_env = "gnu") {
            TargetAbi::Gnu
        } else {
            TargetAbi::Other
        };

        Self { os, arch, abi }
    }

    /// Returns the target operating system.
    pub const fn os(self) -> TargetOs {
        self.os
    }

    /// Returns the target CPU architecture.
    pub const fn arch(self) -> TargetArch {
        self.arch
    }

    /// Returns the target native ABI.
    pub const fn abi(self) -> TargetAbi {
        self.abi
    }

    /// Returns `true` if this target matches FORGE's primary Windows 11 x64 MSVC target.
    pub const fn is_primary_forge_target(self) -> bool {
        matches!(
            (self.os, self.arch, self.abi),
            (TargetOs::Windows, TargetArch::X86_64, TargetAbi::Msvc)
        )
    }

    /// Returns the canonical Rust target triple if known, or `"unknown"` otherwise.
    pub const fn target_triple(self) -> &'static str {
        match (self.os, self.arch, self.abi) {
            (TargetOs::Windows, TargetArch::X86_64, TargetAbi::Msvc) => "x86_64-pc-windows-msvc",
            (TargetOs::Windows, TargetArch::X86_64, TargetAbi::Gnu) => "x86_64-pc-windows-gnu",
            (TargetOs::Windows, TargetArch::Aarch64, TargetAbi::Msvc) => "aarch64-pc-windows-msvc",
            (TargetOs::Linux, TargetArch::X86_64, TargetAbi::Gnu) => "x86_64-unknown-linux-gnu",
            (TargetOs::Linux, TargetArch::Aarch64, TargetAbi::Gnu) => "aarch64-unknown-linux-gnu",
            (TargetOs::MacOs, TargetArch::Aarch64, _) => "aarch64-apple-darwin",
            (TargetOs::MacOs, TargetArch::X86_64, _) => "x86_64-apple-darwin",
            _ => "unknown",
        }
    }
}

impl fmt::Display for PlatformTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let triple = self.target_triple();
        if triple == "unknown" {
            write!(f, "{}-{}-{}", self.arch, self.os, self.abi)
        } else {
            f.write_str(triple)
        }
    }
}

/// Canonical metadata and verified compatibility snapshot for the FORGE workspace.
///
/// Compatibility percentages strictly reflect verified automated differential tests
/// against `.NET 10 LTS`. In `VS-001`, all tiers L1–L4 report `0%`.
///
/// # Examples
///
/// ```
/// use forge_foundation::{CompatibilityLevel, PlatformTarget, WorkspaceInfo};
///
/// let info = WorkspaceInfo::current();
/// assert_eq!(info.codename(), "FORGE");
/// assert_eq!(info.reference_runtime(), ".NET 10 LTS");
/// assert_eq!(info.normative_spec(), "ECMA-335 6th Edition");
/// assert_eq!(info.license(), "PolyForm-Noncommercial-1.0.0");
/// assert_eq!(info.primary_target(), PlatformTarget::windows_x64());
/// for level in CompatibilityLevel::all() {
///     assert_eq!(info.verified_percent(level), 0);
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceInfo {
    codename: String,
    workspace_version: String,
    reference_runtime: String,
    normative_spec: String,
    license: String,
    repository: String,
    primary_target: PlatformTarget,
    verified_compatibility: [CompatibilityStatus; 4],
}

impl WorkspaceInfo {
    /// Returns the canonical metadata snapshot for the current FORGE workspace build.
    pub fn current() -> Self {
        Self {
            codename: String::from("FORGE"),
            workspace_version: String::from(env!("CARGO_PKG_VERSION")),
            reference_runtime: String::from(".NET 10 LTS"),
            normative_spec: String::from("ECMA-335 6th Edition"),
            license: String::from(env!("CARGO_PKG_LICENSE")),
            repository: String::from(env!("CARGO_PKG_REPOSITORY")),
            primary_target: PlatformTarget::windows_x64(),
            verified_compatibility: [
                CompatibilityStatus::new(CompatibilityLevel::L1Cli, 0),
                CompatibilityStatus::new(CompatibilityLevel::L2ModernDotNet, 0),
                CompatibilityStatus::new(CompatibilityLevel::L3Framework, 0),
                CompatibilityStatus::new(CompatibilityLevel::L4Advanced, 0),
            ],
        }
    }

    /// Returns the provisional project codename (`"FORGE"`).
    pub fn codename(&self) -> &str {
        &self.codename
    }

    /// Returns the workspace crate version string.
    pub fn workspace_version(&self) -> &str {
        &self.workspace_version
    }

    /// Returns the target behavioral reference runtime (`".NET 10 LTS"`).
    pub fn reference_runtime(&self) -> &str {
        &self.reference_runtime
    }

    /// Returns the normative specification (`"ECMA-335 6th Edition"`).
    pub fn normative_spec(&self) -> &str {
        &self.normative_spec
    }

    /// Returns the SPDX license identifier (`"PolyForm-Noncommercial-1.0.0"`).
    pub fn license(&self) -> &str {
        &self.license
    }

    /// Returns the canonical upstream Git repository URL.
    pub fn repository(&self) -> &str {
        &self.repository
    }

    /// Returns the primary supported platform target (`x86_64-pc-windows-msvc`).
    pub const fn primary_target(&self) -> PlatformTarget {
        self.primary_target
    }

    /// Returns all verified compatibility status entries (L1–L4).
    pub const fn verified_compatibility(&self) -> &[CompatibilityStatus; 4] {
        &self.verified_compatibility
    }

    /// Returns the verified differential pass percentage (`0..=100`) for `level`.
    pub fn verified_percent(&self, level: CompatibilityLevel) -> u8 {
        self.verified_compatibility
            .iter()
            .copied()
            .find(|status| status.level() == level)
            .map_or(0, CompatibilityStatus::verified_percent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execution_plane_boundary_invariants() {
        assert!(ExecutionPlane::RustNative.is_rust_native());
        assert!(!ExecutionPlane::RustNative.is_managed_clr());
        assert!(ExecutionPlane::ForgeClr.is_managed_clr());
        assert!(!ExecutionPlane::ForgeClr.is_rust_native());

        assert!(
            !ExecutionPlane::RustNative.requires_explicit_ffi_boundary(ExecutionPlane::RustNative)
        );
        assert!(!ExecutionPlane::ForgeClr.requires_explicit_ffi_boundary(ExecutionPlane::ForgeClr));
        assert!(
            ExecutionPlane::RustNative.requires_explicit_ffi_boundary(ExecutionPlane::ForgeClr)
        );
        assert!(
            ExecutionPlane::ForgeClr.requires_explicit_ffi_boundary(ExecutionPlane::RustNative)
        );

        assert_eq!(ExecutionPlane::RustNative.to_string(), "rust_native");
        assert_eq!(ExecutionPlane::ForgeClr.to_string(), "forge_clr");
    }

    #[test]
    fn compatibility_level_ordering_and_codes() {
        let levels = CompatibilityLevel::all();
        assert_eq!(
            levels,
            [
                CompatibilityLevel::L1Cli,
                CompatibilityLevel::L2ModernDotNet,
                CompatibilityLevel::L3Framework,
                CompatibilityLevel::L4Advanced,
            ]
        );
        assert_eq!(levels[0].code(), "L1");
        assert_eq!(levels[1].code(), "L2");
        assert_eq!(levels[2].code(), "L3");
        assert_eq!(levels[3].code(), "L4");

        for pair in levels.windows(2) {
            assert!(pair[0] < pair[1]);
        }

        let clamped = CompatibilityStatus::new(CompatibilityLevel::L1Cli, 250);
        assert_eq!(clamped.verified_percent(), 100);
    }

    #[test]
    fn platform_target_windows_x64_and_compiled() {
        let win64 = PlatformTarget::windows_x64();
        assert!(win64.is_primary_forge_target());
        assert_eq!(win64.os(), TargetOs::Windows);
        assert_eq!(win64.arch(), TargetArch::X86_64);
        assert_eq!(win64.abi(), TargetAbi::Msvc);
        assert_eq!(win64.target_triple(), "x86_64-pc-windows-msvc");
        assert_eq!(win64.to_string(), "x86_64-pc-windows-msvc");

        let linux = PlatformTarget::new(TargetOs::Linux, TargetArch::X86_64, TargetAbi::Gnu);
        assert!(!linux.is_primary_forge_target());
        assert_eq!(linux.target_triple(), "x86_64-unknown-linux-gnu");

        let custom = PlatformTarget::new(TargetOs::Other, TargetArch::Other, TargetAbi::Other);
        assert_eq!(custom.target_triple(), "unknown");
        assert_eq!(custom.to_string(), "other-other-other");

        let compiled = PlatformTarget::current_compiled();
        if cfg!(all(
            target_os = "windows",
            target_arch = "x86_64",
            target_env = "msvc"
        )) {
            assert_eq!(compiled, win64);
            assert!(compiled.is_primary_forge_target());
        }
    }

    #[test]
    fn workspace_info_reflects_honest_zero_compatibility_and_adrs() {
        let info = WorkspaceInfo::current();
        assert_eq!(info.codename(), "FORGE");
        assert_eq!(info.workspace_version(), "0.1.0");
        assert_eq!(info.reference_runtime(), ".NET 10 LTS");
        assert_eq!(info.normative_spec(), "ECMA-335 6th Edition");
        assert_eq!(info.license(), "PolyForm-Noncommercial-1.0.0");
        assert_eq!(
            info.repository(),
            "https://github.com/eneshikmetkayim/forge"
        );
        assert_eq!(info.primary_target(), PlatformTarget::windows_x64());
        assert_eq!(info.verified_compatibility().len(), 4);

        for level in CompatibilityLevel::all() {
            assert_eq!(info.verified_percent(level), 0);
        }
    }

    #[test]
    fn contracts_serde_json_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let plane = ExecutionPlane::ForgeClr;
        let plane_json = serde_json::to_string(&plane)?;
        assert_eq!(plane_json, "\"forge_clr\"");
        let plane_back: ExecutionPlane = serde_json::from_str(&plane_json)?;
        assert_eq!(plane_back, plane);

        let level = CompatibilityLevel::L2ModernDotNet;
        let level_json = serde_json::to_string(&level)?;
        let level_back: CompatibilityLevel = serde_json::from_str(&level_json)?;
        assert_eq!(level_back, level);

        let target = PlatformTarget::windows_x64();
        let target_json = serde_json::to_string(&target)?;
        let target_back: PlatformTarget = serde_json::from_str(&target_json)?;
        assert_eq!(target_back, target);

        let info = WorkspaceInfo::current();
        let info_json = serde_json::to_string(&info)?;
        let info_back: WorkspaceInfo = serde_json::from_str(&info_json)?;
        assert_eq!(info_back, info);
        Ok(())
    }
}
