//! Implementation of `forge compat [--json]` honest compatibility reporting.

use core::fmt::Write as _;

use forge_foundation::{CompatibilityLevel, WorkspaceInfo};
use serde::{Deserialize, Serialize};

/// Compatibility tier coverage entry in a [`CompatReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityTierReport {
    /// Strongly typed tier enum from `forge-foundation`.
    pub level: CompatibilityLevel,
    /// Short tier identifier (`"L1"`, `"L2"`, `"L3"`, `"L4"`).
    pub code: String,
    /// Scope description from [`CompatibilityLevel::summary`].
    pub scope: String,
    /// Honest verification status label.
    pub status: String,
    /// Verified full-tier percentage when a tier is unstarted (`0`), or `None` when only a
    /// documented subset is verified (avoiding inflated percentage claims).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_percent: Option<u8>,
    /// Baseline percentage recorded in [`WorkspaceInfo::current`].
    pub foundation_baseline_percent: u8,
    /// Verified capabilities currently backed by automated tests in this tier.
    pub verified_capabilities: Vec<String>,
}

/// Structured machine-readable output of `forge compat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatReport {
    /// Project codename (`"FORGE"`).
    pub codename: String,
    /// Workspace version string.
    pub workspace_version: String,
    /// Target reference runtime (`".NET 10 LTS"`).
    pub reference_runtime: String,
    /// Normative specification (`"ECMA-335 6th Edition"`).
    pub normative_spec: String,
    /// Compatibility coverage broken down by `L1`-`L4`.
    pub tiers: Vec<CompatibilityTierReport>,
    /// Explicitly unsupported runtime and ecosystem areas.
    pub unsupported_areas: Vec<String>,
}

/// Builds FORGE's honest, evidence-backed compatibility report sourced from
/// [`WorkspaceInfo::current`] and verified workspace capabilities.
pub fn build_compat_report() -> CompatReport {
    let info = WorkspaceInfo::current();

    let tiers = CompatibilityLevel::all()
        .into_iter()
        .map(|level| build_tier_report(&info, level))
        .collect();

    let unsupported_areas = vec![
        String::from("Multi-threaded OS scheduler"),
        String::from("Task / async / await"),
        String::from("System.Net / System.Text.Json / full BCL"),
        String::from("Tier 2 optimizing JIT"),
        String::from("JIT-to-managed EH unwinding & JIT heap allocation/write barriers"),
        String::from("WinForms / WPF / WinUI 3 (excluded by ADR-004)"),
        String::from(
            "Cranelift (excluded by ADR-005; custom Windows x64 JIT implemented in forge-ir/forge-jit)",
        ),
    ];

    CompatReport {
        codename: info.codename().to_owned(),
        workspace_version: info.workspace_version().to_owned(),
        reference_runtime: info.reference_runtime().to_owned(),
        normative_spec: info.normative_spec().to_owned(),
        tiers,
        unsupported_areas,
    }
}

fn build_tier_report(info: &WorkspaceInfo, level: CompatibilityLevel) -> CompatibilityTierReport {
    let baseline = info.verified_percent(level);
    match level {
        CompatibilityLevel::L1Cli => CompatibilityTierReport {
            level,
            code: level.code().to_owned(),
            scope: level.summary().to_owned(),
            status: String::from("Core Subset Verified"),
            verified_percent: None,
            foundation_baseline_percent: baseline,
            verified_capabilities: vec![
                String::from("PE32/PE32+ image and CLI runtime header parsing"),
                String::from(
                    "ECMA-335 metadata tables and heaps (#Strings, #US, #Blob, #GUID, ImplMap, ModuleRef)",
                ),
                String::from("CIL bytecode decoding and Tier 0 stack-machine interpretation"),
                String::from("Managed objects, fields, 1D arrays, and VTable callvirt dispatch"),
                String::from("InterfaceImpl dispatch, isinst/castclass checks"),
                String::from("Two-pass try/catch/finally structured exception handling (EH)"),
                String::from("Boxing/unboxing, delegates, and closed generic instantiations"),
                String::from("Deterministic non-moving mark-sweep garbage collection (GC)"),
            ],
        },
        CompatibilityLevel::L2ModernDotNet => CompatibilityTierReport {
            level,
            code: level.code().to_owned(),
            scope: level.summary().to_owned(),
            status: String::from("CoreLib & P/Invoke Subset Verified"),
            verified_percent: None,
            foundation_baseline_percent: baseline,
            verified_capabilities: vec![
                String::from("System.Console (Write, WriteLine overloads)"),
                String::from("System.Object (ToString, ReferenceEquals, virtual dispatch)"),
                String::from(
                    "System.String (concat, comparison, Trim, Substring, IndexOf, casing)",
                ),
                String::from(
                    "System.Text.StringBuilder (Append, AppendLine, Clear, Length, ToString)",
                ),
                String::from(
                    "System.Collections.Generic.List<T> (Add, indexer, RemoveAt, Contains, Clear, Count)",
                ),
                String::from(
                    "System.Collections.Generic.Dictionary<K,V> (GC-traced Add, indexer, TryGetValue, ContainsKey, Remove, Clear, Count)",
                ),
                String::from("System.IO.Path, System.IO.File, and System.IO.Directory"),
                String::from(
                    "Win64 [DllImport] P/Invoke via forge-interop (with DllNotFoundException / EntryPointNotFoundException)",
                ),
                String::from(
                    "System.Threading.Monitor / C# lock (re-entrant enter/exit, finally release)",
                ),
                String::from("System.Math (Abs, Min, Max, Clamp)"),
                String::from("System.Environment (NewLine, CurrentManagedThreadId)"),
            ],
        },
        CompatibilityLevel::L3Framework => CompatibilityTierReport {
            level,
            code: level.code().to_owned(),
            scope: level.summary().to_owned(),
            status: String::from("0% (Not Started)"),
            verified_percent: Some(0),
            foundation_baseline_percent: baseline,
            verified_capabilities: Vec::new(),
        },
        CompatibilityLevel::L4Advanced => CompatibilityTierReport {
            level,
            code: level.code().to_owned(),
            scope: level.summary().to_owned(),
            status: String::from("0% (Early Tier 1 x64 JIT Subset; Full L4 Not Started)"),
            verified_percent: Some(0),
            foundation_baseline_percent: baseline,
            verified_capabilities: vec![
                String::from(
                    "Custom Windows x64 baseline JIT per ADR-005 (forge-ir + forge-jit, zero Cranelift)",
                ),
                String::from(
                    "Strict W^X executable code sealing (PAGE_READWRITE -> PAGE_EXECUTE_READ) & RtlAddFunctionTable SEH unwind registration",
                ),
                String::from(
                    "Tiered Tier 0 -> Tier 1 hot-method promotion (JitCodeCache) & Win64 static field helpers",
                ),
                String::from("Live JIT-to-GC safepoint root preservation & cyclic reclamation"),
            ],
        },
    }
}

/// Renders a [`CompatReport`] in clean human-readable text format.
pub fn format_compat_text(report: &CompatReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== FORGE Compatibility Profile ===");
    let _ = writeln!(
        out,
        "Workspace: {} v{} | Reference: {} | Spec: {}",
        report.codename, report.workspace_version, report.reference_runtime, report.normative_spec
    );

    let _ = writeln!(out, "\nCompatibility Tiers:");
    for tier in &report.tiers {
        let _ = writeln!(out, "  [{}] {:<32} {}", tier.code, tier.status, tier.scope);
        for cap in &tier.verified_capabilities {
            let _ = writeln!(out, "      + {cap}");
        }
    }

    let _ = writeln!(out, "\nExplicitly Unsupported Areas:");
    for area in &report.unsupported_areas {
        let _ = writeln!(out, "  - {area}");
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compat_report_is_honest_and_round_trips_json() -> Result<(), Box<dyn std::error::Error>> {
        let report = build_compat_report();
        assert_eq!(report.tiers.len(), 4);

        let l1 = &report.tiers[0];
        let l2 = &report.tiers[1];
        let l3 = &report.tiers[2];
        let l4 = &report.tiers[3];

        assert_eq!(l1.level, CompatibilityLevel::L1Cli);
        assert_eq!(l1.status, "Core Subset Verified");
        assert!(l1.verified_capabilities.len() >= 5);

        assert_eq!(l2.level, CompatibilityLevel::L2ModernDotNet);
        assert_eq!(l2.status, "CoreLib & P/Invoke Subset Verified");
        assert!(
            l2.verified_capabilities
                .iter()
                .any(|cap| cap.contains("Dictionary<K,V>"))
        );
        assert!(
            l2.verified_capabilities
                .iter()
                .any(|cap| cap.contains("System.IO.Path"))
        );
        assert!(
            l2.verified_capabilities
                .iter()
                .any(|cap| cap.contains("[DllImport]"))
        );

        assert_eq!(l3.level, CompatibilityLevel::L3Framework);
        assert_eq!(l3.verified_percent, Some(0));
        assert!(l3.status.contains("0%"));

        assert_eq!(l4.level, CompatibilityLevel::L4Advanced);
        assert_eq!(l4.verified_percent, Some(0));
        assert!(l4.status.contains("0%"));
        assert!(
            l4.verified_capabilities
                .iter()
                .any(|cap| cap.contains("RtlAddFunctionTable"))
        );
        assert!(
            l4.verified_capabilities
                .iter()
                .any(|cap| cap.contains("Tier 0 -> Tier 1"))
        );

        assert!(
            report
                .unsupported_areas
                .iter()
                .any(|item| item.contains("WinUI 3"))
        );
        assert!(
            report
                .unsupported_areas
                .iter()
                .any(|item| item.contains("Cranelift"))
        );
        assert!(
            report
                .unsupported_areas
                .iter()
                .any(|item| item.contains("Tier 2 optimizing JIT"))
        );

        let json = serde_json::to_string_pretty(&report)?;
        let decoded: CompatReport = serde_json::from_str(&json)?;
        assert_eq!(decoded, report);

        let text = format_compat_text(&report);
        assert!(text.contains("FORGE Compatibility Profile"));
        assert!(text.contains("0% (Not Started)"));
        Ok(())
    }
}
