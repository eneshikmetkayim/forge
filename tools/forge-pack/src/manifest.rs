//! Windows 11 MSIX `AppxManifest.xml` generator and structural schema validator.

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::ERR_PACK_INVALID_MANIFEST;

/// Minimum supported Windows 11 OS version (`10.0.22000.0`, Windows 11 21H2).
pub const DEFAULT_MIN_WINDOWS_11_VERSION: &str = "10.0.22000.0";

/// Default `MaxVersionTested` corresponding to Windows 11 24H2 (`10.0.26100.0`).
pub const DEFAULT_MAX_VERSION_TESTED: &str = "10.0.26100.0";

const APPX_NS_FOUNDATION: &str = "http://schemas.microsoft.com/appx/manifest/foundation/windows10";
const APPX_NS_UAP: &str = "http://schemas.microsoft.com/appx/manifest/uap/windows10";
const APPX_NS_RESCAP: &str =
    "http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities";

/// Input specification for generating a Windows 11 MSIX `AppxManifest.xml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsixManifestSpec {
    /// MSIX `<Identity Name="..."/>` identifier (3..=50 ASCII letters, digits, `.`, `-`).
    pub name: String,
    /// MSIX `<Identity Publisher="CN=..."/>` X.500 subject distinguished name.
    pub publisher: String,
    /// Strict 4-part MSIX version (`Major.Minor.Build.Revision`, each `0..=65535`).
    pub version: String,
    /// Target processor architecture (must be `"x64"` for FORGE Windows 11 x64).
    pub processor_architecture: String,
    /// Minimum target Windows 11 OS version (`>= 10.0.22000.0`).
    pub min_version: String,
    /// Maximum tested Windows 11 OS version (`>= min_version`).
    pub max_version_tested: String,
    /// Package-relative `.exe` entry point path (e.g. `bin\forge.exe` or `forge.exe`).
    pub executable: String,
    /// Human-readable application display name (XML-escaped on output).
    pub display_name: String,
    /// Optional publisher display name (defaults to `CN` value extracted from `publisher`).
    pub publisher_display_name: Option<String>,
    /// Optional application description (defaults to `display_name`).
    pub description: Option<String>,
    /// Application identifier within `<Applications>` (alphanumeric, defaults to `"App"`).
    pub app_id: String,
    /// Whether to include `<rescap:Capability Name="runFullTrust" />` for desktop apps.
    pub run_full_trust: bool,
}

impl MsixManifestSpec {
    /// Creates a new Windows 11 x64 [`MsixManifestSpec`] with canonical defaults
    /// (`processor_architecture = "x64"`, `min_version = "10.0.22000.0"`,
    /// `max_version_tested = "10.0.26100.0"`, `app_id = "App"`, `run_full_trust = true`).
    pub fn new_windows11_x64(
        name: impl Into<String>,
        publisher: impl Into<String>,
        version: impl Into<String>,
        executable: impl Into<String>,
        display_name: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            publisher: publisher.into(),
            version: version.into(),
            processor_architecture: String::from("x64"),
            min_version: String::from(DEFAULT_MIN_WINDOWS_11_VERSION),
            max_version_tested: String::from(DEFAULT_MAX_VERSION_TESTED),
            executable: executable.into(),
            display_name: display_name.into(),
            publisher_display_name: None,
            description: None,
            app_id: String::from("App"),
            run_full_trust: true,
        }
    }
}

/// Structured summary returned by [`validate_appx_manifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestValidationReport {
    /// Validated `<Identity Name="..."/>`.
    pub name: String,
    /// Validated `<Identity Publisher="..."/>`.
    pub publisher: String,
    /// Validated 4-part `<Identity Version="..."/>`.
    pub version: String,
    /// Validated `<Identity ProcessorArchitecture="..."/>`.
    pub processor_architecture: String,
    /// Validated `<TargetDeviceFamily MinVersion="..."/>`.
    pub min_version: String,
    /// Validated `<Application Executable="..."/>`.
    pub executable: String,
    /// Whether `runFullTrust` restricted capability is declared.
    pub run_full_trust: bool,
    /// `true` iff every structural and schema invariant succeeded.
    pub valid: bool,
}

/// Escapes XML special characters (`&`, `<`, `>`, `"`, `'`) to prevent XML injection.
///
/// # Examples
///
/// ```
/// assert_eq!(
///     forge_pack::xml_escape("Forge <App> & \"Co\" '26"),
///     "Forge &lt;App&gt; &amp; &quot;Co&quot; &apos;26"
/// );
/// ```
pub fn xml_escape(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// Validates `spec` and generates a well-formed, XML-escaped Windows 11 `AppxManifest.xml`.
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_MANIFEST`] if any identity, version, publisher, architecture,
/// executable, or display-name constraint is violated.
pub fn generate_appx_manifest(spec: &MsixManifestSpec) -> Result<String> {
    validate_spec(spec)?;

    let publisher_display = spec
        .publisher_display_name
        .as_deref()
        .unwrap_or_else(|| extract_cn_value(&spec.publisher));
    let description = spec.description.as_deref().unwrap_or(&spec.display_name);

    let name_esc = xml_escape(&spec.name);
    let publisher_esc = xml_escape(&spec.publisher);
    let version_esc = xml_escape(&spec.version);
    let arch_esc = xml_escape(&spec.processor_architecture);
    let min_ver_esc = xml_escape(&spec.min_version);
    let max_ver_esc = xml_escape(&spec.max_version_tested);
    let exe_esc = xml_escape(&spec.executable);
    let display_esc = xml_escape(&spec.display_name);
    let pub_display_esc = xml_escape(publisher_display);
    let desc_esc = xml_escape(description);
    let app_id_esc = xml_escape(&spec.app_id);

    let (rescap_ns, ignorable, capability_block, entry_point_attr) = if spec.run_full_trust {
        (
            format!("\n  xmlns:rescap=\"{APPX_NS_RESCAP}\""),
            "uap rescap",
            "  <Capabilities>\n    <rescap:Capability Name=\"runFullTrust\" />\n  </Capabilities>",
            " EntryPoint=\"Windows.FullTrustApplication\"",
        )
    } else {
        (String::new(), "uap", "  <Capabilities />", "")
    };

    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
<Package\n\
  xmlns=\"{APPX_NS_FOUNDATION}\"\n\
  xmlns:uap=\"{APPX_NS_UAP}\"{rescap_ns}\n\
  IgnorableNamespaces=\"{ignorable}\">\n\
  <Identity Name=\"{name_esc}\" Publisher=\"{publisher_esc}\" Version=\"{version_esc}\" ProcessorArchitecture=\"{arch_esc}\" />\n\
  <Properties>\n\
    <DisplayName>{display_esc}</DisplayName>\n\
    <PublisherDisplayName>{pub_display_esc}</PublisherDisplayName>\n\
    <Description>{desc_esc}</Description>\n\
    <Logo>Assets\\StoreLogo.png</Logo>\n\
  </Properties>\n\
  <Dependencies>\n\
    <TargetDeviceFamily Name=\"Windows.Desktop\" MinVersion=\"{min_ver_esc}\" MaxVersionTested=\"{max_ver_esc}\" />\n\
  </Dependencies>\n\
  <Resources>\n\
    <Resource Language=\"en-us\" />\n\
  </Resources>\n\
  <Applications>\n\
    <Application Id=\"{app_id_esc}\" Executable=\"{exe_esc}\"{entry_point_attr}>\n\
      <uap:VisualElements\n\
        DisplayName=\"{display_esc}\"\n\
        Description=\"{desc_esc}\"\n\
        BackgroundColor=\"transparent\"\n\
        Square150x150Logo=\"Assets\\Square150x150Logo.png\"\n\
        Square44x44Logo=\"Assets\\Square44x44Logo.png\" />\n\
    </Application>\n\
  </Applications>\n\
{capability_block}\n\
</Package>\n"
    );

    // Self-check generated output through our structural validator.
    let _ = validate_appx_manifest(&xml)?;
    Ok(xml)
}

/// Validates a Windows 11 `AppxManifest.xml` document for required namespaces, balanced
/// structural elements, strict attribute escaping (zero XML injection), valid Identity
/// (`Name`, `Publisher`, 4-part `Version`, `ProcessorArchitecture="x64"`), Windows 11
/// `MinVersion >= 10.0.22000.0`, and valid `.exe` `Executable`.
///
/// # Errors
///
/// Returns [`ERR_PACK_INVALID_MANIFEST`] when any schema or security invariant fails.
pub fn validate_appx_manifest(xml: &str) -> Result<ManifestValidationReport> {
    let trimmed = xml.trim();
    if !trimmed.starts_with("<?xml") {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            "AppxManifest.xml must begin with an XML declaration",
        ));
    }
    if !trimmed.contains("<Package") || !trimmed.ends_with("</Package>") {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            "AppxManifest.xml must have a root <Package>...</Package> element",
        ));
    }

    let package_tag = extract_open_tag(trimmed, "Package")?;
    let xmlns = extract_attr(package_tag, "xmlns")?;
    if xmlns != APPX_NS_FOUNDATION {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            format!("unexpected Package xmlns `{xmlns}` (expected `{APPX_NS_FOUNDATION}`)"),
        ));
    }
    let xmlns_uap = extract_attr(package_tag, "xmlns:uap")?;
    if xmlns_uap != APPX_NS_UAP {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            format!("unexpected Package xmlns:uap `{xmlns_uap}`"),
        ));
    }

    for required_section in ["Properties", "Dependencies", "Resources", "Applications"] {
        let open_marker = format!("<{required_section}");
        let close_marker = format!("</{required_section}>");
        if !trimmed.contains(&open_marker) || !trimmed.contains(&close_marker) {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_MANIFEST,
                format!("missing required <{required_section}>...</{required_section}> section"),
            ));
        }
    }

    // Validate <Identity ... />
    let identity_tag = extract_open_tag(trimmed, "Identity")?;
    let name = xml_unescape_strict(extract_attr(identity_tag, "Name")?)?;
    let publisher = xml_unescape_strict(extract_attr(identity_tag, "Publisher")?)?;
    let version = xml_unescape_strict(extract_attr(identity_tag, "Version")?)?;
    let arch = xml_unescape_strict(extract_attr(identity_tag, "ProcessorArchitecture")?)?;

    validate_identity_name(&name)?;
    validate_publisher(&publisher)?;
    let _ = parse_four_part_version(&version, "Identity Version")?;
    validate_architecture(&arch)?;

    // Validate <DisplayName>...</DisplayName>
    let display_name_raw = extract_element_text(trimmed, "DisplayName")?;
    let display_name = xml_unescape_strict(display_name_raw)?;
    validate_display_text("DisplayName", &display_name)?;

    // Validate <TargetDeviceFamily ... />
    let tdf_tag = extract_open_tag(trimmed, "TargetDeviceFamily")?;
    let min_version = xml_unescape_strict(extract_attr(tdf_tag, "MinVersion")?)?;
    let max_version = xml_unescape_strict(extract_attr(tdf_tag, "MaxVersionTested")?)?;
    let min_parsed = parse_four_part_version(&min_version, "TargetDeviceFamily MinVersion")?;
    let max_parsed = parse_four_part_version(&max_version, "TargetDeviceFamily MaxVersionTested")?;
    if min_parsed < (10, 0, 22000, 0) {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            format!(
                "TargetDeviceFamily MinVersion `{min_version}` must be >= 10.0.22000.0 (Windows 11)"
            ),
        ));
    }
    if max_parsed < min_parsed {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            format!(
                "MaxVersionTested `{max_version}` cannot be less than MinVersion `{min_version}`"
            ),
        ));
    }

    // Validate <Application ...>
    let app_tag = extract_open_tag(trimmed, "Application")?;
    let app_id = xml_unescape_strict(extract_attr(app_tag, "Id")?)?;
    validate_app_id(&app_id)?;
    let executable = xml_unescape_strict(extract_attr(app_tag, "Executable")?)?;
    validate_executable(&executable)?;

    // Validate <Capabilities> and runFullTrust namespace consistency
    let has_run_full_trust = trimmed.contains("<rescap:Capability Name=\"runFullTrust\"");
    if has_run_full_trust {
        let xmlns_rescap = extract_attr(package_tag, "xmlns:rescap")?;
        if xmlns_rescap != APPX_NS_RESCAP {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_MANIFEST,
                format!("unexpected xmlns:rescap `{xmlns_rescap}`"),
            ));
        }
    }

    Ok(ManifestValidationReport {
        name,
        publisher,
        version,
        processor_architecture: arch,
        min_version,
        executable,
        run_full_trust: has_run_full_trust,
        valid: true,
    })
}

fn validate_spec(spec: &MsixManifestSpec) -> Result<()> {
    validate_identity_name(&spec.name)?;
    validate_publisher(&spec.publisher)?;
    let _ = parse_four_part_version(&spec.version, "Version")?;
    validate_architecture(&spec.processor_architecture)?;
    let min_ver = parse_four_part_version(&spec.min_version, "MinVersion")?;
    if min_ver < (10, 0, 22000, 0) {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            format!(
                "MinVersion `{}` must be >= 10.0.22000.0 for Windows 11",
                spec.min_version
            ),
        ));
    }
    let max_ver = parse_four_part_version(&spec.max_version_tested, "MaxVersionTested")?;
    if max_ver < min_ver {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            format!(
                "MaxVersionTested `{}` cannot be less than MinVersion `{}`",
                spec.max_version_tested, spec.min_version
            ),
        ));
    }
    validate_executable(&spec.executable)?;
    validate_display_text("DisplayName", &spec.display_name)?;
    if let Some(pub_disp) = &spec.publisher_display_name {
        validate_display_text("PublisherDisplayName", pub_disp)?;
    }
    if let Some(desc) = &spec.description {
        validate_display_text("Description", desc)?;
    }
    validate_app_id(&spec.app_id)?;
    Ok(())
}

fn validate_identity_name(name: &str) -> Result<()> {
    if name.len() < 3 || name.len() > 50 {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            format!("Identity Name `{name}` must be 3..=50 characters"),
        ));
    }
    if name.starts_with('.') || name.ends_with('.') || name.contains("..") {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            format!("Identity Name `{name}` has invalid dot placement"),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            format!("Identity Name `{name}` may only contain ASCII letters, digits, `.`, and `-`"),
        ));
    }
    Ok(())
}

fn validate_publisher(publisher: &str) -> Result<()> {
    if publisher.is_empty() || publisher.len() > 255 {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            "Identity Publisher must be 1..=255 characters",
        ));
    }
    if publisher.chars().any(char::is_control) {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            "Identity Publisher must not contain control characters",
        ));
    }
    if publisher.contains('<') || publisher.contains('>') {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            "Identity Publisher must not contain raw XML angle brackets",
        ));
    }
    let Some(rest) = publisher.strip_prefix("CN=") else {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            format!("Identity Publisher `{publisher}` must start with `CN=`"),
        ));
    };
    let cn_val = rest.split(',').next().unwrap_or("").trim();
    if cn_val.is_empty() {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            "Identity Publisher `CN=` value must not be empty",
        ));
    }
    Ok(())
}

fn extract_cn_value(publisher: &str) -> &str {
    publisher
        .strip_prefix("CN=")
        .and_then(|rest| rest.split(',').next())
        .map_or(publisher, str::trim)
}

fn parse_four_part_version(version: &str, label: &str) -> Result<(u16, u16, u16, u16)> {
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() != 4 {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            format!(
                "{label} `{version}` must be a strict 4-part version `Major.Minor.Build.Revision`"
            ),
        ));
    }
    let mut nums = [0_u16; 4];
    for (slot, part) in nums.iter_mut().zip(parts.iter()) {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_MANIFEST,
                format!("{label} `{version}` contains non-numeric segment `{part}`"),
            ));
        }
        *slot = part.parse::<u16>().map_err(|err| {
            ForgeError::new(
                ERR_PACK_INVALID_MANIFEST,
                format!("{label} `{version}` segment `{part}` exceeds u16::MAX (65535)"),
            )
            .with_source(err)
        })?;
    }
    Ok((nums[0], nums[1], nums[2], nums[3]))
}

fn validate_architecture(arch: &str) -> Result<()> {
    if arch != "x64" {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            format!("ProcessorArchitecture `{arch}` is unsupported (FORGE targets `x64`)"),
        ));
    }
    Ok(())
}

fn validate_executable(exe: &str) -> Result<()> {
    if exe.is_empty() || exe.len() > 256 || exe.chars().any(char::is_control) {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            "Executable must be a non-empty relative path (<= 256 chars, no control characters)",
        ));
    }
    if exe.starts_with('/')
        || exe.starts_with('\\')
        || exe.contains(':')
        || exe.contains("..")
        || exe.contains('<')
        || exe.contains('>')
        || exe.contains('"')
    {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            format!("Executable `{exe}` contains disallowed path or XML characters"),
        ));
    }
    if !exe.to_ascii_lowercase().ends_with(".exe") {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            format!("Executable `{exe}` must end with `.exe`"),
        ));
    }
    Ok(())
}

fn validate_display_text(label: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() || value.len() > 256 {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            format!("{label} must be 1..=256 non-whitespace characters"),
        ));
    }
    if value.chars().any(char::is_control) {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            format!("{label} must not contain control characters"),
        ));
    }
    Ok(())
}

fn validate_app_id(app_id: &str) -> Result<()> {
    if app_id.is_empty() || app_id.len() > 64 {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            "Application Id must be 1..=64 characters",
        ));
    }
    if !app_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            format!("Application Id `{app_id}` must be ASCII alphanumeric"),
        ));
    }
    Ok(())
}

fn extract_open_tag<'a>(xml: &'a str, tag_name: &str) -> Result<&'a str> {
    let needle = format!("<{tag_name}");
    let mut search_from = 0;
    let start = loop {
        let Some(rel) = xml[search_from..].find(&needle) else {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_MANIFEST,
                format!("missing required XML element `<{tag_name}>`"),
            ));
        };
        let candidate = search_from + rel;
        let after_name = xml.as_bytes().get(candidate + needle.len()).copied();
        if matches!(after_name, Some(b' ' | b'\n' | b'\r' | b'\t' | b'>' | b'/')) {
            break candidate;
        }
        search_from = candidate + needle.len();
    };
    let rest = &xml[start..];
    // Scan to closing `>` outside double-quoted attributes
    let mut in_quotes = false;
    for (idx, ch) in rest.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '<' if idx > 0 && in_quotes => {
                return Err(ForgeError::new(
                    ERR_PACK_INVALID_MANIFEST,
                    format!("unescaped `<` inside attribute of `<{tag_name}>`"),
                ));
            }
            '>' if !in_quotes => return Ok(&rest[..=idx]),
            _ => {}
        }
    }
    Err(ForgeError::new(
        ERR_PACK_INVALID_MANIFEST,
        format!("unterminated XML element `<{tag_name}>`"),
    ))
}

fn extract_attr<'a>(tag: &'a str, attr_name: &str) -> Result<&'a str> {
    let pattern = format!("{attr_name}=\"");
    let mut search_from = 0;
    while let Some(rel_idx) = tag[search_from..].find(&pattern) {
        let start = search_from + rel_idx;
        let boundary_ok = start > 0
            && matches!(
                tag.as_bytes().get(start - 1),
                Some(b' ' | b'\n' | b'\r' | b'\t')
            );
        if boundary_ok {
            let val_start = start + pattern.len();
            let Some(val_len) = tag[val_start..].find('"') else {
                return Err(ForgeError::new(
                    ERR_PACK_INVALID_MANIFEST,
                    format!("unterminated attribute `{attr_name}`"),
                ));
            };
            let raw_val = &tag[val_start..val_start + val_len];
            if raw_val.contains('<') {
                return Err(ForgeError::new(
                    ERR_PACK_INVALID_MANIFEST,
                    format!("unescaped `<` found in attribute `{attr_name}`"),
                ));
            }
            return Ok(raw_val);
        }
        search_from = start + 1;
    }
    Err(ForgeError::new(
        ERR_PACK_INVALID_MANIFEST,
        format!("missing required XML attribute `{attr_name}`"),
    ))
}

fn extract_element_text<'a>(xml: &'a str, tag_name: &str) -> Result<&'a str> {
    let open = format!("<{tag_name}>");
    let close = format!("</{tag_name}>");
    let Some(start) = xml.find(&open) else {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            format!("missing required element `<{tag_name}>`"),
        ));
    };
    let body_start = start + open.len();
    let Some(body_len) = xml[body_start..].find(&close) else {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            format!("missing closing tag `</{tag_name}>`"),
        ));
    };
    let text = &xml[body_start..body_start + body_len];
    if text.contains('<') || text.contains('>') {
        return Err(ForgeError::new(
            ERR_PACK_INVALID_MANIFEST,
            format!("unescaped angle bracket inside `<{tag_name}>` element text"),
        ));
    }
    Ok(text)
}

fn xml_unescape_strict(input: &str) -> Result<String> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx + 1..];
        let Some(semi_idx) = after_amp.find(';') else {
            return Err(ForgeError::new(
                ERR_PACK_INVALID_MANIFEST,
                format!("unescaped `&` in XML value `{input}`"),
            ));
        };
        let entity = &after_amp[..semi_idx];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            other => {
                return Err(ForgeError::new(
                    ERR_PACK_INVALID_MANIFEST,
                    format!("unsupported XML entity `&{other};`"),
                ));
            }
        }
        rest = &after_amp[semi_idx + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_validates_windows11_manifest_with_xml_escaping() -> Result<()> {
        let spec = MsixManifestSpec::new_windows11_x64(
            "Forge.Desktop.Gallery",
            "CN=FORGE Contributors, O=FORGE Project",
            "0.1.0.0",
            "forge-fluent-gallery.exe",
            "FORGE <Fluent 2> & \"Gallery\" 'Win11'",
        );
        let xml = generate_appx_manifest(&spec)?;
        assert!(xml.contains("&lt;Fluent 2&gt; &amp; &quot;Gallery&quot; &apos;Win11&apos;"));
        assert!(xml.contains("<rescap:Capability Name=\"runFullTrust\" />"));

        let report = validate_appx_manifest(&xml)?;
        assert!(report.valid);
        assert_eq!(report.name, "Forge.Desktop.Gallery");
        assert_eq!(report.version, "0.1.0.0");
        assert_eq!(report.processor_architecture, "x64");
        assert_eq!(report.min_version, "10.0.22000.0");
        assert!(report.run_full_trust);
        Ok(())
    }

    #[test]
    fn rejects_invalid_versions_publishers_names_and_injected_xml() {
        let bad_ver = MsixManifestSpec::new_windows11_x64(
            "Forge.App",
            "CN=FORGE",
            "0.1.0",
            "forge.exe",
            "FORGE",
        );
        assert!(generate_appx_manifest(&bad_ver).is_err());

        let bad_pub = MsixManifestSpec::new_windows11_x64(
            "Forge.App",
            "O=NoCommonName",
            "0.1.0.0",
            "forge.exe",
            "FORGE",
        );
        assert!(generate_appx_manifest(&bad_pub).is_err());

        let bad_name = MsixManifestSpec::new_windows11_x64(
            "Forge<Injected>",
            "CN=FORGE",
            "0.1.0.0",
            "forge.exe",
            "FORGE",
        );
        assert!(generate_appx_manifest(&bad_name).is_err());

        let bad_min_ver = MsixManifestSpec {
            min_version: String::from("10.0.19041.0"),
            ..MsixManifestSpec::new_windows11_x64(
                "Forge.App",
                "CN=FORGE",
                "0.1.0.0",
                "forge.exe",
                "FORGE",
            )
        };
        assert!(generate_appx_manifest(&bad_min_ver).is_err());

        let injected_xml = "<?xml version=\"1.0\"?><Package xmlns=\"http://schemas.microsoft.com/appx/manifest/foundation/windows10\" xmlns:uap=\"http://schemas.microsoft.com/appx/manifest/uap/windows10\"><Identity Name=\"Forge.App\" Publisher=\"CN=FORGE\" Version=\"0.1.0.0\" ProcessorArchitecture=\"x64\" /><Properties><DisplayName>Bad <Tag/></DisplayName></Properties><Dependencies><TargetDeviceFamily Name=\"Windows.Desktop\" MinVersion=\"10.0.22000.0\" MaxVersionTested=\"10.0.26100.0\" /></Dependencies><Resources /><Applications><Application Id=\"App\" Executable=\"forge.exe\" /></Applications></Package>";
        assert!(validate_appx_manifest(injected_xml).is_err());
    }
}
