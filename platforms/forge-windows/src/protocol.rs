//! Pure-safe Windows 11 custom URI scheme (`myapp://...`) and file extension association
//! validator with deterministic `AppxManifest.xml` `<uap:Protocol>` /
//! `<uap:FileTypeAssociation>` XML fragment rendering.

use core::fmt::Write as _;
use std::collections::BTreeSet;

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use serde::{Deserialize, Serialize};

/// Platform error code for invalid URI scheme, file association, or command-injection input.
pub const PLATFORM_CODE_PROTOCOL: u16 = 120;

/// Maximum length of an RFC 3986 custom URI scheme accepted for Windows protocol registration.
pub const MAX_PROTOCOL_SCHEME_LEN: usize = 64;

/// Maximum length of a Windows `uap:FileTypeAssociation/@Name` identifier (MSIX schema limit).
pub const MAX_FILE_ASSOC_NAME_LEN: usize = 39;

/// Maximum length of a single file extension (including leading `.`).
pub const MAX_FILE_EXTENSION_LEN: usize = 32;

/// Reserved OS, web, and high-risk Windows schemes disallowed for custom protocol registration.
pub const RESERVED_WINDOWS_SCHEMES: &[&str] = &[
    "about",
    "blob",
    "cmd",
    "data",
    "file",
    "ftp",
    "http",
    "https",
    "javascript",
    "mailto",
    "ms-appinstaller",
    "ms-msdt",
    "ms-settings",
    "ms-windows-store",
    "powershell",
    "search-ms",
    "shell",
    "vbscript",
    "ws",
    "wss",
];

/// Shell and Windows registry command-injection metacharacters strictly rejected in
/// command arguments, registry templates, paths, schemes, and extensions.
pub const SHELL_INJECTION_METACHARS: &[char] =
    &['&', '|', ';', '<', '>', '^', '%', '\r', '\n', '\0'];

/// Validates a custom URI scheme name per RFC 3986 (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`),
/// rejects reserved OS/dangerous schemes (case-insensitively), and returns the canonical
/// lowercase scheme name.
///
/// # Errors
///
/// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] with [`PLATFORM_CODE_PROTOCOL`]
/// if `scheme` violates RFC 3986 syntax, exceeds [`MAX_PROTOCOL_SCHEME_LEN`], is shorter
/// than 2 characters, or matches [`RESERVED_WINDOWS_SCHEMES`].
pub fn validate_protocol_scheme(scheme: &str) -> Result<String> {
    validate_no_command_injection("protocol_scheme", scheme)?;
    if scheme.len() < 2 || scheme.len() > MAX_PROTOCOL_SCHEME_LEN {
        return Err(protocol_error(
            "validate_protocol_scheme",
            format!(
                "URI scheme `{scheme}` must be between 2 and {MAX_PROTOCOL_SCHEME_LEN} characters"
            ),
        ));
    }
    let bytes = scheme.as_bytes();
    if !bytes[0].is_ascii_alphabetic() {
        return Err(protocol_error(
            "validate_protocol_scheme",
            format!("URI scheme `{scheme}` must start with an ASCII letter (RFC 3986)"),
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return Err(protocol_error(
            "validate_protocol_scheme",
            format!(
                "URI scheme `{scheme}` contains invalid RFC 3986 characters (allowed: ALPHA / DIGIT / '+' / '-' / '.')"
            ),
        ));
    }
    let lower = scheme.to_ascii_lowercase();
    if RESERVED_WINDOWS_SCHEMES.contains(&lower.as_str()) {
        return Err(protocol_error(
            "validate_protocol_scheme",
            format!("URI scheme `{lower}` is reserved by Windows or the web platform"),
        ));
    }
    Ok(lower)
}

/// Validates a Windows file extension (e.g. `.forge`, `.txt`), rejecting missing leading
/// `.`, control/shell-injection characters, path separators, or overlong extensions, and
/// returns the canonical lowercase extension.
///
/// # Errors
///
/// Returns [`PLATFORM_CODE_PROTOCOL`] if `extension` is invalid.
pub fn validate_file_extension(extension: &str) -> Result<String> {
    validate_no_command_injection("file_extension", extension)?;
    if extension.len() < 2 || extension.len() > MAX_FILE_EXTENSION_LEN {
        return Err(protocol_error(
            "validate_file_extension",
            format!(
                "file extension `{extension}` must start with `.` and be 2..={MAX_FILE_EXTENSION_LEN} characters"
            ),
        ));
    }
    let Some(tail) = extension.strip_prefix('.') else {
        return Err(protocol_error(
            "validate_file_extension",
            format!("file extension `{extension}` must start with a leading `.`"),
        ));
    };
    if !tail.as_bytes()[0].is_ascii_alphanumeric() {
        return Err(protocol_error(
            "validate_file_extension",
            format!("file extension `{extension}` must start with an ASCII alphanumeric after `.`"),
        ));
    }
    if !tail
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(protocol_error(
            "validate_file_extension",
            format!("file extension `{extension}` contains disallowed characters"),
        ));
    }
    Ok(extension.to_ascii_lowercase())
}

/// Validates that `value` contains no Windows shell/registry command-injection
/// metacharacters (`&`, `|`, `;`, `<`, `>`, `^`, `%`, `\r`, `\n`, `\0`) or other ASCII
/// control characters.
///
/// # Errors
///
/// Returns [`PLATFORM_CODE_PROTOCOL`] if any disallowed metacharacter or control char is
/// present.
pub fn validate_no_command_injection(field: &str, value: &str) -> Result<()> {
    for ch in value.chars() {
        if SHELL_INJECTION_METACHARS.contains(&ch) || ch.is_control() {
            return Err(protocol_error(
                field,
                format!(
                    "`{field}` contains disallowed shell/registry injection or control character `{}`",
                    ch.escape_default()
                ),
            ));
        }
    }
    Ok(())
}

/// Validates an incoming activation URI against `expected_scheme`, ensuring it starts with
/// `<scheme>:` (case-insensitive scheme), has a non-empty body, and contains no shell or
/// registry command-injection metacharacters (`&`, `|`, `;`, `<`, `>`, `^`, `%`, `\r`,
/// `\n`, `\0`).
///
/// # Errors
///
/// Returns [`PLATFORM_CODE_PROTOCOL`] if the scheme is invalid/mismatched or the URI
/// contains injection metacharacters or control characters.
pub fn validate_protocol_uri(expected_scheme: &str, uri: &str) -> Result<()> {
    let canonical_scheme = validate_protocol_scheme(expected_scheme)?;
    validate_no_command_injection("protocol_uri", uri)?;

    let Some((raw_scheme, remainder)) = uri.split_once(':') else {
        return Err(protocol_error(
            "validate_protocol_uri",
            format!("protocol URI `{uri}` is missing a `:` scheme delimiter"),
        ));
    };
    if raw_scheme.to_ascii_lowercase() != canonical_scheme {
        return Err(protocol_error(
            "validate_protocol_uri",
            format!(
                "protocol URI scheme `{raw_scheme}` does not match registered scheme `{canonical_scheme}`"
            ),
        ));
    }
    if remainder.trim().is_empty() || remainder == "//" {
        return Err(protocol_error(
            "validate_protocol_uri",
            format!("protocol URI `{uri}` has an empty target payload"),
        ));
    }
    Ok(())
}

/// Escapes XML special characters (`&`, `<`, `>`, `"`, `'`) for safe inclusion in
/// `AppxManifest.xml` element text and attribute values.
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

/// Validated specification for a Windows 11 custom URI protocol (`<uap:Protocol>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProtocolRegistrationSpec {
    /// Custom RFC 3986 URI scheme (e.g. `forge`, `myapp`).
    pub scheme: String,
    /// Human-readable display name shown in Windows Default Apps (XML-escaped on output).
    pub display_name: String,
    /// Optional package-relative logo asset path (e.g. `Assets\ProtocolLogo.png`).
    pub logo_path: Option<String>,
    /// Optional safe static command argument flags (rejected if containing shell metachars).
    pub open_command_args: Option<String>,
}

impl ProtocolRegistrationSpec {
    /// Creates a new [`ProtocolRegistrationSpec`] for `scheme` and `display_name`.
    pub fn new(scheme: impl Into<String>, display_name: impl Into<String>) -> Self {
        Self {
            scheme: scheme.into(),
            display_name: display_name.into(),
            logo_path: None,
            open_command_args: None,
        }
    }

    /// Sets an optional package-relative `<uap:Logo>` asset path.
    #[must_use]
    pub fn with_logo(mut self, logo_path: impl Into<String>) -> Self {
        self.logo_path = Some(logo_path.into());
        self
    }

    /// Sets optional static command-line flags validated against shell/registry injection.
    #[must_use]
    pub fn with_open_command_args(mut self, args: impl Into<String>) -> Self {
        self.open_command_args = Some(args.into());
        self
    }

    /// Validates this protocol specification against RFC 3986, reserved-scheme policy,
    /// path-traversal guards, and command-injection rules.
    ///
    /// # Errors
    ///
    /// Returns [`PLATFORM_CODE_PROTOCOL`] on any validation failure.
    pub fn validate(&self) -> Result<()> {
        let _ = validate_protocol_scheme(&self.scheme)?;
        validate_display_name("ProtocolRegistrationSpec::display_name", &self.display_name)?;
        if let Some(logo) = &self.logo_path {
            validate_relative_asset_path("ProtocolRegistrationSpec::logo_path", logo)?;
        }
        if let Some(args) = &self.open_command_args {
            validate_no_command_injection("ProtocolRegistrationSpec::open_command_args", args)?;
        }
        Ok(())
    }

    /// Validates an incoming activation `uri` against this protocol's scheme and injection
    /// rules.
    ///
    /// # Errors
    ///
    /// Returns [`PLATFORM_CODE_PROTOCOL`] if this spec or `uri` is invalid.
    pub fn validate_uri(&self, uri: &str) -> Result<()> {
        self.validate()?;
        validate_protocol_uri(&self.scheme, uri)
    }

    /// Renders a deterministic Windows 11 `AppxManifest.xml` `<uap:Extension Category="windows.protocol">`
    /// fragment with proper XML escaping.
    ///
    /// # Errors
    ///
    /// Returns [`PLATFORM_CODE_PROTOCOL`] if this specification fails [`Self::validate`].
    pub fn render_appx_extension_xml(&self) -> Result<String> {
        self.validate()?;
        let canonical_scheme = validate_protocol_scheme(&self.scheme)?;

        let mut out = String::new();
        out.push_str("<uap:Extension Category=\"windows.protocol\">\n");
        let _ = writeln!(
            out,
            "  <uap:Protocol Name=\"{}\">",
            xml_escape(&canonical_scheme)
        );
        let _ = writeln!(
            out,
            "    <uap:DisplayName>{}</uap:DisplayName>",
            xml_escape(&self.display_name)
        );
        if let Some(logo) = &self.logo_path {
            let _ = writeln!(out, "    <uap:Logo>{}</uap:Logo>", xml_escape(logo));
        }
        out.push_str("  </uap:Protocol>\n");
        out.push_str("</uap:Extension>\n");
        Ok(out)
    }
}

/// Validated specification for a Windows 11 file type association (`<uap:FileTypeAssociation>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileAssociationSpec {
    /// Lowercase MSIX association identifier (`uap:FileTypeAssociation/@Name`, 1..=39 chars).
    pub name: String,
    /// Human-readable file type display name (XML-escaped on output).
    pub display_name: String,
    /// One or more file extensions starting with `.` (e.g. `[".forge", ".txt"]`).
    pub extensions: Vec<String>,
    /// Optional package-relative logo asset path.
    pub logo_path: Option<String>,
    /// Optional MIME content type applied to `<uap:FileType ContentType="...">`.
    pub content_type: Option<String>,
    /// Optional static command-line flags validated against shell/registry injection.
    pub open_command_args: Option<String>,
}

impl FileAssociationSpec {
    /// Creates a new [`FileAssociationSpec`] with `name`, `display_name`, and `extensions`.
    pub fn new(
        name: impl Into<String>,
        display_name: impl Into<String>,
        extensions: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            name: name.into(),
            display_name: display_name.into(),
            extensions: extensions.into_iter().map(Into::into).collect(),
            logo_path: None,
            content_type: None,
            open_command_args: None,
        }
    }

    /// Sets an optional package-relative `<uap:Logo>` asset path.
    #[must_use]
    pub fn with_logo(mut self, logo_path: impl Into<String>) -> Self {
        self.logo_path = Some(logo_path.into());
        self
    }

    /// Sets an optional MIME `ContentType` attribute (e.g. `application/x-forge`).
    #[must_use]
    pub fn with_content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = Some(content_type.into());
        self
    }

    /// Sets optional static command-line flags validated against shell/registry injection.
    #[must_use]
    pub fn with_open_command_args(mut self, args: impl Into<String>) -> Self {
        self.open_command_args = Some(args.into());
        self
    }

    /// Validates association name, display name, extensions (non-empty and deduplicated),
    /// optional logo/content-type, and command-injection rules.
    ///
    /// # Errors
    ///
    /// Returns [`PLATFORM_CODE_PROTOCOL`] on any validation failure.
    pub fn validate(&self) -> Result<()> {
        validate_association_name(&self.name)?;
        validate_display_name("FileAssociationSpec::display_name", &self.display_name)?;

        if self.extensions.is_empty() {
            return Err(protocol_error(
                "FileAssociationSpec::validate",
                "file association must declare at least one file extension",
            ));
        }

        let mut seen = BTreeSet::new();
        for ext in &self.extensions {
            let canonical = validate_file_extension(ext)?;
            if !seen.insert(canonical.clone()) {
                return Err(protocol_error(
                    "FileAssociationSpec::validate",
                    format!(
                        "duplicate file extension `{canonical}` in association `{}`",
                        self.name
                    ),
                ));
            }
        }

        if let Some(logo) = &self.logo_path {
            validate_relative_asset_path("FileAssociationSpec::logo_path", logo)?;
        }
        if let Some(mime) = &self.content_type {
            validate_mime_type(mime)?;
        }
        if let Some(args) = &self.open_command_args {
            validate_no_command_injection("FileAssociationSpec::open_command_args", args)?;
        }
        Ok(())
    }

    /// Renders a deterministic Windows 11 `AppxManifest.xml`
    /// `<uap:Extension Category="windows.fileTypeAssociation">` fragment with sorted
    /// `<uap:FileType>` entries and proper XML escaping.
    ///
    /// # Errors
    ///
    /// Returns [`PLATFORM_CODE_PROTOCOL`] if this specification fails [`Self::validate`].
    pub fn render_appx_extension_xml(&self) -> Result<String> {
        self.validate()?;
        let canonical_name = self.name.to_ascii_lowercase();
        let mut sorted_exts = Vec::with_capacity(self.extensions.len());
        for ext in &self.extensions {
            sorted_exts.push(validate_file_extension(ext)?);
        }
        sorted_exts.sort();

        let mut out = String::new();
        out.push_str("<uap:Extension Category=\"windows.fileTypeAssociation\">\n");
        let _ = writeln!(
            out,
            "  <uap:FileTypeAssociation Name=\"{}\">",
            xml_escape(&canonical_name)
        );
        let _ = writeln!(
            out,
            "    <uap:DisplayName>{}</uap:DisplayName>",
            xml_escape(&self.display_name)
        );
        if let Some(logo) = &self.logo_path {
            let _ = writeln!(out, "    <uap:Logo>{}</uap:Logo>", xml_escape(logo));
        }
        out.push_str("    <uap:SupportedFileTypes>\n");
        for ext in &sorted_exts {
            if let Some(mime) = &self.content_type {
                let _ = writeln!(
                    out,
                    "      <uap:FileType ContentType=\"{}\">{}</uap:FileType>",
                    xml_escape(mime),
                    xml_escape(ext)
                );
            } else {
                let _ = writeln!(
                    out,
                    "      <uap:FileType>{}</uap:FileType>",
                    xml_escape(ext)
                );
            }
        }
        out.push_str("    </uap:SupportedFileTypes>\n");
        out.push_str("  </uap:FileTypeAssociation>\n");
        out.push_str("</uap:Extension>\n");
        Ok(out)
    }
}

/// Validates and renders a combined deterministic `<Extensions>...</Extensions>` XML block
/// containing all `protocols` (sorted by canonical scheme) followed by all `associations`
/// (sorted by canonical name), rejecting duplicate schemes or duplicate association names.
///
/// # Errors
///
/// Returns [`PLATFORM_CODE_PROTOCOL`] if any protocol/association is invalid or duplicated.
pub fn render_appx_extensions_xml(
    protocols: &[ProtocolRegistrationSpec],
    associations: &[FileAssociationSpec],
) -> Result<String> {
    let mut seen_schemes = BTreeSet::new();
    let mut sorted_protocols: Vec<(String, &ProtocolRegistrationSpec)> =
        Vec::with_capacity(protocols.len());
    for proto in protocols {
        proto.validate()?;
        let scheme = validate_protocol_scheme(&proto.scheme)?;
        if !seen_schemes.insert(scheme.clone()) {
            return Err(protocol_error(
                "render_appx_extensions_xml",
                format!("duplicate protocol scheme `{scheme}`"),
            ));
        }
        sorted_protocols.push((scheme, proto));
    }
    sorted_protocols.sort_by(|a, b| a.0.cmp(&b.0));

    let mut seen_assocs = BTreeSet::new();
    let mut sorted_assocs: Vec<(String, &FileAssociationSpec)> =
        Vec::with_capacity(associations.len());
    for assoc in associations {
        assoc.validate()?;
        let name = assoc.name.to_ascii_lowercase();
        if !seen_assocs.insert(name.clone()) {
            return Err(protocol_error(
                "render_appx_extensions_xml",
                format!("duplicate file association name `{name}`"),
            ));
        }
        sorted_assocs.push((name, assoc));
    }
    sorted_assocs.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = String::new();
    out.push_str("<Extensions>\n");
    for (_, proto) in sorted_protocols {
        let frag = proto.render_appx_extension_xml()?;
        for line in frag.lines() {
            out.push_str("  ");
            out.push_str(line);
            out.push('\n');
        }
    }
    for (_, assoc) in sorted_assocs {
        let frag = assoc.render_appx_extension_xml()?;
        for line in frag.lines() {
            out.push_str("  ");
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("</Extensions>\n");
    Ok(out)
}

fn validate_association_name(name: &str) -> Result<()> {
    validate_no_command_injection("FileAssociationSpec::name", name)?;
    if name.is_empty() || name.len() > MAX_FILE_ASSOC_NAME_LEN {
        return Err(protocol_error(
            "FileAssociationSpec::name",
            format!(
                "file association name `{name}` must be 1..={MAX_FILE_ASSOC_NAME_LEN} characters"
            ),
        ));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(protocol_error(
            "FileAssociationSpec::name",
            format!("file association name `{name}` must start with an ASCII alphanumeric"),
        ));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(protocol_error(
            "FileAssociationSpec::name",
            format!(
                "file association name `{name}` must contain only ASCII alphanumeric, `_`, or `-`"
            ),
        ));
    }
    Ok(())
}

fn validate_display_name(field: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() || value.len() > 256 {
        return Err(protocol_error(
            field,
            format!("{field} must be non-empty and at most 256 bytes"),
        ));
    }
    if value.chars().any(char::is_control) {
        return Err(protocol_error(
            field,
            format!("{field} must not contain control characters"),
        ));
    }
    Ok(())
}

fn validate_relative_asset_path(field: &str, path: &str) -> Result<()> {
    validate_no_command_injection(field, path)?;
    if path.trim().is_empty()
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.contains(':')
        || path.contains("..")
    {
        return Err(protocol_error(
            field,
            format!("{field} `{path}` must be a safe package-relative asset path"),
        ));
    }
    Ok(())
}

fn validate_mime_type(mime: &str) -> Result<()> {
    validate_no_command_injection("FileAssociationSpec::content_type", mime)?;
    let Some((major, minor)) = mime.split_once('/') else {
        return Err(protocol_error(
            "FileAssociationSpec::content_type",
            format!("invalid MIME content_type `{mime}` (expected `type/subtype`)"),
        ));
    };
    let valid_part = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'_'))
    };
    if !valid_part(major) || !valid_part(minor) {
        return Err(protocol_error(
            "FileAssociationSpec::content_type",
            format!("invalid MIME content_type `{mime}`"),
        ));
    }
    Ok(())
}

fn protocol_error(context: &str, message: impl Into<String>) -> ForgeError {
    ForgeError::new(
        ErrorCode::new(ErrorDomain::Platform, PLATFORM_CODE_PROTOCOL),
        message,
    )
    .with_context(context)
}
