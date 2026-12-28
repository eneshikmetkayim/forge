//! Pure-safe `.NET` `.deps.json` dependency manifest parser and path-traversal-hardened
//! assembly probing resolver (`#![forbid(unsafe_code)]`).
//!
//! Parses `dotnet build`-generated `<App>.deps.json` files without external JSON crates,
//! enforcing strict input size (`MAX_DEPS_JSON_BYTES = 4 MiB`), nesting depth
//! (`MAX_DEPS_JSON_DEPTH = 64`), and relative path-traversal invariants so resolved assembly
//! paths can never escape the application base directory.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use forge_foundation::{ForgeError, Result};

/// Maximum permitted `.deps.json` file size in bytes (`4 MiB`).
pub const MAX_DEPS_JSON_BYTES: usize = 4 * 1024 * 1024;
/// Maximum permitted JSON nesting depth while parsing `.deps.json`.
pub const MAX_DEPS_JSON_DEPTH: usize = 64;
/// Default Windows x64 Runtime Identifier (`RID`) probed in `runtimeTargets`.
pub const DEFAULT_TARGET_RID: &str = "win-x64";

/// A single validated managed assembly asset entry extracted from a `.deps.json` manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepsAssemblyAsset {
    /// Simple assembly name (file stem without `.dll`, e.g. `"MyLibrary"`).
    pub assembly_name: String,
    /// Validated, normalized forward-slash relative path inside the application base directory
    /// (e.g. `"MyLibrary.dll"` or `"runtimes/win-x64/lib/net10.0/MyLibrary.dll"`).
    pub relative_path: String,
    /// Optional Runtime Identifier (`"win-x64"`, `"win"`, etc.) for `runtimeTargets` entries,
    /// or `None` for RID-agnostic `runtime` entries.
    pub rid: Option<String>,
    /// Declaring library identifier from `.deps.json` (e.g. `"MyLibrary/1.0.0"`).
    pub library: String,
}

/// Parsed `.NET` `.deps.json` dependency manifest containing validated managed assembly
/// probing entries.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DepsManifest {
    /// Value of `runtimeTarget.name`, if present (e.g. `".NETCoreApp,Version=v10.0"`).
    pub runtime_target: Option<String>,
    /// Validated managed `.dll` assets extracted from `targets` (`runtime` & `runtimeTargets`).
    pub assets: Vec<DepsAssemblyAsset>,
}

/// Validates that `raw` is a safe, relative `.dll` path suitable for `.deps.json` probing.
///
/// Rejects:
/// - empty paths or NUL bytes (`\0`) or ASCII control characters (`< 0x20`),
/// - rooted Unix/Windows paths (leading `/` or `\`),
/// - UNC prefixes (`\\server\share`, `\\?\...`),
/// - Windows drive letters or colon-containing segments (`C:\...`, `foo.dll:ads`),
/// - parent/current traversal segments (`..`, `.`) or empty segments (`a//b`),
/// - paths that do not end with `.dll` (case-insensitive) or have an empty assembly stem.
///
/// Returns the normalized forward-slash relative path on success.
///
/// # Errors
///
/// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Metadata`] on any violation.
pub fn validate_deps_relative_path(raw: &str) -> Result<String> {
    if raw.is_empty() {
        return Err(ForgeError::metadata(
            296,
            ".deps.json assembly path must not be empty",
        ));
    }
    if raw.bytes().any(|b| b == 0 || b < 0x20) {
        return Err(ForgeError::metadata(
            296,
            ".deps.json assembly path contains NUL or control character",
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(ForgeError::metadata(
            296,
            format!(".deps.json assembly path must be relative (rejected `{raw}`)"),
        ));
    }
    if raw.contains(':') {
        return Err(ForgeError::metadata(
            296,
            format!(
                ".deps.json assembly path must not contain drive letters or colons (rejected `{raw}`)"
            ),
        ));
    }

    let mut segments = Vec::new();
    for segment in raw.split(['/', '\\']) {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ForgeError::metadata(
                296,
                format!(
                    ".deps.json assembly path contains disallowed traversal segment (rejected `{raw}`)"
                ),
            ));
        }
        segments.push(segment);
    }

    let Some(file_name) = segments.last() else {
        return Err(ForgeError::metadata(
            296,
            ".deps.json assembly path has no file name",
        ));
    };
    if !Path::new(file_name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("dll"))
        || file_name.len() <= 4
    {
        return Err(ForgeError::metadata(
            296,
            format!(".deps.json assembly path must reference a `.dll` file (rejected `{raw}`)"),
        ));
    }

    Ok(segments.join("/"))
}

fn assembly_stem_from_validated_rel(normalized_rel: &str) -> Option<&str> {
    let file_name = normalized_rel.rsplit('/').next()?;
    let stem_len = file_name.len().checked_sub(4)?;
    let stem = &file_name[..stem_len];
    if stem.is_empty() { None } else { Some(stem) }
}

/// Resolves `normalized_rel` strictly inside `base_dir`, canonicalizing both paths to block
/// symlink escapes and verifying `canon_candidate.starts_with(&canon_base)`.
fn resolve_strictly_inside(base_dir: &Path, normalized_rel: &str) -> Result<Option<PathBuf>> {
    let validated = validate_deps_relative_path(normalized_rel)?;
    let mut candidate = base_dir.to_path_buf();
    for segment in validated.split('/') {
        candidate.push(segment);
    }
    if !candidate.is_file() {
        return Ok(None);
    }
    let canon_base = fs::canonicalize(base_dir).map_err(|err| {
        ForgeError::runtime(550, "failed to canonicalize assembly base directory")
            .with_context(base_dir.display().to_string())
            .with_source(err)
    })?;
    let canon_candidate = fs::canonicalize(&candidate).map_err(|err| {
        ForgeError::runtime(550, "failed to canonicalize .deps.json candidate assembly")
            .with_context(candidate.display().to_string())
            .with_source(err)
    })?;
    if !canon_candidate.starts_with(&canon_base) {
        return Err(ForgeError::metadata(
            296,
            format!(
                ".deps.json resolved assembly `{}` escapes application base directory `{}`",
                canon_candidate.display(),
                canon_base.display()
            ),
        ));
    }
    Ok(Some(canon_candidate))
}

impl DepsManifest {
    /// Parses a `.deps.json` document from raw UTF-8 bytes with bounded size and depth limits.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `bytes` exceeds [`MAX_DEPS_JSON_BYTES`], is invalid UTF-8
    /// or JSON, exceeds [`MAX_DEPS_JSON_DEPTH`], or contains any unsafe/traversal assembly path.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_DEPS_JSON_BYTES {
            return Err(ForgeError::metadata(
                297,
                format!(
                    ".deps.json size ({} bytes) exceeds maximum limit ({MAX_DEPS_JSON_BYTES} bytes)",
                    bytes.len()
                ),
            ));
        }
        // Strip optional UTF-8 BOM emitted by some Windows tooling.
        let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
        let text = core::str::from_utf8(body)
            .map_err(|_| ForgeError::metadata(297, ".deps.json payload is not valid UTF-8"))?;

        let mut parser = BoundedJsonParser::new(text);
        let root = parser.parse_root()?;
        let JsonValue::Object(root_obj) = root else {
            return Err(ForgeError::metadata(
                297,
                ".deps.json root value must be a JSON object",
            ));
        };

        let runtime_target = root_obj
            .get("runtimeTarget")
            .and_then(JsonValue::as_object)
            .and_then(|rt| rt.get("name"))
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned);

        let mut assets = Vec::new();
        if let Some(JsonValue::Object(targets)) = root_obj.get("targets") {
            let selected_targets: Vec<&BTreeMap<String, JsonValue>> = if let Some(rt_name) =
                runtime_target.as_deref()
                && let Some(JsonValue::Object(target_libs)) = targets.get(rt_name)
            {
                vec![target_libs]
            } else {
                targets.values().filter_map(JsonValue::as_object).collect()
            };

            for target_libs in selected_targets {
                for (lib_name, lib_val) in target_libs {
                    let Some(lib_obj) = lib_val.as_object() else {
                        continue;
                    };

                    // 1. Portable `runtime` section: keys are relative `.dll` paths.
                    if let Some(JsonValue::Object(runtime_map)) = lib_obj.get("runtime") {
                        for rel_path in runtime_map.keys() {
                            let normalized = validate_deps_relative_path(rel_path)?;
                            if let Some(stem) = assembly_stem_from_validated_rel(&normalized) {
                                assets.push(DepsAssemblyAsset {
                                    assembly_name: stem.to_owned(),
                                    relative_path: normalized,
                                    rid: None,
                                    library: lib_name.clone(),
                                });
                            }
                        }
                    }

                    // 2. RID-specific `runtimeTargets` section: only managed `assetType == "runtime"`.
                    if let Some(JsonValue::Object(rt_map)) = lib_obj.get("runtimeTargets") {
                        for (rel_path, meta_val) in rt_map {
                            let meta_obj = meta_val.as_object();
                            let asset_type = meta_obj
                                .and_then(|m| m.get("assetType"))
                                .and_then(JsonValue::as_str)
                                .unwrap_or("runtime");
                            if !asset_type.eq_ignore_ascii_case("runtime") {
                                continue;
                            }
                            let rid = meta_obj
                                .and_then(|m| m.get("rid"))
                                .and_then(JsonValue::as_str)
                                .map(str::to_ascii_lowercase);
                            let normalized = validate_deps_relative_path(rel_path)?;
                            if let Some(stem) = assembly_stem_from_validated_rel(&normalized) {
                                assets.push(DepsAssemblyAsset {
                                    assembly_name: stem.to_owned(),
                                    relative_path: normalized,
                                    rid,
                                    library: lib_name.clone(),
                                });
                            }
                        }
                    }
                }
            }
        }

        Ok(Self {
            runtime_target,
            assets,
        })
    }

    /// Reads and parses a `.deps.json` file from disk after verifying its file length is
    /// within [`MAX_DEPS_JSON_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if reading fails, the file exceeds [`MAX_DEPS_JSON_BYTES`],
    /// or parsing/path validation fails.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path_ref = path.as_ref();
        let meta = fs::metadata(path_ref).map_err(|err| {
            ForgeError::metadata(297, "failed to stat .deps.json file")
                .with_context(path_ref.display().to_string())
                .with_source(err)
        })?;
        if meta.len() > MAX_DEPS_JSON_BYTES as u64 {
            return Err(ForgeError::metadata(
                297,
                format!(
                    ".deps.json file `{}` ({} bytes) exceeds maximum limit ({MAX_DEPS_JSON_BYTES} bytes)",
                    path_ref.display(),
                    meta.len()
                ),
            ));
        }
        let bytes = fs::read(path_ref).map_err(|err| {
            ForgeError::metadata(297, "failed to read .deps.json file")
                .with_context(path_ref.display().to_string())
                .with_source(err)
        })?;
        Self::parse(&bytes)
    }

    /// Detects and parses an optional sibling `<App>.deps.json` next to `entry_assembly_path`.
    ///
    /// Returns `Ok(None)` when no sibling `.deps.json` file exists.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if the sibling `.deps.json` exists but is oversized,
    /// malformed, or contains unsafe/traversal assembly paths.
    pub fn probe_for_assembly(entry_assembly_path: impl AsRef<Path>) -> Result<Option<Self>> {
        let entry = entry_assembly_path.as_ref();
        let Some(parent) = entry.parent() else {
            return Ok(None);
        };
        let Some(stem) = entry.file_stem().and_then(|s| s.to_str()) else {
            return Ok(None);
        };
        let deps_path = parent.join(format!("{stem}.deps.json"));
        if !deps_path.is_file() {
            return Ok(None);
        }
        Self::from_file(&deps_path).map(Some)
    }

    /// Returns candidate assets matching `assembly_name` (case-insensitive), prioritized by:
    /// 1. Exact `target_rid` match (e.g. `"win-x64"`),
    /// 2. Generic `"win"` RID fallback (when `target_rid` starts with `"win"`),
    /// 3. RID-agnostic `runtime` entries (`rid == None`).
    ///
    /// Entries targeting unrelated RIDs (e.g. `"linux-x64"`, `"osx-arm64"`) are excluded.
    pub fn candidates_for_assembly(
        &self,
        assembly_name: &str,
        target_rid: &str,
    ) -> Vec<&DepsAssemblyAsset> {
        let target_lower = target_rid.to_ascii_lowercase();
        let is_windows_target = target_lower == "win" || target_lower.starts_with("win-");

        let mut exact_rid = Vec::new();
        let mut generic_win = Vec::new();
        let mut portable = Vec::new();

        for asset in &self.assets {
            if !asset.assembly_name.eq_ignore_ascii_case(assembly_name) {
                continue;
            }
            match asset.rid.as_deref() {
                Some(r) if r.eq_ignore_ascii_case(&target_lower) => exact_rid.push(asset),
                Some(r) if is_windows_target && r.eq_ignore_ascii_case("win") => {
                    generic_win.push(asset);
                }
                None => portable.push(asset),
                Some(_) => {}
            }
        }

        exact_rid.extend(generic_win);
        exact_rid.extend(portable);
        exact_rid
    }

    /// Resolves `assembly_name` inside `base_dir` using this manifest's validated probing paths.
    ///
    /// Probes each candidate's exact relative path (e.g. `runtimes/win-x64/lib/net10.0/Foo.dll`
    /// or `sub/Foo.dll`) first, followed by a flat `<base_dir>/<FileName>.dll` probe for
    /// NuGet-style `lib/<tfm>/<FileName>.dll` entries copied into the app output directory.
    /// Every returned path is canonicalized and verified to stay strictly inside `base_dir`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if a path fails traversal validation or escapes `base_dir`.
    pub fn resolve_assembly_path(
        &self,
        base_dir: &Path,
        assembly_name: &str,
        target_rid: &str,
    ) -> Result<Option<PathBuf>> {
        let candidates = self.candidates_for_assembly(assembly_name, target_rid);
        for asset in &candidates {
            if let Some(found) = resolve_strictly_inside(base_dir, &asset.relative_path)? {
                return Ok(Some(found));
            }
        }
        // NuGet package `runtime` entries often declare `lib/net10.0/Pkg.dll` while
        // `dotnet build` copies `Pkg.dll` directly into the output directory.
        for asset in &candidates {
            if let Some(file_name) = asset.relative_path.rsplit('/').next()
                && file_name != asset.relative_path
                && let Some(found) = resolve_strictly_inside(base_dir, file_name)?
            {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }
}

// ============================================================================
// Pure-Safe Bounded Recursive-Descent JSON Parser (Zero External Dependencies)
// ============================================================================

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool,
    Number,
    String(String),
    Array,
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    const fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

struct BoundedJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> BoundedJsonParser<'a> {
    const fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            pos: 0,
        }
    }

    fn parse_root(&mut self) -> Result<JsonValue> {
        self.skip_ws();
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(ForgeError::metadata(
                297,
                format!(".deps.json contains trailing content at byte {}", self.pos),
            ));
        }
        Ok(value)
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue> {
        if depth > MAX_DEPS_JSON_DEPTH {
            return Err(ForgeError::metadata(
                297,
                format!(".deps.json nesting exceeds maximum depth ({MAX_DEPS_JSON_DEPTH})"),
            ));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b't') => {
                self.expect_literal(b"true")?;
                Ok(JsonValue::Bool)
            }
            Some(b'f') => {
                self.expect_literal(b"false")?;
                Ok(JsonValue::Bool)
            }
            Some(b'n') => {
                self.expect_literal(b"null")?;
                Ok(JsonValue::Null)
            }
            Some(b'-' | b'0'..=b'9') => {
                self.skip_number()?;
                Ok(JsonValue::Number)
            }
            Some(other) => Err(ForgeError::metadata(
                297,
                format!(
                    ".deps.json unexpected byte 0x{other:02X} at offset {}",
                    self.pos
                ),
            )),
            None => Err(ForgeError::metadata(
                297,
                ".deps.json unexpected end of input",
            )),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<()> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(ForgeError::metadata(
                297,
                format!(".deps.json invalid literal at offset {}", self.pos),
            ))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(ForgeError::metadata(
                    297,
                    format!(
                        ".deps.json expected object key string at offset {}",
                        self.pos
                    ),
                ));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(ForgeError::metadata(
                    297,
                    format!(".deps.json expected ':' after key at offset {}", self.pos),
                ));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => {
                    return Err(ForgeError::metadata(
                        297,
                        format!(".deps.json expected ',' or '}}' at offset {}", self.pos),
                    ));
                }
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue> {
        self.pos += 1; // '['
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array);
        }
        loop {
            let _ = self.parse_value(depth)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array);
                }
                _ => {
                    return Err(ForgeError::metadata(
                        297,
                        format!(".deps.json expected ',' or ']' at offset {}", self.pos),
                    ));
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or_else(|| {
                        ForgeError::metadata(297, ".deps.json unterminated escape sequence")
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // UTF-16 surrogate pair.
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(ForgeError::metadata(
                                        297,
                                        ".deps.json unpaired high surrogate in string",
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(ForgeError::metadata(
                                        297,
                                        ".deps.json invalid low surrogate in string",
                                    ));
                                }
                                let scalar = 0x10000
                                    + ((u32::from(code - 0xD800) << 10) | u32::from(low - 0xDC00));
                                let ch = char::from_u32(scalar).ok_or_else(|| {
                                    ForgeError::metadata(297, ".deps.json invalid Unicode scalar")
                                })?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                    ForgeError::metadata(297, ".deps.json invalid Unicode escape")
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => {
                            return Err(ForgeError::metadata(
                                297,
                                format!(".deps.json invalid escape `\\{}`", char::from(esc)),
                            ));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(ForgeError::metadata(
                        297,
                        ".deps.json unescaped control character in string",
                    ));
                }
                _ => {
                    // Valid UTF-8 slice from original `&str`; scan until next quote, escape, or control.
                    let start = self.pos;
                    self.pos += 1;
                    while self.pos < self.bytes.len() {
                        let next = self.bytes[self.pos];
                        if next == b'"' || next == b'\\' || next < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    let chunk =
                        core::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
                            ForgeError::metadata(297, ".deps.json invalid UTF-8 string")
                        })?;
                    out.push_str(chunk);
                }
            }
        }
        Err(ForgeError::metadata(297, ".deps.json unterminated string"))
    }

    fn parse_hex4(&mut self) -> Result<u16> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(ForgeError::metadata(
                297,
                ".deps.json truncated \\uXXXX escape",
            ));
        };
        let mut val = 0u16;
        for &b in slice {
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a') + 10,
                b'A'..=b'F' => u16::from(b - b'A') + 10,
                _ => {
                    return Err(ForgeError::metadata(
                        297,
                        ".deps.json invalid hex digit in \\uXXXX escape",
                    ));
                }
            };
            val = (val << 4) | digit;
        }
        self.pos += 4;
        Ok(val)
    }

    fn skip_number(&mut self) -> Result<()> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(ForgeError::metadata(
                    297,
                    format!(".deps.json invalid number at offset {}", self.pos),
                ));
            }
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ForgeError::metadata(
                    297,
                    format!(".deps.json invalid fraction at offset {}", self.pos),
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ForgeError::metadata(
                    297,
                    format!(".deps.json invalid exponent at offset {}", self.pos),
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> Result<PathBuf> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "forge_deps_test_{tag}_{}_{nanos}_{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).map_err(|err| {
            ForgeError::metadata(297, "failed to create test dir").with_source(err)
        })?;
        Ok(dir)
    }

    #[test]
    fn parses_dotnet10_deps_json_and_resolves_win_x64_targets() -> Result<()> {
        let json = r#"{
          "runtimeTarget": {
            "name": ".NETCoreApp,Version=v10.0",
            "signature": ""
          },
          "compilationOptions": {},
          "targets": {
            ".NETCoreApp,Version=v10.0": {
              "DemoApp/1.0.0": {
                "dependencies": {
                  "DemoLib": "1.0.0",
                  "RidPkg": "2.0.0"
                },
                "runtime": {
                  "DemoApp.dll": {}
                }
              },
              "DemoLib/1.0.0": {
                "runtime": {
                  "sub/DemoLib.dll": {
                    "assemblyVersion": "1.0.0.0",
                    "fileVersion": "1.0.0.0"
                  }
                }
              },
              "RidPkg/2.0.0": {
                "runtimeTargets": {
                  "runtimes/linux-x64/lib/net10.0/RidPkg.dll": {
                    "rid": "linux-x64",
                    "assetType": "runtime"
                  },
                  "runtimes/win-x64/lib/net10.0/RidPkg.dll": {
                    "rid": "win-x64",
                    "assetType": "runtime"
                  },
                  "runtimes/win-x64/native/ridpkg_native.dll": {
                    "rid": "win-x64",
                    "assetType": "native"
                  }
                }
              }
            }
          }
        }"#;

        let manifest = DepsManifest::parse(json.as_bytes())?;
        assert_eq!(
            manifest.runtime_target.as_deref(),
            Some(".NETCoreApp,Version=v10.0")
        );

        let rid_candidates = manifest.candidates_for_assembly("RidPkg", DEFAULT_TARGET_RID);
        assert_eq!(rid_candidates.len(), 1);
        assert_eq!(
            rid_candidates[0].relative_path,
            "runtimes/win-x64/lib/net10.0/RidPkg.dll"
        );
        assert_eq!(rid_candidates[0].rid.as_deref(), Some("win-x64"));

        // Verify real filesystem probing inside a temporary directory.
        let dir = temp_dir("resolve")?;
        let rid_file = dir.join("runtimes/win-x64/lib/net10.0/RidPkg.dll");
        let sub_file = dir.join("sub/DemoLib.dll");
        let rid_parent = rid_file
            .parent()
            .ok_or_else(|| ForgeError::metadata(297, "missing rid parent"))?;
        let sub_parent = sub_file
            .parent()
            .ok_or_else(|| ForgeError::metadata(297, "missing sub parent"))?;
        fs::create_dir_all(rid_parent)
            .map_err(|err| ForgeError::metadata(297, "mkdir rid").with_source(err))?;
        fs::create_dir_all(sub_parent)
            .map_err(|err| ForgeError::metadata(297, "mkdir sub").with_source(err))?;
        fs::write(&rid_file, b"stub")
            .map_err(|err| ForgeError::metadata(297, "write rid").with_source(err))?;
        fs::write(&sub_file, b"stub")
            .map_err(|err| ForgeError::metadata(297, "write sub").with_source(err))?;

        let resolved_rid = manifest
            .resolve_assembly_path(&dir, "RidPkg", DEFAULT_TARGET_RID)?
            .ok_or_else(|| ForgeError::metadata(297, "missing resolved rid"))?;
        let canon_rid = fs::canonicalize(&rid_file)
            .map_err(|err| ForgeError::metadata(297, "canon rid").with_source(err))?;
        assert_eq!(resolved_rid, canon_rid);

        let resolved_sub = manifest
            .resolve_assembly_path(&dir, "DemoLib", DEFAULT_TARGET_RID)?
            .ok_or_else(|| ForgeError::metadata(297, "missing resolved sub"))?;
        let canon_sub = fs::canonicalize(&sub_file)
            .map_err(|err| ForgeError::metadata(297, "canon sub").with_source(err))?;
        assert_eq!(resolved_sub, canon_sub);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn rejects_path_traversal_drive_letters_unc_and_nul_bytes() {
        for bad in [
            "../../evil.dll",
            "sub/../../../evil.dll",
            "C:\\Windows\\System32\\kernel32.dll",
            "C:/Windows/System32/kernel32.dll",
            "\\\\server\\share\\evil.dll",
            "/etc/evil.dll",
            "\\evil.dll",
            "good\0evil.dll",
            "foo.dll:stream.dll",
            "./evil.dll",
            "a//b.dll",
        ] {
            assert!(
                validate_deps_relative_path(bad).is_err(),
                "expected traversal rejection for `{bad:?}`"
            );
        }

        // Manifest parse must reject traversal entries in `runtime` and `runtimeTargets`.
        let traversal_manifest = r#"{
          "runtimeTarget": { "name": ".NETCoreApp,Version=v10.0" },
          "targets": {
            ".NETCoreApp,Version=v10.0": {
              "Evil/1.0.0": {
                "runtime": {
                  "../../evil.dll": {}
                }
              }
            }
          }
        }"#;
        assert!(DepsManifest::parse(traversal_manifest.as_bytes()).is_err());

        let drive_manifest = r#"{
          "runtimeTarget": { "name": ".NETCoreApp,Version=v10.0" },
          "targets": {
            ".NETCoreApp,Version=v10.0": {
              "Evil/1.0.0": {
                "runtimeTargets": {
                  "C:\\Windows\\System32\\kernel32.dll": {
                    "rid": "win-x64",
                    "assetType": "runtime"
                  }
                }
              }
            }
          }
        }"#;
        assert!(DepsManifest::parse(drive_manifest.as_bytes()).is_err());

        let nul_manifest = r#"{
          "runtimeTarget": { "name": ".NETCoreApp,Version=v10.0" },
          "targets": {
            ".NETCoreApp,Version=v10.0": {
              "Evil/1.0.0": {
                "runtime": {
                  "bad\u0000name.dll": {}
                }
              }
            }
          }
        }"#;
        assert!(DepsManifest::parse(nul_manifest.as_bytes()).is_err());
    }

    #[test]
    fn enforces_size_and_depth_bounds() {
        let oversized = vec![b' '; MAX_DEPS_JSON_BYTES + 1];
        assert!(DepsManifest::parse(&oversized).is_err());

        let mut deep = String::new();
        for _ in 0..=MAX_DEPS_JSON_DEPTH + 2 {
            deep.push('[');
        }
        for _ in 0..=MAX_DEPS_JSON_DEPTH + 2 {
            deep.push(']');
        }
        assert!(DepsManifest::parse(deep.as_bytes()).is_err());
    }
}
