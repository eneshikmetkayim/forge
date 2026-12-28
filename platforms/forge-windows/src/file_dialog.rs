//! Typed Windows 11 File & Folder Dialog contracts with deterministic headless mocking.

use std::collections::VecDeque;
use std::path::{Component, Path, PathBuf};

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use forge_win32::{
    Win32FileDialogKind, Win32FileDialogResult, Win32FileDialogSpec, Win32FileFilter,
    probe_com_file_dialog_available, show_open_dialog, show_save_dialog,
};
use serde::{Deserialize, Serialize};

use crate::paths::validate_windows_segment;

/// Platform error code for invalid file dialog specifications or mismatched responses.
pub const PLATFORM_CODE_FILE_DIALOG: u16 = 80;

/// Operation mode of a Windows file or folder picker dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileDialogKind {
    /// Select a single existing file (`IFileOpenDialog`).
    OpenFile,
    /// Select one or more existing files (`IFileOpenDialog` with `FOS_ALLOWMULTISELECT`).
    OpenMultipleFiles,
    /// Choose a destination file path for saving (`IFileSaveDialog`).
    SaveFile,
    /// Select an existing directory (`IFileOpenDialog` with `FOS_PICKFOLDERS`).
    PickFolder,
}

/// Validated file-type extension filter for [`FileDialogSpec`].
///
/// Extensions are stored normalized to lowercase without leading dots (e.g. `"rs"`,
/// `"toml"`) or the wildcard `"*"`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileDialogFilter {
    label: String,
    extensions: Vec<String>,
}

impl FileDialogFilter {
    /// Creates and validates a [`FileDialogFilter`] with a display `label` and one or more
    /// file extensions (e.g. `["rs", "toml"]` or `[".json"]` or `["*"]`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if `label` is empty/blank,
    /// `extensions` is empty, or any extension is empty or malformed.
    pub fn new<I, S>(label: impl Into<String>, extensions: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let label = label.into();
        let mut normalized = Vec::new();
        for ext in extensions {
            let raw = ext.into();
            let clean = normalize_extension(&raw)?;
            if !normalized.contains(&clean) {
                normalized.push(clean);
            }
        }
        let filter = Self {
            label,
            extensions: normalized,
        };
        filter.validate()?;
        Ok(filter)
    }

    /// Validates this filter (including after deserialization).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if the label or any extension
    /// is invalid.
    pub fn validate(&self) -> Result<()> {
        if self.label.trim().is_empty() || self.label.contains('\0') {
            return Err(dialog_error(
                "FileDialogFilter::validate",
                "file dialog filter label must be non-empty and must not contain NUL bytes",
            ));
        }
        if self.extensions.is_empty() {
            return Err(dialog_error(
                "FileDialogFilter::validate",
                "file dialog filter must specify at least one extension",
            ));
        }
        for ext in &self.extensions {
            let clean = normalize_extension(ext)?;
            if clean != *ext {
                return Err(dialog_error(
                    "FileDialogFilter::validate",
                    format!("file dialog filter extension `{ext}` is not normalized"),
                ));
            }
        }
        Ok(())
    }

    /// Returns the human-readable filter label.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Returns the validated, normalized lowercase extension list.
    pub fn extensions(&self) -> &[String] {
        &self.extensions
    }

    /// Formats the Win32 `COMDLG_FILTERSPEC` semicolon-delimited pattern (e.g. `"*.rs;*.toml"`).
    pub fn win32_spec_pattern(&self) -> String {
        self.extensions
            .iter()
            .map(|ext| {
                if ext == "*" {
                    String::from("*.*")
                } else {
                    format!("*.{ext}")
                }
            })
            .collect::<Vec<_>>()
            .join(";")
    }
}

/// Typed, validated request specification for a Windows file or folder dialog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDialogSpec {
    /// Dialog operation kind (`OpenFile`, `OpenMultipleFiles`, `SaveFile`, or `PickFolder`).
    pub kind: FileDialogKind,
    /// Optional custom dialog window title.
    pub title: Option<String>,
    /// Optional initial directory shown when the dialog opens.
    pub default_directory: Option<PathBuf>,
    /// Optional suggested filename (disallowed for [`FileDialogKind::PickFolder`]).
    pub default_file_name: Option<String>,
    /// Optional list of extension filters (disallowed for [`FileDialogKind::PickFolder`]).
    pub filters: Vec<FileDialogFilter>,
}

impl FileDialogSpec {
    /// Starts a [`FileDialogSpec`] configured for [`FileDialogKind::OpenFile`].
    pub const fn open_file() -> Self {
        Self::new(FileDialogKind::OpenFile)
    }

    /// Starts a [`FileDialogSpec`] configured for [`FileDialogKind::OpenMultipleFiles`].
    pub const fn open_multiple_files() -> Self {
        Self::new(FileDialogKind::OpenMultipleFiles)
    }

    /// Starts a [`FileDialogSpec`] configured for [`FileDialogKind::SaveFile`].
    pub const fn save_file() -> Self {
        Self::new(FileDialogKind::SaveFile)
    }

    /// Starts a [`FileDialogSpec`] configured for [`FileDialogKind::PickFolder`].
    pub const fn pick_folder() -> Self {
        Self::new(FileDialogKind::PickFolder)
    }

    /// Creates a new [`FileDialogSpec`] for `kind` with no optional overrides.
    pub const fn new(kind: FileDialogKind) -> Self {
        Self {
            kind,
            title: None,
            default_directory: None,
            default_file_name: None,
            filters: Vec::new(),
        }
    }

    /// Sets the dialog window title.
    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Sets the initial directory for the dialog.
    #[must_use]
    pub fn with_default_directory(mut self, dir: impl Into<PathBuf>) -> Self {
        self.default_directory = Some(dir.into());
        self
    }

    /// Sets the suggested default filename.
    #[must_use]
    pub fn with_default_file_name(mut self, file_name: impl Into<String>) -> Self {
        self.default_file_name = Some(file_name.into());
        self
    }

    /// Appends a [`FileDialogFilter`] to this specification.
    #[must_use]
    pub fn with_filter(mut self, filter: FileDialogFilter) -> Self {
        self.filters.push(filter);
        self
    }

    /// Appends multiple [`FileDialogFilter`]s to this specification.
    #[must_use]
    pub fn with_filters<I>(mut self, filters: I) -> Self
    where
        I: IntoIterator<Item = FileDialogFilter>,
    {
        self.filters.extend(filters);
        self
    }

    /// Validates all fields of this dialog specification.
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] in [`ErrorDomain::Platform`] if the title,
    /// default directory, default file name, or extension filters violate contract rules.
    pub fn validate(&self) -> Result<()> {
        if let Some(title) = &self.title
            && (title.trim().is_empty() || title.contains('\0'))
        {
            return Err(dialog_error(
                "FileDialogSpec::validate",
                "dialog title must be non-empty and must not contain NUL bytes",
            ));
        }

        if let Some(dir) = &self.default_directory {
            validate_default_directory(dir)?;
        }

        if let Some(file_name) = &self.default_file_name {
            if self.kind == FileDialogKind::PickFolder {
                return Err(dialog_error(
                    "FileDialogSpec::validate",
                    "PickFolder dialog must not specify a default_file_name",
                ));
            }
            validate_windows_segment("default_file_name", file_name)?;
        }

        if self.kind == FileDialogKind::PickFolder && !self.filters.is_empty() {
            return Err(dialog_error(
                "FileDialogSpec::validate",
                "PickFolder dialog must not specify file extension filters",
            ));
        }

        for filter in &self.filters {
            filter.validate()?;
        }

        Ok(())
    }
}

/// Typed outcome returned by a [`FileDialogService`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileDialogResult {
    /// User cancelled or closed the dialog without making a selection.
    Cancelled,
    /// Single file or folder path selected (`OpenFile`, `SaveFile`, `PickFolder`).
    Selected(PathBuf),
    /// Multiple file paths selected (`OpenMultipleFiles`).
    SelectedMultiple(Vec<PathBuf>),
}

impl FileDialogResult {
    /// Returns `true` when the user cancelled the dialog.
    pub const fn is_cancelled(&self) -> bool {
        matches!(self, Self::Cancelled)
    }

    /// Returns the single selected path if [`Self::Selected`], or the first path if
    /// [`Self::SelectedMultiple`] is non-empty.
    pub fn selected_path(&self) -> Option<&Path> {
        match self {
            Self::Cancelled => None,
            Self::Selected(path) => Some(path.as_path()),
            Self::SelectedMultiple(paths) => paths.first().map(PathBuf::as_path),
        }
    }

    /// Returns all selected paths (empty when cancelled).
    pub fn selected_paths(&self) -> Vec<&Path> {
        match self {
            Self::Cancelled => Vec::new(),
            Self::Selected(path) => vec![path.as_path()],
            Self::SelectedMultiple(paths) => paths.iter().map(PathBuf::as_path).collect(),
        }
    }
}

/// Non-blocking, testable service contract for presenting Windows file and folder dialogs.
pub trait FileDialogService {
    /// Validates `spec` and executes the requested dialog interaction.
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] in [`ErrorDomain::Platform`] if `spec` is
    /// invalid or the underlying dialog provider fails.
    fn show(&mut self, spec: &FileDialogSpec) -> Result<FileDialogResult>;
}

/// Probes whether real Windows COM `IFileOpenDialog` and `IFileSaveDialog` can be
/// instantiated and configured cleanly on this host **without** displaying any modal UI.
///
/// Safe and non-blocking on headless Windows CI runners.
///
/// # Errors
///
/// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if COM initialization,
/// `CoCreateInstance`, or dialog option/filter configuration fails.
pub fn probe_native_dialogs_available() -> Result<bool> {
    probe_com_file_dialog_available()
}

/// Production Windows 11 [`FileDialogService`] backed by COM `IFileOpenDialog` and
/// `IFileSaveDialog` in `forge-win32`.
///
/// Always validates incoming [`FileDialogSpec`] values before invoking COM.
#[derive(Debug, Clone, Copy, Default)]
pub struct Win32FileDialogBackend;

impl Win32FileDialogBackend {
    /// Creates a new [`Win32FileDialogBackend`].
    pub const fn new() -> Self {
        Self
    }

    /// Probes real Windows COM `IFileOpenDialog` and `IFileSaveDialog` availability without
    /// opening a modal dialog window.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if COM dialog creation or
    /// configuration fails.
    pub fn probe_available(&self) -> Result<bool> {
        probe_native_dialogs_available()
    }
}

impl FileDialogService for Win32FileDialogBackend {
    fn show(&mut self, spec: &FileDialogSpec) -> Result<FileDialogResult> {
        spec.validate()?;
        let win32_spec = to_win32_spec(spec);
        let outcome = match spec.kind {
            FileDialogKind::SaveFile => show_save_dialog(&win32_spec)?,
            FileDialogKind::OpenFile
            | FileDialogKind::OpenMultipleFiles
            | FileDialogKind::PickFolder => show_open_dialog(&win32_spec)?,
        };
        Ok(from_win32_result(outcome))
    }
}

fn to_win32_spec(spec: &FileDialogSpec) -> Win32FileDialogSpec {
    let kind = match spec.kind {
        FileDialogKind::OpenFile => Win32FileDialogKind::OpenFile,
        FileDialogKind::OpenMultipleFiles => Win32FileDialogKind::OpenMultipleFiles,
        FileDialogKind::SaveFile => Win32FileDialogKind::SaveFile,
        FileDialogKind::PickFolder => Win32FileDialogKind::PickFolder,
    };
    let filters = spec
        .filters
        .iter()
        .map(|f| Win32FileFilter::new(f.label(), f.win32_spec_pattern()))
        .collect();
    Win32FileDialogSpec {
        kind,
        title: spec.title.clone(),
        default_directory: spec.default_directory.clone(),
        default_file_name: spec.default_file_name.clone(),
        filters,
    }
}

fn from_win32_result(result: Win32FileDialogResult) -> FileDialogResult {
    match result {
        Win32FileDialogResult::Cancelled => FileDialogResult::Cancelled,
        Win32FileDialogResult::Selected(path) => FileDialogResult::Selected(path),
        Win32FileDialogResult::SelectedMultiple(paths) => FileDialogResult::SelectedMultiple(paths),
    }
}

/// Deterministic in-memory [`FileDialogService`] for headless automated testing.
///
/// Always validates every incoming [`FileDialogSpec`] before returning the next queued
/// [`FileDialogResult`], and records every validated request for assertions.
#[derive(Debug, Default, Clone)]
pub struct MockFileDialogService {
    responses: VecDeque<FileDialogResult>,
    recorded: Vec<FileDialogSpec>,
}

impl MockFileDialogService {
    /// Creates an empty [`MockFileDialogService`] (returns [`FileDialogResult::Cancelled`]
    /// when no responses are queued).
    pub const fn new() -> Self {
        Self {
            responses: VecDeque::new(),
            recorded: Vec::new(),
        }
    }

    /// Creates a [`MockFileDialogService`] preloaded with scripted responses returned in
    /// FIFO order.
    pub fn with_responses<I>(responses: I) -> Self
    where
        I: IntoIterator<Item = FileDialogResult>,
    {
        Self {
            responses: responses.into_iter().collect(),
            recorded: Vec::new(),
        }
    }

    /// Queues an additional [`FileDialogResult`] to be returned by a future [`Self::show`].
    pub fn push_response(&mut self, response: FileDialogResult) {
        self.responses.push_back(response);
    }

    /// Returns all validated [`FileDialogSpec`] requests observed so far.
    pub fn recorded_specs(&self) -> &[FileDialogSpec] {
        &self.recorded
    }

    /// Clears the recorded request history.
    pub fn clear_recorded(&mut self) {
        self.recorded.clear();
    }
}

impl FileDialogService for MockFileDialogService {
    fn show(&mut self, spec: &FileDialogSpec) -> Result<FileDialogResult> {
        spec.validate()?;
        self.recorded.push(spec.clone());

        let result = self
            .responses
            .pop_front()
            .unwrap_or(FileDialogResult::Cancelled);
        validate_result_matches_kind(spec.kind, &result)?;
        Ok(result)
    }
}

fn validate_result_matches_kind(kind: FileDialogKind, result: &FileDialogResult) -> Result<()> {
    match (kind, result) {
        (_, FileDialogResult::Cancelled | FileDialogResult::Selected(_)) => Ok(()),
        (FileDialogKind::OpenMultipleFiles, FileDialogResult::SelectedMultiple(paths)) => {
            if paths.is_empty() {
                Err(dialog_error(
                    "MockFileDialogService::show",
                    "SelectedMultiple result must contain at least one path (use Cancelled for empty selection)",
                ))
            } else {
                Ok(())
            }
        }
        (_, FileDialogResult::SelectedMultiple(_)) => Err(dialog_error(
            "MockFileDialogService::show",
            format!("dialog kind `{kind:?}` cannot return SelectedMultiple"),
        )),
    }
}

fn validate_default_directory(dir: &Path) -> Result<()> {
    let text = dir.to_string_lossy();
    if text.trim().is_empty() {
        return Err(dialog_error(
            "FileDialogSpec::validate",
            "default_directory must not be empty",
        ));
    }
    if text.contains('\0') {
        return Err(dialog_error(
            "FileDialogSpec::validate",
            "default_directory must not contain NUL bytes",
        ));
    }
    for component in dir.components() {
        if matches!(component, Component::ParentDir) {
            return Err(dialog_error(
                "FileDialogSpec::validate",
                "default_directory must not contain parent path traversal (`..`)",
            ));
        }
    }
    Ok(())
}

fn normalize_extension(raw: &str) -> Result<String> {
    if raw.is_empty() {
        return Err(dialog_error(
            "FileDialogFilter::new",
            "file extension must not be empty",
        ));
    }
    if raw == "*" {
        return Ok(String::from("*"));
    }

    let stripped = raw.strip_prefix('.').unwrap_or(raw);
    if stripped.is_empty() {
        return Err(dialog_error(
            "FileDialogFilter::new",
            format!("malformed file extension `{raw}`"),
        ));
    }
    if !stripped
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(dialog_error(
            "FileDialogFilter::new",
            format!(
                "file extension `{raw}` contains invalid characters (expected ASCII alphanumeric, `_`, `-`, or `*`)"
            ),
        ));
    }
    Ok(stripped.to_ascii_lowercase())
}

fn dialog_error(context: &str, message: impl Into<String>) -> ForgeError {
    ForgeError::new(
        ErrorCode::new(ErrorDomain::Platform, PLATFORM_CODE_FILE_DIALOG),
        message,
    )
    .with_context(context)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_normalizes_valid_extensions_and_rejects_malformed_ones() -> Result<()> {
        let filter = FileDialogFilter::new("Rust & TOML", [".RS", "toml", "rs"])?;
        assert_eq!(filter.label(), "Rust & TOML");
        assert_eq!(filter.extensions(), &["rs", "toml"]);
        assert_eq!(filter.win32_spec_pattern(), "*.rs;*.toml");

        let all = FileDialogFilter::new("All Files", ["*"])?;
        assert_eq!(all.win32_spec_pattern(), "*.*");

        assert!(FileDialogFilter::new("", ["rs"]).is_err());
        assert!(FileDialogFilter::new("   ", ["rs"]).is_err());
        assert!(FileDialogFilter::new("Empty", Vec::<String>::new()).is_err());

        for bad_ext in [
            "", ".", "..", "..rs", "*.rs", "*rs", "rs;exe", "rs txt", "a/b", "a\\b", "rs\0",
        ] {
            assert!(
                FileDialogFilter::new("Bad", [bad_ext]).is_err(),
                "expected extension `{bad_ext:?}` to be rejected"
            );
        }
        Ok(())
    }

    #[test]
    fn spec_validation_enforces_filename_directory_and_pick_folder_rules() -> Result<()> {
        let valid_save = FileDialogSpec::save_file()
            .with_title("Export Report")
            .with_default_directory(r"C:\Users\Public\Documents")
            .with_default_file_name("report.json")
            .with_filter(FileDialogFilter::new("JSON", ["json"])?);
        valid_save.validate()?;

        // Reject traversal in default_directory.
        let bad_dir = FileDialogSpec::open_file().with_default_directory(r"C:\Users\..\Windows");
        assert!(bad_dir.validate().is_err());

        // Reject reserved Windows name or path separator in default_file_name.
        assert!(
            FileDialogSpec::save_file()
                .with_default_file_name("CON.txt")
                .validate()
                .is_err()
        );
        assert!(
            FileDialogSpec::save_file()
                .with_default_file_name("sub\\file.txt")
                .validate()
                .is_err()
        );

        // Reject filters or default_file_name on PickFolder.
        assert!(
            FileDialogSpec::pick_folder()
                .with_filter(FileDialogFilter::new("Text", ["txt"])?)
                .validate()
                .is_err()
        );
        assert!(
            FileDialogSpec::pick_folder()
                .with_default_file_name("folder.txt")
                .validate()
                .is_err()
        );

        // Reject blank title.
        assert!(
            FileDialogSpec::open_file()
                .with_title("   ")
                .validate()
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn mock_file_dialog_service_round_trips_all_dialog_kinds() -> Result<()> {
        let mut service = MockFileDialogService::with_responses([
            FileDialogResult::Selected(PathBuf::from(r"C:\Work\main.rs")),
            FileDialogResult::SelectedMultiple(vec![
                PathBuf::from(r"C:\Work\a.rs"),
                PathBuf::from(r"C:\Work\b.rs"),
            ]),
            FileDialogResult::Selected(PathBuf::from(r"C:\Work\out.json")),
            FileDialogResult::Selected(PathBuf::from(r"C:\Work\Project")),
        ]);

        let open = service.show(
            &FileDialogSpec::open_file()
                .with_title("Open Source")
                .with_filter(FileDialogFilter::new("Rust", ["rs"])?),
        )?;
        assert_eq!(open.selected_path(), Some(Path::new(r"C:\Work\main.rs")));

        let multi = service.show(&FileDialogSpec::open_multiple_files())?;
        assert_eq!(multi.selected_paths().len(), 2);

        let save = service.show(&FileDialogSpec::save_file().with_default_file_name("out.json"))?;
        assert_eq!(save.selected_path(), Some(Path::new(r"C:\Work\out.json")));

        let folder = service.show(&FileDialogSpec::pick_folder().with_title("Pick Workspace"))?;
        assert_eq!(folder.selected_path(), Some(Path::new(r"C:\Work\Project")));

        // Queue exhausted -> Cancelled cleanly.
        let cancelled = service.show(&FileDialogSpec::open_file())?;
        assert!(cancelled.is_cancelled());
        assert_eq!(cancelled.selected_paths(), Vec::<&Path>::new());

        assert_eq!(service.recorded_specs().len(), 5);

        // Invalid spec fails before mutating recorded history or popping queue.
        service.push_response(FileDialogResult::Selected(PathBuf::from(r"C:\Never.txt")));
        let invalid = FileDialogSpec::save_file().with_default_file_name("NUL");
        assert!(service.show(&invalid).is_err());
        assert_eq!(service.recorded_specs().len(), 5);

        // Kind mismatch (SelectedMultiple for OpenFile) is rejected.
        let mut mismatch = MockFileDialogService::with_responses([
            FileDialogResult::SelectedMultiple(vec![PathBuf::from(r"C:\a.txt")]),
        ]);
        assert!(mismatch.show(&FileDialogSpec::open_file()).is_err());
        Ok(())
    }
}
