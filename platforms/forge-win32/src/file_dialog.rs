//! Real Windows 11 COM `IFileOpenDialog` / `IFileSaveDialog` bindings with RAII COM
//! apartment management and non-blocking availability probing.

use std::path::PathBuf;

use forge_foundation::Result;
use serde::{Deserialize, Serialize};

/// Operation mode for [`Win32FileDialogSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Win32FileDialogKind {
    /// Select a single existing file (`IFileOpenDialog`).
    OpenFile,
    /// Select one or more existing files (`IFileOpenDialog` with `FOS_ALLOWMULTISELECT`).
    OpenMultipleFiles,
    /// Choose a destination file path (`IFileSaveDialog` with `FOS_OVERWRITEPROMPT`).
    SaveFile,
    /// Select an existing folder (`IFileOpenDialog` with `FOS_PICKFOLDERS`).
    PickFolder,
}

/// Display name and semicolon-delimited pattern for `COMDLG_FILTERSPEC`
/// (e.g. `name = "Rust Source"`, `pattern = "*.rs;*.toml"`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Win32FileFilter {
    /// Human-readable filter display label.
    pub name: String,
    /// Win32 wildcard specification (e.g. `"*.rs;*.toml"` or `"*.*"`).
    pub pattern: String,
}

impl Win32FileFilter {
    /// Creates a [`Win32FileFilter`] from its display name and Win32 pattern.
    pub fn new(name: impl Into<String>, pattern: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            pattern: pattern.into(),
        }
    }
}

/// Low-level specification passed to [`show_open_dialog`] or [`show_save_dialog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Win32FileDialogSpec {
    /// Dialog operation mode.
    pub kind: Win32FileDialogKind,
    /// Optional window caption (`IFileDialog::SetTitle`).
    pub title: Option<String>,
    /// Optional initial directory (`IFileDialog::SetFolder` when the directory exists).
    pub default_directory: Option<PathBuf>,
    /// Optional suggested filename (`IFileDialog::SetFileName`).
    pub default_file_name: Option<String>,
    /// Optional `COMDLG_FILTERSPEC` entries (`IFileDialog::SetFileTypes`).
    pub filters: Vec<Win32FileFilter>,
}

/// Outcome returned by [`show_open_dialog`] or [`show_save_dialog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Win32FileDialogResult {
    /// The user dismissed or cancelled the dialog (`HRESULT_FROM_WIN32(ERROR_CANCELLED)`).
    Cancelled,
    /// A single file or directory path was chosen.
    Selected(PathBuf),
    /// One or more file paths were chosen (`OpenMultipleFiles`).
    SelectedMultiple(Vec<PathBuf>),
}

/// Probes real Windows COM `CLSID_FileOpenDialog` and `CLSID_FileSaveDialog` availability
/// by initializing COM, instantiating both dialog objects via `CoCreateInstance`,
/// configuring `COMDLG_FILTERSPEC` and dialog options (`FOS_FORCEFILESYSTEM`,
/// `FOS_ALLOWMULTISELECT`, `FOS_PICKFOLDERS`, `FOS_OVERWRITEPROMPT`), and releasing them
/// cleanly **without** calling `Show()`.
///
/// Safe and non-blocking on headless Windows CI runners.
///
/// # Errors
///
/// Returns a [`ForgeError`](forge_foundation::ForgeError) in
/// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if COM initialization,
/// `CoCreateInstance`, or dialog configuration fails.
pub fn probe_com_file_dialog_available() -> Result<bool> {
    ffi::probe_available()
}

/// Presents a modal Windows COM `IFileOpenDialog` (`OpenFile`, `OpenMultipleFiles`, or
/// `PickFolder`) and returns the selected filesystem path(s) or [`Win32FileDialogResult::Cancelled`].
///
/// # Errors
///
/// Returns a [`ForgeError`](forge_foundation::ForgeError) in
/// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if `spec.kind` is
/// [`Win32FileDialogKind::SaveFile`] or if any COM operation fails.
pub fn show_open_dialog(spec: &Win32FileDialogSpec) -> Result<Win32FileDialogResult> {
    ffi::show_open(spec)
}

/// Presents a modal Windows COM `IFileSaveDialog` (`SaveFile`) and returns the chosen
/// filesystem path or [`Win32FileDialogResult::Cancelled`].
///
/// # Errors
///
/// Returns a [`ForgeError`](forge_foundation::ForgeError) in
/// [`ErrorDomain::Platform`](forge_foundation::ErrorDomain::Platform) if `spec.kind` is not
/// [`Win32FileDialogKind::SaveFile`] or if any COM operation fails.
pub fn show_save_dialog(spec: &Win32FileDialogSpec) -> Result<Win32FileDialogResult> {
    ffi::show_save(spec)
}

/// Dispatches `spec` to [`show_save_dialog`] for [`Win32FileDialogKind::SaveFile`] or
/// [`show_open_dialog`] for all open/folder dialog kinds.
///
/// # Errors
///
/// Propagates any [`ForgeError`](forge_foundation::ForgeError) from the underlying COM dialog.
pub fn show_file_dialog(spec: &Win32FileDialogSpec) -> Result<Win32FileDialogResult> {
    match spec.kind {
        Win32FileDialogKind::SaveFile => show_save_dialog(spec),
        Win32FileDialogKind::OpenFile
        | Win32FileDialogKind::OpenMultipleFiles
        | Win32FileDialogKind::PickFolder => show_open_dialog(spec),
    }
}

#[allow(unsafe_code)]
mod ffi {
    use core::slice;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;

    use windows::Win32::Foundation::{ERROR_CANCELLED, RPC_E_CHANGED_MODE, S_FALSE, S_OK};
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance,
        CoInitializeEx, CoTaskMemFree, CoUninitialize,
    };
    use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
    use windows::Win32::UI::Shell::{
        FOS_ALLOWMULTISELECT, FOS_FORCEFILESYSTEM, FOS_OVERWRITEPROMPT, FOS_PICKFOLDERS,
        FileOpenDialog, FileSaveDialog, IFileDialog, IFileOpenDialog, IFileSaveDialog,
        IModalWindow, IShellItem, IShellItemArray, SHCreateItemFromParsingName, SIGDN_FILESYSPATH,
    };
    use windows_core::{HSTRING, Interface, PCWSTR, PWSTR};

    use super::{Win32FileDialogKind, Win32FileDialogResult, Win32FileDialogSpec, Win32FileFilter};
    use crate::clipboard::encode_utf16_nul;
    use crate::error::{
        PLATFORM_CODE_FILE_DIALOG, from_hresult, from_windows_error, platform_message,
    };

    /// RAII guard for a single-threaded COM apartment (`COINIT_APARTMENTTHREADED`).
    ///
    /// Handles `RPC_E_CHANGED_MODE` gracefully when the calling thread has already
    /// initialized COM with a different concurrency model, and calls `CoUninitialize` on
    /// drop **only** when this guard successfully initialized COM (`S_OK` or `S_FALSE`).
    struct ComApartmentGuard {
        should_uninitialize: bool,
    }

    impl ComApartmentGuard {
        fn enter() -> forge_foundation::Result<Self> {
            // SAFETY: `CoInitializeEx` with `None` reserved pointer and STA flags initializes
            // COM for the calling thread according to Win32 COM rules.
            let hr =
                unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
            if hr == S_OK || hr == S_FALSE {
                Ok(Self {
                    should_uninitialize: true,
                })
            } else if hr == RPC_E_CHANGED_MODE {
                Ok(Self {
                    should_uninitialize: false,
                })
            } else {
                Err(from_hresult(
                    PLATFORM_CODE_FILE_DIALOG,
                    "CoInitializeEx",
                    hr,
                ))
            }
        }
    }

    impl Drop for ComApartmentGuard {
        fn drop(&mut self) {
            if self.should_uninitialize {
                // SAFETY: `should_uninitialize` is `true` iff `CoInitializeEx` returned
                // `S_OK` or `S_FALSE` on this thread, balancing the initialization 1:1.
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    /// RAII guard around a COM-allocated UTF-16 `PWSTR` freed via `CoTaskMemFree`.
    struct CoTaskMemPwstr(PWSTR);

    impl CoTaskMemPwstr {
        fn to_path_buf(&self) -> forge_foundation::Result<PathBuf> {
            if self.0.is_null() {
                return Err(platform_message(
                    PLATFORM_CODE_FILE_DIALOG,
                    "IShellItem::GetDisplayName",
                    "Windows returned a null path pointer for selected shell item",
                ));
            }

            // SAFETY: `self.0` is a non-null, NUL-terminated UTF-16 string allocated by
            // `IShellItem::GetDisplayName(SIGDN_FILESYSPATH)` and valid until `Drop`.
            let len = unsafe {
                let mut count = 0_usize;
                while *self.0.0.add(count) != 0 {
                    count += 1;
                }
                count
            };
            // SAFETY: `self.0.0` is valid for `len` contiguous `u16` code units.
            let wide = unsafe { slice::from_raw_parts(self.0.0, len) };
            Ok(PathBuf::from(OsString::from_wide(wide)))
        }
    }

    impl Drop for CoTaskMemPwstr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by COM (`IShellItem::GetDisplayName`) and
                // must be released exactly once via `CoTaskMemFree`.
                unsafe {
                    CoTaskMemFree(Some(self.0.0.cast()));
                }
            }
        }
    }

    fn configure_dialog(
        dialog: &IFileDialog,
        spec: &Win32FileDialogSpec,
    ) -> forge_foundation::Result<()> {
        // SAFETY: `dialog` is a live COM `IFileDialog` interface pointer.
        let mut options = unsafe { dialog.GetOptions() }.map_err(|err| {
            from_windows_error(PLATFORM_CODE_FILE_DIALOG, "IFileDialog::GetOptions", err)
        })?;

        options |= FOS_FORCEFILESYSTEM;
        match spec.kind {
            Win32FileDialogKind::OpenFile => {}
            Win32FileDialogKind::OpenMultipleFiles => {
                options |= FOS_ALLOWMULTISELECT;
            }
            Win32FileDialogKind::SaveFile => {
                options |= FOS_OVERWRITEPROMPT;
            }
            Win32FileDialogKind::PickFolder => {
                options |= FOS_PICKFOLDERS;
            }
        }

        // SAFETY: `dialog` is a live COM `IFileDialog` and `options` combines valid `FOS_*` flags.
        unsafe { dialog.SetOptions(options) }.map_err(|err| {
            from_windows_error(PLATFORM_CODE_FILE_DIALOG, "IFileDialog::SetOptions", err)
        })?;

        if let Some(title) = &spec.title {
            let wide_title = HSTRING::from(title.as_str());
            // SAFETY: `wide_title` is a valid NUL-terminated UTF-16 `HSTRING` outliving the call.
            unsafe { dialog.SetTitle(&wide_title) }.map_err(|err| {
                from_windows_error(PLATFORM_CODE_FILE_DIALOG, "IFileDialog::SetTitle", err)
            })?;
        }

        if spec.kind != Win32FileDialogKind::PickFolder
            && let Some(file_name) = &spec.default_file_name
        {
            let wide_name = HSTRING::from(file_name.as_str());
            // SAFETY: `wide_name` is a valid NUL-terminated UTF-16 `HSTRING` outliving the call.
            unsafe { dialog.SetFileName(&wide_name) }.map_err(|err| {
                from_windows_error(PLATFORM_CODE_FILE_DIALOG, "IFileDialog::SetFileName", err)
            })?;
        }

        if let Some(dir) = &spec.default_directory
            && dir.exists()
        {
            let wide_dir = HSTRING::from(dir.as_os_str());
            // SAFETY: `wide_dir` is a valid NUL-terminated path and `None` bind context is valid.
            if let Ok(folder_item) =
                unsafe { SHCreateItemFromParsingName::<_, _, IShellItem>(&wide_dir, None) }
            {
                // SAFETY: `folder_item` is a live `IShellItem` referencing an existing directory.
                unsafe { dialog.SetFolder(&folder_item) }.map_err(|err| {
                    from_windows_error(PLATFORM_CODE_FILE_DIALOG, "IFileDialog::SetFolder", err)
                })?;
            }
        }

        if spec.kind != Win32FileDialogKind::PickFolder && !spec.filters.is_empty() {
            let owned_buffers: Vec<(Vec<u16>, Vec<u16>)> = spec
                .filters
                .iter()
                .map(|filter| {
                    (
                        encode_utf16_nul(&filter.name),
                        encode_utf16_nul(&filter.pattern),
                    )
                })
                .collect();

            let filter_specs: Vec<COMDLG_FILTERSPEC> = owned_buffers
                .iter()
                .map(|(name, pattern)| COMDLG_FILTERSPEC {
                    pszName: PCWSTR::from_raw(name.as_ptr()),
                    pszSpec: PCWSTR::from_raw(pattern.as_ptr()),
                })
                .collect();

            // SAFETY: Every `PCWSTR` inside `filter_specs` borrows NUL-terminated UTF-16
            // buffers in `owned_buffers`, which remain pinned in place for the duration of
            // `SetFileTypes`; COM copies the filter strings internally before returning.
            unsafe { dialog.SetFileTypes(&filter_specs) }.map_err(|err| {
                from_windows_error(PLATFORM_CODE_FILE_DIALOG, "IFileDialog::SetFileTypes", err)
            })?;
        }

        Ok(())
    }

    fn extract_shell_item_path(item: &IShellItem) -> forge_foundation::Result<PathBuf> {
        // SAFETY: `item` is a live COM `IShellItem`; `SIGDN_FILESYSPATH` allocates a
        // NUL-terminated UTF-16 filesystem path via COM task memory owned by `CoTaskMemPwstr`.
        let raw_pwstr = unsafe { item.GetDisplayName(SIGDN_FILESYSPATH) }.map_err(|err| {
            from_windows_error(PLATFORM_CODE_FILE_DIALOG, "IShellItem::GetDisplayName", err)
        })?;
        let guarded = CoTaskMemPwstr(raw_pwstr);
        guarded.to_path_buf()
    }

    pub(super) fn probe_available() -> forge_foundation::Result<bool> {
        let _com = ComApartmentGuard::enter()?;

        // 1. Instantiate and configure `CLSID_FileOpenDialog` for multi-select + filters (no `Show()`).
        // SAFETY: COM is initialized via `_com`; `FileOpenDialog` is the standard Windows CLSID
        // implementing `IFileOpenDialog`.
        let open_dialog: IFileOpenDialog =
            unsafe { CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER) }.map_err(
                |err| {
                    from_windows_error(
                        PLATFORM_CODE_FILE_DIALOG,
                        "CoCreateInstance(CLSID_FileOpenDialog)",
                        err,
                    )
                },
            )?;
        let open_base: IFileDialog = open_dialog.cast().map_err(|err| {
            from_windows_error(
                PLATFORM_CODE_FILE_DIALOG,
                "IFileOpenDialog::cast::<IFileDialog>",
                err,
            )
        })?;
        let open_probe_spec = Win32FileDialogSpec {
            kind: Win32FileDialogKind::OpenMultipleFiles,
            title: Some(String::from("FORGE COM Open Dialog Probe")),
            default_directory: None,
            default_file_name: None,
            filters: vec![
                Win32FileFilter::new("Rust & TOML", "*.rs;*.toml"),
                Win32FileFilter::new("All Files", "*.*"),
            ],
        };
        configure_dialog(&open_base, &open_probe_spec)?;

        // 2. Also verify `FOS_PICKFOLDERS` configuration on a fresh `CLSID_FileOpenDialog`.
        // SAFETY: COM is initialized via `_com`; instantiates a second dialog for folder mode.
        let folder_dialog: IFileOpenDialog =
            unsafe { CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER) }.map_err(
                |err| {
                    from_windows_error(
                        PLATFORM_CODE_FILE_DIALOG,
                        "CoCreateInstance(CLSID_FileOpenDialog/PickFolder)",
                        err,
                    )
                },
            )?;
        let folder_base: IFileDialog = folder_dialog.cast().map_err(|err| {
            from_windows_error(
                PLATFORM_CODE_FILE_DIALOG,
                "IFileOpenDialog::cast::<IFileDialog>",
                err,
            )
        })?;
        let folder_probe_spec = Win32FileDialogSpec {
            kind: Win32FileDialogKind::PickFolder,
            title: Some(String::from("FORGE COM Folder Probe")),
            default_directory: None,
            default_file_name: None,
            filters: Vec::new(),
        };
        configure_dialog(&folder_base, &folder_probe_spec)?;

        // 3. Instantiate and configure `CLSID_FileSaveDialog` (no `Show()`).
        // SAFETY: COM is initialized via `_com`; `FileSaveDialog` is the standard Windows CLSID
        // implementing `IFileSaveDialog`.
        let save_dialog: IFileSaveDialog =
            unsafe { CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER) }.map_err(
                |err| {
                    from_windows_error(
                        PLATFORM_CODE_FILE_DIALOG,
                        "CoCreateInstance(CLSID_FileSaveDialog)",
                        err,
                    )
                },
            )?;
        let save_base: IFileDialog = save_dialog.cast().map_err(|err| {
            from_windows_error(
                PLATFORM_CODE_FILE_DIALOG,
                "IFileSaveDialog::cast::<IFileDialog>",
                err,
            )
        })?;
        let save_probe_spec = Win32FileDialogSpec {
            kind: Win32FileDialogKind::SaveFile,
            title: Some(String::from("FORGE COM Save Dialog Probe")),
            default_directory: None,
            default_file_name: Some(String::from("forge_probe.json")),
            filters: vec![Win32FileFilter::new("JSON Files", "*.json")],
        };
        configure_dialog(&save_base, &save_probe_spec)?;

        Ok(true)
    }

    pub(super) fn show_open(
        spec: &Win32FileDialogSpec,
    ) -> forge_foundation::Result<Win32FileDialogResult> {
        if spec.kind == Win32FileDialogKind::SaveFile {
            return Err(platform_message(
                PLATFORM_CODE_FILE_DIALOG,
                "show_open_dialog",
                "show_open_dialog cannot handle Win32FileDialogKind::SaveFile (use show_save_dialog)",
            ));
        }

        let _com = ComApartmentGuard::enter()?;
        // SAFETY: COM is initialized via `_com`; instantiates `IFileOpenDialog`.
        let dialog: IFileOpenDialog =
            unsafe { CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER) }.map_err(
                |err| {
                    from_windows_error(
                        PLATFORM_CODE_FILE_DIALOG,
                        "CoCreateInstance(CLSID_FileOpenDialog)",
                        err,
                    )
                },
            )?;
        let base: IFileDialog = dialog.cast().map_err(|err| {
            from_windows_error(
                PLATFORM_CODE_FILE_DIALOG,
                "IFileOpenDialog::cast::<IFileDialog>",
                err,
            )
        })?;
        configure_dialog(&base, spec)?;

        let modal: IModalWindow = dialog.cast().map_err(|err| {
            from_windows_error(
                PLATFORM_CODE_FILE_DIALOG,
                "IFileOpenDialog::cast::<IModalWindow>",
                err,
            )
        })?;

        // SAFETY: `modal` is a configured `IFileOpenDialog`; `None` owner shows a top-level modal dialog.
        if let Err(err) = unsafe { modal.Show(None) } {
            if err.code() == ERROR_CANCELLED.to_hresult() {
                return Ok(Win32FileDialogResult::Cancelled);
            }
            return Err(from_windows_error(
                PLATFORM_CODE_FILE_DIALOG,
                "IFileOpenDialog::Show",
                err,
            ));
        }

        if spec.kind == Win32FileDialogKind::OpenMultipleFiles {
            // SAFETY: `Show` succeeded on a multi-select `IFileOpenDialog`, so `GetResults`
            // returns the selected `IShellItemArray`.
            let items: IShellItemArray = unsafe { dialog.GetResults() }.map_err(|err| {
                from_windows_error(
                    PLATFORM_CODE_FILE_DIALOG,
                    "IFileOpenDialog::GetResults",
                    err,
                )
            })?;
            // SAFETY: `items` is a valid COM `IShellItemArray`.
            let count = unsafe { items.GetCount() }.map_err(|err| {
                from_windows_error(PLATFORM_CODE_FILE_DIALOG, "IShellItemArray::GetCount", err)
            })?;
            let mut paths = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
            for index in 0..count {
                // SAFETY: `index < count` is within bounds of `items`.
                let item = unsafe { items.GetItemAt(index) }.map_err(|err| {
                    from_windows_error(PLATFORM_CODE_FILE_DIALOG, "IShellItemArray::GetItemAt", err)
                })?;
                paths.push(extract_shell_item_path(&item)?);
            }
            if paths.is_empty() {
                Ok(Win32FileDialogResult::Cancelled)
            } else {
                Ok(Win32FileDialogResult::SelectedMultiple(paths))
            }
        } else {
            // SAFETY: `Show` succeeded on a single-select `IFileOpenDialog`.
            let item = unsafe { base.GetResult() }.map_err(|err| {
                from_windows_error(PLATFORM_CODE_FILE_DIALOG, "IFileDialog::GetResult", err)
            })?;
            Ok(Win32FileDialogResult::Selected(extract_shell_item_path(
                &item,
            )?))
        }
    }

    pub(super) fn show_save(
        spec: &Win32FileDialogSpec,
    ) -> forge_foundation::Result<Win32FileDialogResult> {
        if spec.kind != Win32FileDialogKind::SaveFile {
            return Err(platform_message(
                PLATFORM_CODE_FILE_DIALOG,
                "show_save_dialog",
                "show_save_dialog only accepts Win32FileDialogKind::SaveFile",
            ));
        }

        let _com = ComApartmentGuard::enter()?;
        // SAFETY: COM is initialized via `_com`; instantiates `IFileSaveDialog`.
        let dialog: IFileSaveDialog =
            unsafe { CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER) }.map_err(
                |err| {
                    from_windows_error(
                        PLATFORM_CODE_FILE_DIALOG,
                        "CoCreateInstance(CLSID_FileSaveDialog)",
                        err,
                    )
                },
            )?;
        let base: IFileDialog = dialog.cast().map_err(|err| {
            from_windows_error(
                PLATFORM_CODE_FILE_DIALOG,
                "IFileSaveDialog::cast::<IFileDialog>",
                err,
            )
        })?;
        configure_dialog(&base, spec)?;

        let modal: IModalWindow = dialog.cast().map_err(|err| {
            from_windows_error(
                PLATFORM_CODE_FILE_DIALOG,
                "IFileSaveDialog::cast::<IModalWindow>",
                err,
            )
        })?;

        // SAFETY: `modal` is a configured `IFileSaveDialog`; `None` owner shows a top-level modal dialog.
        if let Err(err) = unsafe { modal.Show(None) } {
            if err.code() == ERROR_CANCELLED.to_hresult() {
                return Ok(Win32FileDialogResult::Cancelled);
            }
            return Err(from_windows_error(
                PLATFORM_CODE_FILE_DIALOG,
                "IFileSaveDialog::Show",
                err,
            ));
        }

        // SAFETY: `Show` succeeded on `IFileSaveDialog`.
        let item = unsafe { base.GetResult() }.map_err(|err| {
            from_windows_error(PLATFORM_CODE_FILE_DIALOG, "IFileDialog::GetResult", err)
        })?;
        Ok(Win32FileDialogResult::Selected(extract_shell_item_path(
            &item,
        )?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn com_file_dialog_probe_succeeds_without_showing_modal_ui() -> Result<()> {
        assert!(probe_com_file_dialog_available()?);
        Ok(())
    }

    #[test]
    fn show_open_and_save_reject_mismatched_dialog_kinds_before_com() {
        let save_spec = Win32FileDialogSpec {
            kind: Win32FileDialogKind::SaveFile,
            title: None,
            default_directory: None,
            default_file_name: None,
            filters: Vec::new(),
        };
        assert!(show_open_dialog(&save_spec).is_err());

        let open_spec = Win32FileDialogSpec {
            kind: Win32FileDialogKind::OpenFile,
            title: None,
            default_directory: None,
            default_file_name: None,
            filters: Vec::new(),
        };
        assert!(show_save_dialog(&open_spec).is_err());
    }
}
