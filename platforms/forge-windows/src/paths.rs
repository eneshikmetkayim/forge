//! Pure-safe Windows 11 Known Folders resolution and structured [`AppPaths`].

use core::fmt;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use forge_foundation::{ErrorCode, ErrorDomain, ForgeError, Result};
use serde::{Deserialize, Serialize};

/// Platform error code for known folder resolution and application path validation failures.
pub const PLATFORM_CODE_PATHS: u16 = 70;

/// Standard Windows 11 user and system directory locations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnownFolder {
    /// Local (non-roaming) per-user application data (`%LOCALAPPDATA%`).
    LocalAppData,
    /// Roaming per-user application data (`%APPDATA%`).
    RoamingAppData,
    /// Current user's profile directory (`%USERPROFILE%`).
    UserProfile,
    /// Current user's Documents folder (`%USERPROFILE%\Documents`).
    Documents,
    /// Current user's Downloads folder (`%USERPROFILE%\Downloads`).
    Downloads,
    /// OS temporary directory (`std::env::temp_dir()`).
    Temp,
}

impl KnownFolder {
    /// Returns all supported [`KnownFolder`] variants in canonical order.
    pub const fn all() -> [Self; 6] {
        [
            Self::LocalAppData,
            Self::RoamingAppData,
            Self::UserProfile,
            Self::Documents,
            Self::Downloads,
            Self::Temp,
        ]
    }

    /// Returns the canonical snake-case identifier for this folder.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalAppData => "local_app_data",
            Self::RoamingAppData => "roaming_app_data",
            Self::UserProfile => "user_profile",
            Self::Documents => "documents",
            Self::Downloads => "downloads",
            Self::Temp => "temp",
        }
    }

    /// Resolves this known folder against the live Windows 11 process environment.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if the required environment
    /// variables are unavailable or resolve to an empty path.
    pub fn resolve(self) -> Result<PathBuf> {
        self.resolve_with(|key| env::var_os(key), env::temp_dir)
    }

    /// Resolves this known folder using custom environment and temp-directory providers
    /// (ideal for deterministic headless tests).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if no valid root directory
    /// can be resolved.
    pub fn resolve_with<F, T>(self, mut env_lookup: F, temp_dir: T) -> Result<PathBuf>
    where
        F: FnMut(&str) -> Option<OsString>,
        T: FnOnce() -> PathBuf,
    {
        let non_empty_path = |raw: Option<OsString>| -> Option<PathBuf> {
            let value = raw?;
            if value.is_empty() {
                None
            } else {
                Some(PathBuf::from(value))
            }
        };

        let resolve_user_profile = |lookup: &mut F| -> Result<PathBuf> {
            if let Some(profile) = non_empty_path(lookup("USERPROFILE")) {
                return Ok(profile);
            }
            if let (Some(drive), Some(path)) = (
                non_empty_path(lookup("HOMEDRIVE")),
                non_empty_path(lookup("HOMEPATH")),
            ) {
                let mut combined = OsString::from(drive);
                combined.push(path);
                return Ok(PathBuf::from(combined));
            }
            Err(path_error(
                "KnownFolder::resolve",
                "unable to resolve Windows USERPROFILE directory from environment",
            ))
        };

        match self {
            Self::LocalAppData => {
                if let Some(dir) = non_empty_path(env_lookup("LOCALAPPDATA")) {
                    Ok(dir)
                } else {
                    let profile = resolve_user_profile(&mut env_lookup)?;
                    Ok(profile.join("AppData").join("Local"))
                }
            }
            Self::RoamingAppData => {
                if let Some(dir) = non_empty_path(env_lookup("APPDATA")) {
                    Ok(dir)
                } else {
                    let profile = resolve_user_profile(&mut env_lookup)?;
                    Ok(profile.join("AppData").join("Roaming"))
                }
            }
            Self::UserProfile => resolve_user_profile(&mut env_lookup),
            Self::Documents => Ok(resolve_user_profile(&mut env_lookup)?.join("Documents")),
            Self::Downloads => Ok(resolve_user_profile(&mut env_lookup)?.join("Downloads")),
            Self::Temp => {
                let dir = temp_dir();
                if dir.as_os_str().is_empty() {
                    Err(path_error(
                        "KnownFolder::resolve",
                        "OS temporary directory resolved to an empty path",
                    ))
                } else {
                    Ok(dir)
                }
            }
        }
    }
}

impl fmt::Display for KnownFolder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured, validated Windows 11 application storage paths (`Config`, `Data`, `Cache`,
/// and `Logs`) for a `(publisher, app_name)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AppPaths {
    publisher: String,
    app_name: String,
    roaming_root: PathBuf,
    local_root: PathBuf,
    config_dir: PathBuf,
    data_dir: PathBuf,
    cache_dir: PathBuf,
    logs_dir: PathBuf,
}

impl AppPaths {
    /// Computes standard Windows 11 application paths for `publisher` and `app_name` using
    /// live [`KnownFolder::RoamingAppData`] (for `config_dir`) and
    /// [`KnownFolder::LocalAppData`] (for `data_dir`, `cache_dir`, and `logs_dir`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if `publisher` or `app_name`
    /// fails Windows identifier/path safety validation or if known folders cannot be resolved.
    pub fn for_app(publisher: &str, app_name: &str) -> Result<Self> {
        validate_windows_segment("publisher", publisher)?;
        validate_windows_segment("app_name", app_name)?;

        let local_app_data = KnownFolder::LocalAppData.resolve()?;
        let roaming_app_data = KnownFolder::RoamingAppData.resolve()?;
        Self::with_roots(&local_app_data, &roaming_app_data, publisher, app_name)
    }

    /// Computes structured Windows 11 application paths beneath explicit `local_app_data`
    /// and `roaming_app_data` roots after validating `publisher` and `app_name`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if either root is empty or
    /// either identifier is unsafe.
    pub fn with_roots(
        local_app_data: &Path,
        roaming_app_data: &Path,
        publisher: &str,
        app_name: &str,
    ) -> Result<Self> {
        validate_windows_segment("publisher", publisher)?;
        validate_windows_segment("app_name", app_name)?;

        if local_app_data.as_os_str().is_empty() || roaming_app_data.as_os_str().is_empty() {
            return Err(path_error(
                "AppPaths::with_roots",
                "LocalAppData and RoamingAppData roots must be non-empty paths",
            ));
        }

        let roaming_root = roaming_app_data.join(publisher).join(app_name);
        let local_root = local_app_data.join(publisher).join(app_name);

        let config_dir = roaming_root.join("Config");
        let data_dir = local_root.join("Data");
        let cache_dir = local_root.join("Cache");
        let logs_dir = local_root.join("Logs");

        Ok(Self {
            publisher: publisher.to_owned(),
            app_name: app_name.to_owned(),
            roaming_root,
            local_root,
            config_dir,
            data_dir,
            cache_dir,
            logs_dir,
        })
    }

    /// Returns the validated publisher identifier.
    pub fn publisher(&self) -> &str {
        &self.publisher
    }

    /// Returns the validated application name identifier.
    pub fn app_name(&self) -> &str {
        &self.app_name
    }

    /// Returns the roaming application root (`%APPDATA%\<publisher>\<app_name>`).
    pub fn roaming_root(&self) -> &Path {
        &self.roaming_root
    }

    /// Returns the local application root (`%LOCALAPPDATA%\<publisher>\<app_name>`).
    pub fn local_root(&self) -> &Path {
        &self.local_root
    }

    /// Returns the user configuration directory (`%APPDATA%\<publisher>\<app_name>\Config`).
    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    /// Returns the persistent application data directory (`%LOCALAPPDATA%\<publisher>\<app_name>\Data`).
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Returns the disposable cache directory (`%LOCALAPPDATA%\<publisher>\<app_name>\Cache`).
    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    /// Returns the structured diagnostics/logs directory (`%LOCALAPPDATA%\<publisher>\<app_name>\Logs`).
    pub fn logs_dir(&self) -> &Path {
        &self.logs_dir
    }

    /// Ensures `config_dir`, `data_dir`, `cache_dir`, and `logs_dir` all exist on disk.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`ErrorDomain::Platform`] if any directory cannot be
    /// created.
    pub fn ensure_dirs(&self) -> Result<()> {
        for dir in [
            &self.config_dir,
            &self.data_dir,
            &self.cache_dir,
            &self.logs_dir,
        ] {
            fs::create_dir_all(dir).map_err(|err| {
                ForgeError::new(
                    ErrorCode::new(ErrorDomain::Platform, PLATFORM_CODE_PATHS),
                    format!("failed to create application directory `{}`", dir.display()),
                )
                .with_context("AppPaths::ensure_dirs")
                .with_source(err)
            })?;
        }
        Ok(())
    }
}

/// Validates a single Windows path segment (directory or filename), rejecting path
/// traversal (`..`), path separators (`/` and `\`), NUL/control bytes, illegal Windows
/// characters (`< > : " | ? *`), leading/trailing whitespace, trailing dots, and reserved
/// Windows DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`).
pub(crate) fn validate_windows_segment(field: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.trim().is_empty() {
        return Err(path_error(
            field,
            format!("{field} must be a non-empty Windows path segment"),
        ));
    }

    if value != value.trim() {
        return Err(path_error(
            field,
            format!("{field} must not have leading or trailing whitespace"),
        ));
    }

    if value == "." || value == ".." || value.contains("..") {
        return Err(path_error(
            field,
            format!("{field} must not contain path traversal (`..` or `.`)"),
        ));
    }

    if value.ends_with('.') {
        return Err(path_error(
            field,
            format!("{field} must not end with a trailing dot (`.`)"),
        ));
    }

    for ch in value.chars() {
        if ch == '\0' || ch.is_control() {
            return Err(path_error(
                field,
                format!("{field} must not contain NUL or control characters"),
            ));
        }
        if matches!(ch, '/' | '\\' | '<' | '>' | ':' | '"' | '|' | '?' | '*') {
            return Err(path_error(
                field,
                format!("{field} contains disallowed Windows path character `{ch}`"),
            ));
        }
    }

    let stem = value.split('.').next().unwrap_or(value);
    if is_reserved_windows_device_name(stem) {
        return Err(path_error(
            field,
            format!("{field} uses reserved Windows device name `{value}`"),
        ));
    }

    Ok(())
}

fn is_reserved_windows_device_name(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn path_error(context: &str, message: impl Into<String>) -> ForgeError {
    ForgeError::new(
        ErrorCode::new(ErrorDomain::Platform, PLATFORM_CODE_PATHS),
        message,
    )
    .with_context(context)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_known_folders_resolve_on_windows_11() -> Result<()> {
        for folder in KnownFolder::all() {
            let resolved = folder.resolve()?;
            assert!(
                !resolved.as_os_str().is_empty(),
                "folder {folder} resolved to empty path"
            );
            assert!(
                resolved.is_absolute(),
                "folder {folder} expected absolute path, got {}",
                resolved.display()
            );
        }

        let profile = KnownFolder::UserProfile.resolve()?;
        assert!(profile.is_dir());
        let temp = KnownFolder::Temp.resolve()?;
        assert!(temp.is_dir());
        Ok(())
    }

    #[test]
    fn app_paths_computes_standard_windows_11_layout() -> Result<()> {
        let paths = AppPaths::for_app("ForgeProject", "Studio")?;
        assert_eq!(paths.publisher(), "ForgeProject");
        assert_eq!(paths.app_name(), "Studio");
        assert!(
            paths
                .config_dir()
                .ends_with(Path::new("ForgeProject/Studio/Config"))
        );
        assert!(
            paths
                .data_dir()
                .ends_with(Path::new("ForgeProject/Studio/Data"))
        );
        assert!(
            paths
                .cache_dir()
                .ends_with(Path::new("ForgeProject/Studio/Cache"))
        );
        assert!(
            paths
                .logs_dir()
                .ends_with(Path::new("ForgeProject/Studio/Logs"))
        );
        assert!(
            paths
                .config_dir()
                .starts_with(KnownFolder::RoamingAppData.resolve()?)
        );
        assert!(
            paths
                .data_dir()
                .starts_with(KnownFolder::LocalAppData.resolve()?)
        );
        assert!(
            paths
                .cache_dir()
                .starts_with(KnownFolder::LocalAppData.resolve()?)
        );
        assert!(
            paths
                .logs_dir()
                .starts_with(KnownFolder::LocalAppData.resolve()?)
        );
        Ok(())
    }

    #[test]
    fn app_paths_rejects_traversal_separators_nul_and_reserved_windows_names() {
        let invalid_names = [
            "",
            "   ",
            " Leading",
            "Trailing ",
            "TrailingDot.",
            ".",
            "..",
            "../escape",
            "foo..bar",
            "a/b",
            "a\\b",
            "bad\0name",
            "bad:name",
            "bad*name",
            "bad?name",
            "bad<name>",
            "bad|name",
            "CON",
            "con",
            "Con.txt",
            "PRN",
            "AUX",
            "NUL",
            "nul.log",
            "COM1",
            "com9",
            "COM4.cfg",
            "LPT1",
            "lpt9",
            "LPT3.dat",
        ];

        for bad in invalid_names {
            assert!(
                AppPaths::for_app(bad, "ValidApp").is_err(),
                "expected publisher `{bad:?}` to be rejected"
            );
            assert!(
                AppPaths::for_app("ValidPublisher", bad).is_err(),
                "expected app_name `{bad:?}` to be rejected"
            );
        }

        // Non-reserved names that merely start with reserved prefixes must be allowed.
        assert!(AppPaths::for_app("ConsoleTools", "Com10App").is_ok());
        assert!(AppPaths::for_app("Forge.Dev", "NullSafe-2").is_ok());
    }

    #[test]
    fn known_folder_fallback_uses_userprofile_when_appdata_vars_missing() -> Result<()> {
        let resolved = KnownFolder::LocalAppData.resolve_with(
            |key| match key {
                "USERPROFILE" => Some(OsString::from(r"C:\Users\ForgeTest")),
                _ => None,
            },
            || PathBuf::from(r"C:\Temp"),
        )?;
        assert_eq!(resolved, PathBuf::from(r"C:\Users\ForgeTest\AppData\Local"));
        Ok(())
    }
}
