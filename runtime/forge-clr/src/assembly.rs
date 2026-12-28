//! Managed `.NET` assembly loader and metadata lookup facade.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use forge_foundation::{ForgeError, Result};
use forge_metadata::{DEFAULT_TARGET_RID, DepsManifest, Metadata, MetadataToken};
use forge_pe::PeImage;

/// Validated in-memory managed `.NET` (`ECMA-335`) assembly image.
///
/// Loading validates the `PE32`/`PE32+` headers, `IMAGE_COR20_HEADER` (`CLI` header),
/// `BSJB` metadata root, and `#~`/`#-` metadata tables eagerly without invoking
/// Microsoft's `CoreCLR`.
#[derive(Debug, Clone)]
pub struct ManagedAssembly {
    bytes: Vec<u8>,
    assembly_name: Option<String>,
    entry_point_token: MetadataToken,
    referenced_assemblies: Vec<Self>,
}

impl ManagedAssembly {
    /// Parses and validates a managed assembly from raw `PE` bytes.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `bytes` is not a valid managed `PE32`/`PE32+` assembly
    /// with a parseable `CLI` header and `ECMA-335` metadata tables.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_with_references(bytes, Vec::new())
    }

    /// Parses and validates a managed assembly from raw `PE` bytes together with an explicit
    /// list of referenced sibling user assemblies.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `bytes` is not a valid managed `PE32`/`PE32+` assembly
    /// with a parseable `CLI` header and `ECMA-335` metadata tables.
    pub fn from_bytes_with_references(
        bytes: &[u8],
        referenced_assemblies: Vec<Self>,
    ) -> Result<Self> {
        let pe = PeImage::parse(bytes)?;
        let cli = pe.cli_header()?;
        let metadata = Metadata::from_pe(&pe)?;
        let assembly_name = metadata.assembly()?.map(|row| row.name.to_owned());
        let entry_point_token = MetadataToken::from_raw(cli.entry_point_token);

        Ok(Self {
            bytes: bytes.to_vec(),
            assembly_name,
            entry_point_token,
            referenced_assemblies,
        })
    }

    /// Reads and validates a managed `.dll` or `.exe` assembly from `path`, automatically
    /// probing the entry assembly's directory for referenced sibling user `.dll` assemblies
    /// (recursively, with cycle detection, while skipping built-in `System.*`/`Microsoft.*`/
    /// `mscorlib`/`netstandard` BCL references).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if reading the entry file or any discovered sibling assembly
    /// fails, or if the bytes are not a valid managed assembly.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path_ref = path.as_ref();
        let bytes = fs::read(path_ref).map_err(|err| {
            ForgeError::runtime(550, "failed to read managed assembly file")
                .with_context(path_ref.display().to_string())
                .with_source(err)
        })?;
        let mut entry = Self::from_bytes(&bytes)?;

        if let Some(parent_dir) = path_ref.parent() {
            let deps_manifest = DepsManifest::probe_for_assembly(path_ref)?;

            let mut seen = HashSet::new();
            if let Some(name) = entry.assembly_name() {
                seen.insert(name.to_ascii_lowercase());
            }
            if let Some(stem) = path_ref.file_stem().and_then(|s| s.to_str()) {
                seen.insert(stem.to_ascii_lowercase());
            }

            let mut discovered: Vec<Self> = Vec::new();
            let mut scan_idx: usize = 0;

            loop {
                let current_bytes: &[u8] = if scan_idx == 0 {
                    entry.bytes()
                } else if let Some(dep) = discovered.get(scan_idx - 1) {
                    dep.bytes()
                } else {
                    break;
                };

                let pe = PeImage::parse(current_bytes)?;
                let metadata = Metadata::from_pe(&pe)?;
                let mut ref_names = Vec::new();
                for aref in metadata.assembly_refs()? {
                    if is_bcl_or_system_assembly_name(aref.name) {
                        continue;
                    }
                    let key = aref.name.to_ascii_lowercase();
                    if seen.insert(key) {
                        ref_names.push(aref.name.to_owned());
                    }
                }

                for ref_name in ref_names {
                    let deps_candidate = match deps_manifest.as_ref() {
                        Some(manifest) => manifest.resolve_assembly_path(
                            parent_dir,
                            &ref_name,
                            DEFAULT_TARGET_RID,
                        )?,
                        None => None,
                    };
                    let candidate = if let Some(path) = deps_candidate {
                        path
                    } else {
                        let fallback = parent_dir.join(format!("{ref_name}.dll"));
                        if !fallback.is_file() {
                            continue;
                        }
                        fallback
                    };
                    let dep_bytes = fs::read(&candidate).map_err(|err| {
                        ForgeError::runtime(550, "failed to read referenced sibling assembly")
                            .with_context(candidate.display().to_string())
                            .with_source(err)
                    })?;
                    let dep = Self::from_bytes(&dep_bytes)?;
                    if let Some(actual_name) = dep.assembly_name() {
                        seen.insert(actual_name.to_ascii_lowercase());
                    }
                    discovered.push(dep);
                }

                scan_idx += 1;
            }

            entry.referenced_assemblies = discovered;
        }

        Ok(entry)
    }

    /// Returns any referenced sibling user assemblies discovered alongside this assembly.
    pub fn referenced_assemblies(&self) -> &[Self] {
        &self.referenced_assemblies
    }

    /// Returns the raw `PE` bytes of this assembly.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the simple assembly name from the `Assembly` (`0x20`) metadata table, if present.
    pub fn assembly_name(&self) -> Option<&str> {
        self.assembly_name.as_deref()
    }

    /// Returns the `entry_point_token` from the assembly's `IMAGE_COR20_HEADER`.
    pub const fn entry_point_token(&self) -> MetadataToken {
        self.entry_point_token
    }

    /// Resolves a method name within this assembly to its `MethodDef` [`MetadataToken`].
    ///
    /// Accepts either a bare method name (for example `"Add"`) or a type-qualified name
    /// (`"Program::Add"` or `"MyNamespace.Program::Add"`).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if no matching
    /// `MethodDef` exists or if a bare method name matches multiple methods ambiguously.
    pub fn find_method_token(&self, method_name: &str) -> Result<MetadataToken> {
        let pe = PeImage::parse(&self.bytes)?;
        let metadata = Metadata::from_pe(&pe)?;

        if let Some((type_query, member_name)) = method_name.split_once("::") {
            let mut matches = Vec::new();
            for td in metadata.type_defs()? {
                let full_name = if td.type_namespace.is_empty() {
                    td.type_name.to_owned()
                } else {
                    format!("{}.{}", td.type_namespace, td.type_name)
                };
                if full_name == type_query || td.type_name == type_query {
                    for method_row_idx in td.methods {
                        let md = metadata.method_def(method_row_idx)?;
                        if md.name == member_name {
                            matches.push(md.token()?);
                        }
                    }
                }
            }
            return select_unique_method(method_name, &matches);
        }

        let mut matches = Vec::new();
        for md in metadata.method_defs()? {
            if md.name == method_name {
                matches.push(md.token()?);
            }
        }
        select_unique_method(method_name, &matches)
    }
}

fn is_bcl_or_system_assembly_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "mscorlib"
            | "netstandard"
            | "system"
            | "windowsbase"
            | "presentationcore"
            | "presentationframework"
    ) || lower.starts_with("system.")
        || lower.starts_with("microsoft.")
}

fn select_unique_method(query: &str, matches: &[MetadataToken]) -> Result<MetadataToken> {
    match matches {
        [] => Err(ForgeError::runtime(
            551,
            format!("managed method `{query}` not found in assembly"),
        )),
        [only] => Ok(*only),
        many => Err(ForgeError::runtime(
            552,
            format!(
                "managed method `{query}` is ambiguous ({} matching MethodDef rows); qualify as `Namespace.Type::Method`",
                many.len()
            ),
        )),
    }
}
