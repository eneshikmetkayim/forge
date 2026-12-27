//! High-level `ForgeCLR` runtime facade (`VS-004` direct method invocation, `VS-005`
//! managed console entry-point execution, `Phase 5A` objects/GC observation, and
//! `Phase 7A/7B` tiered Windows x64 JIT compilation).

use forge_cts::{StaticStorage, TypeTable};
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, GcCycleReport, GcHeap, GcRef, GcStats};
use forge_interpreter::{
    BufferedHostIo, ExecutionConfig, HostIo, Interpreter, PLATFORM_NEWLINE, StandardHostIo, Value,
};
use forge_jit::{
    CompiledModule, JitCodeCache, JitCompileOutcome, JitExecutionEngine, JitRuntimeContext,
    JitStats, JitValue, TieredConfig, TieredStats, assembly_fingerprint,
};
use forge_metadata::{ElementType, Metadata, MetadataToken, MethodSig, TableId};
use forge_pe::PeImage;

use crate::assembly::ManagedAssembly;

/// Execution backend selection for [`ForgeClrRuntime`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ExecutionMode {
    /// Always execute managed methods on the reference `forge-interpreter` (default).
    #[default]
    InterpreterOnly,
    /// Attempt eager custom Windows x64 JIT compilation (`forge-jit`) on entry and seamlessly
    /// fall back to `forge-interpreter` whenever a method uses constructs outside the JIT
    /// subset.
    JitWithInterpreterFallback,
    /// Tiered Tier 0 (`forge-interpreter`) -> Tier 1 (custom Windows x64 JIT) execution with
    /// hot-method promotion, per-runtime [`JitCodeCache`], and Win64 runtime helper bridge.
    TieredJit(TieredConfig),
}

/// Outcome of executing a managed assembly's entry point via
/// [`ForgeClrRuntime::execute_entry_point`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionResult {
    /// Managed process exit code (`0` for `void Main`, or the returned `int32`).
    pub exit_code: i32,
    /// Complete standard output produced during entry-point execution.
    pub stdout: String,
    /// Total number of `CIL` instructions executed across all call frames.
    pub instructions_executed: u64,
}

/// Internal tee sink that forwards writes to the configured [`HostIo`] while capturing
/// an exact copy of stdout for [`ExecutionResult::stdout`].
struct TeeHostIo<'a> {
    inner: &'a mut dyn HostIo,
    captured: String,
}

impl<'a> TeeHostIo<'a> {
    const fn new(inner: &'a mut dyn HostIo) -> Self {
        Self {
            inner,
            captured: String::new(),
        }
    }
}

impl HostIo for TeeHostIo<'_> {
    fn write_stdout(&mut self, text: &str) -> Result<()> {
        self.captured.push_str(text);
        self.inner.write_stdout(text)
    }

    fn write_stdout_line(&mut self, text: &str) -> Result<()> {
        self.captured.push_str(text);
        self.captured.push_str(PLATFORM_NEWLINE);
        self.inner.write_stdout_line(text)
    }
}

/// Independent pure-Rust `ForgeCLR` execution runtime.
///
/// Combines [`forge_pe`], [`forge_metadata`], [`forge_cil`], [`forge_gc`], [`forge_cts`],
/// [`forge_interpreter`], and [`forge_jit`] to execute managed `.NET 10` assemblies without
/// hosting Microsoft's `CoreCLR`.
pub struct ForgeClrRuntime {
    config: ExecutionConfig,
    execution_mode: ExecutionMode,
    host_io: Box<dyn HostIo>,
    heap: GcHeap,
    statics: StaticStorage,
    statics_assembly_fp: Option<(u64, usize)>,
    jit: JitExecutionEngine,
    jit_cache: JitCodeCache,
    last_instructions_executed: u64,
    last_execution_used_jit: bool,
    last_unwind_entry_verified: bool,
    last_jit_fallback_reason: Option<String>,
}

impl Default for ForgeClrRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl ForgeClrRuntime {
    /// Creates a new [`ForgeClrRuntime`] with default [`ExecutionConfig`] guardrails and
    /// an in-memory [`BufferedHostIo`] sink.
    pub fn new() -> Self {
        Self::with_host_io(ExecutionConfig::default(), BufferedHostIo::new())
    }

    /// Creates a new [`ForgeClrRuntime`] with default [`ExecutionConfig`] guardrails that
    /// streams managed `System.Console` output directly to the process's real `stdout`.
    pub fn with_stdout() -> Self {
        Self::with_host_io(ExecutionConfig::default(), StandardHostIo::new())
    }

    /// Creates a new [`ForgeClrRuntime`] with custom [`ExecutionConfig`] guardrails and
    /// an in-memory [`BufferedHostIo`] sink.
    pub fn with_config(config: ExecutionConfig) -> Self {
        Self::with_host_io(config, BufferedHostIo::new())
    }

    /// Creates a new [`ForgeClrRuntime`] with custom [`ExecutionConfig`] guardrails and
    /// a caller-supplied [`HostIo`] sink.
    pub fn with_host_io(config: ExecutionConfig, host_io: impl HostIo + 'static) -> Self {
        let gc_policy = config.gc_policy();
        Self {
            config,
            execution_mode: ExecutionMode::InterpreterOnly,
            host_io: Box::new(host_io),
            heap: GcHeap::new(gc_policy),
            statics: StaticStorage::default(),
            statics_assembly_fp: None,
            jit: JitExecutionEngine::new(),
            jit_cache: JitCodeCache::new(),
            last_instructions_executed: 0,
            last_execution_used_jit: false,
            last_unwind_entry_verified: false,
            last_jit_fallback_reason: None,
        }
    }

    /// Configures the [`ExecutionMode`] (builder style).
    #[must_use]
    pub const fn with_execution_mode(mut self, mode: ExecutionMode) -> Self {
        self.execution_mode = mode;
        self
    }

    /// Returns the active [`ExecutionMode`].
    pub const fn execution_mode(&self) -> ExecutionMode {
        self.execution_mode
    }

    /// Updates the active [`ExecutionMode`].
    pub const fn set_execution_mode(&mut self, mode: ExecutionMode) {
        self.execution_mode = mode;
    }

    /// Returns cumulative native x64 JIT compilation and execution statistics across both
    /// eager JIT and tiered JIT modes.
    pub const fn jit_stats(&self) -> JitStats {
        let a = self.jit.stats();
        let b = self.jit_cache.engine_stats();
        JitStats {
            jit_compiled_methods: a.jit_compiled_methods + b.jit_compiled_methods,
            compiled_modules: a.compiled_modules + b.compiled_modules,
            jit_invocations: a.jit_invocations + b.jit_invocations,
            interpreter_fallbacks: a.interpreter_fallbacks + b.interpreter_fallbacks,
            unwind_entries_verified: a.unwind_entries_verified + b.unwind_entries_verified,
            safepoints_recorded: a.safepoints_recorded + b.safepoints_recorded,
        }
    }

    /// Returns deterministic tiered compilation and safepoint GC metrics.
    pub const fn tiered_stats(&self) -> TieredStats {
        self.jit_cache.stats()
    }

    /// Returns a shared reference to the runtime's per-runtime [`JitCodeCache`].
    pub const fn jit_cache(&self) -> &JitCodeCache {
        &self.jit_cache
    }

    /// Returns a mutable reference to the runtime's per-runtime [`JitCodeCache`].
    pub const fn jit_cache_mut(&mut self) -> &mut JitCodeCache {
        &mut self.jit_cache
    }

    /// Returns `true` if the most recent invocation executed via native x64 JIT code.
    pub const fn last_execution_used_jit(&self) -> bool {
        self.last_execution_used_jit
    }

    /// Returns `true` if the most recent JIT-compiled execution had its Windows x64 SEH
    /// unwind entry verified via `RtlLookupFunctionEntry`.
    pub const fn last_unwind_entry_verified(&self) -> bool {
        self.last_unwind_entry_verified
    }

    /// Returns the diagnostic fallback reason if the most recent JIT invocation fell back to
    /// `forge-interpreter`.
    pub fn last_jit_fallback_reason(&self) -> Option<&str> {
        self.last_jit_fallback_reason.as_deref()
    }

    /// Returns the active [`ExecutionConfig`].
    pub const fn config(&self) -> ExecutionConfig {
        self.config
    }

    /// Replaces the active [`ExecutionConfig`].
    pub const fn set_config(&mut self, config: ExecutionConfig) {
        self.config = config;
        self.heap.set_policy(config.gc_policy());
    }

    /// Returns a shared reference to the runtime's [`GcHeap`] from the most recent
    /// invocation, allowing callers to inspect returned managed objects and strings.
    pub const fn heap(&self) -> &GcHeap {
        &self.heap
    }

    /// Returns cumulative garbage collector statistics ([`GcStats`]) for the runtime's
    /// managed heap.
    pub const fn gc_stats(&self) -> GcStats {
        self.heap.stats()
    }

    /// Triggers a deterministic non-moving mark-sweep collection cycle over the runtime's
    /// managed heap using active static fields as the root set.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any rooted reference is stale or invalid.
    pub fn collect_garbage(&mut self) -> Result<GcCycleReport> {
        self.collect_garbage_with_roots(&[])
    }

    /// Triggers a deterministic non-moving mark-sweep collection cycle using active static
    /// fields plus `extra_roots` as the precise root set.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if any rooted reference is stale or invalid.
    pub fn collect_garbage_with_roots(&mut self, extra_roots: &[GcRef]) -> Result<GcCycleReport> {
        let mut roots = Vec::new();
        self.statics.collect_roots(&mut roots);
        roots.extend_from_slice(extra_roots);
        self.heap.collect(&roots)
    }

    /// Returns the number of `CIL` instructions executed during the most recent call.
    pub const fn last_instructions_executed(&self) -> u64 {
        self.last_instructions_executed
    }

    /// Directly invokes a static managed method by name (`"Add"` or
    /// `"Namespace.Type::Add"`) with `args` (`VS-004`).
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] if the method cannot be uniquely resolved or if
    /// interpretation fails.
    pub fn invoke_method(
        &mut self,
        assembly: &ManagedAssembly,
        method_name: &str,
        args: &[Value],
    ) -> Result<Option<Value>> {
        let token = assembly.find_method_token(method_name)?;
        self.invoke_method_token(assembly, token, args)
    }

    /// Directly invokes a static managed `MethodDef` by [`MetadataToken`] with `args`.
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] if the token is invalid or interpretation fails.
    #[allow(clippy::too_many_lines)]
    pub fn invoke_method_token(
        &mut self,
        assembly: &ManagedAssembly,
        token: MetadataToken,
        args: &[Value],
    ) -> Result<Option<Value>> {
        let (pes, metadatas) = parse_assembly_images(assembly)?;
        let is_single_assembly = pes.len() == 1;

        self.last_execution_used_jit = false;
        self.last_unwind_entry_verified = false;
        self.last_jit_fallback_reason = None;

        match self.execution_mode {
            ExecutionMode::JitWithInterpreterFallback if is_single_assembly => {
                let pe = &pes[0];
                let metadata = &metadatas[0];
                if let Some(jit_args) = convert_to_jit_args(args) {
                    match self.jit.try_compile_method(pe, metadata, token)? {
                        JitCompileOutcome::Compiled(compiled) => {
                            let unwind_ok = compiled.unwind_entry_verified();
                            let result = self.invoke_eager_compiled_with_context(
                                pe, metadata, &compiled, &jit_args,
                            )?;
                            self.jit.record_invocation();
                            self.last_execution_used_jit = true;
                            self.last_unwind_entry_verified = unwind_ok;
                            self.last_instructions_executed = 0;
                            return Ok(result.map(value_from_jit));
                        }
                        JitCompileOutcome::Fallback(elig) => {
                            self.last_jit_fallback_reason =
                                elig.unsupported_reason().map(ToOwned::to_owned);
                        }
                    }
                } else {
                    self.jit.record_fallback();
                    self.last_jit_fallback_reason = Some(String::from(
                        "arguments contain non-primitive or >6 values outside JIT ABI subset",
                    ));
                }
            }
            ExecutionMode::JitWithInterpreterFallback => {
                self.jit.record_fallback();
                self.last_jit_fallback_reason = Some(String::from(
                    "multi-assembly execution falls back to forge-interpreter",
                ));
            }
            ExecutionMode::TieredJit(tiered_cfg) if is_single_assembly => {
                let fp = assembly_fingerprint(assembly.bytes());
                let fresh_heap = GcHeap::new(self.config.gc_policy());
                let mut interp = if self.statics_assembly_fp == Some(fp) {
                    let prev_statics = core::mem::take(&mut self.statics);
                    Interpreter::with_assemblies_and_state(
                        pes,
                        metadatas,
                        self.config,
                        fresh_heap,
                        prev_statics,
                        &mut *self.host_io,
                    )?
                } else {
                    Interpreter::with_assemblies(
                        pes,
                        metadatas,
                        self.config,
                        fresh_heap,
                        &mut *self.host_io,
                    )?
                }
                .with_tiered_jit(&mut self.jit_cache, tiered_cfg, assembly.bytes());

                let outcome = interp.execute_method(token, args.to_vec())?;
                let used_jit = interp.last_run_used_tier1_jit();
                let unwind_ok = interp.last_run_unwind_verified();
                let (heap, statics, _) = interp.into_parts();
                self.heap = heap;
                self.statics = statics;
                self.statics_assembly_fp = Some(fp);
                self.last_instructions_executed = outcome.instructions_executed;
                self.last_execution_used_jit = used_jit;
                self.last_unwind_entry_verified = unwind_ok;
                self.last_jit_fallback_reason =
                    self.jit_cache.last_fallback_reason().map(ToOwned::to_owned);
                return Ok(outcome.return_value);
            }
            ExecutionMode::InterpreterOnly | ExecutionMode::TieredJit(_) => {}
        }

        let fresh_heap = GcHeap::new(self.config.gc_policy());
        let mut interp = Interpreter::with_assemblies(
            pes,
            metadatas,
            self.config,
            fresh_heap,
            &mut *self.host_io,
        )?;
        let outcome = interp.execute_method(token, args.to_vec())?;
        let (heap, statics, _) = interp.into_parts();
        self.heap = heap;
        self.statics = statics;
        self.statics_assembly_fp = None;
        self.last_instructions_executed = outcome.instructions_executed;
        Ok(outcome.return_value)
    }

    /// Resolves and executes the assembly's managed entry point (`CLI header ->
    /// entry_point_token`, `VS-005`).
    ///
    /// Supports standard C# entry-point signatures:
    /// - `static void Main()` (returns exit code `0`)
    /// - `static int Main()` (returns the managed `int32` exit code)
    /// - `static void Main(string[] args)` (passes an empty managed `string[]` array)
    /// - `static int Main(string[] args)` (passes an empty managed `string[]` array)
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if
    /// the assembly has no managed entry point, the entry point has an unsupported
    /// signature, or managed execution encounters a runtime fault.
    #[allow(clippy::too_many_lines)]
    pub fn execute_entry_point(&mut self, assembly: &ManagedAssembly) -> Result<ExecutionResult> {
        let entry_token = assembly.entry_point_token();
        if entry_token.is_null() {
            return Err(ForgeError::runtime(
                553,
                "assembly CLI header does not declare an entry point token",
            ));
        }
        if entry_token.table() != Some(TableId::MethodDef) {
            return Err(ForgeError::runtime(
                554,
                format!(
                    "unsupported entry point token {entry_token} (expected MethodDef 0x06xxxxxx)"
                ),
            ));
        }

        let (pes, metadatas) = parse_assembly_images(assembly)?;
        let is_single_assembly = pes.len() == 1;
        let entry_row = metadatas[0].method_def(entry_token.row_index())?;
        let sig = MethodSig::parse(entry_row.signature)?;

        if sig.has_this || sig.generic_param_count > 0 {
            return Err(ForgeError::runtime(
                555,
                format!(
                    "managed entry point `{}` must be a non-generic static method",
                    entry_row.name
                ),
            )
            .with_context(format!("token={entry_token}")));
        }

        let mut heap = GcHeap::new(self.config.gc_policy());
        let args = match sig.params.as_slice() {
            [] => Vec::new(),
            [ElementType::SzArray(inner)] if **inner == ElementType::String => {
                let args_array_id = heap.alloc_array(ArrayElementKind::String, 0)?;
                vec![Value::ObjectRef(args_array_id)]
            }
            other => {
                return Err(ForgeError::runtime(
                    556,
                    format!(
                        "unsupported entry point parameter signature for `{}`: {other:?}",
                        entry_row.name
                    ),
                )
                .with_context(format!("token={entry_token}")));
            }
        };

        let expects_i32_exit = match sig.return_type {
            ElementType::Void => false,
            ElementType::I4 => true,
            ref other => {
                return Err(ForgeError::runtime(
                    557,
                    format!(
                        "unsupported entry point return type for `{}`: {other:?} (expected void or int32)",
                        entry_row.name
                    ),
                )
                .with_context(format!("token={entry_token}")));
            }
        };

        self.last_execution_used_jit = false;
        self.last_unwind_entry_verified = false;
        self.last_jit_fallback_reason = None;

        if self.execution_mode == ExecutionMode::JitWithInterpreterFallback {
            if is_single_assembly && sig.params.is_empty() {
                match self
                    .jit
                    .try_compile_method(&pes[0], &metadatas[0], entry_token)?
                {
                    JitCompileOutcome::Compiled(compiled) => {
                        let unwind_ok = compiled.unwind_entry_verified();
                        let jit_ret = self.invoke_eager_compiled_with_context(
                            &pes[0],
                            &metadatas[0],
                            &compiled,
                            &[],
                        )?;
                        self.jit.record_invocation();
                        self.last_execution_used_jit = true;
                        self.last_unwind_entry_verified = unwind_ok;
                        self.last_instructions_executed = 0;

                        let exit_code = if expects_i32_exit {
                            match jit_ret {
                                Some(JitValue::I32(code)) => code,
                                other => {
                                    return Err(ForgeError::runtime(
                                        558,
                                        format!(
                                            "JIT entry point `{}` declared int32 return type but returned {other:?}",
                                            entry_row.name
                                        ),
                                    ));
                                }
                            }
                        } else {
                            0
                        };

                        return Ok(ExecutionResult {
                            exit_code,
                            stdout: String::new(),
                            instructions_executed: 0,
                        });
                    }
                    JitCompileOutcome::Fallback(elig) => {
                        self.last_jit_fallback_reason =
                            elig.unsupported_reason().map(ToOwned::to_owned);
                    }
                }
            } else {
                self.jit.record_fallback();
                self.last_jit_fallback_reason = Some(String::from(if is_single_assembly {
                    "entry point takes managed string[] args outside JIT ABI subset"
                } else {
                    "multi-assembly execution falls back to forge-interpreter"
                }));
            }
        }

        let tee = TeeHostIo::new(&mut *self.host_io);
        let mut interp = Interpreter::with_assemblies(pes, metadatas, self.config, heap, tee)?;
        if is_single_assembly && let ExecutionMode::TieredJit(tiered_cfg) = self.execution_mode {
            interp = interp.with_tiered_jit(&mut self.jit_cache, tiered_cfg, assembly.bytes());
        }
        let exec_res = interp.execute_method(entry_token, args);
        let used_jit = interp.last_run_used_tier1_jit();
        let unwind_ok = interp.last_run_unwind_verified();
        let (final_heap, statics, tee) = interp.into_parts();
        self.heap = final_heap;
        self.statics = statics;
        self.statics_assembly_fp = Some(assembly_fingerprint(assembly.bytes()));
        let outcome = exec_res?;

        let exit_code = if expects_i32_exit {
            match outcome.return_value {
                Some(Value::I32(code)) => code,
                other => {
                    return Err(ForgeError::runtime(
                        558,
                        format!(
                            "entry point `{}` declared int32 return type but returned {other:?}",
                            entry_row.name
                        ),
                    ));
                }
            }
        } else {
            0
        };

        self.last_instructions_executed = outcome.instructions_executed;
        if matches!(self.execution_mode, ExecutionMode::TieredJit(_)) {
            self.last_execution_used_jit = used_jit;
            self.last_unwind_entry_verified = unwind_ok;
            self.last_jit_fallback_reason =
                self.jit_cache.last_fallback_reason().map(ToOwned::to_owned);
        }

        Ok(ExecutionResult {
            exit_code,
            stdout: tee.captured,
            instructions_executed: outcome.instructions_executed,
        })
    }

    fn invoke_eager_compiled_with_context(
        &mut self,
        pe: &PeImage<'_>,
        metadata: &Metadata<'_>,
        compiled: &CompiledModule,
        jit_args: &[JitValue],
    ) -> Result<Option<JitValue>> {
        let types = TypeTable::from_metadata(metadata)?;
        let mut statics = StaticStorage::from_type_table(&types);
        let has_ref_arg = jit_args
            .iter()
            .any(|v| matches!(v, JitValue::GcRef(Some(_))));
        let mut heap = if has_ref_arg {
            core::mem::replace(&mut self.heap, GcHeap::new(self.config.gc_policy()))
        } else {
            GcHeap::new(self.config.gc_policy())
        };

        // Run any required `.cctor` initializers on Tier 0 before entering native JIT code.
        let mut required_owners = Vec::new();
        for &m_tok in compiled.method_tokens() {
            if let Some(owner) = types.method_owner(m_tok)
                && statics.needs_cctor(&types, owner).is_some()
                && !required_owners.contains(&owner)
            {
                required_owners.push(owner);
            }
        }
        let mut field_descs = Vec::with_capacity(compiled.static_fields().len());
        for sf in compiled.static_fields() {
            let field = types.field_by_token(sf.token)?.clone();
            if statics.needs_cctor(&types, field.owner_type_id).is_some()
                && !required_owners.contains(&field.owner_type_id)
            {
                required_owners.push(field.owner_type_id);
            }
            field_descs.push(field);
        }

        if !required_owners.is_empty() {
            let mut interp = Interpreter::with_state(
                pe,
                metadata,
                self.config,
                heap,
                statics,
                &mut *self.host_io,
            )?;
            for owner in required_owners {
                interp.run_cctor_synchronously(owner)?;
            }
            let (h, s, _) = interp.into_parts();
            heap = h;
            statics = s;
        }

        let mut ctx = JitRuntimeContext::new(&mut heap, &mut statics, &field_descs, &[])
            .with_type_table(&types)
            .with_max_array_elements(self.config.resources.max_array_elements)
            .with_step_budget(self.config.max_steps, self.config.max_steps);
        let res = compiled.invoke_with_context(jit_args, &mut ctx);
        self.heap = heap;
        self.statics = statics;
        res
    }
}

fn parse_assembly_images(
    assembly: &ManagedAssembly,
) -> Result<(Vec<PeImage<'_>>, Vec<Metadata<'_>>)> {
    let refs = assembly.referenced_assemblies();
    let mut pes = Vec::with_capacity(refs.len() + 1);
    let mut metadatas = Vec::with_capacity(refs.len() + 1);

    let entry_pe = PeImage::parse(assembly.bytes())?;
    let entry_meta = Metadata::from_pe(&entry_pe)?;
    pes.push(entry_pe);
    metadatas.push(entry_meta);

    for dep in refs {
        let pe = PeImage::parse(dep.bytes())?;
        let meta = Metadata::from_pe(&pe)?;
        pes.push(pe);
        metadatas.push(meta);
    }

    Ok((pes, metadatas))
}

fn convert_to_jit_args(args: &[Value]) -> Option<Vec<JitValue>> {
    if args.len() > 6 {
        return None;
    }
    let mut out = Vec::with_capacity(args.len());
    for arg in args {
        match *arg {
            Value::I32(v) => out.push(JitValue::I32(v)),
            Value::I64(v) => out.push(JitValue::I64(v)),
            Value::F32(bits) => out.push(JitValue::F32(bits)),
            Value::F64(bits) => out.push(JitValue::F64(bits)),
            Value::ObjectRef(r) => out.push(JitValue::GcRef(Some(r))),
            Value::Null => out.push(JitValue::GcRef(None)),
            _ => return None,
        }
    }
    Some(out)
}

const fn value_from_jit(val: JitValue) -> Value {
    match val {
        JitValue::I32(v) => Value::I32(v),
        JitValue::I64(v) => Value::I64(v),
        JitValue::F32(bits) => Value::F32(bits),
        JitValue::F64(bits) => Value::F64(bits),
        JitValue::GcRef(Some(r)) => Value::ObjectRef(r),
        JitValue::GcRef(None) => Value::Null,
    }
}
