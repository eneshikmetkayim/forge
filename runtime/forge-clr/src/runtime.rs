//! High-level `ForgeCLR` runtime facade (`VS-004` direct method invocation, `VS-005`
//! managed console entry-point execution, and `Phase 5A` objects/GC observation).

use forge_cts::StaticStorage;
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, GcCycleReport, GcHeap, GcRef, GcStats};
use forge_interpreter::{
    BufferedHostIo, ExecutionConfig, HostIo, Interpreter, PLATFORM_NEWLINE, StandardHostIo, Value,
};
use forge_jit::{JitCompileOutcome, JitExecutionEngine, JitStats, JitValue};
use forge_metadata::{ElementType, Metadata, MetadataToken, MethodSig, TableId};
use forge_pe::PeImage;

use crate::assembly::ManagedAssembly;

/// Execution backend selection for [`ForgeClrRuntime`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ExecutionMode {
    /// Always execute managed methods on the reference `forge-interpreter` (default).
    #[default]
    InterpreterOnly,
    /// Attempt Phase 7A custom Windows x64 JIT compilation (`forge-jit`) and seamlessly
    /// fall back to `forge-interpreter` whenever a method uses constructs outside the JIT
    /// subset.
    JitWithInterpreterFallback,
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
/// and [`forge_interpreter`] to execute managed `.NET 10` assemblies without hosting
/// Microsoft's `CoreCLR`.
pub struct ForgeClrRuntime {
    config: ExecutionConfig,
    execution_mode: ExecutionMode,
    host_io: Box<dyn HostIo>,
    heap: GcHeap,
    statics: StaticStorage,
    jit: JitExecutionEngine,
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
        Self {
            config,
            execution_mode: ExecutionMode::InterpreterOnly,
            host_io: Box::new(host_io),
            heap: GcHeap::new(config.gc_policy()),
            statics: StaticStorage::default(),
            jit: JitExecutionEngine::new(),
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

    /// Returns cumulative native x64 JIT compilation and execution statistics.
    pub const fn jit_stats(&self) -> JitStats {
        self.jit.stats()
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

    /// Returns the diagnostic fallback reason if the most recent
    /// [`ExecutionMode::JitWithInterpreterFallback`] invocation fell back to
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
    pub fn invoke_method_token(
        &mut self,
        assembly: &ManagedAssembly,
        token: MetadataToken,
        args: &[Value],
    ) -> Result<Option<Value>> {
        let pe = PeImage::parse(assembly.bytes())?;
        let metadata = Metadata::from_pe(&pe)?;

        self.last_execution_used_jit = false;
        self.last_unwind_entry_verified = false;
        self.last_jit_fallback_reason = None;

        if self.execution_mode == ExecutionMode::JitWithInterpreterFallback {
            if let Some(jit_args) = convert_to_jit_args(args) {
                match self.jit.try_compile_method(&pe, &metadata, token)? {
                    JitCompileOutcome::Compiled(compiled) => {
                        let unwind_ok = compiled.unwind_entry_verified();
                        let result = compiled.invoke(&jit_args)?;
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
                    "arguments contain non-primitive or >6 values outside Phase 7A JIT subset",
                ));
            }
        }

        let fresh_heap = GcHeap::new(self.config.gc_policy());
        let mut interp =
            Interpreter::with_heap(&pe, &metadata, self.config, fresh_heap, &mut *self.host_io)?;
        let outcome = interp.execute_method(token, args.to_vec())?;
        let (heap, statics, _) = interp.into_parts();
        self.heap = heap;
        self.statics = statics;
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

        let pe = PeImage::parse(assembly.bytes())?;
        let metadata = Metadata::from_pe(&pe)?;
        let entry_row = metadata.method_def(entry_token.row_index())?;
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
            if sig.params.is_empty() {
                match self.jit.try_compile_method(&pe, &metadata, entry_token)? {
                    JitCompileOutcome::Compiled(compiled) => {
                        let unwind_ok = compiled.unwind_entry_verified();
                        let jit_ret = compiled.invoke(&[])?;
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
                self.last_jit_fallback_reason = Some(String::from(
                    "entry point takes managed string[] args outside Phase 7A JIT subset",
                ));
            }
        }

        let tee = TeeHostIo::new(&mut *self.host_io);
        let mut interp = Interpreter::with_heap(&pe, &metadata, self.config, heap, tee)?;
        let outcome = interp.execute_method(entry_token, args)?;
        let (final_heap, statics, tee) = interp.into_parts();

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

        self.heap = final_heap;
        self.statics = statics;
        self.last_instructions_executed = outcome.instructions_executed;

        Ok(ExecutionResult {
            exit_code,
            stdout: tee.captured,
            instructions_executed: outcome.instructions_executed,
        })
    }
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
            _ => return None,
        }
    }
    Some(out)
}

const fn value_from_jit(val: JitValue) -> Value {
    match val {
        JitValue::I32(v) => Value::I32(v),
        JitValue::I64(v) => Value::I64(v),
    }
}
