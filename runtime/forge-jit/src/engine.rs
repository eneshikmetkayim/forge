//! High-level W^X JIT compilation and native execution engine ([`JitExecutionEngine`] and
//! [`CompiledModule`]).

use core::pin::Pin;
use core::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

use forge_foundation::{ForgeError, Result};
use forge_ir::{
    IrFunction, IrModule, IrType, JitEligibility, LoweringOutcome, lower_assembly_method_group,
};
use forge_metadata::{Metadata, MetadataToken};
use forge_pe::PeImage;
use forge_windows::ExecutableCodeBuffer;

use crate::compiler::{GcStackMap, TRAP_ARITHMETIC_OVERFLOW, TRAP_DIVIDE_BY_ZERO, compile_module};
use crate::trampoline::invoke_sealed;

/// Typed primitive value passed to or returned from a Phase 7A JIT-compiled method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JitValue {
    /// 32-bit signed integer (`int32`).
    I32(i32),
    /// 64-bit signed integer (`int64`).
    I64(i64),
}

impl JitValue {
    /// Returns the corresponding [`IrType`] for this value.
    pub const fn ir_type(self) -> IrType {
        match self {
            Self::I32(_) => IrType::I32,
            Self::I64(_) => IrType::I64,
        }
    }

    const fn as_win64_raw(self) -> i64 {
        match self {
            Self::I32(v) => v as i64,
            Self::I64(v) => v,
        }
    }
}

/// Cumulative diagnostic metrics tracked by [`JitExecutionEngine`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JitStats {
    /// Total number of individual methods compiled into native x64 code.
    pub jit_compiled_methods: usize,
    /// Total number of compiled native modules sealed into W^X memory.
    pub compiled_modules: usize,
    /// Total number of native JIT invocations executed.
    pub jit_invocations: u64,
    /// Total number of methods cleanly deferred to `forge-interpreter`.
    pub interpreter_fallbacks: u64,
    /// Total number of Windows x64 SEH unwind entries verified via `RtlLookupFunctionEntry`.
    pub unwind_entries_verified: usize,
    /// Total number of GC safepoint stack-map entries emitted.
    pub safepoints_recorded: usize,
}

/// Result of attempting to JIT-compile a managed `CIL` method via
/// [`JitExecutionEngine::try_compile_method`].
#[derive(Debug)]
pub enum JitCompileOutcome {
    /// Compilation succeeded; ready for direct native x64 execution.
    Compiled(CompiledModule),
    /// Method or transitive callee is outside Phase 7A's JIT subset; fall back cleanly to
    /// `forge-interpreter`.
    Fallback(JitEligibility),
}

/// Sealed, immutable Windows x64 native code unit ready for safe execution via typed Win64
/// trampolines.
///
/// # Drop Order Invariant
///
/// `code` MUST be declared before `trap_slot` so Rust drops `code` (unregistering the SEH
/// table and freeing executable memory) strictly BEFORE releasing `trap_slot`.
#[derive(Debug)]
pub struct CompiledModule {
    code: ExecutableCodeBuffer,
    trap_slot: Pin<Box<AtomicU32>>,
    invoke_lock: Mutex<()>,
    function_offsets: Vec<usize>,
    function_names: Vec<String>,
    entry_index: usize,
    entry_params: Vec<IrType>,
    entry_return_type: Option<IrType>,
    stack_maps: Vec<GcStackMap>,
    unwind_verified: bool,
}

impl CompiledModule {
    /// Returns the number of individual methods compiled into this executable code region.
    pub const fn compiled_method_count(&self) -> usize {
        self.function_offsets.len()
    }

    /// Returns the names of all compiled functions in this module.
    pub fn function_names(&self) -> &[String] {
        &self.function_names
    }

    /// Returns the entry function's parameter types.
    pub fn entry_params(&self) -> &[IrType] {
        &self.entry_params
    }

    /// Returns the entry function's optional return type (`None` for `void`).
    pub const fn entry_return_type(&self) -> Option<IrType> {
        self.entry_return_type
    }

    /// Returns the base address of the sealed W^X code buffer.
    pub fn code_addr(&self) -> usize {
        self.code.code_addr()
    }

    /// Returns the byte length of the emitted machine code payload.
    pub const fn code_len(&self) -> usize {
        self.code.code_len()
    }

    /// Returns `true` if `RtlLookupFunctionEntry` verified every compiled function's SEH
    /// unwind entry immediately after sealing.
    pub const fn unwind_entry_verified(&self) -> bool {
        self.unwind_verified
    }

    /// Queries the Windows OS SEH table (`RtlLookupFunctionEntry`) live for the entry
    /// function's instruction pointer.
    pub fn verify_unwind_registered(&self) -> bool {
        self.function_offsets
            .get(self.entry_index)
            .is_some_and(|&off| self.code.verify_unwind_entry_at(off))
    }

    /// Queries Windows `VirtualQuery` to confirm the code pages are strictly
    /// `PAGE_EXECUTE_READ` (zero RWX).
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `VirtualQuery` fails.
    pub fn is_execute_read_only(&self) -> Result<bool> {
        self.code.is_execute_read_only()
    }

    /// Returns all emitted GC safepoint stack maps for this compiled module.
    pub fn stack_maps(&self) -> &[GcStackMap] {
        &self.stack_maps
    }

    /// Invokes the module's entry function on the native x64 CPU with typed `args`.
    ///
    /// # Errors
    ///
    /// Returns a structured [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if
    /// argument count or types do not match the signature, or if native execution triggers a
    /// guarded divide-by-zero or signed-division-overflow trap.
    pub fn invoke(&self, args: &[JitValue]) -> Result<Option<JitValue>> {
        if args.len() != self.entry_params.len() {
            return Err(ForgeError::runtime(
                780,
                format!(
                    "JIT invocation argument count mismatch: expected {}, got {}",
                    self.entry_params.len(),
                    args.len()
                ),
            ));
        }

        let mut raw_args = Vec::with_capacity(args.len());
        for (idx, (&arg, &expected)) in args.iter().zip(self.entry_params.iter()).enumerate() {
            if arg.ir_type() != expected {
                return Err(ForgeError::runtime(
                    781,
                    format!(
                        "JIT invocation argument #{idx} type mismatch: expected {expected}, got {}",
                        arg.ir_type()
                    ),
                ));
            }
            raw_args.push(arg.as_win64_raw());
        }

        let entry_offset = *self
            .function_offsets
            .get(self.entry_index)
            .ok_or_else(|| ForgeError::runtime(782, "compiled module entry_index out of bounds"))?;
        let entry_addr = self
            .code
            .code_addr()
            .checked_add(entry_offset)
            .ok_or_else(|| ForgeError::runtime(782, "entry_addr overflow"))?;

        let _guard = self
            .invoke_lock
            .lock()
            .map_err(|_| ForgeError::runtime(783, "JIT module invocation mutex poisoned"))?;
        self.trap_slot.store(0, Ordering::Release);

        let raw_ret = invoke_sealed(entry_addr, self.entry_return_type, &raw_args)?;
        let trap = self.trap_slot.load(Ordering::Acquire);
        match trap {
            0 => {}
            TRAP_DIVIDE_BY_ZERO => {
                return Err(ForgeError::runtime(
                    522,
                    "attempted to divide by zero in JIT-compiled method",
                ));
            }
            TRAP_ARITHMETIC_OVERFLOW => {
                return Err(ForgeError::runtime(
                    523,
                    "arithmetic overflow during signed division in JIT-compiled method",
                ));
            }
            other => {
                return Err(ForgeError::runtime(
                    784,
                    format!("unknown JIT runtime trap code {other}"),
                ));
            }
        }

        match (self.entry_return_type, raw_ret) {
            (None, None) => Ok(None),
            (Some(IrType::I32), Some(bits)) => {
                let low = u32::try_from(bits.cast_unsigned() & 0xFFFF_FFFF).unwrap_or(0);
                Ok(Some(JitValue::I32(low.cast_signed())))
            }
            (Some(IrType::I64 | IrType::Ptr { .. }), Some(bits)) => Ok(Some(JitValue::I64(bits))),
            other => Err(ForgeError::runtime(
                785,
                format!("unexpected JIT trampoline return state: {other:?}"),
            )),
        }
    }

    /// Typed convenience wrapper invoking a 0-argument `i32` JIT function.
    ///
    /// # Errors
    ///
    /// Propagates signature or runtime trap errors from [`Self::invoke`].
    pub fn invoke_i32_0(&self) -> Result<i32> {
        expect_i32(self.invoke(&[])?)
    }

    /// Typed convenience wrapper invoking a 1-argument `i32` JIT function (`RCX`).
    ///
    /// # Errors
    ///
    /// Propagates signature or runtime trap errors from [`Self::invoke`].
    pub fn invoke_i32_1(&self, a0: i32) -> Result<i32> {
        expect_i32(self.invoke(&[JitValue::I32(a0)])?)
    }

    /// Typed convenience wrapper invoking a 2-argument `i32` JIT function (`RCX`, `RDX`).
    ///
    /// # Errors
    ///
    /// Propagates signature or runtime trap errors from [`Self::invoke`].
    pub fn invoke_i32_2(&self, a0: i32, a1: i32) -> Result<i32> {
        expect_i32(self.invoke(&[JitValue::I32(a0), JitValue::I32(a1)])?)
    }

    /// Typed convenience wrapper invoking a 3-argument `i32` JIT function (`RCX`, `RDX`, `R8`).
    ///
    /// # Errors
    ///
    /// Propagates signature or runtime trap errors from [`Self::invoke`].
    pub fn invoke_i32_3(&self, a0: i32, a1: i32, a2: i32) -> Result<i32> {
        expect_i32(self.invoke(&[JitValue::I32(a0), JitValue::I32(a1), JitValue::I32(a2)])?)
    }

    /// Typed convenience wrapper invoking a 4-argument `i32` JIT function (`RCX`, `RDX`, `R8`, `R9`).
    ///
    /// # Errors
    ///
    /// Propagates signature or runtime trap errors from [`Self::invoke`].
    pub fn invoke_i32_4(&self, a0: i32, a1: i32, a2: i32, a3: i32) -> Result<i32> {
        expect_i32(self.invoke(&[
            JitValue::I32(a0),
            JitValue::I32(a1),
            JitValue::I32(a2),
            JitValue::I32(a3),
        ])?)
    }

    /// Typed convenience wrapper invoking a 1-argument `i64` JIT function (`RCX`).
    ///
    /// # Errors
    ///
    /// Propagates signature or runtime trap errors from [`Self::invoke`].
    pub fn invoke_i64_1(&self, a0: i64) -> Result<i64> {
        expect_i64(self.invoke(&[JitValue::I64(a0)])?)
    }

    /// Typed convenience wrapper invoking a 2-argument `i64` JIT function (`RCX`, `RDX`).
    ///
    /// # Errors
    ///
    /// Propagates signature or runtime trap errors from [`Self::invoke`].
    pub fn invoke_i64_2(&self, a0: i64, a1: i64) -> Result<i64> {
        expect_i64(self.invoke(&[JitValue::I64(a0), JitValue::I64(a1)])?)
    }
}

fn expect_i32(val: Option<JitValue>) -> Result<i32> {
    match val {
        Some(JitValue::I32(v)) => Ok(v),
        other => Err(ForgeError::runtime(
            786,
            format!("expected i32 JIT return value, got {other:?}"),
        )),
    }
}

fn expect_i64(val: Option<JitValue>) -> Result<i64> {
    match val {
        Some(JitValue::I64(v)) => Ok(v),
        other => Err(ForgeError::runtime(
            786,
            format!("expected i64 JIT return value, got {other:?}"),
        )),
    }
}

/// Top-level custom Windows x64 JIT compilation & execution engine (ADR-005).
#[derive(Debug, Default)]
pub struct JitExecutionEngine {
    stats: JitStats,
}

impl JitExecutionEngine {
    /// Creates a new [`JitExecutionEngine`] with zeroed metrics.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns cumulative compilation, SEH verification, and invocation statistics.
    pub const fn stats(&self) -> JitStats {
        self.stats
    }

    /// Records a native invocation in [`Self::stats`].
    pub const fn record_invocation(&mut self) {
        self.stats.jit_invocations += 1;
    }

    /// Records an interpreter fallback in [`Self::stats`].
    pub const fn record_fallback(&mut self) {
        self.stats.interpreter_fallbacks += 1;
    }

    /// Compiles a standalone [`IrFunction`] into a sealed W^X [`CompiledModule`] with
    /// registered Windows x64 SEH unwind info.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if IR validation, code generation, W^X sealing, or SEH
    /// registration fails.
    pub fn compile_ir_function(&mut self, func: &IrFunction) -> Result<CompiledModule> {
        let module = IrModule {
            functions: vec![func.clone()],
            entry_index: 0,
            method_tokens: Vec::new(),
        };
        self.compile_ir_module(&module)
    }

    /// Compiles a validated multi-function [`IrModule`] into a single sealed W^X
    /// [`CompiledModule`] with direct intra-module `call rel32` and registered SEH unwind
    /// tables.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if IR validation, code generation, W^X sealing, or SEH
    /// registration fails.
    pub fn compile_ir_module(&mut self, module: &IrModule) -> Result<CompiledModule> {
        let trap_slot = Box::pin(AtomicU32::new(0));
        let trap_slot_addr = (&raw const *trap_slot).addr();

        let artifact = compile_module(module, trap_slot_addr)?;
        let code = ExecutableCodeBuffer::from_machine_code(
            &artifact.machine_code,
            Some(&artifact.unwind_spec),
        )?;

        let mut verified_count = 0usize;
        for &offset in &artifact.function_offsets {
            if code.verify_unwind_entry_at(offset) {
                verified_count += 1;
            }
        }
        let unwind_verified = verified_count == artifact.function_offsets.len()
            && !artifact.function_offsets.is_empty();

        let safepoint_count: usize = artifact.stack_maps.iter().map(|m| m.entries.len()).sum();

        self.stats.jit_compiled_methods += module.functions.len();
        self.stats.compiled_modules += 1;
        self.stats.unwind_entries_verified += verified_count;
        self.stats.safepoints_recorded += safepoint_count;

        let entry = &module.functions[module.entry_index];
        Ok(CompiledModule {
            code,
            trap_slot,
            invoke_lock: Mutex::new(()),
            function_offsets: artifact.function_offsets,
            function_names: module.functions.iter().map(|f| f.name.clone()).collect(),
            entry_index: module.entry_index,
            entry_params: entry.params.clone(),
            entry_return_type: entry.return_type,
            stack_maps: artifact.stack_maps,
            unwind_verified,
        })
    }

    /// Attempts to lower and JIT-compile a managed static `MethodDef` (along with any
    /// transitively called intra-assembly static `MethodDef`s) from a parsed `PE`/`ECMA-335`
    /// assembly.
    ///
    /// Returns [`JitCompileOutcome::Fallback`] cleanly if the method or any callee uses
    /// features outside Phase 7A.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if assembly metadata/CIL is malformed or W^X sealing fails.
    pub fn try_compile_method(
        &mut self,
        pe: &PeImage<'_>,
        metadata: &Metadata<'_>,
        token: MetadataToken,
    ) -> Result<JitCompileOutcome> {
        match lower_assembly_method_group(pe, metadata, token)? {
            LoweringOutcome::Lowered(ir_module) => {
                let compiled = self.compile_ir_module(&ir_module)?;
                Ok(JitCompileOutcome::Compiled(compiled))
            }
            LoweringOutcome::Unsupported(elig) => {
                self.stats.interpreter_fallbacks += 1;
                Ok(JitCompileOutcome::Fallback(elig))
            }
        }
    }
}
