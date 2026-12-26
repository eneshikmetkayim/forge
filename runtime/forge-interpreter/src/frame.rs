//! Explicit managed call frame and bounded `ECMA-335` evaluation stack with precise
//! GC root enumeration.

use forge_foundation::{ForgeError, Result};
use forge_gc::{GcRef, TypeId};
use forge_metadata::MetadataToken;

use crate::heap::Value;

/// Action executed by the interpreter when a [`CallFrame`] returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameCompletion {
    /// Standard return: push return value (if non-void) onto caller's stack.
    Normal,
    /// Mark `type_id`'s static constructor (`.cctor`) as initialized on return.
    MarkCctorInitialized(TypeId),
    /// Intercept the returned `System.String` (from virtual `ToString()`) and print it to
    /// host stdout (`System.Console::Write` / `WriteLine(object)`).
    PrintString {
        /// Whether to append a platform newline after printing.
        newline: bool,
    },
}

/// Active activation record for a single managed method invocation.
///
/// Each `CallFrame` maintains its own argument vector, zero-initialized local variable
/// slots, bounded evaluation stack enforcing the method header's `.maxstack`, instruction
/// program counter, and completion action.
#[derive(Debug, Clone)]
pub struct CallFrame {
    method_token: MetadataToken,
    method_name: String,
    args: Vec<Value>,
    locals: Vec<Value>,
    stack: Vec<Value>,
    max_stack: usize,
    pc: usize,
    completion: FrameCompletion,
}

impl CallFrame {
    /// Constructs a new [`CallFrame`] for a method invocation.
    pub fn new(
        method_token: MetadataToken,
        method_name: impl Into<String>,
        args: Vec<Value>,
        locals: Vec<Value>,
        max_stack: usize,
    ) -> Self {
        Self {
            method_token,
            method_name: method_name.into(),
            args,
            locals,
            stack: Vec::with_capacity(max_stack.min(64)),
            max_stack,
            pc: 0,
            completion: FrameCompletion::Normal,
        }
    }

    /// Sets the [`FrameCompletion`] action executed when this frame returns.
    #[must_use]
    pub const fn with_completion(mut self, completion: FrameCompletion) -> Self {
        self.completion = completion;
        self
    }

    /// Returns the [`FrameCompletion`] action configured for this frame.
    pub const fn completion(&self) -> FrameCompletion {
        self.completion
    }

    /// Returns the `MethodDef` token executed by this frame.
    pub const fn method_token(&self) -> MetadataToken {
        self.method_token
    }

    /// Returns the managed method name executed by this frame.
    pub fn method_name(&self) -> &str {
        &self.method_name
    }

    /// Returns the current instruction index (program counter).
    pub const fn pc(&self) -> usize {
        self.pc
    }

    /// Updates the program counter to `next_pc`.
    pub const fn set_pc(&mut self, next_pc: usize) {
        self.pc = next_pc;
    }

    /// Returns the current number of values on the evaluation stack.
    pub const fn stack_depth(&self) -> usize {
        self.stack.len()
    }

    /// Returns the configured maximum evaluation stack depth (`.maxstack`).
    pub const fn max_stack(&self) -> usize {
        self.max_stack
    }

    /// Appends every live [`GcRef`] residing in this frame's arguments, locals, and
    /// evaluation stack to `out` for precise garbage collection root scanning.
    pub fn collect_roots(&self, out: &mut Vec<GcRef>) {
        for val in self.args.iter().chain(&self.locals).chain(&self.stack) {
            if let Value::ObjectRef(r) = val {
                out.push(*r);
            }
        }
    }

    /// Pushes `value` onto the evaluation stack, enforcing `.maxstack`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if pushing
    /// would exceed `self.max_stack`.
    pub fn push(&mut self, value: Value) -> Result<()> {
        if self.stack.len() >= self.max_stack {
            return Err(ForgeError::runtime(
                510,
                format!(
                    "evaluation stack overflow in method {} (max_stack={})",
                    self.method_name, self.max_stack
                ),
            )
            .with_context(format!("token={}", self.method_token)));
        }
        self.stack.push(value);
        Ok(())
    }

    /// Pops and returns the top value from the evaluation stack.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the
    /// evaluation stack is empty.
    pub fn pop(&mut self) -> Result<Value> {
        self.stack.pop().ok_or_else(|| {
            ForgeError::runtime(
                511,
                format!("evaluation stack underflow in method {}", self.method_name),
            )
            .with_context(format!("token={}, pc={}", self.method_token, self.pc))
        })
    }

    /// Returns the top value of the evaluation stack without popping it.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if the
    /// evaluation stack is empty.
    pub fn peek(&self) -> Result<Value> {
        self.stack.last().copied().ok_or_else(|| {
            ForgeError::runtime(
                511,
                format!("evaluation stack underflow in method {}", self.method_name),
            )
            .with_context(format!("token={}, pc={}", self.method_token, self.pc))
        })
    }

    /// Loads the argument at `index`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if `index`
    /// is out of bounds.
    pub fn load_arg(&self, index: u16) -> Result<Value> {
        self.args.get(usize::from(index)).copied().ok_or_else(|| {
            ForgeError::runtime(
                512,
                format!(
                    "argument index {index} out of bounds in method {}",
                    self.method_name
                ),
            )
            .with_context(format!(
                "token={}, arg_count={}",
                self.method_token,
                self.args.len()
            ))
        })
    }

    /// Stores `value` into the argument slot at `index`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if `index`
    /// is out of bounds.
    pub fn store_arg(&mut self, index: u16, value: Value) -> Result<()> {
        let arg_count = self.args.len();
        let slot = self.args.get_mut(usize::from(index)).ok_or_else(|| {
            ForgeError::runtime(
                512,
                format!(
                    "argument index {index} out of bounds in method {}",
                    self.method_name
                ),
            )
            .with_context(format!(
                "token={}, arg_count={arg_count}",
                self.method_token
            ))
        })?;
        *slot = value;
        Ok(())
    }

    /// Loads the local variable at `index`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if `index`
    /// is out of bounds.
    pub fn load_local(&self, index: u16) -> Result<Value> {
        self.locals.get(usize::from(index)).copied().ok_or_else(|| {
            ForgeError::runtime(
                513,
                format!(
                    "local index {index} out of bounds in method {}",
                    self.method_name
                ),
            )
            .with_context(format!(
                "token={}, local_count={}",
                self.method_token,
                self.locals.len()
            ))
        })
    }

    /// Stores `value` into the local variable slot at `index`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] in [`forge_foundation::ErrorDomain::Runtime`] if `index`
    /// is out of bounds.
    pub fn store_local(&mut self, index: u16, value: Value) -> Result<()> {
        let local_count = self.locals.len();
        let slot = self.locals.get_mut(usize::from(index)).ok_or_else(|| {
            ForgeError::runtime(
                513,
                format!(
                    "local index {index} out of bounds in method {}",
                    self.method_name
                ),
            )
            .with_context(format!(
                "token={}, local_count={local_count}",
                self.method_token
            ))
        })?;
        *slot = value;
        Ok(())
    }
}
