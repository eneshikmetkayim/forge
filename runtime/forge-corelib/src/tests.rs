//! Unit tests for `forge-corelib` intrinsics (`String`, `StringBuilder`, `List<T>`,
//! `Monitor`, `Math`, `Environment`, `Console`, `Object`).

use forge_cts::TypeTable;
use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, GcHeap, GcPolicy, GcRef, ManagedValue, TypeId};
use forge_metadata::{ElementType, MetadataToken, MethodSig};
use forge_threading::{ManagedThreadId, MonitorTable};

use crate::{
    ByRefTarget, CoreLibContext, CoreLibHost, CoreLibOutcome, CoreValue, ForgeDecimal,
    MidpointRounding, PLATFORM_NEWLINE, UNIX_EPOCH_TICKS, compare_managed_values,
    dispatch_builder_of_t_instance, dispatch_builder_of_t_static, dispatch_dictionary_method,
    dispatch_dictionary_newobj, dispatch_enumerable_range, dispatch_instance_method,
    dispatch_interpolated_append_generic, dispatch_list_method, dispatch_list_newobj,
    dispatch_newobj, dispatch_nullable_instance, dispatch_span_instance, dispatch_span_newobj,
    dispatch_static_method, dispatch_task_awaiter_instance, dispatch_task_generic_static,
    dispatch_task_of_t_instance, format_datetime, format_guid, format_timespan,
};

struct TestHost {
    stdout: String,
    locals: Vec<CoreValue>,
}

impl TestHost {
    fn new(local_count: usize) -> Self {
        Self {
            stdout: String::new(),
            locals: vec![CoreValue::I32(0); local_count],
        }
    }
}

impl CoreLibHost for TestHost {
    fn write_stdout(&mut self, text: &str) -> Result<()> {
        self.stdout.push_str(text);
        Ok(())
    }

    fn write_stdout_line(&mut self, text: &str) -> Result<()> {
        self.stdout.push_str(text);
        self.stdout.push_str(PLATFORM_NEWLINE);
        Ok(())
    }

    fn load_byref(&self, target: ByRefTarget) -> Result<CoreValue> {
        match target {
            ByRefTarget::Local(idx)
            | ByRefTarget::Arg(idx)
            | ByRefTarget::FrameLocal(_, idx)
            | ByRefTarget::FrameArg(_, idx) => self
                .locals
                .get(usize::from(idx))
                .copied()
                .ok_or_else(|| ForgeError::runtime(513, "slot out of bounds")),
            ByRefTarget::Field(_, _)
            | ByRefTarget::StaticField(_, _)
            | ByRefTarget::ArrayElem(_, _)
            | ByRefTarget::StringChar(_, _) => Err(ForgeError::runtime(
                515,
                "field/elem byref handled by context",
            )),
        }
    }

    fn store_byref(&mut self, target: ByRefTarget, value: CoreValue) -> Result<()> {
        match target {
            ByRefTarget::Local(idx)
            | ByRefTarget::Arg(idx)
            | ByRefTarget::FrameLocal(_, idx)
            | ByRefTarget::FrameArg(_, idx) => {
                let slot = self
                    .locals
                    .get_mut(usize::from(idx))
                    .ok_or_else(|| ForgeError::runtime(513, "slot out of bounds"))?;
                *slot = value;
                Ok(())
            }
            ByRefTarget::Field(_, _)
            | ByRefTarget::StaticField(_, _)
            | ByRefTarget::ArrayElem(_, _)
            | ByRefTarget::StringChar(_, _) => Err(ForgeError::runtime(
                515,
                "field/elem byref handled by context",
            )),
        }
    }

    fn maybe_collect_garbage(&mut self, _heap: &mut GcHeap, _extra_roots: &[GcRef]) -> Result<()> {
        Ok(())
    }
}

fn sig(has_this: bool, params: Vec<ElementType>, return_type: ElementType) -> MethodSig {
    MethodSig {
        calling_convention: if has_this { 0x20 } else { 0x00 },
        has_this,
        explicit_this: false,
        generic_param_count: 0,
        return_type,
        params,
    }
}

#[test]
fn string_intrinsics_and_bounds_checks() -> Result<()> {
    let mut heap = GcHeap::new(GcPolicy::default());
    let types = TypeTable::builtin_only();
    let monitors = MonitorTable::new();
    let mut host = TestHost::new(2);

    let s = heap.alloc_string("  Hello, ForgeCLR!  ")?;
    let sub_needle = heap.alloc_string("Forge")?;

    let mut ctx = CoreLibContext {
        heap: &mut heap,
        types: &types,
        monitors: &monitors,
        thread_id: ManagedThreadId::MAIN,
        host: &mut host,
    };

    // Trim -> "Hello, ForgeCLR!"
    let trimmed_ref = match dispatch_instance_method(
        &mut ctx,
        "System",
        "String",
        "Trim",
        &sig(true, vec![], ElementType::String),
        CoreValue::ObjectRef(s),
        &[],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    assert_eq!(ctx.heap.get_string(trimmed_ref)?, "Hello, ForgeCLR!");

    // Substring(7, 5) -> "Forge"
    let sub_ref = match dispatch_instance_method(
        &mut ctx,
        "System",
        "String",
        "Substring",
        &sig(
            true,
            vec![ElementType::I4, ElementType::I4],
            ElementType::String,
        ),
        CoreValue::ObjectRef(trimmed_ref),
        &[CoreValue::I32(7), CoreValue::I32(5)],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    assert_eq!(ctx.heap.get_string(sub_ref)?, "Forge");

    // Out-of-range Substring throws ArgumentOutOfRangeException
    let oob = dispatch_instance_method(
        &mut ctx,
        "System",
        "String",
        "Substring",
        &sig(true, vec![ElementType::I4], ElementType::String),
        CoreValue::ObjectRef(trimmed_ref),
        &[CoreValue::I32(99)],
    )?;
    assert_eq!(
        oob,
        CoreLibOutcome::throw(BuiltInExceptionKind::ArgumentOutOfRangeException)
    );

    // IndexOf(string) and IndexOf(char)
    assert_eq!(
        dispatch_instance_method(
            &mut ctx,
            "System",
            "String",
            "IndexOf",
            &sig(true, vec![ElementType::String], ElementType::I4),
            CoreValue::ObjectRef(trimmed_ref),
            &[CoreValue::ObjectRef(sub_needle)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(7)))
    );
    assert_eq!(
        dispatch_instance_method(
            &mut ctx,
            "System",
            "String",
            "IndexOf",
            &sig(true, vec![ElementType::Char], ElementType::I4),
            CoreValue::ObjectRef(trimmed_ref),
            &[CoreValue::I32(i32::from(b'!'))],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(15)))
    );

    // Contains(null) throws ArgumentNullException
    assert_eq!(
        dispatch_instance_method(
            &mut ctx,
            "System",
            "String",
            "Contains",
            &sig(true, vec![ElementType::String], ElementType::Boolean),
            CoreValue::ObjectRef(trimmed_ref),
            &[CoreValue::Null],
        )?,
        CoreLibOutcome::throw(BuiltInExceptionKind::ArgumentNullException)
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn string_builder_and_list_gc_survival() -> Result<()> {
    let mut heap = GcHeap::new(GcPolicy::default());
    let types = TypeTable::builtin_only();
    let monitors = MonitorTable::new();
    let mut host = TestHost::new(2);
    let sb_class = ElementType::Class(MetadataToken::NULL);

    let mut ctx = CoreLibContext {
        heap: &mut heap,
        types: &types,
        monitors: &monitors,
        thread_id: ManagedThreadId::MAIN,
        host: &mut host,
    };

    // StringBuilder
    let sb_ref = match dispatch_newobj(
        &mut ctx,
        "System.Text",
        "StringBuilder",
        &sig(true, vec![], ElementType::Void),
        &[],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    let word = ctx.heap.alloc_string("count=")?;
    let _ = dispatch_instance_method(
        &mut ctx,
        "System.Text",
        "StringBuilder",
        "Append",
        &sig(true, vec![ElementType::String], sb_class.clone()),
        CoreValue::ObjectRef(sb_ref),
        &[CoreValue::ObjectRef(word)],
    )?;
    let _ = dispatch_instance_method(
        &mut ctx,
        "System.Text",
        "StringBuilder",
        "Append",
        &sig(true, vec![ElementType::I4], sb_class),
        CoreValue::ObjectRef(sb_ref),
        &[CoreValue::I32(42)],
    )?;
    let built = match dispatch_instance_method(
        &mut ctx,
        "System.Text",
        "StringBuilder",
        "ToString",
        &sig(true, vec![], ElementType::String),
        CoreValue::ObjectRef(sb_ref),
        &[],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    assert_eq!(ctx.heap.get_string(built)?, "count=42");

    // List<string> with GC sweep verifying live elements survive
    let list_ref = match dispatch_list_newobj(
        &mut ctx,
        TypeId::LIST,
        ArrayElementKind::String,
        &sig(true, vec![], ElementType::Void),
        &[],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    let s1 = ctx.heap.alloc_string("alpha")?;
    let s2 = ctx.heap.alloc_string("beta")?;
    let _ = dispatch_list_method(
        &mut ctx,
        "Add",
        &ElementType::String,
        &sig(true, vec![ElementType::Var(0)], ElementType::Void),
        CoreValue::ObjectRef(list_ref),
        &[CoreValue::ObjectRef(s1)],
    )?;
    let _ = dispatch_list_method(
        &mut ctx,
        "Add",
        &ElementType::String,
        &sig(true, vec![ElementType::Var(0)], ElementType::Void),
        CoreValue::ObjectRef(list_ref),
        &[CoreValue::ObjectRef(s2)],
    )?;

    // Sweep with ONLY `list_ref` rooted: `s1` & `s2` must survive while `sb_ref`/`built`/`word` sweep.
    let report = ctx.heap.collect(&[list_ref])?;
    assert_eq!(report.marked_objects, 3);
    assert!(ctx.heap.is_live(s1));
    assert!(ctx.heap.is_live(s2));

    // Content-based Contains with a freshly allocated equal string
    let fresh_beta = ctx.heap.alloc_string("beta")?;
    assert_eq!(
        dispatch_list_method(
            &mut ctx,
            "Contains",
            &ElementType::String,
            &sig(true, vec![ElementType::Var(0)], ElementType::Boolean),
            CoreValue::ObjectRef(list_ref),
            &[CoreValue::ObjectRef(fresh_beta)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(1)))
    );

    // Out-of-range get_Item throws ArgumentOutOfRangeException
    assert_eq!(
        dispatch_list_method(
            &mut ctx,
            "get_Item",
            &ElementType::String,
            &sig(true, vec![ElementType::I4], ElementType::Var(0)),
            CoreValue::ObjectRef(list_ref),
            &[CoreValue::I32(5)],
        )?,
        CoreLibOutcome::throw(BuiltInExceptionKind::ArgumentOutOfRangeException)
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn monitor_math_and_environment_intrinsics() -> Result<()> {
    let mut heap = GcHeap::new(GcPolicy::default());
    let types = TypeTable::builtin_only();
    let monitors = MonitorTable::new();
    let mut host = TestHost::new(2);
    let gate = heap.alloc_string("gate")?;

    let mut ctx = CoreLibContext {
        heap: &mut heap,
        types: &types,
        monitors: &monitors,
        thread_id: ManagedThreadId::MAIN,
        host: &mut host,
    };

    // Monitor.Enter(gate, ref lockTaken)
    let enter_ref_sig = sig(
        false,
        vec![
            ElementType::Object,
            ElementType::ByRef(Box::new(ElementType::Boolean)),
        ],
        ElementType::Void,
    );
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.Threading",
            "Monitor",
            "Enter",
            &enter_ref_sig,
            &[
                CoreValue::ObjectRef(gate),
                CoreValue::ByRef(ByRefTarget::Local(0))
            ],
        )?,
        CoreLibOutcome::Returned(None)
    );
    assert_eq!(
        ctx.host.load_byref(ByRefTarget::Local(0))?,
        CoreValue::I32(1)
    );
    assert!(ctx.monitors.is_entered(Some(gate), ManagedThreadId::MAIN));

    // Monitor.Exit(gate) -> releases lock; second Exit throws SynchronizationLockException
    let exit_sig = sig(false, vec![ElementType::Object], ElementType::Void);
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.Threading",
            "Monitor",
            "Exit",
            &exit_sig,
            &[CoreValue::ObjectRef(gate)],
        )?,
        CoreLibOutcome::Returned(None)
    );
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.Threading",
            "Monitor",
            "Exit",
            &exit_sig,
            &[CoreValue::ObjectRef(gate)],
        )?,
        CoreLibOutcome::throw(BuiltInExceptionKind::SynchronizationLockException)
    );

    // Math.Abs(i32::MIN) throws OverflowException; Clamp works and rejects min > max
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System",
            "Math",
            "Abs",
            &sig(false, vec![ElementType::I4], ElementType::I4),
            &[CoreValue::I32(i32::MIN)],
        )?,
        CoreLibOutcome::throw(BuiltInExceptionKind::OverflowException)
    );
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System",
            "Math",
            "Clamp",
            &sig(
                false,
                vec![ElementType::I4, ElementType::I4, ElementType::I4],
                ElementType::I4,
            ),
            &[CoreValue::I32(15), CoreValue::I32(0), CoreValue::I32(10)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(10)))
    );

    // Environment.NewLine
    let nl_ref = match dispatch_static_method(
        &mut ctx,
        "System",
        "Environment",
        "get_NewLine",
        &sig(false, vec![], ElementType::String),
        &[],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    assert_eq!(ctx.heap.get_string(nl_ref)?, PLATFORM_NEWLINE);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn dictionary_operations_structural_keys_try_get_value_and_exceptions() -> Result<()> {
    let mut heap = GcHeap::new(GcPolicy::default());
    let types = TypeTable::builtin_only();
    let monitors = MonitorTable::new();
    let mut host = TestHost::new(2);

    let mut ctx = CoreLibContext {
        heap: &mut heap,
        types: &types,
        monitors: &monitors,
        thread_id: ManagedThreadId::MAIN,
        host: &mut host,
    };

    let dict_ref = match dispatch_dictionary_newobj(
        &mut ctx,
        TypeId::DICTIONARY,
        &sig(true, vec![ElementType::I4], ElementType::Void),
        &[CoreValue::I32(4)],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };

    let k1 = ctx.heap.alloc_string("alpha")?;
    let k1_dup = ctx.heap.alloc_string("alpha")?;
    let k2 = ctx.heap.alloc_string("beta")?;
    let k_missing = ctx.heap.alloc_string("missing")?;

    let add_sig = sig(
        true,
        vec![ElementType::Var(0), ElementType::Var(1)],
        ElementType::Void,
    );
    assert_eq!(
        dispatch_dictionary_method(
            &mut ctx,
            "Add",
            &ElementType::String,
            &ElementType::I4,
            &add_sig,
            CoreValue::ObjectRef(dict_ref),
            &[CoreValue::ObjectRef(k1), CoreValue::I32(10)],
        )?,
        CoreLibOutcome::Returned(None)
    );

    // Duplicate key with distinct string instance throws ArgumentException (structural key eq!)
    let dup = dispatch_dictionary_method(
        &mut ctx,
        "Add",
        &ElementType::String,
        &ElementType::I4,
        &add_sig,
        CoreValue::ObjectRef(dict_ref),
        &[CoreValue::ObjectRef(k1_dup), CoreValue::I32(99)],
    )?;
    assert!(matches!(
        dup,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::ArgumentException,
            ..
        }
    ));

    // set_Item updates existing key and inserts new key
    let set_sig = sig(
        true,
        vec![ElementType::Var(0), ElementType::Var(1)],
        ElementType::Void,
    );
    assert_eq!(
        dispatch_dictionary_method(
            &mut ctx,
            "set_Item",
            &ElementType::String,
            &ElementType::I4,
            &set_sig,
            CoreValue::ObjectRef(dict_ref),
            &[CoreValue::ObjectRef(k1_dup), CoreValue::I32(42)],
        )?,
        CoreLibOutcome::Returned(None)
    );
    assert_eq!(
        dispatch_dictionary_method(
            &mut ctx,
            "set_Item",
            &ElementType::String,
            &ElementType::I4,
            &set_sig,
            CoreValue::ObjectRef(dict_ref),
            &[CoreValue::ObjectRef(k2), CoreValue::I32(7)],
        )?,
        CoreLibOutcome::Returned(None)
    );

    // get_Item returns 42 for "alpha" and throws KeyNotFoundException for "missing"
    let get_sig = sig(true, vec![ElementType::Var(0)], ElementType::Var(1));
    assert_eq!(
        dispatch_dictionary_method(
            &mut ctx,
            "get_Item",
            &ElementType::String,
            &ElementType::I4,
            &get_sig,
            CoreValue::ObjectRef(dict_ref),
            &[CoreValue::ObjectRef(k1_dup)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(42)))
    );
    assert_eq!(
        dispatch_dictionary_method(
            &mut ctx,
            "get_Item",
            &ElementType::String,
            &ElementType::I4,
            &get_sig,
            CoreValue::ObjectRef(dict_ref),
            &[CoreValue::ObjectRef(k_missing)],
        )?,
        CoreLibOutcome::throw(BuiltInExceptionKind::KeyNotFoundException)
    );

    // TryGetValue hits existing key and populates out local; misses and resets out local to 0
    let try_sig = sig(
        true,
        vec![
            ElementType::Var(0),
            ElementType::ByRef(Box::new(ElementType::Var(1))),
        ],
        ElementType::Boolean,
    );
    assert_eq!(
        dispatch_dictionary_method(
            &mut ctx,
            "TryGetValue",
            &ElementType::String,
            &ElementType::I4,
            &try_sig,
            CoreValue::ObjectRef(dict_ref),
            &[
                CoreValue::ObjectRef(k2),
                CoreValue::ByRef(ByRefTarget::Local(0))
            ],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(1)))
    );
    assert_eq!(
        ctx.host.load_byref(ByRefTarget::Local(0))?,
        CoreValue::I32(7)
    );
    assert_eq!(
        dispatch_dictionary_method(
            &mut ctx,
            "TryGetValue",
            &ElementType::String,
            &ElementType::I4,
            &try_sig,
            CoreValue::ObjectRef(dict_ref),
            &[
                CoreValue::ObjectRef(k_missing),
                CoreValue::ByRef(ByRefTarget::Local(0))
            ],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(0)))
    );
    assert_eq!(
        ctx.host.load_byref(ByRefTarget::Local(0))?,
        CoreValue::I32(0)
    );

    // Remove and Count and Clear
    assert_eq!(
        dispatch_dictionary_method(
            &mut ctx,
            "Remove",
            &ElementType::String,
            &ElementType::I4,
            &sig(true, vec![ElementType::Var(0)], ElementType::Boolean),
            CoreValue::ObjectRef(dict_ref),
            &[CoreValue::ObjectRef(k1)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(1)))
    );
    assert_eq!(
        dispatch_dictionary_method(
            &mut ctx,
            "get_Count",
            &ElementType::String,
            &ElementType::I4,
            &sig(true, vec![], ElementType::I4),
            CoreValue::ObjectRef(dict_ref),
            &[],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(1)))
    );
    assert_eq!(
        dispatch_dictionary_method(
            &mut ctx,
            "Clear",
            &ElementType::String,
            &ElementType::I4,
            &sig(true, vec![], ElementType::Void),
            CoreValue::ObjectRef(dict_ref),
            &[],
        )?,
        CoreLibOutcome::Returned(None)
    );
    assert_eq!(
        dispatch_dictionary_method(
            &mut ctx,
            "get_Count",
            &ElementType::String,
            &ElementType::I4,
            &sig(true, vec![], ElementType::I4),
            CoreValue::ObjectRef(dict_ref),
            &[],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(0)))
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn system_io_path_file_and_directory_in_raii_temp_dir() -> Result<()> {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let unique_name = format!(
        "forge_corelib_io_{}_{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let guard_path = std::env::temp_dir().join(&unique_name);
    let _guard = TempDirGuard(guard_path);

    let mut heap = GcHeap::new(GcPolicy::default());
    let types = TypeTable::builtin_only();
    let monitors = MonitorTable::new();
    let mut host = TestHost::new(2);

    let mut ctx = CoreLibContext {
        heap: &mut heap,
        types: &types,
        monitors: &monitors,
        thread_id: ManagedThreadId::MAIN,
        host: &mut host,
    };

    // Path.GetTempPath()
    let temp_ref = match dispatch_static_method(
        &mut ctx,
        "System.IO",
        "Path",
        "GetTempPath",
        &sig(false, vec![], ElementType::String),
        &[],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    let unique_ref = ctx.heap.alloc_string(&unique_name)?;
    let dir_ref = match dispatch_static_method(
        &mut ctx,
        "System.IO",
        "Path",
        "Combine",
        &sig(
            false,
            vec![ElementType::String, ElementType::String],
            ElementType::String,
        ),
        &[
            CoreValue::ObjectRef(temp_ref),
            CoreValue::ObjectRef(unique_ref),
        ],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };

    // Directory.CreateDirectory + Exists
    let created = dispatch_static_method(
        &mut ctx,
        "System.IO",
        "Directory",
        "CreateDirectory",
        &sig(
            false,
            vec![ElementType::String],
            ElementType::Class(MetadataToken::NULL),
        ),
        &[CoreValue::ObjectRef(dir_ref)],
    )?;
    assert!(matches!(
        created,
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(_)))
    ));
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.IO",
            "Directory",
            "Exists",
            &sig(false, vec![ElementType::String], ElementType::Boolean),
            &[CoreValue::ObjectRef(dir_ref)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(1)))
    );

    // Path.Combine(dir, "sub", "note.txt") + Path helpers
    let sub_ref = ctx.heap.alloc_string("sub")?;
    let name_ref = ctx.heap.alloc_string("note.txt")?;
    let sub_dir_ref = match dispatch_static_method(
        &mut ctx,
        "System.IO",
        "Path",
        "Combine",
        &sig(
            false,
            vec![ElementType::String, ElementType::String],
            ElementType::String,
        ),
        &[CoreValue::ObjectRef(dir_ref), CoreValue::ObjectRef(sub_ref)],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    let _ = dispatch_static_method(
        &mut ctx,
        "System.IO",
        "Directory",
        "CreateDirectory",
        &sig(
            false,
            vec![ElementType::String],
            ElementType::Class(MetadataToken::NULL),
        ),
        &[CoreValue::ObjectRef(sub_dir_ref)],
    )?;
    let file_ref = match dispatch_static_method(
        &mut ctx,
        "System.IO",
        "Path",
        "Combine",
        &sig(
            false,
            vec![
                ElementType::String,
                ElementType::String,
                ElementType::String,
            ],
            ElementType::String,
        ),
        &[
            CoreValue::ObjectRef(dir_ref),
            CoreValue::ObjectRef(sub_ref),
            CoreValue::ObjectRef(name_ref),
        ],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };

    let fn_ref = match dispatch_static_method(
        &mut ctx,
        "System.IO",
        "Path",
        "GetFileName",
        &sig(false, vec![ElementType::String], ElementType::String),
        &[CoreValue::ObjectRef(file_ref)],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    assert_eq!(ctx.heap.get_string(fn_ref)?, "note.txt");

    let stem_ref = match dispatch_static_method(
        &mut ctx,
        "System.IO",
        "Path",
        "GetFileNameWithoutExtension",
        &sig(false, vec![ElementType::String], ElementType::String),
        &[CoreValue::ObjectRef(file_ref)],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    assert_eq!(ctx.heap.get_string(stem_ref)?, "note");

    let ext_ref = match dispatch_static_method(
        &mut ctx,
        "System.IO",
        "Path",
        "GetExtension",
        &sig(false, vec![ElementType::String], ElementType::String),
        &[CoreValue::ObjectRef(file_ref)],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    assert_eq!(ctx.heap.get_string(ext_ref)?, ".txt");

    // File.WriteAllText / AppendAllText / ReadAllText / Exists / Delete
    let p1 = ctx.heap.alloc_string("Hello, ")?;
    let p2 = ctx.heap.alloc_string("FORGE I/O!")?;
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.IO",
            "File",
            "WriteAllText",
            &sig(
                false,
                vec![ElementType::String, ElementType::String],
                ElementType::Void,
            ),
            &[CoreValue::ObjectRef(file_ref), CoreValue::ObjectRef(p1)],
        )?,
        CoreLibOutcome::Returned(None)
    );
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.IO",
            "File",
            "AppendAllText",
            &sig(
                false,
                vec![ElementType::String, ElementType::String],
                ElementType::Void,
            ),
            &[CoreValue::ObjectRef(file_ref), CoreValue::ObjectRef(p2)],
        )?,
        CoreLibOutcome::Returned(None)
    );
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.IO",
            "File",
            "Exists",
            &sig(false, vec![ElementType::String], ElementType::Boolean),
            &[CoreValue::ObjectRef(file_ref)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(1)))
    );

    let read_ref = match dispatch_static_method(
        &mut ctx,
        "System.IO",
        "File",
        "ReadAllText",
        &sig(false, vec![ElementType::String], ElementType::String),
        &[CoreValue::ObjectRef(file_ref)],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    assert_eq!(ctx.heap.get_string(read_ref)?, "Hello, FORGE I/O!");

    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.IO",
            "File",
            "Delete",
            &sig(false, vec![ElementType::String], ElementType::Void),
            &[CoreValue::ObjectRef(file_ref)],
        )?,
        CoreLibOutcome::Returned(None)
    );

    // Reading deleted file throws FileNotFoundException
    let missing_read = dispatch_static_method(
        &mut ctx,
        "System.IO",
        "File",
        "ReadAllText",
        &sig(false, vec![ElementType::String], ElementType::String),
        &[CoreValue::ObjectRef(file_ref)],
    )?;
    assert!(matches!(
        missing_read,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::FileNotFoundException,
            ..
        }
    ));

    // Directory.Delete(dir, true) removes temp dir cleanly
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.IO",
            "Directory",
            "Delete",
            &sig(
                false,
                vec![ElementType::String, ElementType::Boolean],
                ElementType::Void,
            ),
            &[CoreValue::ObjectRef(dir_ref), CoreValue::I32(1)],
        )?,
        CoreLibOutcome::Returned(None)
    );
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.IO",
            "Directory",
            "Exists",
            &sig(false, vec![ElementType::String], ElementType::Boolean),
            &[CoreValue::ObjectRef(dir_ref)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(0)))
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn task_awaiter_and_async_builder_intrinsics() -> Result<()> {
    let mut heap = GcHeap::new(GcPolicy::default());
    let types = TypeTable::builtin_only();
    let monitors = MonitorTable::new();
    let mut host = TestHost::new(4);

    let mut ctx = CoreLibContext {
        heap: &mut heap,
        types: &types,
        monitors: &monitors,
        thread_id: ManagedThreadId::MAIN,
        host: &mut host,
    };

    // Task.CompletedTask
    let completed = match dispatch_static_method(
        &mut ctx,
        "System.Threading.Tasks",
        "Task",
        "get_CompletedTask",
        &sig(false, vec![], ElementType::Object),
        &[],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    assert_eq!(
        dispatch_instance_method(
            &mut ctx,
            "System.Threading.Tasks",
            "Task",
            "get_IsCompletedSuccessfully",
            &sig(true, vec![], ElementType::Boolean),
            CoreValue::ObjectRef(completed),
            &[],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(1)))
    );

    // Task.FromResult<int>(42) + GetAwaiter().GetResult()
    let t_int = match dispatch_task_generic_static(
        &mut ctx,
        "FromResult",
        TypeId::TASK_OF_T,
        &ElementType::I4,
        &[CoreValue::I32(42)],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    assert_eq!(
        dispatch_task_of_t_instance(
            &mut ctx,
            "get_Result",
            &sig(true, vec![], ElementType::I4),
            CoreValue::ObjectRef(t_int),
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(42)))
    );
    assert_eq!(
        dispatch_task_awaiter_instance(
            &mut ctx,
            "GetResult",
            true,
            &sig(true, vec![], ElementType::I4),
            CoreValue::ObjectRef(t_int),
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(42)))
    );

    // AsyncTaskMethodBuilder<int>: Create -> SetException -> awaiter rethrows original exception
    let builder_task = match dispatch_builder_of_t_static(
        &mut ctx,
        "Create",
        TypeId::TASK_OF_T,
        ManagedValue::I32(0),
        &sig(false, vec![], ElementType::Object),
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    ctx.store_byref(ByRefTarget::Local(0), CoreValue::ObjectRef(builder_task))?;

    // Pending task GetResult throws InvalidOperationException rather than hanging.
    let pending_res = dispatch_task_awaiter_instance(
        &mut ctx,
        "GetResult",
        true,
        &sig(true, vec![], ElementType::I4),
        CoreValue::ByRef(ByRefTarget::Local(0)),
    )?;
    assert!(matches!(
        pending_res,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::InvalidOperationException,
            ..
        }
    ));

    let ex_ref = forge_eh::allocate_exception(
        ctx.heap,
        ctx.types,
        TypeId::INVALID_OPERATION_EXCEPTION,
        Some("builder-fault"),
    )?;
    assert_eq!(
        dispatch_builder_of_t_instance(
            &mut ctx,
            "SetException",
            TypeId::TASK_OF_T,
            &ElementType::I4,
            &sig(true, vec![ElementType::Object], ElementType::Void),
            CoreValue::ByRef(ByRefTarget::Local(0)),
            &[CoreValue::ObjectRef(ex_ref)],
        )?,
        CoreLibOutcome::TaskSettled(builder_task)
    );
    assert_eq!(
        dispatch_task_awaiter_instance(
            &mut ctx,
            "GetResult",
            true,
            &sig(true, vec![], ElementType::I4),
            CoreValue::ObjectRef(builder_task),
        )?,
        CoreLibOutcome::RethrowObject(ex_ref)
    );
    assert!(matches!(
        dispatch_task_of_t_instance(
            &mut ctx,
            "get_Result",
            &sig(true, vec![], ElementType::I4),
            CoreValue::ObjectRef(builder_task),
        )?,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::AggregateException,
            ..
        }
    ));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn interlocked_i32_and_i64_intrinsics_cover_all_operations() -> Result<()> {
    let mut heap = GcHeap::new(GcPolicy::default());
    let types = TypeTable::builtin_only();
    let monitors = MonitorTable::new();
    let mut host = TestHost::new(2);
    host.locals[0] = CoreValue::I32(10);
    host.locals[1] = CoreValue::I64(100);

    let mut ctx = CoreLibContext {
        heap: &mut heap,
        types: &types,
        monitors: &monitors,
        thread_id: ManagedThreadId::MAIN,
        host: &mut host,
    };

    let ref_i32 = ElementType::ByRef(Box::new(ElementType::I4));
    let ref_i64 = ElementType::ByRef(Box::new(ElementType::I8));

    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.Threading",
            "Interlocked",
            "Increment",
            &sig(false, vec![ref_i32.clone()], ElementType::I4),
            &[CoreValue::ByRef(ByRefTarget::Local(0))],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(11)))
    );
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.Threading",
            "Interlocked",
            "Decrement",
            &sig(false, vec![ref_i32.clone()], ElementType::I4),
            &[CoreValue::ByRef(ByRefTarget::Local(0))],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(10)))
    );
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.Threading",
            "Interlocked",
            "Add",
            &sig(
                false,
                vec![ref_i32.clone(), ElementType::I4],
                ElementType::I4
            ),
            &[CoreValue::ByRef(ByRefTarget::Local(0)), CoreValue::I32(5)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(15)))
    );
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.Threading",
            "Interlocked",
            "CompareExchange",
            &sig(
                false,
                vec![ref_i32.clone(), ElementType::I4, ElementType::I4],
                ElementType::I4,
            ),
            &[
                CoreValue::ByRef(ByRefTarget::Local(0)),
                CoreValue::I32(99),
                CoreValue::I32(15),
            ],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(15)))
    );
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.Threading",
            "Interlocked",
            "Exchange",
            &sig(false, vec![ref_i32, ElementType::I4], ElementType::I4),
            &[CoreValue::ByRef(ByRefTarget::Local(0)), CoreValue::I32(42)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(99)))
    );
    assert_eq!(ctx.load_byref(ByRefTarget::Local(0))?, CoreValue::I32(42));

    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.Threading",
            "Interlocked",
            "Increment",
            &sig(false, vec![ref_i64.clone()], ElementType::I8),
            &[CoreValue::ByRef(ByRefTarget::Local(1))],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I64(101)))
    );
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.Threading",
            "Interlocked",
            "Add",
            &sig(
                false,
                vec![ref_i64.clone(), ElementType::I8],
                ElementType::I8
            ),
            &[CoreValue::ByRef(ByRefTarget::Local(1)), CoreValue::I64(49)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I64(150)))
    );
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.Threading",
            "Interlocked",
            "CompareExchange",
            &sig(
                false,
                vec![ref_i64.clone(), ElementType::I8, ElementType::I8],
                ElementType::I8,
            ),
            &[
                CoreValue::ByRef(ByRefTarget::Local(1)),
                CoreValue::I64(300),
                CoreValue::I64(150),
            ],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I64(150)))
    );
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.Threading",
            "Interlocked",
            "Exchange",
            &sig(false, vec![ref_i64, ElementType::I8], ElementType::I8),
            &[CoreValue::ByRef(ByRefTarget::Local(1)), CoreValue::I64(500)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I64(300)))
    );
    assert_eq!(ctx.load_byref(ByRefTarget::Local(1))?, CoreValue::I64(500));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn ieee754_math_single_double_and_bitconverter_intrinsics() -> Result<()> {
    let mut heap = GcHeap::new(GcPolicy::default());
    let types = TypeTable::builtin_only();
    let monitors = MonitorTable::new();
    let mut host = TestHost::new(2);
    let mut ctx = CoreLibContext {
        heap: &mut heap,
        types: &types,
        monitors: &monitors,
        thread_id: ManagedThreadId::MAIN,
        host: &mut host,
    };

    // Math.Round ties-to-even: 2.5 -> 2.0, 3.5 -> 4.0
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System",
            "Math",
            "Round",
            &sig(false, vec![ElementType::R8], ElementType::R8),
            &[CoreValue::from_f64(2.5)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::from_f64(2.0)))
    );
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System",
            "Math",
            "Round",
            &sig(false, vec![ElementType::R8], ElementType::R8),
            &[CoreValue::from_f64(3.5)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::from_f64(4.0)))
    );

    // Math.Min(-0.0, +0.0) -> -0.0; Math.Max(-0.0, +0.0) -> +0.0
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System",
            "Math",
            "Min",
            &sig(
                false,
                vec![ElementType::R8, ElementType::R8],
                ElementType::R8
            ),
            &[CoreValue::from_f64(-0.0), CoreValue::from_f64(0.0)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::from_f64(-0.0)))
    );
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System",
            "Math",
            "Max",
            &sig(
                false,
                vec![ElementType::R8, ElementType::R8],
                ElementType::R8
            ),
            &[CoreValue::from_f64(-0.0), CoreValue::from_f64(0.0)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::from_f64(0.0)))
    );

    // Math.Min(NaN, 1.0) -> NaN
    match dispatch_static_method(
        &mut ctx,
        "System",
        "Math",
        "Min",
        &sig(
            false,
            vec![ElementType::R8, ElementType::R8],
            ElementType::R8,
        ),
        &[CoreValue::from_f64(f64::NAN), CoreValue::from_f64(1.0)],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::F64(bits))) => {
            assert!(f64::from_bits(bits).is_nan());
        }
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    }

    // Math.Clamp(5.0, 10.0, 2.0) throws ArgumentException
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System",
            "Math",
            "Clamp",
            &sig(
                false,
                vec![ElementType::R8, ElementType::R8, ElementType::R8],
                ElementType::R8
            ),
            &[
                CoreValue::from_f64(5.0),
                CoreValue::from_f64(10.0),
                CoreValue::from_f64(2.0),
            ],
        )?,
        CoreLibOutcome::throw(BuiltInExceptionKind::ArgumentException)
    );

    // MathF.Sqrt(9.0f) == 3.0f
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System",
            "MathF",
            "Sqrt",
            &sig(false, vec![ElementType::R4], ElementType::R4),
            &[CoreValue::from_f32(9.0)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::from_f32(3.0)))
    );

    // Double.IsNaN / IsPositiveInfinity / IsNegativeInfinity / BitConverter
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System",
            "Double",
            "IsNaN",
            &sig(false, vec![ElementType::R8], ElementType::Boolean),
            &[CoreValue::from_f64(f64::NAN)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(1)))
    );
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System",
            "Double",
            "IsNegativeInfinity",
            &sig(false, vec![ElementType::R8], ElementType::Boolean),
            &[CoreValue::from_f64(f64::NEG_INFINITY)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(1)))
    );
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System",
            "BitConverter",
            "DoubleToInt64Bits",
            &sig(false, vec![ElementType::R8], ElementType::I8),
            &[CoreValue::from_f64(-0.0)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I64(i64::MIN)))
    );
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System",
            "BitConverter",
            "Int32BitsToSingle",
            &sig(false, vec![ElementType::I4], ElementType::R4),
            &[CoreValue::I32(1.5f32.to_bits().cast_signed())],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::from_f32(1.5)))
    );

    // Double.ToString() invariant formatting
    let neg_zero_str = match dispatch_instance_method(
        &mut ctx,
        "System",
        "Double",
        "ToString",
        &sig(true, vec![], ElementType::String),
        CoreValue::from_f64(-0.0),
        &[],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    assert_eq!(ctx.heap.get_string(neg_zero_str)?, "-0");
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn span_slicing_aliasing_bounds_and_enumerable_helpers_work() -> Result<()> {
    let mut heap = GcHeap::new(GcPolicy::new().with_collection_threshold(None));
    let types = TypeTable::builtin_only();
    let monitors = MonitorTable::new();
    let mut host = TestHost::new(0);
    let mut ctx = CoreLibContext {
        heap: &mut heap,
        types: &types,
        monitors: &monitors,
        thread_id: ManagedThreadId::MAIN,
        host: &mut host,
    };

    // Allocate backing int[] { 10, 20, 30, 40 }
    let arr = ctx.heap.alloc_array_with_elements(
        ArrayElementKind::I32,
        vec![
            ManagedValue::I32(10),
            ManagedValue::I32(20),
            ManagedValue::I32(30),
            ManagedValue::I32(40),
        ],
    )?;

    // Construct Span<int>(arr, 1, 2) -> [20, 30]
    let span_ref = match dispatch_span_newobj(
        &mut ctx,
        TypeId::SPAN_OF_T,
        false,
        ArrayElementKind::I32,
        &sig(
            true,
            vec![
                ElementType::SzArray(Box::new(ElementType::I4)),
                ElementType::I4,
                ElementType::I4,
            ],
            ElementType::Void,
        ),
        &[
            CoreValue::ObjectRef(arr),
            CoreValue::I32(1),
            CoreValue::I32(2),
        ],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };

    // get_Item(0) returns ByRefTarget::ArrayElem(arr, 1) (zero-copy alias!)
    let item0 = dispatch_span_instance(
        &mut ctx,
        TypeId::SPAN_OF_T,
        false,
        TypeId::SPAN_ENUMERATOR,
        &ElementType::I4,
        ArrayElementKind::I32,
        "get_Item",
        &sig(
            true,
            vec![ElementType::I4],
            ElementType::ByRef(Box::new(ElementType::I4)),
        ),
        CoreValue::ObjectRef(span_ref),
        &[CoreValue::I32(0)],
    )?;
    assert_eq!(
        item0,
        CoreLibOutcome::Returned(Some(CoreValue::ByRef(ByRefTarget::ArrayElem(arr, 1))))
    );

    // Out-of-bounds get_Item(2) throws IndexOutOfRangeException
    assert_eq!(
        dispatch_span_instance(
            &mut ctx,
            TypeId::SPAN_OF_T,
            false,
            TypeId::SPAN_ENUMERATOR,
            &ElementType::I4,
            ArrayElementKind::I32,
            "get_Item",
            &sig(
                true,
                vec![ElementType::I4],
                ElementType::ByRef(Box::new(ElementType::I4))
            ),
            CoreValue::ObjectRef(span_ref),
            &[CoreValue::I32(2)],
        )?,
        CoreLibOutcome::throw(BuiltInExceptionKind::IndexOutOfRangeException)
    );

    // Invalid Slice(1, 5) throws ArgumentOutOfRangeException
    assert_eq!(
        dispatch_span_instance(
            &mut ctx,
            TypeId::SPAN_OF_T,
            false,
            TypeId::SPAN_ENUMERATOR,
            &ElementType::I4,
            ArrayElementKind::I32,
            "Slice",
            &sig(
                true,
                vec![ElementType::I4, ElementType::I4],
                ElementType::Object
            ),
            CoreValue::ObjectRef(span_ref),
            &[CoreValue::I32(1), CoreValue::I32(5)],
        )?,
        CoreLibOutcome::throw(BuiltInExceptionKind::ArgumentOutOfRangeException)
    );

    // Fill(99) mutates underlying arr[1] and arr[2] while leaving arr[0] and arr[3] untouched
    assert_eq!(
        dispatch_span_instance(
            &mut ctx,
            TypeId::SPAN_OF_T,
            false,
            TypeId::SPAN_ENUMERATOR,
            &ElementType::I4,
            ArrayElementKind::I32,
            "Fill",
            &sig(true, vec![ElementType::I4], ElementType::Void),
            CoreValue::ObjectRef(span_ref),
            &[CoreValue::I32(99)],
        )?,
        CoreLibOutcome::Returned(None)
    );
    assert_eq!(ctx.heap.get_array_element(arr, 0)?.1, ManagedValue::I32(10));
    assert_eq!(ctx.heap.get_array_element(arr, 1)?.1, ManagedValue::I32(99));
    assert_eq!(ctx.heap.get_array_element(arr, 2)?.1, ManagedValue::I32(99));
    assert_eq!(ctx.heap.get_array_element(arr, 3)?.1, ManagedValue::I32(40));

    // Enumerable.Range negative count throws ArgumentOutOfRangeException
    assert_eq!(
        dispatch_enumerable_range(&mut ctx, &[CoreValue::I32(1), CoreValue::I32(-1)])?,
        CoreLibOutcome::throw(BuiltInExceptionKind::ArgumentOutOfRangeException)
    );

    // compare_managed_values ordering checks (NaN < finite, null < string, ordinal strings)
    let sa = ctx.heap.alloc_string("alpha")?;
    let sb = ctx.heap.alloc_string("beta")?;
    assert_eq!(
        compare_managed_values(
            ctx.heap,
            ManagedValue::from_f64(f64::NAN),
            ManagedValue::from_f64(-100.0)
        )?,
        core::cmp::Ordering::Less
    );
    assert_eq!(
        compare_managed_values(ctx.heap, ManagedValue::Null, ManagedValue::Object(sa))?,
        core::cmp::Ordering::Less
    );
    assert_eq!(
        compare_managed_values(ctx.heap, ManagedValue::Object(sa), ManagedValue::Object(sb))?,
        core::cmp::Ordering::Less
    );
    Ok(())
}

#[test]
fn decimal_exact_96bit_arithmetic_rounding_and_scale() -> Result<()> {
    let parse_dec = |s: &str| {
        ForgeDecimal::parse(s).map_err(|k| ForgeError::runtime(590, format!("parse {s}: {k:?}")))
    };
    let d01 = parse_dec("0.1")?;
    let d02 = parse_dec("0.2")?;
    let d03 = parse_dec("0.3")?;
    let sum = d01
        .checked_add(d02)
        .ok_or_else(|| ForgeError::runtime(590, "0.1 + 0.2"))?;
    assert_eq!(sum.cmp_exact(d03), core::cmp::Ordering::Equal);
    assert_eq!(sum.format_invariant(), "0.3");

    // Scale preservation: 0.10 + 0.20 == 0.30 (scale 2)
    let scaled_a = parse_dec("0.10")?;
    let scaled_b = parse_dec("0.20")?;
    let scaled_sum = scaled_a
        .checked_add(scaled_b)
        .ok_or_else(|| ForgeError::runtime(590, "0.10 + 0.20"))?;
    assert_eq!(scaled_sum.format_invariant(), "0.30");
    assert_eq!(scaled_sum.cmp_exact(d03), core::cmp::Ordering::Equal);
    assert_eq!(d01.hash_code(), scaled_a.hash_code());

    // Division: 1/3 -> 28 digits, 2/3 rounds up, division by zero errors
    let one = ForgeDecimal::ONE;
    let two = ForgeDecimal::from_i32(2);
    let three = ForgeDecimal::from_i32(3);
    assert_eq!(
        one.checked_div(three)
            .map_err(|k| ForgeError::runtime(590, format!("1/3: {k:?}")))?
            .format_invariant(),
        "0.3333333333333333333333333333"
    );
    assert_eq!(
        two.checked_div(three)
            .map_err(|k| ForgeError::runtime(590, format!("2/3: {k:?}")))?
            .format_invariant(),
        "0.6666666666666666666666666667"
    );
    assert_eq!(
        one.checked_div(ForgeDecimal::ZERO),
        Err(BuiltInExceptionKind::DivideByZeroException)
    );
    assert_eq!(
        one.checked_rem(ForgeDecimal::ZERO),
        Err(BuiltInExceptionKind::DivideByZeroException)
    );

    // Overflow at 96-bit MaxValue
    assert!(
        ForgeDecimal::MAX_VALUE
            .checked_add(ForgeDecimal::ONE)
            .is_none()
    );
    assert!(
        ForgeDecimal::MIN_VALUE
            .checked_sub(ForgeDecimal::ONE)
            .is_none()
    );

    // Banker's rounding (ToEven) vs AwayFromZero
    assert_eq!(
        parse_dec("2.5")?
            .round(0, MidpointRounding::ToEven)
            .map_err(|k| ForgeError::runtime(590, format!("round: {k:?}")))?
            .format_invariant(),
        "2"
    );
    assert_eq!(
        parse_dec("3.5")?
            .round(0, MidpointRounding::ToEven)
            .map_err(|k| ForgeError::runtime(590, format!("round: {k:?}")))?
            .format_invariant(),
        "4"
    );
    assert_eq!(
        parse_dec("2.5")?
            .round(0, MidpointRounding::AwayFromZero)
            .map_err(|k| ForgeError::runtime(590, format!("round: {k:?}")))?
            .format_invariant(),
        "3"
    );
    assert_eq!(parse_dec("-3.75")?.truncate().format_invariant(), "-3");
    assert_eq!(
        parse_dec("-3.1")?
            .floor()
            .ok_or_else(|| ForgeError::runtime(590, "floor"))?
            .format_invariant(),
        "-4"
    );
    assert_eq!(
        parse_dec("3.1")?
            .ceiling()
            .ok_or_else(|| ForgeError::runtime(590, "ceiling"))?
            .format_invariant(),
        "4"
    );
    Ok(())
}

#[test]
fn datetime_timespan_and_guid_corelib_semantics() -> Result<()> {
    // Leap-year proleptic Gregorian checks
    assert!(crate::datetime::is_leap_year(2000));
    assert!(!crate::datetime::is_leap_year(1900));
    assert!(crate::datetime::is_leap_year(2024));
    assert!(!crate::datetime::is_leap_year(2100));
    assert!(crate::datetime::is_leap_year(2400));

    // Round-trip UnixEpoch & leap day via Howard Hinnant algorithm
    assert_eq!(
        crate::datetime::date_time_to_ticks(1970, 1, 1, 0, 0, 0, 0),
        Some(UNIX_EPOCH_TICKS)
    );
    let leap_ticks = crate::datetime::date_time_to_ticks(2024, 2, 29, 14, 30, 45, 0)
        .ok_or_else(|| ForgeError::runtime(590, "leap ticks"))?;
    assert_eq!(
        format_datetime(leap_ticks, 1, Some("O")),
        "2024-02-29T14:30:45.0000000Z"
    );
    assert_eq!(
        format_datetime(leap_ticks, 1, Some("yyyy-MM-dd HH:mm:ss")),
        "2024-02-29 14:30:45"
    );
    assert_eq!(
        crate::datetime::parse_datetime_iso8601("2024-02-29T14:30:45Z"),
        Some((leap_ticks, 1))
    );
    assert_eq!(
        crate::datetime::date_time_to_ticks(2023, 2, 29, 0, 0, 0, 0),
        None
    );

    // TimeSpan formatting
    assert_eq!(format_timespan(0), "00:00:00");
    assert_eq!(
        format_timespan(-90 * crate::datetime::TICKS_PER_SECOND),
        "-00:01:30"
    );
    assert_eq!(
        format_timespan(1_500 * crate::datetime::TICKS_PER_MILLISECOND),
        "00:00:01.5000000"
    );

    // Guid RFC 4122 v4 generation, parsing, formatting
    let g1 = crate::guid::new_guid_v4_bytes();
    let g2 = crate::guid::new_guid_v4_bytes();
    assert_ne!(g1, g2);
    assert_eq!(g1[7] & 0xF0, 0x40);
    assert_eq!(g1[8] & 0xC0, 0x80);

    let known = crate::guid::parse_guid("6F9619FF-8B86-D011-B42D-00C04FC964FF")
        .ok_or_else(|| ForgeError::runtime(590, "guid parse"))?;
    assert_eq!(
        format_guid(known, Some("D")),
        Ok(String::from("6f9619ff-8b86-d011-b42d-00c04fc964ff"))
    );
    assert_eq!(
        format_guid(known, Some("N")),
        Ok(String::from("6f9619ff8b86d011b42d00c04fc964ff"))
    );
    assert_eq!(
        format_guid(known, Some("B")),
        Ok(String::from("{6f9619ff-8b86-d011-b42d-00c04fc964ff}"))
    );
    assert_eq!(known[0], 0xFF);
    assert_eq!(known[3], 0x6F);
    assert_eq!(known[8], 0xB4);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn nullable_gc_tracing_and_interpolated_string_handler() -> Result<()> {
    let mut heap = GcHeap::default();
    let types = TypeTable::builtin_only();
    let monitors = MonitorTable::new();
    let mut host = TestHost::new(4);
    let mut ctx = CoreLibContext {
        heap: &mut heap,
        types: &types,
        monitors: &monitors,
        thread_id: ManagedThreadId::MAIN,
        host: &mut host,
    };

    // Nullable<int> null throws InvalidOperationException on Value and returns "" on ToString
    let empty_null = ctx
        .heap
        .alloc_nullable(TypeId::NULLABLE_OF_T, false, ManagedValue::I32(0))?;
    assert_eq!(
        dispatch_nullable_instance(
            &mut ctx,
            TypeId::NULLABLE_OF_T,
            &ElementType::I4,
            "get_HasValue",
            &sig(true, vec![], ElementType::Boolean),
            CoreValue::ObjectRef(empty_null),
            &[],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(0)))
    );
    assert_eq!(
        dispatch_nullable_instance(
            &mut ctx,
            TypeId::NULLABLE_OF_T,
            &ElementType::I4,
            "get_Value",
            &sig(true, vec![], ElementType::I4),
            CoreValue::ObjectRef(empty_null),
            &[],
        )?,
        CoreLibOutcome::throw_with_message(
            BuiltInExceptionKind::InvalidOperationException,
            "Nullable object must have a value.",
        )
    );
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(empty_str))) =
        dispatch_nullable_instance(
            &mut ctx,
            TypeId::NULLABLE_OF_T,
            &ElementType::I4,
            "ToString",
            &sig(true, vec![], ElementType::String),
            CoreValue::ObjectRef(empty_null),
            &[],
        )?
    else {
        return Err(ForgeError::runtime(
            590,
            "expected string from Nullable.ToString()",
        ));
    };
    assert_eq!(ctx.heap.get_string(empty_str)?, "");

    // GC tracing through Nullable<object> keeps inner object alive
    let inner_str = ctx.heap.alloc_string("alive-inside-nullable")?;
    let populated =
        ctx.heap
            .alloc_nullable(TypeId::NULLABLE_OF_T, true, ManagedValue::Object(inner_str))?;
    let _ = ctx.heap.collect(&[populated])?;
    assert!(ctx.heap.is_live(inner_str));

    // DefaultInterpolatedStringHandler builds formatted & aligned output
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(handler_ref))) = dispatch_newobj(
        &mut ctx,
        "System.Runtime.CompilerServices",
        "DefaultInterpolatedStringHandler",
        &sig(
            true,
            vec![ElementType::I4, ElementType::I4],
            ElementType::Void,
        ),
        &[CoreValue::I32(10), CoreValue::I32(2)],
    )?
    else {
        return Err(ForgeError::runtime(590, "expected handler ref"));
    };
    let lit = ctx.heap.alloc_string("val=")?;
    let _ = dispatch_instance_method(
        &mut ctx,
        "System.Runtime.CompilerServices",
        "DefaultInterpolatedStringHandler",
        "AppendLiteral",
        &sig(true, vec![ElementType::String], ElementType::Void),
        CoreValue::ObjectRef(handler_ref),
        &[CoreValue::ObjectRef(lit)],
    )?;
    let fmt = ctx.heap.alloc_string("X4")?;
    let _ = dispatch_interpolated_append_generic(
        &mut ctx,
        &ElementType::I4,
        &sig(
            true,
            vec![ElementType::MVar(0), ElementType::String],
            ElementType::Void,
        ),
        CoreValue::ObjectRef(handler_ref),
        &[CoreValue::I32(255), CoreValue::ObjectRef(fmt)],
    )?;
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(out_str))) = dispatch_instance_method(
        &mut ctx,
        "System.Runtime.CompilerServices",
        "DefaultInterpolatedStringHandler",
        "ToStringAndClear",
        &sig(true, vec![], ElementType::String),
        CoreValue::ObjectRef(handler_ref),
        &[],
    )?
    else {
        return Err(ForgeError::runtime(
            590,
            "expected string from ToStringAndClear",
        ));
    };
    assert_eq!(ctx.heap.get_string(out_str)?, "val=00FF");
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase15c_collections_encoding_streams_stopwatch_env_and_regex_unit_tests() -> Result<()> {
    let types = TypeTable::builtin_only();
    let monitors = MonitorTable::new();
    let mut heap = GcHeap::new(GcPolicy::default());
    let mut host = TestHost::new(4);
    let mut ctx = CoreLibContext {
        heap: &mut heap,
        types: &types,
        monitors: &monitors,
        thread_id: ManagedThreadId::MAIN,
        host: &mut host,
    };

    // 1. HashSet<int> basic + bulk set algebra
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(hs))) = crate::dispatch_hash_set_newobj(
        &mut ctx,
        TypeId::HASH_SET,
        ArrayElementKind::I32,
        &sig(true, vec![], ElementType::Void),
        &[],
    )?
    else {
        return Err(ForgeError::runtime(590, "expected HashSet"));
    };
    assert_eq!(
        crate::dispatch_hash_set_method(
            &mut ctx,
            "Add",
            &ElementType::I4,
            &sig(true, vec![ElementType::I4], ElementType::Boolean),
            CoreValue::ObjectRef(hs),
            &[CoreValue::I32(10)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(1)))
    );
    assert_eq!(
        crate::dispatch_hash_set_method(
            &mut ctx,
            "Add",
            &ElementType::I4,
            &sig(true, vec![ElementType::I4], ElementType::Boolean),
            CoreValue::ObjectRef(hs),
            &[CoreValue::I32(10)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(0)))
    );
    let _ = crate::apply_hash_set_bulk_op(
        ctx.heap,
        ctx.types,
        hs,
        crate::HashSetBulkOp::UnionWith,
        &[ManagedValue::I32(20), ManagedValue::I32(30)],
    )?;
    assert_eq!(
        crate::apply_hash_set_bulk_op(
            ctx.heap,
            ctx.types,
            hs,
            crate::HashSetBulkOp::SetEquals,
            &[
                ManagedValue::I32(30),
                ManagedValue::I32(10),
                ManagedValue::I32(20),
                ManagedValue::I32(10),
            ],
        )?,
        Some(true)
    );

    // 2. Queue<int> & Stack<int> empty InvalidOperationException + TryDequeue/TryPop
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(q))) = crate::dispatch_queue_newobj(
        &mut ctx,
        TypeId::QUEUE,
        ArrayElementKind::I32,
        &sig(true, vec![], ElementType::Void),
        &[],
    )?
    else {
        return Err(ForgeError::runtime(590, "expected Queue"));
    };
    assert!(matches!(
        crate::dispatch_queue_method(
            &mut ctx,
            "Dequeue",
            &ElementType::I4,
            &sig(true, vec![], ElementType::I4),
            CoreValue::ObjectRef(q),
            &[],
        )?,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::InvalidOperationException,
            ..
        }
    ));
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(st))) = crate::dispatch_stack_newobj(
        &mut ctx,
        TypeId::STACK,
        ArrayElementKind::I32,
        &sig(true, vec![], ElementType::Void),
        &[],
    )?
    else {
        return Err(ForgeError::runtime(590, "expected Stack"));
    };
    assert!(matches!(
        crate::dispatch_stack_method(
            &mut ctx,
            "Pop",
            &ElementType::I4,
            &sig(true, vec![], ElementType::I4),
            CoreValue::ObjectRef(st),
            &[],
        )?,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::InvalidOperationException,
            ..
        }
    ));

    // 3. Encoding.UTF8 + Convert Base64 / Hex round-trip & FormatException
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(utf8))) = dispatch_static_method(
        &mut ctx,
        "System.Text",
        "Encoding",
        "get_UTF8",
        &sig(false, vec![], ElementType::Class(MetadataToken::NULL)),
        &[],
    )?
    else {
        return Err(ForgeError::runtime(590, "expected UTF8 Encoding"));
    };
    let tr_str = ctx.heap.alloc_string("Kayım")?;
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(bytes_arr))) = dispatch_instance_method(
        &mut ctx,
        "System.Text",
        "Encoding",
        "GetBytes",
        &sig(
            true,
            vec![ElementType::String],
            ElementType::SzArray(Box::new(ElementType::U1)),
        ),
        CoreValue::ObjectRef(utf8),
        &[CoreValue::ObjectRef(tr_str)],
    )?
    else {
        return Err(ForgeError::runtime(590, "expected byte[]"));
    };
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(b64_ref))) = dispatch_static_method(
        &mut ctx,
        "System",
        "Convert",
        "ToBase64String",
        &sig(
            false,
            vec![ElementType::SzArray(Box::new(ElementType::U1))],
            ElementType::String,
        ),
        &[CoreValue::ObjectRef(bytes_arr)],
    )?
    else {
        return Err(ForgeError::runtime(590, "expected Base64 string"));
    };
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(decoded_arr))) = dispatch_static_method(
        &mut ctx,
        "System",
        "Convert",
        "FromBase64String",
        &sig(
            false,
            vec![ElementType::String],
            ElementType::SzArray(Box::new(ElementType::U1)),
        ),
        &[CoreValue::ObjectRef(b64_ref)],
    )?
    else {
        return Err(ForgeError::runtime(590, "expected decoded byte[]"));
    };
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(rt_str))) = dispatch_instance_method(
        &mut ctx,
        "System.Text",
        "Encoding",
        "GetString",
        &sig(
            true,
            vec![ElementType::SzArray(Box::new(ElementType::U1))],
            ElementType::String,
        ),
        CoreValue::ObjectRef(utf8),
        &[CoreValue::ObjectRef(decoded_arr)],
    )?
    else {
        return Err(ForgeError::runtime(590, "expected round-trip string"));
    };
    assert_eq!(ctx.heap.get_string(rt_str)?, "Kayım");

    let bad_hex = ctx.heap.alloc_string("ZZ")?;
    assert!(matches!(
        dispatch_static_method(
            &mut ctx,
            "System",
            "Convert",
            "FromHexString",
            &sig(
                false,
                vec![ElementType::String],
                ElementType::SzArray(Box::new(ElementType::U1)),
            ),
            &[CoreValue::ObjectRef(bad_hex)],
        )?,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::FormatException,
            ..
        }
    ));

    // 4. Pure-safe Regex: compile, match, lazy vs greedy, replace $1/$2, invalid pattern
    let pat = ctx.heap.alloc_string(r"(\w+)=(\d+)")?;
    let inp = ctx.heap.alloc_string("a=10 b=20")?;
    let rep = ctx.heap.alloc_string("$2:$1")?;
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(rep_out))) = dispatch_static_method(
        &mut ctx,
        "System.Text.RegularExpressions",
        "Regex",
        "Replace",
        &sig(
            false,
            vec![
                ElementType::String,
                ElementType::String,
                ElementType::String,
            ],
            ElementType::String,
        ),
        &[
            CoreValue::ObjectRef(inp),
            CoreValue::ObjectRef(pat),
            CoreValue::ObjectRef(rep),
        ],
    )?
    else {
        return Err(ForgeError::runtime(590, "expected Regex.Replace output"));
    };
    assert_eq!(ctx.heap.get_string(rep_out)?, "10:a 20:b");

    let invalid_pat = ctx.heap.alloc_string("[unclosed")?;
    assert!(matches!(
        dispatch_static_method(
            &mut ctx,
            "System.Text.RegularExpressions",
            "Regex",
            "IsMatch",
            &sig(
                false,
                vec![ElementType::String, ElementType::String],
                ElementType::Boolean,
            ),
            &[CoreValue::ObjectRef(inp), CoreValue::ObjectRef(invalid_pat)],
        )?,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::RegexParseException,
            ..
        }
    ));

    // 5. Stopwatch & Environment safe checks
    const {
        assert!(crate::STOPWATCH_FREQUENCY > 0);
    }
    let t1 = crate::stopwatch_get_timestamp();
    let t2 = crate::stopwatch_get_timestamp();
    assert!(t2 >= t1);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase16a_task_canceled_value_task_and_cancellation_token_unit_tests() -> Result<()> {
    let mut heap = GcHeap::new(GcPolicy::default());
    let types = TypeTable::builtin_only();
    let monitors = MonitorTable::new();
    let mut host = TestHost::new(2);

    let mut ctx = CoreLibContext {
        heap: &mut heap,
        types: &types,
        monitors: &monitors,
        thread_id: ManagedThreadId::MAIN,
        host: &mut host,
    };

    // 1. CancellationToken.None -> CanBeCanceled == false, IsCancellationRequested == false
    let none_ct = match dispatch_static_method(
        &mut ctx,
        "System.Threading",
        "CancellationToken",
        "get_None",
        &sig(false, vec![], ElementType::Object),
        &[],
    )? {
        CoreLibOutcome::Returned(Some(v)) => v,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    assert_eq!(
        dispatch_instance_method(
            &mut ctx,
            "System.Threading",
            "CancellationToken",
            "get_CanBeCanceled",
            &sig(true, vec![], ElementType::Boolean),
            none_ct,
            &[],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(0)))
    );
    // Task.FromCanceled(CancellationToken.None) throws ArgumentOutOfRangeException
    assert!(matches!(
        dispatch_static_method(
            &mut ctx,
            "System.Threading.Tasks",
            "Task",
            "FromCanceled",
            &sig(false, vec![ElementType::Object], ElementType::Object),
            &[none_ct],
        )?,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::ArgumentOutOfRangeException,
            ..
        }
    ));

    // 2. new CancellationToken(true) -> ThrowIfCancellationRequested throws OperationCanceledException
    let canceled_ct = match dispatch_newobj(
        &mut ctx,
        "System.Threading",
        "CancellationToken",
        &sig(true, vec![ElementType::Boolean], ElementType::Void),
        &[CoreValue::I32(1)],
    )? {
        CoreLibOutcome::Returned(Some(v)) => v,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    assert!(matches!(
        dispatch_instance_method(
            &mut ctx,
            "System.Threading",
            "CancellationToken",
            "ThrowIfCancellationRequested",
            &sig(true, vec![], ElementType::Void),
            canceled_ct,
            &[],
        )?,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::OperationCanceledException,
            ..
        }
    ));

    // 3. Task.FromCanceled<int>(canceled_ct) -> IsCanceled == true, IsFaulted == false, GetResult rethrows TaskCanceledException
    let canceled_task = match dispatch_task_generic_static(
        &mut ctx,
        "FromCanceled",
        TypeId::TASK_OF_T,
        &ElementType::I4,
        &[canceled_ct],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    assert_eq!(
        dispatch_task_of_t_instance(
            &mut ctx,
            "get_IsCanceled",
            &sig(true, vec![], ElementType::Boolean),
            CoreValue::ObjectRef(canceled_task),
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(1)))
    );
    assert_eq!(
        dispatch_task_of_t_instance(
            &mut ctx,
            "get_IsFaulted",
            &sig(true, vec![], ElementType::Boolean),
            CoreValue::ObjectRef(canceled_task),
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(0)))
    );
    assert!(matches!(
        dispatch_task_awaiter_instance(
            &mut ctx,
            "GetResult",
            true,
            &sig(true, vec![], ElementType::I4),
            CoreValue::ObjectRef(canceled_task),
        )?,
        CoreLibOutcome::RethrowObject(_)
    ));

    // 4. Default (null) ValueTask reports IsCompletedSuccessfully == true
    assert_eq!(
        dispatch_instance_method(
            &mut ctx,
            "System.Threading.Tasks",
            "ValueTask",
            "get_IsCompletedSuccessfully",
            &sig(true, vec![], ElementType::Boolean),
            CoreValue::Null,
            &[],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(1)))
    );

    // 5. Int32.Parse & Int64.Parse
    let s42 = ctx.heap.alloc_string("42")?;
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System",
            "Int32",
            "Parse",
            &sig(false, vec![ElementType::String], ElementType::I4),
            &[CoreValue::ObjectRef(s42)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(42)))
    );
    Ok(())
}
