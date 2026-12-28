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
    dispatch_dictionary_newobj, dispatch_enumerable_range, dispatch_frozen_dict_method,
    dispatch_frozen_set_method, dispatch_instance_method, dispatch_interpolated_append_generic,
    dispatch_list_method, dispatch_list_newobj, dispatch_memory_extensions_generic,
    dispatch_newobj, dispatch_nullable_instance, dispatch_ordered_dict_method,
    dispatch_ordered_dict_newobj, dispatch_search_values_instance, dispatch_search_values_static,
    dispatch_span_instance, dispatch_span_newobj, dispatch_static_method,
    dispatch_task_awaiter_instance, dispatch_task_generic_static, dispatch_task_of_t_instance,
    format_datetime, format_guid, format_timespan,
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

#[test]
#[allow(clippy::too_many_lines)]
fn phase17b_biginteger_unit_tests() -> Result<()> {
    use crate::ForgeBigInt;

    let map_ex = |e: BuiltInExceptionKind| ForgeError::runtime(599, format!("unexpected {e:?}"));

    // 1. Parse / format & 256-bit+ arithmetic
    let lhs =
        ForgeBigInt::parse("12345678901234567890123456789012345678901234567890").map_err(map_ex)?;
    let rhs =
        ForgeBigInt::parse("98765432109876543210987654321098765432109876543210").map_err(map_ex)?;
    assert_eq!(
        lhs.add(&rhs).to_decimal_string(),
        "111111111011111111101111111110111111111011111111100"
    );
    assert_eq!(
        lhs.sub(&rhs).to_decimal_string(),
        "-86419753208641975320864197532086419753208641975320"
    );
    let prod = lhs.mul(&rhs);
    let (quot, rem) = prod.div_rem(&lhs).map_err(map_ex)?;
    assert_eq!(quot, rhs);
    assert!(rem.is_zero());

    // 2. Knuth Algorithm D multi-limb division with negative operands
    let big_neg = ForgeBigInt::parse("-340282366920938463463374607431768211457").map_err(map_ex)?;
    let divisor = ForgeBigInt::parse("1000000000000000000000003").map_err(map_ex)?;
    let (quot2, rem2) = big_neg.div_rem(&divisor).map_err(map_ex)?;
    assert_eq!(quot2.mul(&divisor).add(&rem2), big_neg);
    assert_eq!(quot2.sign, -1);
    assert_eq!(rem2.sign, -1);
    assert_eq!(
        big_neg.div(&ForgeBigInt::zero()),
        Err(BuiltInExceptionKind::DivideByZeroException)
    );

    // 3. Pow, ModPow (RSA-style), and GCD
    let pow2_256 = ForgeBigInt::from_i32(2).pow(256).map_err(map_ex)?;
    assert_eq!(
        pow2_256.to_decimal_string(),
        "115792089237316195423570985008687907853269984665640564039457584007913129639936"
    );
    assert!(pow2_256.is_power_of_two());
    assert_eq!(
        ForgeBigInt::from_i32(2).pow(-1),
        Err(BuiltInExceptionKind::ArgumentOutOfRangeException)
    );

    // RSA round-trip: p = 1000000007, q = 1000000009, e = 65537
    let prime_p = ForgeBigInt::from_i64(1_000_000_007);
    let prime_q = ForgeBigInt::from_i64(1_000_000_009);
    let modulus = prime_p.mul(&prime_q);
    let phi = prime_p
        .sub(&ForgeBigInt::one())
        .mul(&prime_q.sub(&ForgeBigInt::one()));
    let pub_exp = ForgeBigInt::from_i64(65_537);
    assert_eq!(pub_exp.gcd(&phi), ForgeBigInt::one());
    // Modular inverse via Euler/Fermat check: m^(phi) mod n == 1 for gcd(m, n) == 1
    let msg = ForgeBigInt::from_i64(42_424_242);
    assert_eq!(
        msg.mod_pow(&phi, &modulus).map_err(map_ex)?,
        ForgeBigInt::one()
    );
    assert_eq!(
        msg.mod_pow(&ForgeBigInt::zero(), &ForgeBigInt::one())
            .map_err(map_ex)?,
        ForgeBigInt::zero()
    );

    // 4. Two's-complement ToByteArray round-trips across sign boundaries
    for &val in &[
        0i64,
        1,
        127,
        128,
        255,
        256,
        32767,
        32768,
        -1,
        -127,
        -128,
        -129,
        -255,
        -256,
        -32768,
        -32769,
        i64::MAX,
        i64::MIN,
    ] {
        let bi = ForgeBigInt::from_i64(val);
        let bytes = bi.to_signed_bytes_le();
        let rt = ForgeBigInt::from_signed_bytes_le(&bytes);
        assert_eq!(rt, bi, "ToByteArray round-trip failed for {val}: {bytes:?}");
    }
    assert_eq!(ForgeBigInt::zero().to_signed_bytes_le(), vec![0x00]);
    assert_eq!(
        ForgeBigInt::from_i32(128).to_signed_bytes_le(),
        vec![0x80, 0x00]
    );
    assert_eq!(ForgeBigInt::from_i32(-1).to_signed_bytes_le(), vec![0xFF]);
    assert_eq!(ForgeBigInt::from_i32(-128).to_signed_bytes_le(), vec![0x80]);
    assert_eq!(
        ForgeBigInt::from_i32(-129).to_signed_bytes_le(),
        vec![0x7F, 0xFF]
    );

    // 5. Bitwise ops including negative arithmetic right shift
    assert_eq!(ForgeBigInt::from_i32(-1).shr(1), ForgeBigInt::from_i32(-1));
    assert_eq!(ForgeBigInt::from_i32(-3).shr(1), ForgeBigInt::from_i32(-2));
    assert_eq!(ForgeBigInt::from_i32(-4).shr(1), ForgeBigInt::from_i32(-2));
    assert_eq!(ForgeBigInt::from_i32(-3).shl(2), ForgeBigInt::from_i32(-12));
    assert_eq!(
        ForgeBigInt::from_i32(-5).bitand(&ForgeBigInt::from_i32(3)),
        ForgeBigInt::from_i32(3)
    );
    assert_eq!(
        ForgeBigInt::from_i32(-5).bitor(&ForgeBigInt::from_i32(3)),
        ForgeBigInt::from_i32(-5)
    );
    assert_eq!(
        ForgeBigInt::from_i32(-5).bitxor(&ForgeBigInt::from_i32(3)),
        ForgeBigInt::from_i32(-8)
    );
    assert!(ForgeBigInt::parse("not-a-number").is_err());
    Ok(())
}

#[test]
fn phase17b_sha256_hmac_and_fixed_time_equals_vectors() {
    use crate::encoding::encode_hex_upper;
    use crate::{fixed_time_equals, hmac_sha256, sha256};

    // NIST FIPS 180-4 SHA-256 test vectors
    assert_eq!(
        encode_hex_upper(&sha256(b"")),
        "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
    );
    assert_eq!(
        encode_hex_upper(&sha256(b"abc")),
        "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
    );
    assert_eq!(
        encode_hex_upper(&sha256(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "248D6A61D20638B8E5C026930C3E6039A33CE45964FF2167F6ECEDD419DB06C1"
    );

    // RFC 4231 HMAC-SHA256 Test Case 1 & Test Case 2 & Test Case 6 (key > 64 bytes)
    let key1 = [0x0Bu8; 20];
    assert_eq!(
        encode_hex_upper(&hmac_sha256(&key1, b"Hi There")),
        "B0344C61D8DB38535CA8AFCEAF0BF12B881DC200C9833DA726E9376C2E32CFF7"
    );
    assert_eq!(
        encode_hex_upper(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5BDCC146BF60754E6A042426089575C75A003F089D2739839DEC58B964EC3843"
    );
    let key6 = [0xAAu8; 131];
    assert_eq!(
        encode_hex_upper(&hmac_sha256(
            &key6,
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "60E431591EE0B67F0D8A26AACBF5B77F8E0BC6213728C5140546040F0EE37F54"
    );

    // CryptographicOperations.FixedTimeEquals
    assert!(fixed_time_equals(b"secret-tag", b"secret-tag"));
    assert!(!fixed_time_equals(b"secret-tag", b"secret-tah"));
    assert!(!fixed_time_equals(b"short", b"longer"));
}

#[test]
fn phase17b_rfc1951_deflate_and_rfc1952_gzip_unit_tests() -> Result<()> {
    use crate::encoding::decode_base64;
    use crate::{crc32, deflate_raw, gzip_compress, gzip_decompress, inflate_raw};

    let map_str = |e: String| ForgeError::runtime(599, e);

    // IEEE 802.3 CRC-32 standard check value
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);

    // Empty round-trip
    let empty_def = deflate_raw(b"");
    assert_eq!(empty_def, vec![0x03, 0x00]);
    assert_eq!(inflate_raw(&empty_def).map_err(map_str)?, b"");
    let empty_gz = gzip_compress(b"");
    assert_eq!(gzip_decompress(&empty_gz).map_err(map_str)?, b"");

    // Repetitive + multi-byte UTF-8 Turkish text round-trip and actual compression
    let payload = "FORGE Kayım! Türkçe UTF-8 sıkıştırma testi. ".repeat(40);
    let def = deflate_raw(payload.as_bytes());
    assert!(
        def.len() < payload.len() / 4,
        "LZ77+FixedHuffman should compress repetitive payload tightly: {} vs {}",
        def.len(),
        payload.len()
    );
    assert_eq!(inflate_raw(&def).map_err(map_str)?, payload.as_bytes());

    let gz = gzip_compress(payload.as_bytes());
    assert_eq!(gzip_decompress(&gz).map_err(map_str)?, payload.as_bytes());

    // Stored block (BTYPE=0) decompression check: BFINAL=1, BTYPE=00, LEN=5, NLEN=!5, "hello"
    let stored = [0x01, 0x05, 0x00, 0xFA, 0xFF, b'h', b'e', b'l', b'l', b'o'];
    assert_eq!(inflate_raw(&stored).map_err(map_str)?, b"hello");

    // Real .NET 10 dynamic Huffman (BTYPE=2) GZip Base64 payload!
    let dotnet_dynamic_b64 = "H4sIAAAAAAAEAK3WXUoDMRDA8avkAguZybfQF8EP8EHxAsvYpjawuy12W1zx8Cru5AKZt0Dg/zS/ZO6fXx/u1MuBzllBuFW7ZaKxbNXjZb8faVLX/FH2ZUtzOU7qRMtwpN2NKnMeO91dabjkje7m/DlvaDgdqH/LM/XvNI7U7/Lwe86ncxmOU//1d/FESxl7DWis8yEm9f2fgjVlQnsL11aw7S2ztgCgPWY5ZmN7zHEsuvaYX2OI2B4LHHOpPRY5lnx7LPGUGSMwsrrOrAQAFmC1AAFgA9YKIABWYKOAAmAGDgQYADtwTsABMASXBCAAS/AoIAGYgvcCFIAtBC1gAXV9cwUsIFsIQeI7YAsRBCwgW4hOwAKyhRgFLCBbSChgAdlC8gIWsP4KAi2WYARYYYUgoMroui8IqDLsAJyAKoN1YxBQZUxdGSTWLHaAXkCVcXVpaFD1Ax3Nm6QZCwAA";
    let dotnet_bytes = decode_base64(dotnet_dynamic_b64)
        .ok_or_else(|| ForgeError::runtime(599, "invalid base64"))?;
    assert_eq!(
        (dotnet_bytes[10] >> 1) & 3,
        2,
        "must be dynamic Huffman BTYPE=2"
    );
    let decoded = gzip_decompress(&dotnet_bytes).map_err(map_str)?;
    let decoded_str = std::str::from_utf8(&decoded)
        .map_err(|e| ForgeError::runtime(599, format!("invalid utf8: {e}")))?;
    assert!(decoded_str.starts_with("FORGE Phase 17B dynamic Huffman verification payload: "));
    assert_eq!(decoded.len(), 2841);

    // Corrupt CRC32 and corrupt magic header must error cleanly
    let mut bad_crc = gz.clone();
    let last = bad_crc.len() - 5;
    bad_crc[last] ^= 0xFF;
    assert!(gzip_decompress(&bad_crc).is_err());

    let bad_magic = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
        0x0F, 0x10, 0x11,
    ];
    assert!(gzip_decompress(&bad_magic).is_err());
    Ok(())
}

#[test]
fn uri_rfc3986_parsing_escaping_and_7bit_varint() -> Result<()> {
    use crate::{encode_7bit_uint, escape_data_string, parse_uri, unescape_data_string};

    let map_str = |e: String| ForgeError::runtime(599, e);

    let parsed = parse_uri("https://EXAMPLE.COM:443/a/b/../c?k=v%201#frag", 1).map_err(map_str)?;
    assert!(parsed.is_absolute);
    assert_eq!(parsed.scheme, "https");
    assert_eq!(parsed.host, "example.com");
    assert_eq!(parsed.port, 443);
    assert!(parsed.is_default_port);
    assert_eq!(parsed.absolute_path, "/a/c");
    assert_eq!(parsed.query, "?k=v%201");
    assert_eq!(parsed.fragment, "#frag");
    assert_eq!(parsed.absolute_uri, "https://example.com/a/c?k=v%201#frag");

    let custom = parse_uri("http://127.0.0.1:8080/health", 1).map_err(map_str)?;
    assert_eq!(custom.port, 8080);
    assert!(!custom.is_default_port);
    assert_eq!(custom.absolute_uri, "http://127.0.0.1:8080/health");

    let rel = parse_uri("/items/42", 2).map_err(map_str)?;
    assert!(!rel.is_absolute);
    assert_eq!(rel.original_string, "/items/42");

    assert!(parse_uri("not a valid uri", 1).is_err());
    assert!(parse_uri("http://example.com:70000/", 1).is_err());

    let raw = "hello world & Kayım=100%~_.-";
    let esc = escape_data_string(raw);
    assert_eq!(esc, "hello%20world%20%26%20Kay%C4%B1m%3D100%25~_.-");
    assert_eq!(unescape_data_string(&esc), raw);

    let mut v1 = Vec::new();
    encode_7bit_uint(0, &mut v1);
    assert_eq!(v1, vec![0x00]);
    let mut v2 = Vec::new();
    encode_7bit_uint(127, &mut v2);
    assert_eq!(v2, vec![0x7F]);
    let mut v3 = Vec::new();
    encode_7bit_uint(128, &mut v3);
    assert_eq!(v3, vec![0x80, 0x01]);
    let mut v4 = Vec::new();
    encode_7bit_uint(16_384, &mut v4);
    assert_eq!(v4, vec![0x80, 0x80, 0x01]);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase21c_bit_operations_corelib_semantics() -> Result<()> {
    let mut heap = GcHeap::new(GcPolicy::default());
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

    let call = |ctx: &mut CoreLibContext<'_>,
                name: &str,
                params: Vec<ElementType>,
                ret: ElementType,
                args: &[CoreValue]|
     -> Result<CoreLibOutcome> {
        let method_sig = sig(false, params, ret);
        dispatch_static_method(
            ctx,
            "System.Numerics",
            "BitOperations",
            name,
            &method_sig,
            args,
        )
    };

    // PopCount
    assert_eq!(
        call(
            &mut ctx,
            "PopCount",
            vec![ElementType::U4],
            ElementType::I4,
            &[CoreValue::I32(0)]
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(0)))
    );
    assert_eq!(
        call(
            &mut ctx,
            "PopCount",
            vec![ElementType::U4],
            ElementType::I4,
            &[CoreValue::I32(u32::MAX.cast_signed())]
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(32)))
    );
    assert_eq!(
        call(
            &mut ctx,
            "PopCount",
            vec![ElementType::U8],
            ElementType::I4,
            &[CoreValue::I64(u64::MAX.cast_signed())]
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(64)))
    );

    // LeadingZeroCount & TrailingZeroCount
    assert_eq!(
        call(
            &mut ctx,
            "LeadingZeroCount",
            vec![ElementType::U4],
            ElementType::I4,
            &[CoreValue::I32(0)]
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(32)))
    );
    assert_eq!(
        call(
            &mut ctx,
            "LeadingZeroCount",
            vec![ElementType::U8],
            ElementType::I4,
            &[CoreValue::I64(0)]
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(64)))
    );
    assert_eq!(
        call(
            &mut ctx,
            "TrailingZeroCount",
            vec![ElementType::I4],
            ElementType::I4,
            &[CoreValue::I32(i32::MIN)]
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(31)))
    );
    assert_eq!(
        call(
            &mut ctx,
            "TrailingZeroCount",
            vec![ElementType::I8],
            ElementType::I4,
            &[CoreValue::I64(i64::MIN)]
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(63)))
    );

    // RotateLeft & RotateRight (including negative & > width offsets)
    assert_eq!(
        call(
            &mut ctx,
            "RotateLeft",
            vec![ElementType::U4, ElementType::I4],
            ElementType::U4,
            &[
                CoreValue::I32(0x8000_0001u32.cast_signed()),
                CoreValue::I32(1)
            ]
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(3)))
    );
    assert_eq!(
        call(
            &mut ctx,
            "RotateRight",
            vec![ElementType::U4, ElementType::I4],
            ElementType::U4,
            &[CoreValue::I32(1), CoreValue::I32(1)]
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(0x8000_0000u32.cast_signed())))
    );
    assert_eq!(
        call(
            &mut ctx,
            "RotateLeft",
            vec![ElementType::U8, ElementType::I4],
            ElementType::U8,
            &[CoreValue::I64(1), CoreValue::I32(-1)]
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I64(i64::MIN)))
    );

    // IsPow2 (signed vs unsigned edge cases)
    assert_eq!(
        call(
            &mut ctx,
            "IsPow2",
            vec![ElementType::I4],
            ElementType::Boolean,
            &[CoreValue::I32(i32::MIN)]
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(0)))
    );
    assert_eq!(
        call(
            &mut ctx,
            "IsPow2",
            vec![ElementType::U4],
            ElementType::Boolean,
            &[CoreValue::I32(i32::MIN)]
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(1)))
    );
    assert_eq!(
        call(
            &mut ctx,
            "IsPow2",
            vec![ElementType::I8],
            ElementType::Boolean,
            &[CoreValue::I64(i64::MIN)]
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(0)))
    );
    assert_eq!(
        call(
            &mut ctx,
            "IsPow2",
            vec![ElementType::U8],
            ElementType::Boolean,
            &[CoreValue::I64(i64::MIN)]
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(1)))
    );

    // Log2 (0 -> 0 matching .NET 10!)
    assert_eq!(
        call(
            &mut ctx,
            "Log2",
            vec![ElementType::U4],
            ElementType::I4,
            &[CoreValue::I32(0)]
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(0)))
    );
    assert_eq!(
        call(
            &mut ctx,
            "Log2",
            vec![ElementType::U4],
            ElementType::I4,
            &[CoreValue::I32(u32::MAX.cast_signed())]
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(31)))
    );
    assert_eq!(
        call(
            &mut ctx,
            "Log2",
            vec![ElementType::U8],
            ElementType::I4,
            &[CoreValue::I64(0)]
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(0)))
    );
    assert_eq!(
        call(
            &mut ctx,
            "Log2",
            vec![ElementType::U8],
            ElementType::I4,
            &[CoreValue::I64(u64::MAX.cast_signed())]
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(63)))
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase23a_index_range_memory_pool_and_immutable_unit_tests() -> Result<()> {
    let mut heap = GcHeap::new(GcPolicy::default());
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

    // 1. Index & Range: negative index throws, GetOffset
    let bad_idx = dispatch_newobj(
        &mut ctx,
        "System",
        "Index",
        &sig(
            true,
            vec![ElementType::I4, ElementType::Boolean],
            ElementType::Void,
        ),
        &[CoreValue::I32(-1), CoreValue::I32(0)],
    )?;
    assert_eq!(
        bad_idx,
        CoreLibOutcome::throw(BuiltInExceptionKind::ArgumentOutOfRangeException)
    );

    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(idx_ref))) = dispatch_static_method(
        &mut ctx,
        "System",
        "Index",
        "FromEnd",
        &sig(false, vec![ElementType::I4], ElementType::Object),
        &[CoreValue::I32(2)],
    )?
    else {
        return Err(ForgeError::runtime(590, "expected Index object"));
    };
    let off = dispatch_instance_method(
        &mut ctx,
        "System",
        "Index",
        "GetOffset",
        &sig(true, vec![ElementType::I4], ElementType::I4),
        CoreValue::ObjectRef(idx_ref),
        &[CoreValue::I32(10)],
    )?;
    assert_eq!(off, CoreLibOutcome::Returned(Some(CoreValue::I32(8))));

    // 2. ArrayPool<int> Rent/Return(clearArray: true) reuse & GC tracing across forced collect()
    let pool_ref = ctx
        .heap
        .alloc_array_pool(TypeId::ARRAY_POOL_OF_T, ArrayElementKind::I32)?;
    let rent_sig = sig(true, vec![ElementType::I4], ElementType::Object);
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr1))) =
        crate::dispatch_array_pool_instance(
            &mut ctx,
            "Rent",
            &rent_sig,
            CoreValue::ObjectRef(pool_ref),
            &[CoreValue::I32(20)],
        )?
    else {
        return Err(ForgeError::runtime(590, "expected rented array"));
    };
    assert_eq!(ctx.heap.array_info(arr1)?.1, 32);
    ctx.heap
        .set_array_element(arr1, 0, ManagedValue::I32(999))?;
    ctx.heap
        .set_array_element(arr1, 19, ManagedValue::I32(888))?;

    let return_sig = sig(
        true,
        vec![ElementType::Object, ElementType::Boolean],
        ElementType::Void,
    );
    assert_eq!(
        crate::dispatch_array_pool_instance(
            &mut ctx,
            "Return",
            &return_sig,
            CoreValue::ObjectRef(pool_ref),
            &[CoreValue::ObjectRef(arr1), CoreValue::I32(1)],
        )?,
        CoreLibOutcome::Returned(None)
    );

    // Force GC with only `pool_ref` rooted: pooled array must survive!
    let _ = ctx.heap.collect(&[pool_ref])?;
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr2))) =
        crate::dispatch_array_pool_instance(
            &mut ctx,
            "Rent",
            &rent_sig,
            CoreValue::ObjectRef(pool_ref),
            &[CoreValue::I32(20)],
        )?
    else {
        return Err(ForgeError::runtime(590, "expected re-rented array"));
    };
    assert_eq!(arr1, arr2, "ArrayPool should reuse returned bucket array");
    assert_eq!(
        ctx.heap.get_array_element(arr2, 0)?.1,
        ManagedValue::I32(0),
        "clearArray=true must zero element 0"
    );
    assert_eq!(
        ctx.heap.get_array_element(arr2, 19)?.1,
        ManagedValue::I32(0),
        "clearArray=true must zero element 19"
    );

    // 3. ReadOnlyMemory<char>.ToString() across forced GC cycle
    let str_ref = ctx.heap.alloc_string("ForgeCLR-23A")?;
    let ro_mem = ctx.heap.alloc_memory(
        TypeId::READONLY_MEMORY_OF_T,
        true,
        ArrayElementKind::I32,
        forge_gc::SpanBacking::String(str_ref),
        5,
        3,
    )?;
    let _ = ctx.heap.collect(&[ro_mem])?;
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(s_out))) =
        crate::dispatch_memory_instance(
            &mut ctx,
            TypeId::READONLY_MEMORY_OF_T,
            true,
            TypeId::READONLY_SPAN_OF_T,
            &ElementType::Char,
            ArrayElementKind::I32,
            "ToString",
            &sig(true, vec![], ElementType::String),
            CoreValue::ObjectRef(ro_mem),
            &[],
        )?
    else {
        return Err(ForgeError::runtime(
            590,
            "expected ReadOnlyMemory<char>.ToString() string",
        ));
    };
    assert_eq!(ctx.heap.get_string(s_out)?, "CLR");

    // 4. ImmutableList snapshot isolation across Add/SetItem + GC cycle
    let il0 = ctx.heap.alloc_immutable_list(
        TypeId::IMMUTABLE_LIST_OF_T,
        ArrayElementKind::I32,
        vec![],
    )?;
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(il1))) =
        crate::dispatch_immutable_list_instance(
            &mut ctx,
            TypeId::IMMUTABLE_LIST_OF_T,
            TypeId::IMMUTABLE_LIST_BUILDER,
            TypeId::IMMUTABLE_LIST_ENUMERATOR,
            &ElementType::I4,
            "Add",
            &sig(true, vec![ElementType::I4], ElementType::Object),
            CoreValue::ObjectRef(il0),
            &[CoreValue::I32(10)],
        )?
    else {
        return Err(ForgeError::runtime(590, "expected ImmutableList"));
    };
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(il2))) =
        crate::dispatch_immutable_list_instance(
            &mut ctx,
            TypeId::IMMUTABLE_LIST_OF_T,
            TypeId::IMMUTABLE_LIST_BUILDER,
            TypeId::IMMUTABLE_LIST_ENUMERATOR,
            &ElementType::I4,
            "SetItem",
            &sig(
                true,
                vec![ElementType::I4, ElementType::I4],
                ElementType::Object,
            ),
            CoreValue::ObjectRef(il1),
            &[CoreValue::I32(0), CoreValue::I32(99)],
        )?
    else {
        return Err(ForgeError::runtime(590, "expected ImmutableList"));
    };
    let _ = ctx.heap.collect(&[il0, il1, il2])?;
    assert_eq!(ctx.heap.immutable_list_info(il0)?.2, &[]);
    assert_eq!(
        ctx.heap.immutable_list_info(il1)?.2,
        &[ManagedValue::I32(10)]
    );
    assert_eq!(
        ctx.heap.immutable_list_info(il2)?.2,
        &[ManagedValue::I32(99)]
    );
    Ok(())
}

#[test]
fn phase23c_dateonly_timeonly_datetimeoffset_edge_cases() -> Result<()> {
    let err = |m: &str| ForgeError::runtime(590, m);
    // 1. DateOnly leap years, month clamping, DayOfWeek/DayOfYear, ISO-8601 parse/format
    let leap = crate::date_to_day_number(2024, 2, 29).ok_or_else(|| err("2024-02-29 valid"))?;
    assert!(crate::date_to_day_number(2023, 2, 29).is_none());
    assert!(crate::date_to_day_number(1900, 2, 29).is_none());
    assert!(crate::date_to_day_number(2000, 2, 29).is_some());
    assert_eq!(crate::format_dateonly(leap, Some("O")), "2024-02-29");
    assert_eq!(crate::format_dateonly(leap, None), "02/29/2024");
    assert_eq!(crate::parse_dateonly("2024-02-29"), Some(leap));
    assert_eq!(crate::parse_dateonly("2023-02-29"), None);
    let next_yr = crate::dateonly_add_months(leap, 12).ok_or_else(|| err("AddYears(1)"))?;
    assert_eq!(crate::format_dateonly(next_yr, Some("O")), "2025-02-28");
    assert_eq!(
        crate::date_to_day_number(9999, 12, 31),
        Some(crate::MAX_DATEONLY_DAY_NUMBER)
    );
    assert_eq!(
        crate::date_to_day_number(1, 1, 1),
        Some(crate::MIN_DATEONLY_DAY_NUMBER)
    );

    // 2. TimeOnly IsBetween normal & midnight wrap-around + Add wrap-around
    let t22 = crate::time_to_ticks(22, 0, 0, 0, 0).ok_or_else(|| err("22:00"))?;
    let t23_30 = crate::time_to_ticks(23, 30, 0, 0, 0).ok_or_else(|| err("23:30"))?;
    let t00 = crate::time_to_ticks(0, 0, 0, 0, 0).ok_or_else(|| err("00:00"))?;
    let t06 = crate::time_to_ticks(6, 0, 0, 0, 0).ok_or_else(|| err("06:00"))?;
    let t12 = crate::time_to_ticks(12, 0, 0, 0, 0).ok_or_else(|| err("12:00"))?;
    assert!(crate::timeonly_is_between(t22, t22, t06));
    assert!(crate::timeonly_is_between(t23_30, t22, t06));
    assert!(crate::timeonly_is_between(t00, t22, t06));
    assert!(!crate::timeonly_is_between(t06, t22, t06));
    assert!(!crate::timeonly_is_between(t12, t22, t06));
    assert!(!crate::timeonly_is_between(t12, t12, t12));

    let (wrapped, days) = crate::timeonly_add_ticks(t23_30, 3 * 36_000_000_000);
    assert_eq!(days, 1);
    assert_eq!(
        crate::format_timeonly(wrapped, Some("HH:mm:ss")),
        "02:30:00"
    );
    let (wrapped_back, days_back) = crate::timeonly_add_ticks(t00, -600_000_000);
    assert_eq!(days_back, -1);
    assert_eq!(
        crate::format_timeonly(wrapped_back, Some("HH:mm:ss")),
        "23:59:00"
    );
    assert_eq!(crate::parse_timeonly("23:30:00"), Some(t23_30));
    assert_eq!(crate::parse_timeonly("24:00:00"), None);

    // 3. DateTimeOffset offset validation, UTC-instant equality, ISO-8601 parse/format
    let (u1, o1) =
        crate::parse_datetime_offset("2025-11-05T08:15:30Z").ok_or_else(|| err("Z parse"))?;
    let (u2, o2) = crate::parse_datetime_offset("2025-11-05T11:15:30+03:00")
        .ok_or_else(|| err("+03:00 parse"))?;
    let (u3, o3) = crate::parse_datetime_offset("2025-11-05T03:15:30-05:00")
        .ok_or_else(|| err("-05:00 parse"))?;
    assert_eq!(u1, u2);
    assert_eq!(u2, u3);
    assert_eq!((o1, o2, o3), (0, 180, -300));
    assert_eq!(
        crate::format_datetime_offset(u2, o2, Some("O")),
        "2025-11-05T11:15:30.0000000+03:00"
    );
    assert_eq!(
        crate::validate_offset_ticks(15 * 36_000_000_000),
        Err(BuiltInExceptionKind::ArgumentOutOfRangeException)
    );
    assert_eq!(
        crate::validate_offset_ticks(10_000_000),
        Err(BuiltInExceptionKind::ArgumentException)
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase25a_zip_pkware_roundtrip_and_invalid_data_rejection() -> Result<()> {
    // 1. Round-trip Deflate, Stored, empty, UTF-8 filename, and binary payloads.
    let text_payload = "FORGE Phase 25A PKWARE ZIP — Türkçe UTF-8: şğiüöç ŞĞİÜÖÇ!\n".repeat(16);
    let binary_payload: Vec<u8> = (0u8..=255u8).collect();
    let (crc_def, len_def, comp_def) = crate::encode_zip_entry_payload(8, text_payload.as_bytes());
    let (crc_sto, len_sto, comp_sto) = crate::encode_zip_entry_payload(0, &binary_payload);
    let (crc_emp, len_emp, comp_emp) = crate::encode_zip_entry_payload(8, &[]);

    assert!(
        comp_def.len() < text_payload.len(),
        "Deflate entry should compress repetitive text"
    );
    assert_eq!(comp_sto, binary_payload);

    let archive_bytes = crate::serialize_zip_archive(&[
        crate::ZipWriteEntry {
            full_name: "docs/türkçe.txt",
            compression_method: 8,
            crc32: crc_def,
            uncompressed_length: len_def,
            compressed_data: &comp_def,
        },
        crate::ZipWriteEntry {
            full_name: "bin/raw.dat",
            compression_method: 0,
            crc32: crc_sto,
            uncompressed_length: len_sto,
            compressed_data: &comp_sto,
        },
        crate::ZipWriteEntry {
            full_name: "empty.txt",
            compression_method: 8,
            crc32: crc_emp,
            uncompressed_length: len_emp,
            compressed_data: &comp_emp,
        },
    ])
    .map_err(|e| ForgeError::runtime(590, e))?;

    let parsed =
        crate::parse_zip_archive(&archive_bytes).map_err(|e| ForgeError::runtime(590, e))?;
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed[0].full_name, "docs/türkçe.txt");
    assert_eq!(parsed[0].crc32, crc_def);
    assert_eq!(parsed[1].full_name, "bin/raw.dat");
    assert_eq!(parsed[1].compression_method, 0);
    assert_eq!(parsed[2].full_name, "empty.txt");
    assert_eq!(parsed[2].uncompressed_length, 0);

    let out0 = crate::decompress_zip_entry(
        parsed[0].compression_method,
        &parsed[0].compressed_data,
        parsed[0].uncompressed_length,
        parsed[0].crc32,
    )
    .map_err(|e| ForgeError::runtime(590, e))?;
    assert_eq!(out0, text_payload.as_bytes());

    let out1 = crate::decompress_zip_entry(
        parsed[1].compression_method,
        &parsed[1].compressed_data,
        parsed[1].uncompressed_length,
        parsed[1].crc32,
    )
    .map_err(|e| ForgeError::runtime(590, e))?;
    assert_eq!(out1, binary_payload);

    let out2 = crate::decompress_zip_entry(
        parsed[2].compression_method,
        &parsed[2].compressed_data,
        parsed[2].uncompressed_length,
        parsed[2].crc32,
    )
    .map_err(|e| ForgeError::runtime(590, e))?;
    assert_eq!(out2, Vec::<u8>::new());

    // 2. Reject invalid ZIP inputs and CRC/DEFLATE corruption cleanly.
    assert!(crate::parse_zip_archive(b"not-a-zip").is_err());
    assert!(crate::parse_zip_archive(&archive_bytes[..archive_bytes.len() - 4]).is_err());
    assert!(
        crate::decompress_zip_entry(
            parsed[0].compression_method,
            &parsed[0].compressed_data,
            parsed[0].uncompressed_length,
            parsed[0].crc32 ^ 0xFFFF_FFFF,
        )
        .is_err()
    );
    assert!(
        crate::decompress_zip_entry(
            99,
            &parsed[0].compressed_data,
            parsed[0].uncompressed_length,
            parsed[0].crc32,
        )
        .is_err()
    );
    assert!(
        crate::decompress_zip_entry(
            8,
            &[0xFF, 0xFF, 0xFF, 0xFF],
            parsed[0].uncompressed_length,
            parsed[0].crc32,
        )
        .is_err()
    );

    // 3. CoreLib ZipArchive constructor rejects corrupt bytes with InvalidDataException.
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
    let bad_ms = ctx
        .heap
        .alloc_memory_stream(b"corrupt-zip-data-0123456789".to_vec(), false)?;
    let res = dispatch_newobj(
        &mut ctx,
        "System.IO.Compression",
        "ZipArchive",
        &sig(
            true,
            vec![ElementType::Class(MetadataToken::NULL)],
            ElementType::Void,
        ),
        &[CoreValue::ObjectRef(bad_ms)],
    )?;
    assert!(matches!(
        res,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::InvalidDataException,
            ..
        }
    ));
    Ok(())
}

fn to_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase25c_crypto_nist_rfc_vectors() {
    // FIPS 180-4 SHA-384 vectors
    assert_eq!(
        to_hex_lower(&crate::sha384(b"")),
        "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
    );
    assert_eq!(
        to_hex_lower(&crate::sha384(b"abc")),
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
    );
    assert_eq!(
        to_hex_lower(&crate::sha384(
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
        )),
        "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"
    );

    // FIPS 180-4 SHA-512 vectors
    assert_eq!(
        to_hex_lower(&crate::sha512(b"")),
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
    );
    assert_eq!(
        to_hex_lower(&crate::sha512(b"abc")),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
    assert_eq!(
        to_hex_lower(&crate::sha512(
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
        )),
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
    );

    // RFC 4231 Test Case 2 (key = "Jefe", data = "what do ya want for nothing?")
    assert_eq!(
        to_hex_lower(&crate::hmac_sha384(
            b"Jefe",
            b"what do ya want for nothing?"
        )),
        "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"
    );
    assert_eq!(
        to_hex_lower(&crate::hmac_sha512(
            b"Jefe",
            b"what do ya want for nothing?"
        )),
        "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
    );
    // RFC 4231 Test Case 6 (131-byte key > 128-byte block size)
    let long_key = [0xAAu8; 131];
    assert_eq!(
        to_hex_lower(&crate::hmac_sha512(
            &long_key,
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"
    );

    // PBKDF2-HMAC-SHA256 (password="password", salt="salt", c=1, dkLen=32)
    assert_eq!(
        to_hex_lower(&crate::pbkdf2(
            crate::CryptoHashKind::Sha256,
            b"password",
            b"salt",
            1,
            32
        )),
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
    );
    // PBKDF2-HMAC-SHA512 (password="password", salt="salt", c=2, dkLen=64)
    assert_eq!(
        to_hex_lower(&crate::pbkdf2(
            crate::CryptoHashKind::Sha512,
            b"password",
            b"salt",
            2,
            64
        )),
        "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53cf76cab2868a39b9f7840edce4fef5a82be67335c77a6068e04112754f27ccf4e"
    );

    // RFC 5869 Test Case 1 (HKDF-SHA256)
    let ikm = [0x0Bu8; 22];
    let salt = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
    ];
    let info = [0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9];
    let prk = crate::hkdf_extract(crate::CryptoHashKind::Sha256, &ikm, Some(&salt));
    assert_eq!(
        to_hex_lower(&prk),
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    );
    let okm = crate::hkdf_derive_key(
        crate::CryptoHashKind::Sha256,
        &ikm,
        42,
        Some(&salt),
        Some(&info),
    );
    assert!(okm.is_ok());
    if let Ok(okm) = okm {
        assert_eq!(
            to_hex_lower(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }
    // RFC 5869 Test Case 3 (zero-length salt & info)
    let okm3 = crate::hkdf_derive_key(crate::CryptoHashKind::Sha256, &ikm, 42, None, None);
    assert!(okm3.is_ok());
    if let Ok(okm3) = okm3 {
        assert_eq!(
            to_hex_lower(&okm3),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );
    }
}

#[test]
fn phase25c_numerics_complex_vectors_matrix_quaternion() {
    // Complex
    let c = crate::ForgeComplex::new(3.0, 4.0);
    assert!((c.abs() - 5.0).abs() < 1e-12);
    assert!((c.conjugate().imag + 4.0).abs() < 1e-12);
    let sq = c.sqrt();
    let back = sq.mul(sq);
    assert!((back.real - 3.0).abs() < 1e-12 && (back.imag - 4.0).abs() < 1e-12);
    let recip = c.reciprocal();
    let prod = c.mul(recip);
    assert!((prod.real - 1.0).abs() < 1e-12 && prod.imag.abs() < 1e-12);
    let exp_ln = c.ln().exp();
    assert!((exp_ln.real - 3.0).abs() < 1e-12 && (exp_ln.imag - 4.0).abs() < 1e-12);

    // Vector3 Cross / Normalize / Reflect
    let vx = crate::ForgeVec3::new(1.0, 0.0, 0.0);
    let vy = crate::ForgeVec3::new(0.0, 1.0, 0.0);
    let vz = vx.cross(vy);
    assert!((vz.z - 1.0).abs() < 1e-6);
    let refl = crate::ForgeVec3::new(1.0, -1.0, 0.0).reflect(vy);
    assert!((refl.x - 1.0).abs() < 1e-6 && (refl.y - 1.0).abs() < 1e-6);

    // Matrix4x4 TRS + Invert + Transform
    let m = crate::ForgeMat4::create_scale(2.0, 3.0, 4.0)
        .multiply(&crate::ForgeMat4::create_rotation_z(
            core::f32::consts::FRAC_PI_2,
        ))
        .multiply(&crate::ForgeMat4::create_translation(10.0, 20.0, 30.0));
    assert!((m.determinant() - 24.0).abs() < 1e-4);
    let inv_opt = m.invert();
    assert!(inv_opt.is_some());
    if let Some(inv) = inv_opt {
        let id = m.multiply(&inv);
        for r in 0..4 {
            for col in 0..4 {
                let expected = if r == col { 1.0 } else { 0.0 };
                assert!((id.m[r * 4 + col] - expected).abs() < 1e-4);
            }
        }
    }
    let singular = crate::ForgeMat4::new([0.0; 16]);
    assert!(singular.invert().is_none());

    // Quaternion axis-angle + Slerp + Transform
    let q = crate::ForgeQuat::from_axis_angle(vz, core::f32::consts::FRAC_PI_2);
    let rotated = vx.transform_quaternion(q);
    assert!(rotated.x.abs() < 1e-5 && (rotated.y - 1.0).abs() < 1e-5 && rotated.z.abs() < 1e-5);
    let half = crate::ForgeQuat::IDENTITY.slerp(q, 0.5);
    assert!((half.length() - 1.0).abs() < 1e-5);
    let m_q = crate::ForgeMat4::create_from_quaternion(q);
    let rotated_m = vx.transform_matrix(&m_q);
    assert!((rotated_m.x - rotated.x).abs() < 1e-5 && (rotated_m.y - rotated.y).abs() < 1e-5);
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase27a_ordered_frozen_searchvalues_corelib_and_gc_survival() -> Result<()> {
    let mut heap = GcHeap::new(GcPolicy::new().with_collection_threshold(None));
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

    // 1. OrderedDictionary<string, int> with OrdinalIgnoreCase comparer
    let cmp_ci = ctx
        .heap
        .alloc_string_comparer(forge_gc::StringComparerKind::OrdinalIgnoreCase)?;
    let od = match dispatch_ordered_dict_newobj(
        &mut ctx,
        TypeId::ORDERED_DICTIONARY,
        &sig(
            true,
            vec![ElementType::Class(MetadataToken::NULL)],
            ElementType::Void,
        ),
        &[CoreValue::ObjectRef(cmp_ci)],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    let k_alpha = ctx.heap.alloc_string("Alpha")?;
    let k_beta = ctx.heap.alloc_string("Beta")?;
    let k_gamma = ctx.heap.alloc_string("Gamma")?;
    let k_alpha_lo = ctx.heap.alloc_string("alpha")?;

    assert_eq!(
        dispatch_ordered_dict_method(
            &mut ctx,
            TypeId::KEY_VALUE_PAIR,
            "Add",
            &ElementType::String,
            &ElementType::I4,
            &sig(
                true,
                vec![ElementType::String, ElementType::I4],
                ElementType::Void
            ),
            CoreValue::ObjectRef(od),
            &[CoreValue::ObjectRef(k_alpha), CoreValue::I32(10)],
        )?,
        CoreLibOutcome::Returned(None)
    );
    // Duplicate key under OrdinalIgnoreCase throws ArgumentException
    assert!(matches!(
        dispatch_ordered_dict_method(
            &mut ctx,
            TypeId::KEY_VALUE_PAIR,
            "Add",
            &ElementType::String,
            &ElementType::I4,
            &sig(
                true,
                vec![ElementType::String, ElementType::I4],
                ElementType::Void
            ),
            CoreValue::ObjectRef(od),
            &[CoreValue::ObjectRef(k_alpha_lo), CoreValue::I32(99)],
        )?,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::ArgumentException,
            ..
        }
    ));
    // Insert at index 0 -> ["Beta": 20, "Alpha": 10]
    assert_eq!(
        dispatch_ordered_dict_method(
            &mut ctx,
            TypeId::KEY_VALUE_PAIR,
            "Insert",
            &ElementType::String,
            &ElementType::I4,
            &sig(
                true,
                vec![ElementType::I4, ElementType::String, ElementType::I4],
                ElementType::Void
            ),
            CoreValue::ObjectRef(od),
            &[
                CoreValue::I32(0),
                CoreValue::ObjectRef(k_beta),
                CoreValue::I32(20),
            ],
        )?,
        CoreLibOutcome::Returned(None)
    );
    // SetAt(1, "Gamma", 30) -> ["Beta": 20, "Gamma": 30]
    assert_eq!(
        dispatch_ordered_dict_method(
            &mut ctx,
            TypeId::KEY_VALUE_PAIR,
            "SetAt",
            &ElementType::String,
            &ElementType::I4,
            &sig(
                true,
                vec![ElementType::I4, ElementType::String, ElementType::I4],
                ElementType::Void
            ),
            CoreValue::ObjectRef(od),
            &[
                CoreValue::I32(1),
                CoreValue::ObjectRef(k_gamma),
                CoreValue::I32(30),
            ],
        )?,
        CoreLibOutcome::Returned(None)
    );
    // IndexOf("gamma") == 1, IndexOf("alpha") == -1
    let k_gamma_lo = ctx.heap.alloc_string("gamma")?;
    assert_eq!(
        dispatch_ordered_dict_method(
            &mut ctx,
            TypeId::KEY_VALUE_PAIR,
            "IndexOf",
            &ElementType::String,
            &ElementType::I4,
            &sig(true, vec![ElementType::String], ElementType::I4),
            CoreValue::ObjectRef(od),
            &[CoreValue::ObjectRef(k_gamma_lo)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(1)))
    );

    // 2. FrozenDictionary & FrozenSet with OrdinalIgnoreCase
    let fd = ctx.heap.alloc_frozen_dictionary(
        TypeId::FROZEN_DICTIONARY,
        Some(cmp_ci),
        vec![
            (ManagedValue::Object(k_beta), ManagedValue::I32(200)),
            (ManagedValue::Object(k_gamma), ManagedValue::I32(300)),
        ],
    )?;
    let fs = ctx.heap.alloc_frozen_set(
        TypeId::FROZEN_SET,
        ArrayElementKind::String,
        Some(cmp_ci),
        vec![ManagedValue::Object(k_beta), ManagedValue::Object(k_gamma)],
    )?;

    // 3. SearchValues<char> and SearchValues<byte> + MemoryExtensions
    let vowels_str = ctx.heap.alloc_string("aeiou")?;
    let sv_char = match dispatch_search_values_static(
        &mut ctx,
        TypeId::SEARCH_VALUES_OF_T,
        TypeId::SEARCH_VALUES_OF_T,
        true,
        "Create",
        &sig(false, vec![ElementType::String], ElementType::Object),
        &[CoreValue::ObjectRef(vowels_str)],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };
    let byte_arr = ctx.heap.alloc_array_with_elements(
        ArrayElementKind::I32,
        vec![ManagedValue::I32(0x0D), ManagedValue::I32(0x0A)],
    )?;
    let sv_byte = match dispatch_search_values_static(
        &mut ctx,
        TypeId::SEARCH_VALUES_OF_T,
        TypeId::SEARCH_VALUES_OF_T,
        false,
        "Create",
        &sig(
            false,
            vec![ElementType::SzArray(Box::new(ElementType::U1))],
            ElementType::Object,
        ),
        &[CoreValue::ObjectRef(byte_arr)],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => return Err(ForgeError::runtime(599, format!("unexpected {other:?}"))),
    };

    // Force a GC cycle retaining ONLY the top-level collections & search values!
    let _garbage = ctx.heap.alloc_string("unreferenced-garbage")?;
    let report = ctx.heap.collect(&[od, fd, fs, sv_char, sv_byte])?;
    assert!(report.reclaimed_objects >= 1);

    // Verify all collections & search values survived intact after GC!
    let query_beta = ctx.heap.alloc_string("BETA")?;
    assert_eq!(
        dispatch_frozen_dict_method(
            &mut ctx,
            TypeId::IMMUTABLE_ARRAY_OF_T,
            ArrayElementKind::String,
            TypeId::IMMUTABLE_ARRAY_OF_T,
            ArrayElementKind::I32,
            "get_Item",
            &ElementType::String,
            &ElementType::I4,
            &sig(true, vec![ElementType::String], ElementType::I4),
            CoreValue::ObjectRef(fd),
            &[CoreValue::ObjectRef(query_beta)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(200)))
    );
    assert_eq!(
        dispatch_frozen_set_method(
            &mut ctx,
            TypeId::IMMUTABLE_ARRAY_OF_T,
            &ElementType::String,
            ArrayElementKind::String,
            "Contains",
            &sig(true, vec![ElementType::String], ElementType::Boolean),
            CoreValue::ObjectRef(fs),
            &[CoreValue::ObjectRef(query_beta)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(1)))
    );
    assert_eq!(
        dispatch_search_values_instance(
            &mut ctx,
            &ElementType::Char,
            "Contains",
            &sig(true, vec![ElementType::Char], ElementType::Boolean),
            CoreValue::ObjectRef(sv_char),
            &[CoreValue::I32(i32::from('e' as u16))],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(1)))
    );

    // MemoryExtensions IndexOfAny / LastIndexOfAny / IndexOfAnyExcept / ContainsAny
    let text = ctx.heap.alloc_string("rhythm and blues")?;
    let text_span = ctx.heap.alloc_span(
        TypeId::READONLY_SPAN_OF_T,
        true,
        ArrayElementKind::I32,
        forge_gc::SpanBacking::String(text),
        0,
        16,
    )?;
    assert_eq!(
        dispatch_memory_extensions_generic(
            &mut ctx,
            TypeId::SPAN_OF_T,
            TypeId::MEMORY_OF_T,
            &ElementType::Char,
            ArrayElementKind::I32,
            "IndexOfAny",
            &sig(
                false,
                vec![ElementType::Object, ElementType::Object],
                ElementType::I4
            ),
            &[
                CoreValue::ObjectRef(text_span),
                CoreValue::ObjectRef(sv_char)
            ],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(7)))
    );
    assert_eq!(
        dispatch_memory_extensions_generic(
            &mut ctx,
            TypeId::SPAN_OF_T,
            TypeId::MEMORY_OF_T,
            &ElementType::Char,
            ArrayElementKind::I32,
            "LastIndexOfAny",
            &sig(
                false,
                vec![ElementType::Object, ElementType::Object],
                ElementType::I4
            ),
            &[
                CoreValue::ObjectRef(text_span),
                CoreValue::ObjectRef(sv_char)
            ],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(14)))
    );
    assert_eq!(
        dispatch_memory_extensions_generic(
            &mut ctx,
            TypeId::SPAN_OF_T,
            TypeId::MEMORY_OF_T,
            &ElementType::Char,
            ArrayElementKind::I32,
            "ContainsAnyExcept",
            &sig(
                false,
                vec![ElementType::Object, ElementType::Object],
                ElementType::Boolean
            ),
            &[
                CoreValue::ObjectRef(text_span),
                CoreValue::ObjectRef(sv_char)
            ],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(1)))
    );
    assert_eq!(
        dispatch_search_values_instance(
            &mut ctx,
            &ElementType::U1,
            "Contains",
            &sig(true, vec![ElementType::U1], ElementType::Boolean),
            CoreValue::ObjectRef(sv_byte),
            &[CoreValue::I32(0x0A)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(1)))
    );
    Ok(())
}

#[test]
fn phase27c_rfc6455_accept_vector_and_frame_masking() {
    // FIPS 180-4 SHA-1 vectors
    assert_eq!(
        to_hex_lower(&crate::sha1(b"")),
        "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    );
    assert_eq!(
        to_hex_lower(&crate::sha1(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );

    // RFC 6455 §1.3 normative Sec-WebSocket-Accept vector
    assert_eq!(
        crate::compute_sec_websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );

    // Safe loopback host restriction
    assert!(crate::is_safe_loopback_host("127.0.0.1"));
    assert!(crate::is_safe_loopback_host("localhost"));
    assert!(crate::is_safe_loopback_host("LOCALHOST"));
    assert!(crate::is_safe_loopback_host("::1"));
    assert!(crate::is_safe_loopback_host("[::1]"));
    assert!(!crate::is_safe_loopback_host("example.com"));
    assert!(!crate::is_safe_loopback_host("8.8.8.8"));

    // RFC 6455 client masked frame encoding (short & 16-bit extended lengths)
    let mask = [0x37u8, 0xFA, 0x21, 0x3D];
    let frame = crate::encode_client_frame_with_mask(0x1, true, b"Hello", mask);
    assert_eq!(frame[0], 0x81); // FIN | Text
    assert_eq!(frame[1], 0x80 | 5); // MASK | len=5
    assert_eq!(&frame[2..6], &mask);
    let unmasked: Vec<u8> = frame[6..]
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ mask[i & 3])
        .collect();
    assert_eq!(unmasked, b"Hello");

    let big_payload = vec![0xABu8; 300];
    let big_frame = crate::encode_client_frame_with_mask(0x2, true, &big_payload, mask);
    assert_eq!(big_frame[0], 0x82); // FIN | Binary
    assert_eq!(big_frame[1], 0x80 | 0x7E); // MASK | 16-bit length
    assert_eq!(u16::from_be_bytes([big_frame[2], big_frame[3]]), 300);
    assert_eq!(big_frame.len(), 2 + 2 + 4 + 300);
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase27c_concurrent_collections_and_activity_edge_cases() -> Result<()> {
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

    // 1. BlockingCollection<int>(0) and (-5) throw ArgumentOutOfRangeException
    for bad_cap in [0, -5] {
        let res = crate::dispatch_blocking_collection_newobj(
            &mut ctx,
            TypeId::BLOCKING_COLLECTION,
            ArrayElementKind::I32,
            &sig(true, vec![ElementType::I4], ElementType::Void),
            &[CoreValue::I32(bad_cap)],
        )?;
        assert!(matches!(
            res,
            CoreLibOutcome::Thrown {
                kind: BuiltInExceptionKind::ArgumentOutOfRangeException,
                ..
            }
        ));
    }
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(unbounded_bc))) =
        crate::dispatch_blocking_collection_newobj(
            &mut ctx,
            TypeId::BLOCKING_COLLECTION,
            ArrayElementKind::I32,
            &sig(true, vec![], ElementType::Void),
            &[],
        )?
    else {
        return Err(ForgeError::runtime(
            599,
            "expected unbounded BlockingCollection",
        ));
    };
    assert_eq!(
        crate::dispatch_blocking_collection_sync_method(
            &mut ctx,
            "get_BoundedCapacity",
            &sig(true, vec![], ElementType::I4),
            CoreValue::ObjectRef(unbounded_bc),
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(-1)))
    );

    // 2. ConcurrentQueue<int> FIFO + empty TryDequeue resets out param to 0
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(cq))) =
        crate::dispatch_concurrent_queue_newobj(
            &mut ctx,
            TypeId::CONCURRENT_QUEUE,
            ArrayElementKind::I32,
            &sig(true, vec![], ElementType::Void),
        )?
    else {
        return Err(ForgeError::runtime(599, "expected ConcurrentQueue"));
    };
    for v in [10, 20] {
        crate::dispatch_concurrent_queue_method(
            &mut ctx,
            "Enqueue",
            &ElementType::I4,
            &sig(true, vec![ElementType::I4], ElementType::Void),
            CoreValue::ObjectRef(cq),
            &[CoreValue::I32(v)],
        )?;
    }
    ctx.host
        .store_byref(ByRefTarget::Local(0), CoreValue::I32(999))?;
    assert_eq!(
        crate::dispatch_concurrent_queue_method(
            &mut ctx,
            "TryDequeue",
            &ElementType::I4,
            &sig(
                true,
                vec![ElementType::ByRef(Box::new(ElementType::I4))],
                ElementType::Boolean
            ),
            CoreValue::ObjectRef(cq),
            &[CoreValue::ByRef(ByRefTarget::Local(0))],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(1)))
    );
    assert_eq!(
        ctx.host.load_byref(ByRefTarget::Local(0))?,
        CoreValue::I32(10)
    );

    // 3. W3C Activity TraceId/SpanId format & SetStatus description semantics
    let tid = crate::generate_trace_id_hex();
    let sid = crate::generate_span_id_hex();
    assert_eq!(tid.len(), 32);
    assert_eq!(sid.len(), 16);
    assert_ne!(tid, crate::ZERO_TRACE_ID);
    assert_ne!(sid, crate::ZERO_SPAN_ID);
    assert_eq!(
        crate::format_w3c_activity_id(&tid, &sid, 1),
        format!("00-{tid}-{sid}-01")
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase28b_io_random_hex_lower_and_composite_format_unit_tests() -> Result<()> {
    struct TempDirGuard(std::path::PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let temp_dir = std::env::temp_dir().join(format!(
        "forge_p28b_corelib_unit_{}_{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&temp_dir).map_err(|e| ForgeError::runtime(590, e.to_string()))?;
    let _guard = TempDirGuard(temp_dir.clone());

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

    // 1. Convert.ToHexStringLower(byte[]) + FromHexString round-trip (packed ArrayStorage::U8!)
    let raw_bytes = ctx.heap.alloc_array_with_storage(
        ArrayElementKind::U8,
        forge_gc::ArrayStorage::U8(vec![0x00, 0x0F, 0x80, 0xDE, 0xAD, 0xFF]),
    )?;
    let hex_lower_ref = match dispatch_static_method(
        &mut ctx,
        "System",
        "Convert",
        "ToHexStringLower",
        &sig(
            false,
            vec![ElementType::SzArray(Box::new(ElementType::U1))],
            ElementType::String,
        ),
        &[CoreValue::ObjectRef(raw_bytes)],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => {
            return Err(ForgeError::runtime(
                590,
                format!("unexpected ToHexStringLower outcome: {other:?}"),
            ));
        }
    };
    assert_eq!(ctx.heap.get_string(hex_lower_ref)?, "000f80deadff");

    // 2. CompositeFormat.Parse + Format + MinimumArgumentCount + FormatException
    let fmt_str = ctx.heap.alloc_string("user={0}, hex={1:X4}, count={2}")?;
    let cf_ref = match dispatch_static_method(
        &mut ctx,
        "System.Text",
        "CompositeFormat",
        "Parse",
        &sig(
            false,
            vec![ElementType::String],
            ElementType::Class(MetadataToken::from_raw(0)),
        ),
        &[CoreValue::ObjectRef(fmt_str)],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => {
            return Err(ForgeError::runtime(
                590,
                format!("unexpected CompositeFormat.Parse outcome: {other:?}"),
            ));
        }
    };
    assert_eq!(
        dispatch_instance_method(
            &mut ctx,
            "System.Text",
            "CompositeFormat",
            "get_MinimumArgumentCount",
            &sig(true, vec![], ElementType::I4),
            CoreValue::ObjectRef(cf_ref),
            &[],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(3)))
    );
    let alice = ctx.heap.alloc_string("Alice")?;
    let formatted_ref = match crate::dispatch_string_format_composite_generic(
        &mut ctx,
        &[ElementType::String, ElementType::I4, ElementType::I4],
        &[
            CoreValue::Null,
            CoreValue::ObjectRef(cf_ref),
            CoreValue::ObjectRef(alice),
            CoreValue::I32(0x2A),
            CoreValue::I32(7),
        ],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => {
            return Err(ForgeError::runtime(
                590,
                format!("unexpected string.Format(CompositeFormat) outcome: {other:?}"),
            ));
        }
    };
    assert_eq!(
        ctx.heap.get_string(formatted_ref)?,
        "user=Alice, hex=002A, count=7"
    );

    let bad_fmt = ctx.heap.alloc_string("unclosed {0")?;
    assert!(matches!(
        dispatch_static_method(
            &mut ctx,
            "System.Text",
            "CompositeFormat",
            "Parse",
            &sig(
                false,
                vec![ElementType::String],
                ElementType::Class(MetadataToken::from_raw(0)),
            ),
            &[CoreValue::ObjectRef(bad_fmt)],
        )?,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::FormatException,
            ..
        }
    ));

    // 3. Path.ChangeExtension, HasExtension, IsPathRooted, Exists, GetRelativePath
    let f1 = ctx.heap.alloc_string(
        temp_dir
            .join("sub")
            .join("report.txt")
            .to_string_lossy()
            .into_owned(),
    )?;
    let ext_md = ctx.heap.alloc_string(".md")?;
    let changed_ref = match dispatch_static_method(
        &mut ctx,
        "System.IO",
        "Path",
        "ChangeExtension",
        &sig(
            false,
            vec![ElementType::String, ElementType::String],
            ElementType::String,
        ),
        &[CoreValue::ObjectRef(f1), CoreValue::ObjectRef(ext_md)],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => {
            return Err(ForgeError::runtime(
                590,
                format!("unexpected ChangeExtension outcome: {other:?}"),
            ));
        }
    };
    assert!(ctx.heap.get_string(changed_ref)?.ends_with("report.md"));

    let base_s = ctx
        .heap
        .alloc_string(temp_dir.to_string_lossy().into_owned())?;
    let rel_ref = match dispatch_static_method(
        &mut ctx,
        "System.IO",
        "Path",
        "GetRelativePath",
        &sig(
            false,
            vec![ElementType::String, ElementType::String],
            ElementType::String,
        ),
        &[CoreValue::ObjectRef(base_s), CoreValue::ObjectRef(f1)],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => {
            return Err(ForgeError::runtime(
                590,
                format!("unexpected GetRelativePath outcome: {other:?}"),
            ));
        }
    };
    let expected_rel = if cfg!(windows) {
        "sub\\report.txt"
    } else {
        "sub/report.txt"
    };
    assert_eq!(ctx.heap.get_string(rel_ref)?, expected_rel);

    // 4. File.WriteAllLines / AppendAllLines / ReadAllLines / Copy / Move + Directory.GetFiles wildcard
    let data_file = ctx
        .heap
        .alloc_string(temp_dir.join("lines.log").to_string_lossy().into_owned())?;
    let l1 = ctx.heap.alloc_string("first")?;
    let l2 = ctx.heap.alloc_string("second")?;
    let lines_arr = ctx.heap.alloc_array_with_elements(
        ArrayElementKind::String,
        vec![ManagedValue::Object(l1), ManagedValue::Object(l2)],
    )?;
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.IO",
            "File",
            "WriteAllLines",
            &sig(
                false,
                vec![
                    ElementType::String,
                    ElementType::SzArray(Box::new(ElementType::String)),
                ],
                ElementType::Void,
            ),
            &[
                CoreValue::ObjectRef(data_file),
                CoreValue::ObjectRef(lines_arr),
            ],
        )?,
        CoreLibOutcome::Returned(None)
    );
    let pattern = ctx.heap.alloc_string("*.log")?;
    let found_arr = match dispatch_static_method(
        &mut ctx,
        "System.IO",
        "Directory",
        "GetFiles",
        &sig(
            false,
            vec![ElementType::String, ElementType::String],
            ElementType::SzArray(Box::new(ElementType::String)),
        ),
        &[CoreValue::ObjectRef(base_s), CoreValue::ObjectRef(pattern)],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => {
            return Err(ForgeError::runtime(
                590,
                format!("unexpected Directory.GetFiles outcome: {other:?}"),
            ));
        }
    };
    assert_eq!(ctx.heap.array_info(found_arr)?.1, 1);

    // 5. Random.Shuffle<T> & Random.GetItems<T> validation
    let rng = match dispatch_newobj(
        &mut ctx,
        "System",
        "Random",
        &sig(true, vec![ElementType::I4], ElementType::Void),
        &[CoreValue::I32(42)],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => {
            return Err(ForgeError::runtime(
                590,
                format!("unexpected Random(42) outcome: {other:?}"),
            ));
        }
    };
    let empty_arr = ctx.heap.alloc_array(ArrayElementKind::I32, 0)?;
    assert!(matches!(
        crate::dispatch_random_generic_instance(
            &mut ctx,
            ArrayElementKind::I32,
            "GetItems",
            &sig(
                true,
                vec![
                    ElementType::SzArray(Box::new(ElementType::I4)),
                    ElementType::I4,
                ],
                ElementType::SzArray(Box::new(ElementType::I4)),
            ),
            CoreValue::ObjectRef(rng),
            &[CoreValue::ObjectRef(empty_arr), CoreValue::I32(3)],
        )?,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::ArgumentException,
            ..
        }
    ));
    let choices = ctx.heap.alloc_array_with_elements(
        ArrayElementKind::I32,
        vec![
            ManagedValue::I32(10),
            ManagedValue::I32(20),
            ManagedValue::I32(30),
            ManagedValue::I32(40),
        ],
    )?;
    assert!(matches!(
        crate::dispatch_random_generic_instance(
            &mut ctx,
            ArrayElementKind::I32,
            "GetItems",
            &sig(
                true,
                vec![
                    ElementType::SzArray(Box::new(ElementType::I4)),
                    ElementType::I4,
                ],
                ElementType::SzArray(Box::new(ElementType::I4)),
            ),
            CoreValue::ObjectRef(rng),
            &[CoreValue::ObjectRef(choices), CoreValue::I32(-1)],
        )?,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::ArgumentOutOfRangeException,
            ..
        }
    ));
    let sampled = match crate::dispatch_random_generic_instance(
        &mut ctx,
        ArrayElementKind::I32,
        "GetItems",
        &sig(
            true,
            vec![
                ElementType::SzArray(Box::new(ElementType::I4)),
                ElementType::I4,
            ],
            ElementType::SzArray(Box::new(ElementType::I4)),
        ),
        CoreValue::ObjectRef(rng),
        &[CoreValue::ObjectRef(choices), CoreValue::I32(6)],
    )? {
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(r))) => r,
        other => {
            return Err(ForgeError::runtime(
                590,
                format!("unexpected Random.GetItems outcome: {other:?}"),
            ));
        }
    };
    assert_eq!(ctx.heap.array_info(sampled)?.1, 6);
    Ok(())
}

#[test]
fn security_audit_f01_shared_loopback_policy_and_dns_rebinding() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    // Valid loopback literals & localhost
    assert!(crate::resolve_validated_loopback_addrs("127.0.0.1", 8080).is_ok());
    assert!(crate::resolve_validated_loopback_addrs("127.12.34.56", 8080).is_ok());
    assert!(crate::resolve_validated_loopback_addrs("::1", 8080).is_ok());
    assert!(crate::resolve_validated_loopback_addrs("[::1]", 8080).is_ok());
    let local = crate::resolve_validated_loopback_addrs("localhost", 8080);
    assert!(local.is_ok(), "localhost must resolve strictly to loopback");
    if let Ok(addrs) = local {
        assert_ne!(addrs.len(), 0);
        assert!(addrs.iter().all(|a| a.ip().is_loopback()));
    }

    // Non-loopback IPv4 & IPv6 literals rejected BEFORE any socket connect
    for bad in [
        "",
        "   ",
        "[]",
        "8.8.8.8",
        "192.168.1.1",
        "10.0.0.1",
        "0.0.0.0",
        "2001:4860:4860::8888",
        "[2001:4860:4860::8888]",
        "::",
        "fe80::1",
        "example.com",
    ] {
        assert!(
            crate::resolve_validated_loopback_addrs(bad, 80).is_err(),
            "expected non-loopback host `{bad}` to be rejected"
        );
    }

    // Mixed DNS results (1 loopback + 1 public IP) MUST be rejected in full (DNS-rebinding defense)
    let mixed_v4 = vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 80),
    ];
    assert!(crate::validate_resolved_loopback_addrs("rebind.local", mixed_v4).is_err());

    let mixed_v6 = vec![
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443),
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
            443,
        ),
    ];
    assert!(crate::validate_resolved_loopback_addrs("rebind6.local", mixed_v6).is_err());
    assert!(crate::validate_resolved_loopback_addrs("empty.local", Vec::new()).is_err());

    // ClientWebSocket::connect_loopback rejects non-loopback destinations before connect
    assert!(crate::WsClientConnection::connect_loopback("8.8.8.8", 80, "/").is_err());
    assert!(crate::WsClientConnection::connect_loopback("2001:4860:4860::8888", 80, "/").is_err());
    assert!(crate::WsClientConnection::connect_loopback("192.168.1.1", 80, "/").is_err());
}

#[test]
#[allow(clippy::too_many_lines)]
fn security_audit_f12_and_f13_crypto_bounds_and_pbkdf2_zero_len() -> Result<()> {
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

    // 1. Random.GetItems<int>(int[], int) & (ReadOnlySpan<int>, int) adversarial sizes
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(rng))) = dispatch_newobj(
        &mut ctx,
        "System",
        "Random",
        &sig(true, vec![ElementType::I4], ElementType::Void),
        &[CoreValue::I32(42)],
    )?
    else {
        return Err(ForgeError::runtime(590, "expected Random"));
    };
    let choices = ctx.heap.alloc_array_with_elements(
        ArrayElementKind::I32,
        vec![ManagedValue::I32(1), ManagedValue::I32(2)],
    )?;
    for adversarial in [i32::MAX, 100_000_000, 4_194_305, 1_500_000] {
        let out = crate::dispatch_random_generic_instance(
            &mut ctx,
            ArrayElementKind::I32,
            "GetItems",
            &sig(
                true,
                vec![
                    ElementType::SzArray(Box::new(ElementType::I4)),
                    ElementType::I4,
                ],
                ElementType::SzArray(Box::new(ElementType::I4)),
            ),
            CoreValue::ObjectRef(rng),
            &[CoreValue::ObjectRef(choices), CoreValue::I32(adversarial)],
        )?;
        assert!(
            matches!(
                out,
                CoreLibOutcome::Thrown {
                    kind: BuiltInExceptionKind::OutOfMemoryException,
                    ..
                }
            ),
            "expected OutOfMemoryException for Random.GetItems({adversarial}), got {out:?}"
        );
    }

    let ro_span = ctx.heap.alloc_span(
        TypeId::READONLY_SPAN_OF_T,
        true,
        ArrayElementKind::I32,
        forge_gc::SpanBacking::Array(choices),
        0,
        2,
    )?;
    let span_sig = sig(
        true,
        vec![
            ElementType::GenericInst {
                is_value_type: true,
                generic_type: MetadataToken::from_raw(0),
                type_args: vec![ElementType::I4],
            },
            ElementType::I4,
        ],
        ElementType::SzArray(Box::new(ElementType::I4)),
    );
    for adversarial in [i32::MAX, 100_000_000] {
        let out = crate::dispatch_random_generic_instance(
            &mut ctx,
            ArrayElementKind::I32,
            "GetItems",
            &span_sig,
            CoreValue::ObjectRef(rng),
            &[CoreValue::ObjectRef(ro_span), CoreValue::I32(adversarial)],
        )?;
        assert!(matches!(
            out,
            CoreLibOutcome::Thrown {
                kind: BuiltInExceptionKind::OutOfMemoryException,
                ..
            }
        ));
    }
    assert!(matches!(
        crate::dispatch_random_generic_instance(
            &mut ctx,
            ArrayElementKind::I32,
            "GetItems",
            &span_sig,
            CoreValue::ObjectRef(rng),
            &[CoreValue::ObjectRef(ro_span), CoreValue::I32(-1)],
        )?,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::ArgumentOutOfRangeException,
            ..
        }
    ));

    // 2. RandomNumberGenerator.GetBytes(int) adversarial sizes + exact 1 MiB boundary
    let rng_get_bytes_sig = sig(
        false,
        vec![ElementType::I4],
        ElementType::SzArray(Box::new(ElementType::U1)),
    );
    for adversarial in [i32::MAX, 100_000_000, 1_048_577] {
        let out = dispatch_static_method(
            &mut ctx,
            "System.Security.Cryptography",
            "RandomNumberGenerator",
            "GetBytes",
            &rng_get_bytes_sig,
            &[CoreValue::I32(adversarial)],
        )?;
        assert!(
            matches!(
                out,
                CoreLibOutcome::Thrown {
                    kind: BuiltInExceptionKind::OutOfMemoryException,
                    ..
                }
            ),
            "expected OutOfMemoryException for RNG.GetBytes({adversarial}), got {out:?}"
        );
    }
    assert!(matches!(
        dispatch_static_method(
            &mut ctx,
            "System.Security.Cryptography",
            "RandomNumberGenerator",
            "GetBytes",
            &rng_get_bytes_sig,
            &[CoreValue::I32(-1)],
        )?,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::ArgumentOutOfRangeException,
            ..
        }
    ));
    let exact_1mib = dispatch_static_method(
        &mut ctx,
        "System.Security.Cryptography",
        "RandomNumberGenerator",
        "GetBytes",
        &rng_get_bytes_sig,
        &[CoreValue::I32(1_048_576)],
    )?;
    assert!(matches!(
        exact_1mib,
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(_)))
    ));

    // 3. F-13: Match real .NET 10.0.405 oracle behavior for static Rfc2898DeriveBytes.Pbkdf2:
    //    - outputLength < 0 throws ArgumentOutOfRangeException across byte[], string, ReadOnlySpan<byte>
    //    - outputLength == 0 returns an empty byte[0] (Array.Empty<byte>()) across all 3 overloads
    let sha256_str = ctx.heap.alloc_string("SHA256")?;
    let sha256_name = ctx.heap.alloc_instance(
        TypeId::HASH_ALGORITHM_NAME,
        vec![ManagedValue::Object(sha256_str)],
    )?;
    let pw_bytes = ctx.heap.alloc_array_with_storage(
        ArrayElementKind::U8,
        forge_gc::ArrayStorage::U8(b"password".to_vec()),
    )?;
    let salt_bytes = ctx.heap.alloc_array_with_storage(
        ArrayElementKind::U8,
        forge_gc::ArrayStorage::U8(b"salt".to_vec()),
    )?;
    let pw_str = ctx.heap.alloc_string("password")?;
    let pw_span = ctx.heap.alloc_span(
        TypeId::READONLY_SPAN_OF_T,
        true,
        ArrayElementKind::U8,
        forge_gc::SpanBacking::Array(pw_bytes),
        0,
        8,
    )?;
    let salt_span = ctx.heap.alloc_span(
        TypeId::READONLY_SPAN_OF_T,
        true,
        ArrayElementKind::U8,
        forge_gc::SpanBacking::Array(salt_bytes),
        0,
        4,
    )?;

    let pbkdf2_bytes_sig = sig(
        false,
        vec![
            ElementType::SzArray(Box::new(ElementType::U1)),
            ElementType::SzArray(Box::new(ElementType::U1)),
            ElementType::I4,
            ElementType::ValueType(MetadataToken::from_raw(0)),
            ElementType::I4,
        ],
        ElementType::SzArray(Box::new(ElementType::U1)),
    );
    let pbkdf2_str_sig = sig(
        false,
        vec![
            ElementType::String,
            ElementType::SzArray(Box::new(ElementType::U1)),
            ElementType::I4,
            ElementType::ValueType(MetadataToken::from_raw(0)),
            ElementType::I4,
        ],
        ElementType::SzArray(Box::new(ElementType::U1)),
    );
    let pbkdf2_span_sig = sig(
        false,
        vec![
            ElementType::GenericInst {
                is_value_type: true,
                generic_type: MetadataToken::from_raw(0),
                type_args: vec![ElementType::U1],
            },
            ElementType::GenericInst {
                is_value_type: true,
                generic_type: MetadataToken::from_raw(0),
                type_args: vec![ElementType::U1],
            },
            ElementType::I4,
            ElementType::ValueType(MetadataToken::from_raw(0)),
            ElementType::I4,
        ],
        ElementType::SzArray(Box::new(ElementType::U1)),
    );

    // Negative outputLength (-1, i32::MIN) throws ArgumentOutOfRangeException across all 3 overloads
    for neg_len in [-1, i32::MIN] {
        for (overload_sig, args) in [
            (
                &pbkdf2_bytes_sig,
                [
                    CoreValue::ObjectRef(pw_bytes),
                    CoreValue::ObjectRef(salt_bytes),
                    CoreValue::I32(10),
                    CoreValue::ObjectRef(sha256_name),
                    CoreValue::I32(neg_len),
                ],
            ),
            (
                &pbkdf2_str_sig,
                [
                    CoreValue::ObjectRef(pw_str),
                    CoreValue::ObjectRef(salt_bytes),
                    CoreValue::I32(10),
                    CoreValue::ObjectRef(sha256_name),
                    CoreValue::I32(neg_len),
                ],
            ),
            (
                &pbkdf2_span_sig,
                [
                    CoreValue::ObjectRef(pw_span),
                    CoreValue::ObjectRef(salt_span),
                    CoreValue::I32(10),
                    CoreValue::ObjectRef(sha256_name),
                    CoreValue::I32(neg_len),
                ],
            ),
        ] {
            let out = dispatch_static_method(
                &mut ctx,
                "System.Security.Cryptography",
                "Rfc2898DeriveBytes",
                "Pbkdf2",
                overload_sig,
                &args,
            )?;
            assert!(
                matches!(
                    out,
                    CoreLibOutcome::Thrown {
                        kind: BuiltInExceptionKind::ArgumentOutOfRangeException,
                        ..
                    }
                ),
                "expected ArgumentOutOfRangeException for PBKDF2 outputLength={neg_len}, got {out:?}"
            );
        }
    }

    // Zero outputLength returns empty byte[0] across byte[], string, and ReadOnlySpan<byte>
    // (empirically verified against .NET 10.0.405 static Rfc2898DeriveBytes.Pbkdf2)
    for (overload_sig, args) in [
        (
            &pbkdf2_bytes_sig,
            [
                CoreValue::ObjectRef(pw_bytes),
                CoreValue::ObjectRef(salt_bytes),
                CoreValue::I32(10),
                CoreValue::ObjectRef(sha256_name),
                CoreValue::I32(0),
            ],
        ),
        (
            &pbkdf2_str_sig,
            [
                CoreValue::ObjectRef(pw_str),
                CoreValue::ObjectRef(salt_bytes),
                CoreValue::I32(10),
                CoreValue::ObjectRef(sha256_name),
                CoreValue::I32(0),
            ],
        ),
        (
            &pbkdf2_span_sig,
            [
                CoreValue::ObjectRef(pw_span),
                CoreValue::ObjectRef(salt_span),
                CoreValue::I32(10),
                CoreValue::ObjectRef(sha256_name),
                CoreValue::I32(0),
            ],
        ),
    ] {
        let out = dispatch_static_method(
            &mut ctx,
            "System.Security.Cryptography",
            "Rfc2898DeriveBytes",
            "Pbkdf2",
            overload_sig,
            &args,
        )?;
        let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))) = out else {
            return Err(ForgeError::runtime(
                590,
                "expected empty byte[] for PBKDF2 outputLength=0",
            ));
        };
        assert_eq!(ctx.heap.array_info(arr)?.1, 0);
    }

    // PBKDF2 adversarial outputLength rejected BEFORE allocation across all 3 overloads (F-12)
    for huge_len in [1_048_577, 100_000_000, i32::MAX] {
        for (overload_sig, args) in [
            (
                &pbkdf2_bytes_sig,
                [
                    CoreValue::ObjectRef(pw_bytes),
                    CoreValue::ObjectRef(salt_bytes),
                    CoreValue::I32(1),
                    CoreValue::ObjectRef(sha256_name),
                    CoreValue::I32(huge_len),
                ],
            ),
            (
                &pbkdf2_str_sig,
                [
                    CoreValue::ObjectRef(pw_str),
                    CoreValue::ObjectRef(salt_bytes),
                    CoreValue::I32(1),
                    CoreValue::ObjectRef(sha256_name),
                    CoreValue::I32(huge_len),
                ],
            ),
            (
                &pbkdf2_span_sig,
                [
                    CoreValue::ObjectRef(pw_span),
                    CoreValue::ObjectRef(salt_span),
                    CoreValue::I32(1),
                    CoreValue::ObjectRef(sha256_name),
                    CoreValue::I32(huge_len),
                ],
            ),
        ] {
            let out = dispatch_static_method(
                &mut ctx,
                "System.Security.Cryptography",
                "Rfc2898DeriveBytes",
                "Pbkdf2",
                overload_sig,
                &args,
            )?;
            assert!(matches!(
                out,
                CoreLibOutcome::Thrown {
                    kind: BuiltInExceptionKind::OutOfMemoryException,
                    ..
                }
            ));
        }
    }

    // Valid PBKDF2 lengths 1, 32, and 64 succeed
    for valid_len in [1, 32, 64] {
        let out = dispatch_static_method(
            &mut ctx,
            "System.Security.Cryptography",
            "Rfc2898DeriveBytes",
            "Pbkdf2",
            &pbkdf2_bytes_sig,
            &[
                CoreValue::ObjectRef(pw_bytes),
                CoreValue::ObjectRef(salt_bytes),
                CoreValue::I32(2),
                CoreValue::ObjectRef(sha256_name),
                CoreValue::I32(valid_len),
            ],
        )?;
        let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr))) = out else {
            return Err(ForgeError::runtime(590, "expected PBKDF2 byte[] result"));
        };
        assert_eq!(
            ctx.heap.array_info(arr)?.1,
            usize::try_from(valid_len).unwrap_or(0)
        );
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn security_audit_f17_sha_hmac_pbkdf2_hkdf_block_boundary_vectors() {
    // 1. SHA-256 exact padding/block boundaries: 0, 55, 56, 64, 65, 128 bytes
    let sha256_cases: &[(usize, &str)] = &[
        (
            0,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            55,
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
        ),
        (
            56,
            "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
        ),
        (
            64,
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
        ),
        (
            65,
            "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0",
        ),
        (
            128,
            "6836cf13bac400e9105071cd6af47084dfacad4e5e302c94bfed24e013afb73e",
        ),
    ];
    for &(len, expected) in sha256_cases {
        let input = vec![b'a'; len];
        assert_eq!(
            to_hex_lower(&crate::sha256(&input)),
            expected,
            "SHA-256 mismatch at len={len}"
        );
    }

    // 2. SHA-384 exact padding/block boundaries: 0, 111, 112, 128, 129, 256 bytes
    let sha384_cases: &[(usize, &str)] = &[
        (
            0,
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
        ),
        (
            111,
            "3c37955051cb5c3026f94d551d5b5e2ac38d572ae4e07172085fed81f8466b8f90dc23a8ffcdea0b8d8e58e8fdacc80a",
        ),
        (
            112,
            "187d4e07cb306103c69967bf544d0dfbe9042577599c73c330abc0cb64c61236d5ed565ee19119d8c31779a38f791fcd",
        ),
        (
            128,
            "edb12730a366098b3b2beac75a3bef1b0969b15c48e2163c23d96994f8d1bef760c7e27f3c464d3829f56c0d53808b0b",
        ),
        (
            129,
            "39b6f5a7b0e781dbc419f72e49b30eaac10f2c98c4403bc610da31067fd1b48f324138c8615d2b496d08d73d5e865326",
        ),
        (
            256,
            "ee89d91a5f594f72052c561e5c2458280439eaa77cc1352e27893931c6d9ce5d869fb8a024358c460adc1af9f4fe5b4a",
        ),
    ];
    for &(len, expected) in sha384_cases {
        let input = vec![b'a'; len];
        assert_eq!(
            to_hex_lower(&crate::sha384(&input)),
            expected,
            "SHA-384 mismatch at len={len}"
        );
    }

    // 3. SHA-512 exact padding/block boundaries: 0, 111, 112, 128, 129, 256 bytes
    let sha512_cases: &[(usize, &str)] = &[
        (
            0,
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        ),
        (
            111,
            "fa9121c7b32b9e01733d034cfc78cbf67f926c7ed83e82200ef86818196921760b4beff48404df811b953828274461673c68d04e297b0eb7b2b4d60fc6b566a2",
        ),
        (
            112,
            "c01d080efd492776a1c43bd23dd99d0a2e626d481e16782e75d54c2503b5dc32bd05f0f1ba33e568b88fd2d970929b719ecbb152f58f130a407c8830604b70ca",
        ),
        (
            128,
            "b73d1929aa615934e61a871596b3f3b33359f42b8175602e89f7e06e5f658a243667807ed300314b95cacdd579f3e33abdfbe351909519a846d465c59582f321",
        ),
        (
            129,
            "4f681e0bd53cda4b5a2041cc8a06f2eabde44fb16c951fbd5b87702f07aeab611565b19c47fde30587177ebb852e3971bbd8d3fd30da18d71037dfbd98420429",
        ),
        (
            256,
            "6a9169eb662f136d87374070e8828b3e615a7eca32a89446e9225b02832709be095e635c824a2bb70213ba2ea0ababac0809827843992c851903b7ac0c136699",
        ),
    ];
    for &(len, expected) in sha512_cases {
        let input = vec![b'a'; len];
        assert_eq!(
            to_hex_lower(&crate::sha512(&input)),
            expected,
            "SHA-512 mismatch at len={len}"
        );
    }

    // 4. HMAC key-length boundaries (< block, == block, > block) for SHA-256 (64B) & SHA-384/512 (128B)
    let msg = b"Test vector data";
    let hmac256_cases: &[(usize, &str)] = &[
        (
            0,
            "4a04733665ea6ea90e9d64823fd8a4c5c9be9a2e61afcfafd1270d074e12a392",
        ),
        (
            20,
            "58db316ec747e407f28043222e8f61a975250ce2650d9c06c2e295901e8f5739",
        ),
        (
            63,
            "e42d1d9a4643b3c093a7cb624baad90438a09e70616f5e0bd49b8f7da1edc851",
        ),
        (
            64,
            "d3062e9220ea0c20be533b59f4f77c9f97263bcc57f5ba333a27a6ee69d0e02e",
        ),
        (
            65,
            "73361c73dfda0b5a7bceeab67b1d34a2d31519003fa7ba0652d0357a1b47eb05",
        ),
        (
            131,
            "a8bfc721f62a22a32acfad87623442db25509554e42152b940d5bb1d055143ae",
        ),
    ];
    for &(klen, expected) in hmac256_cases {
        let key = vec![0xAAu8; klen];
        assert_eq!(
            to_hex_lower(&crate::hmac_sha256(&key, msg)),
            expected,
            "HMAC-SHA256 mismatch at key_len={klen}"
        );
    }

    let hmac384_cases: &[(usize, &str)] = &[
        (
            0,
            "fa1233fc5884e765f5e6a1b0856269aea6601ed97b3b6d2c25ffd205e02b87ebdc1b41602736f6741b23e862d3d8ff7e",
        ),
        (
            20,
            "2ab2dd3b13096fb34bff43ffaf03415c510c2c06de7cad8a9c697ca4c2381465286065367be67a64f1237de013d68e5e",
        ),
        (
            127,
            "bd9018806b3fe112fcf5c37ca2879cec4587afb6a8ca19e5dd5be395b3af07594c66ed9625a28756ac73754394666447",
        ),
        (
            128,
            "88b932bd27e6f465507228a3c5394c4f64d28bff8a68b640cdfc9689305bce7b8932da8dc281f1819dd8e301b0478a01",
        ),
        (
            129,
            "63bbb28b0c41b8e34bf5ac601e4c71492fcb0f9c315fcbbe43c4a1780a3628a50f770d366f819c9edf8f2513928631d4",
        ),
        (
            200,
            "e00f9295c907f3cbdf6eaaaa4619a7487fcb212793bacce1111b8499185fe358c4720890afb0b51b1c76be6fe5db50ba",
        ),
    ];
    for &(klen, expected) in hmac384_cases {
        let key = vec![0xAAu8; klen];
        assert_eq!(
            to_hex_lower(&crate::hmac_sha384(&key, msg)),
            expected,
            "HMAC-SHA384 mismatch at key_len={klen}"
        );
    }

    let hmac512_cases: &[(usize, &str)] = &[
        (
            0,
            "39fa498b5e5b131670adf483fb4d9ad58ce3b154351385f1075521702daea9ba8dfd5dc19bb775e3171839da929e33eba125d51a37a0dd27e2ab661b58cc7dc2",
        ),
        (
            20,
            "5b0e8cc447b9704395fb4209979ca79c5be1a2e64710a963c9d528bc4994acb55f647b0060dfe1fa8779a33a096169b52f141b58138e24a8ed557dcc61a3ae2e",
        ),
        (
            127,
            "2811d137b4e1375864f9afd5b035bd537cd5245c716862e9f57b820c87afae6fbc42c8be2763170722d2f7e7792407092b72d96086c2c0f0797bf1ff77dd4200",
        ),
        (
            128,
            "72a8e04283386663367891619c0dce1e92063a8e0fbda4608a4f7664e8f7f18026e773ffbfd904e8d8931859bb03fd78ae25884c216eae8361bd8e5f0120ef2a",
        ),
        (
            129,
            "a43a24f075cefa3190319043be746c7857c3fa634050cf9fa2c1c31b20bb999515203ae783e0459731bd58401250ef304343261eef3b70c7ec3d281c85a9e7a1",
        ),
        (
            200,
            "a3e643f4de304481cdea4b04c420f31a4e7dcb07d71980889c00eab22a3a9fc4556f51abb65b12d1cc92f75fb05c0ce9c60d09bd898c11a0182efe398eefc0f6",
        ),
    ];
    for &(klen, expected) in hmac512_cases {
        let key = vec![0xAAu8; klen];
        assert_eq!(
            to_hex_lower(&crate::hmac_sha512(&key, msg)),
            expected,
            "HMAC-SHA512 mismatch at key_len={klen}"
        );
    }

    // 5. PBKDF2 multi-block boundary lengths across SHA256/384/512
    let pbkdf2_cases: &[(crate::CryptoHashKind, usize, &str)] = &[
        (crate::CryptoHashKind::Sha256, 1, "ae"),
        (
            crate::CryptoHashKind::Sha256,
            31,
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c",
        ),
        (
            crate::CryptoHashKind::Sha256,
            32,
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
        ),
        (
            crate::CryptoHashKind::Sha256,
            33,
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c4383",
        ),
        (
            crate::CryptoHashKind::Sha256,
            64,
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43830651afcb5c862f0b249bd031f7a67520d136470f5ec271ece91c07773253d9",
        ),
        (
            crate::CryptoHashKind::Sha256,
            65,
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43830651afcb5c862f0b249bd031f7a67520d136470f5ec271ece91c07773253d93e",
        ),
        (crate::CryptoHashKind::Sha384, 1, "54"),
        (
            crate::CryptoHashKind::Sha384,
            48,
            "54f775c6d790f21930459162fc535dbf04a939185127016a04176a0730c6f1f4fb48832ad1261baadd2cedd50814b1c8",
        ),
        (
            crate::CryptoHashKind::Sha384,
            49,
            "54f775c6d790f21930459162fc535dbf04a939185127016a04176a0730c6f1f4fb48832ad1261baadd2cedd50814b1c806",
        ),
        (
            crate::CryptoHashKind::Sha384,
            96,
            "54f775c6d790f21930459162fc535dbf04a939185127016a04176a0730c6f1f4fb48832ad1261baadd2cedd50814b1c806ad1bbf43ebdc9d047904bf7ceafe1ebeeba01a91d12a600a7606046edeaaae8d02e87146e3fc7f2fda3596dbbe6112",
        ),
        (crate::CryptoHashKind::Sha512, 1, "e1"),
        (
            crate::CryptoHashKind::Sha512,
            64,
            "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53cf76cab2868a39b9f7840edce4fef5a82be67335c77a6068e04112754f27ccf4e",
        ),
        (
            crate::CryptoHashKind::Sha512,
            65,
            "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53cf76cab2868a39b9f7840edce4fef5a82be67335c77a6068e04112754f27ccf4e47",
        ),
        (
            crate::CryptoHashKind::Sha512,
            96,
            "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53cf76cab2868a39b9f7840edce4fef5a82be67335c77a6068e04112754f27ccf4e473e311ad827b68945f4e2dddb204c78e40e2495141e411cd272d020640d673c",
        ),
    ];
    for &(alg, out_len, expected) in pbkdf2_cases {
        assert_eq!(
            to_hex_lower(&crate::pbkdf2(alg, b"password", b"salt", 2, out_len)),
            expected,
            "PBKDF2 mismatch for {alg:?} out_len={out_len}"
        );
    }

    // 6. HKDF multi-block boundary lengths across SHA256/384/512
    let hkdf_cases: &[(crate::CryptoHashKind, usize, &str)] = &[
        (crate::CryptoHashKind::Sha256, 1, "ed"),
        (
            crate::CryptoHashKind::Sha256,
            32,
            "ed0aacaea9caa1433aa813c7cb8b8f5862d6dcab0c0b35e74d2d3e8bae82c491",
        ),
        (
            crate::CryptoHashKind::Sha256,
            33,
            "ed0aacaea9caa1433aa813c7cb8b8f5862d6dcab0c0b35e74d2d3e8bae82c491cb",
        ),
        (
            crate::CryptoHashKind::Sha256,
            64,
            "ed0aacaea9caa1433aa813c7cb8b8f5862d6dcab0c0b35e74d2d3e8bae82c491cb08d1d90e315a996c5563ed95fe93a37a92195920ae41d0b1a18d3241c379e3",
        ),
        (
            crate::CryptoHashKind::Sha256,
            65,
            "ed0aacaea9caa1433aa813c7cb8b8f5862d6dcab0c0b35e74d2d3e8bae82c491cb08d1d90e315a996c5563ed95fe93a37a92195920ae41d0b1a18d3241c379e30b",
        ),
        (
            crate::CryptoHashKind::Sha256,
            128,
            "ed0aacaea9caa1433aa813c7cb8b8f5862d6dcab0c0b35e74d2d3e8bae82c491cb08d1d90e315a996c5563ed95fe93a37a92195920ae41d0b1a18d3241c379e30b0660352c2b22b67d5c9c54b6b6761251e94f0e7c1e3b9a4ee487c716724829752e0300ee8b7b19a19fb741f8f38040de76d3306f75af76cd459ef6ef61d0f5",
        ),
        (crate::CryptoHashKind::Sha384, 1, "77"),
        (
            crate::CryptoHashKind::Sha384,
            48,
            "77210d1f9ed9ea76a8f513a14dad6235f39627e35e12ef7bb665ffc402592d7f7a018810b2eca2651f2814821c7cfe14",
        ),
        (
            crate::CryptoHashKind::Sha384,
            49,
            "77210d1f9ed9ea76a8f513a14dad6235f39627e35e12ef7bb665ffc402592d7f7a018810b2eca2651f2814821c7cfe14be",
        ),
        (
            crate::CryptoHashKind::Sha384,
            96,
            "77210d1f9ed9ea76a8f513a14dad6235f39627e35e12ef7bb665ffc402592d7f7a018810b2eca2651f2814821c7cfe14be92adc6933f6d64edc73e06a49bb433a83f7362b4fa856fe7b6ed72678eebc9f0ab99f20376cd1bdb561a7db867504d",
        ),
        (crate::CryptoHashKind::Sha512, 1, "d4"),
        (
            crate::CryptoHashKind::Sha512,
            64,
            "d4d0bb5f736bb1d1ab37f3bf9268586120d1d1091b12b11219fcbd36b8c28835a71c2b8b263c0a74b173dc2295be3eb2f2934753599a4adc38ca74e878c0b4b2",
        ),
        (
            crate::CryptoHashKind::Sha512,
            65,
            "d4d0bb5f736bb1d1ab37f3bf9268586120d1d1091b12b11219fcbd36b8c28835a71c2b8b263c0a74b173dc2295be3eb2f2934753599a4adc38ca74e878c0b4b2fe",
        ),
        (
            crate::CryptoHashKind::Sha512,
            128,
            "d4d0bb5f736bb1d1ab37f3bf9268586120d1d1091b12b11219fcbd36b8c28835a71c2b8b263c0a74b173dc2295be3eb2f2934753599a4adc38ca74e878c0b4b2feaedb76ff344e6398aa5d517f9edff1a4dd9a71c93d6f65d9adaed4203e8bfd900474e8ab4e8cda634aeeae73f36246e035f9d7510720f6ab2e1347aea69ae2",
        ),
    ];
    for &(alg, out_len, expected) in hkdf_cases {
        let derived = crate::hkdf_derive_key(
            alg,
            b"forge-ikm",
            out_len,
            Some(b"forge-salt"),
            Some(b"forge-info"),
        );
        assert_eq!(
            derived.map(|bytes| to_hex_lower(&bytes)),
            Ok(expected.to_owned()),
            "HKDF mismatch for {alg:?} out_len={out_len}"
        );
    }
    assert_eq!(
        crate::hkdf_derive_key(crate::CryptoHashKind::Sha256, b"ikm", 0, None, None),
        Err(BuiltInExceptionKind::ArgumentOutOfRangeException)
    );
    assert_eq!(
        crate::hkdf_derive_key(
            crate::CryptoHashKind::Sha256,
            b"ikm",
            255 * 32 + 1,
            None,
            None
        ),
        Err(BuiltInExceptionKind::ArgumentOutOfRangeException)
    );
}

struct FailingEntropySource;

impl forge_foundation::EntropySource for FailingEntropySource {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<()> {
        Err(ForgeError::new(
            forge_foundation::ERR_OS_ENTROPY_FAILED,
            "injected OS CSPRNG failure for fail-closed test",
        )
        .with_context(format!("requested {} byte(s)", dest.len())))
    }
}

struct FailingEntropyHost {
    inner: TestHost,
}

impl FailingEntropyHost {
    fn new() -> Self {
        Self {
            inner: TestHost::new(0),
        }
    }
}

impl CoreLibHost for FailingEntropyHost {
    fn write_stdout(&mut self, text: &str) -> Result<()> {
        self.inner.write_stdout(text)
    }

    fn write_stdout_line(&mut self, text: &str) -> Result<()> {
        self.inner.write_stdout_line(text)
    }

    fn load_byref(&self, target: ByRefTarget) -> Result<CoreValue> {
        self.inner.load_byref(target)
    }

    fn store_byref(&mut self, target: ByRefTarget, value: CoreValue) -> Result<()> {
        self.inner.store_byref(target, value)
    }

    fn maybe_collect_garbage(&mut self, heap: &mut GcHeap, extra_roots: &[GcRef]) -> Result<()> {
        self.inner.maybe_collect_garbage(heap, extra_roots)
    }

    fn entropy_source(&self) -> &dyn forge_foundation::EntropySource {
        &FailingEntropySource
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn security_audit_f14_os_csprng_all_overloads_and_fail_closed() -> Result<()> {
    // 1. Verify no weak RandomState / SystemTime / counter fallback remains in crypto.rs
    let crypto_src = include_str!("crypto.rs");
    for forbidden in [
        "RandomState::new",
        "SystemTime",
        "ENTROPY_COUNTER",
        "RNG_COUNTER",
    ] {
        assert!(
            !crypto_src.contains(forbidden),
            "cryptographic RNG module must not contain fallback symbol `{forbidden}`"
        );
    }

    // 2. Direct OS CSPRNG fills across 0, 1, 16, 32, 64, 128, and boundary sizes
    for len in [0usize, 1, 16, 32, 64, 128, 1024] {
        let mut buf = vec![0u8; len];
        crate::fill_secure_random_bytes(&mut buf)?;
        if len >= 16 {
            assert!(
                buf.iter().any(|&b| b != 0),
                "OS CSPRNG returned all zeros for len={len}"
            );
        }
    }
    let mut r1 = [0u8; 32];
    let mut r2 = [0u8; 32];
    crate::fill_secure_random_bytes(&mut r1)?;
    crate::fill_secure_random_bytes(&mut r2)?;
    assert_ne!(r1, r2);

    // 3. Direct fail-closed entropy source injection
    let mut empty = [];
    crate::fill_secure_random_bytes_with_entropy(&mut empty, &FailingEntropySource)?;
    for len in [1usize, 16, 32, 64] {
        let mut sentinel = vec![0xCCu8; len];
        let err =
            crate::fill_secure_random_bytes_with_entropy(&mut sentinel, &FailingEntropySource)
                .err();
        let Some(err) = err else {
            return Err(ForgeError::runtime(
                590,
                format!("expected fail-closed error for len={len}"),
            ));
        };
        assert_eq!(err.code(), forge_foundation::ERR_OS_ENTROPY_FAILED);
        assert!(
            sentinel.iter().all(|&b| b == 0xCC),
            "buffer must remain untouched on entropy failure"
        );
    }

    // 4. Managed RandomNumberGenerator static & instance overloads via OS CSPRNG
    let mut heap = GcHeap::new(GcPolicy::default());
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

    let get_bytes_int_sig = sig(
        false,
        vec![ElementType::I4],
        ElementType::SzArray(Box::new(ElementType::U1)),
    );
    for len in [0i32, 1, 16, 32, 64] {
        let out = dispatch_static_method(
            &mut ctx,
            "System.Security.Cryptography",
            "RandomNumberGenerator",
            "GetBytes",
            &get_bytes_int_sig,
            &[CoreValue::I32(len)],
        )?;
        let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(arr_ref))) = out else {
            return Err(ForgeError::runtime(590, "expected byte[] from GetBytes"));
        };
        let (_, actual_len) = ctx.heap.array_info(arr_ref)?;
        assert_eq!(actual_len, usize::try_from(len).unwrap_or(0));
    }

    let span_sig_static = sig(
        false,
        vec![ElementType::GenericInst {
            is_value_type: true,
            generic_type: MetadataToken::from_raw(0),
            type_args: vec![ElementType::U1],
        }],
        ElementType::Void,
    );
    let fill_arr = ctx.heap.alloc_array(ArrayElementKind::U8, 64)?;
    let fill_span = ctx.heap.alloc_span(
        TypeId::SPAN_OF_T,
        false,
        ArrayElementKind::U8,
        forge_gc::SpanBacking::Array(fill_arr),
        0,
        64,
    )?;
    let out = dispatch_static_method(
        &mut ctx,
        "System.Security.Cryptography",
        "RandomNumberGenerator",
        "Fill",
        &span_sig_static,
        &[CoreValue::ObjectRef(fill_span)],
    )?;
    assert_eq!(out, CoreLibOutcome::Returned(None));

    // GetInt32(int) and GetInt32(int, int)
    let get_int32_1_sig = sig(false, vec![ElementType::I4], ElementType::I4);
    let get_int32_2_sig = sig(
        false,
        vec![ElementType::I4, ElementType::I4],
        ElementType::I4,
    );
    assert_eq!(
        dispatch_static_method(
            &mut ctx,
            "System.Security.Cryptography",
            "RandomNumberGenerator",
            "GetInt32",
            &get_int32_1_sig,
            &[CoreValue::I32(1)],
        )?,
        CoreLibOutcome::Returned(Some(CoreValue::I32(0)))
    );
    assert!(matches!(
        dispatch_static_method(
            &mut ctx,
            "System.Security.Cryptography",
            "RandomNumberGenerator",
            "GetInt32",
            &get_int32_1_sig,
            &[CoreValue::I32(0)],
        )?,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::ArgumentOutOfRangeException,
            ..
        }
    ));
    for _ in 0..32 {
        let CoreLibOutcome::Returned(Some(CoreValue::I32(v))) = dispatch_static_method(
            &mut ctx,
            "System.Security.Cryptography",
            "RandomNumberGenerator",
            "GetInt32",
            &get_int32_1_sig,
            &[CoreValue::I32(100)],
        )?
        else {
            return Err(ForgeError::runtime(590, "expected i32 from GetInt32(int)"));
        };
        assert!((0..100).contains(&v));

        let CoreLibOutcome::Returned(Some(CoreValue::I32(v2))) = dispatch_static_method(
            &mut ctx,
            "System.Security.Cryptography",
            "RandomNumberGenerator",
            "GetInt32",
            &get_int32_2_sig,
            &[CoreValue::I32(-25), CoreValue::I32(25)],
        )?
        else {
            return Err(ForgeError::runtime(
                590,
                "expected i32 from GetInt32(int, int)",
            ));
        };
        assert!((-25..25).contains(&v2));
    }
    assert!(matches!(
        dispatch_static_method(
            &mut ctx,
            "System.Security.Cryptography",
            "RandomNumberGenerator",
            "GetInt32",
            &get_int32_2_sig,
            &[CoreValue::I32(10), CoreValue::I32(10)],
        )?,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::ArgumentException,
            ..
        }
    ));

    // Create() + instance GetBytes(byte[]), GetBytes(byte[], int, int), GetBytes(Span<byte>)
    let create_sig = sig(false, vec![], ElementType::Object);
    let CoreLibOutcome::Returned(Some(rng_val)) = dispatch_static_method(
        &mut ctx,
        "System.Security.Cryptography",
        "RandomNumberGenerator",
        "Create",
        &create_sig,
        &[],
    )?
    else {
        return Err(ForgeError::runtime(590, "expected RNG instance"));
    };

    let inst_arr_sig = sig(
        true,
        vec![ElementType::SzArray(Box::new(ElementType::U1))],
        ElementType::Void,
    );
    let inst_slice_sig = sig(
        true,
        vec![
            ElementType::SzArray(Box::new(ElementType::U1)),
            ElementType::I4,
            ElementType::I4,
        ],
        ElementType::Void,
    );
    let inst_span_sig = sig(
        true,
        vec![ElementType::GenericInst {
            is_value_type: true,
            generic_type: MetadataToken::from_raw(0),
            type_args: vec![ElementType::U1],
        }],
        ElementType::Void,
    );
    let b1 = ctx.heap.alloc_array(ArrayElementKind::U8, 32)?;
    assert_eq!(
        dispatch_instance_method(
            &mut ctx,
            "System.Security.Cryptography",
            "RandomNumberGenerator",
            "GetBytes",
            &inst_arr_sig,
            rng_val,
            &[CoreValue::ObjectRef(b1)],
        )?,
        CoreLibOutcome::Returned(None)
    );
    let b2 = ctx.heap.alloc_array(ArrayElementKind::U8, 32)?;
    assert_eq!(
        dispatch_instance_method(
            &mut ctx,
            "System.Security.Cryptography",
            "RandomNumberGenerator",
            "GetBytes",
            &inst_slice_sig,
            rng_val,
            &[
                CoreValue::ObjectRef(b2),
                CoreValue::I32(4),
                CoreValue::I32(16)
            ],
        )?,
        CoreLibOutcome::Returned(None)
    );
    let s2 = ctx.heap.alloc_span(
        TypeId::SPAN_OF_T,
        false,
        ArrayElementKind::U8,
        forge_gc::SpanBacking::Array(b2),
        0,
        32,
    )?;
    assert_eq!(
        dispatch_instance_method(
            &mut ctx,
            "System.Security.Cryptography",
            "RandomNumberGenerator",
            "GetBytes",
            &inst_span_sig,
            rng_val,
            &[CoreValue::ObjectRef(s2)],
        )?,
        CoreLibOutcome::Returned(None)
    );

    // 5. Fail-closed verification across EVERY managed RandomNumberGenerator & default HMACSHA* path
    let mut failing_host = FailingEntropyHost::new();
    let mut fail_ctx = CoreLibContext {
        heap: &mut heap,
        types: &types,
        monitors: &monitors,
        thread_id: ManagedThreadId::MAIN,
        host: &mut failing_host,
    };

    let err = dispatch_static_method(
        &mut fail_ctx,
        "System.Security.Cryptography",
        "RandomNumberGenerator",
        "GetBytes",
        &get_bytes_int_sig,
        &[CoreValue::I32(32)],
    )
    .err();
    assert_eq!(
        err.map(|e| e.code()),
        Some(forge_foundation::ERR_OS_ENTROPY_FAILED)
    );

    let untouched_arr = fail_ctx.heap.alloc_array_with_storage(
        ArrayElementKind::U8,
        forge_gc::ArrayStorage::U8(vec![0xA5u8; 32]),
    )?;
    let untouched_span = fail_ctx.heap.alloc_span(
        TypeId::SPAN_OF_T,
        false,
        ArrayElementKind::U8,
        forge_gc::SpanBacking::Array(untouched_arr),
        0,
        32,
    )?;
    let err = dispatch_static_method(
        &mut fail_ctx,
        "System.Security.Cryptography",
        "RandomNumberGenerator",
        "Fill",
        &span_sig_static,
        &[CoreValue::ObjectRef(untouched_span)],
    )
    .err();
    assert_eq!(
        err.map(|e| e.code()),
        Some(forge_foundation::ERR_OS_ENTROPY_FAILED)
    );
    for i in 0..32 {
        let (_, mv) = fail_ctx.heap.get_array_element(untouched_arr, i)?;
        assert_eq!(mv, ManagedValue::I32(0xA5));
    }

    let err = dispatch_static_method(
        &mut fail_ctx,
        "System.Security.Cryptography",
        "RandomNumberGenerator",
        "GetInt32",
        &get_int32_1_sig,
        &[CoreValue::I32(100)],
    )
    .err();
    assert_eq!(
        err.map(|e| e.code()),
        Some(forge_foundation::ERR_OS_ENTROPY_FAILED)
    );

    let err = dispatch_static_method(
        &mut fail_ctx,
        "System.Security.Cryptography",
        "RandomNumberGenerator",
        "GetInt32",
        &get_int32_2_sig,
        &[CoreValue::I32(-10), CoreValue::I32(10)],
    )
    .err();
    assert_eq!(
        err.map(|e| e.code()),
        Some(forge_foundation::ERR_OS_ENTROPY_FAILED)
    );

    let err = dispatch_instance_method(
        &mut fail_ctx,
        "System.Security.Cryptography",
        "RandomNumberGenerator",
        "GetBytes",
        &inst_arr_sig,
        rng_val,
        &[CoreValue::ObjectRef(untouched_arr)],
    )
    .err();
    assert_eq!(
        err.map(|e| e.code()),
        Some(forge_foundation::ERR_OS_ENTROPY_FAILED)
    );

    let err = dispatch_instance_method(
        &mut fail_ctx,
        "System.Security.Cryptography",
        "RandomNumberGenerator",
        "GetBytes",
        &inst_slice_sig,
        rng_val,
        &[
            CoreValue::ObjectRef(untouched_arr),
            CoreValue::I32(4),
            CoreValue::I32(16),
        ],
    )
    .err();
    assert_eq!(
        err.map(|e| e.code()),
        Some(forge_foundation::ERR_OS_ENTROPY_FAILED)
    );

    let err = dispatch_instance_method(
        &mut fail_ctx,
        "System.Security.Cryptography",
        "RandomNumberGenerator",
        "GetBytes",
        &inst_span_sig,
        rng_val,
        &[CoreValue::ObjectRef(untouched_span)],
    )
    .err();
    assert_eq!(
        err.map(|e| e.code()),
        Some(forge_foundation::ERR_OS_ENTROPY_FAILED)
    );

    let empty_ctor_sig = sig(true, vec![], ElementType::Void);
    for hmac_type in ["HMACSHA256", "HMACSHA384", "HMACSHA512"] {
        let err = dispatch_newobj(
            &mut fail_ctx,
            "System.Security.Cryptography",
            hmac_type,
            &empty_ctor_sig,
            &[],
        )
        .err();
        assert_eq!(
            err.map(|e| e.code()),
            Some(forge_foundation::ERR_OS_ENTROPY_FAILED),
            "{hmac_type}() default ctor must fail closed on OS CSPRNG error"
        );
    }

    // Seeded non-cryptographic System.Random(int) stays strictly separate and deterministic
    let seeded_ctor_sig = sig(true, vec![ElementType::I4], ElementType::Void);
    let seeded = dispatch_newobj(
        &mut fail_ctx,
        "System",
        "Random",
        &seeded_ctor_sig,
        &[CoreValue::I32(42)],
    )?;
    assert!(matches!(
        seeded,
        CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(_)))
    ));
    Ok(())
}

#[test]
fn security_audit_f18_hmac_dispose_zeroizes_key_and_preserves_outputs() -> Result<()> {
    let mut heap = GcHeap::new(GcPolicy::default());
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

    let key_bytes = vec![0x5Au8; 64];
    let key_arr = ctx
        .heap
        .alloc_array_with_storage(ArrayElementKind::U8, forge_gc::ArrayStorage::U8(key_bytes))?;
    let ctor_sig = sig(
        true,
        vec![ElementType::SzArray(Box::new(ElementType::U1))],
        ElementType::Void,
    );
    let dispose_sig = sig(true, vec![], ElementType::Void);

    for hmac_type in ["HMACSHA256", "HMACSHA384", "HMACSHA512"] {
        let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(h_ref))) = dispatch_newobj(
            &mut ctx,
            "System.Security.Cryptography",
            hmac_type,
            &ctor_sig,
            &[CoreValue::ObjectRef(key_arr)],
        )?
        else {
            return Err(ForgeError::runtime(590, "expected HMAC object"));
        };
        assert_eq!(
            dispatch_instance_method(
                &mut ctx,
                "System.Security.Cryptography",
                hmac_type,
                "Dispose",
                &dispose_sig,
                CoreValue::ObjectRef(h_ref),
                &[],
            )?,
            CoreLibOutcome::Returned(None)
        );
        match ctx.heap.get(h_ref)? {
            forge_gc::HeapObject::HmacSha256 { key, disposed }
            | forge_gc::HeapObject::HmacSha384 { key, disposed }
            | forge_gc::HeapObject::HmacSha512 { key, disposed } => {
                assert!(*disposed, "{hmac_type} should be marked disposed");
                assert!(
                    key.iter().all(|&b| b == 0),
                    "{hmac_type} key buffer should be zeroized on Dispose"
                );
            }
            _ => return Err(ForgeError::runtime(590, "unexpected heap object")),
        }
    }
    Ok(())
}

#[test]
fn security_audit_f17_independent_rustcrypto_crosscheck() {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::{Digest, Sha256, Sha384, Sha512};

    let msg_lengths: &[usize] = &[
        0, 1, 31, 32, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 256, 1000,
    ];
    let key_lengths: &[usize] = &[0, 1, 32, 63, 64, 65, 127, 128, 129, 200];

    let make_pattern = |len: usize, seed: u8| -> Vec<u8> {
        (0..len)
            .map(|i| {
                #[allow(clippy::cast_possible_truncation)]
                let idx = (i as u8).wrapping_mul(31).wrapping_add(seed);
                idx ^ seed.rotate_left(3)
            })
            .collect()
    };

    // 1. Cross-check SHA-256, SHA-384, SHA-512 across all block boundaries
    for &len in msg_lengths {
        let msg = make_pattern(len, 0x3A);

        let ref256: [u8; 32] = Sha256::digest(&msg).into();
        assert_eq!(
            crate::sha256(&msg),
            ref256,
            "SHA-256 mismatch vs RustCrypto sha2 at len={len}"
        );

        let ref384: [u8; 48] = Sha384::digest(&msg).into();
        assert_eq!(
            crate::sha384(&msg),
            ref384,
            "SHA-384 mismatch vs RustCrypto sha2 at len={len}"
        );

        let ref512: [u8; 64] = Sha512::digest(&msg).into();
        assert_eq!(
            crate::sha512(&msg),
            ref512,
            "SHA-512 mismatch vs RustCrypto sha2 at len={len}"
        );
    }

    // 2. Cross-check HMAC-SHA256, HMAC-SHA384, HMAC-SHA512 across all key & message boundaries
    for &klen in key_lengths {
        let key = make_pattern(klen, 0x7D);
        for &mlen in msg_lengths {
            let msg = make_pattern(mlen, 0xC5);

            let Ok(mut ref_h256) = Hmac::<Sha256>::new_from_slice(&key) else {
                unreachable!("HMAC-SHA256 accepts any key length");
            };
            ref_h256.update(&msg);
            let expected256: [u8; 32] = ref_h256.finalize().into_bytes().into();
            assert_eq!(
                crate::hmac_sha256(&key, &msg),
                expected256,
                "HMAC-SHA256 mismatch vs RustCrypto hmac at klen={klen}, mlen={mlen}"
            );

            let Ok(mut ref_h384) = Hmac::<Sha384>::new_from_slice(&key) else {
                unreachable!("HMAC-SHA384 accepts any key length");
            };
            ref_h384.update(&msg);
            let expected384: [u8; 48] = ref_h384.finalize().into_bytes().into();
            assert_eq!(
                crate::hmac_sha384(&key, &msg),
                expected384,
                "HMAC-SHA384 mismatch vs RustCrypto hmac at klen={klen}, mlen={mlen}"
            );

            let Ok(mut ref_h512) = Hmac::<Sha512>::new_from_slice(&key) else {
                unreachable!("HMAC-SHA512 accepts any key length");
            };
            ref_h512.update(&msg);
            let expected512: [u8; 64] = ref_h512.finalize().into_bytes().into();
            assert_eq!(
                crate::hmac_sha512(&key, &msg),
                expected512,
                "HMAC-SHA512 mismatch vs RustCrypto hmac at klen={klen}, mlen={mlen}"
            );
        }
    }
}

fn from_hex_test(hex: &str) -> Result<Vec<u8>> {
    assert_eq!(hex.len() % 2, 0);
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| ForgeError::runtime(590, "invalid hex hi"))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| ForgeError::runtime(590, "invalid hex lo"))?;
        #[allow(clippy::cast_possible_truncation)]
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

struct AesLimitedHost(crate::CoreLibResourceLimits);

impl CoreLibHost for AesLimitedHost {
    fn write_stdout(&mut self, _text: &str) -> Result<()> {
        Ok(())
    }
    fn write_stdout_line(&mut self, _text: &str) -> Result<()> {
        Ok(())
    }
    fn load_byref(&self, _target: ByRefTarget) -> Result<CoreValue> {
        Err(ForgeError::runtime(513, "unused"))
    }
    fn store_byref(&mut self, _target: ByRefTarget, _value: CoreValue) -> Result<()> {
        Err(ForgeError::runtime(513, "unused"))
    }
    fn maybe_collect_garbage(&mut self, _heap: &mut GcHeap, _extra_roots: &[GcRef]) -> Result<()> {
        Ok(())
    }
    fn resource_limits(&self) -> crate::CoreLibResourceLimits {
        self.0
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn phase31a_aes_gcm_nist_sp800_38d_vectors_and_security_contracts() -> Result<()> {
    // Official NIST SP 800-38D / GCM Test Cases 1..4 (AES-128-GCM) and 13..16 (AES-256-GCM).
    let vectors: &[(&str, &str, &str, &str, &str, &str, &str)] = &[
        (
            "TC1-AES128-Empty",
            "00000000000000000000000000000000",
            "000000000000000000000000",
            "",
            "",
            "",
            "58e2fccefa7e3061367f1d57a4e7455a",
        ),
        (
            "TC2-AES128-16BZero",
            "00000000000000000000000000000000",
            "000000000000000000000000",
            "00000000000000000000000000000000",
            "",
            "0388dace60b6a392f328c2b971b2fe78",
            "ab6e47d42cec13bdf53a67b21257bddf",
        ),
        (
            "TC3-AES128-64B-NoAAD",
            "feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
            "",
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
            "4d5c2af327cd64a62cf35abd2ba6fab4",
        ),
        (
            "TC4-AES128-60B-WithAAD",
            "feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
            "5bc94fbc3221a5db94fae95ae7121a47",
        ),
        (
            "TC13-AES256-Empty",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000",
            "",
            "",
            "",
            "530f8afbc74536b9a963b4f1c4cb738b",
        ),
        (
            "TC14-AES256-16BZero",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000",
            "00000000000000000000000000000000",
            "",
            "cea7403d4d606b6e074ec5d3baf39d18",
            "d0d1c8a799996bf0265b98b5d48ab919",
        ),
        (
            "TC15-AES256-64B-NoAAD",
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
            "",
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
            "b094dac5d93471bdec1a502270e3cc6c",
        ),
        (
            "TC16-AES256-60B-WithAAD",
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
            "76fc6ece0f4e1768cddf8853bb2d551b",
        ),
    ];

    for &(name, key_hex, iv_hex, pt_hex, aad_hex, ct_hex, tag_hex) in vectors {
        let key = from_hex_test(key_hex)?;
        let iv = from_hex_test(iv_hex)?;
        let pt = from_hex_test(pt_hex)?;
        let aad = from_hex_test(aad_hex)?;
        let expected_ct = from_hex_test(ct_hex)?;
        let expected_tag = from_hex_test(tag_hex)?;

        let sched = crate::AesGcmKeySchedule::new(&key)
            .map_err(|e| ForgeError::runtime(590, format!("{name}: key init failed: {e:?}")))?;
        let (ct, tag) = sched
            .encrypt(&iv, &pt, &aad, 16)
            .map_err(|e| ForgeError::runtime(590, format!("{name}: encrypt failed: {e:?}")))?;
        assert_eq!(ct, expected_ct, "{name}: ciphertext mismatch");
        assert_eq!(tag, expected_tag, "{name}: tag mismatch");

        let dec = sched
            .decrypt(&iv, &ct, &tag, &aad)
            .map_err(|e| ForgeError::runtime(590, format!("{name}: decrypt failed: {e:?}")))?;
        assert_eq!(dec, pt, "{name}: plaintext round-trip mismatch");

        // Tampered tag MUST fail with AuthenticationTagMismatchException AND zero plaintext_out.
        let mut bad_tag = tag.clone();
        bad_tag[0] ^= 0x01;
        let mut sentinel_pt = vec![0xAAu8; ct.len()];
        let err = crate::aes_gcm_decrypt_into(
            sched.round_keys(),
            sched.rounds(),
            sched.h_subkey(),
            &iv,
            &ct,
            &bad_tag,
            &aad,
            &mut sentinel_pt,
        );
        assert_eq!(
            err,
            Err(BuiltInExceptionKind::AuthenticationTagMismatchException),
            "{name}: tampered tag must fail authentication"
        );
        assert!(
            sentinel_pt.iter().all(|&b| b == 0),
            "{name}: plaintext buffer MUST be zeroed on tag mismatch"
        );
    }

    // AES-192-GCM (24-byte key) + 12-byte tag round-trip & invalid key rejection.
    let key192 = [0x42u8; 24];
    let sched192 = crate::AesGcmKeySchedule::new(&key192)
        .map_err(|e| ForgeError::runtime(590, format!("AES-192 init failed: {e:?}")))?;
    assert_eq!(sched192.rounds(), 12);
    let nonce = [0x11u8; 12];
    let msg = b"FORGE Phase 31A pure-safe AES-192-GCM";
    let (ct192, tag192) = sched192
        .encrypt(&nonce, msg, b"aad-192", 12)
        .map_err(|e| ForgeError::runtime(590, format!("AES-192 encrypt failed: {e:?}")))?;
    assert_eq!(tag192.len(), 12);
    let dec192 = sched192
        .decrypt(&nonce, &ct192, &tag192, b"aad-192")
        .map_err(|e| ForgeError::runtime(590, format!("AES-192 decrypt failed: {e:?}")))?;
    assert_eq!(dec192.as_slice(), msg);
    assert_eq!(
        crate::AesGcmKeySchedule::new(&[0u8; 15]).err(),
        Some(BuiltInExceptionKind::CryptographicException)
    );

    // CoreLib Dispose() zeroizes stored round keys + H subkey and rejects subsequent operations.
    let mut heap = GcHeap::new(GcPolicy::default());
    let types = TypeTable::builtin_only();
    let monitors = MonitorTable::new();
    let mut host = AesLimitedHost(crate::CoreLibResourceLimits {
        max_array_elements: 4096,
        max_temp_alloc_bytes: 128,
        max_crypto_output_bytes: 64,
    });
    let mut ctx = CoreLibContext {
        heap: &mut heap,
        types: &types,
        monitors: &monitors,
        thread_id: ManagedThreadId::MAIN,
        host: &mut host,
    };

    let key_arr = ctx
        .heap
        .alloc_array_with_elements(ArrayElementKind::U8, vec![ManagedValue::I32(7); 16])?;
    let ctor_sig = MethodSig {
        has_this: true,
        explicit_this: false,
        calling_convention: 0,
        generic_param_count: 0,
        return_type: ElementType::Void,
        params: vec![
            ElementType::SzArray(Box::new(ElementType::U1)),
            ElementType::I4,
        ],
    };
    let CoreLibOutcome::Returned(Some(CoreValue::ObjectRef(aes_ref))) = dispatch_newobj(
        &mut ctx,
        "System.Security.Cryptography",
        "AesGcm",
        &ctor_sig,
        &[CoreValue::ObjectRef(key_arr), CoreValue::I32(16)],
    )?
    else {
        return Err(ForgeError::runtime(590, "expected AesGcm handle"));
    };

    // Enforce RuntimeResourcePolicy (max_crypto_output_bytes = 64 -> 128-byte payload throws OOM).
    let nonce_arr = ctx
        .heap
        .alloc_array_with_elements(ArrayElementKind::U8, vec![ManagedValue::I32(1); 12])?;
    let oversized_plain = ctx
        .heap
        .alloc_array_with_elements(ArrayElementKind::U8, vec![ManagedValue::I32(2); 128])?;
    let oversized_cipher = ctx
        .heap
        .alloc_array_with_elements(ArrayElementKind::U8, vec![ManagedValue::I32(0); 128])?;
    let tag_arr = ctx
        .heap
        .alloc_array_with_elements(ArrayElementKind::U8, vec![ManagedValue::I32(0); 16])?;
    let enc_sig = MethodSig {
        has_this: true,
        explicit_this: false,
        calling_convention: 0,
        generic_param_count: 0,
        return_type: ElementType::Void,
        params: vec![
            ElementType::SzArray(Box::new(ElementType::U1)),
            ElementType::SzArray(Box::new(ElementType::U1)),
            ElementType::SzArray(Box::new(ElementType::U1)),
            ElementType::SzArray(Box::new(ElementType::U1)),
            ElementType::SzArray(Box::new(ElementType::U1)),
        ],
    };
    let oom_out = dispatch_instance_method(
        &mut ctx,
        "System.Security.Cryptography",
        "AesGcm",
        "Encrypt",
        &enc_sig,
        CoreValue::ObjectRef(aes_ref),
        &[
            CoreValue::ObjectRef(nonce_arr),
            CoreValue::ObjectRef(oversized_plain),
            CoreValue::ObjectRef(oversized_cipher),
            CoreValue::ObjectRef(tag_arr),
            CoreValue::Null,
        ],
    )?;
    assert!(matches!(
        oom_out,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::OutOfMemoryException,
            ..
        }
    ));

    // Dispose zeroizes stored key material and causes subsequent Encrypt to throw ObjectDisposedException.
    crate::dispose_crypto_object(&mut ctx, aes_ref)?;
    if let forge_gc::HeapObject::AesGcm {
        round_keys,
        h_subkey,
        disposed,
        ..
    } = ctx.heap.get(aes_ref)?
    {
        assert!(*disposed);
        assert!(round_keys.iter().all(|&w| w == 0));
        assert!(h_subkey.iter().all(|&b| b == 0));
    } else {
        return Err(ForgeError::runtime(590, "expected HeapObject::AesGcm"));
    }

    let small_plain = ctx
        .heap
        .alloc_array_with_elements(ArrayElementKind::U8, vec![ManagedValue::I32(3); 16])?;
    let small_cipher = ctx
        .heap
        .alloc_array_with_elements(ArrayElementKind::U8, vec![ManagedValue::I32(0); 16])?;
    let disposed_out = dispatch_instance_method(
        &mut ctx,
        "System.Security.Cryptography",
        "AesGcm",
        "Encrypt",
        &enc_sig,
        CoreValue::ObjectRef(aes_ref),
        &[
            CoreValue::ObjectRef(nonce_arr),
            CoreValue::ObjectRef(small_plain),
            CoreValue::ObjectRef(small_cipher),
            CoreValue::ObjectRef(tag_arr),
            CoreValue::Null,
        ],
    )?;
    assert!(matches!(
        disposed_out,
        CoreLibOutcome::Thrown {
            kind: BuiltInExceptionKind::ObjectDisposedException,
            ..
        }
    ));
    Ok(())
}
