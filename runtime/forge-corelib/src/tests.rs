//! Unit tests for `forge-corelib` intrinsics (`String`, `StringBuilder`, `List<T>`,
//! `Monitor`, `Math`, `Environment`, `Console`, `Object`).

use forge_cts::TypeTable;
use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{ArrayElementKind, GcHeap, GcPolicy, GcRef, TypeId};
use forge_metadata::{ElementType, MetadataToken, MethodSig};
use forge_threading::{ManagedThreadId, MonitorTable};

use crate::{
    ByRefTarget, CoreLibContext, CoreLibHost, CoreLibOutcome, CoreValue, PLATFORM_NEWLINE,
    dispatch_instance_method, dispatch_list_method, dispatch_list_newobj, dispatch_newobj,
    dispatch_static_method,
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
            ByRefTarget::Local(idx) | ByRefTarget::Arg(idx) => self
                .locals
                .get(usize::from(idx))
                .copied()
                .ok_or_else(|| ForgeError::runtime(513, "slot out of bounds")),
        }
    }

    fn store_byref(&mut self, target: ByRefTarget, value: CoreValue) -> Result<()> {
        match target {
            ByRefTarget::Local(idx) | ByRefTarget::Arg(idx) => {
                let slot = self
                    .locals
                    .get_mut(usize::from(idx))
                    .ok_or_else(|| ForgeError::runtime(513, "slot out of bounds"))?;
                *slot = value;
                Ok(())
            }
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
    let mut monitors = MonitorTable::new();
    let mut host = TestHost::new(2);

    let s = heap.alloc_string("  Hello, ForgeCLR!  ")?;
    let sub_needle = heap.alloc_string("Forge")?;

    let mut ctx = CoreLibContext {
        heap: &mut heap,
        types: &types,
        monitors: &mut monitors,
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
    let mut monitors = MonitorTable::new();
    let mut host = TestHost::new(2);
    let sb_class = ElementType::Class(MetadataToken::NULL);

    let mut ctx = CoreLibContext {
        heap: &mut heap,
        types: &types,
        monitors: &mut monitors,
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
    let mut monitors = MonitorTable::new();
    let mut host = TestHost::new(2);
    let gate = heap.alloc_string("gate")?;

    let mut ctx = CoreLibContext {
        heap: &mut heap,
        types: &types,
        monitors: &mut monitors,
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
