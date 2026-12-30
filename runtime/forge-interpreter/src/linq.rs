//! Deferred and terminal `System.Linq.Enumerable` + `IEnumerable<T>` / `IEnumerator<T>`
//! continuation state machine for `forge-interpreter` (`Phase 14C`).
//!
//! All managed callbacks (`IEnumerable<T>.GetEnumerator`, `IEnumerator.MoveNext`,
//! `IEnumerator<T>.get_Current`, `IDisposable.Dispose`, and `Func<...>` delegates) run as
//! genuine [`crate::frame::CallFrame`] activations on the interpreter call stack so
//! precise GC root tracing (`CallFrame::collect_roots`), two-pass `forge-eh` exception
//! unwinding, and instruction/depth guardrails apply uniformly with zero `unsafe` code.

use core::cmp::Ordering;

use forge_corelib::{
    CoreLibOutcome, ForgeDecimal, FrozenSetBulkOp, HashSetBulkOp, SortedSetBulkOp,
    apply_frozen_set_bulk_op, apply_hash_set_bulk_op, apply_sorted_set_bulk_op,
    compare_managed_values, compare_managed_values_with_comparer, linked_list_append_value,
    managed_values_equal, managed_values_equal_with_comparer, populate_ordered_dictionary,
    populate_sorted_set_builtin, write_lines_to_path,
};
use forge_eh::BuiltInExceptionKind;
use forge_foundation::{ForgeError, Result};
use forge_gc::{
    ArrayElementKind, EnumeratorKind, GcRef, HeapObject, LinqEnumeratorState, LinqSequenceKind,
    ManagedValue, OrderKeySpec, TypeId,
};
use forge_metadata::ElementType;

use crate::heap::Value;

/// Numeric kind used by `Sum` and `Average` LINQ terminal operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumericKind {
    /// `System.Int32`.
    I32,
    /// `System.Int64`.
    I64,
    /// `System.Single`.
    F32,
    /// `System.Double`.
    F64,
    /// `System.Decimal`.
    Decimal,
}

/// Active state for a terminal `System.Linq.Enumerable` operator (`First`, `Last`, `Single`,
/// `Any`, `All`, `Contains`, `Count`, `Sum`, `Min`, `Max`, `Average`, `Aggregate`,
/// `ToList`, `ToArray`, `ToDictionary`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalState {
    /// `ToList<T>(source)`.
    ToList {
        /// Closed `List<T>` runtime [`TypeId`].
        list_type_id: TypeId,
        /// Element type `T`.
        elem_type: ElementType,
        /// Element kind for `HeapObject::List`.
        elem_kind: ArrayElementKind,
        /// Accumulated items.
        items: Vec<ManagedValue>,
    },
    /// `ToArray<T>(source)`.
    ToArray {
        /// Element type `T`.
        elem_type: ElementType,
        /// Element kind for `HeapObject::Array`.
        elem_kind: ArrayElementKind,
        /// Accumulated items.
        items: Vec<ManagedValue>,
    },
    /// `new HashSet<T>(IEnumerable<T>[, IEqualityComparer<T>])` / `Enumerable.ToHashSet<T>(source[, comparer])`.
    ToHashSet {
        /// Closed `HashSet<T>` runtime [`TypeId`].
        set_type_id: TypeId,
        /// Element type `T`.
        elem_type: ElementType,
        /// Element kind for `HeapObject::HashSet`.
        elem_kind: ArrayElementKind,
        /// Optional `IEqualityComparer<T>` handle.
        comparer: Option<GcRef>,
        /// Accumulated items.
        items: Vec<ManagedValue>,
    },
    /// `new Queue<T>(IEnumerable<T>)`.
    ToQueue {
        /// Closed `Queue<T>` runtime [`TypeId`].
        queue_type_id: TypeId,
        /// Element type `T`.
        elem_type: ElementType,
        /// Element kind for `HeapObject::Queue`.
        elem_kind: ArrayElementKind,
        /// Accumulated items.
        items: Vec<ManagedValue>,
    },
    /// `new Stack<T>(IEnumerable<T>)`.
    ToStack {
        /// Closed `Stack<T>` runtime [`TypeId`].
        stack_type_id: TypeId,
        /// Element type `T`.
        elem_type: ElementType,
        /// Element kind for `HeapObject::Stack`.
        elem_kind: ArrayElementKind,
        /// Accumulated items.
        items: Vec<ManagedValue>,
    },
    /// `new ConcurrentQueue<T>(IEnumerable<T>)`.
    ToConcurrentQueue {
        /// Closed `ConcurrentQueue<T>` runtime [`TypeId`].
        queue_type_id: TypeId,
        /// Element type `T`.
        elem_type: ElementType,
        /// Element kind for `HeapObject::ConcurrentQueue`.
        elem_kind: ArrayElementKind,
        /// Accumulated items.
        items: Vec<ManagedValue>,
    },
    /// `new ConcurrentBag<T>(IEnumerable<T>)`.
    ToConcurrentBag {
        /// Closed `ConcurrentBag<T>` runtime [`TypeId`].
        bag_type_id: TypeId,
        /// Element type `T`.
        elem_type: ElementType,
        /// Element kind for `HeapObject::ConcurrentBag`.
        elem_kind: ArrayElementKind,
        /// Accumulated items.
        items: Vec<ManagedValue>,
    },
    /// `HashSet<T>.UnionWith` / `IntersectWith` / `ExceptWith` / `IsSubsetOf` / `SetEquals`.
    HashSetOp {
        /// Target `HashSet<T>` receiver handle.
        set_ref: GcRef,
        /// Bulk set-algebra operation.
        op: HashSetBulkOp,
        /// Element type `T`.
        elem_type: ElementType,
        /// Materialized items from `other`.
        items: Vec<ManagedValue>,
    },
    /// `new SortedSet<T>(IEnumerable<T>[, IComparer<T>])`.
    ToSortedSet {
        /// Closed `SortedSet<T>` runtime [`TypeId`].
        set_type_id: TypeId,
        /// Element type `T`.
        elem_type: ElementType,
        /// Element kind for `HeapObject::SortedSet`.
        elem_kind: ArrayElementKind,
        /// Optional `IComparer<T>` handle.
        comparer: Option<GcRef>,
        /// Accumulated items.
        items: Vec<ManagedValue>,
    },
    /// `SortedSet<T>.UnionWith` / `IntersectWith` / `ExceptWith` / `IsSubsetOf` / `SetEquals` / etc.
    SortedSetOp {
        /// Target `SortedSet<T>` receiver handle.
        set_ref: GcRef,
        /// Bulk set-algebra operation.
        op: SortedSetBulkOp,
        /// Element type `T`.
        elem_type: ElementType,
        /// Materialized items from `other`.
        items: Vec<ManagedValue>,
    },
    /// `new LinkedList<T>(IEnumerable<T>)`.
    ToLinkedList {
        /// Closed `LinkedList<T>` runtime [`TypeId`].
        list_type_id: TypeId,
        /// Closed `LinkedListNode<T>` runtime [`TypeId`].
        node_type_id: TypeId,
        /// Element type `T`.
        elem_type: ElementType,
        /// Element kind for `HeapObject::LinkedList`.
        elem_kind: ArrayElementKind,
        /// Accumulated items.
        items: Vec<ManagedValue>,
    },
    /// `string.Join<T>(separator, IEnumerable<T>)`.
    StringJoin {
        /// Separator string placed between formatted elements.
        separator: String,
        /// Element type `T`.
        elem_type: ElementType,
        /// Accumulated items.
        items: Vec<ManagedValue>,
    },
    /// `File.WriteAllLines(path, IEnumerable<string>)` / `File.AppendAllLines(path, IEnumerable<string>)`.
    FileWriteLines {
        /// Target filesystem path.
        path: String,
        /// `true` for `AppendAllLines`, `false` for `WriteAllLines`.
        append: bool,
        /// Accumulated string items.
        items: Vec<ManagedValue>,
    },
    /// `ToDictionary<TSource, TKey[, TElement]>(source, keySelector[, elemSelector][, comparer])`.
    ToDictionary {
        /// Closed `Dictionary<TKey, TElement>` runtime [`TypeId`].
        dict_type_id: TypeId,
        /// Key element type.
        key_type: ElementType,
        /// Value element type.
        val_type: ElementType,
        /// Key selector delegate `Func<TSource, TKey>`.
        key_selector: GcRef,
        /// Optional element selector delegate `Func<TSource, TElement>`.
        elem_selector: Option<GcRef>,
        /// Optional `IEqualityComparer<TKey>` handle.
        comparer: Option<GcRef>,
        /// Accumulated `(key, value)` entries.
        entries: Vec<(ManagedValue, ManagedValue)>,
    },
    /// `ImmutableArray.ToImmutableArray` / `ImmutableArray.CreateRange` / `ImmutableArray<T>.AddRange`.
    ToImmutableArray {
        /// Closed `ImmutableArray<T>` runtime [`TypeId`].
        imm_array_type_id: TypeId,
        /// Element type `T`.
        elem_type: ElementType,
        /// Element kind for the backing array.
        elem_kind: ArrayElementKind,
        /// Accumulated items (may be pre-seeded for `AddRange`).
        items: Vec<ManagedValue>,
    },
    /// `ImmutableList.ToImmutableList` / `ImmutableList.CreateRange` / `ImmutableList<T>.AddRange`.
    ToImmutableList {
        /// Closed `ImmutableList<T>` runtime [`TypeId`].
        imm_list_type_id: TypeId,
        /// Element type `T`.
        elem_type: ElementType,
        /// Element kind for the immutable list.
        elem_kind: ArrayElementKind,
        /// Accumulated items (may be pre-seeded for `AddRange`).
        items: Vec<ManagedValue>,
    },
    /// `ImmutableDictionary.ToImmutableDictionary` / `ImmutableDictionary.CreateRange`.
    ToImmutableDictionary {
        /// Closed `ImmutableDictionary<TKey, TValue>` runtime [`TypeId`].
        imm_dict_type_id: TypeId,
        /// Key element type.
        key_type: ElementType,
        /// Value element type.
        val_type: ElementType,
        /// Optional key selector delegate (`None` when source yields `KeyValuePair<K, V>`).
        key_selector: Option<GcRef>,
        /// Optional element selector delegate `Func<TSource, TElement>`.
        elem_selector: Option<GcRef>,
        /// Optional `IEqualityComparer<TKey>` handle.
        comparer: Option<GcRef>,
        /// Accumulated `(key, value)` entries.
        entries: Vec<(ManagedValue, ManagedValue)>,
    },
    /// `ImmutableArray<T>.Builder.AddRange(IEnumerable<T>)` / `ImmutableList<T>.Builder.AddRange(IEnumerable<T>)`.
    ImmutableBuilderAddRange {
        /// Target builder handle (`ImmutableArrayBuilder` or `ImmutableListBuilder`).
        builder_ref: GcRef,
        /// Element type `T`.
        elem_type: ElementType,
        /// Accumulated items to append.
        items: Vec<ManagedValue>,
    },
    /// `First` / `FirstOrDefault`.
    First {
        /// Whether to throw `InvalidOperationException` on empty/no match.
        require_match: bool,
        /// Default value returned if `!require_match` and no match is found.
        default_val: Value,
        /// Optional filter predicate `Func<T, bool>`.
        predicate: Option<GcRef>,
    },
    /// `Last` / `LastOrDefault`.
    Last {
        /// Whether to throw `InvalidOperationException` on empty/no match.
        require_match: bool,
        /// Default value returned if `!require_match` and no match is found.
        default_val: Value,
        /// Optional filter predicate `Func<T, bool>`.
        predicate: Option<GcRef>,
        /// Most recently matched value.
        found: Option<ManagedValue>,
    },
    /// `Single` / `SingleOrDefault`.
    Single {
        /// Whether to throw `InvalidOperationException` on empty/no match.
        require_match: bool,
        /// Default value returned if `!require_match` and no match is found.
        default_val: Value,
        /// Optional filter predicate `Func<T, bool>`.
        predicate: Option<GcRef>,
        /// First matched value (a second match throws `InvalidOperationException`).
        found: Option<ManagedValue>,
    },
    /// `ElementAt` / `ElementAtOrDefault`.
    ElementAt {
        /// Target 0-based index.
        target_index: usize,
        /// Current 0-based index.
        current_index: usize,
        /// Whether to throw `ArgumentOutOfRangeException` if out of range.
        require_match: bool,
        /// Default value returned if `!require_match` and out of range.
        default_val: Value,
    },
    /// `Any(source[, predicate])`.
    Any {
        /// Optional filter predicate `Func<T, bool>`.
        predicate: Option<GcRef>,
    },
    /// `All(source, predicate)`.
    All {
        /// Required predicate `Func<T, bool>`.
        predicate: GcRef,
    },
    /// `Contains(source, value)`.
    Contains {
        /// Target value to search for.
        needle: ManagedValue,
    },
    /// `Count` / `LongCount`.
    Count {
        /// `true` for `LongCount` (`i64`), `false` for `Count` (`i32`).
        is_long: bool,
        /// Optional filter predicate `Func<T, bool>`.
        predicate: Option<GcRef>,
        /// Running match count.
        count: i64,
    },
    /// `Sum` over `int` / `long` / `float` / `double` / `decimal` (direct or via selector).
    Sum {
        /// Numeric accumulator kind.
        kind: NumericKind,
        /// Optional projection delegate `Func<TSource, TNum>`.
        selector: Option<GcRef>,
        /// Running signed 32-bit sum.
        acc_i32: i32,
        /// Running signed 64-bit sum.
        acc_i64: i64,
        /// Running 64-bit floating-point sum (also used for `float` matching `.NET 10`).
        acc_f64_bits: u64,
        /// Running 128-bit `System.Decimal` sum.
        acc_decimal: ForgeDecimal,
    },
    /// `Average` over `int` / `long` / `float` / `double` / `decimal` (direct or via selector).
    Average {
        /// Numeric accumulator kind.
        kind: NumericKind,
        /// Optional projection delegate `Func<TSource, TNum>`.
        selector: Option<GcRef>,
        /// Running signed 64-bit sum (for `I32`/`I64`).
        sum_i64: i64,
        /// Running 64-bit floating-point sum (for `F32`/`F64`).
        sum_f64_bits: u64,
        /// Running 128-bit `System.Decimal` sum.
        sum_decimal: ForgeDecimal,
        /// Number of elements seen.
        count: i64,
    },
    /// `Min` / `Max` (direct or via selector).
    MinMax {
        /// `true` for `Max`, `false` for `Min`.
        is_max: bool,
        /// `true` if the result type is a value type (empty throws `InvalidOperationException`).
        is_value_type: bool,
        /// Optional projection delegate `Func<TSource, TResult>`.
        selector: Option<GcRef>,
        /// Current minimum or maximum value.
        best: Option<ManagedValue>,
    },
    /// `new OrderedDictionary<K, V>(IEnumerable<KeyValuePair<K, V>>[, IEqualityComparer<K>])`.
    ToOrderedDictionary {
        /// Closed `OrderedDictionary<TKey, TValue>` runtime [`TypeId`].
        dict_type_id: TypeId,
        /// Key element type.
        key_type: ElementType,
        /// Value element type.
        val_type: ElementType,
        /// Optional `IEqualityComparer<TKey>` handle.
        comparer: Option<GcRef>,
        /// Accumulated `(key, value)` pairs.
        entries: Vec<(ManagedValue, ManagedValue)>,
    },
    /// `FrozenDictionary.ToFrozenDictionary(...)`.
    ToFrozenDictionary {
        /// Closed `FrozenDictionary<TKey, TValue>` runtime [`TypeId`].
        dict_type_id: TypeId,
        /// Key element type.
        key_type: ElementType,
        /// Value element type.
        val_type: ElementType,
        /// Optional key selector delegate (`None` when source yields `KeyValuePair<K, V>`).
        key_selector: Option<GcRef>,
        /// Optional element selector delegate `Func<TSource, TElement>`.
        elem_selector: Option<GcRef>,
        /// Optional `IEqualityComparer<TKey>` handle.
        comparer: Option<GcRef>,
        /// Accumulated `(key, value)` entries (last key wins, matching `.NET 8–10`).
        entries: Vec<(ManagedValue, ManagedValue)>,
    },
    /// `FrozenSet.ToFrozenSet<T>(source[, comparer])`.
    ToFrozenSet {
        /// Closed `FrozenSet<T>` runtime [`TypeId`].
        set_type_id: TypeId,
        /// Element type `T`.
        elem_type: ElementType,
        /// Element kind for `HeapObject::FrozenSet`.
        elem_kind: ArrayElementKind,
        /// Optional `IEqualityComparer<T>` handle.
        comparer: Option<GcRef>,
        /// Accumulated items.
        items: Vec<ManagedValue>,
    },
    /// `FrozenSet<T>.IsSubsetOf` / `IsSupersetOf` / `Overlaps` / `SetEquals` / etc.
    FrozenSetOp {
        /// Target `FrozenSet<T>` receiver handle.
        set_ref: GcRef,
        /// Bulk set-algebra predicate operation.
        op: FrozenSetBulkOp,
        /// Element type `T`.
        elem_type: ElementType,
        /// Materialized items from `other`.
        items: Vec<ManagedValue>,
    },
    /// `MinBy` / `MaxBy` (`.NET 6–10`).
    MinMaxBy {
        /// `true` for `MaxBy`, `false` for `MinBy`.
        is_max: bool,
        /// `true` if `TSource` is a non-nullable value type (empty throws `InvalidOperationException`).
        is_value_type: bool,
        /// Key selector delegate `Func<TSource, TKey>`.
        key_selector: GcRef,
        /// Optional `IComparer<TKey>` handle.
        comparer: Option<GcRef>,
        /// Best element seen so far.
        best_item: Option<ManagedValue>,
        /// Best key corresponding to `best_item`.
        best_key: Option<ManagedValue>,
    },
    /// `Aggregate` (with or without seed and optional result selector).
    Aggregate {
        /// Accumulator delegate `Func<TAcc, TSource, TAcc>`.
        func: GcRef,
        /// Optional result selector `Func<TAcc, TResult>`.
        result_selector: Option<GcRef>,
        /// Current accumulator (`None` until first element when unseeded).
        acc: Option<ManagedValue>,
    },
}

impl TerminalState {
    #[allow(clippy::too_many_lines)]
    fn collect_roots(&self, out: &mut Vec<GcRef>) {
        match self {
            Self::ToList { items, .. }
            | Self::ToArray { items, .. }
            | Self::ToImmutableArray { items, .. }
            | Self::ToImmutableList { items, .. }
            | Self::ToQueue { items, .. }
            | Self::ToStack { items, .. }
            | Self::ToConcurrentQueue { items, .. }
            | Self::ToConcurrentBag { items, .. }
            | Self::ToLinkedList { items, .. }
            | Self::StringJoin { items, .. }
            | Self::FileWriteLines { items, .. } => {
                for v in items {
                    if let ManagedValue::Object(r) = v {
                        out.push(*r);
                    }
                }
            }
            Self::ImmutableBuilderAddRange {
                builder_ref, items, ..
            } => {
                out.push(*builder_ref);
                for v in items {
                    if let ManagedValue::Object(r) = v {
                        out.push(*r);
                    }
                }
            }
            Self::ToImmutableDictionary {
                key_selector,
                elem_selector,
                comparer,
                entries,
                ..
            }
            | Self::ToFrozenDictionary {
                key_selector,
                elem_selector,
                comparer,
                entries,
                ..
            } => {
                if let Some(ks) = key_selector {
                    out.push(*ks);
                }
                if let Some(es) = elem_selector {
                    out.push(*es);
                }
                if let Some(cmp) = comparer {
                    out.push(*cmp);
                }
                for (k, v) in entries {
                    if let ManagedValue::Object(r) = k {
                        out.push(*r);
                    }
                    if let ManagedValue::Object(r) = v {
                        out.push(*r);
                    }
                }
            }
            Self::ToHashSet {
                comparer, items, ..
            }
            | Self::ToSortedSet {
                comparer, items, ..
            }
            | Self::ToFrozenSet {
                comparer, items, ..
            } => {
                if let Some(cmp) = comparer {
                    out.push(*cmp);
                }
                for v in items {
                    if let ManagedValue::Object(r) = v {
                        out.push(*r);
                    }
                }
            }
            Self::HashSetOp { set_ref, items, .. }
            | Self::SortedSetOp { set_ref, items, .. }
            | Self::FrozenSetOp { set_ref, items, .. } => {
                out.push(*set_ref);
                for v in items {
                    if let ManagedValue::Object(r) = v {
                        out.push(*r);
                    }
                }
            }
            Self::ToDictionary {
                key_selector,
                elem_selector,
                comparer,
                entries,
                ..
            } => {
                out.push(*key_selector);
                if let Some(es) = elem_selector {
                    out.push(*es);
                }
                if let Some(cmp) = comparer {
                    out.push(*cmp);
                }
                for (k, v) in entries {
                    if let ManagedValue::Object(r) = k {
                        out.push(*r);
                    }
                    if let ManagedValue::Object(r) = v {
                        out.push(*r);
                    }
                }
            }
            Self::First {
                default_val,
                predicate,
                ..
            } => {
                if let Value::ObjectRef(r) = default_val {
                    out.push(*r);
                }
                if let Some(p) = predicate {
                    out.push(*p);
                }
            }
            Self::Last {
                default_val,
                predicate,
                found,
                ..
            }
            | Self::Single {
                default_val,
                predicate,
                found,
                ..
            } => {
                if let Value::ObjectRef(r) = default_val {
                    out.push(*r);
                }
                if let Some(p) = predicate {
                    out.push(*p);
                }
                if let Some(ManagedValue::Object(r)) = found {
                    out.push(*r);
                }
            }
            Self::ElementAt { default_val, .. } => {
                if let Value::ObjectRef(r) = default_val {
                    out.push(*r);
                }
            }
            Self::Any { predicate } | Self::Count { predicate, .. } => {
                if let Some(p) = predicate {
                    out.push(*p);
                }
            }
            Self::All { predicate } => out.push(*predicate),
            Self::Contains { needle } => {
                if let ManagedValue::Object(r) = needle {
                    out.push(*r);
                }
            }
            Self::Sum { selector, .. } | Self::Average { selector, .. } => {
                if let Some(s) = selector {
                    out.push(*s);
                }
            }
            Self::MinMax { selector, best, .. } => {
                if let Some(s) = selector {
                    out.push(*s);
                }
                if let Some(ManagedValue::Object(r)) = best {
                    out.push(*r);
                }
            }
            Self::ToOrderedDictionary {
                comparer, entries, ..
            } => {
                if let Some(cmp) = comparer {
                    out.push(*cmp);
                }
                for (k, v) in entries {
                    if let ManagedValue::Object(r) = k {
                        out.push(*r);
                    }
                    if let ManagedValue::Object(r) = v {
                        out.push(*r);
                    }
                }
            }
            Self::MinMaxBy {
                key_selector,
                comparer,
                best_item,
                best_key,
                ..
            } => {
                out.push(*key_selector);
                if let Some(cmp) = comparer {
                    out.push(*cmp);
                }
                if let Some(ManagedValue::Object(r)) = best_item {
                    out.push(*r);
                }
                if let Some(ManagedValue::Object(r)) = best_key {
                    out.push(*r);
                }
            }
            Self::Aggregate {
                func,
                result_selector,
                acc,
            } => {
                out.push(*func);
                if let Some(rs) = result_selector {
                    out.push(*rs);
                }
                if let Some(ManagedValue::Object(r)) = acc {
                    out.push(*r);
                }
            }
        }
    }
}

/// Single waiting continuation frame inside a [`LinqTask`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinqCont {
    /// Push the produced enumerator `GcRef` onto the caller frame's stack.
    ReturnEnumerator,
    /// Convert a `PullNext` outcome (`Some` -> `1`, `None` -> `0`) and push onto caller stack.
    ReturnMoveNextBool,
    /// Return `void` to the caller frame (after `Dispose()`).
    ReturnVoid,
    /// Dispose `enum_ref`, then return `result` to the caller frame.
    DisposeThenReturn {
        /// Enumerator to dispose.
        enum_ref: GcRef,
        /// Optional value to push onto the caller frame after disposal.
        result: Option<Value>,
    },
    /// Dispose `enum_ref`, then throw a built-in CLR exception.
    DisposeThenThrow {
        /// Enumerator to dispose.
        enum_ref: GcRef,
        /// Exception kind to throw after disposal.
        kind: BuiltInExceptionKind,
        /// Optional custom exception message.
        message: Option<String>,
    },
    /// Dispose each enumerator in `remaining` sequentially, then deliver `Disposed`.
    DisposeMany {
        /// Remaining enumerators to dispose (popped from the back).
        remaining: Vec<GcRef>,
    },
    /// Discard `Disposed` signal and forward `NextItem(None)` to the parent continuation.
    AfterDisposeYieldNone,
    /// Resume after managed `IEnumerator.MoveNext()` returned `bool`.
    AfterManagedMoveNext {
        /// Managed enumerator instance.
        enum_ref: GcRef,
    },
    /// Resume after managed `IEnumerator<T>.get_Current()` returned an element.
    AfterManagedCurrent,

    // --- Deferred `GetEnumerator()` builders ---
    /// Wrap upstream enumerator in `LinqEnumeratorState::Where`.
    InitWhere {
        /// Filter delegate.
        predicate: GcRef,
        /// Whether `predicate` takes `(item, index)`.
        indexed: bool,
    },
    /// Wrap upstream enumerator in `LinqEnumeratorState::Select`.
    InitSelect {
        /// Projection delegate.
        selector: GcRef,
        /// Whether `selector` takes `(item, index)`.
        indexed: bool,
    },
    /// Wrap upstream enumerator in `LinqEnumeratorState::SelectMany`.
    InitSelectMany {
        /// Collection selector delegate.
        collection_selector: GcRef,
        /// Optional result selector delegate.
        result_selector: Option<GcRef>,
    },
    /// Wrap upstream enumerator in `LinqEnumeratorState::Take`.
    InitTake {
        /// Remaining elements allowed.
        count: usize,
    },
    /// Wrap upstream enumerator in `LinqEnumeratorState::Skip`.
    InitSkip {
        /// Leading elements to skip.
        count: usize,
    },
    /// Wrap upstream enumerator in `LinqEnumeratorState::Distinct`.
    InitDistinct {
        /// Optional `IEqualityComparer<T>` handle.
        comparer: Option<GcRef>,
    },
    /// Wrap first upstream enumerator in `LinqEnumeratorState::Concat`.
    InitConcat {
        /// Deferred second sequence.
        second: GcRef,
    },
    /// Wrap upstream enumerator in `LinqEnumeratorState::Chunk`.
    InitChunk {
        /// Positive chunk size.
        size: usize,
        /// Array element classification for allocated chunk arrays.
        elem_kind: ArrayElementKind,
    },
    /// Wrap upstream enumerator in `LinqEnumeratorState::DistinctBy`.
    InitDistinctBy {
        /// Key selector delegate.
        key_selector: GcRef,
        /// Optional `IEqualityComparer<TKey>` handle.
        comparer: Option<GcRef>,
    },
    /// Wrap upstream enumerator in `LinqEnumeratorState::Index`.
    InitIndex {
        /// Closed `ValueTuple<int, TSource>` runtime [`TypeId`].
        tuple_type_id: TypeId,
    },

    // --- Deferred operator `MoveNext()` continuations ---
    /// Consumes upstream `PullNext` for `Where`.
    WherePull {
        /// Active `Where` enumerator handle.
        enum_ref: GcRef,
    },
    /// Consumes predicate boolean return for `Where`.
    WhereCheck {
        /// Active `Where` enumerator handle.
        enum_ref: GcRef,
        /// Candidate upstream item.
        item: ManagedValue,
    },
    /// Consumes upstream `PullNext` for `Select`.
    SelectPull {
        /// Active `Select` enumerator handle.
        enum_ref: GcRef,
    },
    /// Consumes selector return value for `Select`.
    SelectStore {
        /// Active `Select` enumerator handle.
        enum_ref: GcRef,
    },
    /// Consumes inner `PullNext` for `SelectMany`.
    SelectManyInnerPull {
        /// Active `SelectMany` enumerator handle.
        enum_ref: GcRef,
    },
    /// Consumes outer `PullNext` for `SelectMany`.
    SelectManyOuterPull {
        /// Active `SelectMany` enumerator handle.
        enum_ref: GcRef,
    },
    /// Consumes `collection_selector(outer)` return value for `SelectMany`.
    SelectManyOpenInner {
        /// Active `SelectMany` enumerator handle.
        enum_ref: GcRef,
    },
    /// Stores newly opened inner enumerator and begins pulling from it.
    SelectManyStoreInner {
        /// Active `SelectMany` enumerator handle.
        enum_ref: GcRef,
    },
    /// Consumes `result_selector(outer, inner)` return value for `SelectMany`.
    SelectManyResultStore {
        /// Active `SelectMany` enumerator handle.
        enum_ref: GcRef,
    },
    /// After disposing an exhausted inner enumerator in `SelectMany`, pulls next outer item.
    SelectManyAfterInnerDispose {
        /// Active `SelectMany` enumerator handle.
        enum_ref: GcRef,
    },
    /// Consumes upstream `PullNext` for `Take`.
    TakePull {
        /// Active `Take` enumerator handle.
        enum_ref: GcRef,
    },
    /// Consumes upstream `PullNext` for `Skip`.
    SkipPull {
        /// Active `Skip` enumerator handle.
        enum_ref: GcRef,
    },
    /// Consumes upstream `PullNext` for `Distinct`.
    DistinctPull {
        /// Active `Distinct` enumerator handle.
        enum_ref: GcRef,
    },
    /// Begins draining an opened enumerator into a materialized `Vec<ManagedValue>`.
    MaterializeStart,
    /// Appends items from `enum_ref` into `items`, disposes `enum_ref`, and delivers `Materialized`.
    MaterializeStep {
        /// Active enumerator being drained.
        enum_ref: GcRef,
        /// Accumulated elements.
        items: Vec<ManagedValue>,
    },
    /// Delivers `Materialized(items)` after disposing the source enumerator.
    AfterDisposeDeliverMaterialized {
        /// Materialized items.
        items: Vec<ManagedValue>,
    },
    /// Stores reversed buffer into `Reverse` enumerator and yields first element.
    ReverseMaterialized {
        /// Active `Reverse` enumerator handle.
        enum_ref: GcRef,
    },
    /// Starts evaluating key selectors on materialized items for `OrderBy` / `OrderByDescending`.
    OrderByMaterialized {
        /// Active `OrderBy` enumerator handle.
        enum_ref: GcRef,
    },
    /// Collects evaluated sort key for `(key_idx, item_idx)` and stable-sorts once complete.
    OrderByEvalKey {
        /// Active `OrderBy` enumerator handle.
        enum_ref: GcRef,
        /// Materialized items to sort.
        items: Vec<ManagedValue>,
        /// Current key selector index (`0..keys.len()`).
        key_idx: usize,
        /// Current item index (`0..items.len()`).
        item_idx: usize,
        /// Per-item evaluated keys (`all_keys[item_idx][key_idx]`).
        all_keys: Vec<Vec<ManagedValue>>,
    },
    /// Consumes `first_enum` pull for `Concat`.
    ConcatFirstPull {
        /// Active `Concat` enumerator handle.
        enum_ref: GcRef,
    },
    /// After disposing exhausted `first_enum`, opens `second_seq.GetEnumerator()`.
    ConcatAfterFirstDispose {
        /// Active `Concat` enumerator handle.
        enum_ref: GcRef,
        /// Deferred second sequence.
        second_seq: GcRef,
    },
    /// Stores opened `second_enum` and pulls from it.
    ConcatOpenSecond {
        /// Active `Concat` enumerator handle.
        enum_ref: GcRef,
    },
    /// Consumes `second_enum` pull for `Concat`.
    ConcatSecondPull {
        /// Active `Concat` enumerator handle.
        enum_ref: GcRef,
    },
    /// Collects up to `size` upstream items for `Chunk`.
    ChunkPull {
        /// Active `Chunk` enumerator handle.
        enum_ref: GcRef,
        /// Accumulated items for the current chunk.
        pending: Vec<ManagedValue>,
    },
    /// Consumes upstream `PullNext` for `DistinctBy`.
    DistinctByPull {
        /// Active `DistinctBy` enumerator handle.
        enum_ref: GcRef,
    },
    /// Consumes `key_selector(item)` for `DistinctBy`.
    DistinctByKeyCheck {
        /// Active `DistinctBy` enumerator handle.
        enum_ref: GcRef,
        /// Candidate upstream item.
        item: ManagedValue,
    },
    /// Stores materialized exclusion keys for `ExceptBy` and opens `first`.
    ExceptByMaterialized {
        /// Active `ExceptBy` enumerator handle.
        enum_ref: GcRef,
    },
    /// Stores opened `first_enum` for `ExceptBy` and begins pulling.
    ExceptByOpenFirst {
        /// Active `ExceptBy` enumerator handle.
        enum_ref: GcRef,
    },
    /// Consumes `first_enum` pull for `ExceptBy`.
    ExceptByPull {
        /// Active `ExceptBy` enumerator handle.
        enum_ref: GcRef,
    },
    /// Consumes `key_selector(item)` for `ExceptBy`.
    ExceptByKeyCheck {
        /// Active `ExceptBy` enumerator handle.
        enum_ref: GcRef,
        /// Candidate item from `first`.
        item: ManagedValue,
    },
    /// Stores materialized inclusion keys for `IntersectBy` and opens `first`.
    IntersectByMaterialized {
        /// Active `IntersectBy` enumerator handle.
        enum_ref: GcRef,
    },
    /// Stores opened `first_enum` for `IntersectBy` and begins pulling.
    IntersectByOpenFirst {
        /// Active `IntersectBy` enumerator handle.
        enum_ref: GcRef,
    },
    /// Consumes `first_enum` pull for `IntersectBy`.
    IntersectByPull {
        /// Active `IntersectBy` enumerator handle.
        enum_ref: GcRef,
    },
    /// Consumes `key_selector(item)` for `IntersectBy`.
    IntersectByKeyCheck {
        /// Active `IntersectBy` enumerator handle.
        enum_ref: GcRef,
        /// Candidate item from `first`.
        item: ManagedValue,
    },
    /// Starts grouping materialized items for `CountBy`.
    CountByMaterialized {
        /// Active `CountBy` enumerator handle.
        enum_ref: GcRef,
    },
    /// Consumes `key_selector(items[item_idx])` for `CountBy`.
    CountByEvalKey {
        /// Active `CountBy` enumerator handle.
        enum_ref: GcRef,
        /// Materialized upstream items.
        items: Vec<ManagedValue>,
        /// Current item index.
        item_idx: usize,
        /// First-seen ordered `(key, count)` pairs.
        counts: Vec<(ManagedValue, i32)>,
    },
    /// Starts grouping materialized items for `AggregateBy`.
    AggregateByMaterialized {
        /// Active `AggregateBy` enumerator handle.
        enum_ref: GcRef,
    },
    /// Consumes `key_selector(items[item_idx])` for `AggregateBy`.
    AggregateByEvalKey {
        /// Active `AggregateBy` enumerator handle.
        enum_ref: GcRef,
        /// Materialized upstream items.
        items: Vec<ManagedValue>,
        /// Current item index.
        item_idx: usize,
        /// First-seen ordered `(key, accumulator)` pairs.
        groups: Vec<(ManagedValue, ManagedValue)>,
    },
    /// Consumes `seed_selector(key)` for a newly seen key in `AggregateBy`.
    AggregateByEvalSeed {
        /// Active `AggregateBy` enumerator handle.
        enum_ref: GcRef,
        /// Materialized upstream items.
        items: Vec<ManagedValue>,
        /// Current item index.
        item_idx: usize,
        /// Newly discovered group key.
        key: ManagedValue,
        /// First-seen ordered `(key, accumulator)` pairs.
        groups: Vec<(ManagedValue, ManagedValue)>,
    },
    /// Consumes `func(acc, item)` for `AggregateBy`.
    AggregateByEvalFunc {
        /// Active `AggregateBy` enumerator handle.
        enum_ref: GcRef,
        /// Materialized upstream items.
        items: Vec<ManagedValue>,
        /// Current item index.
        item_idx: usize,
        /// Group key being updated.
        key: ManagedValue,
        /// Existing index in `groups`, or `None` to append a new group.
        existing_idx: Option<usize>,
        /// First-seen ordered `(key, accumulator)` pairs.
        groups: Vec<(ManagedValue, ManagedValue)>,
    },
    /// Consumes upstream `PullNext` for `Index()`.
    IndexPull {
        /// Active `Index` enumerator handle.
        enum_ref: GcRef,
    },
    /// Stores range-sliced buffer for `Take(Range)` and yields first element.
    TakeRangeMaterialized {
        /// Active `TakeRange` enumerator handle.
        enum_ref: GcRef,
    },

    // --- Terminal operator continuations ---
    /// Receives source enumerator handle and starts driving `state`.
    TerminalStart {
        /// Terminal operator state.
        state: TerminalState,
    },
    /// Receives `NextItem(opt)` for `state`.
    TerminalStep {
        /// Terminal operator state.
        state: TerminalState,
        /// Active source enumerator handle.
        enum_ref: GcRef,
    },
    /// Receives boolean return from a terminal operator's predicate delegate.
    TerminalPredicateCheck {
        /// Terminal operator state.
        state: TerminalState,
        /// Active source enumerator handle.
        enum_ref: GcRef,
        /// Candidate item tested by the predicate.
        item: ManagedValue,
    },
    /// Receives projected value from a terminal operator's selector (`Sum`/`Average`/`Min`/`Max`).
    TerminalSelectorValue {
        /// Terminal operator state.
        state: TerminalState,
        /// Active source enumerator handle.
        enum_ref: GcRef,
    },
    /// Receives `key_selector(item)` for `ToDictionary`.
    TerminalDictKey {
        /// Terminal operator state (`TerminalState::ToDictionary`).
        state: TerminalState,
        /// Active source enumerator handle.
        enum_ref: GcRef,
        /// Source item.
        item: ManagedValue,
    },
    /// Receives `elem_selector(item)` for `ToDictionary`.
    TerminalDictVal {
        /// Terminal operator state (`TerminalState::ToDictionary`).
        state: TerminalState,
        /// Active source enumerator handle.
        enum_ref: GcRef,
        /// Already-validated dictionary key.
        key: ManagedValue,
    },
    /// Receives `key_selector(item)` for `MinBy` / `MaxBy`.
    TerminalMinMaxByKey {
        /// Terminal operator state (`TerminalState::MinMaxBy`).
        state: TerminalState,
        /// Active source enumerator handle.
        enum_ref: GcRef,
        /// Source element associated with the evaluated key.
        item: ManagedValue,
    },
    /// Receives `func(acc, item)` for `Aggregate`.
    TerminalAggregateAcc {
        /// Terminal operator state (`TerminalState::Aggregate`).
        state: TerminalState,
        /// Active source enumerator handle.
        enum_ref: GcRef,
    },
    /// Receives `result_selector(acc)` for `Aggregate` and pushes result to caller.
    TerminalAggregateResult,
    /// After disposing the source enumerator, invokes `result_selector(acc)` for `Aggregate`.
    AggregateAfterDisposeInvokeResult {
        /// Result selector delegate.
        result_selector: GcRef,
        /// Final accumulator value.
        acc: ManagedValue,
    },
}

impl LinqCont {
    #[allow(clippy::too_many_lines)]
    fn collect_roots(&self, out: &mut Vec<GcRef>) {
        match self {
            Self::ReturnEnumerator
            | Self::ReturnMoveNextBool
            | Self::ReturnVoid
            | Self::AfterDisposeYieldNone
            | Self::AfterManagedCurrent
            | Self::InitTake { .. }
            | Self::InitSkip { .. }
            | Self::InitChunk { .. }
            | Self::InitIndex { .. }
            | Self::MaterializeStart
            | Self::TerminalAggregateResult => {}
            Self::InitDistinct { comparer } => {
                if let Some(cmp) = comparer {
                    out.push(*cmp);
                }
            }
            Self::InitDistinctBy {
                key_selector,
                comparer,
            } => {
                out.push(*key_selector);
                if let Some(cmp) = comparer {
                    out.push(*cmp);
                }
            }
            Self::DisposeThenReturn { enum_ref, result } => {
                out.push(*enum_ref);
                if let Some(Value::ObjectRef(r)) = result {
                    out.push(*r);
                }
            }
            Self::DisposeThenThrow { enum_ref, .. }
            | Self::AfterManagedMoveNext { enum_ref }
            | Self::WherePull { enum_ref }
            | Self::SelectPull { enum_ref }
            | Self::SelectStore { enum_ref }
            | Self::SelectManyInnerPull { enum_ref }
            | Self::SelectManyOuterPull { enum_ref }
            | Self::SelectManyOpenInner { enum_ref }
            | Self::SelectManyStoreInner { enum_ref }
            | Self::SelectManyResultStore { enum_ref }
            | Self::SelectManyAfterInnerDispose { enum_ref }
            | Self::TakePull { enum_ref }
            | Self::SkipPull { enum_ref }
            | Self::DistinctPull { enum_ref }
            | Self::ReverseMaterialized { enum_ref }
            | Self::OrderByMaterialized { enum_ref }
            | Self::ConcatFirstPull { enum_ref }
            | Self::ConcatOpenSecond { enum_ref }
            | Self::ConcatSecondPull { enum_ref }
            | Self::DistinctByPull { enum_ref }
            | Self::ExceptByMaterialized { enum_ref }
            | Self::ExceptByOpenFirst { enum_ref }
            | Self::ExceptByPull { enum_ref }
            | Self::IntersectByMaterialized { enum_ref }
            | Self::IntersectByOpenFirst { enum_ref }
            | Self::IntersectByPull { enum_ref }
            | Self::CountByMaterialized { enum_ref }
            | Self::AggregateByMaterialized { enum_ref }
            | Self::IndexPull { enum_ref }
            | Self::TakeRangeMaterialized { enum_ref } => out.push(*enum_ref),
            Self::ChunkPull { enum_ref, pending } => {
                out.push(*enum_ref);
                for v in pending {
                    if let ManagedValue::Object(r) = v {
                        out.push(*r);
                    }
                }
            }
            Self::DistinctByKeyCheck { enum_ref, item }
            | Self::ExceptByKeyCheck { enum_ref, item }
            | Self::IntersectByKeyCheck { enum_ref, item }
            | Self::WhereCheck { enum_ref, item } => {
                out.push(*enum_ref);
                if let ManagedValue::Object(r) = item {
                    out.push(*r);
                }
            }
            Self::CountByEvalKey {
                enum_ref,
                items,
                counts,
                ..
            } => {
                out.push(*enum_ref);
                for v in items {
                    if let ManagedValue::Object(r) = v {
                        out.push(*r);
                    }
                }
                for (k, _) in counts {
                    if let ManagedValue::Object(r) = k {
                        out.push(*r);
                    }
                }
            }
            Self::AggregateByEvalKey {
                enum_ref,
                items,
                groups,
                ..
            } => {
                out.push(*enum_ref);
                for v in items {
                    if let ManagedValue::Object(r) = v {
                        out.push(*r);
                    }
                }
                for (k, v) in groups {
                    if let ManagedValue::Object(r) = k {
                        out.push(*r);
                    }
                    if let ManagedValue::Object(r) = v {
                        out.push(*r);
                    }
                }
            }
            Self::AggregateByEvalSeed {
                enum_ref,
                items,
                key,
                groups,
                ..
            }
            | Self::AggregateByEvalFunc {
                enum_ref,
                items,
                key,
                groups,
                ..
            } => {
                out.push(*enum_ref);
                for v in items {
                    if let ManagedValue::Object(r) = v {
                        out.push(*r);
                    }
                }
                if let ManagedValue::Object(r) = key {
                    out.push(*r);
                }
                for (k, v) in groups {
                    if let ManagedValue::Object(r) = k {
                        out.push(*r);
                    }
                    if let ManagedValue::Object(r) = v {
                        out.push(*r);
                    }
                }
            }
            Self::DisposeMany { remaining } => out.extend(remaining.iter().copied()),
            Self::InitWhere { predicate, .. } => out.push(*predicate),
            Self::InitSelect { selector, .. } => out.push(*selector),
            Self::InitSelectMany {
                collection_selector,
                result_selector,
            } => {
                out.push(*collection_selector);
                if let Some(rs) = result_selector {
                    out.push(*rs);
                }
            }
            Self::InitConcat { second } => out.push(*second),
            Self::MaterializeStep { enum_ref, items } => {
                out.push(*enum_ref);
                for v in items {
                    if let ManagedValue::Object(r) = v {
                        out.push(*r);
                    }
                }
            }
            Self::AfterDisposeDeliverMaterialized { items } => {
                for v in items {
                    if let ManagedValue::Object(r) = v {
                        out.push(*r);
                    }
                }
            }
            Self::OrderByEvalKey {
                enum_ref,
                items,
                all_keys,
                ..
            } => {
                out.push(*enum_ref);
                for v in items {
                    if let ManagedValue::Object(r) = v {
                        out.push(*r);
                    }
                }
                for row in all_keys {
                    for v in row {
                        if let ManagedValue::Object(r) = v {
                            out.push(*r);
                        }
                    }
                }
            }
            Self::ConcatAfterFirstDispose {
                enum_ref,
                second_seq,
            } => {
                out.push(*enum_ref);
                out.push(*second_seq);
            }
            Self::TerminalStart { state } => state.collect_roots(out),
            Self::TerminalStep { state, enum_ref }
            | Self::TerminalSelectorValue { state, enum_ref }
            | Self::TerminalAggregateAcc { state, enum_ref } => {
                out.push(*enum_ref);
                state.collect_roots(out);
            }
            Self::TerminalPredicateCheck {
                state,
                enum_ref,
                item,
            }
            | Self::TerminalDictKey {
                state,
                enum_ref,
                item,
            }
            | Self::TerminalMinMaxByKey {
                state,
                enum_ref,
                item,
            } => {
                out.push(*enum_ref);
                state.collect_roots(out);
                if let ManagedValue::Object(r) = item {
                    out.push(*r);
                }
            }
            Self::TerminalDictVal {
                state,
                enum_ref,
                key,
            } => {
                out.push(*enum_ref);
                state.collect_roots(out);
                if let ManagedValue::Object(r) = key {
                    out.push(*r);
                }
            }
            Self::AggregateAfterDisposeInvokeResult {
                result_selector,
                acc,
            } => {
                out.push(*result_selector);
                if let ManagedValue::Object(r) = acc {
                    out.push(*r);
                }
            }
        }
    }
}

/// Active continuation stack driving deferred and terminal `System.Linq.Enumerable`
/// execution across managed `CallFrame` boundaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinqTask {
    /// Continuation stack (top entry consumes the next delivered [`LinqSignal`]).
    pub stack: Vec<LinqCont>,
}

impl LinqTask {
    /// Creates a new [`LinqTask`] initialized with a single root continuation.
    pub fn with_root(root: LinqCont) -> Self {
        Self { stack: vec![root] }
    }

    /// Appends every live [`GcRef`] reachable from this task to `out` for precise GC tracing.
    pub fn collect_roots(&self, out: &mut Vec<GcRef>) {
        for cont in &self.stack {
            cont.collect_roots(out);
        }
    }
}

/// Input signal delivered to the top continuation of a [`LinqTask`].
#[derive(Debug, Clone)]
pub(crate) enum LinqSignal {
    /// Return value from a managed CIL method or delegate invocation.
    CallReturn(Option<Value>),
    /// Result of pulling the next element from an enumerator.
    NextItem(Option<ManagedValue>),
    /// Completion of a `Dispose()` call or disposal chain.
    Disposed,
    /// Completion of full sequence materialization (`Reverse`, `OrderBy`).
    Materialized(Vec<ManagedValue>),
}

/// Action requested by [`step_linq_task`] to be performed by the interpreter's `StepExec`.
#[derive(Debug)]
pub(crate) enum LinqAction {
    /// Push a managed `CallFrame` targeting an external interface method on `receiver`
    /// (with `FrameCompletion::LinqTask(task)`).
    InvokeExternalInterface {
        /// Managed object instance (for example Roslyn `yield return` state machine).
        receiver: GcRef,
        /// Interface [`TypeId`] (`IENUMERABLE_OF_T`, `IENUMERATOR`, `IENUMERATOR_OF_T`, `IDISPOSABLE`).
        interface_id: TypeId,
        /// Interface method name (`GetEnumerator`, `MoveNext`, `get_Current`, `Dispose`).
        method_name: &'static str,
        /// Continuation task to resume on return.
        task: LinqTask,
    },
    /// Push a managed `CallFrame` invoking delegate `delegate_ref` with `args`.
    InvokeDelegate {
        /// Delegate handle (`Func<...>`).
        delegate_ref: GcRef,
        /// Formal arguments to pass to the delegate's target method.
        args: Vec<Value>,
        /// Continuation task to resume on return.
        task: LinqTask,
    },
    /// Task completed normally; push optional `result` onto the caller frame's stack.
    Finish(Option<Value>),
    /// Task faulted with a managed CLR exception.
    Throw {
        /// Built-in exception kind.
        kind: BuiltInExceptionKind,
        /// Optional custom exception message.
        message: Option<String>,
    },
}

/// Converts a stack [`Value`] returned by a generic managed method/delegate into a
/// [`ManagedValue`] without requiring a static [`ElementType`].
pub(crate) const fn value_to_managed_generic(val: Value) -> ManagedValue {
    match val {
        Value::I32(v) => ManagedValue::I32(v),
        Value::I64(v) => ManagedValue::I64(v),
        Value::F32(b) => ManagedValue::F32(b),
        Value::F64(b) => ManagedValue::F64(b),
        Value::ObjectRef(r) => ManagedValue::Object(r),
        Value::Null
        | Value::MethodPtr(_)
        | Value::LocalRef(_)
        | Value::ArgRef(_)
        | Value::FrameLocalRef(_, _)
        | Value::FrameArgRef(_, _)
        | Value::FieldRef(_, _)
        | Value::StaticFieldRef(_, _)
        | Value::ArrayElemRef(_, _)
        | Value::StringCharRef(_, _) => ManagedValue::Null,
    }
}

/// Converts a [`ManagedValue`] to match a known [`ElementType`] (for example normalizing
/// `ManagedValue::I32(0/1)` to `ManagedValue::Bool` when storing into `List<bool>`/`bool[]`).
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn coerce_managed_for_type(
    mv: ManagedValue,
    elem_type: &ElementType,
) -> Result<ManagedValue> {
    match (mv, elem_type) {
        (ManagedValue::I32(v), ElementType::Boolean) => Ok(ManagedValue::Bool(v != 0)),
        (ManagedValue::Bool(b), ElementType::I4 | ElementType::U4) => {
            Ok(ManagedValue::I32(i32::from(b)))
        }
        (other, _) => Ok(other),
    }
}

/// Host view passed by `StepExec` into the iterative LINQ driver.
pub(crate) trait LinqDriverHost {
    /// Mutable access to the managed GC heap.
    fn heap_mut(&mut self) -> &mut forge_gc::GcHeap;
    /// Formats a managed element to its `.NET` string representation for `string.Join<T>`.
    fn format_managed_value(
        &mut self,
        value: ManagedValue,
        elem_type: &ElementType,
    ) -> Result<String>;
    /// Shared access to the managed GC heap.
    fn heap(&self) -> &forge_gc::GcHeap;
    /// Shared access to the CTS `TypeTable`.
    fn types(&self) -> &forge_cts::TypeTable;
    /// Mutable access to the managed GC heap alongside shared access to `TypeTable`.
    fn heap_mut_and_types(&mut self) -> (&mut forge_gc::GcHeap, &forge_cts::TypeTable);
    /// Resolves (or instantiates) the closed `KeyValuePair<K, V>` `TypeId` for a closed
    /// `Dictionary<K, V>` `TypeId`.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if `dict_type_id` lacks generic type arguments.
    fn resolve_kvp_type_for_dictionary(&mut self, dict_type_id: TypeId) -> Result<TypeId>;
    /// Resolves (or instantiates) the closed `KeyValuePair<string, JsonNode>` `TypeId`
    /// for `JsonObject` enumeration.
    ///
    /// # Errors
    ///
    /// Returns a [`ForgeError`] if generic instantiation fails.
    fn resolve_kvp_type_for_json_object(&mut self) -> Result<TypeId>;
    /// Returns `true` if `instance_ref` implements `IDisposable.Dispose()`.
    fn has_managed_dispose(&self, instance_ref: GcRef) -> bool;
}

/// Drives `task` iteratively until it either finishes, throws a built-in exception, or
/// needs the interpreter to push a managed `CallFrame` (for a `yield return` iterator or
/// C# delegate callback).
///
/// # Errors
///
/// Returns a [`ForgeError`] if heap invariants or metadata lookups fail.
#[allow(clippy::too_many_lines)]
pub(crate) fn drive_linq_task(
    host: &mut dyn LinqDriverHost,
    mut task: LinqTask,
    initial: DriveStart,
) -> Result<LinqAction> {
    let mut next_work = initial;

    loop {
        match next_work {
            DriveStart::GetEnumerator(source_ref) => {
                match start_get_enumerator_step(host, source_ref, &mut task)? {
                    StepProgress::Signal(sig) => next_work = DriveStart::Deliver(sig),
                    StepProgress::Action(action) => return Ok(action),
                    StepProgress::Recurse(sub) => next_work = sub,
                }
            }
            DriveStart::PullNext(enum_ref) => {
                match start_pull_next_step(host, enum_ref, &mut task)? {
                    StepProgress::Signal(sig) => next_work = DriveStart::Deliver(sig),
                    StepProgress::Action(action) => return Ok(action),
                    StepProgress::Recurse(sub) => next_work = sub,
                }
            }
            DriveStart::Dispose(enum_ref) => match start_dispose_step(host, enum_ref, &mut task)? {
                StepProgress::Signal(sig) => next_work = DriveStart::Deliver(sig),
                StepProgress::Action(action) => return Ok(action),
                StepProgress::Recurse(sub) => next_work = sub,
            },
            DriveStart::Deliver(signal) => {
                let Some(cont) = task.stack.pop() else {
                    return match signal {
                        LinqSignal::CallReturn(v) => Ok(LinqAction::Finish(v)),
                        LinqSignal::NextItem(opt) => Ok(LinqAction::Finish(Some(Value::I32(
                            i32::from(opt.is_some()),
                        )))),
                        LinqSignal::Disposed | LinqSignal::Materialized(_) => {
                            Ok(LinqAction::Finish(None))
                        }
                    };
                };
                match handle_continuation(host, &mut task, cont, signal)? {
                    StepProgress::Signal(sig) => next_work = DriveStart::Deliver(sig),
                    StepProgress::Action(action) => return Ok(action),
                    StepProgress::Recurse(sub) => next_work = sub,
                }
            }
        }
    }
}

/// Entry operation for [`drive_linq_task`].
#[derive(Debug, Clone)]
pub(crate) enum DriveStart {
    /// Open an enumerator for `IEnumerable<T>` handle `source_ref`.
    GetEnumerator(GcRef),
    /// Pull the next element from enumerator handle `enum_ref`.
    PullNext(GcRef),
    /// Dispose enumerator handle `enum_ref` (and any wrapped upstream enumerators).
    Dispose(GcRef),
    /// Deliver a [`LinqSignal`] directly to the top of `task.stack`.
    Deliver(LinqSignal),
}

enum StepProgress {
    Signal(LinqSignal),
    Action(LinqAction),
    Recurse(DriveStart),
}

#[allow(clippy::too_many_lines)]
fn start_get_enumerator_step(
    host: &mut dyn LinqDriverHost,
    source_ref: GcRef,
    task: &mut LinqTask,
) -> Result<StepProgress> {
    let obj_snapshot = match host.heap().get(source_ref)? {
        HeapObject::Array { .. }
        | HeapObject::List { .. }
        | HeapObject::HashSet { .. }
        | HeapObject::SortedSet { .. }
        | HeapObject::FrozenSet { .. }
        | HeapObject::Queue { .. }
        | HeapObject::Stack { .. }
        | HeapObject::ImmutableArray { .. }
        | HeapObject::ImmutableArrayBuilder { .. }
        | HeapObject::ImmutableList { .. }
        | HeapObject::ImmutableListBuilder { .. }
        | HeapObject::ArraySegment { .. }
        | HeapObject::RegexMatchCollection { .. } => {
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::Collection {
                    source: source_ref,
                    index: 0,
                    current: ManagedValue::Null,
                },
            )?;
            return Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))));
        }
        HeapObject::LinkedList { head, .. } => {
            let first_node = *head;
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::LinkedList {
                    next_node: first_node,
                    current: ManagedValue::Null,
                },
            )?;
            return Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))));
        }
        HeapObject::ConcurrentQueue { items, .. }
        | HeapObject::BlockingCollection { items, .. } => {
            let snapshot: Vec<ManagedValue> = items.iter().copied().collect();
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::Snapshot {
                    items: snapshot,
                    index: 0,
                    current: ManagedValue::Null,
                },
            )?;
            return Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))));
        }
        HeapObject::ConcurrentBag { items, .. } => {
            let mut snapshot = items.clone();
            snapshot.reverse();
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::Snapshot {
                    items: snapshot,
                    index: 0,
                    current: ManagedValue::Null,
                },
            )?;
            return Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))));
        }
        HeapObject::BlockingCollectionConsumingEnumerable {
            bc_ref,
            cts_ref,
            always_canceled,
            ..
        } => {
            let (bc_r, cts_r, always_c) = (*bc_ref, *cts_ref, *always_canceled);
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::BLOCKING_COLLECTION_CONSUMING_ENUMERATOR,
                EnumeratorKind::BlockingCollectionConsuming {
                    bc_ref: bc_r,
                    cts_ref: cts_r,
                    always_canceled: always_c,
                    current: ManagedValue::Null,
                },
            )?;
            return Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))));
        }
        HeapObject::Dictionary { type_id, .. }
        | HeapObject::SortedDictionary { type_id, .. }
        | HeapObject::OrderedDictionary { type_id, .. }
        | HeapObject::FrozenDictionary { type_id, .. }
        | HeapObject::ImmutableDictionary { type_id, .. }
        | HeapObject::ImmutableDictionaryBuilder { type_id, .. } => {
            let dict_ty = *type_id;
            let kvp_type_id = host.resolve_kvp_type_for_dictionary(dict_ty)?;
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::Dictionary {
                    dict: source_ref,
                    kvp_type_id,
                    index: 0,
                    current: ManagedValue::Null,
                },
            )?;
            return Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))));
        }
        HeapObject::ConcurrentDictionary {
            type_id, entries, ..
        } => {
            let dict_ty = *type_id;
            let snapshot: Vec<(ManagedValue, ManagedValue)> =
                entries.iter().map(|&(k, v, _)| (k, v)).collect();
            let kvp_type_id = host.resolve_kvp_type_for_dictionary(dict_ty)?;
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::SnapshotKvp {
                    entries: snapshot,
                    kvp_type_id,
                    index: 0,
                    current: ManagedValue::Null,
                },
            )?;
            return Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))));
        }
        HeapObject::RegexGroupCollection { groups } => {
            let groups_clone = groups.clone();
            let mut items = Vec::with_capacity(groups_clone.len());
            for g in groups_clone {
                let g_ref = host
                    .heap_mut()
                    .alloc_regex_group(g.success, g.value, g.index, g.length)?;
                items.push(ManagedValue::Object(g_ref));
            }
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::Snapshot {
                    items,
                    index: 0,
                    current: ManagedValue::Null,
                },
            )?;
            return Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))));
        }
        HeapObject::JsonObject { properties, .. } => {
            let props_clone = properties.clone();
            let kvp_type_id = host.resolve_kvp_type_for_json_object()?;
            let mut entries = Vec::with_capacity(props_clone.len());
            for (k, v_opt) in props_clone {
                let k_ref = host.heap_mut().alloc_string(k)?;
                let v_mv = v_opt.map_or(ManagedValue::Null, ManagedValue::Object);
                entries.push((ManagedValue::Object(k_ref), v_mv));
            }
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::SnapshotKvp {
                    entries,
                    kvp_type_id,
                    index: 0,
                    current: ManagedValue::Null,
                },
            )?;
            return Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))));
        }
        HeapObject::JsonArray { items, .. } => {
            let snapshot: Vec<ManagedValue> = items
                .iter()
                .map(|v| v.map_or(ManagedValue::Null, ManagedValue::Object))
                .collect();
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::Snapshot {
                    items: snapshot,
                    index: 0,
                    current: ManagedValue::Null,
                },
            )?;
            return Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))));
        }
        HeapObject::String(_) => {
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::CHAR_ENUMERATOR,
                EnumeratorKind::StringChars {
                    string_ref: source_ref,
                    index: 0,
                    current: ManagedValue::I32(0),
                },
            )?;
            return Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))));
        }
        HeapObject::LinqSequence { kind, .. } => kind.clone(),
        HeapObject::Instance { .. } => {
            let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
            return Ok(StepProgress::Action(LinqAction::InvokeExternalInterface {
                receiver: source_ref,
                interface_id: TypeId::IENUMERABLE_OF_T,
                method_name: "GetEnumerator",
                task: owned_task,
            }));
        }
        other => {
            return Err(ForgeError::runtime(
                509,
                format!(
                    "object {source_ref} (type {}) is not an IEnumerable<T>",
                    other.runtime_type_id()
                ),
            ));
        }
    };

    match obj_snapshot {
        LinqSequenceKind::Range { start, count } => {
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::Range {
                    next_val: start,
                    remaining: count,
                    current: ManagedValue::I32(0),
                },
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
        LinqSequenceKind::Repeat { element, count } => {
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::Repeat {
                    element,
                    remaining: count,
                    current: ManagedValue::Null,
                },
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
        LinqSequenceKind::Empty => {
            let enum_ref = host
                .heap_mut()
                .alloc_enumerator(TypeId::LINQ_ENUMERATOR, EnumeratorKind::Empty)?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
        LinqSequenceKind::DictionaryKeys { dict } => {
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::DictionaryProjection {
                    dict,
                    is_values: false,
                    index: 0,
                    current: ManagedValue::Null,
                },
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
        LinqSequenceKind::DictionaryValues { dict } => {
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::DictionaryProjection {
                    dict,
                    is_values: true,
                    index: 0,
                    current: ManagedValue::Null,
                },
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
        LinqSequenceKind::Reverse { source } => {
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::LinqOperator(Box::new(LinqEnumeratorState::Reverse {
                    source,
                    buffer: None,
                    index: 0,
                    current: ManagedValue::Null,
                    done: false,
                })),
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
        LinqSequenceKind::OrderBy { source, keys } => {
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::LinqOperator(Box::new(LinqEnumeratorState::OrderBy {
                    source,
                    keys,
                    buffer: None,
                    index: 0,
                    current: ManagedValue::Null,
                    done: false,
                })),
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
        LinqSequenceKind::Take { source, count } => {
            if count == 0 {
                let enum_ref = host.heap_mut().alloc_enumerator(
                    TypeId::LINQ_ENUMERATOR,
                    EnumeratorKind::LinqOperator(Box::new(LinqEnumeratorState::Take {
                        source_enum: None,
                        remaining: 0,
                        current: ManagedValue::Null,
                        done: true,
                    })),
                )?;
                return Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                    Value::ObjectRef(enum_ref),
                ))));
            }
            task.stack.push(LinqCont::InitTake { count });
            Ok(StepProgress::Recurse(DriveStart::GetEnumerator(source)))
        }
        LinqSequenceKind::Where {
            source,
            predicate,
            indexed,
        } => {
            task.stack.push(LinqCont::InitWhere { predicate, indexed });
            Ok(StepProgress::Recurse(DriveStart::GetEnumerator(source)))
        }
        LinqSequenceKind::Select {
            source,
            selector,
            indexed,
        } => {
            task.stack.push(LinqCont::InitSelect { selector, indexed });
            Ok(StepProgress::Recurse(DriveStart::GetEnumerator(source)))
        }
        LinqSequenceKind::SelectMany {
            source,
            collection_selector,
            result_selector,
        } => {
            task.stack.push(LinqCont::InitSelectMany {
                collection_selector,
                result_selector,
            });
            Ok(StepProgress::Recurse(DriveStart::GetEnumerator(source)))
        }
        LinqSequenceKind::Skip { source, count } => {
            task.stack.push(LinqCont::InitSkip { count });
            Ok(StepProgress::Recurse(DriveStart::GetEnumerator(source)))
        }
        LinqSequenceKind::Distinct { source, comparer } => {
            task.stack.push(LinqCont::InitDistinct { comparer });
            Ok(StepProgress::Recurse(DriveStart::GetEnumerator(source)))
        }
        LinqSequenceKind::Concat { first, second } => {
            task.stack.push(LinqCont::InitConcat { second });
            Ok(StepProgress::Recurse(DriveStart::GetEnumerator(first)))
        }
        LinqSequenceKind::Chunk {
            source,
            size,
            elem_kind,
        } => {
            task.stack.push(LinqCont::InitChunk { size, elem_kind });
            Ok(StepProgress::Recurse(DriveStart::GetEnumerator(source)))
        }
        LinqSequenceKind::DistinctBy {
            source,
            key_selector,
            comparer,
        } => {
            task.stack.push(LinqCont::InitDistinctBy {
                key_selector,
                comparer,
            });
            Ok(StepProgress::Recurse(DriveStart::GetEnumerator(source)))
        }
        LinqSequenceKind::ExceptBy {
            first,
            second,
            key_selector,
            comparer,
        } => {
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::LinqOperator(Box::new(LinqEnumeratorState::ExceptBy {
                    first,
                    first_enum: None,
                    second,
                    key_selector,
                    comparer,
                    excluded_keys: None,
                    current: ManagedValue::Null,
                    done: false,
                })),
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
        LinqSequenceKind::IntersectBy {
            first,
            second,
            key_selector,
            comparer,
        } => {
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::LinqOperator(Box::new(LinqEnumeratorState::IntersectBy {
                    first,
                    first_enum: None,
                    second,
                    key_selector,
                    comparer,
                    allowed_keys: None,
                    current: ManagedValue::Null,
                    done: false,
                })),
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
        LinqSequenceKind::CountBy {
            source,
            key_selector,
            comparer,
            kvp_type_id,
        } => {
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::LinqOperator(Box::new(LinqEnumeratorState::CountBy {
                    source,
                    key_selector,
                    comparer,
                    kvp_type_id,
                    buffer: None,
                    index: 0,
                    current: ManagedValue::Null,
                    done: false,
                })),
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
        LinqSequenceKind::AggregateBy {
            source,
            key_selector,
            seed_value,
            seed_selector,
            func,
            comparer,
            kvp_type_id,
        } => {
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::LinqOperator(Box::new(LinqEnumeratorState::AggregateBy {
                    source,
                    key_selector,
                    seed_value,
                    seed_selector,
                    func,
                    comparer,
                    kvp_type_id,
                    buffer: None,
                    index: 0,
                    current: ManagedValue::Null,
                    done: false,
                })),
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
        LinqSequenceKind::Index {
            source,
            tuple_type_id,
        } => {
            task.stack.push(LinqCont::InitIndex { tuple_type_id });
            Ok(StepProgress::Recurse(DriveStart::GetEnumerator(source)))
        }
        LinqSequenceKind::TakeRange {
            source,
            start_value,
            start_from_end,
            end_value,
            end_from_end,
        } => {
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::LinqOperator(Box::new(LinqEnumeratorState::TakeRange {
                    source,
                    start_value,
                    start_from_end,
                    end_value,
                    end_from_end,
                    buffer: None,
                    index: 0,
                    current: ManagedValue::Null,
                    done: false,
                })),
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
    }
}

#[allow(clippy::too_many_lines)]
fn start_pull_next_step(
    host: &mut dyn LinqDriverHost,
    enum_ref: GcRef,
    task: &mut LinqTask,
) -> Result<StepProgress> {
    let is_instance = matches!(host.heap().get(enum_ref)?, HeapObject::Instance { .. });
    if is_instance {
        task.stack.push(LinqCont::AfterManagedMoveNext { enum_ref });
        let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
        return Ok(StepProgress::Action(LinqAction::InvokeExternalInterface {
            receiver: enum_ref,
            interface_id: TypeId::IENUMERATOR,
            method_name: "MoveNext",
            task: owned_task,
        }));
    }

    let kind_clone = host.heap().enumerator(enum_ref)?.1.clone();
    match kind_clone {
        EnumeratorKind::Collection { source, index, .. } => {
            let next_item = match host.heap().get(source)? {
                HeapObject::List { items, .. }
                | HeapObject::HashSet { items, .. }
                | HeapObject::SortedSet { items, .. }
                | HeapObject::FrozenSet { items, .. }
                | HeapObject::ImmutableArrayBuilder { items, .. }
                | HeapObject::ImmutableList { items, .. }
                | HeapObject::ImmutableListBuilder { items, .. } => items.get(index).copied(),
                HeapObject::ImmutableArray { backing, .. } => match *backing {
                    Some(arr_ref) => {
                        if let HeapObject::Array { elements, .. } = host.heap().get(arr_ref)? {
                            elements.get(index)
                        } else {
                            None
                        }
                    }
                    None => None,
                },
                HeapObject::ArraySegment {
                    array,
                    offset,
                    count,
                    ..
                } => {
                    if index < *count
                        && let Some(arr_ref) = *array
                        && let HeapObject::Array { elements, .. } = host.heap().get(arr_ref)?
                    {
                        elements.get(*offset + index)
                    } else {
                        None
                    }
                }
                HeapObject::Array { elements, .. } => elements.get(index),
                HeapObject::Queue { items, .. } => items.get(index).copied(),
                HeapObject::Stack { items, .. } => {
                    if index < items.len() {
                        Some(items[items.len() - 1 - index])
                    } else {
                        None
                    }
                }
                HeapObject::RegexMatchCollection { matches } => {
                    matches.get(index).copied().map(ManagedValue::Object)
                }
                other => {
                    return Err(ForgeError::runtime(
                        506,
                        format!(
                            "Collection enumerator backing invalid: {}",
                            other.runtime_type_id()
                        ),
                    ));
                }
            };
            if let Some(item) = next_item {
                if let EnumeratorKind::Collection {
                    index: idx_mut,
                    current,
                    ..
                } = host.heap_mut().enumerator_mut(enum_ref)?.1
                {
                    *idx_mut = index + 1;
                    *current = item;
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(Some(item))))
            } else {
                Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
            }
        }
        EnumeratorKind::Dictionary {
            dict,
            kvp_type_id,
            index,
            ..
        } => {
            let entry = match host.heap().get(dict)? {
                HeapObject::Dictionary { entries, .. }
                | HeapObject::SortedDictionary { entries, .. }
                | HeapObject::OrderedDictionary { entries, .. }
                | HeapObject::FrozenDictionary { entries, .. }
                | HeapObject::ImmutableDictionary { entries, .. }
                | HeapObject::ImmutableDictionaryBuilder { entries, .. } => {
                    entries.get(index).copied()
                }
                _ => host.heap().dictionary_entries(dict)?.get(index).copied(),
            };
            if let Some((k, v)) = entry {
                let kvp_ref = host.heap_mut().alloc_instance(kvp_type_id, vec![k, v])?;
                let mv = ManagedValue::Object(kvp_ref);
                if let EnumeratorKind::Dictionary {
                    index: idx_mut,
                    current,
                    ..
                } = host.heap_mut().enumerator_mut(enum_ref)?.1
                {
                    *idx_mut = index + 1;
                    *current = mv;
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(Some(mv))))
            } else {
                Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
            }
        }
        EnumeratorKind::DictionaryProjection {
            dict,
            is_values,
            index,
            ..
        } => {
            let entry = match host.heap().get(dict)? {
                HeapObject::Dictionary { entries, .. }
                | HeapObject::SortedDictionary { entries, .. }
                | HeapObject::OrderedDictionary { entries, .. }
                | HeapObject::FrozenDictionary { entries, .. }
                | HeapObject::ImmutableDictionary { entries, .. }
                | HeapObject::ImmutableDictionaryBuilder { entries, .. } => {
                    entries.get(index).copied()
                }
                _ => host.heap().dictionary_entries(dict)?.get(index).copied(),
            };
            if let Some((k, v)) = entry {
                let mv = if is_values { v } else { k };
                if let EnumeratorKind::DictionaryProjection {
                    index: idx_mut,
                    current,
                    ..
                } = host.heap_mut().enumerator_mut(enum_ref)?.1
                {
                    *idx_mut = index + 1;
                    *current = mv;
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(Some(mv))))
            } else {
                Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
            }
        }
        EnumeratorKind::StringChars {
            string_ref, index, ..
        } => {
            let unit_opt = host
                .heap()
                .get_string(string_ref)?
                .encode_utf16()
                .nth(index);
            if let Some(unit) = unit_opt {
                let mv = ManagedValue::I32(i32::from(unit));
                if let EnumeratorKind::StringChars {
                    index: idx_mut,
                    current,
                    ..
                } = host.heap_mut().enumerator_mut(enum_ref)?.1
                {
                    *idx_mut = index + 1;
                    *current = mv;
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(Some(mv))))
            } else {
                Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
            }
        }
        EnumeratorKind::Range {
            next_val,
            remaining,
            ..
        } => {
            if remaining > 0 {
                let mv = ManagedValue::I32(next_val);
                if let EnumeratorKind::Range {
                    next_val: nv,
                    remaining: rem,
                    current,
                } = host.heap_mut().enumerator_mut(enum_ref)?.1
                {
                    *nv = next_val.wrapping_add(1);
                    *rem = remaining - 1;
                    *current = mv;
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(Some(mv))))
            } else {
                Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
            }
        }
        EnumeratorKind::Repeat {
            element, remaining, ..
        } => {
            if remaining > 0 {
                if let EnumeratorKind::Repeat {
                    remaining: rem,
                    current,
                    ..
                } = host.heap_mut().enumerator_mut(enum_ref)?.1
                {
                    *rem = remaining - 1;
                    *current = element;
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(Some(element))))
            } else {
                Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
            }
        }
        EnumeratorKind::Empty | EnumeratorKind::Span { .. } => {
            Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
        }
        EnumeratorKind::Snapshot { items, index, .. } => {
            if let Some(&item) = items.get(index) {
                if let EnumeratorKind::Snapshot {
                    index: idx_mut,
                    current,
                    ..
                } = host.heap_mut().enumerator_mut(enum_ref)?.1
                {
                    *idx_mut = index + 1;
                    *current = item;
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(Some(item))))
            } else {
                Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
            }
        }
        EnumeratorKind::SnapshotKvp {
            entries,
            kvp_type_id,
            index,
            ..
        } => {
            if let Some(&(k, v)) = entries.get(index) {
                let kvp_ref = host.heap_mut().alloc_instance(kvp_type_id, vec![k, v])?;
                let mv = ManagedValue::Object(kvp_ref);
                if let EnumeratorKind::SnapshotKvp {
                    index: idx_mut,
                    current,
                    ..
                } = host.heap_mut().enumerator_mut(enum_ref)?.1
                {
                    *idx_mut = index + 1;
                    *current = mv;
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(Some(mv))))
            } else {
                Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
            }
        }
        EnumeratorKind::LinkedList { next_node, .. } => {
            if let Some(node_ref) = next_node {
                let (val, next_after) = match host.heap().get(node_ref)? {
                    HeapObject::LinkedListNode { value, next, .. } => (*value, *next),
                    other => {
                        return Err(ForgeError::runtime(
                            506,
                            format!(
                                "LinkedList enumerator expected LinkedListNode, found {}",
                                other.runtime_type_id()
                            ),
                        ));
                    }
                };
                if let EnumeratorKind::LinkedList {
                    next_node: cur_next,
                    current,
                } = host.heap_mut().enumerator_mut(enum_ref)?.1
                {
                    *cur_next = next_after;
                    *current = val;
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(Some(val))))
            } else {
                Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
            }
        }
        EnumeratorKind::LinqOperator(state) => match *state {
            LinqEnumeratorState::Where {
                source_enum, done, ..
            } => {
                if done {
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                task.stack.push(LinqCont::WherePull { enum_ref });
                Ok(StepProgress::Recurse(DriveStart::PullNext(source_enum)))
            }
            LinqEnumeratorState::Select {
                source_enum, done, ..
            } => {
                if done {
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                task.stack.push(LinqCont::SelectPull { enum_ref });
                Ok(StepProgress::Recurse(DriveStart::PullNext(source_enum)))
            }
            LinqEnumeratorState::SelectMany {
                outer_enum,
                inner_enum,
                done,
                ..
            } => {
                if done {
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                if let Some(inner) = inner_enum {
                    task.stack.push(LinqCont::SelectManyInnerPull { enum_ref });
                    Ok(StepProgress::Recurse(DriveStart::PullNext(inner)))
                } else {
                    task.stack.push(LinqCont::SelectManyOuterPull { enum_ref });
                    Ok(StepProgress::Recurse(DriveStart::PullNext(outer_enum)))
                }
            }
            LinqEnumeratorState::Take {
                source_enum,
                remaining,
                done,
                ..
            } => {
                if done || remaining == 0 {
                    if let Some(se) = source_enum {
                        if let EnumeratorKind::LinqOperator(st) =
                            host.heap_mut().enumerator_mut(enum_ref)?.1
                            && let LinqEnumeratorState::Take {
                                source_enum: se_slot,
                                done: done_flag,
                                ..
                            } = st.as_mut()
                        {
                            *se_slot = None;
                            *done_flag = true;
                        }
                        task.stack.push(LinqCont::AfterDisposeYieldNone);
                        return Ok(StepProgress::Recurse(DriveStart::Dispose(se)));
                    }
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                if let Some(se) = source_enum {
                    task.stack.push(LinqCont::TakePull { enum_ref });
                    Ok(StepProgress::Recurse(DriveStart::PullNext(se)))
                } else {
                    Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
                }
            }
            LinqEnumeratorState::Skip {
                source_enum, done, ..
            } => {
                if done {
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                task.stack.push(LinqCont::SkipPull { enum_ref });
                Ok(StepProgress::Recurse(DriveStart::PullNext(source_enum)))
            }
            LinqEnumeratorState::Distinct {
                source_enum, done, ..
            } => {
                if done {
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                task.stack.push(LinqCont::DistinctPull { enum_ref });
                Ok(StepProgress::Recurse(DriveStart::PullNext(source_enum)))
            }
            LinqEnumeratorState::Reverse {
                source,
                buffer,
                index,
                done,
                ..
            } => {
                if done {
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                if let Some(buf) = buffer {
                    if let Some(&item) = buf.get(index) {
                        if let EnumeratorKind::LinqOperator(st) =
                            host.heap_mut().enumerator_mut(enum_ref)?.1
                            && let LinqEnumeratorState::Reverse {
                                index: idx_mut,
                                current,
                                ..
                            } = st.as_mut()
                        {
                            *idx_mut = index + 1;
                            *current = item;
                        }
                        return Ok(StepProgress::Signal(LinqSignal::NextItem(Some(item))));
                    }
                    if let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                        && let LinqEnumeratorState::Reverse { done: d, .. } = st.as_mut()
                    {
                        *d = true;
                    }
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                task.stack.push(LinqCont::ReverseMaterialized { enum_ref });
                task.stack.push(LinqCont::MaterializeStart);
                Ok(StepProgress::Recurse(DriveStart::GetEnumerator(source)))
            }
            LinqEnumeratorState::OrderBy {
                source,
                buffer,
                index,
                done,
                ..
            } => {
                if done {
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                if let Some(buf) = buffer {
                    if let Some(&item) = buf.get(index) {
                        if let EnumeratorKind::LinqOperator(st) =
                            host.heap_mut().enumerator_mut(enum_ref)?.1
                            && let LinqEnumeratorState::OrderBy {
                                index: idx_mut,
                                current,
                                ..
                            } = st.as_mut()
                        {
                            *idx_mut = index + 1;
                            *current = item;
                        }
                        return Ok(StepProgress::Signal(LinqSignal::NextItem(Some(item))));
                    }
                    if let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                        && let LinqEnumeratorState::OrderBy { done: d, .. } = st.as_mut()
                    {
                        *d = true;
                    }
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                task.stack.push(LinqCont::OrderByMaterialized { enum_ref });
                task.stack.push(LinqCont::MaterializeStart);
                Ok(StepProgress::Recurse(DriveStart::GetEnumerator(source)))
            }
            LinqEnumeratorState::Concat {
                first_enum,
                second_enum,
                done,
                ..
            } => {
                if done {
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                if let Some(fe) = first_enum {
                    task.stack.push(LinqCont::ConcatFirstPull { enum_ref });
                    Ok(StepProgress::Recurse(DriveStart::PullNext(fe)))
                } else if let Some(se) = second_enum {
                    task.stack.push(LinqCont::ConcatSecondPull { enum_ref });
                    Ok(StepProgress::Recurse(DriveStart::PullNext(se)))
                } else {
                    Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
                }
            }
            LinqEnumeratorState::Chunk {
                source_enum, done, ..
            } => {
                if done {
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                task.stack.push(LinqCont::ChunkPull {
                    enum_ref,
                    pending: Vec::new(),
                });
                Ok(StepProgress::Recurse(DriveStart::PullNext(source_enum)))
            }
            LinqEnumeratorState::DistinctBy {
                source_enum, done, ..
            } => {
                if done {
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                task.stack.push(LinqCont::DistinctByPull { enum_ref });
                Ok(StepProgress::Recurse(DriveStart::PullNext(source_enum)))
            }
            LinqEnumeratorState::ExceptBy {
                first_enum,
                second,
                excluded_keys,
                done,
                ..
            } => {
                if done {
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                if excluded_keys.is_none() {
                    task.stack.push(LinqCont::ExceptByMaterialized { enum_ref });
                    task.stack.push(LinqCont::MaterializeStart);
                    return Ok(StepProgress::Recurse(DriveStart::GetEnumerator(second)));
                }
                if let Some(fe) = first_enum {
                    task.stack.push(LinqCont::ExceptByPull { enum_ref });
                    Ok(StepProgress::Recurse(DriveStart::PullNext(fe)))
                } else {
                    Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
                }
            }
            LinqEnumeratorState::IntersectBy {
                first_enum,
                second,
                allowed_keys,
                done,
                ..
            } => {
                if done {
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                if allowed_keys.is_none() {
                    task.stack
                        .push(LinqCont::IntersectByMaterialized { enum_ref });
                    task.stack.push(LinqCont::MaterializeStart);
                    return Ok(StepProgress::Recurse(DriveStart::GetEnumerator(second)));
                }
                if let Some(fe) = first_enum {
                    task.stack.push(LinqCont::IntersectByPull { enum_ref });
                    Ok(StepProgress::Recurse(DriveStart::PullNext(fe)))
                } else {
                    Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
                }
            }
            LinqEnumeratorState::CountBy {
                source,
                kvp_type_id,
                buffer,
                index,
                done,
                ..
            } => {
                if done {
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                if let Some(buf) = buffer {
                    if let Some(&(k, cnt)) = buf.get(index) {
                        let kvp_ref = host
                            .heap_mut()
                            .alloc_instance(kvp_type_id, vec![k, ManagedValue::I32(cnt)])?;
                        let mv = ManagedValue::Object(kvp_ref);
                        if let EnumeratorKind::LinqOperator(st) =
                            host.heap_mut().enumerator_mut(enum_ref)?.1
                            && let LinqEnumeratorState::CountBy {
                                index: idx_mut,
                                current,
                                ..
                            } = st.as_mut()
                        {
                            *idx_mut = index + 1;
                            *current = mv;
                        }
                        return Ok(StepProgress::Signal(LinqSignal::NextItem(Some(mv))));
                    }
                    if let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                        && let LinqEnumeratorState::CountBy { done: d, .. } = st.as_mut()
                    {
                        *d = true;
                    }
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                task.stack.push(LinqCont::CountByMaterialized { enum_ref });
                task.stack.push(LinqCont::MaterializeStart);
                Ok(StepProgress::Recurse(DriveStart::GetEnumerator(source)))
            }
            LinqEnumeratorState::AggregateBy {
                source,
                kvp_type_id,
                buffer,
                index,
                done,
                ..
            } => {
                if done {
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                if let Some(buf) = buffer {
                    if let Some(&(k, acc)) = buf.get(index) {
                        let kvp_ref = host.heap_mut().alloc_instance(kvp_type_id, vec![k, acc])?;
                        let mv = ManagedValue::Object(kvp_ref);
                        if let EnumeratorKind::LinqOperator(st) =
                            host.heap_mut().enumerator_mut(enum_ref)?.1
                            && let LinqEnumeratorState::AggregateBy {
                                index: idx_mut,
                                current,
                                ..
                            } = st.as_mut()
                        {
                            *idx_mut = index + 1;
                            *current = mv;
                        }
                        return Ok(StepProgress::Signal(LinqSignal::NextItem(Some(mv))));
                    }
                    if let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                        && let LinqEnumeratorState::AggregateBy { done: d, .. } = st.as_mut()
                    {
                        *d = true;
                    }
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                task.stack
                    .push(LinqCont::AggregateByMaterialized { enum_ref });
                task.stack.push(LinqCont::MaterializeStart);
                Ok(StepProgress::Recurse(DriveStart::GetEnumerator(source)))
            }
            LinqEnumeratorState::Index {
                source_enum, done, ..
            } => {
                if done {
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                task.stack.push(LinqCont::IndexPull { enum_ref });
                Ok(StepProgress::Recurse(DriveStart::PullNext(source_enum)))
            }
            LinqEnumeratorState::TakeRange {
                source,
                buffer,
                index,
                done,
                ..
            } => {
                if done {
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                if let Some(buf) = buffer {
                    if let Some(&item) = buf.get(index) {
                        if let EnumeratorKind::LinqOperator(st) =
                            host.heap_mut().enumerator_mut(enum_ref)?.1
                            && let LinqEnumeratorState::TakeRange {
                                index: idx_mut,
                                current,
                                ..
                            } = st.as_mut()
                        {
                            *idx_mut = index + 1;
                            *current = item;
                        }
                        return Ok(StepProgress::Signal(LinqSignal::NextItem(Some(item))));
                    }
                    if let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                        && let LinqEnumeratorState::TakeRange { done: d, .. } = st.as_mut()
                    {
                        *d = true;
                    }
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                task.stack
                    .push(LinqCont::TakeRangeMaterialized { enum_ref });
                task.stack.push(LinqCont::MaterializeStart);
                Ok(StepProgress::Recurse(DriveStart::GetEnumerator(source)))
            }
        },
        EnumeratorKind::BlockingCollectionConsuming { bc_ref, .. } => {
            let next_item = match host.heap_mut().get_mut(bc_ref)? {
                HeapObject::BlockingCollection { items, .. } => items.pop_front(),
                _ => None,
            };
            if let Some(val) = next_item {
                if let (_, EnumeratorKind::BlockingCollectionConsuming { current, .. }) =
                    host.heap_mut().enumerator_mut(enum_ref)?
                {
                    *current = val;
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(Some(val))))
            } else {
                Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
fn start_dispose_step(
    host: &mut dyn LinqDriverHost,
    enum_ref: GcRef,
    task: &mut LinqTask,
) -> Result<StepProgress> {
    if matches!(host.heap().get(enum_ref)?, HeapObject::Instance { .. }) {
        if host.has_managed_dispose(enum_ref) {
            let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
            return Ok(StepProgress::Action(LinqAction::InvokeExternalInterface {
                receiver: enum_ref,
                interface_id: TypeId::IDISPOSABLE,
                method_name: "Dispose",
                task: owned_task,
            }));
        }
        return Ok(StepProgress::Signal(LinqSignal::Disposed));
    }

    let Ok((_, kind_mut)) = host.heap_mut().enumerator_mut(enum_ref) else {
        return Ok(StepProgress::Signal(LinqSignal::Disposed));
    };
    let EnumeratorKind::LinqOperator(state) = kind_mut else {
        return Ok(StepProgress::Signal(LinqSignal::Disposed));
    };

    let mut to_dispose = Vec::new();
    match state.as_mut() {
        LinqEnumeratorState::Where {
            source_enum, done, ..
        }
        | LinqEnumeratorState::Select {
            source_enum, done, ..
        }
        | LinqEnumeratorState::Skip {
            source_enum, done, ..
        }
        | LinqEnumeratorState::Distinct {
            source_enum, done, ..
        }
        | LinqEnumeratorState::Chunk {
            source_enum, done, ..
        }
        | LinqEnumeratorState::DistinctBy {
            source_enum, done, ..
        }
        | LinqEnumeratorState::Index {
            source_enum, done, ..
        } => {
            if !*done {
                *done = true;
                to_dispose.push(*source_enum);
            }
        }
        LinqEnumeratorState::SelectMany {
            outer_enum,
            inner_enum,
            done,
            ..
        } => {
            if !*done {
                *done = true;
                to_dispose.push(*outer_enum);
                if let Some(inner) = inner_enum.take() {
                    to_dispose.push(inner);
                }
            }
        }
        LinqEnumeratorState::Take {
            source_enum, done, ..
        } => {
            *done = true;
            if let Some(se) = source_enum.take() {
                to_dispose.push(se);
            }
        }
        LinqEnumeratorState::ExceptBy {
            first_enum, done, ..
        }
        | LinqEnumeratorState::IntersectBy {
            first_enum, done, ..
        } => {
            *done = true;
            if let Some(fe) = first_enum.take() {
                to_dispose.push(fe);
            }
        }
        LinqEnumeratorState::Reverse { done, .. }
        | LinqEnumeratorState::OrderBy { done, .. }
        | LinqEnumeratorState::CountBy { done, .. }
        | LinqEnumeratorState::AggregateBy { done, .. }
        | LinqEnumeratorState::TakeRange { done, .. } => {
            *done = true;
        }
        LinqEnumeratorState::Concat {
            first_enum,
            second_enum,
            done,
            ..
        } => {
            *done = true;
            if let Some(fe) = first_enum.take() {
                to_dispose.push(fe);
            }
            if let Some(se) = second_enum.take() {
                to_dispose.push(se);
            }
        }
    }

    if let Some(first) = to_dispose.pop() {
        if !to_dispose.is_empty() {
            task.stack.push(LinqCont::DisposeMany {
                remaining: to_dispose,
            });
        }
        Ok(StepProgress::Recurse(DriveStart::Dispose(first)))
    } else {
        Ok(StepProgress::Signal(LinqSignal::Disposed))
    }
}

#[allow(clippy::too_many_lines)]
fn handle_continuation(
    host: &mut dyn LinqDriverHost,
    task: &mut LinqTask,
    cont: LinqCont,
    signal: LinqSignal,
) -> Result<StepProgress> {
    match cont {
        LinqCont::ReturnEnumerator => match signal {
            LinqSignal::CallReturn(val) => Ok(StepProgress::Action(LinqAction::Finish(val))),
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in ReturnEnumerator",
            )),
        },
        LinqCont::ReturnMoveNextBool => match signal {
            LinqSignal::NextItem(opt) => Ok(StepProgress::Action(LinqAction::Finish(Some(
                Value::I32(i32::from(opt.is_some())),
            )))),
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in ReturnMoveNextBool",
            )),
        },
        LinqCont::ReturnVoid => Ok(StepProgress::Action(LinqAction::Finish(None))),
        LinqCont::DisposeThenReturn { enum_ref, result } => {
            task.stack.push(LinqCont::ReturnEnumerator);
            // Push a helper that ignores Disposed and delivers `result`.
            let _ = task.stack.pop();
            // After disposal finishes, return `result` directly!
            // Reuse a dedicated completion via stack:
            // Actually, if we dispose `enum_ref`, we want `Dispose` to finish into `Finish(result)`.
            // Let's handle it cleanly by pushing `Finish`? Better: if `signal` is already `Disposed`
            // we wouldn't be here; `DisposeThenReturn` is pushed BEFORE `DriveStart::Dispose`!
            // Wait: `DisposeThenReturn` runs AFTER `Dispose` finishes!
            let _ = enum_ref;
            Ok(StepProgress::Action(LinqAction::Finish(result)))
        }
        LinqCont::DisposeThenThrow { kind, message, .. } => {
            Ok(StepProgress::Action(LinqAction::Throw { kind, message }))
        }
        LinqCont::DisposeMany { mut remaining } => {
            if let Some(next_e) = remaining.pop() {
                if !remaining.is_empty() {
                    task.stack.push(LinqCont::DisposeMany { remaining });
                }
                Ok(StepProgress::Recurse(DriveStart::Dispose(next_e)))
            } else {
                Ok(StepProgress::Signal(LinqSignal::Disposed))
            }
        }
        LinqCont::AfterDisposeYieldNone => Ok(StepProgress::Signal(LinqSignal::NextItem(None))),
        LinqCont::AfterManagedMoveNext { enum_ref } => match signal {
            LinqSignal::CallReturn(Some(val)) if val.is_truthy() => {
                task.stack.push(LinqCont::AfterManagedCurrent);
                let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
                Ok(StepProgress::Action(LinqAction::InvokeExternalInterface {
                    receiver: enum_ref,
                    interface_id: TypeId::IENUMERATOR_OF_T,
                    method_name: "get_Current",
                    task: owned_task,
                }))
            }
            LinqSignal::CallReturn(_) => Ok(StepProgress::Signal(LinqSignal::NextItem(None))),
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in AfterManagedMoveNext",
            )),
        },
        LinqCont::AfterManagedCurrent => match signal {
            LinqSignal::CallReturn(Some(val)) => Ok(StepProgress::Signal(LinqSignal::NextItem(
                Some(value_to_managed_generic(val)),
            ))),
            LinqSignal::CallReturn(None) => Ok(StepProgress::Signal(LinqSignal::NextItem(Some(
                ManagedValue::Null,
            )))),
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in AfterManagedCurrent",
            )),
        },

        // --- Deferred GetEnumerator builders ---
        LinqCont::InitWhere { predicate, indexed } => {
            let source_enum = expect_enum_ref_from_signal(signal)?;
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::LinqOperator(Box::new(LinqEnumeratorState::Where {
                    source_enum,
                    predicate,
                    indexed,
                    index: 0,
                    current: ManagedValue::Null,
                    done: false,
                })),
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
        LinqCont::InitSelect { selector, indexed } => {
            let source_enum = expect_enum_ref_from_signal(signal)?;
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::LinqOperator(Box::new(LinqEnumeratorState::Select {
                    source_enum,
                    selector,
                    indexed,
                    index: 0,
                    current: ManagedValue::Null,
                    done: false,
                })),
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
        LinqCont::InitSelectMany {
            collection_selector,
            result_selector,
        } => {
            let outer_enum = expect_enum_ref_from_signal(signal)?;
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::LinqOperator(Box::new(LinqEnumeratorState::SelectMany {
                    outer_enum,
                    inner_enum: None,
                    collection_selector,
                    result_selector,
                    outer_current: ManagedValue::Null,
                    current: ManagedValue::Null,
                    done: false,
                })),
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
        LinqCont::InitTake { count } => {
            let source_enum = expect_enum_ref_from_signal(signal)?;
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::LinqOperator(Box::new(LinqEnumeratorState::Take {
                    source_enum: Some(source_enum),
                    remaining: count,
                    current: ManagedValue::Null,
                    done: false,
                })),
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
        LinqCont::InitSkip { count } => {
            let source_enum = expect_enum_ref_from_signal(signal)?;
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::LinqOperator(Box::new(LinqEnumeratorState::Skip {
                    source_enum,
                    remaining_to_skip: count,
                    current: ManagedValue::Null,
                    done: false,
                })),
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
        LinqCont::InitDistinct { comparer } => {
            let source_enum = expect_enum_ref_from_signal(signal)?;
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::LinqOperator(Box::new(LinqEnumeratorState::Distinct {
                    source_enum,
                    comparer,
                    seen: Vec::new(),
                    current: ManagedValue::Null,
                    done: false,
                })),
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
        LinqCont::InitConcat { second } => {
            let first_enum = expect_enum_ref_from_signal(signal)?;
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::LinqOperator(Box::new(LinqEnumeratorState::Concat {
                    first_enum: Some(first_enum),
                    second_seq: second,
                    second_enum: None,
                    current: ManagedValue::Null,
                    done: false,
                })),
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
        LinqCont::InitChunk { size, elem_kind } => {
            let source_enum = expect_enum_ref_from_signal(signal)?;
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::LinqOperator(Box::new(LinqEnumeratorState::Chunk {
                    source_enum,
                    size,
                    elem_kind,
                    current: ManagedValue::Null,
                    done: false,
                })),
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
        LinqCont::InitDistinctBy {
            key_selector,
            comparer,
        } => {
            let source_enum = expect_enum_ref_from_signal(signal)?;
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::LinqOperator(Box::new(LinqEnumeratorState::DistinctBy {
                    source_enum,
                    key_selector,
                    comparer,
                    seen_keys: Vec::new(),
                    current: ManagedValue::Null,
                    done: false,
                })),
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }
        LinqCont::InitIndex { tuple_type_id } => {
            let source_enum = expect_enum_ref_from_signal(signal)?;
            let enum_ref = host.heap_mut().alloc_enumerator(
                TypeId::LINQ_ENUMERATOR,
                EnumeratorKind::LinqOperator(Box::new(LinqEnumeratorState::Index {
                    source_enum,
                    tuple_type_id,
                    next_index: 0,
                    current: ManagedValue::Null,
                    done: false,
                })),
            )?;
            Ok(StepProgress::Signal(LinqSignal::CallReturn(Some(
                Value::ObjectRef(enum_ref),
            ))))
        }

        // --- Deferred operator MoveNext continuations ---
        LinqCont::WherePull { enum_ref } => match signal {
            LinqSignal::NextItem(Some(item)) => {
                let (predicate, indexed, idx) = {
                    let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected Where enumerator"));
                    };
                    let LinqEnumeratorState::Where {
                        predicate,
                        indexed,
                        index,
                        ..
                    } = st.as_mut()
                    else {
                        return Err(ForgeError::runtime(506, "expected Where state"));
                    };
                    let cur_idx = *index;
                    *index = index.wrapping_add(1);
                    (*predicate, *indexed, cur_idx)
                };
                task.stack.push(LinqCont::WhereCheck { enum_ref, item });
                let mut args = vec![Value::from_managed(item)];
                if indexed {
                    args.push(Value::I32(idx));
                }
                let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
                Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                    delegate_ref: predicate,
                    args,
                    task: owned_task,
                }))
            }
            LinqSignal::NextItem(None) => {
                let source_enum = {
                    let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected Where enumerator"));
                    };
                    let LinqEnumeratorState::Where {
                        source_enum, done, ..
                    } = st.as_mut()
                    else {
                        return Err(ForgeError::runtime(506, "expected Where state"));
                    };
                    *done = true;
                    *source_enum
                };
                task.stack.push(LinqCont::AfterDisposeYieldNone);
                Ok(StepProgress::Recurse(DriveStart::Dispose(source_enum)))
            }
            _ => Err(ForgeError::runtime(515, "unexpected signal in WherePull")),
        },
        LinqCont::WhereCheck { enum_ref, item } => match signal {
            LinqSignal::CallReturn(Some(val)) if val.is_truthy() => {
                if let EnumeratorKind::LinqOperator(st) =
                    host.heap_mut().enumerator_mut(enum_ref)?.1
                    && let LinqEnumeratorState::Where { current, .. } = st.as_mut()
                {
                    *current = item;
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(Some(item))))
            }
            LinqSignal::CallReturn(_) => {
                let source_enum = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected Where enumerator"));
                    };
                    let LinqEnumeratorState::Where { source_enum, .. } = st.as_ref() else {
                        return Err(ForgeError::runtime(506, "expected Where state"));
                    };
                    *source_enum
                };
                task.stack.push(LinqCont::WherePull { enum_ref });
                Ok(StepProgress::Recurse(DriveStart::PullNext(source_enum)))
            }
            _ => Err(ForgeError::runtime(515, "unexpected signal in WhereCheck")),
        },
        LinqCont::SelectPull { enum_ref } => match signal {
            LinqSignal::NextItem(Some(item)) => {
                let (selector, indexed, idx) = {
                    let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected Select enumerator"));
                    };
                    let LinqEnumeratorState::Select {
                        selector,
                        indexed,
                        index,
                        ..
                    } = st.as_mut()
                    else {
                        return Err(ForgeError::runtime(506, "expected Select state"));
                    };
                    let cur_idx = *index;
                    *index = index.wrapping_add(1);
                    (*selector, *indexed, cur_idx)
                };
                task.stack.push(LinqCont::SelectStore { enum_ref });
                let mut args = vec![Value::from_managed(item)];
                if indexed {
                    args.push(Value::I32(idx));
                }
                let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
                Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                    delegate_ref: selector,
                    args,
                    task: owned_task,
                }))
            }
            LinqSignal::NextItem(None) => {
                let source_enum = {
                    let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected Select enumerator"));
                    };
                    let LinqEnumeratorState::Select {
                        source_enum, done, ..
                    } = st.as_mut()
                    else {
                        return Err(ForgeError::runtime(506, "expected Select state"));
                    };
                    *done = true;
                    *source_enum
                };
                task.stack.push(LinqCont::AfterDisposeYieldNone);
                Ok(StepProgress::Recurse(DriveStart::Dispose(source_enum)))
            }
            _ => Err(ForgeError::runtime(515, "unexpected signal in SelectPull")),
        },
        LinqCont::SelectStore { enum_ref } => match signal {
            LinqSignal::CallReturn(opt) => {
                let mv = opt.map_or(ManagedValue::Null, value_to_managed_generic);
                if let EnumeratorKind::LinqOperator(st) =
                    host.heap_mut().enumerator_mut(enum_ref)?.1
                    && let LinqEnumeratorState::Select { current, .. } = st.as_mut()
                {
                    *current = mv;
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(Some(mv))))
            }
            _ => Err(ForgeError::runtime(515, "unexpected signal in SelectStore")),
        },
        LinqCont::SelectManyInnerPull { enum_ref } => match signal {
            LinqSignal::NextItem(Some(inner_item)) => {
                let (result_selector, outer_current) = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected SelectMany enumerator"));
                    };
                    let LinqEnumeratorState::SelectMany {
                        result_selector,
                        outer_current,
                        ..
                    } = st.as_ref()
                    else {
                        return Err(ForgeError::runtime(506, "expected SelectMany state"));
                    };
                    (*result_selector, *outer_current)
                };
                if let Some(rs) = result_selector {
                    task.stack
                        .push(LinqCont::SelectManyResultStore { enum_ref });
                    let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
                    Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                        delegate_ref: rs,
                        args: vec![
                            Value::from_managed(outer_current),
                            Value::from_managed(inner_item),
                        ],
                        task: owned_task,
                    }))
                } else {
                    if let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                        && let LinqEnumeratorState::SelectMany { current, .. } = st.as_mut()
                    {
                        *current = inner_item;
                    }
                    Ok(StepProgress::Signal(LinqSignal::NextItem(Some(inner_item))))
                }
            }
            LinqSignal::NextItem(None) => {
                let (old_inner, outer_enum) = {
                    let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected SelectMany enumerator"));
                    };
                    let LinqEnumeratorState::SelectMany {
                        outer_enum,
                        inner_enum,
                        ..
                    } = st.as_mut()
                    else {
                        return Err(ForgeError::runtime(506, "expected SelectMany state"));
                    };
                    (inner_enum.take(), *outer_enum)
                };
                if let Some(inner) = old_inner {
                    task.stack
                        .push(LinqCont::SelectManyAfterInnerDispose { enum_ref });
                    return Ok(StepProgress::Recurse(DriveStart::Dispose(inner)));
                }
                task.stack.push(LinqCont::SelectManyOuterPull { enum_ref });
                Ok(StepProgress::Recurse(DriveStart::PullNext(outer_enum)))
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in SelectManyInnerPull",
            )),
        },
        LinqCont::SelectManyAfterInnerDispose { enum_ref } => {
            let outer_enum = {
                let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1 else {
                    return Err(ForgeError::runtime(506, "expected SelectMany enumerator"));
                };
                let LinqEnumeratorState::SelectMany { outer_enum, .. } = st.as_ref() else {
                    return Err(ForgeError::runtime(506, "expected SelectMany state"));
                };
                *outer_enum
            };
            task.stack.push(LinqCont::SelectManyOuterPull { enum_ref });
            Ok(StepProgress::Recurse(DriveStart::PullNext(outer_enum)))
        }
        LinqCont::SelectManyOuterPull { enum_ref } => match signal {
            LinqSignal::NextItem(Some(outer_item)) => {
                let collection_selector = {
                    let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected SelectMany enumerator"));
                    };
                    let LinqEnumeratorState::SelectMany {
                        collection_selector,
                        outer_current,
                        ..
                    } = st.as_mut()
                    else {
                        return Err(ForgeError::runtime(506, "expected SelectMany state"));
                    };
                    *outer_current = outer_item;
                    *collection_selector
                };
                task.stack.push(LinqCont::SelectManyOpenInner { enum_ref });
                let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
                Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                    delegate_ref: collection_selector,
                    args: vec![Value::from_managed(outer_item)],
                    task: owned_task,
                }))
            }
            LinqSignal::NextItem(None) => {
                let outer_enum = {
                    let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected SelectMany enumerator"));
                    };
                    let LinqEnumeratorState::SelectMany {
                        outer_enum, done, ..
                    } = st.as_mut()
                    else {
                        return Err(ForgeError::runtime(506, "expected SelectMany state"));
                    };
                    *done = true;
                    *outer_enum
                };
                task.stack.push(LinqCont::AfterDisposeYieldNone);
                Ok(StepProgress::Recurse(DriveStart::Dispose(outer_enum)))
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in SelectManyOuterPull",
            )),
        },
        LinqCont::SelectManyOpenInner { enum_ref } => match signal {
            LinqSignal::CallReturn(Some(Value::ObjectRef(inner_seq))) => {
                task.stack.push(LinqCont::SelectManyStoreInner { enum_ref });
                Ok(StepProgress::Recurse(DriveStart::GetEnumerator(inner_seq)))
            }
            LinqSignal::CallReturn(Some(Value::Null) | None) => {
                Ok(StepProgress::Action(LinqAction::Throw {
                    kind: BuiltInExceptionKind::NullReferenceException,
                    message: None,
                }))
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in SelectManyOpenInner",
            )),
        },
        LinqCont::SelectManyStoreInner { enum_ref } => {
            let inner = expect_enum_ref_from_signal(signal)?;
            if let EnumeratorKind::LinqOperator(st) = host.heap_mut().enumerator_mut(enum_ref)?.1
                && let LinqEnumeratorState::SelectMany { inner_enum, .. } = st.as_mut()
            {
                *inner_enum = Some(inner);
            }
            task.stack.push(LinqCont::SelectManyInnerPull { enum_ref });
            Ok(StepProgress::Recurse(DriveStart::PullNext(inner)))
        }
        LinqCont::SelectManyResultStore { enum_ref } => match signal {
            LinqSignal::CallReturn(opt) => {
                let mv = opt.map_or(ManagedValue::Null, value_to_managed_generic);
                if let EnumeratorKind::LinqOperator(st) =
                    host.heap_mut().enumerator_mut(enum_ref)?.1
                    && let LinqEnumeratorState::SelectMany { current, .. } = st.as_mut()
                {
                    *current = mv;
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(Some(mv))))
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in SelectManyResultStore",
            )),
        },
        LinqCont::TakePull { enum_ref } => match signal {
            LinqSignal::NextItem(Some(item)) => {
                if let EnumeratorKind::LinqOperator(st) =
                    host.heap_mut().enumerator_mut(enum_ref)?.1
                    && let LinqEnumeratorState::Take {
                        remaining, current, ..
                    } = st.as_mut()
                {
                    *remaining = remaining.saturating_sub(1);
                    *current = item;
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(Some(item))))
            }
            LinqSignal::NextItem(None) => {
                let se_opt = {
                    let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected Take enumerator"));
                    };
                    let LinqEnumeratorState::Take {
                        source_enum, done, ..
                    } = st.as_mut()
                    else {
                        return Err(ForgeError::runtime(506, "expected Take state"));
                    };
                    *done = true;
                    source_enum.take()
                };
                if let Some(se) = se_opt {
                    task.stack.push(LinqCont::AfterDisposeYieldNone);
                    Ok(StepProgress::Recurse(DriveStart::Dispose(se)))
                } else {
                    Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
                }
            }
            _ => Err(ForgeError::runtime(515, "unexpected signal in TakePull")),
        },
        LinqCont::SkipPull { enum_ref } => match signal {
            LinqSignal::NextItem(Some(item)) => {
                let (should_skip, source_enum) = {
                    let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected Skip enumerator"));
                    };
                    let LinqEnumeratorState::Skip {
                        source_enum,
                        remaining_to_skip,
                        current,
                        ..
                    } = st.as_mut()
                    else {
                        return Err(ForgeError::runtime(506, "expected Skip state"));
                    };
                    if *remaining_to_skip > 0 {
                        *remaining_to_skip -= 1;
                        (true, *source_enum)
                    } else {
                        *current = item;
                        (false, *source_enum)
                    }
                };
                if should_skip {
                    task.stack.push(LinqCont::SkipPull { enum_ref });
                    Ok(StepProgress::Recurse(DriveStart::PullNext(source_enum)))
                } else {
                    Ok(StepProgress::Signal(LinqSignal::NextItem(Some(item))))
                }
            }
            LinqSignal::NextItem(None) => {
                let source_enum = {
                    let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected Skip enumerator"));
                    };
                    let LinqEnumeratorState::Skip {
                        source_enum, done, ..
                    } = st.as_mut()
                    else {
                        return Err(ForgeError::runtime(506, "expected Skip state"));
                    };
                    *done = true;
                    *source_enum
                };
                task.stack.push(LinqCont::AfterDisposeYieldNone);
                Ok(StepProgress::Recurse(DriveStart::Dispose(source_enum)))
            }
            _ => Err(ForgeError::runtime(515, "unexpected signal in SkipPull")),
        },
        LinqCont::DistinctPull { enum_ref } => match signal {
            LinqSignal::NextItem(Some(item)) => {
                let (already_seen, source_enum) = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected Distinct enumerator"));
                    };
                    let LinqEnumeratorState::Distinct {
                        source_enum,
                        comparer,
                        seen,
                        ..
                    } = st.as_ref()
                    else {
                        return Err(ForgeError::runtime(506, "expected Distinct state"));
                    };
                    let found = seen.iter().any(|&existing| {
                        managed_values_equal_with_comparer(
                            host.heap(),
                            host.types(),
                            *comparer,
                            existing,
                            item,
                        )
                    });
                    (found, *source_enum)
                };
                if already_seen {
                    task.stack.push(LinqCont::DistinctPull { enum_ref });
                    Ok(StepProgress::Recurse(DriveStart::PullNext(source_enum)))
                } else {
                    if let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                        && let LinqEnumeratorState::Distinct { seen, current, .. } = st.as_mut()
                    {
                        seen.push(item);
                        *current = item;
                    }
                    Ok(StepProgress::Signal(LinqSignal::NextItem(Some(item))))
                }
            }
            LinqSignal::NextItem(None) => {
                let source_enum = {
                    let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected Distinct enumerator"));
                    };
                    let LinqEnumeratorState::Distinct {
                        source_enum, done, ..
                    } = st.as_mut()
                    else {
                        return Err(ForgeError::runtime(506, "expected Distinct state"));
                    };
                    *done = true;
                    *source_enum
                };
                task.stack.push(LinqCont::AfterDisposeYieldNone);
                Ok(StepProgress::Recurse(DriveStart::Dispose(source_enum)))
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in DistinctPull",
            )),
        },
        LinqCont::MaterializeStart => {
            let enum_ref = expect_enum_ref_from_signal(signal)?;
            task.stack.push(LinqCont::MaterializeStep {
                enum_ref,
                items: Vec::new(),
            });
            Ok(StepProgress::Recurse(DriveStart::PullNext(enum_ref)))
        }
        LinqCont::MaterializeStep {
            enum_ref,
            mut items,
        } => match signal {
            LinqSignal::NextItem(Some(item)) => {
                items.push(item);
                task.stack
                    .push(LinqCont::MaterializeStep { enum_ref, items });
                Ok(StepProgress::Recurse(DriveStart::PullNext(enum_ref)))
            }
            LinqSignal::NextItem(None) => {
                task.stack
                    .push(LinqCont::AfterDisposeDeliverMaterialized { items });
                Ok(StepProgress::Recurse(DriveStart::Dispose(enum_ref)))
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in MaterializeStep",
            )),
        },
        LinqCont::AfterDisposeDeliverMaterialized { items } => {
            Ok(StepProgress::Signal(LinqSignal::Materialized(items)))
        }
        LinqCont::ReverseMaterialized { enum_ref } => match signal {
            LinqSignal::Materialized(mut items) => {
                items.reverse();
                let first = items.first().copied();
                if let EnumeratorKind::LinqOperator(st) =
                    host.heap_mut().enumerator_mut(enum_ref)?.1
                    && let LinqEnumeratorState::Reverse {
                        buffer,
                        index,
                        current,
                        done,
                        ..
                    } = st.as_mut()
                {
                    *buffer = Some(items);
                    if let Some(f) = first {
                        *index = 1;
                        *current = f;
                    } else {
                        *done = true;
                    }
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(first)))
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in ReverseMaterialized",
            )),
        },
        LinqCont::OrderByMaterialized { enum_ref } => match signal {
            LinqSignal::Materialized(items) => {
                let keys_spec: Vec<OrderKeySpec> = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected OrderBy enumerator"));
                    };
                    let LinqEnumeratorState::OrderBy { keys, .. } = st.as_ref() else {
                        return Err(ForgeError::runtime(506, "expected OrderBy state"));
                    };
                    keys.clone()
                };
                if items.is_empty() || keys_spec.is_empty() {
                    let first = items.first().copied();
                    if let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                        && let LinqEnumeratorState::OrderBy {
                            buffer,
                            index,
                            current,
                            done,
                            ..
                        } = st.as_mut()
                    {
                        *buffer = Some(items);
                        if let Some(f) = first {
                            *index = 1;
                            *current = f;
                        } else {
                            *done = true;
                        }
                    }
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(first)));
                }
                let all_keys = vec![Vec::new(); items.len()];
                advance_orderby_key_eval(host, task, enum_ref, items, 0, 0, all_keys, &keys_spec)
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in OrderByMaterialized",
            )),
        },
        LinqCont::OrderByEvalKey {
            enum_ref,
            items,
            key_idx,
            item_idx,
            mut all_keys,
        } => match signal {
            LinqSignal::CallReturn(opt) => {
                let key_mv = opt.map_or(ManagedValue::Null, value_to_managed_generic);
                all_keys[item_idx].push(key_mv);

                let keys_spec: Vec<OrderKeySpec> = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected OrderBy enumerator"));
                    };
                    let LinqEnumeratorState::OrderBy { keys, .. } = st.as_ref() else {
                        return Err(ForgeError::runtime(506, "expected OrderBy state"));
                    };
                    keys.clone()
                };

                let (next_key_idx, next_item_idx) = if item_idx + 1 < items.len() {
                    (key_idx, item_idx + 1)
                } else {
                    (key_idx + 1, 0)
                };
                advance_orderby_key_eval(
                    host,
                    task,
                    enum_ref,
                    items,
                    next_key_idx,
                    next_item_idx,
                    all_keys,
                    &keys_spec,
                )
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in OrderByEvalKey",
            )),
        },
        LinqCont::ConcatFirstPull { enum_ref } => match signal {
            LinqSignal::NextItem(Some(item)) => {
                if let EnumeratorKind::LinqOperator(st) =
                    host.heap_mut().enumerator_mut(enum_ref)?.1
                    && let LinqEnumeratorState::Concat { current, .. } = st.as_mut()
                {
                    *current = item;
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(Some(item))))
            }
            LinqSignal::NextItem(None) => {
                let (fe_opt, second_seq) = {
                    let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected Concat enumerator"));
                    };
                    let LinqEnumeratorState::Concat {
                        first_enum,
                        second_seq,
                        ..
                    } = st.as_mut()
                    else {
                        return Err(ForgeError::runtime(506, "expected Concat state"));
                    };
                    (first_enum.take(), *second_seq)
                };
                if let Some(fe) = fe_opt {
                    task.stack.push(LinqCont::ConcatAfterFirstDispose {
                        enum_ref,
                        second_seq,
                    });
                    Ok(StepProgress::Recurse(DriveStart::Dispose(fe)))
                } else {
                    task.stack.push(LinqCont::ConcatOpenSecond { enum_ref });
                    Ok(StepProgress::Recurse(DriveStart::GetEnumerator(second_seq)))
                }
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in ConcatFirstPull",
            )),
        },
        LinqCont::ConcatAfterFirstDispose {
            enum_ref,
            second_seq,
        } => {
            task.stack.push(LinqCont::ConcatOpenSecond { enum_ref });
            Ok(StepProgress::Recurse(DriveStart::GetEnumerator(second_seq)))
        }
        LinqCont::ConcatOpenSecond { enum_ref } => {
            let se = expect_enum_ref_from_signal(signal)?;
            if let EnumeratorKind::LinqOperator(st) = host.heap_mut().enumerator_mut(enum_ref)?.1
                && let LinqEnumeratorState::Concat { second_enum, .. } = st.as_mut()
            {
                *second_enum = Some(se);
            }
            task.stack.push(LinqCont::ConcatSecondPull { enum_ref });
            Ok(StepProgress::Recurse(DriveStart::PullNext(se)))
        }
        LinqCont::ConcatSecondPull { enum_ref } => match signal {
            LinqSignal::NextItem(Some(item)) => {
                if let EnumeratorKind::LinqOperator(st) =
                    host.heap_mut().enumerator_mut(enum_ref)?.1
                    && let LinqEnumeratorState::Concat { current, .. } = st.as_mut()
                {
                    *current = item;
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(Some(item))))
            }
            LinqSignal::NextItem(None) => {
                let se_opt = {
                    let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected Concat enumerator"));
                    };
                    let LinqEnumeratorState::Concat {
                        second_enum, done, ..
                    } = st.as_mut()
                    else {
                        return Err(ForgeError::runtime(506, "expected Concat state"));
                    };
                    *done = true;
                    second_enum.take()
                };
                if let Some(se) = se_opt {
                    task.stack.push(LinqCont::AfterDisposeYieldNone);
                    Ok(StepProgress::Recurse(DriveStart::Dispose(se)))
                } else {
                    Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
                }
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in ConcatSecondPull",
            )),
        },
        LinqCont::ChunkPull {
            enum_ref,
            mut pending,
        } => match signal {
            LinqSignal::NextItem(Some(item)) => {
                pending.push(item);
                let (source_enum, size, elem_kind) = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected Chunk enumerator"));
                    };
                    let LinqEnumeratorState::Chunk {
                        source_enum,
                        size,
                        elem_kind,
                        ..
                    } = st.as_ref()
                    else {
                        return Err(ForgeError::runtime(506, "expected Chunk state"));
                    };
                    (*source_enum, *size, *elem_kind)
                };
                if pending.len() >= size {
                    let arr_ref = host
                        .heap_mut()
                        .alloc_array_with_elements(elem_kind, pending)?;
                    let mv = ManagedValue::Object(arr_ref);
                    if let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                        && let LinqEnumeratorState::Chunk { current, .. } = st.as_mut()
                    {
                        *current = mv;
                    }
                    Ok(StepProgress::Signal(LinqSignal::NextItem(Some(mv))))
                } else {
                    task.stack.push(LinqCont::ChunkPull { enum_ref, pending });
                    Ok(StepProgress::Recurse(DriveStart::PullNext(source_enum)))
                }
            }
            LinqSignal::NextItem(None) => {
                let (source_enum, elem_kind) = {
                    let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected Chunk enumerator"));
                    };
                    let LinqEnumeratorState::Chunk {
                        source_enum,
                        elem_kind,
                        done,
                        ..
                    } = st.as_mut()
                    else {
                        return Err(ForgeError::runtime(506, "expected Chunk state"));
                    };
                    *done = true;
                    (*source_enum, *elem_kind)
                };
                if pending.is_empty() {
                    task.stack.push(LinqCont::AfterDisposeYieldNone);
                    Ok(StepProgress::Recurse(DriveStart::Dispose(source_enum)))
                } else {
                    let arr_ref = host
                        .heap_mut()
                        .alloc_array_with_elements(elem_kind, pending)?;
                    let mv = ManagedValue::Object(arr_ref);
                    if let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                        && let LinqEnumeratorState::Chunk { current, .. } = st.as_mut()
                    {
                        *current = mv;
                    }
                    Ok(StepProgress::Signal(LinqSignal::NextItem(Some(mv))))
                }
            }
            _ => Err(ForgeError::runtime(515, "unexpected signal in ChunkPull")),
        },
        LinqCont::DistinctByPull { enum_ref } => match signal {
            LinqSignal::NextItem(Some(item)) => {
                let key_selector = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected DistinctBy enumerator"));
                    };
                    let LinqEnumeratorState::DistinctBy { key_selector, .. } = st.as_ref() else {
                        return Err(ForgeError::runtime(506, "expected DistinctBy state"));
                    };
                    *key_selector
                };
                task.stack
                    .push(LinqCont::DistinctByKeyCheck { enum_ref, item });
                let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
                Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                    delegate_ref: key_selector,
                    args: vec![Value::from_managed(item)],
                    task: owned_task,
                }))
            }
            LinqSignal::NextItem(None) => {
                let source_enum = {
                    let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected DistinctBy enumerator"));
                    };
                    let LinqEnumeratorState::DistinctBy {
                        source_enum, done, ..
                    } = st.as_mut()
                    else {
                        return Err(ForgeError::runtime(506, "expected DistinctBy state"));
                    };
                    *done = true;
                    *source_enum
                };
                task.stack.push(LinqCont::AfterDisposeYieldNone);
                Ok(StepProgress::Recurse(DriveStart::Dispose(source_enum)))
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in DistinctByPull",
            )),
        },
        LinqCont::DistinctByKeyCheck { enum_ref, item } => match signal {
            LinqSignal::CallReturn(opt) => {
                let key = opt.map_or(ManagedValue::Null, value_to_managed_generic);
                let (already_seen, source_enum) = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected DistinctBy enumerator"));
                    };
                    let LinqEnumeratorState::DistinctBy {
                        source_enum,
                        comparer,
                        seen_keys,
                        ..
                    } = st.as_ref()
                    else {
                        return Err(ForgeError::runtime(506, "expected DistinctBy state"));
                    };
                    let found = seen_keys.iter().any(|&ek| {
                        managed_values_equal_with_comparer(
                            host.heap(),
                            host.types(),
                            *comparer,
                            ek,
                            key,
                        )
                    });
                    (found, *source_enum)
                };
                if already_seen {
                    task.stack.push(LinqCont::DistinctByPull { enum_ref });
                    Ok(StepProgress::Recurse(DriveStart::PullNext(source_enum)))
                } else {
                    if let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                        && let LinqEnumeratorState::DistinctBy {
                            seen_keys, current, ..
                        } = st.as_mut()
                    {
                        seen_keys.push(key);
                        *current = item;
                    }
                    Ok(StepProgress::Signal(LinqSignal::NextItem(Some(item))))
                }
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in DistinctByKeyCheck",
            )),
        },
        LinqCont::ExceptByMaterialized { enum_ref } => match signal {
            LinqSignal::Materialized(second_keys) => {
                let first_seq = {
                    let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected ExceptBy enumerator"));
                    };
                    let LinqEnumeratorState::ExceptBy {
                        first,
                        excluded_keys,
                        ..
                    } = st.as_mut()
                    else {
                        return Err(ForgeError::runtime(506, "expected ExceptBy state"));
                    };
                    *excluded_keys = Some(second_keys);
                    *first
                };
                task.stack.push(LinqCont::ExceptByOpenFirst { enum_ref });
                Ok(StepProgress::Recurse(DriveStart::GetEnumerator(first_seq)))
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in ExceptByMaterialized",
            )),
        },
        LinqCont::ExceptByOpenFirst { enum_ref } => {
            let fe = expect_enum_ref_from_signal(signal)?;
            if let EnumeratorKind::LinqOperator(st) = host.heap_mut().enumerator_mut(enum_ref)?.1
                && let LinqEnumeratorState::ExceptBy { first_enum, .. } = st.as_mut()
            {
                *first_enum = Some(fe);
            }
            task.stack.push(LinqCont::ExceptByPull { enum_ref });
            Ok(StepProgress::Recurse(DriveStart::PullNext(fe)))
        }
        LinqCont::ExceptByPull { enum_ref } => match signal {
            LinqSignal::NextItem(Some(item)) => {
                let key_selector = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected ExceptBy enumerator"));
                    };
                    let LinqEnumeratorState::ExceptBy { key_selector, .. } = st.as_ref() else {
                        return Err(ForgeError::runtime(506, "expected ExceptBy state"));
                    };
                    *key_selector
                };
                task.stack
                    .push(LinqCont::ExceptByKeyCheck { enum_ref, item });
                let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
                Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                    delegate_ref: key_selector,
                    args: vec![Value::from_managed(item)],
                    task: owned_task,
                }))
            }
            LinqSignal::NextItem(None) => {
                let fe_opt = {
                    let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected ExceptBy enumerator"));
                    };
                    let LinqEnumeratorState::ExceptBy {
                        first_enum, done, ..
                    } = st.as_mut()
                    else {
                        return Err(ForgeError::runtime(506, "expected ExceptBy state"));
                    };
                    *done = true;
                    first_enum.take()
                };
                if let Some(fe) = fe_opt {
                    task.stack.push(LinqCont::AfterDisposeYieldNone);
                    Ok(StepProgress::Recurse(DriveStart::Dispose(fe)))
                } else {
                    Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
                }
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in ExceptByPull",
            )),
        },
        LinqCont::ExceptByKeyCheck { enum_ref, item } => match signal {
            LinqSignal::CallReturn(opt) => {
                let key = opt.map_or(ManagedValue::Null, value_to_managed_generic);
                let (excluded, fe_opt) = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected ExceptBy enumerator"));
                    };
                    let LinqEnumeratorState::ExceptBy {
                        first_enum,
                        comparer,
                        excluded_keys,
                        ..
                    } = st.as_ref()
                    else {
                        return Err(ForgeError::runtime(506, "expected ExceptBy state"));
                    };
                    let found = excluded_keys.as_deref().unwrap_or(&[]).iter().any(|&ek| {
                        managed_values_equal_with_comparer(
                            host.heap(),
                            host.types(),
                            *comparer,
                            ek,
                            key,
                        )
                    });
                    (found, *first_enum)
                };
                if excluded {
                    if let Some(fe) = fe_opt {
                        task.stack.push(LinqCont::ExceptByPull { enum_ref });
                        Ok(StepProgress::Recurse(DriveStart::PullNext(fe)))
                    } else {
                        Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
                    }
                } else {
                    if let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                        && let LinqEnumeratorState::ExceptBy {
                            excluded_keys,
                            current,
                            ..
                        } = st.as_mut()
                    {
                        if let Some(keys) = excluded_keys {
                            keys.push(key);
                        }
                        *current = item;
                    }
                    Ok(StepProgress::Signal(LinqSignal::NextItem(Some(item))))
                }
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in ExceptByKeyCheck",
            )),
        },
        LinqCont::IntersectByMaterialized { enum_ref } => match signal {
            LinqSignal::Materialized(second_keys) => {
                let (comparer, first_seq) = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected IntersectBy enumerator"));
                    };
                    let LinqEnumeratorState::IntersectBy {
                        first, comparer, ..
                    } = st.as_ref()
                    else {
                        return Err(ForgeError::runtime(506, "expected IntersectBy state"));
                    };
                    (*comparer, *first)
                };
                let mut dedup: Vec<ManagedValue> = Vec::with_capacity(second_keys.len());
                {
                    let heap = host.heap();
                    let types = host.types();
                    for k in second_keys {
                        if !dedup.iter().any(|&ek| {
                            managed_values_equal_with_comparer(heap, types, comparer, ek, k)
                        }) {
                            dedup.push(k);
                        }
                    }
                }
                if let EnumeratorKind::LinqOperator(st) =
                    host.heap_mut().enumerator_mut(enum_ref)?.1
                    && let LinqEnumeratorState::IntersectBy { allowed_keys, .. } = st.as_mut()
                {
                    *allowed_keys = Some(dedup);
                }
                task.stack.push(LinqCont::IntersectByOpenFirst { enum_ref });
                Ok(StepProgress::Recurse(DriveStart::GetEnumerator(first_seq)))
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in IntersectByMaterialized",
            )),
        },
        LinqCont::IntersectByOpenFirst { enum_ref } => {
            let fe = expect_enum_ref_from_signal(signal)?;
            if let EnumeratorKind::LinqOperator(st) = host.heap_mut().enumerator_mut(enum_ref)?.1
                && let LinqEnumeratorState::IntersectBy { first_enum, .. } = st.as_mut()
            {
                *first_enum = Some(fe);
            }
            task.stack.push(LinqCont::IntersectByPull { enum_ref });
            Ok(StepProgress::Recurse(DriveStart::PullNext(fe)))
        }
        LinqCont::IntersectByPull { enum_ref } => match signal {
            LinqSignal::NextItem(Some(item)) => {
                let key_selector = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected IntersectBy enumerator"));
                    };
                    let LinqEnumeratorState::IntersectBy { key_selector, .. } = st.as_ref() else {
                        return Err(ForgeError::runtime(506, "expected IntersectBy state"));
                    };
                    *key_selector
                };
                task.stack
                    .push(LinqCont::IntersectByKeyCheck { enum_ref, item });
                let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
                Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                    delegate_ref: key_selector,
                    args: vec![Value::from_managed(item)],
                    task: owned_task,
                }))
            }
            LinqSignal::NextItem(None) => {
                let fe_opt = {
                    let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected IntersectBy enumerator"));
                    };
                    let LinqEnumeratorState::IntersectBy {
                        first_enum, done, ..
                    } = st.as_mut()
                    else {
                        return Err(ForgeError::runtime(506, "expected IntersectBy state"));
                    };
                    *done = true;
                    first_enum.take()
                };
                if let Some(fe) = fe_opt {
                    task.stack.push(LinqCont::AfterDisposeYieldNone);
                    Ok(StepProgress::Recurse(DriveStart::Dispose(fe)))
                } else {
                    Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
                }
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in IntersectByPull",
            )),
        },
        LinqCont::IntersectByKeyCheck { enum_ref, item } => match signal {
            LinqSignal::CallReturn(opt) => {
                let key = opt.map_or(ManagedValue::Null, value_to_managed_generic);
                let (match_pos, fe_opt) = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected IntersectBy enumerator"));
                    };
                    let LinqEnumeratorState::IntersectBy {
                        first_enum,
                        comparer,
                        allowed_keys,
                        ..
                    } = st.as_ref()
                    else {
                        return Err(ForgeError::runtime(506, "expected IntersectBy state"));
                    };
                    let pos = allowed_keys
                        .as_deref()
                        .unwrap_or(&[])
                        .iter()
                        .position(|&ek| {
                            managed_values_equal_with_comparer(
                                host.heap(),
                                host.types(),
                                *comparer,
                                ek,
                                key,
                            )
                        });
                    (pos, *first_enum)
                };
                if let Some(pos) = match_pos {
                    if let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                        && let LinqEnumeratorState::IntersectBy {
                            allowed_keys,
                            current,
                            ..
                        } = st.as_mut()
                    {
                        if let Some(keys) = allowed_keys {
                            let _ = keys.remove(pos);
                        }
                        *current = item;
                    }
                    Ok(StepProgress::Signal(LinqSignal::NextItem(Some(item))))
                } else if let Some(fe) = fe_opt {
                    task.stack.push(LinqCont::IntersectByPull { enum_ref });
                    Ok(StepProgress::Recurse(DriveStart::PullNext(fe)))
                } else {
                    Ok(StepProgress::Signal(LinqSignal::NextItem(None)))
                }
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in IntersectByKeyCheck",
            )),
        },
        LinqCont::CountByMaterialized { enum_ref } => match signal {
            LinqSignal::Materialized(items) => {
                if items.is_empty() {
                    if let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                        && let LinqEnumeratorState::CountBy { buffer, done, .. } = st.as_mut()
                    {
                        *buffer = Some(Vec::new());
                        *done = true;
                    }
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                let key_selector = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected CountBy enumerator"));
                    };
                    let LinqEnumeratorState::CountBy { key_selector, .. } = st.as_ref() else {
                        return Err(ForgeError::runtime(506, "expected CountBy state"));
                    };
                    *key_selector
                };
                let first_item = items[0];
                task.stack.push(LinqCont::CountByEvalKey {
                    enum_ref,
                    items,
                    item_idx: 0,
                    counts: Vec::new(),
                });
                let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
                Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                    delegate_ref: key_selector,
                    args: vec![Value::from_managed(first_item)],
                    task: owned_task,
                }))
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in CountByMaterialized",
            )),
        },
        LinqCont::CountByEvalKey {
            enum_ref,
            items,
            item_idx,
            mut counts,
        } => match signal {
            LinqSignal::CallReturn(opt) => {
                let key = opt.map_or(ManagedValue::Null, value_to_managed_generic);
                let (key_selector, comparer, kvp_type_id) = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected CountBy enumerator"));
                    };
                    let LinqEnumeratorState::CountBy {
                        key_selector,
                        comparer,
                        kvp_type_id,
                        ..
                    } = st.as_ref()
                    else {
                        return Err(ForgeError::runtime(506, "expected CountBy state"));
                    };
                    (*key_selector, *comparer, *kvp_type_id)
                };
                if let Some(pos) = counts.iter().position(|&(ek, _)| {
                    managed_values_equal_with_comparer(host.heap(), host.types(), comparer, ek, key)
                }) {
                    let Some(next_cnt) = counts[pos].1.checked_add(1) else {
                        return Ok(StepProgress::Action(LinqAction::Throw {
                            kind: BuiltInExceptionKind::OverflowException,
                            message: None,
                        }));
                    };
                    counts[pos].1 = next_cnt;
                } else {
                    counts.push((key, 1));
                }

                let next_idx = item_idx + 1;
                if next_idx < items.len() {
                    let next_item = items[next_idx];
                    task.stack.push(LinqCont::CountByEvalKey {
                        enum_ref,
                        items,
                        item_idx: next_idx,
                        counts,
                    });
                    let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
                    return Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                        delegate_ref: key_selector,
                        args: vec![Value::from_managed(next_item)],
                        task: owned_task,
                    }));
                }

                let first_opt = counts.first().copied();
                let first_mv = if let Some((k, cnt)) = first_opt {
                    let kvp_ref = host
                        .heap_mut()
                        .alloc_instance(kvp_type_id, vec![k, ManagedValue::I32(cnt)])?;
                    Some(ManagedValue::Object(kvp_ref))
                } else {
                    None
                };
                if let EnumeratorKind::LinqOperator(st) =
                    host.heap_mut().enumerator_mut(enum_ref)?.1
                    && let LinqEnumeratorState::CountBy {
                        buffer,
                        index,
                        current,
                        done,
                        ..
                    } = st.as_mut()
                {
                    *buffer = Some(counts);
                    if let Some(mv) = first_mv {
                        *index = 1;
                        *current = mv;
                    } else {
                        *done = true;
                    }
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(first_mv)))
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in CountByEvalKey",
            )),
        },
        LinqCont::AggregateByMaterialized { enum_ref } => match signal {
            LinqSignal::Materialized(items) => {
                if items.is_empty() {
                    if let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                        && let LinqEnumeratorState::AggregateBy { buffer, done, .. } = st.as_mut()
                    {
                        *buffer = Some(Vec::new());
                        *done = true;
                    }
                    return Ok(StepProgress::Signal(LinqSignal::NextItem(None)));
                }
                let key_selector = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected AggregateBy enumerator"));
                    };
                    let LinqEnumeratorState::AggregateBy { key_selector, .. } = st.as_ref() else {
                        return Err(ForgeError::runtime(506, "expected AggregateBy state"));
                    };
                    *key_selector
                };
                let first_item = items[0];
                task.stack.push(LinqCont::AggregateByEvalKey {
                    enum_ref,
                    items,
                    item_idx: 0,
                    groups: Vec::new(),
                });
                let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
                Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                    delegate_ref: key_selector,
                    args: vec![Value::from_managed(first_item)],
                    task: owned_task,
                }))
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in AggregateByMaterialized",
            )),
        },
        LinqCont::AggregateByEvalKey {
            enum_ref,
            items,
            item_idx,
            groups,
        } => match signal {
            LinqSignal::CallReturn(opt) => {
                let key = opt.map_or(ManagedValue::Null, value_to_managed_generic);
                let (seed_value, seed_selector, func, comparer) = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected AggregateBy enumerator"));
                    };
                    let LinqEnumeratorState::AggregateBy {
                        seed_value,
                        seed_selector,
                        func,
                        comparer,
                        ..
                    } = st.as_ref()
                    else {
                        return Err(ForgeError::runtime(506, "expected AggregateBy state"));
                    };
                    (*seed_value, *seed_selector, *func, *comparer)
                };
                let existing_idx = groups.iter().position(|&(ek, _)| {
                    managed_values_equal_with_comparer(host.heap(), host.types(), comparer, ek, key)
                });
                let cur_item = items[item_idx];
                if let Some(pos) = existing_idx {
                    let cur_acc = groups[pos].1;
                    task.stack.push(LinqCont::AggregateByEvalFunc {
                        enum_ref,
                        items,
                        item_idx,
                        key,
                        existing_idx: Some(pos),
                        groups,
                    });
                    let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
                    Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                        delegate_ref: func,
                        args: vec![Value::from_managed(cur_acc), Value::from_managed(cur_item)],
                        task: owned_task,
                    }))
                } else if let Some(seed_sel) = seed_selector {
                    task.stack.push(LinqCont::AggregateByEvalSeed {
                        enum_ref,
                        items,
                        item_idx,
                        key,
                        groups,
                    });
                    let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
                    Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                        delegate_ref: seed_sel,
                        args: vec![Value::from_managed(key)],
                        task: owned_task,
                    }))
                } else {
                    task.stack.push(LinqCont::AggregateByEvalFunc {
                        enum_ref,
                        items,
                        item_idx,
                        key,
                        existing_idx: None,
                        groups,
                    });
                    let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
                    Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                        delegate_ref: func,
                        args: vec![
                            Value::from_managed(seed_value),
                            Value::from_managed(cur_item),
                        ],
                        task: owned_task,
                    }))
                }
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in AggregateByEvalKey",
            )),
        },
        LinqCont::AggregateByEvalSeed {
            enum_ref,
            items,
            item_idx,
            key,
            groups,
        } => match signal {
            LinqSignal::CallReturn(opt) => {
                let init_acc = opt.map_or(ManagedValue::Null, value_to_managed_generic);
                let func = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected AggregateBy enumerator"));
                    };
                    let LinqEnumeratorState::AggregateBy { func, .. } = st.as_ref() else {
                        return Err(ForgeError::runtime(506, "expected AggregateBy state"));
                    };
                    *func
                };
                let cur_item = items[item_idx];
                task.stack.push(LinqCont::AggregateByEvalFunc {
                    enum_ref,
                    items,
                    item_idx,
                    key,
                    existing_idx: None,
                    groups,
                });
                let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
                Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                    delegate_ref: func,
                    args: vec![Value::from_managed(init_acc), Value::from_managed(cur_item)],
                    task: owned_task,
                }))
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in AggregateByEvalSeed",
            )),
        },
        LinqCont::AggregateByEvalFunc {
            enum_ref,
            items,
            item_idx,
            key,
            existing_idx,
            mut groups,
        } => match signal {
            LinqSignal::CallReturn(opt) => {
                let new_acc = opt.map_or(ManagedValue::Null, value_to_managed_generic);
                if let Some(pos) = existing_idx {
                    groups[pos].1 = new_acc;
                } else {
                    groups.push((key, new_acc));
                }
                let (key_selector, kvp_type_id) = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected AggregateBy enumerator"));
                    };
                    let LinqEnumeratorState::AggregateBy {
                        key_selector,
                        kvp_type_id,
                        ..
                    } = st.as_ref()
                    else {
                        return Err(ForgeError::runtime(506, "expected AggregateBy state"));
                    };
                    (*key_selector, *kvp_type_id)
                };
                let next_idx = item_idx + 1;
                if next_idx < items.len() {
                    let next_item = items[next_idx];
                    task.stack.push(LinqCont::AggregateByEvalKey {
                        enum_ref,
                        items,
                        item_idx: next_idx,
                        groups,
                    });
                    let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
                    return Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                        delegate_ref: key_selector,
                        args: vec![Value::from_managed(next_item)],
                        task: owned_task,
                    }));
                }

                let first_opt = groups.first().copied();
                let first_mv = if let Some((k, acc)) = first_opt {
                    let kvp_ref = host.heap_mut().alloc_instance(kvp_type_id, vec![k, acc])?;
                    Some(ManagedValue::Object(kvp_ref))
                } else {
                    None
                };
                if let EnumeratorKind::LinqOperator(st) =
                    host.heap_mut().enumerator_mut(enum_ref)?.1
                    && let LinqEnumeratorState::AggregateBy {
                        buffer,
                        index,
                        current,
                        done,
                        ..
                    } = st.as_mut()
                {
                    *buffer = Some(groups);
                    if let Some(mv) = first_mv {
                        *index = 1;
                        *current = mv;
                    } else {
                        *done = true;
                    }
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(first_mv)))
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in AggregateByEvalFunc",
            )),
        },
        LinqCont::IndexPull { enum_ref } => match signal {
            LinqSignal::NextItem(Some(item)) => {
                let (tuple_type_id, cur_idx) = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected Index enumerator"));
                    };
                    let LinqEnumeratorState::Index {
                        tuple_type_id,
                        next_index,
                        ..
                    } = st.as_ref()
                    else {
                        return Err(ForgeError::runtime(506, "expected Index state"));
                    };
                    (*tuple_type_id, *next_index)
                };
                let Some(next_after) = cur_idx.checked_add(1) else {
                    return Ok(StepProgress::Action(LinqAction::Throw {
                        kind: BuiltInExceptionKind::OverflowException,
                        message: None,
                    }));
                };
                let tuple_ref = host
                    .heap_mut()
                    .alloc_instance(tuple_type_id, vec![ManagedValue::I32(cur_idx), item])?;
                let mv = ManagedValue::Object(tuple_ref);
                if let EnumeratorKind::LinqOperator(st) =
                    host.heap_mut().enumerator_mut(enum_ref)?.1
                    && let LinqEnumeratorState::Index {
                        next_index,
                        current,
                        ..
                    } = st.as_mut()
                {
                    *next_index = next_after;
                    *current = mv;
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(Some(mv))))
            }
            LinqSignal::NextItem(None) => {
                let source_enum = {
                    let EnumeratorKind::LinqOperator(st) =
                        host.heap_mut().enumerator_mut(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected Index enumerator"));
                    };
                    let LinqEnumeratorState::Index {
                        source_enum, done, ..
                    } = st.as_mut()
                    else {
                        return Err(ForgeError::runtime(506, "expected Index state"));
                    };
                    *done = true;
                    *source_enum
                };
                task.stack.push(LinqCont::AfterDisposeYieldNone);
                Ok(StepProgress::Recurse(DriveStart::Dispose(source_enum)))
            }
            _ => Err(ForgeError::runtime(515, "unexpected signal in IndexPull")),
        },
        LinqCont::TakeRangeMaterialized { enum_ref } => match signal {
            LinqSignal::Materialized(items) => {
                let (sv, sfe, ev, efe) = {
                    let EnumeratorKind::LinqOperator(st) = host.heap().enumerator(enum_ref)?.1
                    else {
                        return Err(ForgeError::runtime(506, "expected TakeRange enumerator"));
                    };
                    let LinqEnumeratorState::TakeRange {
                        start_value,
                        start_from_end,
                        end_value,
                        end_from_end,
                        ..
                    } = st.as_ref()
                    else {
                        return Err(ForgeError::runtime(506, "expected TakeRange state"));
                    };
                    (*start_value, *start_from_end, *end_value, *end_from_end)
                };
                let n = items.len();
                let n_i64 = i64::try_from(n).unwrap_or(i64::MAX);
                let start_i64 = if sfe {
                    (n_i64 - i64::from(sv)).clamp(0, n_i64)
                } else {
                    i64::from(sv).clamp(0, n_i64)
                };
                let end_i64 = if efe {
                    (n_i64 - i64::from(ev)).clamp(0, n_i64)
                } else {
                    i64::from(ev).clamp(0, n_i64)
                };
                let start = usize::try_from(start_i64).unwrap_or(0);
                let end = usize::try_from(end_i64).unwrap_or(0);
                let sliced = if start < end {
                    items[start..end].to_vec()
                } else {
                    Vec::new()
                };
                let first = sliced.first().copied();
                if let EnumeratorKind::LinqOperator(st) =
                    host.heap_mut().enumerator_mut(enum_ref)?.1
                    && let LinqEnumeratorState::TakeRange {
                        buffer,
                        index,
                        current,
                        done,
                        ..
                    } = st.as_mut()
                {
                    *buffer = Some(sliced);
                    if let Some(f) = first {
                        *index = 1;
                        *current = f;
                    } else {
                        *done = true;
                    }
                }
                Ok(StepProgress::Signal(LinqSignal::NextItem(first)))
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in TakeRangeMaterialized",
            )),
        },

        // --- Terminal operator continuations ---
        LinqCont::TerminalStart { state } => {
            let enum_ref = expect_enum_ref_from_signal(signal)?;
            task.stack.push(LinqCont::TerminalStep { state, enum_ref });
            Ok(StepProgress::Recurse(DriveStart::PullNext(enum_ref)))
        }
        LinqCont::TerminalStep { state, enum_ref } => match signal {
            LinqSignal::NextItem(Some(item)) => {
                handle_terminal_item(host, task, state, enum_ref, item)
            }
            LinqSignal::NextItem(None) => finish_terminal_on_end(host, task, state, enum_ref),
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in TerminalStep",
            )),
        },
        LinqCont::TerminalPredicateCheck {
            state,
            enum_ref,
            item,
        } => match signal {
            LinqSignal::CallReturn(opt) => {
                let matched = opt.is_some_and(Value::is_truthy);
                handle_terminal_predicate_result(host, task, state, enum_ref, item, matched)
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in TerminalPredicateCheck",
            )),
        },
        LinqCont::TerminalSelectorValue { state, enum_ref } => match signal {
            LinqSignal::CallReturn(opt) => {
                let projected = opt.map_or(ManagedValue::Null, value_to_managed_generic);
                handle_terminal_projected_value(host, task, state, enum_ref, projected)
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in TerminalSelectorValue",
            )),
        },
        LinqCont::TerminalDictKey {
            mut state,
            enum_ref,
            item,
        } => match signal {
            LinqSignal::CallReturn(opt) => {
                let key_val = opt.unwrap_or(Value::Null);
                if key_val == Value::Null {
                    return dispose_and_throw(
                        task,
                        enum_ref,
                        BuiltInExceptionKind::ArgumentNullException,
                        Some(String::from("Value cannot be null. (Parameter 'key')")),
                    );
                }
                let (key_mv, elem_selector, is_dup, allow_overwrite) = match &state {
                    TerminalState::ToDictionary {
                        key_type,
                        elem_selector,
                        comparer,
                        entries,
                        ..
                    }
                    | TerminalState::ToImmutableDictionary {
                        key_type,
                        elem_selector,
                        comparer,
                        entries,
                        ..
                    } => {
                        let k =
                            coerce_managed_for_type(value_to_managed_generic(key_val), key_type)?;
                        let dup = entries.iter().any(|&(ek, _)| {
                            managed_values_equal_with_comparer(
                                host.heap(),
                                host.types(),
                                *comparer,
                                ek,
                                k,
                            )
                        });
                        (k, *elem_selector, dup, false)
                    }
                    TerminalState::ToFrozenDictionary {
                        key_type,
                        elem_selector,
                        ..
                    } => {
                        let k =
                            coerce_managed_for_type(value_to_managed_generic(key_val), key_type)?;
                        (k, *elem_selector, false, true)
                    }
                    _ => return Err(ForgeError::runtime(515, "expected ToDictionary state")),
                };
                if is_dup && !allow_overwrite {
                    return dispose_and_throw(
                        task,
                        enum_ref,
                        BuiltInExceptionKind::ArgumentException,
                        Some(String::from(
                            "An item with the same key has already been added.",
                        )),
                    );
                }
                if let Some(es) = elem_selector {
                    task.stack.push(LinqCont::TerminalDictVal {
                        state,
                        enum_ref,
                        key: key_mv,
                    });
                    let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
                    Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                        delegate_ref: es,
                        args: vec![Value::from_managed(item)],
                        task: owned_task,
                    }))
                } else {
                    match &mut state {
                        TerminalState::ToDictionary {
                            val_type, entries, ..
                        }
                        | TerminalState::ToImmutableDictionary {
                            val_type, entries, ..
                        } => {
                            let v = coerce_managed_for_type(item, val_type)?;
                            entries.push((key_mv, v));
                        }
                        TerminalState::ToFrozenDictionary {
                            val_type,
                            comparer,
                            entries,
                            ..
                        } => {
                            let v = coerce_managed_for_type(item, val_type)?;
                            if let Some(idx) = entries.iter().position(|&(ek, _)| {
                                managed_values_equal_with_comparer(
                                    host.heap(),
                                    host.types(),
                                    *comparer,
                                    ek,
                                    key_mv,
                                )
                            }) {
                                entries[idx].1 = v;
                            } else {
                                entries.push((key_mv, v));
                            }
                        }
                        _ => {}
                    }
                    task.stack.push(LinqCont::TerminalStep { state, enum_ref });
                    Ok(StepProgress::Recurse(DriveStart::PullNext(enum_ref)))
                }
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in TerminalDictKey",
            )),
        },
        LinqCont::TerminalDictVal {
            mut state,
            enum_ref,
            key,
        } => match signal {
            LinqSignal::CallReturn(opt) => {
                let raw_v = opt.map_or(ManagedValue::Null, value_to_managed_generic);
                match &mut state {
                    TerminalState::ToDictionary {
                        val_type, entries, ..
                    }
                    | TerminalState::ToImmutableDictionary {
                        val_type, entries, ..
                    } => {
                        let v = coerce_managed_for_type(raw_v, val_type)?;
                        entries.push((key, v));
                    }
                    TerminalState::ToFrozenDictionary {
                        val_type,
                        comparer,
                        entries,
                        ..
                    } => {
                        let v = coerce_managed_for_type(raw_v, val_type)?;
                        if let Some(idx) = entries.iter().position(|&(ek, _)| {
                            managed_values_equal_with_comparer(
                                host.heap(),
                                host.types(),
                                *comparer,
                                ek,
                                key,
                            )
                        }) {
                            entries[idx].1 = v;
                        } else {
                            entries.push((key, v));
                        }
                    }
                    _ => {}
                }
                task.stack.push(LinqCont::TerminalStep { state, enum_ref });
                Ok(StepProgress::Recurse(DriveStart::PullNext(enum_ref)))
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in TerminalDictVal",
            )),
        },
        LinqCont::TerminalMinMaxByKey {
            mut state,
            enum_ref,
            item,
        } => match signal {
            LinqSignal::CallReturn(opt) => {
                let key = opt.map_or(ManagedValue::Null, value_to_managed_generic);
                if let TerminalState::MinMaxBy {
                    is_max,
                    comparer,
                    best_item,
                    best_key,
                    ..
                } = &mut state
                {
                    match (*best_item, *best_key) {
                        (None, _) | (Some(_), None) => {
                            *best_item = Some(item);
                            *best_key = Some(key);
                        }
                        (Some(_), Some(ManagedValue::Null)) => {
                            if key != ManagedValue::Null {
                                *best_item = Some(item);
                                *best_key = Some(key);
                            }
                        }
                        (Some(_), Some(bk)) => {
                            if key != ManagedValue::Null {
                                let ord = compare_managed_values_with_comparer(
                                    host.heap(),
                                    *comparer,
                                    key,
                                    bk,
                                )?;
                                let replace = if *is_max {
                                    ord == Ordering::Greater
                                } else {
                                    ord == Ordering::Less
                                };
                                if replace {
                                    *best_item = Some(item);
                                    *best_key = Some(key);
                                }
                            }
                        }
                    }
                }
                task.stack.push(LinqCont::TerminalStep { state, enum_ref });
                Ok(StepProgress::Recurse(DriveStart::PullNext(enum_ref)))
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in TerminalMinMaxByKey",
            )),
        },
        LinqCont::TerminalAggregateAcc {
            mut state,
            enum_ref,
        } => match signal {
            LinqSignal::CallReturn(opt) => {
                let new_acc = opt.map_or(ManagedValue::Null, value_to_managed_generic);
                if let TerminalState::Aggregate { acc, .. } = &mut state {
                    *acc = Some(new_acc);
                }
                task.stack.push(LinqCont::TerminalStep { state, enum_ref });
                Ok(StepProgress::Recurse(DriveStart::PullNext(enum_ref)))
            }
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in TerminalAggregateAcc",
            )),
        },
        LinqCont::TerminalAggregateResult => match signal {
            LinqSignal::CallReturn(opt) => Ok(StepProgress::Action(LinqAction::Finish(opt))),
            _ => Err(ForgeError::runtime(
                515,
                "unexpected signal in TerminalAggregateResult",
            )),
        },
        LinqCont::AggregateAfterDisposeInvokeResult {
            result_selector,
            acc,
        } => {
            task.stack.push(LinqCont::TerminalAggregateResult);
            let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
            Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                delegate_ref: result_selector,
                args: vec![Value::from_managed(acc)],
                task: owned_task,
            }))
        }
    }
}

fn expect_enum_ref_from_signal(signal: LinqSignal) -> Result<GcRef> {
    match signal {
        LinqSignal::CallReturn(Some(Value::ObjectRef(r))) => Ok(r),
        other => Err(ForgeError::runtime(
            509,
            format!("GetEnumerator() did not return an object reference: {other:?}"),
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn advance_orderby_key_eval(
    host: &mut dyn LinqDriverHost,
    task: &mut LinqTask,
    enum_ref: GcRef,
    items: Vec<ManagedValue>,
    mut key_idx: usize,
    mut item_idx: usize,
    mut all_keys: Vec<Vec<ManagedValue>>,
    keys_spec: &[OrderKeySpec],
) -> Result<StepProgress> {
    while key_idx < keys_spec.len() {
        if let Some(key_sel) = keys_spec[key_idx].selector {
            let cur_item = items[item_idx];
            task.stack.push(LinqCont::OrderByEvalKey {
                enum_ref,
                items,
                key_idx,
                item_idx,
                all_keys,
            });
            let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
            return Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                delegate_ref: key_sel,
                args: vec![Value::from_managed(cur_item)],
                task: owned_task,
            }));
        }
        // Identity key (`Order()` / `OrderDescending()`): no delegate invocation needed!
        for i in item_idx..items.len() {
            all_keys[i].push(items[i]);
        }
        key_idx += 1;
        item_idx = 0;
    }

    // All keys evaluated: perform guaranteed stable sort matching `.NET 10`!
    let mut indices: Vec<usize> = (0..items.len()).collect();
    let mut cmp_err: Option<ForgeError> = None;
    indices.sort_by(|&a, &b| {
        for (k_i, spec) in keys_spec.iter().enumerate() {
            match compare_managed_values_with_comparer(
                host.heap(),
                spec.comparer,
                all_keys[a][k_i],
                all_keys[b][k_i],
            ) {
                Ok(Ordering::Equal) => {}
                Ok(ord) => {
                    return if spec.descending { ord.reverse() } else { ord };
                }
                Err(e) => {
                    if cmp_err.is_none() {
                        cmp_err = Some(e);
                    }
                    return Ordering::Equal;
                }
            }
        }
        Ordering::Equal
    });
    if let Some(err) = cmp_err {
        return Err(err);
    }

    let sorted: Vec<ManagedValue> = indices.into_iter().map(|i| items[i]).collect();
    let first = sorted.first().copied();
    if let EnumeratorKind::LinqOperator(st) = host.heap_mut().enumerator_mut(enum_ref)?.1
        && let LinqEnumeratorState::OrderBy {
            buffer,
            index,
            current,
            done,
            ..
        } = st.as_mut()
    {
        *buffer = Some(sorted);
        if let Some(f) = first {
            *index = 1;
            *current = f;
        } else {
            *done = true;
        }
    }
    Ok(StepProgress::Signal(LinqSignal::NextItem(first)))
}

fn dispose_and_return(task: &mut LinqTask, enum_ref: GcRef, result: Option<Value>) -> StepProgress {
    task.stack
        .push(LinqCont::DisposeThenReturn { enum_ref, result });
    StepProgress::Recurse(DriveStart::Dispose(enum_ref))
}

#[allow(clippy::unnecessary_wraps)]
fn dispose_and_throw(
    task: &mut LinqTask,
    enum_ref: GcRef,
    kind: BuiltInExceptionKind,
    message: Option<String>,
) -> Result<StepProgress> {
    task.stack.push(LinqCont::DisposeThenThrow {
        enum_ref,
        kind,
        message,
    });
    Ok(StepProgress::Recurse(DriveStart::Dispose(enum_ref)))
}

#[allow(clippy::too_many_lines)]
fn handle_terminal_item(
    host: &mut dyn LinqDriverHost,
    task: &mut LinqTask,
    mut state: TerminalState,
    enum_ref: GcRef,
    item: ManagedValue,
) -> Result<StepProgress> {
    match &mut state {
        TerminalState::ToList {
            elem_type, items, ..
        }
        | TerminalState::ToArray {
            elem_type, items, ..
        }
        | TerminalState::ToImmutableArray {
            elem_type, items, ..
        }
        | TerminalState::ToImmutableList {
            elem_type, items, ..
        }
        | TerminalState::ImmutableBuilderAddRange {
            elem_type, items, ..
        }
        | TerminalState::ToHashSet {
            elem_type, items, ..
        }
        | TerminalState::ToQueue {
            elem_type, items, ..
        }
        | TerminalState::ToStack {
            elem_type, items, ..
        }
        | TerminalState::ToConcurrentQueue {
            elem_type, items, ..
        }
        | TerminalState::ToConcurrentBag {
            elem_type, items, ..
        }
        | TerminalState::HashSetOp {
            elem_type, items, ..
        }
        | TerminalState::ToSortedSet {
            elem_type, items, ..
        }
        | TerminalState::SortedSetOp {
            elem_type, items, ..
        }
        | TerminalState::ToFrozenSet {
            elem_type, items, ..
        }
        | TerminalState::FrozenSetOp {
            elem_type, items, ..
        }
        | TerminalState::ToLinkedList {
            elem_type, items, ..
        }
        | TerminalState::StringJoin {
            elem_type, items, ..
        } => {
            items.push(coerce_managed_for_type(item, elem_type)?);
            task.stack.push(LinqCont::TerminalStep { state, enum_ref });
            Ok(StepProgress::Recurse(DriveStart::PullNext(enum_ref)))
        }
        TerminalState::FileWriteLines { items, .. } => {
            items.push(coerce_managed_for_type(item, &ElementType::String)?);
            task.stack.push(LinqCont::TerminalStep { state, enum_ref });
            Ok(StepProgress::Recurse(DriveStart::PullNext(enum_ref)))
        }
        TerminalState::ToDictionary { key_selector, .. } => {
            let ks = *key_selector;
            task.stack.push(LinqCont::TerminalDictKey {
                state,
                enum_ref,
                item,
            });
            let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
            Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                delegate_ref: ks,
                args: vec![Value::from_managed(item)],
                task: owned_task,
            }))
        }
        TerminalState::ToOrderedDictionary {
            key_type,
            val_type,
            entries,
            ..
        } => {
            let (raw_k, raw_v) = match item {
                ManagedValue::Object(r) => {
                    (host.heap().get_field(r, 0)?, host.heap().get_field(r, 1)?)
                }
                _ => {
                    return Err(ForgeError::runtime(
                        509,
                        "OrderedDictionary<K, V>..ctor(IEnumerable<KVP>) expected KeyValuePair<K, V>",
                    ));
                }
            };
            let k = coerce_managed_for_type(raw_k, key_type)?;
            let v = coerce_managed_for_type(raw_v, val_type)?;
            entries.push((k, v));
            task.stack.push(LinqCont::TerminalStep { state, enum_ref });
            Ok(StepProgress::Recurse(DriveStart::PullNext(enum_ref)))
        }
        TerminalState::ToFrozenDictionary {
            key_selector,
            key_type,
            val_type,
            comparer,
            entries,
            ..
        } => {
            if let Some(ks) = *key_selector {
                task.stack.push(LinqCont::TerminalDictKey {
                    state,
                    enum_ref,
                    item,
                });
                let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
                return Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                    delegate_ref: ks,
                    args: vec![Value::from_managed(item)],
                    task: owned_task,
                }));
            }
            let (raw_k, raw_v) = match item {
                ManagedValue::Object(r) => {
                    (host.heap().get_field(r, 0)?, host.heap().get_field(r, 1)?)
                }
                _ => {
                    return Err(ForgeError::runtime(
                        509,
                        "FrozenDictionary.ToFrozenDictionary expected KeyValuePair<K, V> elements",
                    ));
                }
            };
            if raw_k.is_null() {
                return dispose_and_throw(
                    task,
                    enum_ref,
                    BuiltInExceptionKind::ArgumentNullException,
                    Some(String::from("Value cannot be null. (Parameter 'key')")),
                );
            }
            let k = coerce_managed_for_type(raw_k, key_type)?;
            let v = coerce_managed_for_type(raw_v, val_type)?;
            if let Some(idx) = entries.iter().position(|&(ek, _)| {
                managed_values_equal_with_comparer(host.heap(), host.types(), *comparer, ek, k)
            }) {
                entries[idx].1 = v;
            } else {
                entries.push((k, v));
            }
            task.stack.push(LinqCont::TerminalStep { state, enum_ref });
            Ok(StepProgress::Recurse(DriveStart::PullNext(enum_ref)))
        }
        TerminalState::MinMaxBy { key_selector, .. } => {
            let ks = *key_selector;
            task.stack.push(LinqCont::TerminalMinMaxByKey {
                state,
                enum_ref,
                item,
            });
            let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
            Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                delegate_ref: ks,
                args: vec![Value::from_managed(item)],
                task: owned_task,
            }))
        }
        TerminalState::ToImmutableDictionary {
            key_selector,
            key_type,
            val_type,
            comparer,
            entries,
            ..
        } => {
            if let Some(ks) = *key_selector {
                task.stack.push(LinqCont::TerminalDictKey {
                    state,
                    enum_ref,
                    item,
                });
                let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
                return Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                    delegate_ref: ks,
                    args: vec![Value::from_managed(item)],
                    task: owned_task,
                }));
            }
            // Source yields `KeyValuePair<K, V>`.
            let (raw_k, raw_v) = match item {
                ManagedValue::Object(r) => {
                    (host.heap().get_field(r, 0)?, host.heap().get_field(r, 1)?)
                }
                _ => {
                    return Err(ForgeError::runtime(
                        509,
                        "ImmutableDictionary.CreateRange expected KeyValuePair<K, V> elements",
                    ));
                }
            };
            if raw_k.is_null() {
                return dispose_and_throw(
                    task,
                    enum_ref,
                    BuiltInExceptionKind::ArgumentNullException,
                    Some(String::from("Value cannot be null. (Parameter 'key')")),
                );
            }
            let k = coerce_managed_for_type(raw_k, key_type)?;
            let v = coerce_managed_for_type(raw_v, val_type)?;
            if let Some(idx) = entries.iter().position(|&(ek, _)| {
                managed_values_equal_with_comparer(host.heap(), host.types(), *comparer, ek, k)
            }) {
                entries[idx].1 = v;
            } else {
                entries.push((k, v));
            }
            task.stack.push(LinqCont::TerminalStep { state, enum_ref });
            Ok(StepProgress::Recurse(DriveStart::PullNext(enum_ref)))
        }
        TerminalState::First {
            predicate: Some(p), ..
        }
        | TerminalState::Last {
            predicate: Some(p), ..
        }
        | TerminalState::Single {
            predicate: Some(p), ..
        }
        | TerminalState::Any { predicate: Some(p) }
        | TerminalState::All { predicate: p }
        | TerminalState::Count {
            predicate: Some(p), ..
        } => {
            let pred = *p;
            task.stack.push(LinqCont::TerminalPredicateCheck {
                state,
                enum_ref,
                item,
            });
            let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
            Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                delegate_ref: pred,
                args: vec![Value::from_managed(item)],
                task: owned_task,
            }))
        }
        TerminalState::First {
            predicate: None, ..
        } => Ok(dispose_and_return(
            task,
            enum_ref,
            Some(Value::from_managed(item)),
        )),
        TerminalState::Last {
            predicate: None,
            found,
            ..
        } => {
            *found = Some(item);
            task.stack.push(LinqCont::TerminalStep { state, enum_ref });
            Ok(StepProgress::Recurse(DriveStart::PullNext(enum_ref)))
        }
        TerminalState::Single {
            predicate: None,
            found,
            ..
        } => {
            if found.is_some() {
                return dispose_and_throw(
                    task,
                    enum_ref,
                    BuiltInExceptionKind::InvalidOperationException,
                    Some(String::from("Sequence contains more than one element.")),
                );
            }
            *found = Some(item);
            task.stack.push(LinqCont::TerminalStep { state, enum_ref });
            Ok(StepProgress::Recurse(DriveStart::PullNext(enum_ref)))
        }
        TerminalState::ElementAt {
            target_index,
            current_index,
            ..
        } => {
            if *current_index == *target_index {
                return Ok(dispose_and_return(
                    task,
                    enum_ref,
                    Some(Value::from_managed(item)),
                ));
            }
            *current_index += 1;
            task.stack.push(LinqCont::TerminalStep { state, enum_ref });
            Ok(StepProgress::Recurse(DriveStart::PullNext(enum_ref)))
        }
        TerminalState::Any { predicate: None } => {
            Ok(dispose_and_return(task, enum_ref, Some(Value::I32(1))))
        }
        TerminalState::Contains { needle } => {
            if managed_values_equal(host.heap(), item, *needle) {
                Ok(dispose_and_return(task, enum_ref, Some(Value::I32(1))))
            } else {
                task.stack.push(LinqCont::TerminalStep { state, enum_ref });
                Ok(StepProgress::Recurse(DriveStart::PullNext(enum_ref)))
            }
        }
        TerminalState::Count {
            predicate: None,
            count,
            ..
        } => {
            *count += 1;
            task.stack.push(LinqCont::TerminalStep { state, enum_ref });
            Ok(StepProgress::Recurse(DriveStart::PullNext(enum_ref)))
        }
        TerminalState::Sum {
            selector: Some(s), ..
        }
        | TerminalState::Average {
            selector: Some(s), ..
        }
        | TerminalState::MinMax {
            selector: Some(s), ..
        } => {
            let sel = *s;
            task.stack
                .push(LinqCont::TerminalSelectorValue { state, enum_ref });
            let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
            Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                delegate_ref: sel,
                args: vec![Value::from_managed(item)],
                task: owned_task,
            }))
        }
        TerminalState::Sum { selector: None, .. }
        | TerminalState::Average { selector: None, .. }
        | TerminalState::MinMax { selector: None, .. } => {
            handle_terminal_projected_value(host, task, state, enum_ref, item)
        }
        TerminalState::Aggregate { func, acc, .. } => {
            if let Some(current_acc) = *acc {
                let f = *func;
                task.stack
                    .push(LinqCont::TerminalAggregateAcc { state, enum_ref });
                let owned_task = core::mem::replace(task, LinqTask { stack: Vec::new() });
                Ok(StepProgress::Action(LinqAction::InvokeDelegate {
                    delegate_ref: f,
                    args: vec![Value::from_managed(current_acc), Value::from_managed(item)],
                    task: owned_task,
                }))
            } else {
                *acc = Some(item);
                task.stack.push(LinqCont::TerminalStep { state, enum_ref });
                Ok(StepProgress::Recurse(DriveStart::PullNext(enum_ref)))
            }
        }
    }
}

fn handle_terminal_predicate_result(
    _host: &mut dyn LinqDriverHost,
    task: &mut LinqTask,
    mut state: TerminalState,
    enum_ref: GcRef,
    item: ManagedValue,
    matched: bool,
) -> Result<StepProgress> {
    match &mut state {
        TerminalState::First { .. } => {
            if matched {
                return Ok(dispose_and_return(
                    task,
                    enum_ref,
                    Some(Value::from_managed(item)),
                ));
            }
        }
        TerminalState::Last { found, .. } => {
            if matched {
                *found = Some(item);
            }
        }
        TerminalState::Single { found, .. } => {
            if matched {
                if found.is_some() {
                    return dispose_and_throw(
                        task,
                        enum_ref,
                        BuiltInExceptionKind::InvalidOperationException,
                        Some(String::from(
                            "Sequence contains more than one matching element.",
                        )),
                    );
                }
                *found = Some(item);
            }
        }
        TerminalState::Any { .. } => {
            if matched {
                return Ok(dispose_and_return(task, enum_ref, Some(Value::I32(1))));
            }
        }
        TerminalState::All { .. } => {
            if !matched {
                return Ok(dispose_and_return(task, enum_ref, Some(Value::I32(0))));
            }
        }
        TerminalState::Count { count, .. } => {
            if matched {
                *count += 1;
            }
        }
        _ => {
            return Err(ForgeError::runtime(
                515,
                "unexpected TerminalState in predicate check",
            ));
        }
    }
    task.stack.push(LinqCont::TerminalStep { state, enum_ref });
    Ok(StepProgress::Recurse(DriveStart::PullNext(enum_ref)))
}

#[allow(clippy::too_many_lines)]
fn handle_terminal_projected_value(
    host: &mut dyn LinqDriverHost,
    task: &mut LinqTask,
    mut state: TerminalState,
    enum_ref: GcRef,
    val: ManagedValue,
) -> Result<StepProgress> {
    match &mut state {
        TerminalState::Sum {
            kind,
            acc_i32,
            acc_i64,
            acc_f64_bits,
            acc_decimal,
            ..
        } => match kind {
            NumericKind::I32 => {
                let ManagedValue::I32(v) = val else {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Sum(int) expected int32 element, found {val}"),
                    ));
                };
                if let Some(next) = acc_i32.checked_add(v) {
                    *acc_i32 = next;
                } else {
                    return dispose_and_throw(
                        task,
                        enum_ref,
                        BuiltInExceptionKind::OverflowException,
                        None,
                    );
                }
            }
            NumericKind::I64 => {
                let ManagedValue::I64(v) = val else {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Sum(long) expected int64 element, found {val}"),
                    ));
                };
                if let Some(next) = acc_i64.checked_add(v) {
                    *acc_i64 = next;
                } else {
                    return dispose_and_throw(
                        task,
                        enum_ref,
                        BuiltInExceptionKind::OverflowException,
                        None,
                    );
                }
            }
            NumericKind::F32 => {
                let ManagedValue::F32(b) = val else {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Sum(float) expected float32 element, found {val}"),
                    ));
                };
                let next = f64::from_bits(*acc_f64_bits) + f64::from(f32::from_bits(b));
                *acc_f64_bits = next.to_bits();
            }
            NumericKind::F64 => {
                let ManagedValue::F64(b) = val else {
                    return Err(ForgeError::runtime(
                        509,
                        format!("Sum(double) expected float64 element, found {val}"),
                    ));
                };
                let next = f64::from_bits(*acc_f64_bits) + f64::from_bits(b);
                *acc_f64_bits = next.to_bits();
            }
            NumericKind::Decimal => {
                let d = match val {
                    ManagedValue::Null => ForgeDecimal::from_i32(0),
                    ManagedValue::Object(r) => match host.heap().get(r)? {
                        HeapObject::Decimal { lo, mid, hi, flags } => {
                            ForgeDecimal::from_raw(*lo, *mid, *hi, *flags)
                        }
                        other => {
                            return Err(ForgeError::runtime(
                                509,
                                format!(
                                    "Sum(decimal) expected System.Decimal, found {}",
                                    other.runtime_type_id()
                                ),
                            ));
                        }
                    },
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("Sum(decimal) expected System.Decimal, found {other}"),
                        ));
                    }
                };
                if let Some(next) = acc_decimal.checked_add(d) {
                    *acc_decimal = next;
                } else {
                    return dispose_and_throw(
                        task,
                        enum_ref,
                        BuiltInExceptionKind::OverflowException,
                        None,
                    );
                }
            }
        },
        TerminalState::Average {
            kind,
            sum_i64,
            sum_f64_bits,
            sum_decimal,
            count,
            ..
        } => {
            *count += 1;
            match kind {
                NumericKind::I32 => {
                    let ManagedValue::I32(v) = val else {
                        return Err(ForgeError::runtime(
                            509,
                            format!("Average(int) expected int32 element, found {val}"),
                        ));
                    };
                    *sum_i64 = sum_i64.wrapping_add(i64::from(v));
                }
                NumericKind::I64 => {
                    let ManagedValue::I64(v) = val else {
                        return Err(ForgeError::runtime(
                            509,
                            format!("Average(long) expected int64 element, found {val}"),
                        ));
                    };
                    if let Some(next) = sum_i64.checked_add(v) {
                        *sum_i64 = next;
                    } else {
                        return dispose_and_throw(
                            task,
                            enum_ref,
                            BuiltInExceptionKind::OverflowException,
                            None,
                        );
                    }
                }
                NumericKind::F32 => {
                    let ManagedValue::F32(b) = val else {
                        return Err(ForgeError::runtime(
                            509,
                            format!("Average(float) expected float32 element, found {val}"),
                        ));
                    };
                    let next = f64::from_bits(*sum_f64_bits) + f64::from(f32::from_bits(b));
                    *sum_f64_bits = next.to_bits();
                }
                NumericKind::F64 => {
                    let ManagedValue::F64(b) = val else {
                        return Err(ForgeError::runtime(
                            509,
                            format!("Average(double) expected float64 element, found {val}"),
                        ));
                    };
                    let next = f64::from_bits(*sum_f64_bits) + f64::from_bits(b);
                    *sum_f64_bits = next.to_bits();
                }
                NumericKind::Decimal => {
                    let d = match val {
                        ManagedValue::Null => ForgeDecimal::from_i32(0),
                        ManagedValue::Object(r) => match host.heap().get(r)? {
                            HeapObject::Decimal { lo, mid, hi, flags } => {
                                ForgeDecimal::from_raw(*lo, *mid, *hi, *flags)
                            }
                            other => {
                                return Err(ForgeError::runtime(
                                    509,
                                    format!(
                                        "Average(decimal) expected System.Decimal, found {}",
                                        other.runtime_type_id()
                                    ),
                                ));
                            }
                        },
                        other => {
                            return Err(ForgeError::runtime(
                                509,
                                format!("Average(decimal) expected System.Decimal, found {other}"),
                            ));
                        }
                    };
                    if let Some(next) = sum_decimal.checked_add(d) {
                        *sum_decimal = next;
                    } else {
                        return dispose_and_throw(
                            task,
                            enum_ref,
                            BuiltInExceptionKind::OverflowException,
                            None,
                        );
                    }
                }
            }
        }
        TerminalState::MinMax { is_max, best, .. } => {
            if let Some(cur_best) = *best {
                // Skip null reference values when a non-null best already exists (matching .NET).
                if val != ManagedValue::Null {
                    let ord = compare_managed_values(host.heap(), val, cur_best)?;
                    let replace = if *is_max {
                        ord == Ordering::Greater
                    } else {
                        ord == Ordering::Less
                    };
                    if replace {
                        *best = Some(val);
                    }
                }
            } else if val != ManagedValue::Null {
                *best = Some(val);
            }
        }
        _ => {
            return Err(ForgeError::runtime(
                515,
                "unexpected TerminalState in projected value handler",
            ));
        }
    }
    task.stack.push(LinqCont::TerminalStep { state, enum_ref });
    Ok(StepProgress::Recurse(DriveStart::PullNext(enum_ref)))
}

#[allow(
    clippy::too_many_lines,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation
)]
fn finish_terminal_on_end(
    host: &mut dyn LinqDriverHost,
    task: &mut LinqTask,
    state: TerminalState,
    enum_ref: GcRef,
) -> Result<StepProgress> {
    match state {
        TerminalState::ToList {
            list_type_id,
            elem_kind,
            items,
            ..
        } => {
            let list_ref = host
                .heap_mut()
                .alloc_list(list_type_id, elem_kind, items.len())?;
            let (_, list_vec) = host.heap_mut().list_items_mut(list_ref)?;
            list_vec.extend(items);
            Ok(dispose_and_return(
                task,
                enum_ref,
                Some(Value::ObjectRef(list_ref)),
            ))
        }
        TerminalState::ToArray {
            elem_kind, items, ..
        } => {
            let arr_ref = host
                .heap_mut()
                .alloc_array_with_elements(elem_kind, items)?;
            Ok(dispose_and_return(
                task,
                enum_ref,
                Some(Value::ObjectRef(arr_ref)),
            ))
        }
        TerminalState::ToHashSet {
            set_type_id,
            elem_kind,
            comparer,
            items,
            ..
        } => {
            let mut dedup: Vec<ManagedValue> = Vec::with_capacity(items.len());
            {
                let heap = host.heap();
                let types = host.types();
                for item in items {
                    if !dedup.iter().any(|&existing| {
                        managed_values_equal_with_comparer(heap, types, comparer, existing, item)
                    }) {
                        dedup.push(item);
                    }
                }
            }
            let set_ref = host.heap_mut().alloc_hash_set_with_comparer(
                set_type_id,
                elem_kind,
                dedup.len(),
                comparer,
            )?;
            host.heap_mut().hash_set_items_mut(set_ref)?.1.extend(dedup);
            Ok(dispose_and_return(
                task,
                enum_ref,
                Some(Value::ObjectRef(set_ref)),
            ))
        }
        TerminalState::ToQueue {
            queue_type_id,
            elem_kind,
            items,
            ..
        } => {
            let q_ref = host
                .heap_mut()
                .alloc_queue(queue_type_id, elem_kind, items.len())?;
            host.heap_mut().queue_items_mut(q_ref)?.1.extend(items);
            Ok(dispose_and_return(
                task,
                enum_ref,
                Some(Value::ObjectRef(q_ref)),
            ))
        }
        TerminalState::ToStack {
            stack_type_id,
            elem_kind,
            items,
            ..
        } => {
            let s_ref = host
                .heap_mut()
                .alloc_stack(stack_type_id, elem_kind, items.len())?;
            host.heap_mut().stack_items_mut(s_ref)?.1.extend(items);
            Ok(dispose_and_return(
                task,
                enum_ref,
                Some(Value::ObjectRef(s_ref)),
            ))
        }
        TerminalState::ToConcurrentQueue {
            queue_type_id,
            elem_kind,
            items,
            ..
        } => {
            let q_ref = host.heap_mut().alloc_concurrent_queue(
                queue_type_id,
                elem_kind,
                items.into_iter().collect(),
            )?;
            Ok(dispose_and_return(
                task,
                enum_ref,
                Some(Value::ObjectRef(q_ref)),
            ))
        }
        TerminalState::ToConcurrentBag {
            bag_type_id,
            elem_kind,
            items,
            ..
        } => {
            let b_ref = host
                .heap_mut()
                .alloc_concurrent_bag(bag_type_id, elem_kind, items)?;
            Ok(dispose_and_return(
                task,
                enum_ref,
                Some(Value::ObjectRef(b_ref)),
            ))
        }
        TerminalState::HashSetOp {
            set_ref, op, items, ..
        } => {
            let (heap, types) = host.heap_mut_and_types();
            let res = apply_hash_set_bulk_op(heap, types, set_ref, op, &items)?;
            let ret = res.map(|b| Value::I32(i32::from(b)));
            Ok(dispose_and_return(task, enum_ref, ret))
        }
        TerminalState::ToSortedSet {
            set_type_id,
            elem_kind,
            comparer,
            items,
            ..
        } => {
            let set_ref = host
                .heap_mut()
                .alloc_sorted_set(set_type_id, elem_kind, comparer)?;
            populate_sorted_set_builtin(host.heap_mut(), set_ref, &items)?;
            Ok(dispose_and_return(
                task,
                enum_ref,
                Some(Value::ObjectRef(set_ref)),
            ))
        }
        TerminalState::SortedSetOp {
            set_ref, op, items, ..
        } => {
            let res = apply_sorted_set_bulk_op(host.heap_mut(), set_ref, op, &items)?;
            let ret = res.map(|b| Value::I32(i32::from(b)));
            Ok(dispose_and_return(task, enum_ref, ret))
        }
        TerminalState::ToLinkedList {
            list_type_id,
            node_type_id,
            elem_kind,
            items,
            ..
        } => {
            let list_ref =
                host.heap_mut()
                    .alloc_linked_list(list_type_id, node_type_id, elem_kind)?;
            for item in items {
                let _ = linked_list_append_value(host.heap_mut(), list_ref, item)?;
            }
            Ok(dispose_and_return(
                task,
                enum_ref,
                Some(Value::ObjectRef(list_ref)),
            ))
        }
        TerminalState::StringJoin {
            separator,
            elem_type,
            items,
        } => {
            let mut joined = String::new();
            for (idx, item) in items.into_iter().enumerate() {
                if idx > 0 {
                    joined.push_str(&separator);
                }
                let text = host.format_managed_value(item, &elem_type)?;
                joined.push_str(&text);
            }
            let str_ref = host.heap_mut().alloc_string(joined)?;
            Ok(dispose_and_return(
                task,
                enum_ref,
                Some(Value::ObjectRef(str_ref)),
            ))
        }
        TerminalState::FileWriteLines {
            path,
            append,
            items,
        } => {
            let mut lines = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    ManagedValue::Null => lines.push(String::new()),
                    ManagedValue::Object(sr) => {
                        lines.push(host.heap().get_string(sr)?.to_owned());
                    }
                    other => {
                        return Err(ForgeError::runtime(
                            509,
                            format!("File.*AllLines expected string elements, found {other}"),
                        ));
                    }
                }
            }
            match write_lines_to_path(&path, &lines, append) {
                CoreLibOutcome::Thrown { kind, message } => {
                    dispose_and_throw(task, enum_ref, kind, message)
                }
                _ => Ok(dispose_and_return(task, enum_ref, None)),
            }
        }
        TerminalState::ToDictionary {
            dict_type_id,
            comparer,
            entries,
            ..
        } => {
            let dict_ref = host.heap_mut().alloc_dictionary_with_comparer(
                dict_type_id,
                entries.len(),
                comparer,
            )?;
            host.heap_mut()
                .dictionary_entries_mut(dict_ref)?
                .extend(entries);
            Ok(dispose_and_return(
                task,
                enum_ref,
                Some(Value::ObjectRef(dict_ref)),
            ))
        }
        TerminalState::ToImmutableArray {
            imm_array_type_id,
            elem_kind,
            items,
            ..
        } => {
            let arr_ref = host
                .heap_mut()
                .alloc_array_with_elements(elem_kind, items)?;
            let imm_ref = host.heap_mut().alloc_immutable_array(
                imm_array_type_id,
                elem_kind,
                Some(arr_ref),
            )?;
            Ok(dispose_and_return(
                task,
                enum_ref,
                Some(Value::ObjectRef(imm_ref)),
            ))
        }
        TerminalState::ToImmutableList {
            imm_list_type_id,
            elem_kind,
            items,
            ..
        } => {
            let imm_ref =
                host.heap_mut()
                    .alloc_immutable_list(imm_list_type_id, elem_kind, items)?;
            Ok(dispose_and_return(
                task,
                enum_ref,
                Some(Value::ObjectRef(imm_ref)),
            ))
        }
        TerminalState::ToOrderedDictionary {
            dict_type_id,
            comparer,
            entries,
            ..
        } => {
            let dict_ref =
                host.heap_mut()
                    .alloc_ordered_dictionary(dict_type_id, entries.len(), comparer)?;
            let (heap, types) = host.heap_mut_and_types();
            if let Some((ex_kind, ex_msg)) =
                populate_ordered_dictionary(heap, types, dict_ref, &entries)?
            {
                return dispose_and_throw(task, enum_ref, ex_kind, Some(String::from(ex_msg)));
            }
            Ok(dispose_and_return(
                task,
                enum_ref,
                Some(Value::ObjectRef(dict_ref)),
            ))
        }
        TerminalState::ToFrozenDictionary {
            dict_type_id,
            comparer,
            entries,
            ..
        } => {
            let dict_ref =
                host.heap_mut()
                    .alloc_frozen_dictionary(dict_type_id, comparer, entries)?;
            Ok(dispose_and_return(
                task,
                enum_ref,
                Some(Value::ObjectRef(dict_ref)),
            ))
        }
        TerminalState::ToFrozenSet {
            set_type_id,
            elem_kind,
            comparer,
            items,
            ..
        } => {
            let mut dedup: Vec<ManagedValue> = Vec::with_capacity(items.len());
            {
                let heap = host.heap();
                let types = host.types();
                for item in items {
                    if !dedup.iter().any(|&existing| {
                        managed_values_equal_with_comparer(heap, types, comparer, existing, item)
                    }) {
                        dedup.push(item);
                    }
                }
            }
            let set_ref =
                host.heap_mut()
                    .alloc_frozen_set(set_type_id, elem_kind, comparer, dedup)?;
            Ok(dispose_and_return(
                task,
                enum_ref,
                Some(Value::ObjectRef(set_ref)),
            ))
        }
        TerminalState::FrozenSetOp {
            set_ref, op, items, ..
        } => {
            let res = apply_frozen_set_bulk_op(host.heap(), host.types(), set_ref, op, &items)?;
            Ok(dispose_and_return(
                task,
                enum_ref,
                Some(Value::I32(i32::from(res))),
            ))
        }
        TerminalState::MinMaxBy {
            is_value_type,
            best_item,
            ..
        } => {
            if let Some(mv) = best_item {
                Ok(dispose_and_return(
                    task,
                    enum_ref,
                    Some(Value::from_managed(mv)),
                ))
            } else if is_value_type {
                dispose_and_throw(
                    task,
                    enum_ref,
                    BuiltInExceptionKind::InvalidOperationException,
                    Some(String::from("Sequence contains no elements.")),
                )
            } else {
                Ok(dispose_and_return(task, enum_ref, Some(Value::Null)))
            }
        }
        TerminalState::ToImmutableDictionary {
            imm_dict_type_id,
            comparer,
            entries,
            ..
        } => {
            let imm_ref =
                host.heap_mut()
                    .alloc_immutable_dictionary(imm_dict_type_id, comparer, entries)?;
            Ok(dispose_and_return(
                task,
                enum_ref,
                Some(Value::ObjectRef(imm_ref)),
            ))
        }
        TerminalState::ImmutableBuilderAddRange {
            builder_ref, items, ..
        } => {
            match host.heap_mut().get_mut(builder_ref)? {
                HeapObject::ImmutableArrayBuilder {
                    items: dst,
                    capacity,
                    ..
                } => {
                    dst.extend(items);
                    if dst.len() > *capacity {
                        *capacity = dst.len().next_power_of_two().max(8);
                    }
                }
                HeapObject::ImmutableListBuilder { items: dst, .. } => {
                    dst.extend(items);
                }
                _ => {
                    return Err(ForgeError::runtime(
                        506,
                        "expected ImmutableArrayBuilder or ImmutableListBuilder in AddRange",
                    ));
                }
            }
            Ok(dispose_and_return(task, enum_ref, None))
        }
        TerminalState::First {
            require_match,
            default_val,
            predicate,
        } => {
            if require_match {
                let msg = if predicate.is_some() {
                    "Sequence contains no matching element."
                } else {
                    "Sequence contains no elements."
                };
                dispose_and_throw(
                    task,
                    enum_ref,
                    BuiltInExceptionKind::InvalidOperationException,
                    Some(String::from(msg)),
                )
            } else {
                Ok(dispose_and_return(task, enum_ref, Some(default_val)))
            }
        }
        TerminalState::Last {
            require_match,
            default_val,
            predicate,
            found,
        }
        | TerminalState::Single {
            require_match,
            default_val,
            predicate,
            found,
        } => {
            if let Some(mv) = found {
                Ok(dispose_and_return(
                    task,
                    enum_ref,
                    Some(Value::from_managed(mv)),
                ))
            } else if require_match {
                let msg = if predicate.is_some() {
                    "Sequence contains no matching element."
                } else {
                    "Sequence contains no elements."
                };
                dispose_and_throw(
                    task,
                    enum_ref,
                    BuiltInExceptionKind::InvalidOperationException,
                    Some(String::from(msg)),
                )
            } else {
                Ok(dispose_and_return(task, enum_ref, Some(default_val)))
            }
        }
        TerminalState::ElementAt {
            require_match,
            default_val,
            ..
        } => {
            if require_match {
                dispose_and_throw(
                    task,
                    enum_ref,
                    BuiltInExceptionKind::ArgumentOutOfRangeException,
                    None,
                )
            } else {
                Ok(dispose_and_return(task, enum_ref, Some(default_val)))
            }
        }
        TerminalState::Any { .. } | TerminalState::Contains { .. } => {
            Ok(dispose_and_return(task, enum_ref, Some(Value::I32(0))))
        }
        TerminalState::All { .. } => Ok(dispose_and_return(task, enum_ref, Some(Value::I32(1)))),
        TerminalState::Count { is_long, count, .. } => {
            if is_long {
                Ok(dispose_and_return(task, enum_ref, Some(Value::I64(count))))
            } else if let Ok(c32) = i32::try_from(count) {
                Ok(dispose_and_return(task, enum_ref, Some(Value::I32(c32))))
            } else {
                dispose_and_throw(
                    task,
                    enum_ref,
                    BuiltInExceptionKind::OverflowException,
                    None,
                )
            }
        }
        TerminalState::Sum {
            kind,
            acc_i32,
            acc_i64,
            acc_f64_bits,
            acc_decimal,
            ..
        } => {
            let val = match kind {
                NumericKind::I32 => Value::I32(acc_i32),
                NumericKind::I64 => Value::I64(acc_i64),
                NumericKind::F32 => Value::from_f32(f64::from_bits(acc_f64_bits) as f32),
                NumericKind::F64 => Value::F64(acc_f64_bits),
                NumericKind::Decimal => {
                    let (lo, mid, hi, flags) = acc_decimal.to_raw();
                    let dec_ref = host.heap_mut().alloc_decimal(lo, mid, hi, flags)?;
                    Value::ObjectRef(dec_ref)
                }
            };
            Ok(dispose_and_return(task, enum_ref, Some(val)))
        }
        TerminalState::Average {
            kind,
            sum_i64,
            sum_f64_bits,
            sum_decimal,
            count,
            ..
        } => {
            if count == 0 {
                return dispose_and_throw(
                    task,
                    enum_ref,
                    BuiltInExceptionKind::InvalidOperationException,
                    Some(String::from("Sequence contains no elements.")),
                );
            }
            let val = match kind {
                NumericKind::I32 | NumericKind::I64 => {
                    Value::from_f64((sum_i64 as f64) / (count as f64))
                }
                NumericKind::F32 => {
                    Value::from_f32((f64::from_bits(sum_f64_bits) / (count as f64)) as f32)
                }
                NumericKind::F64 => Value::from_f64(f64::from_bits(sum_f64_bits) / (count as f64)),
                NumericKind::Decimal => {
                    match sum_decimal.checked_div(ForgeDecimal::from_i64(count)) {
                        Ok(avg) => {
                            let (lo, mid, hi, flags) = avg.to_raw();
                            let dec_ref = host.heap_mut().alloc_decimal(lo, mid, hi, flags)?;
                            Value::ObjectRef(dec_ref)
                        }
                        Err(kind) => return dispose_and_throw(task, enum_ref, kind, None),
                    }
                }
            };
            Ok(dispose_and_return(task, enum_ref, Some(val)))
        }
        TerminalState::MinMax {
            is_value_type,
            best,
            ..
        } => {
            if let Some(mv) = best {
                Ok(dispose_and_return(
                    task,
                    enum_ref,
                    Some(Value::from_managed(mv)),
                ))
            } else if is_value_type {
                dispose_and_throw(
                    task,
                    enum_ref,
                    BuiltInExceptionKind::InvalidOperationException,
                    Some(String::from("Sequence contains no elements.")),
                )
            } else {
                Ok(dispose_and_return(task, enum_ref, Some(Value::Null)))
            }
        }
        TerminalState::Aggregate {
            result_selector,
            acc,
            ..
        } => {
            let Some(final_acc) = acc else {
                return dispose_and_throw(
                    task,
                    enum_ref,
                    BuiltInExceptionKind::InvalidOperationException,
                    Some(String::from("Sequence contains no elements.")),
                );
            };
            if let Some(rs) = result_selector {
                task.stack
                    .push(LinqCont::AggregateAfterDisposeInvokeResult {
                        result_selector: rs,
                        acc: final_acc,
                    });
                Ok(StepProgress::Recurse(DriveStart::Dispose(enum_ref)))
            } else {
                Ok(dispose_and_return(
                    task,
                    enum_ref,
                    Some(Value::from_managed(final_acc)),
                ))
            }
        }
    }
}
