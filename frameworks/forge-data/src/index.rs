//! Pure-safe B-Tree secondary index data structures and ordered SQL key
//! representation for [`crate::EmbeddedDatabase`].
//!
//! Each [`SecondaryIndex`] maintains a sorted [`BTreeMap`] mapping composite
//! [`IndexKey`] tuples (backed by total-ordered [`OrderedSqlValue`] elements)
//! to the set of matching internal row identifiers (`row_id`).
//!
//! - Total deterministic ordering across all [`ParamValue`] variants:
//!   `Null < Bool < I64 < F64 (via f64::total_cmp) < Text < Bytes`.
//! - `UNIQUE` secondary indexes strictly reject duplicate non-`NULL` key tuples
//!   while treating tuples containing any `NULL` column as distinct per SQL
//!   `NULLS DISTINCT` semantics.
//! - Supports `O(log N + M)` single-column and composite prefix equality seeks
//!   (`=`, `IN (...)`) and ordered range scans (`<`, `<=`, `>`, `>=`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::ddl::{ColumnType as DdlColumnType, CreateIndexBuilder, IntoIdentifier};
use crate::embedded::StoredRow;
use crate::identifier::Identifier;
use crate::query::ParamValue;
use crate::store::Row;
use crate::wal::{BinaryDecoder, BinaryEncoder};
use crate::{ERR_DATA_INVALID_DDL, ERR_DATA_SCHEMA_VIOLATION, ERR_DATA_WAL_CORRUPTION};

/// Validated executable secondary index specification for
/// [`crate::EmbeddedDatabase::create_index`].
///
/// Can be built directly with [`CreateIndexSpec::new`] or bridged from a
/// [`CreateIndexBuilder`] via [`CreateIndexSpec::from_builder`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateIndexSpec {
    /// Validated unique index name.
    pub name: Identifier,
    /// Target table identifier.
    pub table: Identifier,
    /// Ordered indexed column identifiers (single-column or composite).
    pub columns: Vec<Identifier>,
    /// Whether this index enforces uniqueness over non-`NULL` key tuples.
    pub unique: bool,
    /// When `true`, creating an already-existing index with this name is a no-op.
    pub if_not_exists: bool,
}

impl CreateIndexSpec {
    /// Constructs a validated [`CreateIndexSpec`] for `name` on `table (columns...)`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ERR_DATA_INVALID_IDENTIFIER`] if any identifier is invalid,
    /// or [`ERR_DATA_INVALID_DDL`] if `columns` is empty or contains duplicates.
    pub fn new<I: IntoIdentifier>(
        name: impl IntoIdentifier,
        table: impl IntoIdentifier,
        columns: impl IntoIterator<Item = I>,
    ) -> Result<Self> {
        let name = name.into_identifier()?;
        let table = table.into_identifier()?;
        let cols: Vec<Identifier> = columns
            .into_iter()
            .map(IntoIdentifier::into_identifier)
            .collect::<Result<_>>()?;
        let spec = Self {
            name,
            table,
            columns: cols,
            unique: false,
            if_not_exists: false,
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Converts a validated [`CreateIndexBuilder`] into a [`CreateIndexSpec`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_DDL`] if builder validation fails.
    pub fn from_builder(builder: &CreateIndexBuilder) -> Result<Self> {
        let _ = builder.build()?;
        let spec = Self {
            name: builder.index_name().clone(),
            table: builder.table().clone(),
            columns: builder.column_list().to_vec(),
            unique: builder.is_unique(),
            if_not_exists: builder.is_if_not_exists(),
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Marks this index as `UNIQUE`.
    #[must_use]
    pub const fn unique(mut self) -> Self {
        self.unique = true;
        self
    }

    /// Explicitly configures whether this index is `UNIQUE`.
    #[must_use]
    pub const fn with_unique(mut self, unique: bool) -> Self {
        self.unique = unique;
        self
    }

    /// Enables `IF NOT EXISTS` index creation semantics.
    #[must_use]
    pub const fn if_not_exists(mut self) -> Self {
        self.if_not_exists = true;
        self
    }

    /// Explicitly configures `IF NOT EXISTS` index creation semantics.
    #[must_use]
    pub const fn with_if_not_exists(mut self, enabled: bool) -> Self {
        self.if_not_exists = enabled;
        self
    }

    /// Validates that at least one column is specified and no column is duplicated.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_DDL`] if validation fails.
    pub fn validate(&self) -> Result<()> {
        if self.columns.is_empty() {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_DDL,
                format!("index '{}' must specify at least one column", self.name),
            )
            .with_context(self.name.as_str()));
        }
        let mut seen = BTreeSet::new();
        for col in &self.columns {
            if !seen.insert(col.as_str().to_ascii_lowercase()) {
                return Err(ForgeError::new(
                    ERR_DATA_INVALID_DDL,
                    format!("duplicate column '{col}' in index '{}'", self.name),
                )
                .with_context(col.as_str()));
            }
        }
        Ok(())
    }

    pub(crate) fn encode(&self, enc: &mut BinaryEncoder) -> Result<()> {
        enc.write_identifier(&self.name)?;
        enc.write_identifier(&self.table)?;
        enc.write_bool(self.unique);
        enc.write_bool(self.if_not_exists);
        let col_len = u32::try_from(self.columns.len()).map_err(|_| {
            ForgeError::new(ERR_DATA_WAL_CORRUPTION, "index column count exceeds u32")
        })?;
        enc.write_u32(col_len);
        for col in &self.columns {
            enc.write_identifier(col)?;
        }
        Ok(())
    }

    pub(crate) fn decode(dec: &mut BinaryDecoder<'_>) -> Result<Self> {
        let name = dec.read_identifier()?;
        let table = dec.read_identifier()?;
        let unique = dec.read_bool()?;
        let if_not_exists = dec.read_bool()?;
        let col_count = usize::try_from(dec.read_u32()?).map_err(|_| {
            ForgeError::new(ERR_DATA_WAL_CORRUPTION, "index column count exceeds usize")
        })?;
        let mut columns = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            columns.push(dec.read_identifier()?);
        }
        let spec = Self {
            name,
            table,
            columns,
            unique,
            if_not_exists,
        };
        spec.validate().map_err(|err| {
            ForgeError::new(
                ERR_DATA_WAL_CORRUPTION,
                "invalid CreateIndexSpec in WAL/snapshot",
            )
            .with_source(err)
        })?;
        Ok(spec)
    }
}

impl TryFrom<&CreateIndexBuilder> for CreateIndexSpec {
    type Error = ForgeError;

    fn try_from(builder: &CreateIndexBuilder) -> Result<Self> {
        Self::from_builder(builder)
    }
}

/// Deterministic, strictly total-ordered wrapper around [`ParamValue`] for
/// `BTreeMap` index keys.
///
/// Variant precedence is `Null < Bool < I64 < F64 < Text < Bytes`, with `F64`
/// ordered via [`f64::total_cmp`] to guarantee reflexivity, antisymmetry, and
/// transitivity across `NaN`, `-0.0`, `+0.0`, and infinities.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrderedSqlValue(ParamValue);

impl OrderedSqlValue {
    /// Wraps a [`ParamValue`] for deterministic B-Tree ordering.
    pub const fn new(value: ParamValue) -> Self {
        Self(value)
    }

    /// Borrows the underlying [`ParamValue`].
    pub const fn as_value(&self) -> &ParamValue {
        &self.0
    }

    /// Consumes the wrapper and returns the inner [`ParamValue`].
    pub fn into_value(self) -> ParamValue {
        self.0
    }

    /// Returns `true` if the wrapped value is [`ParamValue::Null`].
    pub const fn is_null(&self) -> bool {
        matches!(self.0, ParamValue::Null)
    }

    const fn variant_rank(&self) -> u8 {
        match self.0 {
            ParamValue::Null => 0,
            ParamValue::Bool(_) => 1,
            ParamValue::I64(_) => 2,
            ParamValue::F64(_) => 3,
            ParamValue::Text(_) => 4,
            ParamValue::Bytes(_) => 5,
        }
    }
}

impl From<ParamValue> for OrderedSqlValue {
    fn from(value: ParamValue) -> Self {
        Self(value)
    }
}

impl PartialEq for OrderedSqlValue {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for OrderedSqlValue {}

impl PartialOrd for OrderedSqlValue {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for OrderedSqlValue {
    fn cmp(&self, other: &Self) -> Ordering {
        let rank_ord = self.variant_rank().cmp(&other.variant_rank());
        if rank_ord != Ordering::Equal {
            return rank_ord;
        }
        match (&self.0, &other.0) {
            (ParamValue::Bool(a), ParamValue::Bool(b)) => a.cmp(b),
            (ParamValue::I64(a), ParamValue::I64(b)) => a.cmp(b),
            (ParamValue::F64(a), ParamValue::F64(b)) => a.total_cmp(b),
            (ParamValue::Text(a), ParamValue::Text(b)) => a.cmp(b),
            (ParamValue::Bytes(a), ParamValue::Bytes(b)) => a.cmp(b),
            _ => Ordering::Equal,
        }
    }
}

/// Ordered composite key tuple extracted from a row for a secondary index.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IndexKey {
    values: Vec<OrderedSqlValue>,
}

impl IndexKey {
    /// Constructs an [`IndexKey`] from ordered column values.
    pub const fn new(values: Vec<OrderedSqlValue>) -> Self {
        Self { values }
    }

    /// Extracts an [`IndexKey`] from `row` according to the ordered `columns`.
    pub fn from_row(row: &Row, columns: &[Identifier]) -> Self {
        let values = columns
            .iter()
            .map(|col| OrderedSqlValue::new(row.get(col).cloned().unwrap_or(ParamValue::Null)))
            .collect();
        Self { values }
    }

    /// Returns the ordered key column values.
    pub fn values(&self) -> &[OrderedSqlValue] {
        &self.values
    }

    /// Returns `true` if any column in this key tuple is `NULL`.
    pub fn has_null(&self) -> bool {
        self.values.iter().any(OrderedSqlValue::is_null)
    }
}

/// Internal B-Tree key supporting exact tuple lookup as well as O(log N)
/// prefix-upper sentinels for composite index range queries.
///
/// For any prefix `P` and suffix `S`:
/// `(P, false) < (P ++ S, false) < (P ++ S, true) < (P, true)`.
#[derive(Debug, Clone)]
struct BTreeKey {
    values: Vec<OrderedSqlValue>,
    is_upper_sentinel: bool,
}

impl BTreeKey {
    fn exact(key: IndexKey) -> Self {
        Self {
            values: key.values,
            is_upper_sentinel: false,
        }
    }

    const fn prefix_low(values: Vec<OrderedSqlValue>) -> Self {
        Self {
            values,
            is_upper_sentinel: false,
        }
    }

    const fn prefix_high(values: Vec<OrderedSqlValue>) -> Self {
        Self {
            values,
            is_upper_sentinel: true,
        }
    }
}

impl PartialEq for BTreeKey {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for BTreeKey {}

impl PartialOrd for BTreeKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BTreeKey {
    fn cmp(&self, other: &Self) -> Ordering {
        let common = self.values.len().min(other.values.len());
        for idx in 0..common {
            let ord = self.values[idx].cmp(&other.values[idx]);
            if ord != Ordering::Equal {
                return ord;
            }
        }
        match self.values.len().cmp(&other.values.len()) {
            Ordering::Equal => self.is_upper_sentinel.cmp(&other.is_upper_sentinel),
            Ordering::Less => {
                if self.is_upper_sentinel {
                    Ordering::Greater
                } else {
                    Ordering::Less
                }
            }
            Ordering::Greater => {
                if other.is_upper_sentinel {
                    Ordering::Less
                } else {
                    Ordering::Greater
                }
            }
        }
    }
}

/// Range bounds on a single indexed column for [`SecondaryIndex::range_scan`].
#[derive(Debug, Clone, Default)]
pub(crate) struct ValueRangeBound {
    pub(crate) lower: Option<(ParamValue, bool)>,
    pub(crate) upper: Option<(ParamValue, bool)>,
}

/// Pure-safe `BTreeMap`-backed secondary index mapping ordered key tuples to
/// matching internal row identifiers (`row_id`).
#[derive(Debug, Clone)]
pub(crate) struct SecondaryIndex {
    spec: CreateIndexSpec,
    tree: BTreeMap<BTreeKey, BTreeSet<u64>>,
}

impl SecondaryIndex {
    pub(crate) const fn new(spec: CreateIndexSpec) -> Self {
        Self {
            spec,
            tree: BTreeMap::new(),
        }
    }

    pub(crate) const fn spec(&self) -> &CreateIndexSpec {
        &self.spec
    }

    #[cfg(test)]
    pub(crate) fn entry_count(&self) -> usize {
        self.tree.values().map(BTreeSet::len).sum()
    }

    /// Verifies that inserting or updating `row` does not violate this index's
    /// `UNIQUE` constraint. Tuples containing any `NULL` column are always
    /// allowed per SQL `NULLS DISTINCT` semantics.
    pub(crate) fn check_unique(&self, row: &Row, exclude_row_id: Option<u64>) -> Result<()> {
        if !self.spec.unique {
            return Ok(());
        }
        let key = IndexKey::from_row(row, &self.spec.columns);
        if key.has_null() {
            return Ok(());
        }
        let lookup = BTreeKey::exact(key);
        if let Some(existing_ids) = self.tree.get(&lookup) {
            let has_conflict = existing_ids
                .iter()
                .any(|&existing_id| Some(existing_id) != exclude_row_id);
            if has_conflict {
                return Err(ForgeError::new(
                    ERR_DATA_SCHEMA_VIOLATION,
                    format!(
                        "UNIQUE index '{}' on table '{}' violated",
                        self.spec.name, self.spec.table
                    ),
                )
                .with_context(self.spec.name.as_str()));
            }
        }
        Ok(())
    }

    /// Inserts `(row_id, row)` into this index after validating uniqueness.
    pub(crate) fn insert_row(&mut self, row_id: u64, row: &Row) -> Result<()> {
        self.check_unique(row, Some(row_id))?;
        let key = BTreeKey::exact(IndexKey::from_row(row, &self.spec.columns));
        self.tree.entry(key).or_default().insert(row_id);
        Ok(())
    }

    /// Removes `row_id`'s entry corresponding to `old_row`, pruning empty buckets.
    pub(crate) fn remove_row(&mut self, row_id: u64, old_row: &Row) {
        let old_key = BTreeKey::exact(IndexKey::from_row(old_row, &self.spec.columns));
        let should_prune = if let Some(bucket) = self.tree.get_mut(&old_key) {
            bucket.remove(&row_id);
            bucket.is_empty()
        } else {
            false
        };
        if should_prune {
            self.tree.remove(&old_key);
        }
    }

    /// Updates `row_id` from `old_row` to `new_row`, validating uniqueness first.
    pub(crate) fn update_row(&mut self, row_id: u64, old_row: &Row, new_row: &Row) -> Result<()> {
        let old_key = IndexKey::from_row(old_row, &self.spec.columns);
        let new_key = IndexKey::from_row(new_row, &self.spec.columns);
        if old_key == new_key {
            return Ok(());
        }
        self.check_unique(new_row, Some(row_id))?;
        self.remove_row(row_id, old_row);
        self.tree
            .entry(BTreeKey::exact(new_key))
            .or_default()
            .insert(row_id);
        Ok(())
    }

    /// Rebuilds the entire B-Tree from `rows`, enforcing `UNIQUE` if configured.
    pub(crate) fn rebuild(&mut self, rows: &[StoredRow]) -> Result<()> {
        self.tree.clear();
        for stored in rows {
            self.insert_row(stored.row_id, &stored.row)?;
        }
        Ok(())
    }

    /// Looks up all matching `row_id`s (sorted ascending) for an equality prefix
    /// over the leading columns of this index.
    pub(crate) fn seek_prefix(
        &self,
        prefix: &[ParamValue],
        col_types: &[DdlColumnType],
    ) -> BTreeSet<u64> {
        let mut results = BTreeSet::new();
        let Some(variants) = expand_prefix_variants(prefix, col_types) else {
            return results;
        };
        for prefix_vals in variants {
            let low = Bound::Included(BTreeKey::prefix_low(prefix_vals.clone()));
            let high = Bound::Included(BTreeKey::prefix_high(prefix_vals));
            self.collect_range(&low, &high, &mut results);
        }
        results
    }

    /// Looks up all matching `row_id`s for a prefix combined with an `IN (...)`
    /// set on the next indexed column.
    pub(crate) fn seek_in(
        &self,
        prefix: &[ParamValue],
        in_values: &[ParamValue],
        col_types: &[DdlColumnType],
    ) -> BTreeSet<u64> {
        let mut results = BTreeSet::new();
        let mut combined = Vec::with_capacity(prefix.len() + 1);
        for val in in_values {
            if matches!(val, ParamValue::Null) {
                continue;
            }
            combined.clear();
            combined.extend_from_slice(prefix);
            combined.push(val.clone());
            results.extend(self.seek_prefix(&combined, col_types));
        }
        results
    }

    /// Performs an ordered range scan over column `prefix.len()` with optional
    /// equality `prefix` on leading columns `0..prefix.len()`.
    pub(crate) fn range_scan(
        &self,
        prefix: &[ParamValue],
        bound: &ValueRangeBound,
        col_types: &[DdlColumnType],
    ) -> BTreeSet<u64> {
        let mut results = BTreeSet::new();
        let Some(prefix_variants) = expand_prefix_variants(prefix, col_types) else {
            return results;
        };
        let Some(&col_type) = col_types.get(prefix.len()) else {
            return results;
        };

        let sub_ranges = compute_typed_sub_ranges(bound, col_type);
        if sub_ranges.is_empty() {
            return results;
        }

        for p_vals in &prefix_variants {
            for (lo, hi) in &sub_ranges {
                let start = match lo {
                    Bound::Included(v) => {
                        let mut k = p_vals.clone();
                        k.push(v.clone());
                        Bound::Included(BTreeKey::prefix_low(k))
                    }
                    Bound::Excluded(v) => {
                        let mut k = p_vals.clone();
                        k.push(v.clone());
                        Bound::Excluded(BTreeKey::prefix_high(k))
                    }
                    Bound::Unbounded => Bound::Included(BTreeKey::prefix_low(p_vals.clone())),
                };
                let end = match hi {
                    Bound::Included(v) => {
                        let mut k = p_vals.clone();
                        k.push(v.clone());
                        Bound::Included(BTreeKey::prefix_high(k))
                    }
                    Bound::Excluded(v) => {
                        let mut k = p_vals.clone();
                        k.push(v.clone());
                        Bound::Excluded(BTreeKey::prefix_low(k))
                    }
                    Bound::Unbounded => Bound::Included(BTreeKey::prefix_high(p_vals.clone())),
                };
                self.collect_range(&start, &end, &mut results);
            }
        }
        results
    }

    fn collect_range(
        &self,
        start: &Bound<BTreeKey>,
        end: &Bound<BTreeKey>,
        out: &mut BTreeSet<u64>,
    ) {
        if !is_valid_btree_range(start, end) {
            return;
        }
        for (_, row_ids) in self.tree.range((start.clone(), end.clone())) {
            out.extend(row_ids.iter().copied());
        }
    }
}

fn is_valid_btree_range(start: &Bound<BTreeKey>, end: &Bound<BTreeKey>) -> bool {
    match (start, end) {
        (Bound::Included(s), Bound::Included(e)) => s <= e,
        (Bound::Included(s) | Bound::Excluded(s), Bound::Excluded(e))
        | (Bound::Excluded(s), Bound::Included(e)) => s < e,
        _ => true,
    }
}

/// Expands a prefix of `ParamValue`s into exact `OrderedSqlValue` probe keys
/// taking SQL numeric equality and signed zero (`-0.0 == +0.0`) into account.
/// Returns `None` if any element can never match in SQL (`Null` or `NaN`).
fn expand_prefix_variants(
    prefix: &[ParamValue],
    col_types: &[DdlColumnType],
) -> Option<Vec<Vec<OrderedSqlValue>>> {
    let mut acc: Vec<Vec<OrderedSqlValue>> = vec![Vec::with_capacity(prefix.len())];
    for (idx, val) in prefix.iter().enumerate() {
        let col_type = col_types.get(idx).copied().unwrap_or(DdlColumnType::Text);
        let candidates = exact_probe_candidates(val, col_type);
        if candidates.is_empty() {
            return None;
        }
        let mut next = Vec::with_capacity(acc.len() * candidates.len());
        for existing in &acc {
            for cand in &candidates {
                let mut extended = existing.clone();
                extended.push(cand.clone());
                next.push(extended);
            }
        }
        acc = next;
    }
    Some(acc)
}

fn exact_probe_candidates(val: &ParamValue, col_type: DdlColumnType) -> Vec<OrderedSqlValue> {
    match val {
        ParamValue::Null => Vec::new(),
        ParamValue::Bool(_) | ParamValue::Text(_) | ParamValue::Bytes(_) => {
            vec![OrderedSqlValue::new(val.clone())]
        }
        ParamValue::I64(i) => {
            let mut out = Vec::new();
            if can_store_i64(col_type) {
                out.push(OrderedSqlValue::new(ParamValue::I64(*i)));
            }
            if can_store_f64(col_type) {
                if *i == 0 {
                    out.push(OrderedSqlValue::new(ParamValue::F64(-0.0)));
                    out.push(OrderedSqlValue::new(ParamValue::F64(0.0)));
                } else {
                    let f = i64_to_f64_lossy(*i);
                    // Only exact integer-representable f64 values can equal `i`.
                    if f.is_finite() && f64_equals_i64(f, *i) {
                        out.push(OrderedSqlValue::new(ParamValue::F64(f)));
                    }
                }
            }
            out
        }
        ParamValue::F64(f) => {
            if f.is_nan() {
                return Vec::new();
            }
            let mut out = Vec::new();
            if can_store_i64(col_type)
                && let Some(exact_i) = f64_to_exact_i64(*f)
            {
                out.push(OrderedSqlValue::new(ParamValue::I64(exact_i)));
            }
            if can_store_f64(col_type) {
                if *f == 0.0 {
                    out.push(OrderedSqlValue::new(ParamValue::F64(-0.0)));
                    out.push(OrderedSqlValue::new(ParamValue::F64(0.0)));
                } else {
                    out.push(OrderedSqlValue::new(ParamValue::F64(*f)));
                }
            }
            out
        }
    }
}

const fn can_store_i64(col_type: DdlColumnType) -> bool {
    matches!(
        col_type,
        DdlColumnType::Integer
            | DdlColumnType::BigInt
            | DdlColumnType::Decimal { .. }
            | DdlColumnType::TimestampUtc
    )
}

const fn can_store_f64(col_type: DdlColumnType) -> bool {
    matches!(
        col_type,
        DdlColumnType::Double | DdlColumnType::Decimal { .. }
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoundFamily {
    Bool,
    Numeric,
    Text,
    Bytes,
}

const fn param_family(val: &ParamValue) -> Option<BoundFamily> {
    match val {
        ParamValue::Null => None,
        ParamValue::Bool(_) => Some(BoundFamily::Bool),
        ParamValue::I64(_) | ParamValue::F64(_) => Some(BoundFamily::Numeric),
        ParamValue::Text(_) => Some(BoundFamily::Text),
        ParamValue::Bytes(_) => Some(BoundFamily::Bytes),
    }
}

/// Computes non-overlapping, type-confined `(lower, upper)` `OrderedSqlValue`
/// bounds for a single column range scan. Returns an empty `Vec` if the range
/// is provably empty (e.g. contains `Null`, `NaN`, or incompatible types).
fn compute_typed_sub_ranges(
    bound: &ValueRangeBound,
    col_type: DdlColumnType,
) -> Vec<(Bound<OrderedSqlValue>, Bound<OrderedSqlValue>)> {
    let lower_family = match &bound.lower {
        Some((v, _)) => match param_family(v) {
            Some(f) => Some(f),
            None => return Vec::new(),
        },
        None => None,
    };
    let upper_family = match &bound.upper {
        Some((v, _)) => match param_family(v) {
            Some(f) => Some(f),
            None => return Vec::new(),
        },
        None => None,
    };

    let family = match (lower_family, upper_family) {
        (Some(lf), Some(uf)) if lf == uf => lf,
        (Some(lf), None) => lf,
        (None, Some(uf)) => uf,
        _ => return Vec::new(),
    };

    if matches!(bound.lower, Some((ParamValue::F64(f), _)) if f.is_nan())
        || matches!(bound.upper, Some((ParamValue::F64(f), _)) if f.is_nan())
    {
        return Vec::new();
    }

    match family {
        BoundFamily::Bool => {
            let lo = match &bound.lower {
                Some((v, true)) => Bound::Included(OrderedSqlValue::new(v.clone())),
                Some((v, false)) => Bound::Excluded(OrderedSqlValue::new(v.clone())),
                None => Bound::Included(OrderedSqlValue::new(ParamValue::Bool(false))),
            };
            let hi = match &bound.upper {
                Some((v, true)) => Bound::Included(OrderedSqlValue::new(v.clone())),
                Some((v, false)) => Bound::Excluded(OrderedSqlValue::new(v.clone())),
                None => Bound::Included(OrderedSqlValue::new(ParamValue::Bool(true))),
            };
            vec![(lo, hi)]
        }
        BoundFamily::Text => {
            let lo = match &bound.lower {
                Some((v, true)) => Bound::Included(OrderedSqlValue::new(v.clone())),
                Some((v, false)) => Bound::Excluded(OrderedSqlValue::new(v.clone())),
                None => Bound::Included(OrderedSqlValue::new(ParamValue::Text(String::new()))),
            };
            let hi = match &bound.upper {
                Some((v, true)) => Bound::Included(OrderedSqlValue::new(v.clone())),
                Some((v, false)) => Bound::Excluded(OrderedSqlValue::new(v.clone())),
                // Rank 5 (Bytes) starts immediately after all Rank 4 (Text) values.
                None => Bound::Excluded(OrderedSqlValue::new(ParamValue::Bytes(Vec::new()))),
            };
            vec![(lo, hi)]
        }
        BoundFamily::Bytes => {
            let lo = match &bound.lower {
                Some((v, true)) => Bound::Included(OrderedSqlValue::new(v.clone())),
                Some((v, false)) => Bound::Excluded(OrderedSqlValue::new(v.clone())),
                None => Bound::Included(OrderedSqlValue::new(ParamValue::Bytes(Vec::new()))),
            };
            let hi = match &bound.upper {
                Some((v, true)) => Bound::Included(OrderedSqlValue::new(v.clone())),
                Some((v, false)) => Bound::Excluded(OrderedSqlValue::new(v.clone())),
                None => Bound::Unbounded,
            };
            vec![(lo, hi)]
        }
        BoundFamily::Numeric => {
            let mut ranges = Vec::new();
            if can_store_i64(col_type)
                && let Some(i_range) = numeric_bounds_for_i64(bound)
            {
                ranges.push(i_range);
            }
            if can_store_f64(col_type)
                && let Some(f_range) = numeric_bounds_for_f64(bound)
            {
                ranges.push(f_range);
            }
            ranges
        }
    }
}

fn numeric_bounds_for_i64(
    bound: &ValueRangeBound,
) -> Option<(Bound<OrderedSqlValue>, Bound<OrderedSqlValue>)> {
    let lo = match &bound.lower {
        None => Bound::Included(OrderedSqlValue::new(ParamValue::I64(i64::MIN))),
        Some((ParamValue::I64(i), true)) => {
            Bound::Included(OrderedSqlValue::new(ParamValue::I64(*i)))
        }
        Some((ParamValue::I64(i), false)) => {
            Bound::Excluded(OrderedSqlValue::new(ParamValue::I64(*i)))
        }
        Some((ParamValue::F64(f), inc)) => f64_lower_to_i64_bound(*f, *inc)?,
        _ => return None,
    };
    let hi = match &bound.upper {
        None => Bound::Included(OrderedSqlValue::new(ParamValue::I64(i64::MAX))),
        Some((ParamValue::I64(i), true)) => {
            Bound::Included(OrderedSqlValue::new(ParamValue::I64(*i)))
        }
        Some((ParamValue::I64(i), false)) => {
            Bound::Excluded(OrderedSqlValue::new(ParamValue::I64(*i)))
        }
        Some((ParamValue::F64(f), inc)) => f64_upper_to_i64_bound(*f, *inc)?,
        _ => return None,
    };
    Some((lo, hi))
}

fn numeric_bounds_for_f64(
    bound: &ValueRangeBound,
) -> Option<(Bound<OrderedSqlValue>, Bound<OrderedSqlValue>)> {
    let lo = match &bound.lower {
        None => Bound::Included(OrderedSqlValue::new(ParamValue::F64(f64::NEG_INFINITY))),
        Some((ParamValue::F64(f), true)) => {
            let normalized = if *f == 0.0 { -0.0 } else { *f };
            Bound::Included(OrderedSqlValue::new(ParamValue::F64(normalized)))
        }
        Some((ParamValue::F64(f), false)) => {
            let normalized = if *f == 0.0 { 0.0 } else { *f };
            Bound::Excluded(OrderedSqlValue::new(ParamValue::F64(normalized)))
        }
        Some((ParamValue::I64(i), _)) => {
            // Sound 1-ULP-widened lower bound; residual WHERE filter enforces exact compare_sql.
            let approx = i64_to_f64_lossy(*i);
            let safe_lo = if approx == 0.0 {
                -0.0
            } else {
                approx.next_down()
            };
            Bound::Included(OrderedSqlValue::new(ParamValue::F64(safe_lo)))
        }
        _ => return None,
    };
    let hi = match &bound.upper {
        None => Bound::Included(OrderedSqlValue::new(ParamValue::F64(f64::INFINITY))),
        Some((ParamValue::F64(f), true)) => {
            let normalized = if *f == 0.0 { 0.0 } else { *f };
            Bound::Included(OrderedSqlValue::new(ParamValue::F64(normalized)))
        }
        Some((ParamValue::F64(f), false)) => {
            let normalized = if *f == 0.0 { -0.0 } else { *f };
            Bound::Excluded(OrderedSqlValue::new(ParamValue::F64(normalized)))
        }
        Some((ParamValue::I64(i), _)) => {
            let approx = i64_to_f64_lossy(*i);
            let safe_hi = if approx == 0.0 { 0.0 } else { approx.next_up() };
            Bound::Included(OrderedSqlValue::new(ParamValue::F64(safe_hi)))
        }
        _ => return None,
    };
    Some((lo, hi))
}

#[allow(clippy::cast_possible_truncation)]
fn f64_lower_to_i64_bound(f: f64, inclusive: bool) -> Option<Bound<OrderedSqlValue>> {
    const MIN_I64_F64: f64 = -9_223_372_036_854_775_808.0; // -2^63
    const MAX_I64_PLUS_ONE_F64: f64 = 9_223_372_036_854_775_808.0; // +2^63

    if f < MIN_I64_F64 {
        return Some(Bound::Included(OrderedSqlValue::new(ParamValue::I64(
            i64::MIN,
        ))));
    }
    if f >= MAX_I64_PLUS_ONE_F64 {
        return None;
    }
    let trunc = f.trunc();
    let trunc_i64 = trunc as i64;
    let frac = f - trunc;
    if frac == 0.0 {
        if inclusive {
            Some(Bound::Included(OrderedSqlValue::new(ParamValue::I64(
                trunc_i64,
            ))))
        } else {
            Some(Bound::Excluded(OrderedSqlValue::new(ParamValue::I64(
                trunc_i64,
            ))))
        }
    } else if frac > 0.0 {
        let next = trunc_i64.checked_add(1)?;
        Some(Bound::Included(OrderedSqlValue::new(ParamValue::I64(next))))
    } else {
        Some(Bound::Included(OrderedSqlValue::new(ParamValue::I64(
            trunc_i64,
        ))))
    }
}

#[allow(clippy::cast_possible_truncation)]
fn f64_upper_to_i64_bound(f: f64, inclusive: bool) -> Option<Bound<OrderedSqlValue>> {
    const MIN_I64_F64: f64 = -9_223_372_036_854_775_808.0; // -2^63
    const MAX_I64_PLUS_ONE_F64: f64 = 9_223_372_036_854_775_808.0; // +2^63

    if f < MIN_I64_F64 {
        return None;
    }
    if f >= MAX_I64_PLUS_ONE_F64 {
        return Some(Bound::Included(OrderedSqlValue::new(ParamValue::I64(
            i64::MAX,
        ))));
    }
    let trunc = f.trunc();
    let trunc_i64 = trunc as i64;
    let frac = f - trunc;
    if frac == 0.0 {
        if inclusive {
            Some(Bound::Included(OrderedSqlValue::new(ParamValue::I64(
                trunc_i64,
            ))))
        } else {
            Some(Bound::Excluded(OrderedSqlValue::new(ParamValue::I64(
                trunc_i64,
            ))))
        }
    } else if frac > 0.0 {
        Some(Bound::Included(OrderedSqlValue::new(ParamValue::I64(
            trunc_i64,
        ))))
    } else {
        let prev = trunc_i64.checked_sub(1)?;
        Some(Bound::Included(OrderedSqlValue::new(ParamValue::I64(prev))))
    }
}

#[allow(clippy::cast_possible_truncation)]
fn f64_to_exact_i64(f: f64) -> Option<i64> {
    const MIN_I64_F64: f64 = -9_223_372_036_854_775_808.0; // -2^63
    const MAX_I64_PLUS_ONE_F64: f64 = 9_223_372_036_854_775_808.0; // +2^63

    if !f.is_finite() || f < MIN_I64_F64 || f >= MAX_I64_PLUS_ONE_F64 || f.fract() != 0.0 {
        return None;
    }
    Some(f as i64)
}

fn f64_equals_i64(f: f64, i: i64) -> bool {
    f64_to_exact_i64(f) == Some(i)
}

#[allow(clippy::cast_precision_loss)]
const fn i64_to_f64_lossy(v: i64) -> f64 {
    v as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(s: &str) -> Result<Identifier> {
        Identifier::new(s)
    }

    #[test]
    fn ordered_sql_value_total_ordering_covers_all_variants_and_floats() {
        let values = [
            OrderedSqlValue::new(ParamValue::Null),
            OrderedSqlValue::new(ParamValue::Bool(false)),
            OrderedSqlValue::new(ParamValue::Bool(true)),
            OrderedSqlValue::new(ParamValue::I64(i64::MIN)),
            OrderedSqlValue::new(ParamValue::I64(0)),
            OrderedSqlValue::new(ParamValue::I64(i64::MAX)),
            OrderedSqlValue::new(ParamValue::F64(f64::NEG_INFINITY)),
            OrderedSqlValue::new(ParamValue::F64(-1.5)),
            OrderedSqlValue::new(ParamValue::F64(-0.0)),
            OrderedSqlValue::new(ParamValue::F64(0.0)),
            OrderedSqlValue::new(ParamValue::F64(1.5)),
            OrderedSqlValue::new(ParamValue::F64(f64::INFINITY)),
            OrderedSqlValue::new(ParamValue::F64(f64::NAN)),
            OrderedSqlValue::new(ParamValue::Text(String::from("alpha"))),
            OrderedSqlValue::new(ParamValue::Text(String::from("beta"))),
            OrderedSqlValue::new(ParamValue::Bytes(vec![0x01])),
            OrderedSqlValue::new(ParamValue::Bytes(vec![0x02])),
        ];

        for i in 0..values.len() {
            assert_eq!(values[i].cmp(&values[i]), Ordering::Equal);
            for j in (i + 1)..values.len() {
                assert_eq!(values[i].cmp(&values[j]), Ordering::Less);
                assert_eq!(values[j].cmp(&values[i]), Ordering::Greater);
            }
        }
    }

    #[test]
    fn unique_index_allows_multiple_nulls_and_rejects_duplicate_non_nulls() -> Result<()> {
        let spec = CreateIndexSpec::new("idx_users_email", "users", ["email"])?.unique();
        let mut idx = SecondaryIndex::new(spec);

        let null_row_1 = Row::new().with_column(id("email")?, ParamValue::Null);
        let null_row_2 = Row::new().with_column(id("email")?, ParamValue::Null);
        idx.insert_row(1, &null_row_1)?;
        idx.insert_row(2, &null_row_2)?;

        let alice = Row::new().with_column(id("email")?, "alice@forge.dev");
        idx.insert_row(3, &alice)?;

        let dup_err = idx.insert_row(4, &alice);
        assert!(matches!(
            dup_err,
            Err(e) if e.code() == ERR_DATA_SCHEMA_VIOLATION
        ));
        assert_eq!(idx.entry_count(), 3);
        Ok(())
    }

    #[test]
    fn composite_index_prefix_seek_and_range_scan_are_exact() -> Result<()> {
        let spec = CreateIndexSpec::new("idx_dept_score", "staff", ["dept", "score"])?;
        let mut idx = SecondaryIndex::new(spec);
        let col_types = [DdlColumnType::Text, DdlColumnType::BigInt];

        for (rid, dept, score) in [
            (1_u64, "eng", 10_i64),
            (2_u64, "eng", 20_i64),
            (3_u64, "eng", 30_i64),
            (4_u64, "ops", 15_i64),
            (5_u64, "ops", 25_i64),
        ] {
            let row = Row::new()
                .with_column(id("dept")?, dept)
                .with_column(id("score")?, score);
            idx.insert_row(rid, &row)?;
        }

        assert_eq!(
            idx.seek_prefix(&[ParamValue::from("eng")], &col_types),
            BTreeSet::from([1, 2, 3])
        );
        assert_eq!(
            idx.seek_prefix(&[ParamValue::from("eng"), ParamValue::I64(20)], &col_types),
            BTreeSet::from([2])
        );

        let range = ValueRangeBound {
            lower: Some((ParamValue::I64(15), true)),
            upper: Some((ParamValue::I64(30), false)),
        };
        assert_eq!(
            idx.range_scan(&[ParamValue::from("eng")], &range, &col_types),
            BTreeSet::from([2])
        );

        // Contradictory range must return empty set without panicking.
        let impossible = ValueRangeBound {
            lower: Some((ParamValue::I64(100), true)),
            upper: Some((ParamValue::I64(10), true)),
        };
        assert!(
            idx.range_scan(&[ParamValue::from("eng")], &impossible, &col_types)
                .is_empty()
        );
        Ok(())
    }
}
