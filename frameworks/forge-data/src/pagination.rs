//! Validated offset and keyset (cursor) pagination primitives with safe
//! parameterized [`crate::QueryBuilder`] and [`crate::DataStore`] integration.

use core::cmp::Ordering;

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::ERR_DATA_INVALID_PAGE;
use crate::identifier::Identifier;
use crate::query::{ParamValue, SortDirection};
use crate::store::{DataStore, Row};

/// Default maximum permitted page size when not explicitly overridden.
pub const DEFAULT_MAX_PAGE_SIZE: u64 = 100;

/// Keyset pagination cursor specifying an ordering column, sort direction, and
/// optional boundary value from the previous page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeysetCursor {
    /// Validated SQL column used to order and seek pages deterministically.
    pub column: Identifier,
    /// Ordering direction (`Asc` seeks `column > after`, `Desc` seeks `column < after`).
    pub direction: SortDirection,
    /// Boundary value of the last row returned on the previous page (`None` for page 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<ParamValue>,
}

impl KeysetCursor {
    /// Creates a [`KeysetCursor`] for `column` and `direction` starting from the
    /// beginning of the ordered result set (`after = None`).
    pub const fn new(column: Identifier, direction: SortDirection) -> Self {
        Self {
            column,
            direction,
            after: None,
        }
    }

    /// Sets the exclusive boundary value after which rows should be returned.
    #[must_use]
    pub fn after(mut self, value: impl Into<ParamValue>) -> Self {
        self.after = Some(value.into());
        self
    }
}

/// Validated pagination request supporting both offset and keyset modes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PageRequest {
    limit: u64,
    offset: u64,
    max_page_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keyset: Option<KeysetCursor>,
}

impl PageRequest {
    /// Creates a validated offset [`PageRequest`] using [`DEFAULT_MAX_PAGE_SIZE`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_PAGE`] if `limit == 0` or `limit > DEFAULT_MAX_PAGE_SIZE`.
    pub fn offset(limit: u64, offset: u64) -> Result<Self> {
        Self::offset_with_max(limit, offset, DEFAULT_MAX_PAGE_SIZE)
    }

    /// Creates a validated offset [`PageRequest`] enforcing `1 <= limit <= max_page_size`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_PAGE`] if `max_page_size == 0`, `limit == 0`,
    /// or `limit > max_page_size`.
    pub fn offset_with_max(limit: u64, offset: u64, max_page_size: u64) -> Result<Self> {
        validate_page_bounds(limit, max_page_size, false)?;
        Ok(Self {
            limit,
            offset,
            max_page_size,
            keyset: None,
        })
    }

    /// Creates a validated offset [`PageRequest`] rejecting `limit == 0` and
    /// clamping `limit` down to `max_page_size` when it exceeds `max_page_size`.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_PAGE`] if `max_page_size == 0` or `limit == 0`.
    pub fn offset_clamped(limit: u64, offset: u64, max_page_size: u64) -> Result<Self> {
        validate_page_bounds(limit, max_page_size, true)?;
        Ok(Self {
            limit: limit.min(max_page_size),
            offset,
            max_page_size,
            keyset: None,
        })
    }

    /// Creates a validated keyset (cursor) [`PageRequest`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_PAGE`] if `max_page_size == 0`, `limit == 0`,
    /// or `limit > max_page_size`.
    pub fn keyset(limit: u64, max_page_size: u64, cursor: KeysetCursor) -> Result<Self> {
        validate_page_bounds(limit, max_page_size, false)?;
        Ok(Self {
            limit,
            offset: 0,
            max_page_size,
            keyset: Some(cursor),
        })
    }

    /// Returns the validated page size (`limit >= 1`).
    pub const fn limit(&self) -> u64 {
        self.limit
    }

    /// Returns the offset for offset pagination (`0` for keyset pagination).
    pub const fn offset_value(&self) -> u64 {
        self.offset
    }

    /// Returns the configured maximum permitted page size.
    pub const fn max_page_size(&self) -> u64 {
        self.max_page_size
    }

    /// Returns the keyset cursor, if this request uses keyset pagination.
    pub const fn keyset_cursor(&self) -> Option<&KeysetCursor> {
        self.keyset.as_ref()
    }

    /// Returns `true` if this request uses keyset pagination.
    pub const fn is_keyset(&self) -> bool {
        self.keyset.is_some()
    }
}

fn validate_page_bounds(limit: u64, max_page_size: u64, clamp_upper: bool) -> Result<()> {
    if max_page_size == 0 {
        return Err(ForgeError::new(
            ERR_DATA_INVALID_PAGE,
            "max_page_size must be greater than zero",
        ));
    }
    if limit == 0 {
        return Err(ForgeError::new(
            ERR_DATA_INVALID_PAGE,
            "pagination limit must be greater than zero",
        ));
    }
    if !clamp_upper && limit > max_page_size {
        return Err(ForgeError::new(
            ERR_DATA_INVALID_PAGE,
            format!("pagination limit {limit} exceeds maximum page size {max_page_size}"),
        )
        .with_context(format!("limit={limit}, max_page_size={max_page_size}")));
    }
    Ok(())
}

/// Paginated result envelope carrying page items and deterministic navigation metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PageResponse<T> {
    /// Items belonging to the requested page.
    pub items: Vec<T>,
    /// Validated page size limit used to construct this page.
    pub limit: u64,
    /// Offset used for this page (`0` for keyset pagination).
    pub offset: u64,
    /// Total count of matching records across all pages.
    pub total_count: u64,
    /// `true` if at least one more item exists after this page.
    pub has_next: bool,
    /// Next offset to request when `has_next` is `true` in offset mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<u64>,
    /// Next keyset boundary value when `has_next` is `true` in keyset mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<ParamValue>,
}

impl<T> PageResponse<T> {
    /// Builds an offset [`PageResponse`] from an already-sliced page of items
    /// and the total matching item count.
    pub fn from_offset_page(items: Vec<T>, page: &PageRequest, total_count: u64) -> Self {
        let returned = u64::try_from(items.len()).unwrap_or(u64::MAX);
        let end = page.offset.saturating_add(returned);
        let has_next = end < total_count;
        let next_offset = has_next.then_some(end);
        Self {
            items,
            limit: page.limit,
            offset: page.offset,
            total_count,
            has_next,
            next_offset,
            next_cursor: None,
        }
    }

    /// Slices an in-memory collection deterministically according to an offset
    /// [`PageRequest`].
    pub fn from_slice(all_items: &[T], page: &PageRequest) -> Self
    where
        T: Clone,
    {
        let total_count = u64::try_from(all_items.len()).unwrap_or(u64::MAX);
        let start = usize::try_from(page.offset)
            .unwrap_or(usize::MAX)
            .min(all_items.len());
        let take = usize::try_from(page.limit).unwrap_or(usize::MAX);
        let end = start.saturating_add(take).min(all_items.len());
        let slice = all_items[start..end].to_vec();
        Self::from_offset_page(slice, page, total_count)
    }

    /// Builds a keyset [`PageResponse`] from a list of up to `limit + 1` rows
    /// fetched in cursor order, extracting `next_cursor` from the last item when
    /// more rows remain.
    pub fn from_keyset_page(
        mut items: Vec<T>,
        page: &PageRequest,
        total_count: u64,
        extract_cursor: impl Fn(&T) -> ParamValue,
    ) -> Self {
        let limit_usize = usize::try_from(page.limit).unwrap_or(usize::MAX);
        let has_next = items.len() > limit_usize;
        if has_next {
            items.truncate(limit_usize);
        }
        let next_cursor = if has_next {
            items.last().map(extract_cursor)
        } else {
            None
        };
        Self {
            items,
            limit: page.limit,
            offset: 0,
            total_count,
            has_next,
            next_offset: None,
            next_cursor,
        }
    }
}

/// Paginates committed rows from `table` in a [`DataStore`] using either offset
/// or keyset pagination.
///
/// For keyset pagination, rows are sorted deterministically by
/// `cursor.column` in `cursor.direction` and filtered strictly past
/// `cursor.after`. For offset pagination, `order_by` optionally sorts rows
/// before applying `offset` and `limit`.
///
/// # Errors
///
/// Propagates [`crate::ERR_DATA_TABLE_NOT_FOUND`] or store lock errors from `store`.
pub fn paginate_rows<S: DataStore>(
    store: &S,
    table: &Identifier,
    page: &PageRequest,
    order_by: Option<(&Identifier, SortDirection)>,
) -> Result<PageResponse<Row>> {
    let mut rows = store.all_rows(table)?;
    let total_count = u64::try_from(rows.len()).unwrap_or(u64::MAX);

    if let Some(cursor) = page.keyset_cursor() {
        sort_rows_by(&mut rows, &cursor.column, cursor.direction);
        let filtered: Vec<Row> = rows
            .into_iter()
            .filter(|row| match (&cursor.after, row.get(&cursor.column)) {
                (None, _) => true,
                (Some(boundary), Some(val)) => match cursor.direction {
                    SortDirection::Asc => compare_param_values(val, boundary) == Ordering::Greater,
                    SortDirection::Desc => compare_param_values(val, boundary) == Ordering::Less,
                },
                (Some(_), None) => false,
            })
            .take(
                usize::try_from(page.limit())
                    .unwrap_or(usize::MAX)
                    .saturating_add(1),
            )
            .collect();

        let col = cursor.column.clone();
        return Ok(PageResponse::from_keyset_page(
            filtered,
            page,
            total_count,
            move |row| row.get(&col).cloned().unwrap_or(ParamValue::Null),
        ));
    }

    if let Some((col, dir)) = order_by {
        sort_rows_by(&mut rows, col, dir);
    }

    Ok(PageResponse::from_slice(&rows, page))
}

fn sort_rows_by(rows: &mut [Row], column: &Identifier, direction: SortDirection) {
    rows.sort_by(|a, b| {
        let va = a.get(column).unwrap_or(&ParamValue::Null);
        let vb = b.get(column).unwrap_or(&ParamValue::Null);
        let ord = compare_param_values(va, vb);
        match direction {
            SortDirection::Asc => ord,
            SortDirection::Desc => ord.reverse(),
        }
    });
}

fn compare_param_values(a: &ParamValue, b: &ParamValue) -> Ordering {
    match (a, b) {
        (ParamValue::Null, ParamValue::Null) => Ordering::Equal,
        (ParamValue::Null, _) => Ordering::Less,
        (_, ParamValue::Null) => Ordering::Greater,
        (ParamValue::Bool(x), ParamValue::Bool(y)) => x.cmp(y),
        (ParamValue::I64(x), ParamValue::I64(y)) => x.cmp(y),
        (ParamValue::F64(x), ParamValue::F64(y)) => x.total_cmp(y),
        (ParamValue::Text(x), ParamValue::Text(y)) => x.cmp(y),
        (ParamValue::Bytes(x), ParamValue::Bytes(y)) => x.cmp(y),
        _ => param_rank(a).cmp(&param_rank(b)),
    }
}

const fn param_rank(val: &ParamValue) -> u8 {
    match val {
        ParamValue::Null => 0,
        ParamValue::Bool(_) => 1,
        ParamValue::I64(_) => 2,
        ParamValue::F64(_) => 3,
        ParamValue::Text(_) => 4,
        ParamValue::Bytes(_) => 5,
    }
}

#[cfg(test)]
mod tests {
    use crate::query::{QueryBuilder, SqlDialect};
    use crate::store::{ColumnDef, ColumnType, InMemoryDataStore, TableSchema};

    use super::*;

    #[test]
    fn validates_and_clamps_page_requests() -> Result<()> {
        assert!(matches!(
            PageRequest::offset(0, 0),
            Err(e) if e.code() == ERR_DATA_INVALID_PAGE
        ));
        assert!(matches!(
            PageRequest::offset_with_max(51, 0, 50),
            Err(e) if e.code() == ERR_DATA_INVALID_PAGE
        ));
        assert!(matches!(
            PageRequest::offset_clamped(0, 0, 50),
            Err(e) if e.code() == ERR_DATA_INVALID_PAGE
        ));
        assert!(matches!(
            PageRequest::offset_with_max(10, 0, 0),
            Err(e) if e.code() == ERR_DATA_INVALID_PAGE
        ));

        let clamped = PageRequest::offset_clamped(500, 10, 25)?;
        assert_eq!(clamped.limit(), 25);
        assert_eq!(clamped.offset_value(), 10);
        assert_eq!(clamped.max_page_size(), 25);
        Ok(())
    }

    #[test]
    fn offset_and_keyset_pagination_work_with_store_and_query_builder() -> Result<()> {
        let store = InMemoryDataStore::new();
        let table = Identifier::new("items")?;
        let id = Identifier::new("id")?;
        let name = Identifier::new("name")?;

        store.create_table(TableSchema::new(
            table.clone(),
            vec![
                ColumnDef::new(id.clone(), ColumnType::I64),
                ColumnDef::new(name.clone(), ColumnType::Text),
            ],
        )?)?;

        for i in 1_i64..=5 {
            store.insert_row(
                &table,
                Row::new()
                    .with_column(id.clone(), i)
                    .with_column(name.clone(), format!("item-{i}")),
            )?;
        }

        // Offset pagination pages 1, 2, 3
        let p1_req = PageRequest::offset_with_max(2, 0, 10)?;
        let p1 = paginate_rows(&store, &table, &p1_req, Some((&id, SortDirection::Asc)))?;
        assert_eq!(p1.items.len(), 2);
        assert_eq!(p1.total_count, 5);
        assert!(p1.has_next);
        assert_eq!(p1.next_offset, Some(2));
        assert_eq!(p1.items[0].get(&id), Some(&ParamValue::I64(1)));
        assert_eq!(p1.items[1].get(&id), Some(&ParamValue::I64(2)));

        let p3_req = PageRequest::offset_with_max(2, 4, 10)?;
        let p3 = paginate_rows(&store, &table, &p3_req, Some((&id, SortDirection::Asc)))?;
        assert_eq!(p3.items.len(), 1);
        assert!(!p3.has_next);
        assert_eq!(p3.next_offset, None);

        // Parameterized LIMIT / OFFSET in QueryBuilder
        let built_offset = QueryBuilder::new(SqlDialect::Postgres)
            .select(table.clone())
            .order_by(id.clone(), SortDirection::Asc)
            .paginate(&p1_req)?
            .build()?;
        assert_eq!(
            built_offset.sql,
            "SELECT * FROM \"items\" ORDER BY \"id\" ASC LIMIT $1 OFFSET $2"
        );
        assert_eq!(
            built_offset.params,
            vec![ParamValue::I64(2), ParamValue::I64(0)]
        );

        // Keyset pagination after id = 2
        let ks_req = PageRequest::keyset(
            2,
            10,
            KeysetCursor::new(id.clone(), SortDirection::Asc).after(2_i64),
        )?;
        let ks_page = paginate_rows(&store, &table, &ks_req, None)?;
        assert_eq!(ks_page.items.len(), 2);
        assert_eq!(ks_page.items[0].get(&id), Some(&ParamValue::I64(3)));
        assert_eq!(ks_page.items[1].get(&id), Some(&ParamValue::I64(4)));
        assert!(ks_page.has_next);
        assert_eq!(ks_page.next_cursor, Some(ParamValue::I64(4)));

        let built_ks = QueryBuilder::new(SqlDialect::Postgres)
            .select(table)
            .paginate(&ks_req)?
            .build()?;
        assert_eq!(
            built_ks.sql,
            "SELECT * FROM \"items\" WHERE \"id\" > $1 ORDER BY \"id\" ASC LIMIT $2"
        );
        assert_eq!(
            built_ks.params,
            vec![ParamValue::I64(2), ParamValue::I64(2)]
        );

        // SQL Server parameterized OFFSET / FETCH NEXT
        let built_mssql = QueryBuilder::new(SqlDialect::SqlServer)
            .select(Identifier::new("items")?)
            .order_by(id, SortDirection::Asc)
            .paginate(&p1_req)?
            .build()?;
        assert_eq!(
            built_mssql.sql,
            "SELECT * FROM [items] ORDER BY [id] ASC OFFSET @p1 ROWS FETCH NEXT @p2 ROWS ONLY"
        );
        assert_eq!(
            built_mssql.params,
            vec![ParamValue::I64(0), ParamValue::I64(2)]
        );
        Ok(())
    }
}
