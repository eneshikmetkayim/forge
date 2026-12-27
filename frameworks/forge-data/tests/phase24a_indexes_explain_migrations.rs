//! Phase 24A integration tests for `frameworks/forge-data`:
//! - WAL-persisted and checkpointed secondary B-Tree indexes (`CREATE [UNIQUE] INDEX` / `DROP INDEX`)
//! - Index-aware query planner with `explain_select` (`PrimaryKeySeek`, `IndexSeek`,
//!   `IndexRangeScan`, `TableScan`) and 100% row-for-row equivalence on 240+ rows
//! - Transactional, IEEE CRC32 checksum-verified `MigrationRunner` on `EmbeddedDatabase`

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_data::{
    AccessPath, AggregateFunction, ColumnRef, ComparisonOp, CreateIndexBuilder, CreateIndexSpec,
    CreateTableBuilder, CreateTableSpec, DdlColumnDef, DdlColumnType, ERR_DATA_INDEX_EXISTS,
    ERR_DATA_INDEX_NOT_FOUND, ERR_DATA_MIGRATION_CHECKSUM_MISMATCH, ERR_DATA_MIGRATION_INVALID,
    ERR_DATA_SCHEMA_VIOLATION, ERR_DATA_WAL_IO, EmbeddedDatabase, ForeignKeyDef, HavingExpr,
    Identifier, JoinSpec, Migration, MigrationAction, MigrationRunner, ParamValue, QueryBuilder,
    QueryPlan, ReferentialAction, Row, SCHEMA_MIGRATIONS_TABLE, SortDirection, SqlDialect,
};
use forge_foundation::{ErrorCode, ForgeError, Result};

struct TempDbDir {
    path: PathBuf,
}

impl TempDbDir {
    fn new(label: &str) -> Result<Self> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "forge-p24a-{label}-{}-{nanos}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).map_err(|err| {
            ForgeError::new(
                ERR_DATA_WAL_IO,
                format!("failed creating temp db dir: {err}"),
            )
        })?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDbDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn id(name: &str) -> Result<Identifier> {
    Identifier::new(name)
}

fn customers_spec() -> Result<CreateTableSpec> {
    let builder = CreateTableBuilder::new(SqlDialect::Postgres, "customers")?
        .column(DdlColumnDef::new("id", DdlColumnType::BigInt)?.primary_key())
        .column(DdlColumnDef::new("email", DdlColumnType::VarChar(96))?.nullable())
        .column(DdlColumnDef::new("name", DdlColumnType::Text)?)
        .column(DdlColumnDef::new("tier", DdlColumnType::Text)?)
        .column(DdlColumnDef::new("region", DdlColumnType::Text)?);
    CreateTableSpec::from_builder(&builder)
}

fn orders_spec(with_fk: bool, on_delete: ReferentialAction) -> Result<CreateTableSpec> {
    let mut builder = CreateTableBuilder::new(SqlDialect::Postgres, "orders")?
        .column(DdlColumnDef::new("id", DdlColumnType::BigInt)?.primary_key())
        .column(DdlColumnDef::new("customer_id", DdlColumnType::BigInt)?.nullable())
        .column(DdlColumnDef::new("status", DdlColumnType::Text)?)
        .column(DdlColumnDef::new("region", DdlColumnType::Text)?)
        .column(DdlColumnDef::new("amount", DdlColumnType::BigInt)?)
        .column(DdlColumnDef::new("discount", DdlColumnType::Double)?.nullable())
        .column(DdlColumnDef::new("memo", DdlColumnType::Text)?.nullable());
    if with_fk {
        builder = builder.foreign_key(
            ForeignKeyDef::new("customer_id", "customers", "id")?.on_delete(on_delete),
        );
    }
    CreateTableSpec::from_builder(&builder)
}

#[test]
#[allow(clippy::too_many_lines)]
fn secondary_indexes_persist_across_wal_replay_and_checkpoint_reopen() -> Result<()> {
    let dir = TempDbDir::new("index-wal-cp")?;
    let qb = QueryBuilder::new(SqlDialect::Postgres);

    let idx_email_builder =
        CreateIndexBuilder::new(SqlDialect::Postgres, "idx_customers_email", "customers")?
            .unique()
            .if_not_exists()
            .column("email")?;
    let idx_email = CreateIndexSpec::from_builder(&idx_email_builder)?;
    let idx_region_tier =
        CreateIndexSpec::new("idx_customers_region_tier", "customers", ["region", "tier"])?;
    let idx_temp = CreateIndexSpec::new("idx_customers_name", "customers", ["name"])?;

    // Phase 1: create tables, rows, and indexes -> persist purely via WAL (no checkpoint).
    {
        let db = EmbeddedDatabase::open(dir.path())?;
        db.create_table(&customers_spec()?)?;
        db.create_index(&idx_email)?;
        // IF NOT EXISTS is idempotent; duplicate without IF NOT EXISTS fails.
        db.create_index(&idx_email)?;
        let dup_spec = CreateIndexSpec::new("idx_customers_email", "customers", ["email"])?;
        assert_eq!(
            db.create_index(&dup_spec).err().map(|e| e.code()),
            Some(ERR_DATA_INDEX_EXISTS)
        );

        db.create_index(&idx_region_tier)?;
        db.create_index(&idx_temp)?;

        for i in 1_i64..=12 {
            let _ = db.insert(
                &id("customers")?,
                Row::new()
                    .with_column(id("id")?, i)
                    .with_column(id("email")?, format!("user{i}@forge.dev"))
                    .with_column(id("name")?, format!("User {i}"))
                    .with_column(id("tier")?, if i % 2 == 0 { "pro" } else { "free" })
                    .with_column(id("region")?, if i <= 6 { "us" } else { "eu" }),
            )?;
        }

        // Drop one index before closing to verify WAL replay honors DropIndex.
        assert!(db.drop_index(&id("idx_customers_name")?, false)?);
        assert!(!db.drop_index(&id("idx_customers_name")?, true)?);
        assert_eq!(
            db.drop_index(&id("idx_customers_name")?, false)
                .err()
                .map(|e| e.code()),
            Some(ERR_DATA_INDEX_NOT_FOUND)
        );
    }

    // Phase 2: reopen from WAL only, verify restored indexes, unique enforcement, and checkpoint.
    {
        let reopened = EmbeddedDatabase::open(dir.path())?;
        assert!(reopened.has_index(&id("idx_customers_email")?)?);
        assert!(reopened.has_index(&id("idx_customers_region_tier")?)?);
        assert!(!reopened.has_index(&id("idx_customers_name")?)?);

        // UNIQUE secondary index must still reject duplicates after WAL replay.
        let dup = reopened.insert(
            &id("customers")?,
            Row::new()
                .with_column(id("id")?, 99_i64)
                .with_column(id("email")?, "user5@forge.dev")
                .with_column(id("name")?, "Dup")
                .with_column(id("tier")?, "free")
                .with_column(id("region")?, "us"),
        );
        assert_eq!(dup.err().map(|e| e.code()), Some(ERR_DATA_SCHEMA_VIOLATION));

        let seek_q = qb
            .select(id("customers")?)
            .where_eq(id("email")?, "user7@forge.dev");
        let explain = reopened.explain_select(&QueryPlan::from_select(&seek_q)?)?;
        assert_eq!(
            explain.access_path,
            AccessPath::IndexSeek {
                table: id("customers")?,
                index_name: id("idx_customers_email")?,
                columns: vec![id("email")?],
            }
        );
        let rows = reopened.execute_select(&seek_q)?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get_by_name("id"), Some(&ParamValue::I64(7)));

        // Compact via atomic checkpoint and then apply post-checkpoint WAL delta.
        let cp = reopened.checkpoint()?;
        assert!(cp.snapshot_bytes > 0);
        assert!(cp.wal_bytes_after < cp.wal_bytes_before);

        let _ = reopened.insert(
            &id("customers")?,
            Row::new()
                .with_column(id("id")?, 13_i64)
                .with_column(id("email")?, "postcp@forge.dev")
                .with_column(id("name")?, "Post CP")
                .with_column(id("tier")?, "enterprise")
                .with_column(id("region")?, "apac"),
        )?;
        let _ = reopened.update(
            &id("customers")?,
            &id("id")?,
            &ParamValue::I64(1),
            &[(id("email")?, ParamValue::from("user1_updated@forge.dev"))],
        )?;
        let _ = reopened.delete(&id("customers")?, &id("id")?, &ParamValue::I64(2))?;
    }

    // Phase 3: reopen from snapshot + post-checkpoint WAL delta and verify zero stale entries.
    {
        let reopened = EmbeddedDatabase::open(dir.path())?;
        assert!(reopened.recovery_stats().replayed_from_snapshot);
        assert!(reopened.has_index(&id("idx_customers_email")?)?);
        assert!(reopened.has_index(&id("idx_customers_region_tier")?)?);

        // Old email for user 1 and deleted user 2 must return 0 rows via IndexSeek.
        assert_eq!(
            reopened.execute_select(
                &qb.select(id("customers")?)
                    .where_eq(id("email")?, "user1@forge.dev"),
            )?,
            Vec::<Row>::new()
        );
        assert_eq!(
            reopened.execute_select(
                &qb.select(id("customers")?)
                    .where_eq(id("email")?, "user2@forge.dev"),
            )?,
            Vec::<Row>::new()
        );

        // Updated email and post-checkpoint inserted row must be found via IndexSeek.
        let updated = reopened.execute_select(
            &qb.select(id("customers")?)
                .where_eq(id("email")?, "user1_updated@forge.dev"),
        )?;
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0].get_by_name("id"), Some(&ParamValue::I64(1)));

        let postcp = reopened.execute_select(
            &qb.select(id("customers")?)
                .where_eq(id("email")?, "postcp@forge.dev"),
        )?;
        assert_eq!(postcp.len(), 1);
        assert_eq!(postcp[0].get_by_name("id"), Some(&ParamValue::I64(13)));

        // Dropping table automatically cleans up all dependent secondary indexes.
        assert!(reopened.drop_table(&id("customers")?, false)?);
        assert!(!reopened.has_index(&id("idx_customers_email")?)?);
        assert!(!reopened.has_index(&id("idx_customers_region_tier")?)?);
        assert_eq!(reopened.index_names()?, Vec::<Identifier>::new());
    }

    // Reopen once more to verify DropTable + dependent index cleanup persisted.
    let final_db = EmbeddedDatabase::open(dir.path())?;
    assert!(!final_db.has_table(&id("customers")?)?);
    assert_eq!(final_db.index_names()?, Vec::<Identifier>::new());
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn index_maintenance_across_dml_unique_nulls_rollbacks_and_fk_cascades() -> Result<()> {
    let dir = TempDbDir::new("index-dml-acid")?;
    let qb = QueryBuilder::new(SqlDialect::Postgres);

    {
        let db = EmbeddedDatabase::open(dir.path())?;
        db.create_table(&customers_spec()?)?;
        db.create_table(&orders_spec(true, ReferentialAction::Cascade)?)?;

        // Insert duplicate non-NULL emails before creating UNIQUE index -> CREATE UNIQUE INDEX must fail cleanly.
        let _ = db.insert(
            &id("customers")?,
            Row::new()
                .with_column(id("id")?, 1_i64)
                .with_column(id("email")?, "dup@forge.dev")
                .with_column(id("name")?, "One")
                .with_column(id("tier")?, "pro")
                .with_column(id("region")?, "us"),
        )?;
        let _ = db.insert(
            &id("customers")?,
            Row::new()
                .with_column(id("id")?, 2_i64)
                .with_column(id("email")?, "dup@forge.dev")
                .with_column(id("name")?, "Two")
                .with_column(id("tier")?, "pro")
                .with_column(id("region")?, "us"),
        )?;

        let idx_unique_email =
            CreateIndexSpec::new("idx_unique_email", "customers", ["email"])?.unique();
        assert_eq!(
            db.create_index(&idx_unique_email).err().map(|e| e.code()),
            Some(ERR_DATA_SCHEMA_VIOLATION)
        );
        assert!(!db.has_index(&id("idx_unique_email")?)?);

        // Deduplicate row 2, then create UNIQUE index cleanly.
        let _ = db.update(
            &id("customers")?,
            &id("id")?,
            &ParamValue::I64(2),
            &[(id("email")?, ParamValue::from("two@forge.dev"))],
        )?;
        db.create_index(&idx_unique_email)?;

        // Multiple NULLs are allowed in a UNIQUE secondary index per SQL standard.
        for uid in [3_i64, 4_i64] {
            let _ = db.insert(
                &id("customers")?,
                Row::new()
                    .with_column(id("id")?, uid)
                    .with_column(id("email")?, ParamValue::Null)
                    .with_column(id("name")?, format!("NullEmail{uid}"))
                    .with_column(id("tier")?, "free")
                    .with_column(id("region")?, "eu"),
            )?;
        }

        // Duplicate non-NULL insert is rejected without mutating table or index.
        let bad_ins = db.insert(
            &id("customers")?,
            Row::new()
                .with_column(id("id")?, 5_i64)
                .with_column(id("email")?, "dup@forge.dev")
                .with_column(id("name")?, "ShouldFail")
                .with_column(id("tier")?, "free")
                .with_column(id("region")?, "eu"),
        );
        assert_eq!(
            bad_ins.err().map(|e| e.code()),
            Some(ERR_DATA_SCHEMA_VIOLATION)
        );
        assert_eq!(db.all_rows(&id("customers")?)?.len(), 4);

        // Duplicate non-NULL UPDATE is rejected and leaves existing key intact in index.
        let bad_upd = db.update(
            &id("customers")?,
            &id("id")?,
            &ParamValue::I64(2),
            &[(id("email")?, ParamValue::from("dup@forge.dev"))],
        );
        assert_eq!(
            bad_upd.err().map(|e| e.code()),
            Some(ERR_DATA_SCHEMA_VIOLATION)
        );
        let check_two = db.execute_select(
            &qb.select(id("customers")?)
                .where_eq(id("email")?, "two@forge.dev"),
        )?;
        assert_eq!(check_two.len(), 1);
        assert_eq!(check_two[0].get_by_name("id"), Some(&ParamValue::I64(2)));

        // Explicit transaction rollback leaves table and index untouched.
        let mut tx_rb = db.begin_tx()?;
        let _ = tx_rb.insert(
            &id("customers")?,
            Row::new()
                .with_column(id("id")?, 50_i64)
                .with_column(id("email")?, "ghost@forge.dev")
                .with_column(id("name")?, "Ghost")
                .with_column(id("tier")?, "pro")
                .with_column(id("region")?, "us"),
        )?;
        let _ = tx_rb.update(
            &id("customers")?,
            &id("id")?,
            &ParamValue::I64(1),
            &[(id("email")?, ParamValue::from("temp_moved@forge.dev"))],
        )?;
        // Inside the uncommitted tx, the new key is visible via IndexSeek.
        assert_eq!(
            tx_rb
                .execute_select(
                    &qb.select(id("customers")?)
                        .where_eq(id("email")?, "ghost@forge.dev"),
                )?
                .len(),
            1
        );
        tx_rb.rollback()?;

        // After rollback, neither ghost nor temp_moved exists; original key is intact.
        assert_eq!(
            db.execute_select(
                &qb.select(id("customers")?)
                    .where_eq(id("email")?, "ghost@forge.dev"),
            )?,
            Vec::<Row>::new()
        );
        assert_eq!(
            db.execute_select(
                &qb.select(id("customers")?)
                    .where_eq(id("email")?, "temp_moved@forge.dev"),
            )?,
            Vec::<Row>::new()
        );
        assert_eq!(
            db.execute_select(
                &qb.select(id("customers")?)
                    .where_eq(id("email")?, "dup@forge.dev"),
            )?
            .len(),
            1
        );

        // Implicit Drop rollback (including DDL create_index + delete) leaves zero side effects.
        {
            let mut tx_drop = db.begin_tx()?;
            tx_drop.create_index(&CreateIndexSpec::new(
                "idx_rolled_back",
                "customers",
                ["tier"],
            )?)?;
            let _ = tx_drop.delete(&id("customers")?, &id("id")?, &ParamValue::I64(1))?;
            assert!(tx_drop.has_index(&id("idx_rolled_back")?));
        }
        assert_eq!(db.drop_rollback_count(), 1);
        assert!(!db.has_index(&id("idx_rolled_back")?)?);
        assert_eq!(
            db.execute_select(
                &qb.select(id("customers")?)
                    .where_eq(id("email")?, "dup@forge.dev"),
            )?
            .len(),
            1
        );

        // Verify ON DELETE CASCADE removes cascaded child rows from child secondary index too.
        db.create_index(&CreateIndexSpec::new(
            "idx_orders_status",
            "orders",
            ["status"],
        )?)?;
        let _ = db.insert(
            &id("orders")?,
            Row::new()
                .with_column(id("id")?, 100_i64)
                .with_column(id("customer_id")?, 1_i64)
                .with_column(id("status")?, "cascade_target")
                .with_column(id("region")?, "us")
                .with_column(id("amount")?, 500_i64),
        )?;
        assert_eq!(
            db.execute_select(
                &qb.select(id("orders")?)
                    .where_eq(id("status")?, "cascade_target"),
            )?
            .len(),
            1
        );

        // Deleting customer 1 cascades delete to order 100; index must have 0 stale entries.
        assert_eq!(
            db.delete(&id("customers")?, &id("id")?, &ParamValue::I64(1))?,
            1
        );
        let (rows_after_cascade, stats) = db.execute_select_with_stats(
            &qb.select(id("orders")?)
                .where_eq(id("status")?, "cascade_target"),
        )?;
        assert_eq!(rows_after_cascade, Vec::<Row>::new());
        assert_eq!(stats.rows_scanned, 0);
    }

    // Reopen from disk to confirm post-rollback & post-cascade consistency.
    let reopened = EmbeddedDatabase::open(dir.path())?;
    assert_eq!(reopened.all_rows(&id("customers")?)?.len(), 3);
    assert_eq!(reopened.all_rows(&id("orders")?)?, Vec::<Row>::new());
    Ok(())
}

fn seed_240_row_dataset(db: &EmbeddedDatabase) -> Result<()> {
    db.create_table(&customers_spec()?)?;
    db.create_table(&orders_spec(true, ReferentialAction::Restrict)?)?;

    let regions = ["us", "eu", "apac", "latam"];
    let tiers = ["free", "pro", "enterprise"];
    let statuses = ["pending", "paid", "shipped", "refunded", "cancelled"];

    let mut tx = db.begin_tx()?;
    for cid in 1_i64..=40 {
        let region = regions[usize::try_from(cid % 4).unwrap_or(0)];
        let tier = tiers[usize::try_from(cid % 3).unwrap_or(0)];
        let email = if cid % 10 == 0 {
            ParamValue::Null
        } else {
            ParamValue::from(format!("cust{cid:03}@forge.dev"))
        };
        let _ = tx.insert(
            &id("customers")?,
            Row::new()
                .with_column(id("id")?, cid)
                .with_column(id("email")?, email)
                .with_column(id("name")?, format!("Customer {cid:03}"))
                .with_column(id("tier")?, tier)
                .with_column(id("region")?, region),
        )?;
    }

    // 240 orders across 40 customers (customers 37..=40 have 0 orders to exercise LEFT JOIN).
    for oid in 1_i64..=240 {
        let cid = ((oid - 1) % 36) + 1;
        let status = statuses[usize::try_from((oid * 3) % 5).unwrap_or(0)];
        let region = regions[usize::try_from((oid * 7) % 4).unwrap_or(0)];
        let amount = ((oid * 37) % 2_000) + 10; // range 10..=2009
        let discount = match oid % 6 {
            0 => ParamValue::Null,
            1 => ParamValue::F64(-0.0),
            2 => ParamValue::F64(0.0),
            3 => ParamValue::F64(5.5),
            4 => ParamValue::F64(12.25),
            _ => ParamValue::F64(25.0),
        };
        let memo = if oid % 5 == 0 {
            ParamValue::Null
        } else {
            ParamValue::from(format!("memo-{}", oid % 17))
        };
        let _ = tx.insert(
            &id("orders")?,
            Row::new()
                .with_column(id("id")?, oid)
                .with_column(id("customer_id")?, cid)
                .with_column(id("status")?, status)
                .with_column(id("region")?, region)
                .with_column(id("amount")?, amount)
                .with_column(id("discount")?, discount)
                .with_column(id("memo")?, memo),
        )?;
    }
    tx.commit()?;
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn explain_select_plans_and_row_for_row_equivalence_over_240_rows() -> Result<()> {
    let unindexed = EmbeddedDatabase::open_in_memory();
    let indexed = EmbeddedDatabase::open_in_memory();
    seed_240_row_dataset(&unindexed)?;
    seed_240_row_dataset(&indexed)?;

    // Attach rich secondary indexes ONLY on `indexed`.
    indexed.create_index(
        &CreateIndexSpec::new("idx_customers_email", "customers", ["email"])?.unique(),
    )?;
    indexed.create_index(&CreateIndexSpec::new(
        "idx_orders_status",
        "orders",
        ["status"],
    )?)?;
    indexed.create_index(&CreateIndexSpec::new(
        "idx_orders_amount",
        "orders",
        ["amount"],
    )?)?;
    indexed.create_index(&CreateIndexSpec::new(
        "idx_orders_region_amount",
        "orders",
        ["region", "amount"],
    )?)?;
    indexed.create_index(&CreateIndexSpec::new(
        "idx_orders_customer_id",
        "orders",
        ["customer_id"],
    )?)?;
    indexed.create_index(&CreateIndexSpec::new(
        "idx_orders_discount",
        "orders",
        ["discount"],
    )?)?;

    let qb = QueryBuilder::new(SqlDialect::Postgres);

    // 1. IndexSeek for `=`.
    let q_eq = qb
        .select(id("orders")?)
        .where_eq(id("status")?, "paid")
        .order_by(id("id")?, SortDirection::Asc);
    let plan_eq = QueryPlan::from_select(&q_eq)?;
    let explain_eq = indexed.explain_select(&plan_eq)?;
    assert_eq!(
        explain_eq.access_path,
        AccessPath::IndexSeek {
            table: id("orders")?,
            index_name: id("idx_orders_status")?,
            columns: vec![id("status")?],
        }
    );
    assert!(
        explain_eq
            .to_string()
            .contains("IndexSeek(orders USING idx_orders_status(status))")
    );
    let (eq_idx_rows, eq_stats) = indexed.execute_plan_with_stats(&plan_eq)?;
    let eq_scan_rows = unindexed.execute_plan(&plan_eq)?;
    assert_eq!(eq_idx_rows, eq_scan_rows);
    assert_ne!(eq_idx_rows, Vec::<Row>::new());
    assert!(
        eq_stats.rows_scanned < 240,
        "IndexSeek should scan far fewer than 240 rows, scanned {}",
        eq_stats.rows_scanned
    );

    // 2. IndexSeek for `IN (...)`.
    let q_in = qb
        .select(id("orders")?)
        .where_in(
            id("status")?,
            [ParamValue::from("paid"), ParamValue::from("shipped")],
        )
        .limit(25)
        .offset(5);
    let plan_in = QueryPlan::from_select(&q_in)?;
    let explain_in = indexed.explain_select(&plan_in)?;
    assert_eq!(
        explain_in.access_path,
        AccessPath::IndexSeek {
            table: id("orders")?,
            index_name: id("idx_orders_status")?,
            columns: vec![id("status")?],
        }
    );
    assert_eq!(explain_in.limit, Some(25));
    assert_eq!(explain_in.offset, Some(5));
    assert_eq!(
        indexed.execute_plan(&plan_in)?,
        unindexed.execute_plan(&plan_in)?
    );

    // 3. IndexRangeScan for `>=` and `<`.
    let q_range = qb
        .select(id("orders")?)
        .where_gte(id("amount")?, 400_i64)
        .where_lt(id("amount")?, 900_i64);
    let plan_range = QueryPlan::from_select(&q_range)?;
    let explain_range = indexed.explain_select(&plan_range)?;
    assert_eq!(
        explain_range.access_path,
        AccessPath::IndexRangeScan {
            table: id("orders")?,
            index_name: id("idx_orders_amount")?,
            columns: vec![id("amount")?],
        }
    );
    let (range_idx_rows, range_stats) = indexed.execute_plan_with_stats(&plan_range)?;
    let range_scan_rows = unindexed.execute_plan(&plan_range)?;
    assert_eq!(range_idx_rows, range_scan_rows);
    assert_ne!(range_idx_rows, Vec::<Row>::new());
    assert!(range_stats.rows_scanned < 240);

    // 4. Composite IndexRangeScan (`region = 'eu' AND amount >= 500 AND amount < 1500`).
    let q_comp = qb
        .select(id("orders")?)
        .where_eq(id("region")?, "eu")
        .where_gte(id("amount")?, 500_i64)
        .where_lt(id("amount")?, 1500_i64);
    let plan_comp = QueryPlan::from_select(&q_comp)?;
    let explain_comp = indexed.explain_select(&plan_comp)?;
    assert_eq!(
        explain_comp.access_path,
        AccessPath::IndexRangeScan {
            table: id("orders")?,
            index_name: id("idx_orders_region_amount")?,
            columns: vec![id("region")?, id("amount")?],
        }
    );
    let (comp_rows, comp_stats) = indexed.execute_plan_with_stats(&plan_comp)?;
    assert_eq!(comp_rows, unindexed.execute_plan(&plan_comp)?);
    assert_ne!(comp_rows, Vec::<Row>::new());
    assert!(comp_stats.rows_scanned < 60);

    // 5. TableScan for unindexed column (`memo`).
    let q_scan = qb
        .select(id("orders")?)
        .where_eq(id("memo")?, "memo-7")
        .order_by(id("amount")?, SortDirection::Desc);
    let plan_scan = QueryPlan::from_select(&q_scan)?;
    let explain_scan = indexed.explain_select(&plan_scan)?;
    assert_eq!(
        explain_scan.access_path,
        AccessPath::TableScan {
            table: id("orders")?,
        }
    );
    assert_eq!(explain_scan.residual_filters.len(), 1);
    let (scan_rows, scan_stats) = indexed.execute_plan_with_stats(&plan_scan)?;
    assert_eq!(scan_rows, unindexed.execute_plan(&plan_scan)?);
    assert_eq!(scan_stats.rows_scanned, 240);

    // 6. PrimaryKeySeek on `id = 123`.
    let q_pk = qb.select(id("orders")?).where_eq(id("id")?, 123_i64);
    let plan_pk = QueryPlan::from_select(&q_pk)?;
    assert_eq!(
        indexed.explain_select(&plan_pk)?.access_path,
        AccessPath::PrimaryKeySeek {
            table: id("orders")?,
        }
    );
    let (pk_rows, pk_stats) = indexed.execute_plan_with_stats(&plan_pk)?;
    assert_eq!(pk_rows, unindexed.execute_plan(&plan_pk)?);
    assert_eq!(pk_rows.len(), 1);
    assert_eq!(pk_stats.rows_scanned, 1);

    // 7. Signed zero (`-0.0` vs `+0.0`) equality & range equivalence on indexed Double column.
    let q_zero = qb.select(id("orders")?).where_eq(id("discount")?, 0.0_f64);
    let plan_zero = QueryPlan::from_select(&q_zero)?;
    assert_eq!(
        indexed.execute_plan(&plan_zero)?,
        unindexed.execute_plan(&plan_zero)?
    );
    let q_zero_range = qb
        .select(id("orders")?)
        .where_gte(id("discount")?, 0.0_f64)
        .where_lte(id("discount")?, 12.25_f64);
    let plan_zero_range = QueryPlan::from_select(&q_zero_range)?;
    assert_eq!(
        indexed.execute_plan(&plan_zero_range)?,
        unindexed.execute_plan(&plan_zero_range)?
    );

    // 8. Contradictory range returns 0 rows cleanly on both without panic.
    let q_empty = qb
        .select(id("orders")?)
        .where_gte(id("amount")?, 1800_i64)
        .where_lt(id("amount")?, 200_i64);
    let plan_empty = QueryPlan::from_select(&q_empty)?;
    assert_eq!(indexed.execute_plan(&plan_empty)?, Vec::<Row>::new());
    assert_eq!(
        indexed.execute_plan(&plan_empty)?,
        unindexed.execute_plan(&plan_empty)?
    );

    // 9. INNER JOIN + WHERE + GROUP BY + Aggregates + HAVING + ORDER BY + LIMIT/OFFSET equivalence!
    let q_join_agg = qb
        .select(id("orders")?)
        .from_alias(id("o")?)
        .column(ColumnRef::qualified(id("c")?, id("tier")?))
        .column(ColumnRef::qualified(id("o")?, id("region")?))
        .select_count_all(Some(id("order_cnt")?))
        .select_aggregate(
            AggregateFunction::Sum,
            (id("o")?, id("amount")?),
            Some(id("total_amt")?),
        )
        .select_aggregate(
            AggregateFunction::Avg,
            (id("o")?, id("amount")?),
            Some(id("avg_amt")?),
        )
        .select_aggregate(
            AggregateFunction::Min,
            (id("o")?, id("amount")?),
            Some(id("min_amt")?),
        )
        .select_aggregate(
            AggregateFunction::Max,
            (id("o")?, id("amount")?),
            Some(id("max_amt")?),
        )
        .inner_join(
            id("customers")?,
            Some(id("c")?),
            (id("o")?, id("customer_id")?),
            (id("c")?, id("id")?),
        )
        .where_in(
            (id("o")?, id("status")?),
            [ParamValue::from("paid"), ParamValue::from("shipped")],
        )
        .where_gte((id("o")?, id("amount")?), 300_i64)
        .group_by_column((id("c")?, id("tier")?))
        .group_by_column((id("o")?, id("region")?))
        .having(
            HavingExpr::sum((id("o")?, id("amount")?)),
            ComparisonOp::Gt,
            1_000_i64,
        )
        .order_by(id("total_amt")?, SortDirection::Desc)
        .order_by(id("region")?, SortDirection::Asc)
        .limit(6)
        .offset(1);
    let plan_join_agg = QueryPlan::from_select(&q_join_agg)?;
    let explain_join_agg = indexed.explain_select(&plan_join_agg)?;
    assert_eq!(
        explain_join_agg.access_path,
        AccessPath::IndexSeek {
            table: id("orders")?,
            index_name: id("idx_orders_status")?,
            columns: vec![id("status")?],
        }
    );
    assert_eq!(explain_join_agg.joins.len(), 1);
    let explain_text = explain_join_agg.to_string();
    assert!(explain_text.contains("Join: INNER JOIN customers AS c"));
    assert!(explain_text.contains("GroupBy: c.tier, o.region"));
    assert!(explain_text.contains("Having: SUM(o.amount) > 1000"));
    assert!(explain_text.contains("Sort: total_amt DESC, region ASC"));
    assert!(explain_text.contains("Limit: 6"));
    assert!(explain_text.contains("Offset: 1"));

    let join_agg_idx = indexed.execute_plan(&plan_join_agg)?;
    let join_agg_scan = unindexed.execute_plan(&plan_join_agg)?;
    assert_eq!(join_agg_idx, join_agg_scan);
    assert_ne!(join_agg_idx, Vec::<Row>::new());

    // 10. LEFT JOIN (preserving customers 37..=40 with NULL orders) + right-side secondary index probe!
    let q_left = qb
        .select(id("customers")?)
        .from_alias(id("c")?)
        .column_as((id("c")?, id("id")?), id("cid")?)
        .column_as((id("o")?, id("id")?), id("oid")?)
        .join(
            JoinSpec::left(id("orders")?)
                .alias(id("o")?)
                .on((id("c")?, id("id")?), (id("o")?, id("customer_id")?)),
        )
        .where_is_null((id("o")?, id("id")?))
        .order_by((id("c")?, id("id")?), SortDirection::Asc);
    let plan_left = QueryPlan::from_select(&q_left)?;
    let explain_left = indexed.explain_select(&plan_left)?;
    assert_eq!(
        explain_left.joins[0].access_path,
        AccessPath::IndexSeek {
            table: id("orders")?,
            index_name: id("idx_orders_customer_id")?,
            columns: vec![id("customer_id")?],
        }
    );
    let left_idx = indexed.execute_plan(&plan_left)?;
    let left_scan = unindexed.execute_plan(&plan_left)?;
    assert_eq!(left_idx, left_scan);
    assert_eq!(left_idx.len(), 4); // customers 37, 38, 39, 40

    Ok(())
}

fn build_v1_v2_v3_migrations() -> Result<Vec<Migration>> {
    let v1 = Migration::from_actions(
        1,
        "create_accounts_table",
        "Create accounts table with primary key and balance",
        vec![MigrationAction::CreateTable(CreateTableSpec::new(
            "accounts",
            vec![
                DdlColumnDef::new("id", DdlColumnType::BigInt)?.primary_key(),
                DdlColumnDef::new("handle", DdlColumnType::VarChar(64))?,
                DdlColumnDef::new("balance", DdlColumnType::BigInt)?,
            ],
        )?)],
    )?;

    let v2 = Migration::from_actions(
        2,
        "add_accounts_indexes",
        "Add unique handle index and balance index on accounts",
        vec![
            MigrationAction::CreateIndex(
                CreateIndexSpec::new("idx_accounts_handle", "accounts", ["handle"])?.unique(),
            ),
            MigrationAction::CreateIndex(CreateIndexSpec::new(
                "idx_accounts_balance",
                "accounts",
                ["balance"],
            )?),
        ],
    )?;

    let v3 = Migration::from_actions(
        3,
        "seed_initial_accounts",
        "Seed treasury and ops accounts",
        vec![
            MigrationAction::InsertRow {
                table: id("accounts")?,
                row: Row::new()
                    .with_column(id("id")?, 1_i64)
                    .with_column(id("handle")?, "treasury")
                    .with_column(id("balance")?, 10_000_i64),
            },
            MigrationAction::InsertRow {
                table: id("accounts")?,
                row: Row::new()
                    .with_column(id("id")?, 2_i64)
                    .with_column(id("handle")?, "ops")
                    .with_column(id("balance")?, 2_500_i64),
            },
        ],
    )?;

    Ok(vec![v1, v2, v3])
}

#[test]
#[allow(clippy::too_many_lines)]
fn migration_runner_end_to_end_persistence_drift_detection_and_rollback() -> Result<()> {
    let dir = TempDbDir::new("migrations-e2e")?;

    // Validate rejection of version 0 and duplicate versions before touching DB.
    {
        let mem_db = EmbeddedDatabase::open_in_memory();
        let zero_runner = MigrationRunner::empty().with_migration(Migration::from_embedded_fn(
            0,
            "invalid_zero",
            "version zero",
            |_| Ok(()),
        ));
        assert_eq!(
            zero_runner.apply_pending(&mem_db).err().map(|e| e.code()),
            Some(ERR_DATA_MIGRATION_INVALID)
        );
        assert!(!mem_db.has_table(&id(SCHEMA_MIGRATIONS_TABLE)?)?);

        let dup_runner = MigrationRunner::empty()
            .with_migration(Migration::from_embedded_fn(1, "a", "desc a", |_| Ok(())))
            .with_migration(Migration::from_embedded_fn(1, "b", "desc b", |_| Ok(())));
        assert_eq!(
            dup_runner.apply_pending(&mem_db).err().map(|e| e.code()),
            Some(ERR_DATA_MIGRATION_INVALID)
        );
    }

    // 1. Register migrations OUT OF ORDER (v3, v1, v2), verify status & apply v1 -> v2 -> v3.
    {
        let db = EmbeddedDatabase::open(dir.path())?;
        let mut migs = build_v1_v2_v3_migrations()?;
        let v3 = migs
            .pop()
            .ok_or_else(|| ForgeError::new(ErrorCode::INVALID_CONTRACT, "expected v3 migration"))?;
        let v2 = migs
            .pop()
            .ok_or_else(|| ForgeError::new(ErrorCode::INVALID_CONTRACT, "expected v2 migration"))?;
        let v1 = migs
            .pop()
            .ok_or_else(|| ForgeError::new(ErrorCode::INVALID_CONTRACT, "expected v1 migration"))?;

        let runner = MigrationRunner::empty()
            .with_migration(v3)
            .with_migration(v1)
            .with_migration(v2);

        // Status before apply: current_version = None, 0 applied, 3 pending in ascending order.
        let before = runner.status(&db)?;
        assert_eq!(before.current_version, None);
        assert_eq!(before.applied.len(), 0);
        assert_eq!(
            before.pending.iter().map(|p| p.version).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        // Read-only status() must not create the history table prematurely.
        assert!(!db.has_table(&id(SCHEMA_MIGRATIONS_TABLE)?)?);

        // Apply pending migrations.
        let report1 = runner.apply_pending(&db)?;
        assert_eq!(report1.applied, vec![1, 2, 3]);
        assert_eq!(report1.skipped, Vec::<u64>::new());
        assert_eq!(report1.total_applied_in_store, 3);

        // Idempotent re-run applies 0 migrations and skips [1, 2, 3].
        let report2 = runner.apply_pending(&db)?;
        assert_eq!(report2.applied, Vec::<u64>::new());
        assert_eq!(report2.skipped, vec![1, 2, 3]);
        assert_eq!(report2.total_applied_in_store, 3);
        assert_eq!(db.all_rows(&id("accounts")?)?.len(), 2);

        // Status after apply: current_version = Some(3), 3 applied, 0 pending.
        let after = runner.status(&db)?;
        assert_eq!(after.current_version, Some(3));
        assert_eq!(after.applied.len(), 3);
        assert_eq!(after.pending.len(), 0);
        assert_eq!(after.applied[0].checksum.len(), 8); // IEEE CRC32 lowercase hex

        // Checkpoint so migration history + secondary indexes + rows survive snapshot compaction.
        let _ = db.checkpoint()?;
    }

    // 2. Reopen from disk: verify persistence, tampered checksum rejection, and failing v4 rollback.
    {
        let reopened = EmbeddedDatabase::open(dir.path())?;
        assert!(reopened.has_table(&id("accounts")?)?);
        assert!(reopened.has_index(&id("idx_accounts_handle")?)?);
        assert!(reopened.has_index(&id("idx_accounts_balance")?)?);
        assert_eq!(reopened.all_rows(&id("accounts")?)?.len(), 2);

        // Re-running identical v1..v3 on reopened DB applies 0.
        let clean_runner = MigrationRunner::from_unsorted(build_v1_v2_v3_migrations()?)?;
        let status = clean_runner.status(&reopened)?;
        assert_eq!(status.current_version, Some(3));
        assert_eq!(status.pending.len(), 0);
        let noop = clean_runner.apply_pending(&reopened)?;
        assert_eq!(noop.applied, Vec::<u64>::new());
        assert_eq!(noop.skipped, vec![1, 2, 3]);

        // Tampered v1 checksum MUST fail BEFORE executing a pending v4 migration!
        let mut tampered_migs = build_v1_v2_v3_migrations()?;
        tampered_migs[0] = Migration::from_actions(
            1,
            "create_accounts_table",
            "TAMPERED description changing CRC32 checksum",
            vec![],
        )?;
        tampered_migs.push(Migration::from_actions(
            4,
            "should_never_run",
            "Must never execute when v1 checksum drifts",
            vec![MigrationAction::CreateTable(CreateTableSpec::new(
                "should_not_exist",
                vec![DdlColumnDef::new("id", DdlColumnType::BigInt)?.primary_key()],
            )?)],
        )?);
        let tampered_runner = MigrationRunner::from_unsorted(tampered_migs)?;
        let drift_err = tampered_runner.apply_pending(&reopened);
        assert_eq!(
            drift_err.err().map(|e| e.code()),
            Some(ERR_DATA_MIGRATION_CHECKSUM_MISMATCH)
        );
        assert!(!reopened.has_table(&id("should_not_exist")?)?);

        // Failing v4 migration performs partial DDL (table + index) + row insert, then fails ->
        // MUST roll back atomically leaving zero partial table, index, row, or v4 history entry.
        let mut with_failing_v4 = build_v1_v2_v3_migrations()?;
        with_failing_v4.push(Migration::from_embedded_fn(
            4,
            "failing_v4_migration",
            "Creates temp table, index, inserts row, then violates UNIQUE handle constraint",
            |tx| {
                tx.create_table(&CreateTableSpec::new(
                    "audit_log",
                    vec![
                        DdlColumnDef::new("id", DdlColumnType::BigInt)?.primary_key(),
                        DdlColumnDef::new("event", DdlColumnType::Text)?,
                    ],
                )?)?;
                tx.create_index(&CreateIndexSpec::new(
                    "idx_audit_event",
                    "audit_log",
                    ["event"],
                )?)?;
                let _ = tx.insert(
                    &id("audit_log")?,
                    Row::new()
                        .with_column(id("id")?, 1_i64)
                        .with_column(id("event")?, "partial_event"),
                )?;
                // Trigger real UNIQUE secondary index violation on `accounts.handle` ("treasury").
                let _ = tx.insert(
                    &id("accounts")?,
                    Row::new()
                        .with_column(id("id")?, 99_i64)
                        .with_column(id("handle")?, "treasury")
                        .with_column(id("balance")?, 1_i64),
                )?;
                Ok(())
            },
        ));
        let failing_runner = MigrationRunner::from_unsorted(with_failing_v4)?;
        let v4_err = failing_runner.apply_pending(&reopened);
        assert_eq!(
            v4_err.err().map(|e| e.code()),
            Some(ERR_DATA_SCHEMA_VIOLATION)
        );

        // Verify zero partial corruption in memory!
        assert!(!reopened.has_table(&id("audit_log")?)?);
        assert!(!reopened.has_index(&id("idx_audit_event")?)?);
        assert_eq!(reopened.all_rows(&id("accounts")?)?.len(), 2);
        let post_fail_status = failing_runner.status(&reopened)?;
        assert_eq!(post_fail_status.current_version, Some(3));
        assert_eq!(post_fail_status.applied.len(), 3);
        assert_eq!(post_fail_status.pending.len(), 1);
        assert_eq!(post_fail_status.pending[0].version, 4);
    }

    // 3. Reopen once more from disk to verify zero partial v4 writes leaked to WAL.
    let final_db = EmbeddedDatabase::open(dir.path())?;
    assert!(!final_db.has_table(&id("audit_log")?)?);
    assert!(!final_db.has_index(&id("idx_audit_event")?)?);
    assert_eq!(final_db.all_rows(&id("accounts")?)?.len(), 2);
    let final_runner = MigrationRunner::from_unsorted(build_v1_v2_v3_migrations()?)?;
    assert_eq!(final_runner.status(&final_db)?.current_version, Some(3));
    Ok(())
}

#[test]
fn composite_unique_index_nulls_and_migration_name_drift_rejection() -> Result<()> {
    let db = EmbeddedDatabase::open_in_memory();
    let qb = QueryBuilder::new(SqlDialect::Postgres);

    // 1. Composite UNIQUE index (tenant_id, external_key) with NULLS DISTINCT semantics.
    db.create_table(&CreateTableSpec::new(
        "widgets",
        vec![
            DdlColumnDef::new("id", DdlColumnType::BigInt)?.primary_key(),
            DdlColumnDef::new("tenant_id", DdlColumnType::BigInt)?,
            DdlColumnDef::new("external_key", DdlColumnType::Text)?.nullable(),
        ],
    )?)?;
    db.create_index(
        &CreateIndexSpec::new(
            "idx_widgets_tenant_ext",
            "widgets",
            ["tenant_id", "external_key"],
        )?
        .unique(),
    )?;

    // Multiple (1, NULL) rows are permitted per SQL UNIQUE NULLS DISTINCT.
    for wid in [1_i64, 2_i64] {
        let _ = db.insert(
            &id("widgets")?,
            Row::new()
                .with_column(id("id")?, wid)
                .with_column(id("tenant_id")?, 1_i64)
                .with_column(id("external_key")?, ParamValue::Null),
        )?;
    }

    // (1, "k1") and (2, "k1") are distinct; duplicate (1, "k1") is rejected.
    let _ = db.insert(
        &id("widgets")?,
        Row::new()
            .with_column(id("id")?, 3_i64)
            .with_column(id("tenant_id")?, 1_i64)
            .with_column(id("external_key")?, "k1"),
    )?;
    let _ = db.insert(
        &id("widgets")?,
        Row::new()
            .with_column(id("id")?, 4_i64)
            .with_column(id("tenant_id")?, 2_i64)
            .with_column(id("external_key")?, "k1"),
    )?;
    let dup = db.insert(
        &id("widgets")?,
        Row::new()
            .with_column(id("id")?, 5_i64)
            .with_column(id("tenant_id")?, 1_i64)
            .with_column(id("external_key")?, "k1"),
    );
    assert_eq!(dup.err().map(|e| e.code()), Some(ERR_DATA_SCHEMA_VIOLATION));

    let q_comp_eq = qb
        .select(id("widgets")?)
        .where_eq(id("tenant_id")?, 1_i64)
        .where_eq(id("external_key")?, "k1");
    let plan = QueryPlan::from_select(&q_comp_eq)?;
    let explain = db.explain_select(&plan)?;
    assert_eq!(
        explain.access_path,
        AccessPath::IndexSeek {
            table: id("widgets")?,
            index_name: id("idx_widgets_tenant_ext")?,
            columns: vec![id("tenant_id")?, id("external_key")?],
        }
    );
    let (rows, stats) = db.execute_plan_with_stats(&plan)?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get_by_name("id"), Some(&ParamValue::I64(3)));
    assert_eq!(stats.rows_scanned, 1);

    // 2. MigrationRunner detects name drift even if checksum string is forced identical.
    let v1 = Migration::from_embedded_fn(1, "init_schema", "initial", |_| Ok(()));
    let original_checksum = v1.checksum().to_owned();
    let initial_runner = MigrationRunner::empty().with_migration(v1);
    assert_eq!(initial_runner.apply_pending(&db)?.applied, vec![1]);

    let renamed_v1 = Migration::from_embedded_fn(1, "renamed_schema", "initial", |_| Ok(()))
        .with_custom_checksum(original_checksum);
    let v2 = Migration::from_actions(
        2,
        "create_never_table",
        "must not execute",
        vec![MigrationAction::CreateTable(CreateTableSpec::new(
            "never_created",
            vec![DdlColumnDef::new("id", DdlColumnType::BigInt)?.primary_key()],
        )?)],
    )?;
    let drift_runner = MigrationRunner::empty()
        .with_migration(renamed_v1)
        .with_migration(v2);
    assert_eq!(
        drift_runner.apply_pending(&db).err().map(|e| e.code()),
        Some(ERR_DATA_MIGRATION_CHECKSUM_MISMATCH)
    );
    assert!(!db.has_table(&id("never_created")?)?);
    Ok(())
}
