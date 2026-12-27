//! Phase 22B integration test suite for the pure-safe CRC32 WAL storage engine,
//! atomic snapshot compaction, ACID optimistic-concurrency transactions, and
//! relational query executor in `forge-data`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_data::{
    AggregateFunction, ColumnRef, ComparisonOp, CreateTableBuilder, CreateTableSpec,
    DatabaseHealthProbe, DatabaseHealthStatus, DdlColumnDef, DdlColumnType, DefaultValue,
    ERR_DATA_CONCURRENCY_CONFLICT, ERR_DATA_INVALID_QUERY, ERR_DATA_SCHEMA_VIOLATION,
    ERR_DATA_TABLE_NOT_FOUND, ERR_DATA_WAL_CORRUPTION, EmbeddedDatabase, ForeignKeyDef, HavingExpr,
    Identifier, JoinSpec, PageRequest, ParamValue, QueryBuilder, ReferentialAction, Row,
    RowVersion, SortDirection, SqlDialect, WalRecordTag, wal,
};
use forge_foundation::{ForgeError, Result};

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
            "forge-p22b-{label}-{}-{nanos}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).map_err(|err| {
            ForgeError::new(
                forge_data::ERR_DATA_WAL_IO,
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

fn users_spec() -> Result<CreateTableSpec> {
    let builder = CreateTableBuilder::new(SqlDialect::Postgres, "users")?
        .column(DdlColumnDef::new("id", DdlColumnType::BigInt)?.primary_key())
        .column(DdlColumnDef::new("email", DdlColumnType::VarChar(64))?.unique())
        .column(DdlColumnDef::new("name", DdlColumnType::Text)?)
        .column(
            DdlColumnDef::new("tier", DdlColumnType::Text)?
                .default(DefaultValue::Text(String::from("standard"))),
        )
        .column(DdlColumnDef::new("notes", DdlColumnType::Text)?.nullable());
    CreateTableSpec::from_builder(&builder)
}

fn orders_spec(on_delete: ReferentialAction) -> Result<CreateTableSpec> {
    let builder = CreateTableBuilder::new(SqlDialect::Postgres, "orders")?
        .column(DdlColumnDef::new("id", DdlColumnType::BigInt)?.primary_key())
        .column(DdlColumnDef::new("user_id", DdlColumnType::BigInt)?.nullable())
        .column(DdlColumnDef::new("status", DdlColumnType::Text)?)
        .column(DdlColumnDef::new("amount", DdlColumnType::BigInt)?)
        .foreign_key(ForeignKeyDef::new("user_id", "users", "id")?.on_delete(on_delete));
    CreateTableSpec::from_builder(&builder)
}

#[test]
fn persistence_roundtrip_restores_schema_rows_versions_and_drop_table() -> Result<()> {
    let dir = TempDbDir::new("roundtrip")?;

    {
        let db = EmbeddedDatabase::open(dir.path())?;
        db.create_table(&users_spec()?)?;
        db.create_table(&orders_spec(ReferentialAction::Restrict)?)?;

        let mut tx = db.begin_tx()?;
        let alice = tx.insert(
            &id("users")?,
            Row::new()
                .with_column(id("id")?, 1_i64)
                .with_column(id("email")?, "alice@forge.dev")
                .with_column(id("name")?, "Alice"),
        )?;
        assert_eq!(alice.version, RowVersion::INITIAL);
        assert_eq!(
            alice.row.get_by_name("tier"),
            Some(&ParamValue::from("standard"))
        );
        assert_eq!(alice.row.get_by_name("notes"), Some(&ParamValue::Null));

        let _ = tx.insert(
            &id("users")?,
            Row::new()
                .with_column(id("id")?, 2_i64)
                .with_column(id("email")?, "bob@forge.dev")
                .with_column(id("name")?, "Bob")
                .with_column(id("tier")?, "enterprise")
                .with_column(id("notes")?, "VIP"),
        )?;

        let _ = tx.insert(
            &id("orders")?,
            Row::new()
                .with_column(id("id")?, 100_i64)
                .with_column(id("user_id")?, 1_i64)
                .with_column(id("status")?, "paid")
                .with_column(id("amount")?, 250_i64),
        )?;
        tx.commit()?;

        // Update Alice (bumps version 1 -> 2) and delete order 100.
        let modified = db.update(
            &id("users")?,
            &id("id")?,
            &ParamValue::I64(1),
            &[(id("tier")?, ParamValue::from("pro"))],
        )?;
        assert_eq!(modified, 1);
        let deleted = db.delete(&id("orders")?, &id("id")?, &ParamValue::I64(100))?;
        assert_eq!(deleted, 1);

        // Drop orders table and verify if_exists=true on missing table.
        assert!(db.drop_table(&id("orders")?, false)?);
        assert!(!db.drop_table(&id("orders")?, true)?);
    }

    // Reopen from disk and verify full state, schema, and row versions.
    let reopened = EmbeddedDatabase::open(dir.path())?;
    assert!(reopened.has_table(&id("users")?)?);
    assert!(!reopened.has_table(&id("orders")?)?);
    assert_eq!(reopened.table_spec(&id("users")?)?, Some(users_spec()?));

    let users = reopened.all_rows(&id("users")?)?;
    assert_eq!(users.len(), 2);
    assert_eq!(
        reopened.get_row_version(&id("users")?, &id("id")?, &ParamValue::I64(1))?,
        Some(RowVersion::new(2))
    );
    assert_eq!(
        reopened.get_row_version(&id("users")?, &id("id")?, &ParamValue::I64(2))?,
        Some(RowVersion::INITIAL)
    );

    let alice_rows = reopened.execute_select(
        &QueryBuilder::new(SqlDialect::Postgres)
            .select(id("users")?)
            .where_eq(id("id")?, 1_i64),
    )?;
    assert_eq!(alice_rows.len(), 1);
    assert_eq!(
        alice_rows[0].get_by_name("tier"),
        Some(&ParamValue::from("pro"))
    );
    Ok(())
}

#[test]
fn transaction_explicit_rollback_and_drop_rollback_leak_zero_mutations() -> Result<()> {
    let dir = TempDbDir::new("rollback")?;

    {
        let db = EmbeddedDatabase::open(dir.path())?;
        db.create_table(&users_spec()?)?;
        let _ = db.insert(
            &id("users")?,
            Row::new()
                .with_column(id("id")?, 1_i64)
                .with_column(id("email")?, "keep@forge.dev")
                .with_column(id("name")?, "Keeper"),
        )?;

        // Explicit rollback.
        let mut tx_explicit = db.begin_tx()?;
        let _ = tx_explicit.insert(
            &id("users")?,
            Row::new()
                .with_column(id("id")?, 2_i64)
                .with_column(id("email")?, "rolledback@forge.dev")
                .with_column(id("name")?, "Ghost"),
        )?;
        let _ = tx_explicit.update(
            &id("users")?,
            &id("id")?,
            &ParamValue::I64(1),
            &[(id("name")?, ParamValue::from("Mutated"))],
        )?;
        assert_eq!(tx_explicit.count(&id("users")?)?, 2);
        tx_explicit.rollback()?;

        // Implicit rollback via Drop without commit.
        {
            let mut tx_drop = db.begin_tx()?;
            let _ = tx_drop.delete(&id("users")?, &id("id")?, &ParamValue::I64(1))?;
            assert_eq!(tx_drop.count(&id("users")?)?, 0);
        }

        assert_eq!(db.drop_rollback_count(), 1);
        let rows = db.all_rows(&id("users")?)?;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].get_by_name("name"),
            Some(&ParamValue::from("Keeper"))
        );
    }

    // Reopen from disk and confirm zero rolled-back mutations persisted.
    let reopened = EmbeddedDatabase::open(dir.path())?;
    let rows = reopened.all_rows(&id("users")?)?;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].get_by_name("name"),
        Some(&ParamValue::from("Keeper"))
    );
    Ok(())
}

#[test]
fn row_version_optimistic_concurrency_detects_stale_updates_and_preserves_state() -> Result<()> {
    let dir = TempDbDir::new("optimistic")?;

    {
        let db = EmbeddedDatabase::open(dir.path())?;
        db.create_table(&users_spec()?)?;
        let inserted = db.insert(
            &id("users")?,
            Row::new()
                .with_column(id("id")?, 10_i64)
                .with_column(id("email")?, "occ@forge.dev")
                .with_column(id("name")?, "Initial"),
        )?;
        assert_eq!(inserted.version, RowVersion::new(1));

        // Writer A succeeds with v1 -> v2.
        let v2 = db.update_with_version(
            &id("users")?,
            &id("id")?,
            &ParamValue::I64(10),
            RowVersion::new(1),
            &[(id("name")?, ParamValue::from("WriterA"))],
        )?;
        assert_eq!(v2, RowVersion::new(2));

        // Stale Writer B still holding v1 fails deterministically without corrupting state.
        let stale_err = db.update_with_version(
            &id("users")?,
            &id("id")?,
            &ParamValue::I64(10),
            RowVersion::new(1),
            &[(id("name")?, ParamValue::from("StaleWriterB"))],
        );
        assert!(matches!(
            stale_err,
            Err(err) if err.code() == ERR_DATA_CONCURRENCY_CONFLICT
        ));

        // State remains WriterA at v2.
        let rows = db.all_rows(&id("users")?)?;
        assert_eq!(
            rows[0].get_by_name("name"),
            Some(&ParamValue::from("WriterA"))
        );
        assert_eq!(
            db.get_row_version(&id("users")?, &id("id")?, &ParamValue::I64(10))?,
            Some(RowVersion::new(2))
        );

        // Concurrent overlapping transactions: tx1 and tx2 both read v2; tx1 commits -> v3;
        // tx2 must fail on commit with ERR_DATA_CONCURRENCY_CONFLICT.
        let mut tx1 = db.begin_tx()?;
        let mut tx2 = db.begin_tx()?;
        let v3 = tx1.update_with_version(
            &id("users")?,
            &id("id")?,
            &ParamValue::I64(10),
            RowVersion::new(2),
            &[(id("name")?, ParamValue::from("Tx1Winner"))],
        )?;
        assert_eq!(v3, RowVersion::new(3));
        let _ = tx2.update_with_version(
            &id("users")?,
            &id("id")?,
            &ParamValue::I64(10),
            RowVersion::new(2),
            &[(id("name")?, ParamValue::from("Tx2Loser"))],
        )?;
        tx1.commit()?;
        let conflict = tx2.commit();
        assert!(matches!(
            conflict,
            Err(err) if err.code() == ERR_DATA_CONCURRENCY_CONFLICT
        ));
    }

    // Reopen and verify WriterA/Tx1Winner at v3 survived cleanly.
    let reopened = EmbeddedDatabase::open(dir.path())?;
    assert_eq!(
        reopened.get_row_version(&id("users")?, &id("id")?, &ParamValue::I64(10))?,
        Some(RowVersion::new(3))
    );
    let rows = reopened.all_rows(&id("users")?)?;
    assert_eq!(
        rows[0].get_by_name("name"),
        Some(&ParamValue::from("Tx1Winner"))
    );
    Ok(())
}

#[test]
fn simulated_crash_recovers_committed_discards_uncommitted_and_truncates_torn_tail() -> Result<()> {
    let dir = TempDbDir::new("torn-tail")?;
    let wal_path;

    {
        let db = EmbeddedDatabase::open(dir.path())?;
        wal_path = db.wal_path().ok_or_else(|| {
            ForgeError::new(forge_data::ERR_DATA_WAL_IO, "missing WAL path for disk db")
        })?;
        db.create_table(&users_spec()?)?;
        let _ = db.insert(
            &id("users")?,
            Row::new()
                .with_column(id("id")?, 1_i64)
                .with_column(id("email")?, "committed@forge.dev")
                .with_column(id("name")?, "CommittedUser"),
        )?;
    }

    // Simulate a crash directly on the WAL file:
    // 1. Append an uncommitted transaction (BeginTx + InsertRow, missing CommitTx).
    // 2. Append a half-written torn final frame.
    let current_replay = wal::WalFile::new(&wal_path).replay()?;
    let next_lsn = current_replay.stats.last_lsn + 1;
    let fake_tx_id = current_replay.max_tx_id + 10;

    let begin_frame = wal::encode_wal_frame(next_lsn, fake_tx_id, WalRecordTag::BeginTx, &[])?;
    let bogus_insert = wal::encode_wal_frame(
        next_lsn + 1,
        fake_tx_id,
        WalRecordTag::InsertRow,
        b"uncommitted-payload-ignored-on-recovery",
    )?;
    let torn_commit = wal::encode_wal_frame(next_lsn + 2, fake_tx_id, WalRecordTag::CommitTx, &[])?;
    let torn_prefix_len = torn_commit.len() / 2;

    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .map_err(|e| {
                ForgeError::new(forge_data::ERR_DATA_WAL_IO, format!("open WAL append: {e}"))
            })?;
        f.write_all(&begin_frame).map_err(|e| {
            ForgeError::new(forge_data::ERR_DATA_WAL_IO, format!("write begin: {e}"))
        })?;
        f.write_all(&bogus_insert).map_err(|e| {
            ForgeError::new(forge_data::ERR_DATA_WAL_IO, format!("write insert: {e}"))
        })?;
        f.write_all(&torn_commit[..torn_prefix_len]).map_err(|e| {
            ForgeError::new(forge_data::ERR_DATA_WAL_IO, format!("write torn tail: {e}"))
        })?;
        f.sync_data().map_err(|e| {
            ForgeError::new(forge_data::ERR_DATA_WAL_IO, format!("sync crash tail: {e}"))
        })?;
    }

    // Reopen must recover committed tx, discard uncommitted tx, truncate torn tail,
    // and accept new commits cleanly.
    {
        let recovered = EmbeddedDatabase::open(dir.path())?;
        let stats = recovered.recovery_stats();
        assert_eq!(stats.committed_txs, 2); // create_table + insert(id=1)
        assert_eq!(stats.discarded_uncommitted_txs, 1);
        assert_eq!(
            stats.truncated_tail_bytes,
            u64::try_from(torn_prefix_len).unwrap_or(0)
        );

        let rows = recovered.all_rows(&id("users")?)?;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].get_by_name("name"),
            Some(&ParamValue::from("CommittedUser"))
        );

        // Append a post-recovery commit.
        let _ = recovered.insert(
            &id("users")?,
            Row::new()
                .with_column(id("id")?, 2_i64)
                .with_column(id("email")?, "after@forge.dev")
                .with_column(id("name")?, "PostRecovery"),
        )?;
    }

    // Also test a full-length corrupted final frame (CRC mismatch at EOF).
    {
        let replay = wal::WalFile::new(&wal_path).replay()?;
        let mut corrupt_tail = wal::encode_wal_frame(
            replay.stats.last_lsn + 1,
            replay.max_tx_id + 1,
            WalRecordTag::BeginTx,
            b"tail",
        )?;
        let last_idx = corrupt_tail.len() - 1;
        corrupt_tail[last_idx] ^= 0xFF;
        let mut f = OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .map_err(|e| {
                ForgeError::new(forge_data::ERR_DATA_WAL_IO, format!("open WAL append: {e}"))
            })?;
        f.write_all(&corrupt_tail).map_err(|e| {
            ForgeError::new(
                forge_data::ERR_DATA_WAL_IO,
                format!("write bad crc tail: {e}"),
            )
        })?;
    }

    let final_db = EmbeddedDatabase::open(dir.path())?;
    assert!(final_db.recovery_stats().truncated_tail_bytes > 0);
    assert_eq!(final_db.all_rows(&id("users")?)?.len(), 2);
    Ok(())
}

#[test]
fn mid_log_corruption_fails_with_structured_checksum_error() -> Result<()> {
    let dir = TempDbDir::new("midlog-corrupt")?;
    let wal_path;

    {
        let db = EmbeddedDatabase::open(dir.path())?;
        wal_path = db
            .wal_path()
            .ok_or_else(|| ForgeError::new(forge_data::ERR_DATA_WAL_IO, "missing WAL path"))?;
        db.create_table(&users_spec()?)?;
        for i in 1_i64..=4 {
            let _ = db.insert(
                &id("users")?,
                Row::new()
                    .with_column(id("id")?, i)
                    .with_column(id("email")?, format!("user{i}@forge.dev"))
                    .with_column(id("name")?, format!("User{i}")),
            )?;
        }
    }

    let original = fs::read(&wal_path)
        .map_err(|e| ForgeError::new(forge_data::ERR_DATA_WAL_IO, format!("read WAL: {e}")))?;

    // 1. Flip a byte inside an earlier committed frame's body/header (well before EOF).
    let mut corrupted = original.clone();
    corrupted[20] ^= 0x42;
    fs::write(&wal_path, &corrupted).map_err(|e| {
        ForgeError::new(
            forge_data::ERR_DATA_WAL_IO,
            format!("write corrupt WAL: {e}"),
        )
    })?;

    let err = EmbeddedDatabase::open(dir.path()).err();
    assert!(matches!(err, Some(e) if e.code() == ERR_DATA_WAL_CORRUPTION));

    // 2. Flip a byte inside an earlier frame's length prefix so it overshoots EOF.
    let mut corrupted_len = original;
    corrupted_len[9] ^= 0x0F; // high byte of frame 1's u32 body_len at offset 6..10
    fs::write(&wal_path, &corrupted_len).map_err(|e| {
        ForgeError::new(
            forge_data::ERR_DATA_WAL_IO,
            format!("write corrupt len WAL: {e}"),
        )
    })?;

    let err2 = EmbeddedDatabase::open(dir.path()).err();
    assert!(matches!(err2, Some(e) if e.code() == ERR_DATA_WAL_CORRUPTION));
    Ok(())
}

#[test]
fn checkpoint_compacts_wal_and_recovers_snapshot_plus_post_checkpoint_delta() -> Result<()> {
    let dir = TempDbDir::new("checkpoint")?;

    {
        let db = EmbeddedDatabase::open(dir.path())?;
        db.create_table(&users_spec()?)?;

        for i in 1_i64..=60 {
            let _ = db.insert(
                &id("users")?,
                Row::new()
                    .with_column(id("id")?, i)
                    .with_column(id("email")?, format!("u{i}@forge.dev"))
                    .with_column(id("name")?, format!("User {i}")),
            )?;
        }
        for i in 1_i64..=30 {
            let _ = db.update(
                &id("users")?,
                &id("id")?,
                &ParamValue::I64(i),
                &[(id("tier")?, ParamValue::from("pro"))],
            )?;
        }
        for i in 41_i64..=60 {
            let _ = db.delete(&id("users")?, &id("id")?, &ParamValue::I64(i))?;
        }

        let stats = db.checkpoint()?;
        assert_eq!(stats.tables, 1);
        assert_eq!(stats.rows, 40);
        assert!(stats.snapshot_bytes > 0);
        assert!(
            stats.wal_bytes_after < stats.wal_bytes_before,
            "expected compacted WAL ({}) to be smaller than pre-checkpoint WAL ({})",
            stats.wal_bytes_after,
            stats.wal_bytes_before
        );

        // Append post-checkpoint commits: 2 inserts, 1 update, 1 delete.
        let _ = db.insert(
            &id("users")?,
            Row::new()
                .with_column(id("id")?, 101_i64)
                .with_column(id("email")?, "delta1@forge.dev")
                .with_column(id("name")?, "Delta One"),
        )?;
        let _ = db.insert(
            &id("users")?,
            Row::new()
                .with_column(id("id")?, 102_i64)
                .with_column(id("email")?, "delta2@forge.dev")
                .with_column(id("name")?, "Delta Two"),
        )?;
        let _ = db.update(
            &id("users")?,
            &id("id")?,
            &ParamValue::I64(1),
            &[(id("name")?, ParamValue::from("User 1 PostCP"))],
        )?;
        let _ = db.delete(&id("users")?, &id("id")?, &ParamValue::I64(2))?;
    }

    // Reopen and verify snapshot + post-checkpoint delta restored identically.
    let reopened = EmbeddedDatabase::open(dir.path())?;
    let rec = reopened.recovery_stats();
    assert!(rec.replayed_from_snapshot);
    assert_eq!(rec.committed_txs, 4);

    let all = reopened.all_rows(&id("users")?)?;
    assert_eq!(all.len(), 41); // 40 - 1 deleted + 2 inserted

    let user1 = reopened.execute_select(
        &QueryBuilder::new(SqlDialect::Postgres)
            .select(id("users")?)
            .where_eq(id("id")?, 1_i64),
    )?;
    assert_eq!(user1.len(), 1);
    assert_eq!(
        user1[0].get_by_name("name"),
        Some(&ParamValue::from("User 1 PostCP"))
    );
    assert_eq!(
        reopened.get_row_version(&id("users")?, &id("id")?, &ParamValue::I64(1))?,
        Some(RowVersion::new(3)) // initial v1 + pre-cp update v2 + post-cp update v3
    );

    let delta = reopened.execute_select(
        &QueryBuilder::new(SqlDialect::Postgres)
            .select(id("users")?)
            .where_gte(id("id")?, 100_i64)
            .order_by(id("id")?, SortDirection::Asc),
    )?;
    assert_eq!(delta.len(), 2);
    assert_eq!(
        delta[0].get_by_name("name"),
        Some(&ParamValue::from("Delta One"))
    );
    assert_eq!(
        delta[1].get_by_name("name"),
        Some(&ParamValue::from("Delta Two"))
    );
    Ok(())
}

fn seed_relational_fixture() -> Result<EmbeddedDatabase> {
    let db = EmbeddedDatabase::open_in_memory();
    db.create_table(&users_spec()?)?;
    db.create_table(&orders_spec(ReferentialAction::Restrict)?)?;

    // Insert 4 users across 3 tiers (two have NULL notes; Dan has zero orders).
    let mut tx = db.begin_tx()?;
    for (uid, email, name, tier, notes) in [
        (1_i64, "a@x.dev", "Alice", "enterprise", Some("acct-1")),
        (2_i64, "b@x.dev", "Bob", "enterprise", None),
        (3_i64, "c@x.dev", "Cara", "pro", Some("acct-3")),
        (4_i64, "d@x.dev", "Dan", "free", None),
    ] {
        let mut row = Row::new()
            .with_column(id("id")?, uid)
            .with_column(id("email")?, email)
            .with_column(id("name")?, name)
            .with_column(id("tier")?, tier);
        if let Some(n) = notes {
            row.insert(id("notes")?, n);
        }
        let _ = tx.insert(&id("users")?, row)?;
    }

    for (oid, uid, status, amount) in [
        (10_i64, 1_i64, "paid", 300_i64),
        (11_i64, 1_i64, "shipped", 200_i64),
        (12_i64, 1_i64, "cancelled", 999_i64),
        (13_i64, 2_i64, "paid", 400_i64),
        (14_i64, 3_i64, "paid", 150_i64),
        (15_i64, 3_i64, "shipped", 50_i64),
    ] {
        let _ = tx.insert(
            &id("orders")?,
            Row::new()
                .with_column(id("id")?, oid)
                .with_column(id("user_id")?, uid)
                .with_column(id("status")?, status)
                .with_column(id("amount")?, amount),
        )?;
    }
    tx.commit()?;
    Ok(db)
}

#[test]
fn relational_execution_inner_join_where_in_group_by_aggregates_and_having() -> Result<()> {
    let db = seed_relational_fixture()?;
    let qb = QueryBuilder::new(SqlDialect::Postgres);

    let agg_query = qb
        .select(id("users")?)
        .from_alias(id("u")?)
        .column(ColumnRef::qualified(id("u")?, id("tier")?))
        .select_count_all(Some(id("order_count")?))
        .select_aggregate(
            AggregateFunction::Sum,
            (id("o")?, id("amount")?),
            Some(id("total_amount")?),
        )
        .select_aggregate(
            AggregateFunction::Avg,
            (id("o")?, id("amount")?),
            Some(id("avg_amount")?),
        )
        .select_aggregate(
            AggregateFunction::Min,
            (id("o")?, id("amount")?),
            Some(id("min_amount")?),
        )
        .select_aggregate(
            AggregateFunction::Max,
            (id("o")?, id("amount")?),
            Some(id("max_amount")?),
        )
        .inner_join(
            id("orders")?,
            Some(id("o")?),
            (id("u")?, id("id")?),
            (id("o")?, id("user_id")?),
        )
        .where_in(
            (id("o")?, id("status")?),
            [ParamValue::from("paid"), ParamValue::from("shipped")],
        )
        .group_by_column(ColumnRef::qualified(id("u")?, id("tier")?))
        .having(
            HavingExpr::sum((id("o")?, id("amount")?)),
            ComparisonOp::Gte,
            200_i64,
        )
        .order_by(id("total_amount")?, SortDirection::Desc);

    let agg_rows = db.execute_select(&agg_query)?;
    assert_eq!(agg_rows.len(), 2);

    // enterprise: orders 10 (300), 11 (200), 13 (400) -> count=3, sum=900, avg=300.0, min=200, max=400
    assert_eq!(
        agg_rows[0].get_by_name("tier"),
        Some(&ParamValue::from("enterprise"))
    );
    assert_eq!(
        agg_rows[0].get_by_name("order_count"),
        Some(&ParamValue::I64(3))
    );
    assert_eq!(
        agg_rows[0].get_by_name("total_amount"),
        Some(&ParamValue::I64(900))
    );
    assert_eq!(
        agg_rows[0].get_by_name("avg_amount"),
        Some(&ParamValue::F64(300.0))
    );
    assert_eq!(
        agg_rows[0].get_by_name("min_amount"),
        Some(&ParamValue::I64(200))
    );
    assert_eq!(
        agg_rows[0].get_by_name("max_amount"),
        Some(&ParamValue::I64(400))
    );

    // pro: orders 14 (150), 15 (50) -> count=2, sum=200, avg=100.0, min=50, max=150
    assert_eq!(
        agg_rows[1].get_by_name("tier"),
        Some(&ParamValue::from("pro"))
    );
    assert_eq!(
        agg_rows[1].get_by_name("order_count"),
        Some(&ParamValue::I64(2))
    );
    assert_eq!(
        agg_rows[1].get_by_name("total_amount"),
        Some(&ParamValue::I64(200))
    );
    assert_eq!(
        agg_rows[1].get_by_name("avg_amount"),
        Some(&ParamValue::F64(100.0))
    );
    assert_eq!(
        agg_rows[1].get_by_name("min_amount"),
        Some(&ParamValue::I64(50))
    );
    assert_eq!(
        agg_rows[1].get_by_name("max_amount"),
        Some(&ParamValue::I64(150))
    );
    Ok(())
}

#[test]
fn relational_execution_left_join_null_ordering_and_limit_offset_pagination() -> Result<()> {
    let db = seed_relational_fixture()?;
    let qb = QueryBuilder::new(SqlDialect::Postgres);

    // LEFT JOIN preserves Dan (user 4) with NULL order columns; WHERE IS NULL isolates Dan.
    let left_join_nulls = qb
        .select(id("users")?)
        .from_alias(id("u")?)
        .column_as((id("u")?, id("name")?), id("user_name")?)
        .column_as((id("o")?, id("id")?), id("order_id")?)
        .join(
            JoinSpec::left(id("orders")?)
                .alias(id("o")?)
                .on((id("u")?, id("id")?), (id("o")?, id("user_id")?)),
        )
        .where_is_null((id("o")?, id("id")?));
    let unmatched = db.execute_select(&left_join_nulls)?;
    assert_eq!(unmatched.len(), 1);
    assert_eq!(
        unmatched[0].get_by_name("user_name"),
        Some(&ParamValue::from("Dan"))
    );
    assert_eq!(
        unmatched[0].get_by_name("order_id"),
        Some(&ParamValue::Null)
    );

    // Multi-column ORDER BY with deterministic NULL ordering (NULL first in ASC, tie-break id DESC).
    let ordered_nulls = qb
        .select(id("users")?)
        .columns([id("id")?, id("notes")?])
        .order_by(id("notes")?, SortDirection::Asc)
        .order_by(id("id")?, SortDirection::Desc);
    let ordered = db.execute_select(&ordered_nulls)?;
    assert_eq!(ordered.len(), 4);
    assert_eq!(ordered[0].get_by_name("id"), Some(&ParamValue::I64(4)));
    assert_eq!(ordered[1].get_by_name("id"), Some(&ParamValue::I64(2)));
    assert_eq!(ordered[2].get_by_name("id"), Some(&ParamValue::I64(1)));
    assert_eq!(ordered[3].get_by_name("id"), Some(&ParamValue::I64(3)));

    // WHERE IS NOT NULL, >=, <=, and LIMIT/OFFSET pagination via PageRequest.
    let paged = qb
        .select(id("users")?)
        .column(id("id")?)
        .where_is_not_null(id("notes")?)
        .where_gte(id("id")?, 1_i64)
        .where_lte(id("id")?, 3_i64)
        .order_by(id("id")?, SortDirection::Asc)
        .paginate(&PageRequest::offset(1, 1)?)?;
    let page_rows = db.execute_select(&paged)?;
    assert_eq!(page_rows.len(), 1);
    assert_eq!(page_rows[0].get_by_name("id"), Some(&ParamValue::I64(3)));

    // Empty WHERE IN is rejected with ERR_DATA_INVALID_QUERY.
    let empty_in = qb
        .select(id("users")?)
        .where_in(id("id")?, Vec::<ParamValue>::new());
    assert!(matches!(
        db.execute_select(&empty_in),
        Err(e) if e.code() == ERR_DATA_INVALID_QUERY
    ));
    Ok(())
}

#[test]
fn composite_primary_key_unique_nulls_and_on_delete_set_null() -> Result<()> {
    let db = EmbeddedDatabase::open_in_memory();

    let memberships = CreateTableBuilder::new(SqlDialect::Postgres, "memberships")?
        .column(DdlColumnDef::new("tenant_id", DdlColumnType::BigInt)?)
        .column(DdlColumnDef::new("user_id", DdlColumnType::BigInt)?)
        .column(
            DdlColumnDef::new("badge", DdlColumnType::Text)?
                .nullable()
                .unique(),
        )
        .primary_key(["tenant_id", "user_id"])?;
    db.create_table(&CreateTableSpec::from_builder(&memberships)?)?;

    // Multiple NULLs are allowed in a UNIQUE column, while duplicate composite PKs are rejected.
    let _ = db.insert(
        &id("memberships")?,
        Row::new()
            .with_column(id("tenant_id")?, 1_i64)
            .with_column(id("user_id")?, 10_i64),
    )?;
    let _ = db.insert(
        &id("memberships")?,
        Row::new()
            .with_column(id("tenant_id")?, 1_i64)
            .with_column(id("user_id")?, 11_i64),
    )?;
    let dup_composite = db.insert(
        &id("memberships")?,
        Row::new()
            .with_column(id("tenant_id")?, 1_i64)
            .with_column(id("user_id")?, 10_i64),
    );
    assert!(matches!(
        dup_composite,
        Err(e) if e.code() == ERR_DATA_SCHEMA_VIOLATION
    ));

    // ON DELETE SET NULL clears nullable FK column on child rows when parent is deleted.
    db.create_table(&users_spec()?)?;
    db.create_table(&orders_spec(ReferentialAction::SetNull)?)?;
    let _ = db.insert(
        &id("users")?,
        Row::new()
            .with_column(id("id")?, 7_i64)
            .with_column(id("email")?, "setnull@forge.dev")
            .with_column(id("name")?, "Parent"),
    )?;
    let _ = db.insert(
        &id("orders")?,
        Row::new()
            .with_column(id("id")?, 70_i64)
            .with_column(id("user_id")?, 7_i64)
            .with_column(id("status")?, "paid")
            .with_column(id("amount")?, 42_i64),
    )?;
    assert_eq!(
        db.delete(&id("users")?, &id("id")?, &ParamValue::I64(7))?,
        1
    );
    let orders = db.all_rows(&id("orders")?)?;
    assert_eq!(orders.len(), 1);
    assert_eq!(orders[0].get_by_name("user_id"), Some(&ParamValue::Null));
    Ok(())
}

#[test]
fn snapshot_corruption_fails_open_with_checksum_error() -> Result<()> {
    let dir = TempDbDir::new("snap-corrupt")?;
    let snap_path;

    {
        let db = EmbeddedDatabase::open(dir.path())?;
        snap_path = db
            .snapshot_path()
            .ok_or_else(|| ForgeError::new(forge_data::ERR_DATA_WAL_IO, "missing snapshot path"))?;
        db.create_table(&users_spec()?)?;
        let _ = db.insert(
            &id("users")?,
            Row::new()
                .with_column(id("id")?, 1_i64)
                .with_column(id("email")?, "snap@forge.dev")
                .with_column(id("name")?, "SnapUser"),
        )?;
        let _ = db.checkpoint()?;
    }

    let mut snap_bytes = fs::read(&snap_path)
        .map_err(|e| ForgeError::new(forge_data::ERR_DATA_WAL_IO, format!("read snapshot: {e}")))?;
    let flip_idx = snap_bytes.len() - 6;
    snap_bytes[flip_idx] ^= 0xAA;
    fs::write(&snap_path, &snap_bytes).map_err(|e| {
        ForgeError::new(forge_data::ERR_DATA_WAL_IO, format!("write snapshot: {e}"))
    })?;

    let err = EmbeddedDatabase::open(dir.path()).err();
    assert!(matches!(err, Some(e) if e.code() == ERR_DATA_WAL_CORRUPTION));
    Ok(())
}

#[test]
fn schema_constraints_pk_unique_not_null_fk_and_referential_actions() -> Result<()> {
    let db = EmbeddedDatabase::open_in_memory();
    db.create_table(&users_spec()?)?;
    db.create_table(&orders_spec(ReferentialAction::Restrict)?)?;

    let _ = db.insert(
        &id("users")?,
        Row::new()
            .with_column(id("id")?, 1_i64)
            .with_column(id("email")?, "u1@forge.dev")
            .with_column(id("name")?, "Alice"),
    )?;

    // Duplicate PRIMARY KEY -> ERR_DATA_SCHEMA_VIOLATION.
    let dup_pk = db.insert(
        &id("users")?,
        Row::new()
            .with_column(id("id")?, 1_i64)
            .with_column(id("email")?, "other@forge.dev")
            .with_column(id("name")?, "Dup"),
    );
    assert!(matches!(dup_pk, Err(e) if e.code() == ERR_DATA_SCHEMA_VIOLATION));

    // Duplicate UNIQUE email -> ERR_DATA_SCHEMA_VIOLATION.
    let dup_unique = db.insert(
        &id("users")?,
        Row::new()
            .with_column(id("id")?, 2_i64)
            .with_column(id("email")?, "u1@forge.dev")
            .with_column(id("name")?, "DupEmail"),
    );
    assert!(matches!(dup_unique, Err(e) if e.code() == ERR_DATA_SCHEMA_VIOLATION));

    // NOT NULL violation (missing required `name`).
    let null_err = db.insert(
        &id("users")?,
        Row::new()
            .with_column(id("id")?, 3_i64)
            .with_column(id("email")?, "u3@forge.dev"),
    );
    assert!(matches!(null_err, Err(e) if e.code() == ERR_DATA_SCHEMA_VIOLATION));

    // VarChar(64) overflow violation.
    let varchar_err = db.insert(
        &id("users")?,
        Row::new()
            .with_column(id("id")?, 4_i64)
            .with_column(id("email")?, "a".repeat(65))
            .with_column(id("name")?, "LongEmail"),
    );
    assert!(matches!(varchar_err, Err(e) if e.code() == ERR_DATA_SCHEMA_VIOLATION));

    // FOREIGN KEY violation inserting order for non-existent user 999.
    let fk_insert_err = db.insert(
        &id("orders")?,
        Row::new()
            .with_column(id("id")?, 1_i64)
            .with_column(id("user_id")?, 999_i64)
            .with_column(id("status")?, "paid")
            .with_column(id("amount")?, 100_i64),
    );
    assert!(matches!(fk_insert_err, Err(e) if e.code() == ERR_DATA_SCHEMA_VIOLATION));

    // Valid order inserted; RESTRICT blocks deleting parent user 1.
    let _ = db.insert(
        &id("orders")?,
        Row::new()
            .with_column(id("id")?, 1_i64)
            .with_column(id("user_id")?, 1_i64)
            .with_column(id("status")?, "paid")
            .with_column(id("amount")?, 100_i64),
    )?;
    let restrict_del = db.delete(&id("users")?, &id("id")?, &ParamValue::I64(1));
    assert!(matches!(restrict_del, Err(e) if e.code() == ERR_DATA_SCHEMA_VIOLATION));

    // Dropping referenced parent table is also rejected until child table is dropped.
    let drop_parent = db.drop_table(&id("users")?, false);
    assert!(matches!(drop_parent, Err(e) if e.code() == ERR_DATA_SCHEMA_VIOLATION));

    // Test ON DELETE CASCADE on a separate database.
    let cascade_db = EmbeddedDatabase::open_in_memory();
    cascade_db.create_table(&users_spec()?)?;
    cascade_db.create_table(&orders_spec(ReferentialAction::Cascade)?)?;
    let _ = cascade_db.insert(
        &id("users")?,
        Row::new()
            .with_column(id("id")?, 1_i64)
            .with_column(id("email")?, "cas@forge.dev")
            .with_column(id("name")?, "CascadeUser"),
    )?;
    let _ = cascade_db.insert(
        &id("orders")?,
        Row::new()
            .with_column(id("id")?, 10_i64)
            .with_column(id("user_id")?, 1_i64)
            .with_column(id("status")?, "paid")
            .with_column(id("amount")?, 50_i64),
    )?;
    assert_eq!(
        cascade_db.delete(&id("users")?, &id("id")?, &ParamValue::I64(1))?,
        1
    );
    assert_eq!(cascade_db.all_rows(&id("orders")?)?.len(), 0);

    // Missing table query returns ERR_DATA_TABLE_NOT_FOUND.
    let missing = db.all_rows(&id("does_not_exist")?);
    assert!(matches!(missing, Err(e) if e.code() == ERR_DATA_TABLE_NOT_FOUND));
    Ok(())
}

#[test]
fn health_probe_and_multithreaded_serialized_commits_work_cleanly() -> Result<()> {
    let dir = TempDbDir::new("threaded-health")?;
    let db = Arc::new(EmbeddedDatabase::open(dir.path())?);
    db.create_table(&users_spec()?)?;

    // Direct EmbeddedDatabase::health_probe() and DataStore DatabaseHealthProbe<EmbeddedDatabase>.
    let direct_report = db.health_probe("embedded-primary");
    assert_eq!(direct_report.status, DatabaseHealthStatus::Healthy);
    assert!(direct_report.detail.contains("durable-wal"));

    let probe = DatabaseHealthProbe::new("embedded-ds-probe", Arc::clone(&db))
        .with_required_table(id("users")?);
    let report = probe.check_result()?;
    assert_eq!(report.status, DatabaseHealthStatus::Healthy);

    // Spawn 4 worker threads performing serialized durable inserts.
    let mut handles = Vec::new();
    for worker in 0_i64..4 {
        let db_clone = Arc::clone(&db);
        let handle = thread::spawn(move || -> Result<()> {
            let users_id = Identifier::new("users")?;
            let id_col = Identifier::new("id")?;
            let email_col = Identifier::new("email")?;
            let name_col = Identifier::new("name")?;
            for item in 0_i64..5 {
                let row_id = worker * 100 + item + 1;
                let _ = db_clone.insert(
                    &users_id,
                    Row::new()
                        .with_column(id_col.clone(), row_id)
                        .with_column(email_col.clone(), format!("w{worker}-{item}@forge.dev"))
                        .with_column(name_col.clone(), format!("Worker {worker} Item {item}")),
                )?;
            }
            Ok(())
        });
        handles.push(handle);
    }

    for handle in handles {
        let joined = handle.join().map_err(|_| {
            ForgeError::new(forge_data::ERR_DATA_TX_CONFLICT, "worker thread panicked")
        })?;
        joined?;
    }

    assert_eq!(db.all_rows(&id("users")?)?.len(), 20);
    drop(db);

    // Reopen from disk and confirm all 20 concurrent commits survived durably.
    let reopened = EmbeddedDatabase::open(dir.path())?;
    assert_eq!(reopened.all_rows(&id("users")?)?.len(), 20);
    Ok(())
}
