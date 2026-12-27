//! Phase 29A integration tests for `frameworks/forge-data`:
//! - `UPSERT` (`ON CONFLICT DO NOTHING / DO UPDATE`) on `PRIMARY KEY` and `UNIQUE` secondary index
//! - Nested transactional `SAVEPOINT` / `ROLLBACK TO SAVEPOINT` / `RELEASE SAVEPOINT`
//! - Pure-safe Okapi BM25 Full-Text Search (FTS) across ACID mutations, WAL replay, and checkpoint reopen

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_data::{
    AccessPath, ConflictAction, ConflictTarget, CreateIndexSpec, CreateTableBuilder,
    CreateTableSpec, DdlColumnDef, DdlColumnType, ERR_DATA_INDEX_EXISTS, ERR_DATA_INDEX_NOT_FOUND,
    ERR_DATA_INVALID_IDENTIFIER, ERR_DATA_SAVEPOINT_NOT_FOUND, ERR_DATA_SCHEMA_VIOLATION,
    ERR_DATA_WAL_IO, EmbeddedDatabase, ForeignKeyDef, FtsIndexSpec, FtsSearchOptions, FtsTokenizer,
    Identifier, ParamValue, QueryBuilder, QueryPlan, ReferentialAction, Row, RowVersion,
    SqlDialect, UpsertOutcome,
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
            "forge-p29a-{label}-{}-{nanos}-{id}",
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

fn teams_spec() -> Result<CreateTableSpec> {
    let builder = CreateTableBuilder::new(SqlDialect::Postgres, "teams")?
        .column(DdlColumnDef::new("id", DdlColumnType::BigInt)?.primary_key())
        .column(DdlColumnDef::new("name", DdlColumnType::Text)?);
    CreateTableSpec::from_builder(&builder)
}

fn articles_spec() -> Result<CreateTableSpec> {
    let builder = CreateTableBuilder::new(SqlDialect::Postgres, "articles")?
        .column(DdlColumnDef::new("id", DdlColumnType::BigInt)?.primary_key())
        .column(DdlColumnDef::new("slug", DdlColumnType::Text)?)
        .column(DdlColumnDef::new("team_id", DdlColumnType::BigInt)?)
        .column(DdlColumnDef::new("title", DdlColumnType::Text)?)
        .column(DdlColumnDef::new("body", DdlColumnType::Text)?)
        .column(DdlColumnDef::new("tag", DdlColumnType::Text)?)
        .foreign_key(
            ForeignKeyDef::new("team_id", "teams", "id")?.on_delete(ReferentialAction::Restrict),
        );
    CreateTableSpec::from_builder(&builder)
}

fn article_row(
    article_id: i64,
    slug: &str,
    team_id: i64,
    title: &str,
    body: &str,
    tag: &str,
) -> Result<Row> {
    Ok(Row::new()
        .with_column(id("id")?, article_id)
        .with_column(id("slug")?, slug)
        .with_column(id("team_id")?, team_id)
        .with_column(id("title")?, title)
        .with_column(id("body")?, body)
        .with_column(id("tag")?, tag))
}

#[test]
#[allow(clippy::too_many_lines)]
fn upsert_on_primary_key_and_unique_index_survives_checkpoint_and_reopen() -> Result<()> {
    let dir = TempDbDir::new("upsert-pk-unique")?;
    let qb = QueryBuilder::new(SqlDialect::Postgres);

    let idx_slug = CreateIndexSpec::new("idx_articles_slug", "articles", ["slug"])?.unique();
    let idx_tag = CreateIndexSpec::new("idx_articles_tag", "articles", ["tag"])?;
    let fts_articles = FtsIndexSpec::new("fts_articles_text", "articles", ["title", "body"])?
        .with_tokenizer(FtsTokenizer::english());

    {
        let db = EmbeddedDatabase::open(dir.path())?;
        db.create_table(&teams_spec()?)?;
        db.create_table(&articles_spec()?)?;
        db.create_index(&idx_slug)?;
        db.create_index(&idx_tag)?;
        db.create_fts_index(&fts_articles)?;

        let _ = db.insert(
            &id("teams")?,
            Row::new()
                .with_column(id("id")?, 1_i64)
                .with_column(id("name")?, "Core"),
        )?;
        let _ = db.insert(
            &id("teams")?,
            Row::new()
                .with_column(id("id")?, 2_i64)
                .with_column(id("name")?, "Platform"),
        )?;

        // 1. Fresh UPSERT inserts cleanly.
        let outcome = db.upsert(
            &id("articles")?,
            article_row(
                10,
                "wal-engine",
                1,
                "Durable WAL",
                "Crash safe write ahead log",
                "storage",
            )?,
            &ConflictTarget::PrimaryKey,
            &ConflictAction::DoUpdate(vec!["title".to_owned(), "tag".to_owned()]),
        )?;
        assert_eq!(outcome, UpsertOutcome::Inserted);
        assert_eq!(
            db.get_row_version(&id("articles")?, &id("id")?, &ParamValue::I64(10))?,
            Some(RowVersion::INITIAL)
        );

        // 2. UPSERT on PK with DoNothing ignores conflicting row and preserves RowVersion.
        let ignored = db.upsert(
            &id("articles")?,
            article_row(
                10,
                "ignored-slug",
                1,
                "Should Not Overwrite",
                "Ignored body",
                "ignored",
            )?,
            &ConflictTarget::PrimaryKey,
            &ConflictAction::DoNothing,
        )?;
        assert_eq!(ignored, UpsertOutcome::Ignored);
        assert_eq!(
            db.get_row_version(&id("articles")?, &id("id")?, &ParamValue::I64(10))?,
            Some(RowVersion::INITIAL)
        );

        // 3. UPSERT on PK with DoUpdate updates only listed columns, bumps RowVersion,
        //    and refreshes secondary & FTS indexes atomically.
        let updated = db.upsert(
            &id("articles")?,
            article_row(
                10,
                "wal-engine-v2",
                2,
                "Durable WAL & Savepoints",
                "UNTOUCHED_BODY_VALUE",
                "transactions",
            )?,
            &ConflictTarget::PrimaryKey,
            &ConflictAction::DoUpdate(vec![
                "title".to_owned(),
                "tag".to_owned(),
                "slug".to_owned(),
            ]),
        )?;
        assert_eq!(updated, UpsertOutcome::Updated);
        assert_eq!(
            db.get_row_version(&id("articles")?, &id("id")?, &ParamValue::I64(10))?,
            Some(RowVersion::new(2))
        );

        // Verify untouched columns (`team_id`, `body`) stayed original while updated columns changed.
        let by_new_slug = qb
            .select(id("articles")?)
            .where_eq(id("slug")?, "wal-engine-v2");
        let explain = db.explain_select(&QueryPlan::from_select(&by_new_slug)?)?;
        assert_eq!(
            explain.access_path,
            AccessPath::IndexSeek {
                table: id("articles")?,
                index_name: id("idx_articles_slug")?,
                columns: vec![id("slug")?],
            }
        );
        let rows = db.execute_select(&by_new_slug)?;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].get_by_name("title"),
            Some(&ParamValue::Text("Durable WAL & Savepoints".to_owned()))
        );
        assert_eq!(
            rows[0].get_by_name("body"),
            Some(&ParamValue::Text("Crash safe write ahead log".to_owned()))
        );
        assert_eq!(rows[0].get_by_name("team_id"), Some(&ParamValue::I64(1)));
        assert_eq!(
            rows[0].get_by_name("tag"),
            Some(&ParamValue::Text("transactions".to_owned()))
        );

        // Old secondary index entry ("storage") must be gone; new entry ("transactions") must match.
        let old_tag_rows =
            db.execute_select(&qb.select(id("articles")?).where_eq(id("tag")?, "storage"))?;
        assert_eq!(old_tag_rows.len(), 0);
        let new_tag_rows = db.execute_select(
            &qb.select(id("articles")?)
                .where_eq(id("tag")?, "transactions"),
        )?;
        assert_eq!(new_tag_rows.len(), 1);

        // 4. UPSERT targeting UNIQUE secondary index (`idx_articles_slug`) detects conflict
        //    even when incoming PK differs, updates only specified columns, and bumps version to 3.
        let unique_updated = db.upsert(
            &id("articles")?,
            article_row(
                999,
                "wal-engine-v2",
                2,
                "Should Not Change Title",
                "Crash safe write ahead log with BM25 search",
                "fts",
            )?,
            &ConflictTarget::UniqueIndex(id("idx_articles_slug")?),
            &ConflictAction::DoUpdate(vec!["body".to_owned(), "tag".to_owned()]),
        )?;
        assert_eq!(unique_updated, UpsertOutcome::Updated);
        assert_eq!(
            db.get_row_version(&id("articles")?, &id("id")?, &ParamValue::I64(10))?,
            Some(RowVersion::new(3))
        );

        // 5. UPSERT violating FK on DoUpdate fails atomically without mutating state or version.
        let bad_fk = db.upsert(
            &id("articles")?,
            article_row(10, "wal-engine-v2", 999, "Bad FK", "Bad", "bad")?,
            &ConflictTarget::Columns(vec![id("slug")?]),
            &ConflictAction::DoUpdate(vec!["team_id".to_owned()]),
        );
        assert_eq!(
            bad_fk.err().map(|e| e.code()),
            Some(ERR_DATA_SCHEMA_VIOLATION)
        );
        assert_eq!(
            db.get_row_version(&id("articles")?, &id("id")?, &ParamValue::I64(10))?,
            Some(RowVersion::new(3))
        );

        // 6. Insert a second row via UPSERT on UniqueIndex (no conflict) and checkpoint.
        let second = db.upsert(
            &id("articles")?,
            article_row(
                20,
                "otlp-telemetry",
                2,
                "OTLP Exporter",
                "Deterministic trace ratio sampling",
                "telemetry",
            )?,
            &ConflictTarget::UniqueIndex(id("idx_articles_slug")?),
            &ConflictAction::DoNothing,
        )?;
        assert_eq!(second, UpsertOutcome::Inserted);

        let cp = db.checkpoint()?;
        assert!(cp.snapshot_bytes > 0);
        assert_eq!(cp.rows, 4); // 2 teams + 2 articles
    }

    // Reopen from disk after checkpoint and confirm rows, versions, secondary & FTS indexes match.
    let reopened = EmbeddedDatabase::open(dir.path())?;
    assert_eq!(
        reopened.get_row_version(&id("articles")?, &id("id")?, &ParamValue::I64(10))?,
        Some(RowVersion::new(3))
    );
    let fts_hits = reopened.search_fts(
        &id("articles")?,
        &id("fts_articles_text")?,
        "bm25 savepoints",
        5,
    )?;
    assert_eq!(fts_hits.len(), 1);
    assert_eq!(fts_hits[0].primary_key_value(), Some(&ParamValue::I64(10)));

    let tag_rows =
        reopened.execute_select(&qb.select(id("articles")?).where_eq(id("tag")?, "fts"))?;
    assert_eq!(tag_rows.len(), 1);
    assert_eq!(tag_rows[0].get_by_name("id"), Some(&ParamValue::I64(10)));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn nested_savepoints_rollback_release_and_disk_reopen_match_identically() -> Result<()> {
    let dir = TempDbDir::new("nested-savepoints")?;
    let qb = QueryBuilder::new(SqlDialect::Postgres);

    {
        let db = EmbeddedDatabase::open(dir.path())?;
        db.create_table(&teams_spec()?)?;
        db.create_table(&articles_spec()?)?;
        db.create_index(
            &CreateIndexSpec::new("idx_articles_slug", "articles", ["slug"])?.unique(),
        )?;
        db.create_index(&CreateIndexSpec::new(
            "idx_articles_tag",
            "articles",
            ["tag"],
        )?)?;
        db.create_fts_index(
            &FtsIndexSpec::new("fts_articles", "articles", ["title", "body"])?
                .with_tokenizer(FtsTokenizer::english()),
        )?;

        let _ = db.insert(
            &id("teams")?,
            Row::new()
                .with_column(id("id")?, 1_i64)
                .with_column(id("name")?, "Core"),
        )?;

        let mut tx = db.begin_tx()?;

        // Reject invalid savepoint identifier.
        assert_eq!(
            tx.savepoint("").err().map(|e| e.code()),
            Some(ERR_DATA_INVALID_IDENTIFIER)
        );
        assert_eq!(
            tx.rollback_to_savepoint("missing").err().map(|e| e.code()),
            Some(ERR_DATA_SAVEPOINT_NOT_FOUND)
        );

        // Outer mutation before any savepoint.
        let _ = tx.insert(
            &id("articles")?,
            article_row(
                1,
                "outer-doc",
                1,
                "Outer Commit",
                "Permanent outer mutation stays committed",
                "outer",
            )?,
        )?;

        // SAVEPOINT s1 -> insert row 2
        tx.savepoint("s1")?;
        assert_eq!(tx.savepoint_depth(), 1);
        let _ = tx.insert(
            &id("articles")?,
            article_row(
                2,
                "s1-doc",
                1,
                "Level One",
                "Kept after s2 rollback and s1 release",
                "level1",
            )?,
        )?;

        // SAVEPOINT s2 -> insert row 3 and upsert row 2
        tx.savepoint("s2")?;
        assert_eq!(tx.savepoint_depth(), 2);
        let _ = tx.insert(
            &id("articles")?,
            article_row(
                3,
                "reverted-slug",
                1,
                "Ephemeral Inner",
                "Phantom zephyr token that must vanish",
                "ephemeral",
            )?,
        )?;
        let inner_upsert = tx.upsert(
            &id("articles")?,
            article_row(
                2,
                "s1-doc",
                1,
                "Mutated Inside S2",
                "Temporary s2 text",
                "temp_tag",
            )?,
            &ConflictTarget::PrimaryKey,
            &ConflictAction::DoUpdate(vec!["title".to_owned(), "tag".to_owned()]),
        )?;
        assert_eq!(inner_upsert, UpsertOutcome::Updated);
        assert_eq!(tx.count(&id("articles")?)?, 3);
        assert_eq!(
            tx.search_fts(&id("articles")?, &id("fts_articles")?, "zephyr", 5)?
                .len(),
            1
        );

        // ROLLBACK TO SAVEPOINT s2 -> row 3 and row 2's s2 mutation vanish,
        // AND s2 remains active per SQL standard!
        tx.rollback_to_savepoint("s2")?;
        assert_eq!(tx.savepoint_depth(), 2);
        assert_eq!(tx.count(&id("articles")?)?, 2);
        assert_eq!(
            tx.search_fts(&id("articles")?, &id("fts_articles")?, "zephyr", 5)?
                .len(),
            0
        );
        assert_eq!(
            tx.execute_select(&qb.select(id("articles")?).where_eq(id("tag")?, "ephemeral"))?
                .len(),
            0
        );
        assert_eq!(
            tx.execute_select(&qb.select(id("articles")?).where_eq(id("tag")?, "temp_tag"))?
                .len(),
            0
        );

        // Verify s2 is still active by making another inner write and rolling back to s2 again.
        let _ = tx.insert(
            &id("articles")?,
            article_row(
                4,
                "reverted-slug", // Re-using reverted unique slug MUST succeed!
                1,
                "Second Reverted",
                "Another transient quartz token",
                "ephemeral2",
            )?,
        )?;
        assert_eq!(tx.count(&id("articles")?)?, 3);
        tx.rollback_to_savepoint("s2")?;
        assert_eq!(tx.count(&id("articles")?)?, 2);
        assert_eq!(
            tx.search_fts(&id("articles")?, &id("fts_articles")?, "quartz", 5)?
                .len(),
            0
        );

        // Add one final kept row after s2 rollback, then RELEASE SAVEPOINT s1 (discards s1 and s2).
        let _ = tx.insert(
            &id("articles")?,
            article_row(
                5,
                "final-kept",
                1,
                "Final Survives",
                "Committed after releasing s1",
                "kept",
            )?,
        )?;
        tx.release_savepoint("s1")?;
        assert_eq!(tx.savepoint_depth(), 0);
        assert_eq!(
            tx.rollback_to_savepoint("s1").err().map(|e| e.code()),
            Some(ERR_DATA_SAVEPOINT_NOT_FOUND)
        );
        assert_eq!(
            tx.release_savepoint("s2").err().map(|e| e.code()),
            Some(ERR_DATA_SAVEPOINT_NOT_FOUND)
        );

        tx.commit()?;
    }

    // Reopen from disk (WAL replay) and verify exact match with zero phantom rows/index entries.
    let reopened = EmbeddedDatabase::open(dir.path())?;
    let all = reopened.all_rows(&id("articles")?)?;
    assert_eq!(all.len(), 3);
    let ids: Vec<i64> = all
        .iter()
        .filter_map(|r| match r.get_by_name("id") {
            Some(ParamValue::I64(v)) => Some(*v),
            _ => None,
        })
        .collect();
    assert_eq!(ids, vec![1, 2, 5]);

    // Row 2 retains its s1 title/tag (not the reverted s2 mutation) and initial RowVersion.
    assert_eq!(
        reopened.get_row_version(&id("articles")?, &id("id")?, &ParamValue::I64(2))?,
        Some(RowVersion::INITIAL)
    );
    let row2 =
        reopened.execute_select(&qb.select(id("articles")?).where_eq(id("tag")?, "level1"))?;
    assert_eq!(row2.len(), 1);
    assert_eq!(
        row2[0].get_by_name("title"),
        Some(&ParamValue::Text("Level One".to_owned()))
    );

    // Secondary & FTS index entries for reverted rows must not exist after reopen.
    assert_eq!(
        reopened
            .execute_select(
                &qb.select(id("articles")?)
                    .where_eq(id("slug")?, "reverted-slug")
            )?
            .len(),
        0
    );
    assert_eq!(
        reopened
            .search_fts(&id("articles")?, &id("fts_articles")?, "zephyr", 10)?
            .len(),
        0
    );
    assert_eq!(
        reopened
            .search_fts(&id("articles")?, &id("fts_articles")?, "quartz", 10)?
            .len(),
        0
    );
    let kept_hits = reopened.search_fts(&id("articles")?, &id("fts_articles")?, "releasing", 10)?;
    assert_eq!(kept_hits.len(), 1);
    assert_eq!(kept_hits[0].primary_key_value(), Some(&ParamValue::I64(5)));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn bm25_fts_ranking_and_or_mutations_wal_replay_and_checkpoint_reopen() -> Result<()> {
    let dir = TempDbDir::new("bm25-fts-e2e")?;

    let fts_spec = FtsIndexSpec::new("fts_docs_bm25", "articles", ["title", "body"])?
        .with_tokenizer(FtsTokenizer::english().with_prefix_matching(true))
        .if_not_exists();

    // Phase 1: create corpus, verify BM25 ranking, AND vs OR, updates/deletes/rollbacks via WAL.
    {
        let db = EmbeddedDatabase::open(dir.path())?;
        db.create_table(&teams_spec()?)?;
        db.create_table(&articles_spec()?)?;
        let _ = db.insert(
            &id("teams")?,
            Row::new()
                .with_column(id("id")?, 1_i64)
                .with_column(id("name")?, "Search"),
        )?;

        db.create_fts_index(&fts_spec)?;
        // IF NOT EXISTS is idempotent; duplicate without IF NOT EXISTS fails.
        db.create_fts_index(&fts_spec)?;
        let dup_spec = FtsIndexSpec::new("fts_docs_bm25", "articles", ["title"])?;
        assert_eq!(
            db.create_fts_index(&dup_spec).err().map(|e| e.code()),
            Some(ERR_DATA_INDEX_EXISTS)
        );

        let corpus = [
            (
                1_i64,
                "doc-1",
                "Rust Systems",
                "Rust builds reliable fast systems software",
            ),
            (
                2_i64,
                "doc-2",
                "Rust Rust Compiler",
                "Rust safety and Rust performance for embedded engines",
            ),
            (
                3_i64,
                "doc-3",
                "Okapi BM25 Ranking",
                "Inverted index scoring with rare cryptographic checksum verification",
            ),
            (
                4_i64,
                "doc-4",
                "Rust BM25 Storage",
                "Rust embedded database with Okapi BM25 fulltext indexing",
            ),
            (
                5_i64,
                "doc-5",
                "General Guide",
                "Long verbose document mentioning rust once among many unrelated placeholder words about clouds rivers forests mountains oceans valleys plains",
            ),
        ];

        for (doc_id, slug, title, body) in corpus {
            let _ = db.insert(
                &id("articles")?,
                article_row(doc_id, slug, 1, title, body, "search")?,
            )?;
        }

        // Dense "rust" match (doc 2) must outrank sparse long doc (doc 5).
        let rust_hits = db.search_fts(&id("articles")?, &id("fts_docs_bm25")?, "rust", 10)?;
        assert_eq!(rust_hits.len(), 4);
        assert_eq!(rust_hits[0].primary_key_value(), Some(&ParamValue::I64(2)));
        assert_eq!(rust_hits[3].primary_key_value(), Some(&ParamValue::I64(5)));
        assert!(rust_hits[0].score > rust_hits[1].score);
        assert!(rust_hits[1].score > rust_hits[3].score);

        // Rarer term ("cryptographic" appears in 1 doc) yields higher score than common "rust" (4 docs).
        let rare_hits = db.search_fts(
            &id("articles")?,
            &id("fts_docs_bm25")?,
            "cryptographic rust",
            10,
        )?;
        assert_eq!(rare_hits.len(), 5);
        // Doc 3 has the unique rare term "cryptographic" -> highest single-term IDF contribution.
        let doc3_score = rare_hits
            .iter()
            .find(|h| h.primary_key_value() == Some(&ParamValue::I64(3)))
            .map_or(0.0, |h| h.score);
        let doc5_score = rare_hits
            .iter()
            .find(|h| h.primary_key_value() == Some(&ParamValue::I64(5)))
            .map_or(0.0, |h| h.score);
        assert!(doc3_score > doc5_score);

        // AND vs OR query semantics for "rust bm25".
        let and_hits = db.search_fts_with_options(
            &id("articles")?,
            &id("fts_docs_bm25")?,
            "rust bm25",
            FtsSearchOptions::new(10).with_require_all_terms(true),
        )?;
        assert_eq!(and_hits.len(), 1);
        assert_eq!(and_hits[0].primary_key_value(), Some(&ParamValue::I64(4)));
        assert_eq!(and_hits[0].matched_terms, vec!["bm25", "rust"]);

        let or_hits = db.search_fts_with_options(
            &id("articles")?,
            &id("fts_docs_bm25")?,
            "rust bm25",
            FtsSearchOptions::new(10).with_require_all_terms(false),
        )?;
        assert_eq!(or_hits.len(), 5);
        assert_eq!(or_hits[0].primary_key_value(), Some(&ParamValue::I64(4)));

        // Prefix matching: "fullt" matches "fulltext" in doc 4.
        let prefix_hits = db.search_fts(&id("articles")?, &id("fts_docs_bm25")?, "fullt", 5)?;
        assert_eq!(prefix_hits.len(), 1);
        assert_eq!(
            prefix_hits[0].primary_key_value(),
            Some(&ParamValue::I64(4))
        );

        // Rollback transaction must not leak tokens into committed FTS index.
        {
            let mut tx = db.begin_tx()?;
            let _ = tx.insert(
                &id("articles")?,
                article_row(99, "rolled-back", 1, "Nebula", "Unique nebula token", "tmp")?,
            )?;
            assert_eq!(
                tx.search_fts(&id("articles")?, &id("fts_docs_bm25")?, "nebula", 5)?
                    .len(),
                1
            );
            tx.rollback()?;
        }
        assert_eq!(
            db.search_fts(&id("articles")?, &id("fts_docs_bm25")?, "nebula", 5)?
                .len(),
            0
        );

        // UPDATE and DELETE keep FTS index synchronized.
        let updated = db.update(
            &id("articles")?,
            &id("id")?,
            &ParamValue::I64(1),
            &[(id("body")?, ParamValue::from("Quantum telemetry pipelines"))],
        )?;
        assert_eq!(updated, 1);
        assert_eq!(
            db.search_fts(&id("articles")?, &id("fts_docs_bm25")?, "reliable", 5)?
                .len(),
            0
        );
        let quantum_hits = db.search_fts(&id("articles")?, &id("fts_docs_bm25")?, "quantum", 5)?;
        assert_eq!(quantum_hits.len(), 1);
        assert_eq!(
            quantum_hits[0].primary_key_value(),
            Some(&ParamValue::I64(1))
        );

        let deleted = db.delete(&id("articles")?, &id("id")?, &ParamValue::I64(5))?;
        assert_eq!(deleted, 1);
        assert_eq!(
            db.search_fts(&id("articles")?, &id("fts_docs_bm25")?, "oceans", 5)?
                .len(),
            0
        );
    }

    // Phase 2: Reopen from WAL only, verify FTS metadata + rebuilt postings, then checkpoint.
    {
        let reopened_wal = EmbeddedDatabase::open(dir.path())?;
        assert!(reopened_wal.has_fts_index(&id("fts_docs_bm25")?)?);
        let spec_back = reopened_wal.fts_index_spec(&id("fts_docs_bm25")?)?;
        assert!(spec_back.is_some());
        if let Some(spec) = spec_back {
            assert!(spec.tokenizer.remove_stopwords);
            assert!(spec.tokenizer.prefix_matching);
        }

        let quantum =
            reopened_wal.search_fts(&id("articles")?, &id("fts_docs_bm25")?, "quantum", 5)?;
        assert_eq!(quantum.len(), 1);
        assert_eq!(quantum[0].primary_key_value(), Some(&ParamValue::I64(1)));
        assert_eq!(
            reopened_wal
                .search_fts(&id("articles")?, &id("fts_docs_bm25")?, "oceans", 5)?
                .len(),
            0
        );

        let cp = reopened_wal.checkpoint()?;
        assert!(cp.snapshot_bytes > 0);

        // Post-checkpoint WAL mutation to test snapshot + WAL delta FTS rebuild.
        let _ = reopened_wal.insert(
            &id("articles")?,
            article_row(
                6,
                "post-cp",
                1,
                "Post Checkpoint",
                "Postcheckpoint aurora observability",
                "search",
            )?,
        )?;
    }

    // Phase 3: Reopen from snapshot + post-checkpoint WAL delta, then drop FTS index.
    let reopened_cp = EmbeddedDatabase::open(dir.path())?;
    assert_eq!(reopened_cp.fts_index_names()?, vec![id("fts_docs_bm25")?]);
    let aurora = reopened_cp.search_fts(&id("articles")?, &id("fts_docs_bm25")?, "aurora", 5)?;
    assert_eq!(aurora.len(), 1);
    assert_eq!(aurora[0].primary_key_value(), Some(&ParamValue::I64(6)));

    // Pre-checkpoint AND query still matches doc 4 cleanly.
    let and_after_cp = reopened_cp.search_fts_with_options(
        &id("articles")?,
        &id("fts_docs_bm25")?,
        "rust bm25",
        FtsSearchOptions::new(10).with_require_all_terms(true),
    )?;
    assert_eq!(and_after_cp.len(), 1);
    assert_eq!(
        and_after_cp[0].primary_key_value(),
        Some(&ParamValue::I64(4))
    );

    assert!(reopened_cp.drop_fts_index(&id("fts_docs_bm25")?, false)?);
    assert!(!reopened_cp.drop_fts_index(&id("fts_docs_bm25")?, true)?);
    assert_eq!(
        reopened_cp
            .drop_fts_index(&id("fts_docs_bm25")?, false)
            .err()
            .map(|e| e.code()),
        Some(ERR_DATA_INDEX_NOT_FOUND)
    );
    Ok(())
}
