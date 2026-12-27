//! Pure-safe Okapi BM25 Full-Text Search (FTS) inverted index for
//! [`crate::EmbeddedDatabase`].
//!
//! Provides:
//! - [`FtsTokenizer`]: deterministic lowercase alphanumeric tokenization with
//!   punctuation stripping, configurable minimum token length, optional English
//!   stopword filtering, and optional prefix matching.
//! - [`FtsIndexSpec`]: validated, WAL- and snapshot-serializable full-text
//!   index metadata.
//! - [`FtsIndex`]: pure-safe inverted index with Okapi BM25 ranking
//!   (`k1 = 1.2`, `b = 0.75`), deterministic primary-key tie-breaking, and
//!   multi-term AND/OR query semantics.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::ddl::IntoIdentifier;
use crate::embedded::StoredRow;
use crate::identifier::Identifier;
use crate::index::{IndexKey, OrderedSqlValue};
use crate::query::ParamValue;
use crate::store::Row;
use crate::wal::{BinaryDecoder, BinaryEncoder};
use crate::{ERR_DATA_INVALID_DDL, ERR_DATA_WAL_CORRUPTION};

/// Default Okapi BM25 term-frequency saturation parameter (`k1 = 1.2`).
pub const BM25_K1: f64 = 1.2;

/// Default Okapi BM25 document-length normalization parameter (`b = 0.75`).
pub const BM25_B: f64 = 0.75;

/// Deterministic, strictly sorted English stopword list used when
/// [`FtsTokenizer::remove_stopwords`] is enabled.
pub const ENGLISH_STOPWORDS: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "for", "from", "has", "have", "he",
    "her", "his", "i", "in", "into", "is", "it", "its", "of", "on", "or", "our", "she", "that",
    "the", "their", "them", "they", "this", "to", "was", "we", "were", "will", "with", "you",
    "your",
];

/// Configurable pure-safe full-text tokenizer for [`FtsIndex`].
///
/// Splits text on non-alphanumeric characters (stripping whitespace and
/// punctuation), folds tokens to lowercase, and optionally removes English
/// stopwords or enables prefix matching during search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FtsTokenizer {
    /// When `true`, common English stopwords in [`ENGLISH_STOPWORDS`] are removed.
    pub remove_stopwords: bool,
    /// When `true`, query terms match any indexed term sharing the same prefix.
    pub prefix_matching: bool,
    /// Minimum character length required for an emitted token (clamped to `>= 1`).
    pub min_token_len: usize,
}

impl Default for FtsTokenizer {
    fn default() -> Self {
        Self::new()
    }
}

impl FtsTokenizer {
    /// Constructs the default [`FtsTokenizer`] (lowercase alphanumeric,
    /// punctuation stripped, stopwords kept, exact matching, `min_token_len = 1`).
    pub const fn new() -> Self {
        Self {
            remove_stopwords: false,
            prefix_matching: false,
            min_token_len: 1,
        }
    }

    /// Constructs an English-oriented [`FtsTokenizer`] with stopword removal enabled.
    pub const fn english() -> Self {
        Self {
            remove_stopwords: true,
            prefix_matching: false,
            min_token_len: 1,
        }
    }

    /// Enables or disables deterministic English stopword removal.
    #[must_use]
    pub const fn with_stopwords(mut self, enabled: bool) -> Self {
        self.remove_stopwords = enabled;
        self
    }

    /// Enables or disables prefix matching on query terms.
    #[must_use]
    pub const fn with_prefix_matching(mut self, enabled: bool) -> Self {
        self.prefix_matching = enabled;
        self
    }

    /// Sets the minimum token character length (values below `1` are clamped to `1`).
    #[must_use]
    pub const fn with_min_token_len(mut self, min_len: usize) -> Self {
        self.min_token_len = if min_len == 0 { 1 } else { min_len };
        self
    }

    /// Returns `true` if `word` (expected lowercase) is in [`ENGLISH_STOPWORDS`].
    pub fn is_stopword(word: &str) -> bool {
        ENGLISH_STOPWORDS.binary_search(&word).is_ok()
    }

    /// Tokenizes `text` into lowercase alphanumeric terms according to this
    /// tokenizer's configuration.
    pub fn tokenize(&self, text: &str) -> Vec<String> {
        let min_len = self.min_token_len.max(1);
        let mut tokens = Vec::new();
        let mut current = String::new();

        for ch in text.chars() {
            if ch.is_alphanumeric() {
                for lower in ch.to_lowercase() {
                    current.push(lower);
                }
            } else if !current.is_empty() {
                let candidate = std::mem::take(&mut current);
                if candidate.chars().count() >= min_len
                    && (!self.remove_stopwords || !Self::is_stopword(&candidate))
                {
                    tokens.push(candidate);
                }
            }
        }

        if !current.is_empty()
            && current.chars().count() >= min_len
            && (!self.remove_stopwords || !Self::is_stopword(&current))
        {
            tokens.push(current);
        }

        tokens
    }

    pub(crate) fn encode(&self, enc: &mut BinaryEncoder) -> Result<()> {
        enc.write_bool(self.remove_stopwords);
        enc.write_bool(self.prefix_matching);
        let min_len = u32::try_from(self.min_token_len.max(1)).map_err(|_| {
            ForgeError::new(
                ERR_DATA_WAL_CORRUPTION,
                "FTS tokenizer min_token_len exceeds u32",
            )
        })?;
        enc.write_u32(min_len);
        Ok(())
    }

    pub(crate) fn decode(dec: &mut BinaryDecoder<'_>) -> Result<Self> {
        let remove_stopwords = dec.read_bool()?;
        let prefix_matching = dec.read_bool()?;
        let min_len = usize::try_from(dec.read_u32()?).map_err(|_| {
            ForgeError::new(
                ERR_DATA_WAL_CORRUPTION,
                "FTS tokenizer min_token_len exceeds usize",
            )
        })?;
        Ok(Self {
            remove_stopwords,
            prefix_matching,
            min_token_len: min_len.max(1),
        })
    }
}

/// Validated, WAL- and snapshot-persisted specification for a Full-Text Search
/// index attached to a table in [`crate::EmbeddedDatabase`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FtsIndexSpec {
    /// Unique validated FTS index name.
    pub name: Identifier,
    /// Target table identifier.
    pub table: Identifier,
    /// Ordered indexed column identifiers whose text contents are tokenized.
    pub columns: Vec<Identifier>,
    /// Tokenizer configuration applied to both indexed documents and queries.
    pub tokenizer: FtsTokenizer,
    /// When `true`, creating an already-existing FTS index with this name is a no-op.
    pub if_not_exists: bool,
}

impl FtsIndexSpec {
    /// Constructs a validated [`FtsIndexSpec`] for `name` on `table (columns...)`
    /// using the default [`FtsTokenizer`].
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
        let columns: Vec<Identifier> = columns
            .into_iter()
            .map(IntoIdentifier::into_identifier)
            .collect::<Result<_>>()?;
        let spec = Self {
            name,
            table,
            columns,
            tokenizer: FtsTokenizer::default(),
            if_not_exists: false,
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Configures a custom [`FtsTokenizer`] for this FTS index.
    #[must_use]
    pub const fn with_tokenizer(mut self, tokenizer: FtsTokenizer) -> Self {
        self.tokenizer = tokenizer;
        self
    }

    /// Enables `IF NOT EXISTS` FTS index creation semantics.
    #[must_use]
    pub const fn if_not_exists(mut self) -> Self {
        self.if_not_exists = true;
        self
    }

    /// Explicitly configures `IF NOT EXISTS` FTS index creation semantics.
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
                format!("FTS index '{}' must specify at least one column", self.name),
            )
            .with_context(self.name.as_str()));
        }
        let mut seen = BTreeSet::new();
        for col in &self.columns {
            if !seen.insert(col.as_str().to_ascii_lowercase()) {
                return Err(ForgeError::new(
                    ERR_DATA_INVALID_DDL,
                    format!("duplicate column '{col}' in FTS index '{}'", self.name),
                )
                .with_context(col.as_str()));
            }
        }
        Ok(())
    }

    pub(crate) fn encode(&self, enc: &mut BinaryEncoder) -> Result<()> {
        enc.write_identifier(&self.name)?;
        enc.write_identifier(&self.table)?;
        enc.write_bool(self.if_not_exists);
        self.tokenizer.encode(enc)?;
        let col_len = u32::try_from(self.columns.len()).map_err(|_| {
            ForgeError::new(ERR_DATA_WAL_CORRUPTION, "FTS column count exceeds u32")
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
        let if_not_exists = dec.read_bool()?;
        let tokenizer = FtsTokenizer::decode(dec)?;
        let col_count = usize::try_from(dec.read_u32()?).map_err(|_| {
            ForgeError::new(ERR_DATA_WAL_CORRUPTION, "FTS column count exceeds usize")
        })?;
        let mut columns = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            columns.push(dec.read_identifier()?);
        }
        let spec = Self {
            name,
            table,
            columns,
            tokenizer,
            if_not_exists,
        };
        spec.validate().map_err(|err| {
            ForgeError::new(
                ERR_DATA_WAL_CORRUPTION,
                "invalid FtsIndexSpec in WAL/snapshot",
            )
            .with_source(err)
        })?;
        Ok(spec)
    }
}

/// Ranked full-text search hit returned by [`FtsIndex::search`] and
/// [`crate::EmbeddedDatabase::search_fts`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FtsHit {
    /// Primary key tuple of the matched row (or internal `[I64(row_id)]` if the
    /// table has no explicit `PRIMARY KEY`).
    pub pk: IndexKey,
    /// Internal monotonic row identifier of the matched row.
    pub row_id: u64,
    /// Okapi BM25 relevance score (higher is more relevant).
    pub score: f64,
    /// Sorted, deduplicated indexed terms that matched the query in this row.
    pub matched_terms: Vec<String>,
}

impl FtsHit {
    /// Returns the single primary-key [`ParamValue`] when the table has a
    /// single-column primary key.
    pub fn primary_key_value(&self) -> Option<&ParamValue> {
        (self.pk.values().len() == 1).then(|| self.pk.values()[0].as_value())
    }
}

/// Search options for [`crate::EmbeddedDatabase::search_fts_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FtsSearchOptions {
    /// Maximum number of ranked hits to return.
    pub limit: usize,
    /// When `true`, every tokenized query term must match (`AND` semantics).
    /// When `false`, any matching query term qualifies (`OR` semantics).
    pub require_all_terms: bool,
}

impl FtsSearchOptions {
    /// Creates [`FtsSearchOptions`] with `limit` and default `OR` semantics.
    pub const fn new(limit: usize) -> Self {
        Self {
            limit,
            require_all_terms: false,
        }
    }

    /// Configures `AND` (`true`) vs `OR` (`false`) multi-term matching.
    #[must_use]
    pub const fn with_require_all_terms(mut self, require_all_terms: bool) -> Self {
        self.require_all_terms = require_all_terms;
        self
    }
}

/// Extracts a deterministic primary-key [`IndexKey`] for `stored` using
/// `pk_columns`, falling back to `[I64(row_id)]` when no primary key is defined.
pub(crate) fn extract_fts_pk(row_id: u64, row: &Row, pk_columns: &[Identifier]) -> IndexKey {
    if pk_columns.is_empty() {
        let synthetic = i64::try_from(row_id).unwrap_or(i64::MAX);
        IndexKey::new(vec![OrderedSqlValue::new(ParamValue::I64(synthetic))])
    } else {
        IndexKey::from_row(row, pk_columns)
    }
}

/// Pure-safe Okapi BM25 inverted index supporting incremental ACID updates,
/// prefix queries, AND/OR multi-term matching, and deterministic tie-breaking.
#[derive(Debug, Clone)]
pub struct FtsIndex {
    spec: FtsIndexSpec,
    k1: f64,
    b: f64,
    inverted: BTreeMap<String, BTreeMap<u64, u32>>,
    doc_terms: BTreeMap<u64, BTreeMap<String, u32>>,
    doc_lengths: BTreeMap<u64, usize>,
    doc_pks: BTreeMap<u64, IndexKey>,
    total_tokens: usize,
}

impl FtsIndex {
    /// Creates an empty [`FtsIndex`] with default Okapi BM25 parameters
    /// (`k1 = 1.2`, `b = 0.75`).
    pub const fn new(spec: FtsIndexSpec) -> Self {
        Self {
            spec,
            k1: BM25_K1,
            b: BM25_B,
            inverted: BTreeMap::new(),
            doc_terms: BTreeMap::new(),
            doc_lengths: BTreeMap::new(),
            doc_pks: BTreeMap::new(),
            total_tokens: 0,
        }
    }

    /// Overrides the Okapi BM25 `(k1, b)` tuning parameters.
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_DDL`] if `k1` is negative/non-finite or `b`
    /// is outside `0.0..=1.0`.
    pub fn with_bm25_params(mut self, k1: f64, b: f64) -> Result<Self> {
        if !k1.is_finite() || k1 < 0.0 {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_DDL,
                format!("BM25 k1 must be finite and non-negative, got {k1}"),
            ));
        }
        if !b.is_finite() || !(0.0..=1.0).contains(&b) {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_DDL,
                format!("BM25 b must be finite and within 0.0..=1.0, got {b}"),
            ));
        }
        self.k1 = k1;
        self.b = b;
        Ok(self)
    }

    /// Returns this index's [`FtsIndexSpec`].
    pub const fn spec(&self) -> &FtsIndexSpec {
        &self.spec
    }

    /// Returns the number of indexed rows currently tracked.
    pub fn doc_count(&self) -> usize {
        self.doc_pks.len()
    }

    /// Returns the number of distinct terms currently in the inverted dictionary.
    pub fn term_count(&self) -> usize {
        self.inverted.len()
    }

    /// Indexes (or replaces) `row` under internal `row_id` and primary key `pk`.
    pub fn index_row(&mut self, row_id: u64, pk: IndexKey, row: &Row) {
        if self.doc_pks.contains_key(&row_id) {
            self.remove_row(row_id);
        }

        let mut term_freqs: BTreeMap<String, u32> = BTreeMap::new();
        let mut doc_len = 0_usize;

        for col in &self.spec.columns {
            if let Some(ParamValue::Text(text)) = row.get(col) {
                for token in self.spec.tokenizer.tokenize(text) {
                    doc_len = doc_len.saturating_add(1);
                    let entry = term_freqs.entry(token).or_insert(0);
                    *entry = entry.saturating_add(1);
                }
            }
        }

        for (term, &tf) in &term_freqs {
            self.inverted
                .entry(term.clone())
                .or_default()
                .insert(row_id, tf);
        }

        self.doc_terms.insert(row_id, term_freqs);
        self.doc_lengths.insert(row_id, doc_len);
        self.doc_pks.insert(row_id, pk);
        self.total_tokens = self.total_tokens.saturating_add(doc_len);
    }

    /// Removes `row_id` and all of its postings from the inverted index.
    pub fn remove_row(&mut self, row_id: u64) {
        if let Some(len) = self.doc_lengths.remove(&row_id) {
            self.total_tokens = self.total_tokens.saturating_sub(len);
        }
        self.doc_pks.remove(&row_id);

        if let Some(terms) = self.doc_terms.remove(&row_id) {
            for term in terms.into_keys() {
                let should_prune = if let Some(postings) = self.inverted.get_mut(&term) {
                    postings.remove(&row_id);
                    postings.is_empty()
                } else {
                    false
                };
                if should_prune {
                    self.inverted.remove(&term);
                }
            }
        }
    }

    /// Updates `row_id` in place by removing stale postings and indexing `new_row`.
    pub fn update_row(&mut self, row_id: u64, pk: IndexKey, new_row: &Row) {
        self.remove_row(row_id);
        self.index_row(row_id, pk, new_row);
    }

    /// Rebuilds the entire inverted index from `rows`.
    pub(crate) fn rebuild(&mut self, pk_columns: &[Identifier], rows: &[StoredRow]) {
        self.inverted.clear();
        self.doc_terms.clear();
        self.doc_lengths.clear();
        self.doc_pks.clear();
        self.total_tokens = 0;

        for stored in rows {
            let pk = extract_fts_pk(stored.row_id, &stored.row, pk_columns);
            self.index_row(stored.row_id, pk, &stored.row);
        }
    }

    /// Executes an Okapi BM25 search over indexed documents.
    ///
    /// - When `require_all_terms` is `true`, only documents matching every unique
    ///   tokenized query term are returned (`AND` semantics).
    /// - When `require_all_terms` is `false`, any document matching at least one
    ///   query term is returned (`OR` semantics).
    /// - Results are ordered by descending BM25 score, breaking ties
    ///   deterministically by ascending primary key (`pk`), then `row_id`.
    pub fn search(&self, query: &str, limit: usize, require_all_terms: bool) -> Vec<FtsHit> {
        if limit == 0 || self.doc_pks.is_empty() {
            return Vec::new();
        }

        let mut query_terms: Vec<String> = Vec::new();
        let mut seen_terms: BTreeSet<String> = BTreeSet::new();
        for tok in self.spec.tokenizer.tokenize(query) {
            if seen_terms.insert(tok.clone()) {
                query_terms.push(tok);
            }
        }
        if query_terms.is_empty() {
            return Vec::new();
        }

        let doc_count_f = usize_to_f64(self.doc_pks.len());
        let avgdl = if self.total_tokens == 0 {
            1.0
        } else {
            usize_to_f64(self.total_tokens) / doc_count_f
        };

        let mut scores: BTreeMap<u64, f64> = BTreeMap::new();
        let mut matched_query_counts: BTreeMap<u64, usize> = BTreeMap::new();
        let mut matched_terms_map: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();

        for q_term in &query_terms {
            let (doc_tfs, doc_matched_names) = self.collect_postings(q_term);
            if doc_tfs.is_empty() {
                if require_all_terms {
                    return Vec::new();
                }
                continue;
            }

            let df = usize_to_f64(doc_tfs.len());
            // Standard non-negative Okapi BM25 (Lucene) IDF:
            // ln(1 + (N - df + 0.5) / (df + 0.5))
            let idf = ((doc_count_f - df + 0.5) / (df + 0.5) + 1.0).ln();

            for (row_id, tf) in doc_tfs {
                let dl = usize_to_f64(self.doc_lengths.get(&row_id).copied().unwrap_or(0));
                let tf_f = f64::from(tf);
                let denom = tf_f + self.k1 * (1.0 - self.b + self.b * (dl / avgdl));
                let term_score = if denom > 0.0 {
                    idf * ((tf_f * (self.k1 + 1.0)) / denom)
                } else {
                    0.0
                };

                *scores.entry(row_id).or_insert(0.0) += term_score;
                *matched_query_counts.entry(row_id).or_insert(0) += 1;
                if let Some(terms) = doc_matched_names.get(&row_id) {
                    matched_terms_map
                        .entry(row_id)
                        .or_default()
                        .extend(terms.iter().cloned());
                }
            }
        }

        let required_count = query_terms.len();
        let mut hits: Vec<FtsHit> = scores
            .into_iter()
            .filter_map(|(row_id, score)| {
                if require_all_terms
                    && matched_query_counts.get(&row_id).copied().unwrap_or(0) < required_count
                {
                    return None;
                }
                let pk = self.doc_pks.get(&row_id)?.clone();
                let matched_terms = matched_terms_map
                    .remove(&row_id)
                    .map_or_default(|set| set.into_iter().collect());
                Some(FtsHit {
                    pk,
                    row_id,
                    score,
                    matched_terms,
                })
            })
            .collect();

        hits.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.pk.cmp(&b.pk))
                .then_with(|| a.row_id.cmp(&b.row_id))
        });
        hits.truncate(limit);
        hits
    }

    fn collect_postings(
        &self,
        query_term: &str,
    ) -> (BTreeMap<u64, u32>, BTreeMap<u64, Vec<String>>) {
        let mut doc_tfs: BTreeMap<u64, u32> = BTreeMap::new();
        let mut doc_names: BTreeMap<u64, Vec<String>> = BTreeMap::new();

        if self.spec.tokenizer.prefix_matching {
            for (term, postings) in self
                .inverted
                .range::<str, _>((Bound::Included(query_term), Bound::Unbounded))
            {
                if !term.starts_with(query_term) {
                    break;
                }
                for (&row_id, &tf) in postings {
                    let entry = doc_tfs.entry(row_id).or_insert(0);
                    *entry = entry.saturating_add(tf);
                    doc_names.entry(row_id).or_default().push(term.clone());
                }
            }
        } else if let Some(postings) = self.inverted.get(query_term) {
            for (&row_id, &tf) in postings {
                doc_tfs.insert(row_id, tf);
                doc_names
                    .entry(row_id)
                    .or_default()
                    .push(query_term.to_owned());
            }
        }

        (doc_tfs, doc_names)
    }
}

#[allow(clippy::cast_precision_loss)]
const fn usize_to_f64(value: usize) -> f64 {
    value as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(name: &str) -> Result<Identifier> {
        Identifier::new(name)
    }

    #[test]
    fn tokenizer_lowercases_strips_punctuation_and_filters_stopwords() {
        let plain = FtsTokenizer::new();
        assert_eq!(
            plain.tokenize("The Rust-2026 Engine, fast & safe!"),
            vec!["the", "rust", "2026", "engine", "fast", "safe"]
        );

        let english = FtsTokenizer::english().with_min_token_len(2);
        assert_eq!(
            english.tokenize("A fast and safe Rust engine for the web!"),
            vec!["fast", "safe", "rust", "engine", "web"]
        );
        assert!(FtsTokenizer::is_stopword("the"));
        assert!(!FtsTokenizer::is_stopword("rust"));
    }

    #[test]
    fn bm25_ranks_denser_and_rarer_matches_higher_with_deterministic_pk_tiebreak() -> Result<()> {
        let spec = FtsIndexSpec::new("fts_docs", "docs", ["title", "body"])?
            .with_tokenizer(FtsTokenizer::english());
        let mut idx = FtsIndex::new(spec);

        let rows = [
            (
                1_u64,
                "Rust Ownership",
                "Rust memory safety and ownership guarantees without garbage collection",
            ),
            (
                2_u64,
                "Rust Rust Rust",
                "Rust compiler and Rust borrow checker for systems programming",
            ),
            (
                3_u64,
                "Database WAL",
                "Write ahead logging with CRC32 checksums and savepoints",
            ),
            (
                4_u64,
                "Rust WAL",
                "Rust embedded database with WAL recovery",
            ),
        ];

        for (row_id, title, body) in rows {
            let pk = IndexKey::new(vec![OrderedSqlValue::new(ParamValue::I64(
                i64::try_from(row_id).unwrap_or(0),
            ))]);
            let row = Row::new()
                .with_column(id("id")?, i64::try_from(row_id).unwrap_or(0))
                .with_column(id("title")?, title)
                .with_column(id("body")?, body);
            idx.index_row(row_id, pk, &row);
        }

        // Dense "rust" match (doc 2 has 5 occurrences in a short doc) must rank #1.
        let rust_hits = idx.search("rust", 10, false);
        assert_eq!(rust_hits.len(), 3);
        assert_eq!(rust_hits[0].row_id, 2);
        assert!(rust_hits[0].score > rust_hits[1].score);

        // AND vs OR query semantics for "rust wal":
        let and_hits = idx.search("rust wal", 10, true);
        assert_eq!(and_hits.len(), 1);
        assert_eq!(and_hits[0].row_id, 4);
        assert_eq!(and_hits[0].matched_terms, vec!["rust", "wal"]);

        let or_hits = idx.search("rust wal", 10, false);
        assert_eq!(or_hits.len(), 4);
        // Doc 4 matches both rare "wal" and "rust", so it ranks first.
        assert_eq!(or_hits[0].row_id, 4);

        // Exact tie-breaking by primary key ascending.
        let tie_spec = FtsIndexSpec::new("fts_tie", "docs", ["body"])?;
        let mut tie_idx = FtsIndex::new(tie_spec);
        for row_id in [30_u64, 10_u64, 20_u64] {
            let pk = IndexKey::new(vec![OrderedSqlValue::new(ParamValue::I64(
                i64::try_from(row_id).unwrap_or(0),
            ))]);
            let row = Row::new().with_column(id("body")?, "identical token content");
            tie_idx.index_row(row_id, pk, &row);
        }
        let tie_hits = tie_idx.search("identical", 10, false);
        let pks: Vec<u64> = tie_hits.iter().map(|h| h.row_id).collect();
        assert_eq!(pks, vec![10, 20, 30]);
        Ok(())
    }

    #[test]
    fn prefix_matching_and_incremental_updates_and_removals() -> Result<()> {
        let spec = FtsIndexSpec::new("fts_prefix", "docs", ["body"])?
            .with_tokenizer(FtsTokenizer::new().with_prefix_matching(true));
        let mut idx = FtsIndex::new(spec);

        let pk1 = IndexKey::new(vec![OrderedSqlValue::new(ParamValue::I64(1))]);
        let pk2 = IndexKey::new(vec![OrderedSqlValue::new(ParamValue::I64(2))]);
        idx.index_row(
            1,
            pk1.clone(),
            &Row::new().with_column(id("body")?, "telemetry exporter"),
        );
        idx.index_row(
            2,
            pk2,
            &Row::new().with_column(id("body")?, "database transaction"),
        );

        let hits = idx.search("tele", 5, false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].row_id, 1);
        assert_eq!(hits[0].matched_terms, vec!["telemetry"]);

        // Update row 1 to remove "telemetry" and introduce "transactional".
        idx.update_row(
            1,
            pk1,
            &Row::new().with_column(id("body")?, "transactional storage"),
        );
        assert_eq!(idx.search("tele", 5, false).len(), 0);
        let trans_hits = idx.search("transact", 5, false);
        assert_eq!(trans_hits.len(), 2);

        idx.remove_row(1);
        assert_eq!(idx.doc_count(), 1);
        let after_del = idx.search("transact", 5, false);
        assert_eq!(after_del.len(), 1);
        assert_eq!(after_del[0].row_id, 2);
        Ok(())
    }
}
