//! Account-scoped Japanese substring search over normalized subject/body text.
//!
//! Normalized text lives in `message_search_documents`; the FTS5 trigram index is an external
//! content table kept in sync by triggers. Every query is joined through `account_id`.

use rusqlite::{Connection, params, params_from_iter, types::Value};
use unicode_normalization::UnicodeNormalization;

pub const SEARCH_NORMALIZATION_VERSION: i64 = 1;
pub const SHORT_SEARCH_MAX_INPUT_BYTES: usize = 256;
pub const SHORT_SEARCH_SCOPE_LIMIT: i64 = 10_000;
pub const SHORT_SEARCH_RESULT_LIMIT: usize = 200;

pub const SEARCH_DOCUMENT_HIGHEST_VERSION_SQL: &str = "
    SELECT MAX(normalization_version)
    FROM message_search_documents
    WHERE account_id = ?1
";
pub const SEARCH_DOCUMENT_STALE_VERSIONS_SQL: &str = "
    SELECT id, subject, body FROM message_search_documents
    WHERE account_id = ?1 AND normalization_version < ?2
    ORDER BY id
";
pub const SEARCH_SQL_BASE: &str = "
    SELECT message_fts.rowid FROM message_fts
    JOIN message_meta ON message_meta.id = message_fts.rowid
    WHERE message_fts MATCH ?1
      AND message_fts.account_id = ?2
      AND message_meta.account_id = ?2
";
pub const SHORT_SEARCH_SCOPE_COUNT_SQL: &str = "
    SELECT COUNT(*) FROM (
        SELECT 1 FROM message_meta
        WHERE account_id = ?1 AND folder_id = ?2
        LIMIT ?3
    )
";
pub const SHORT_SEARCH_RESULTS_SQL: &str = "
    SELECT document.id
    FROM message_search_documents AS document
    JOIN message_meta AS metadata
      ON metadata.id = document.id AND metadata.account_id = document.account_id
    WHERE document.account_id = ?1
      AND metadata.account_id = ?1
      AND metadata.folder_id = ?2
      AND (
          document.subject LIKE ?3 ESCAPE '!'
          OR (document.body_indexed = 1 AND document.body LIKE ?3 ESCAPE '!')
      )
    ORDER BY document.id
    LIMIT ?4
";

pub const SCHEMA_SQL: &str = "PRAGMA foreign_keys = ON;
    CREATE TABLE message_meta (
        id INTEGER PRIMARY KEY,
        account_id TEXT NOT NULL,
        folder_id TEXT NOT NULL,
        sender TEXT NOT NULL,
        received_at INTEGER NOT NULL,
        UNIQUE (id, account_id)
    );
    CREATE INDEX message_meta_scope
        ON message_meta (account_id, folder_id, received_at);
    CREATE TABLE message_search_documents (
        id INTEGER PRIMARY KEY,
        account_id TEXT NOT NULL,
        subject TEXT NOT NULL,
        body TEXT NOT NULL,
        body_indexed INTEGER NOT NULL CHECK (body_indexed IN (0, 1)),
        normalization_version INTEGER NOT NULL DEFAULT 1
            CHECK (normalization_version >= 0),
        FOREIGN KEY (id, account_id)
            REFERENCES message_meta (id, account_id) ON DELETE CASCADE
    );
    CREATE INDEX message_search_documents_reindex_scope
        ON message_search_documents (account_id, normalization_version, id);
    CREATE VIRTUAL TABLE message_fts USING fts5(
        account_id UNINDEXED,
        subject,
        body,
        content = 'message_search_documents',
        content_rowid = 'id',
        tokenize = 'trigram'
    );
    CREATE TRIGGER message_search_document_insert_fts
        AFTER INSERT ON message_search_documents
    BEGIN
        INSERT INTO message_fts (rowid, account_id, subject, body)
        VALUES (new.id, new.account_id, new.subject, new.body);
    END;
    CREATE TRIGGER message_search_document_delete_fts
        AFTER DELETE ON message_search_documents
    BEGIN
        INSERT INTO message_fts (message_fts, rowid, account_id, subject, body)
        VALUES ('delete', old.id, old.account_id, old.subject, old.body);
    END;
    CREATE TRIGGER message_search_document_update_fts
        AFTER UPDATE OF account_id, subject, body, body_indexed ON message_search_documents
    BEGIN
        INSERT INTO message_fts (message_fts, rowid, account_id, subject, body)
        VALUES ('delete', old.id, old.account_id, old.subject, old.body);
        INSERT INTO message_fts (rowid, account_id, subject, body)
        VALUES (new.id, new.account_id, new.subject, new.body);
    END;
    CREATE TRIGGER message_meta_account_immutable
        BEFORE UPDATE OF account_id ON message_meta
        WHEN new.account_id IS NOT old.account_id
    BEGIN
        SELECT RAISE(ABORT, 'message account_id is immutable');
    END;
    CREATE TRIGGER message_search_document_account_immutable
        BEFORE UPDATE OF account_id ON message_search_documents
        WHEN new.account_id IS NOT old.account_id
    BEGIN
        SELECT RAISE(ABORT, 'search document account_id is immutable');
    END;";

// Migration v3: the search index is bound to the canonical `messages` table. `message_meta`
// becomes a read-only view so the query SQL is shared with the PoC schema. The PoC tables are
// rebuildable index data, but the guard aborts (and rolls back) rather than silently dropping rows.
pub const PRODUCT_SCHEMA_SQL: &str = "
    CREATE TABLE search_migration_guard (empty_check INTEGER NOT NULL CHECK (empty_check = 0));
    INSERT INTO search_migration_guard SELECT count(*) FROM message_meta;
    INSERT INTO search_migration_guard SELECT count(*) FROM message_search_documents;
    DROP TABLE search_migration_guard;
    DROP TABLE message_fts;
    DROP TABLE message_search_documents;
    DROP TABLE message_meta;
    ALTER TABLE messages ADD COLUMN sender TEXT NOT NULL DEFAULT '';
    CREATE VIEW message_meta AS
        SELECT id, account_id, folder_id, sender, internal_date AS received_at FROM messages;
    CREATE TABLE message_search_documents (
        id INTEGER PRIMARY KEY,
        account_id TEXT NOT NULL,
        subject TEXT NOT NULL,
        body TEXT NOT NULL,
        body_indexed INTEGER NOT NULL CHECK (body_indexed IN (0, 1)),
        normalization_version INTEGER NOT NULL DEFAULT 1
            CHECK (normalization_version >= 0),
        FOREIGN KEY (id, account_id)
            REFERENCES messages (id, account_id) ON DELETE CASCADE
    );
    CREATE INDEX message_search_documents_reindex_scope
        ON message_search_documents (account_id, normalization_version, id);
    CREATE VIRTUAL TABLE message_fts USING fts5(
        account_id UNINDEXED,
        subject,
        body,
        content = 'message_search_documents',
        content_rowid = 'id',
        tokenize = 'trigram'
    );
    CREATE TRIGGER message_search_document_insert_fts
        AFTER INSERT ON message_search_documents
    BEGIN
        INSERT INTO message_fts (rowid, account_id, subject, body)
        VALUES (new.id, new.account_id, new.subject, new.body);
    END;
    CREATE TRIGGER message_search_document_delete_fts
        AFTER DELETE ON message_search_documents
    BEGIN
        INSERT INTO message_fts (message_fts, rowid, account_id, subject, body)
        VALUES ('delete', old.id, old.account_id, old.subject, old.body);
    END;
    CREATE TRIGGER message_search_document_update_fts
        AFTER UPDATE OF account_id, subject, body, body_indexed ON message_search_documents
    BEGIN
        INSERT INTO message_fts (message_fts, rowid, account_id, subject, body)
        VALUES ('delete', old.id, old.account_id, old.subject, old.body);
        INSERT INTO message_fts (rowid, account_id, subject, body)
        VALUES (new.id, new.account_id, new.subject, new.body);
    END;
    CREATE TRIGGER messages_account_immutable
        BEFORE UPDATE OF account_id ON messages
        WHEN new.account_id IS NOT old.account_id
    BEGIN
        SELECT RAISE(ABORT, 'message account_id is immutable');
    END;
    CREATE TRIGGER message_search_document_account_immutable
        BEFORE UPDATE OF account_id ON message_search_documents
        WHEN new.account_id IS NOT old.account_id
    BEGIN
        SELECT RAISE(ABORT, 'search document account_id is immutable');
    END;
";

pub fn normalize(text: &str) -> String {
    text.nfkc()
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn normalize_sender(sender: &str) -> String {
    sender.trim().to_ascii_lowercase()
}

pub fn prepare_match_query(query: &str) -> Result<String, &'static str> {
    let normalized = normalize(query);
    if normalized.chars().count() < 3 {
        return Err("search requires at least three normalized characters");
    }

    Ok(format!("\"{}\"", normalized.replace('"', "\"\"")))
}

pub struct MessageMetadata<'a> {
    pub folder_id: &'a str,
    pub sender: &'a str,
    pub received_at: i64,
}

#[derive(Default)]
pub struct SearchFilter<'a> {
    pub folder_id: Option<&'a str>,
    pub sender: Option<&'a str>,
    pub received_from: Option<i64>,
    pub received_before: Option<i64>,
}

#[derive(Debug)]
pub enum SearchError {
    InvalidQuery(&'static str),
    Sqlite(rusqlite::Error),
}

impl From<rusqlite::Error> for SearchError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

impl std::fmt::Display for SearchError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidQuery(reason) => formatter.write_str(reason),
            Self::Sqlite(error) => write!(formatter, "search database error: {error}"),
        }
    }
}

impl std::error::Error for SearchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(error) => Some(error),
            Self::InvalidQuery(_) => None,
        }
    }
}

#[derive(Debug)]
pub enum ShortSearchError {
    InvalidQuery,
    MissingScope,
    ScopeTooBroad,
    Sqlite(rusqlite::Error),
}

impl From<rusqlite::Error> for ShortSearchError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

impl std::fmt::Display for ShortSearchError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidQuery => {
                formatter.write_str("short search requires one or two characters")
            }
            Self::MissingScope => {
                formatter.write_str("short search requires account and folder scope")
            }
            Self::ScopeTooBroad => {
                formatter.write_str("short search scope exceeds the configured limit")
            }
            Self::Sqlite(error) => write!(formatter, "short search database error: {error}"),
        }
    }
}

impl std::error::Error for ShortSearchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub enum ReindexError {
    Sqlite(rusqlite::Error),
    FutureNormalizationVersion { stored: i64, supported: i64 },
}

impl From<rusqlite::Error> for ReindexError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

impl std::fmt::Display for ReindexError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sqlite(error) => write!(formatter, "search reindex database error: {error}"),
            Self::FutureNormalizationVersion { stored, supported } => write!(
                formatter,
                "stored normalization version {stored} is newer than supported version {supported}"
            ),
        }
    }
}

impl std::error::Error for ReindexError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(error) => Some(error),
            Self::FutureNormalizationVersion { .. } => None,
        }
    }
}

pub struct ShortSearchResult {
    pub ids: Vec<i64>,
    pub truncated: bool,
}

pub fn create_schema(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute_batch(SCHEMA_SQL)
}

// Every optional condition is a fixed SQL clause bound by parameter; no filter text is
// interpolated into SQL and metadata is always joined through the same account scope.
pub fn compile_search_query(
    account_id: &str,
    query: &str,
    filter: &SearchFilter<'_>,
) -> Result<(String, Vec<Value>), &'static str> {
    compile_search_page_query(account_id, query, filter, None, None)
}

/// Same scoped query with an optional keyset cursor (`rowid > after_id`) and row limit.
pub fn compile_search_page_query(
    account_id: &str,
    query: &str,
    filter: &SearchFilter<'_>,
    after_id: Option<i64>,
    limit: Option<i64>,
) -> Result<(String, Vec<Value>), &'static str> {
    let match_query = prepare_match_query(query)?;
    let mut sql = String::from(SEARCH_SQL_BASE);
    let mut values = vec![Value::Text(match_query), Value::Text(account_id.to_owned())];

    if let Some(folder_id) = filter.folder_id {
        sql.push_str(" AND message_meta.folder_id = ?");
        values.push(Value::Text(folder_id.to_owned()));
    }
    if let Some(sender) = filter.sender {
        sql.push_str(" AND message_meta.sender = ?");
        values.push(Value::Text(normalize_sender(sender)));
    }
    if let Some(received_from) = filter.received_from {
        sql.push_str(" AND message_meta.received_at >= ?");
        values.push(Value::Integer(received_from));
    }
    if let Some(received_before) = filter.received_before {
        sql.push_str(" AND message_meta.received_at < ?");
        values.push(Value::Integer(received_before));
    }
    if let Some(after_id) = after_id {
        sql.push_str(" AND message_fts.rowid > ?");
        values.push(Value::Integer(after_id));
    }
    sql.push_str(" ORDER BY message_fts.rowid");
    if let Some(limit) = limit {
        sql.push_str(" LIMIT ?");
        values.push(Value::Integer(limit));
    }

    Ok((sql, values))
}

pub fn search_filtered(
    connection: &Connection,
    account_id: &str,
    query: &str,
    filter: &SearchFilter<'_>,
) -> Result<Vec<i64>, SearchError> {
    search_page(connection, account_id, query, filter, None, None)
}

pub fn search_page(
    connection: &Connection,
    account_id: &str,
    query: &str,
    filter: &SearchFilter<'_>,
    after_id: Option<i64>,
    limit: Option<i64>,
) -> Result<Vec<i64>, SearchError> {
    let (sql, values) = compile_search_page_query(account_id, query, filter, after_id, limit)
        .map_err(SearchError::InvalidQuery)?;
    let mut statement = connection.prepare(&sql)?;
    let ids = statement
        .query_map(params_from_iter(values.iter()), |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<i64>>>()?;
    Ok(ids)
}

fn escape_like_query(query: &str) -> String {
    query
        .replace('!', "!!")
        .replace('%', "!%")
        .replace('_', "!_")
}

pub fn search_short_query(
    connection: &mut Connection,
    account_id: &str,
    folder_id: &str,
    query: &str,
) -> Result<ShortSearchResult, ShortSearchError> {
    if account_id.is_empty() || folder_id.is_empty() {
        return Err(ShortSearchError::MissingScope);
    }

    if query.len() > SHORT_SEARCH_MAX_INPUT_BYTES {
        return Err(ShortSearchError::InvalidQuery);
    }
    let normalized_query = normalize(query);
    if !(1..=2).contains(&normalized_query.chars().count()) {
        return Err(ShortSearchError::InvalidQuery);
    }

    let transaction = connection.transaction()?;
    let scoped_message_count: i64 = transaction.query_row(
        SHORT_SEARCH_SCOPE_COUNT_SQL,
        params![account_id, folder_id, SHORT_SEARCH_SCOPE_LIMIT + 1],
        |row| row.get(0),
    )?;
    if scoped_message_count > SHORT_SEARCH_SCOPE_LIMIT {
        return Err(ShortSearchError::ScopeTooBroad);
    }

    let pattern = format!("%{}%", escape_like_query(&normalized_query));
    let mut statement = transaction.prepare(SHORT_SEARCH_RESULTS_SQL)?;
    let mut ids = statement
        .query_map(
            params![
                account_id,
                folder_id,
                pattern,
                SHORT_SEARCH_RESULT_LIMIT as i64 + 1
            ],
            |row| row.get(0),
        )?
        .collect::<rusqlite::Result<Vec<i64>>>()?;
    let truncated = ids.len() > SHORT_SEARCH_RESULT_LIMIT;
    ids.truncate(SHORT_SEARCH_RESULT_LIMIT);
    drop(statement);
    transaction.commit()?;
    Ok(ShortSearchResult { ids, truncated })
}

// Indexes one message and its normalized document atomically. A body that was not fetched is
// stored empty and excluded from search until `update_message_text` supplies it.
pub fn index_message(
    connection: &Connection,
    account_id: &str,
    subject: &str,
    body: &str,
    metadata: &MessageMetadata<'_>,
    body_indexed: bool,
) -> rusqlite::Result<i64> {
    // Shared connections keep the borrowed API; nested transactions fail at runtime.
    let transaction = connection.unchecked_transaction()?;
    transaction.execute(
        "INSERT INTO message_meta (account_id, folder_id, sender, received_at)
             VALUES (?1, ?2, ?3, ?4)",
        params![
            account_id,
            metadata.folder_id,
            normalize_sender(metadata.sender),
            metadata.received_at
        ],
    )?;
    let id = transaction.last_insert_rowid();
    transaction.execute(
        "INSERT INTO message_search_documents
         (id, account_id, subject, body, body_indexed, normalization_version)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            id,
            account_id,
            normalize(subject),
            if body_indexed {
                normalize(body)
            } else {
                String::new()
            },
            body_indexed,
            SEARCH_NORMALIZATION_VERSION
        ],
    )?;
    transaction.commit()?;
    Ok(id)
}

/// Product indexing for a message row that sync already created: stores the normalized sender
/// and replaces the search document atomically. Returns false if the message does not belong
/// to `account_id` (nothing is written).
pub fn index_message_document(
    connection: &Connection,
    account_id: &str,
    message_id: i64,
    subject: &str,
    sender: &str,
    body: &str,
    body_indexed: bool,
) -> rusqlite::Result<bool> {
    let transaction = connection.unchecked_transaction()?;
    let written = write_message_document(
        &transaction,
        account_id,
        message_id,
        subject,
        sender,
        body,
        body_indexed,
    )?;
    if written {
        transaction.commit()?;
    }
    Ok(written)
}

/// Same as `index_message_document` but for callers that already hold a transaction.
pub fn write_message_document(
    transaction: &Connection,
    account_id: &str,
    message_id: i64,
    subject: &str,
    sender: &str,
    body: &str,
    body_indexed: bool,
) -> rusqlite::Result<bool> {
    let updated = transaction.execute(
        "UPDATE messages SET sender = ?1 WHERE id = ?2 AND account_id = ?3",
        params![normalize_sender(sender), message_id, account_id],
    )?;
    if updated != 1 {
        return Ok(false);
    }
    transaction.execute(
        "DELETE FROM message_search_documents WHERE id = ?1 AND account_id = ?2",
        params![message_id, account_id],
    )?;
    transaction.execute(
        "INSERT INTO message_search_documents
         (id, account_id, subject, body, body_indexed, normalization_version)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            message_id,
            account_id,
            normalize(subject),
            if body_indexed {
                normalize(body)
            } else {
                String::new()
            },
            body_indexed,
            SEARCH_NORMALIZATION_VERSION
        ],
    )?;
    Ok(true)
}

pub fn update_message_metadata(
    transaction: &Connection,
    account_id: &str,
    message_id: i64,
    subject: &str,
    sender: &str,
) -> rusqlite::Result<bool> {
    let updated = transaction.execute(
        "UPDATE messages SET sender = ?1 WHERE id = ?2 AND account_id = ?3",
        params![normalize_sender(sender), message_id, account_id],
    )?;
    if updated != 1 {
        return Ok(false);
    }
    let document_updated = transaction.execute(
        "UPDATE message_search_documents SET subject = ?1 WHERE id = ?2 AND account_id = ?3",
        params![normalize(subject), message_id, account_id],
    )?;
    if document_updated != 1 {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }
    Ok(true)
}

// Normalization happens in Rust, so text updates go through this helper instead of an SQL
// trigger. The metadata row and FTS row must both belong to the caller's account.
pub fn update_message_text(
    connection: &mut Connection,
    account_id: &str,
    message_id: i64,
    subject: &str,
    body: &str,
) -> rusqlite::Result<bool> {
    let transaction = connection.transaction()?;
    let owned = transaction.query_row(
        "SELECT EXISTS(SELECT 1 FROM message_meta WHERE id = ?1 AND account_id = ?2)",
        params![message_id, account_id],
        |row| row.get::<_, bool>(0),
    )?;
    if !owned {
        return Ok(false);
    }
    let changed = transaction.execute(
        "UPDATE message_search_documents
         SET subject = ?1, body = ?2, body_indexed = 1, normalization_version = ?3
         WHERE id = ?4 AND account_id = ?5",
        params![
            normalize(subject),
            normalize(body),
            SEARCH_NORMALIZATION_VERSION,
            message_id,
            account_id
        ],
    )?;
    if changed != 1 {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }
    transaction.commit()?;
    Ok(true)
}

pub fn reindex_stale_search_documents(
    connection: &mut Connection,
    account_id: &str,
) -> Result<usize, ReindexError> {
    let transaction = connection.transaction()?;
    let highest_version: Option<i64> =
        transaction.query_row(SEARCH_DOCUMENT_HIGHEST_VERSION_SQL, [account_id], |row| {
            row.get(0)
        })?;
    if let Some(stored_version) = highest_version
        && stored_version > SEARCH_NORMALIZATION_VERSION
    {
        return Err(ReindexError::FutureNormalizationVersion {
            stored: stored_version,
            supported: SEARCH_NORMALIZATION_VERSION,
        });
    }

    let stale_documents = {
        let mut statement = transaction.prepare(SEARCH_DOCUMENT_STALE_VERSIONS_SQL)?;
        statement
            .query_map(params![account_id, SEARCH_NORMALIZATION_VERSION], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };

    for (message_id, subject, body) in &stale_documents {
        let updated =
            update_stale_search_document(&transaction, account_id, *message_id, subject, body)?;
        if updated != 1 {
            return Err(rusqlite::Error::QueryReturnedNoRows.into());
        }
    }

    let updated_count = stale_documents.len();
    transaction.commit()?;
    Ok(updated_count)
}

pub fn update_stale_search_document(
    connection: &Connection,
    account_id: &str,
    message_id: i64,
    subject: &str,
    body: &str,
) -> rusqlite::Result<usize> {
    connection.execute(
        "UPDATE message_search_documents
         SET subject = ?1, body = ?2, normalization_version = ?3
         WHERE id = ?4 AND account_id = ?5",
        params![
            normalize(subject),
            normalize(body),
            SEARCH_NORMALIZATION_VERSION,
            message_id,
            account_id
        ],
    )
}

pub fn delete_message(
    connection: &Connection,
    account_id: &str,
    message_id: i64,
) -> rusqlite::Result<bool> {
    let deleted = connection.execute(
        "DELETE FROM message_meta WHERE id = ?1 AND account_id = ?2",
        params![message_id, account_id],
    )?;
    Ok(deleted == 1)
}

pub fn delete_account_search_data(
    connection: &mut Connection,
    account_id: &str,
) -> rusqlite::Result<bool> {
    let transaction = connection.transaction()?;
    let deleted_metadata = transaction.execute(
        "DELETE FROM message_meta WHERE account_id = ?1",
        [account_id],
    )?;
    transaction.commit()?;
    Ok(deleted_metadata > 0)
}

pub fn rebuild_search_index(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute(
        "INSERT INTO message_fts (message_fts) VALUES ('rebuild')",
        [],
    )?;
    Ok(())
}

pub fn check_search_index_integrity(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute(
        "INSERT INTO message_fts (message_fts, rank) VALUES ('integrity-check', 1)",
        [],
    )?;
    Ok(())
}
