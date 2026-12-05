use rusqlite::{Connection, params, params_from_iter, types::Value};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use unicode_normalization::UnicodeNormalization;

const CRASH_TEST_DB_ENV: &str = "MAIL_CLIENT_SEARCH_CRASH_TEST_DB";
const CRASH_TEST_MODE_ENV: &str = "MAIL_CLIENT_SEARCH_CRASH_TEST_MODE";
const CRASH_TEST_READY_SUFFIX: &str = ".ready";
const CRASH_TEST_EXIT_CODE: i32 = 73;
const CRASH_TEST_COMMIT_EXIT_CODE: i32 = 74;
const BENCHMARK_MESSAGE_COUNT: usize = 100_000;
const BENCHMARK_BODY_BYTES: usize = 10 * 1024;
const BENCHMARK_QUERY_COUNT: usize = 100;
const BENCHMARK_MAX_DATABASE_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const SEARCH_NORMALIZATION_VERSION: i64 = 1;
const SEARCH_DOCUMENT_HIGHEST_VERSION_SQL: &str = "
    SELECT MAX(normalization_version)
    FROM message_search_documents
    WHERE account_id = ?1
";
const SEARCH_DOCUMENT_STALE_VERSIONS_SQL: &str = "
    SELECT id, subject, body FROM message_search_documents
    WHERE account_id = ?1 AND normalization_version < ?2
    ORDER BY id
";
const SHORT_SEARCH_MAX_INPUT_BYTES: usize = 256;
const SHORT_SEARCH_SCOPE_LIMIT: i64 = 10_000;
const SHORT_SEARCH_RESULT_LIMIT: usize = 200;

fn normalize(text: &str) -> String {
    text.nfkc()
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn crash_test_ready_path(database_path: &Path) -> PathBuf {
    let mut path = database_path.as_os_str().to_os_string();
    path.push(CRASH_TEST_READY_SUFFIX);
    PathBuf::from(path)
}

fn create_crash_test_ready_marker(database_path: &Path) -> std::io::Result<()> {
    let mut ready_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(crash_test_ready_path(database_path))?;
    ready_file.write_all(b"ready")?;
    ready_file.sync_all()
}

fn wait_for_crash_test_ready(child: &mut Child, ready_path: &Path) -> Result<(), &'static str> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match fs::read(ready_path) {
            Ok(contents) if contents == b"ready" => return Ok(()),
            Ok(_) => return Err("child readiness marker was malformed"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("failed to read child readiness marker"),
        }

        if child
            .try_wait()
            .map_err(|_| "failed to inspect child process")?
            .is_some()
        {
            return Err("child exited before becoming ready");
        }
        if Instant::now() >= deadline {
            return Err("child readiness timed out");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn kill_crash_test_child_after_ready(database_path: &Path, mode: &str) -> ExitStatus {
    let ready_path = crash_test_ready_path(database_path);
    let mut child =
        Command::new(std::env::current_exe().expect("resolve current integration-test executable"))
            .args([
                "--exact",
                "ac19_child_exits_with_uncommitted_search_write",
                "--nocapture",
            ])
            .env(CRASH_TEST_DB_ENV, database_path)
            .env(CRASH_TEST_MODE_ENV, mode)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start crash-recovery child process");
    if let Err(reason) = wait_for_crash_test_ready(&mut child, &ready_path) {
        let _ = child.kill();
        let _ = child.wait();
        panic!("child did not reach its WAL readiness barrier: {reason}");
    }
    child.kill().expect("forcibly terminate the WAL child");
    child
        .wait()
        .expect("wait for forcibly terminated WAL child")
}

fn prepare_match_query(query: &str) -> Result<String, &'static str> {
    let normalized = normalize(query);
    if normalized.chars().count() < 3 {
        return Err("search requires at least three normalized characters");
    }

    Ok(format!("\"{}\"", normalized.replace('"', "\"\"")))
}

struct MessageMetadata<'a> {
    folder_id: &'a str,
    sender: &'a str,
    received_at: i64,
}

const DEFAULT_METADATA: MessageMetadata<'static> = MessageMetadata {
    folder_id: "inbox",
    sender: "sender@example.test",
    received_at: 0,
};

#[derive(Default)]
struct SearchFilter<'a> {
    folder_id: Option<&'a str>,
    sender: Option<&'a str>,
    received_from: Option<i64>,
    received_before: Option<i64>,
}

#[derive(Debug)]
enum ShortSearchError {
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
enum ReindexError {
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

struct ShortSearchResult {
    ids: Vec<i64>,
    truncated: bool,
}

const SEARCH_SQL_BASE: &str = "
    SELECT message_fts.rowid FROM message_fts
    JOIN message_meta ON message_meta.id = message_fts.rowid
    WHERE message_fts MATCH ?1
      AND message_fts.account_id = ?2
      AND message_meta.account_id = ?2
";

const SHORT_SEARCH_SCOPE_COUNT_SQL: &str = "
    SELECT COUNT(*) FROM (
        SELECT 1 FROM message_meta
        WHERE account_id = ?1 AND folder_id = ?2
        LIMIT ?3
    )
";

const SHORT_SEARCH_RESULTS_SQL: &str = "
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

fn normalize_sender(sender: &str) -> String {
    sender.trim().to_ascii_lowercase()
}

fn compile_search_query(
    account_id: &str,
    query: &str,
    filter: &SearchFilter<'_>,
) -> (String, Vec<Value>) {
    let match_query = prepare_match_query(query).expect("valid three-character search query");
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
    sql.push_str(" ORDER BY message_fts.rowid");

    (sql, values)
}

fn create_index() -> Connection {
    let connection = Connection::open_in_memory().expect("open in-memory SQLite");
    create_schema(&connection);
    connection
}

fn create_schema(connection: &Connection) {
    connection
        .execute_batch(
            "PRAGMA foreign_keys = ON;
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
            END;",
        )
        .expect("create FTS5 trigram index");
}

// Normalization happens in Rust, so text updates go through this helper instead of an SQL
// trigger. The metadata row and FTS row must both belong to the caller's account.
fn update_message_text(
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

fn reindex_stale_search_documents(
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

fn update_stale_search_document(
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
fn delete_message(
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

fn delete_account_search_data(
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

fn index_row_counts(connection: &Connection) -> (i64, i64) {
    let count = |table: &str| {
        connection
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .expect("count index rows")
    };
    (count("message_meta"), count("message_search_documents"))
}

fn assert_search_index_consistent(connection: &Connection) {
    connection
        .execute(
            "INSERT INTO message_fts (message_fts, rank) VALUES ('integrity-check', 1)",
            [],
        )
        .expect("FTS index matches canonical search documents");
}

fn rebuild_search_index(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute(
        "INSERT INTO message_fts (message_fts) VALUES ('rebuild')",
        [],
    )?;
    Ok(())
}

fn insert_message(connection: &Connection, account_id: &str, subject: &str, body: &str) {
    insert_message_with_metadata(connection, account_id, subject, body, &DEFAULT_METADATA)
        .expect("insert message and normalized index");
}

fn insert_message_with_metadata(
    connection: &Connection,
    account_id: &str,
    subject: &str,
    body: &str,
    metadata: &MessageMetadata<'_>,
) -> rusqlite::Result<i64> {
    insert_message_with_body_state(connection, account_id, subject, body, metadata, true)
}

fn insert_message_with_body_state(
    connection: &Connection,
    account_id: &str,
    subject: &str,
    body: &str,
    metadata: &MessageMetadata<'_>,
    body_indexed: bool,
) -> rusqlite::Result<i64> {
    // Shared fixture connections keep the existing API; nested transactions fail at runtime.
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

fn search(connection: &Connection, account_id: &str, query: &str) -> Vec<i64> {
    search_filtered(connection, account_id, query, &SearchFilter::default())
}

// Every optional condition is a fixed SQL clause bound by parameter; no filter text is
// interpolated into SQL and metadata is always joined through the same account scope.
fn search_filtered(
    connection: &Connection,
    account_id: &str,
    query: &str,
    filter: &SearchFilter<'_>,
) -> Vec<i64> {
    let (sql, values) = compile_search_query(account_id, query, filter);
    let mut statement = connection
        .prepare(&sql)
        .expect("prepare scoped trigram query");
    statement
        .query_map(params_from_iter(values.iter()), |row| row.get(0))
        .expect("execute scoped trigram query")
        .collect::<rusqlite::Result<Vec<i64>>>()
        .expect("collect search results")
}

fn escape_like_query(query: &str) -> String {
    query
        .replace('!', "!!")
        .replace('%', "!%")
        .replace('_', "!_")
}

fn search_short_query(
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

struct TemporaryDatabase {
    path: PathBuf,
}

impl TemporaryDatabase {
    fn create() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before Unix epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "mail-client-search-{}-{nonce}.sqlite",
            std::process::id()
        ));
        File::options()
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("create temporary search database");
        Self { path }
    }

    fn cleanup(&self) -> std::io::Result<()> {
        for suffix in ["", "-journal", "-wal", "-shm"] {
            let mut path = self.path.as_os_str().to_os_string();
            path.push(suffix);
            match fs::remove_file(PathBuf::from(path)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        match fs::remove_file(crash_test_ready_path(&self.path)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }
}

impl Drop for TemporaryDatabase {
    fn drop(&mut self) {
        if let Err(error) = self.cleanup() {
            eprintln!("temporary search database cleanup failed: {}", error.kind());
        }
    }
}

fn benchmark_body(bucket: usize, message_number: usize) -> String {
    const PARAGRAPHS: [&str; 8] = [
        "受信した内容を確認し、予定と会議の情報を整理しました。",
        "必要な資料を共有し、次回までの作業項目を記録しました。",
        "変更内容を確認した後、関係者へ結果を連絡しました。",
        "日程と担当を調整し、確認事項を一覧にまとめました。",
        "先日の打ち合わせについて、追加情報をお知らせします。",
        "依頼された項目を確認し、対応状況を更新しました。",
        "会議の概要と次の手順を記録したメッセージです。",
        "資料の内容を確認し、質問への回答をまとめました。",
    ];

    let mut body = format!("分類{bucket:03}");
    let mut seed = message_number as u64 + 1;
    while body.len() + 1 + PARAGRAPHS[0].len() <= BENCHMARK_BODY_BYTES {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let paragraph = PARAGRAPHS[(seed as usize) % PARAGRAPHS.len()];
        if body.len() + 1 + paragraph.len() > BENCHMARK_BODY_BYTES {
            break;
        }
        body.push(' ');
        body.push_str(paragraph);
    }
    while body.len() < BENCHMARK_BODY_BYTES {
        body.push('x');
    }
    assert_eq!(body.len(), BENCHMARK_BODY_BYTES);
    body
}

#[test]
fn ac18_matches_japanese_substrings_and_normalizes_fullwidth_text() {
    let connection = create_index();
    insert_message(&connection, "account-a", "ﾒｰﾙ ＡＢＣ", "東京でメールを読む");

    assert_eq!(search(&connection, "account-a", "東京で"), vec![1]);
    assert_eq!(search(&connection, "account-a", "メール"), vec![1]);
    assert_eq!(search(&connection, "account-a", "ABC"), vec![1]);
}

#[test]
fn ac18_normalizes_halfwidth_katakana_and_collapses_whitespace() {
    let connection = create_index();
    insert_message(&connection, "account-a", "ﾒｰﾙ", "東京 \nで\tメール");

    assert_eq!(search(&connection, "account-a", "メール"), vec![1]);
    assert_eq!(search(&connection, "account-a", "ﾒｰﾙ"), vec![1]);
    assert_eq!(search(&connection, "account-a", "東京\tで"), vec![1]);
}

#[test]
fn ac18_matches_normalized_voicing_marks_and_ascii_case_insensitively() {
    let connection = create_index();
    insert_message(
        &connection,
        "account-a",
        "カ\u{3099}タカナ",
        "Rust mail search",
    );
    insert_message(&connection, "account-a", "ガタカナ", "");

    assert_eq!(search(&connection, "account-a", "ガタカナ"), vec![1, 2]);
    assert_eq!(
        search(&connection, "account-a", "カ\u{3099}タカナ"),
        vec![1, 2]
    );
    assert_eq!(search(&connection, "account-a", "MAIL"), vec![1]);
}

#[test]
fn ac18_records_non_ascii_case_matching_behavior() {
    let connection = create_index();
    insert_message(&connection, "account-a", "", "Äpfel café");
    insert_message(&connection, "account-a", "", "äpfel cafe");

    assert_eq!(search(&connection, "account-a", "ÄPFEL"), vec![1, 2]);
    assert_eq!(search(&connection, "account-a", "äpfel"), vec![1, 2]);
    assert_eq!(search(&connection, "account-a", "café"), vec![1]);
    assert_eq!(search(&connection, "account-a", "cafe"), vec![2]);
}

#[test]
fn ac18_uses_unicode_scalar_count_for_trigram_minimum() {
    let connection = create_index();
    insert_message(&connection, "account-a", "", "東京😀で検索");

    assert_eq!(search(&connection, "account-a", "東京😀"), vec![1]);
    assert!(prepare_match_query("😀😃").is_err());
}

#[test]
fn ac18_applies_trigram_minimum_after_nfkc_expansion() {
    let connection = create_index();
    insert_message(&connection, "account-a", "", "株式会社のメール");

    assert_eq!(search(&connection, "account-a", "㍿"), vec![1]);
}

#[test]
fn ac18_reindexes_documents_from_older_normalization_version_in_account_scope() {
    let mut connection = create_index();
    let legacy_id = insert_message_with_metadata(
        &connection,
        "account-a",
        "一時的な件名",
        "旧本文",
        &DEFAULT_METADATA,
    )
    .expect("insert legacy search document");
    let current_id = insert_message_with_metadata(
        &connection,
        "account-b",
        "京都の会議",
        "",
        &DEFAULT_METADATA,
    )
    .expect("insert current search document");

    connection
        .execute(
            "UPDATE message_search_documents
             SET subject = ?1, body = ?2, normalization_version = 0
             WHERE id = ?3 AND account_id = ?4",
            params!["㍿ＡＢＣ", "東京 \nで\tｶﾞｽ商品", legacy_id, "account-a"],
        )
        .expect("simulate a document stored with the previous normalization policy");
    assert!(search(&connection, "account-a", "株式会社").is_empty());
    assert!(search(&connection, "account-a", "東京 で").is_empty());
    assert!(search(&connection, "account-a", "ガス商").is_empty());
    assert_eq!(search(&connection, "account-b", "京都の"), vec![current_id]);

    let legacy_version: i64 = connection
        .query_row(
            "SELECT normalization_version FROM message_search_documents WHERE id = ?1",
            [legacy_id],
            |row| row.get(0),
        )
        .expect("read legacy normalization version");
    assert_eq!(legacy_version, 0);

    assert_eq!(
        reindex_stale_search_documents(&mut connection, "account-a")
            .expect("reindex only account-a's stale documents"),
        1
    );
    assert_eq!(
        search(&connection, "account-a", "株式会社"),
        vec![legacy_id]
    );
    assert_eq!(search(&connection, "account-a", "東京 で"), vec![legacy_id]);
    assert_eq!(search(&connection, "account-a", "ガス商"), vec![legacy_id]);
    assert_eq!(search(&connection, "account-b", "京都の"), vec![current_id]);
    assert_eq!(
        reindex_stale_search_documents(&mut connection, "account-a")
            .expect("repeat account-a reindex"),
        0
    );

    let stored_document: (String, String, i64) = connection
        .query_row(
            "SELECT subject, body, normalization_version
             FROM message_search_documents WHERE id = ?1 AND account_id = ?2",
            params![legacy_id, "account-a"],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("read reindexed canonical document");
    assert_eq!(
        stored_document,
        (
            "株式会社ABC".to_owned(),
            "東京 で ガス商品".to_owned(),
            SEARCH_NORMALIZATION_VERSION
        )
    );
    assert_search_index_consistent(&connection);
}

#[test]
fn ac18_reindex_rejects_future_normalization_versions_without_mutation() {
    let mut connection = create_index();
    let future_id = insert_message_with_metadata(
        &connection,
        "account-a",
        "初期件名",
        "初期本文",
        &DEFAULT_METADATA,
    )
    .expect("insert future-version document");
    let stale_id = insert_message_with_metadata(
        &connection,
        "account-b",
        "旧件名",
        "旧本文",
        &DEFAULT_METADATA,
    )
    .expect("insert separate stale document");
    connection
        .execute(
            "UPDATE message_search_documents
             SET subject = ?1, body = ?2, normalization_version = 2
             WHERE id = ?3 AND account_id = 'account-a'",
            params!["ＡＢＣ", "未来version本文", future_id],
        )
        .expect("simulate a document from a newer normalization policy");
    connection
        .execute(
            "UPDATE message_search_documents
             SET subject = ?1, body = ?2, normalization_version = 0
             WHERE id = ?3 AND account_id = 'account-b'",
            params!["㍿ＤＥＦ", "東京 \nで\tｶﾞｽ商品", stale_id],
        )
        .expect("simulate a stale document in another account");
    assert_search_index_consistent(&connection);

    let error = reindex_stale_search_documents(&mut connection, "account-a")
        .expect_err("future normalization version must stop reindex");
    assert!(matches!(
        error,
        ReindexError::FutureNormalizationVersion {
            stored: 2,
            supported: SEARCH_NORMALIZATION_VERSION
        }
    ));
    assert!(connection.is_autocommit());

    let future_document: (String, String, i64) = connection
        .query_row(
            "SELECT subject, body, normalization_version
             FROM message_search_documents WHERE id = ?1 AND account_id = 'account-a'",
            [future_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("read unchanged future-version document");
    assert_eq!(
        future_document,
        ("ＡＢＣ".to_owned(), "未来version本文".to_owned(), 2)
    );
    let other_account_document: (String, String, i64) = connection
        .query_row(
            "SELECT subject, body, normalization_version
             FROM message_search_documents WHERE id = ?1 AND account_id = 'account-b'",
            [stale_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("read untouched other-account document");
    assert_eq!(
        other_account_document,
        ("㍿ＤＥＦ".to_owned(), "東京 \nで\tｶﾞｽ商品".to_owned(), 0)
    );
    assert!(search(&connection, "account-a", "ABC").is_empty());
    assert!(search(&connection, "account-b", "株式会社").is_empty());
    assert_search_index_consistent(&connection);

    assert_eq!(
        reindex_stale_search_documents(&mut connection, "account-b")
            .expect("reindex account-b's older version independently"),
        1
    );
    assert_eq!(
        search(&connection, "account-b", "株式会社DEF"),
        vec![stale_id]
    );
    assert!(search(&connection, "account-a", "ABC").is_empty());
    let future_version: i64 = connection
        .query_row(
            "SELECT normalization_version FROM message_search_documents
             WHERE id = ?1 AND account_id = 'account-a'",
            [future_id],
            |row| row.get(0),
        )
        .expect("confirm future-version document remains untouched");
    assert_eq!(future_version, 2);
    assert_search_index_consistent(&connection);
}

#[test]
fn ac18_file_backed_reindex_failure_rolls_back_prior_document_updates() {
    let database = TemporaryDatabase::create();
    let first_id;
    let second_id;
    {
        let mut connection =
            Connection::open(&database.path).expect("open persistent search database");
        create_schema(&connection);
        first_id = insert_message_with_metadata(
            &connection,
            "account-a",
            "初期件名1",
            "初期本文1",
            &DEFAULT_METADATA,
        )
        .expect("insert first stale document");
        second_id = insert_message_with_metadata(
            &connection,
            "account-a",
            "初期件名2",
            "初期本文2",
            &DEFAULT_METADATA,
        )
        .expect("insert second stale document");
        insert_message(&connection, "account-b", "京都の会議", "");
        connection
            .execute(
                "UPDATE message_search_documents
                 SET subject = ?1, body = ?2, normalization_version = 0
                 WHERE id = ?3 AND account_id = 'account-a'",
                params!["㍿ＡＢＣ", "東京 \nで\tｶﾞｽ商品", first_id],
            )
            .expect("simulate first legacy normalization document");
        connection
            .execute(
                "UPDATE message_search_documents
                 SET subject = ?1, body = ?2, normalization_version = 0
                 WHERE id = ?3 AND account_id = 'account-a'",
                params!["大阪ＤＥＦ", "大阪 \nで\tﾒｰﾙ", second_id],
            )
            .expect("simulate second legacy normalization document");
        connection
            .execute_batch(&format!(
                "CREATE TRIGGER reject_second_stale_document_update
                 BEFORE UPDATE ON message_search_documents
                 WHEN old.id = {second_id}
                 BEGIN
                     SELECT RAISE(ABORT, 'fixture rejected stale document update');
                 END"
            ))
            .expect("install synthetic reindex failure on second document");

        let error = reindex_stale_search_documents(&mut connection, "account-a")
            .expect_err("second stale-document update must fail the reindex transaction");
        assert!(matches!(
            error,
            ReindexError::Sqlite(rusqlite::Error::SqliteFailure(error, _))
                if error.code == rusqlite::ErrorCode::ConstraintViolation
        ));
        assert!(connection.is_autocommit());

        let first_document: (String, String, i64) = connection
            .query_row(
                "SELECT subject, body, normalization_version
                 FROM message_search_documents WHERE id = ?1 AND account_id = 'account-a'",
                [first_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .expect("read first document after reindex rollback");
        assert_eq!(
            first_document,
            ("㍿ＡＢＣ".to_owned(), "東京 \nで\tｶﾞｽ商品".to_owned(), 0)
        );
        let second_document: (String, String, i64) = connection
            .query_row(
                "SELECT subject, body, normalization_version
                 FROM message_search_documents WHERE id = ?1 AND account_id = 'account-a'",
                [second_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .expect("read second document after reindex rollback");
        assert_eq!(
            second_document,
            ("大阪ＤＥＦ".to_owned(), "大阪 \nで\tﾒｰﾙ".to_owned(), 0)
        );
        assert!(search(&connection, "account-a", "株式会社").is_empty());
        assert!(search(&connection, "account-a", "ガス商").is_empty());
        assert_eq!(search(&connection, "account-b", "京都の"), vec![3]);
        assert_search_index_consistent(&connection);

        connection
            .execute_batch("DROP TRIGGER reject_second_stale_document_update")
            .expect("remove synthetic reindex failure");
        assert_eq!(
            reindex_stale_search_documents(&mut connection, "account-a")
                .expect("retry account-scoped stale reindex"),
            2
        );
        assert_eq!(search(&connection, "account-a", "株式会社"), vec![first_id]);
        assert_eq!(search(&connection, "account-a", "ガス商"), vec![first_id]);
        assert_eq!(search(&connection, "account-a", "メール"), vec![second_id]);
        assert_eq!(search(&connection, "account-b", "京都の"), vec![3]);
        assert_search_index_consistent(&connection);
    }

    {
        let connection =
            Connection::open(&database.path).expect("reopen reindexed search database");
        assert_eq!(search(&connection, "account-a", "株式会社"), vec![first_id]);
        assert_eq!(search(&connection, "account-a", "ガス商"), vec![first_id]);
        assert_eq!(search(&connection, "account-a", "メール"), vec![second_id]);
        assert_eq!(search(&connection, "account-b", "京都の"), vec![3]);
        assert_search_index_consistent(&connection);
    }
    database
        .cleanup()
        .expect("remove temporary persistent search database");
}

#[test]
fn ac18_short_query_is_account_folder_scoped_and_escapes_like_metacharacters() {
    let mut connection = create_index();
    let inbox = MessageMetadata {
        folder_id: "inbox",
        ..DEFAULT_METADATA
    };
    let archive = MessageMetadata {
        folder_id: "archive",
        ..DEFAULT_METADATA
    };
    let scoped_id = insert_message_with_metadata(&connection, "account-a", "東京計画", "", &inbox)
        .expect("insert matching inbox message");
    insert_message_with_metadata(&connection, "account-a", "東京資料", "", &archive)
        .expect("insert matching archive message");
    insert_message_with_metadata(&connection, "account-b", "東京会議", "", &inbox)
        .expect("insert matching other-account message");
    let percent_id =
        insert_message_with_metadata(&connection, "account-a", "100% complete", "", &inbox)
            .expect("insert literal percent message");
    let underscore_id =
        insert_message_with_metadata(&connection, "account-a", "value_under", "", &inbox)
            .expect("insert literal underscore message");
    let escape_id = insert_message_with_metadata(&connection, "account-a", "wait! now", "", &inbox)
        .expect("insert literal escape-character message");

    let result = search_short_query(&mut connection, "account-a", "inbox", "東京")
        .expect("search within account and folder scope");
    assert_eq!(result.ids, vec![scoped_id]);
    assert!(!result.truncated);
    assert!(connection.is_autocommit());
    assert_eq!(
        search_short_query(&mut connection, "account-a", "inbox", "%")
            .expect("search literal percent")
            .ids,
        vec![percent_id]
    );
    assert_eq!(
        search_short_query(&mut connection, "account-a", "inbox", "_")
            .expect("search literal underscore")
            .ids,
        vec![underscore_id]
    );
    assert_eq!(
        search_short_query(&mut connection, "account-a", "inbox", "!")
            .expect("search literal escape character")
            .ids,
        vec![escape_id]
    );
    assert!(matches!(
        search_short_query(&mut connection, "", "inbox", "a"),
        Err(ShortSearchError::MissingScope)
    ));
    assert!(matches!(
        search_short_query(&mut connection, "account-a", "", "a"),
        Err(ShortSearchError::MissingScope)
    ));
    assert!(matches!(
        search_short_query(&mut connection, "account-a", "inbox", ""),
        Err(ShortSearchError::InvalidQuery)
    ));
    assert!(matches!(
        search_short_query(&mut connection, "account-a", "inbox", "東京で"),
        Err(ShortSearchError::InvalidQuery)
    ));
    assert!(matches!(
        search_short_query(&mut connection, "account-a", "inbox", &"x".repeat(257)),
        Err(ShortSearchError::InvalidQuery)
    ));
}

#[test]
fn ac18_short_query_scope_count_and_like_search_use_the_metadata_index() {
    let connection = create_index();
    let scope_plan_sql = format!("EXPLAIN QUERY PLAN {SHORT_SEARCH_SCOPE_COUNT_SQL}");
    let scope_plan = connection
        .prepare(&scope_plan_sql)
        .expect("prepare short-query scope plan")
        .query_map(
            params!["account-a", "inbox", SHORT_SEARCH_SCOPE_LIMIT + 1],
            |row| row.get::<_, String>(3),
        )
        .expect("explain short-query scope count")
        .collect::<rusqlite::Result<Vec<_>>>()
        .expect("collect short-query scope plan");
    assert!(
        scope_plan
            .iter()
            .any(|detail| detail.contains("message_meta_scope")),
        "scope count must use the account/folder metadata index: {scope_plan:?}"
    );

    let result_plan_sql = format!("EXPLAIN QUERY PLAN {SHORT_SEARCH_RESULTS_SQL}");
    let result_plan = connection
        .prepare(&result_plan_sql)
        .expect("prepare short-query result plan")
        .query_map(
            params![
                "account-a",
                "inbox",
                "%会%",
                SHORT_SEARCH_RESULT_LIMIT as i64 + 1
            ],
            |row| row.get::<_, String>(3),
        )
        .expect("explain short-query result lookup")
        .collect::<rusqlite::Result<Vec<_>>>()
        .expect("collect short-query result plan");
    assert!(
        result_plan
            .iter()
            .any(|detail| detail.contains("message_meta_scope")),
        "short-query result lookup must use the account/folder metadata index: {result_plan:?}"
    );
    assert!(
        !result_plan.iter().any(|detail| {
            detail.contains("SCAN document") || detail.contains("SCAN message_search_documents")
        }),
        "short-query result lookup must not scan all canonical documents: {result_plan:?}"
    );
}

#[test]
fn ac18_reindex_version_queries_use_account_version_index() {
    let connection = create_index();
    let highest_version_plan_sql =
        format!("EXPLAIN QUERY PLAN {SEARCH_DOCUMENT_HIGHEST_VERSION_SQL}");
    let highest_version_plan = connection
        .prepare(&highest_version_plan_sql)
        .expect("prepare highest-version query plan")
        .query_map(["account-a"], |row| row.get::<_, String>(3))
        .expect("explain highest-version query")
        .collect::<rusqlite::Result<Vec<_>>>()
        .expect("collect highest-version query plan");
    assert!(
        highest_version_plan
            .iter()
            .any(|detail| { detail.contains("message_search_documents_reindex_scope") }),
        "highest-version lookup must use the account/version index: {highest_version_plan:?}"
    );
    assert!(
        !highest_version_plan
            .iter()
            .any(|detail| detail.contains("SCAN message_search_documents")),
        "highest-version lookup must not scan canonical documents: {highest_version_plan:?}"
    );

    let stale_versions_plan_sql =
        format!("EXPLAIN QUERY PLAN {SEARCH_DOCUMENT_STALE_VERSIONS_SQL}");
    let stale_versions_plan = connection
        .prepare(&stale_versions_plan_sql)
        .expect("prepare stale-version query plan")
        .query_map(params!["account-a", SEARCH_NORMALIZATION_VERSION], |row| {
            row.get::<_, String>(3)
        })
        .expect("explain stale-version query")
        .collect::<rusqlite::Result<Vec<_>>>()
        .expect("collect stale-version query plan");
    assert!(
        stale_versions_plan
            .iter()
            .any(|detail| detail.contains("message_search_documents_reindex_scope")),
        "stale-version lookup must use the account/version index: {stale_versions_plan:?}"
    );
    assert!(
        !stale_versions_plan
            .iter()
            .any(|detail| detail.contains("SCAN message_search_documents")),
        "stale-version lookup must not scan canonical documents: {stale_versions_plan:?}"
    );
}

#[test]
fn ac18_short_query_caps_results_and_rejects_broad_scopes() {
    let mut connection = create_index();
    for _ in 0..=SHORT_SEARCH_RESULT_LIMIT {
        insert_message(&connection, "account-a", "会議の予定", "");
    }

    let results = search_short_query(&mut connection, "account-a", "inbox", "会")
        .expect("search within bounded folder scope");
    assert_eq!(results.ids.len(), SHORT_SEARCH_RESULT_LIMIT);
    assert!(results.truncated);
    assert_eq!(results.ids[0], 1);
    assert_eq!(results.ids[SHORT_SEARCH_RESULT_LIMIT - 1], 200);

    let additional_metadata = SHORT_SEARCH_SCOPE_LIMIT as usize + 1 - SHORT_SEARCH_RESULT_LIMIT - 1;
    let transaction = connection
        .transaction()
        .expect("begin broad-scope fixture insert");
    {
        let mut insert_metadata = transaction
            .prepare(
                "INSERT INTO message_meta (account_id, folder_id, sender, received_at)
                 VALUES (?1, ?2, ?3, ?4)",
            )
            .expect("prepare broad-scope metadata insert");
        for _ in 0..additional_metadata {
            insert_metadata
                .execute(params!["account-a", "inbox", "sender@example.test", 0])
                .expect("insert broad-scope metadata row");
        }
    }
    transaction.commit().expect("commit broad-scope fixture");

    assert!(matches!(
        search_short_query(&mut connection, "account-a", "inbox", "会"),
        Err(ShortSearchError::ScopeTooBroad)
    ));
    assert!(connection.is_autocommit());
}

#[test]
fn ac18_enforces_account_scope_and_rejects_queries_shorter_than_three_characters() {
    let connection = create_index();
    insert_message(&connection, "account-a", "東京でのメール", "");
    insert_message(&connection, "account-b", "東京でのメール", "");

    assert_eq!(search(&connection, "account-a", "東京で"), vec![1]);
    assert_eq!(search(&connection, "account-b", "東京で"), vec![2]);
    assert_eq!(search(&connection, "account-a", "メール"), vec![1]);
    assert!(search(&connection, "account-c", "東京で").is_empty());
    assert!(prepare_match_query("東").is_err());
    assert!(prepare_match_query("東京").is_err());
    assert!(prepare_match_query("  東京  ").is_err());
    assert!(prepare_match_query("カ\u{3099}京").is_err());
    assert!(prepare_match_query("東京で").is_ok());
}

#[test]
fn ac18_combines_account_scope_with_subject_or_body_matches() {
    let connection = create_index();
    insert_message(&connection, "account-a", "東京での予定", "");
    insert_message(&connection, "account-a", "", "東京で会議");
    insert_message(&connection, "account-b", "東京での予定", "東京で会議");
    insert_message(&connection, "account-a", "大阪での予定", "大阪で会議");

    assert_eq!(search(&connection, "account-a", "東京で"), vec![1, 2]);
}

#[test]
fn ac18_scoped_query_uses_trigram_and_metadata_scope_indexes() {
    let connection = create_index();
    let filter = SearchFilter {
        folder_id: Some("inbox"),
        sender: Some("alice@example.test"),
        received_from: Some(0),
        received_before: Some(100),
    };
    let (sql, values) = compile_search_query("account-a", "東京で", &filter);
    let explain_sql = format!("EXPLAIN QUERY PLAN {sql}");
    let mut statement = connection
        .prepare(&explain_sql)
        .expect("prepare scoped search query plan");
    let plan = statement
        .query_map(params_from_iter(values.iter()), |row| {
            row.get::<_, String>(3)
        })
        .expect("explain scoped query")
        .collect::<rusqlite::Result<Vec<_>>>()
        .expect("collect query plan");

    assert!(
        plan.iter()
            .any(|detail| detail.contains("VIRTUAL TABLE INDEX")),
        "trigram FTS index missing from query plan: {plan:?}"
    );
    assert!(
        plan.iter()
            .any(|detail| detail.contains("SEARCH message_meta USING INDEX message_meta_scope")),
        "metadata scope index missing from query plan: {plan:?}"
    );
    assert!(
        !plan
            .iter()
            .any(|detail| detail.contains("SCAN message_meta")),
        "metadata full scan present in query plan: {plan:?}"
    );
}

#[test]
fn ac18_combines_text_with_folder_sender_and_half_open_period_filters() {
    let connection = create_index();
    let meta = |folder_id, sender, received_at| MessageMetadata {
        folder_id,
        sender,
        received_at,
    };
    insert_message_with_metadata(
        &connection,
        "account-a",
        "東京での予定",
        "",
        &meta("inbox", "Alice@Example.test", 100),
    )
    .expect("insert account-a inbox message");
    insert_message_with_metadata(
        &connection,
        "account-a",
        "東京での予定",
        "",
        &meta("archive", "alice@example.test", 150),
    )
    .expect("insert account-a archive message");
    insert_message_with_metadata(
        &connection,
        "account-a",
        "東京での予定",
        "",
        &meta("inbox", "bob@example.test", 200),
    )
    .expect("insert account-a second sender message");
    insert_message_with_metadata(
        &connection,
        "account-b",
        "東京での予定",
        "",
        &meta("inbox", "alice@example.test", 100),
    )
    .expect("insert account-b inbox message");
    insert_message_with_metadata(
        &connection,
        "account-a",
        "大阪での予定",
        "",
        &meta("inbox", "alice@example.test", 100),
    )
    .expect("insert account-a alternate subject message");

    let inbox = SearchFilter {
        folder_id: Some("inbox"),
        ..SearchFilter::default()
    };
    assert_eq!(
        search_filtered(&connection, "account-a", "東京で", &inbox),
        vec![1, 3]
    );
    assert_eq!(
        search_filtered(&connection, "account-b", "東京で", &inbox),
        vec![4]
    );

    let alice = SearchFilter {
        sender: Some(" ALICE@example.TEST "),
        ..SearchFilter::default()
    };
    assert_eq!(
        search_filtered(&connection, "account-a", "東京で", &alice),
        vec![1, 2]
    );

    let period = SearchFilter {
        received_from: Some(100),
        received_before: Some(200),
        ..SearchFilter::default()
    };
    assert_eq!(
        search_filtered(&connection, "account-a", "東京で", &period),
        vec![1, 2]
    );

    let all = SearchFilter {
        folder_id: Some("inbox"),
        sender: Some("alice@example.test"),
        received_from: Some(100),
        received_before: Some(101),
    };
    assert_eq!(
        search_filtered(&connection, "account-a", "東京で", &all),
        vec![1]
    );
    assert!(search_filtered(&connection, "account-c", "東京で", &all).is_empty());

    let injected = SearchFilter {
        folder_id: Some("inbox' OR '1'='1"),
        ..SearchFilter::default()
    };
    assert!(search_filtered(&connection, "account-a", "東京で", &injected).is_empty());
}

#[test]
fn ac18_quotes_fts_syntax_as_literal_substring_text() {
    let connection = create_index();
    insert_message(&connection, "account-a", "hello OR world", "");
    insert_message(&connection, "account-a", "hello \"OR\" world", "");

    assert_eq!(search(&connection, "account-a", "OR w"), vec![1]);
    assert_eq!(search(&connection, "account-a", "\"OR\""), vec![2]);
}

#[test]
fn ac18_update_replaces_indexed_text_only_within_account_scope() {
    let mut connection = create_index();
    insert_message(&connection, "account-a", "東京の会議", "");
    insert_message(&connection, "account-b", "東京の会議", "");

    assert!(
        !update_message_text(&mut connection, "account-b", 1, "大阪の会議", "")
            .expect("cross-account update")
    );
    assert!(
        !update_message_text(&mut connection, "account-a", 99, "大阪の会議", "")
            .expect("missing message update")
    );
    assert_eq!(search(&connection, "account-a", "東京の"), vec![1]);

    assert!(
        update_message_text(&mut connection, "account-a", 1, "ｵｵｻｶの会議", "追記")
            .expect("owned message update")
    );
    assert!(search(&connection, "account-a", "東京の").is_empty());
    assert_eq!(search(&connection, "account-a", "オオサカ"), vec![1]);
    assert_eq!(search(&connection, "account-b", "東京の"), vec![2]);
    assert!(search(&connection, "account-b", "オオサカ").is_empty());
    let updated_document: (String, String) = connection
        .query_row(
            "SELECT subject, body FROM message_search_documents WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("read canonical normalized document");
    assert_eq!(
        updated_document,
        ("オオサカの会議".to_owned(), "追記".to_owned())
    );
    assert_search_index_consistent(&connection);
    assert_eq!(index_row_counts(&connection), (2, 2));
}

#[test]
fn ac18_delete_removes_metadata_and_fts_rows_together() {
    let connection = create_index();
    insert_message(&connection, "account-a", "東京の会議", "");
    insert_message(&connection, "account-a", "東京の会議", "");
    insert_message(&connection, "account-b", "東京の会議", "");

    assert!(!delete_message(&connection, "account-b", 1).expect("cross-account delete"));
    assert_eq!(search(&connection, "account-a", "東京の"), vec![1, 2]);

    assert!(delete_message(&connection, "account-a", 1).expect("owned delete"));
    assert_eq!(search(&connection, "account-a", "東京の"), vec![2]);
    assert_eq!(index_row_counts(&connection), (2, 2));

    connection
        .execute("DELETE FROM message_meta WHERE id = 2", [])
        .expect("direct metadata delete");
    assert!(search(&connection, "account-a", "東京の").is_empty());
    assert_eq!(search(&connection, "account-b", "東京の"), vec![3]);
    assert_eq!(index_row_counts(&connection), (1, 1));
    assert_search_index_consistent(&connection);
}

#[test]
fn ac18_rejects_message_account_reassignment() {
    let connection = create_index();
    insert_message(&connection, "account-a", "東京の会議", "");

    let error = connection
        .execute(
            "UPDATE message_meta SET account_id = 'account-b' WHERE id = 1",
            [],
        )
        .expect_err("account reassignment must abort");
    assert!(error.to_string().contains("account_id is immutable"));
    connection
        .execute(
            "UPDATE message_meta SET folder_id = 'archive' WHERE id = 1",
            [],
        )
        .expect("non-account metadata update");

    assert_eq!(search(&connection, "account-a", "東京の"), vec![1]);
    assert!(search(&connection, "account-b", "東京の").is_empty());
}

#[test]
fn ac19_search_documents_require_matching_account_scoped_messages() {
    let connection = create_index();
    insert_message(&connection, "account-a", "東京の会議", "");
    insert_message(&connection, "account-b", "京都の会議", "");

    let foreign_keys_enabled: i64 = connection
        .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
        .expect("read foreign-key enforcement state");
    assert_eq!(foreign_keys_enabled, 1);

    for (message_id, account_id) in [(99, "account-a"), (1, "account-b")] {
        let error = connection
            .execute(
                "INSERT INTO message_search_documents
                 (id, account_id, subject, body, body_indexed)
                 VALUES (?1, ?2, '不正な文書', '', 1)",
                params![message_id, account_id],
            )
            .expect_err("orphaned or cross-account search document must fail");
        assert!(matches!(
            error,
            rusqlite::Error::SqliteFailure(error, _)
                if error.code == rusqlite::ErrorCode::ConstraintViolation
        ));
        assert_eq!(index_row_counts(&connection), (2, 2));
        assert_eq!(search(&connection, "account-a", "東京の"), vec![1]);
        assert_eq!(search(&connection, "account-b", "京都の"), vec![2]);
        assert!(search(&connection, account_id, "不正な文書").is_empty());
        assert_search_index_consistent(&connection);
    }
}

#[test]
fn ac19_account_search_data_removal_clears_owned_documents_without_cross_account_loss() {
    let mut connection = create_index();
    insert_message(&connection, "account-a", "東京の会議", "");
    insert_message(&connection, "account-a", "大阪の会議", "");
    insert_message(&connection, "account-b", "東京の会議", "");

    assert!(
        delete_account_search_data(&mut connection, "account-a")
            .expect("remove account-a search data")
    );
    assert_eq!(index_row_counts(&connection), (1, 1));
    assert!(search(&connection, "account-a", "東京の").is_empty());
    assert!(search(&connection, "account-a", "大阪の").is_empty());
    assert_eq!(search(&connection, "account-b", "東京の"), vec![3]);
    assert!(
        !delete_account_search_data(&mut connection, "account-a")
            .expect("repeat account-a search-data removal")
    );
    assert!(
        !delete_account_search_data(&mut connection, "unknown-account")
            .expect("remove absent account search data")
    );
    assert_eq!(index_row_counts(&connection), (1, 1));
    assert_search_index_consistent(&connection);
}

#[test]
fn ac19_account_search_data_removal_rolls_back_on_document_delete_failure() {
    let mut connection = create_index();
    insert_message(&connection, "account-a", "東京の会議", "");
    insert_message(&connection, "account-a", "大阪の会議", "");
    insert_message(&connection, "account-b", "京都の会議", "");
    connection
        .execute_batch(
            "CREATE TRIGGER reject_account_a_document_delete
             BEFORE DELETE ON message_search_documents
             WHEN old.account_id = 'account-a'
             BEGIN
                 SELECT RAISE(ABORT, 'fixture rejected search-document delete');
             END",
        )
        .expect("install synthetic search-document delete failure");

    let error = delete_account_search_data(&mut connection, "account-a")
        .expect_err("account removal must report the document deletion failure");
    assert!(matches!(
        error,
        rusqlite::Error::SqliteFailure(error, _)
            if error.code == rusqlite::ErrorCode::ConstraintViolation
    ));
    assert!(
        connection.is_autocommit(),
        "failed account removal left transaction open"
    );
    assert_eq!(index_row_counts(&connection), (3, 3));
    assert_eq!(search(&connection, "account-a", "東京の"), vec![1]);
    assert_eq!(search(&connection, "account-a", "大阪の"), vec![2]);
    assert_eq!(search(&connection, "account-b", "京都の"), vec![3]);
    assert_search_index_consistent(&connection);

    connection
        .execute_batch("DROP TRIGGER reject_account_a_document_delete")
        .expect("remove synthetic search-document delete failure");
    assert!(
        delete_account_search_data(&mut connection, "account-a")
            .expect("retry account search-data cleanup")
    );
    assert!(search(&connection, "account-a", "東京の").is_empty());
    assert!(search(&connection, "account-a", "大阪の").is_empty());
    assert_eq!(search(&connection, "account-b", "京都の"), vec![3]);
    assert_eq!(index_row_counts(&connection), (1, 1));
    assert_search_index_consistent(&connection);
}

#[test]
fn ac19_file_backed_account_cleanup_failure_survives_reopen() {
    let database = TemporaryDatabase::create();
    {
        let mut connection =
            Connection::open(&database.path).expect("open persistent search database");
        create_schema(&connection);
        insert_message(&connection, "account-a", "東京の会議", "");
        insert_message(&connection, "account-a", "大阪の会議", "");
        insert_message(&connection, "account-b", "京都の会議", "");
        connection
            .execute_batch(
                "CREATE TRIGGER reject_account_a_document_delete
                 BEFORE DELETE ON message_search_documents
                 WHEN old.account_id = 'account-a'
                 BEGIN
                     SELECT RAISE(ABORT, 'fixture rejected search-document delete');
                 END",
            )
            .expect("install synthetic search-document delete failure");

        let error = delete_account_search_data(&mut connection, "account-a")
            .expect_err("failed account cleanup must report the delete failure");
        assert!(matches!(
            error,
            rusqlite::Error::SqliteFailure(error, _)
                if error.code == rusqlite::ErrorCode::ConstraintViolation
        ));
        assert!(connection.is_autocommit());
        assert_eq!(index_row_counts(&connection), (3, 3));
        assert_eq!(search(&connection, "account-a", "東京の"), vec![1]);
        assert_eq!(search(&connection, "account-a", "大阪の"), vec![2]);
        assert_eq!(search(&connection, "account-b", "京都の"), vec![3]);
        assert_search_index_consistent(&connection);
    }

    {
        let connection =
            Connection::open(&database.path).expect("reopen persistent search database");
        connection
            .execute_batch("PRAGMA foreign_keys = ON;")
            .expect("enable foreign keys for reopened connection");
        assert_eq!(index_row_counts(&connection), (3, 3));
        assert_eq!(search(&connection, "account-a", "東京の"), vec![1]);
        assert_eq!(search(&connection, "account-a", "大阪の"), vec![2]);
        assert_eq!(search(&connection, "account-b", "京都の"), vec![3]);
        assert_search_index_consistent(&connection);
    }
    database
        .cleanup()
        .expect("remove temporary persistent search database");
}

#[test]
fn ac19_file_backed_full_database_rolls_back_search_document_update() {
    let database = TemporaryDatabase::create();
    {
        let mut connection =
            Connection::open(&database.path).expect("open persistent search database");
        create_schema(&connection);
        let id = insert_message_with_metadata(
            &connection,
            "account-a",
            "東京の会議",
            "従来の本文",
            &DEFAULT_METADATA,
        )
        .expect("insert initial file-backed message");
        connection
            .execute_batch("VACUUM;")
            .expect("compact database before applying page limit");
        let page_count: i64 = connection
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .expect("read database page count");
        connection
            .execute_batch(&format!("PRAGMA max_page_count = {page_count};"))
            .expect("limit database to its current page count");
        let max_page_count: i64 = connection
            .query_row("PRAGMA max_page_count", [], |row| row.get(0))
            .expect("read database page limit");
        assert_eq!(max_page_count, page_count);

        let oversized_body = "x".repeat(1024 * 1024);
        let error = update_message_text(
            &mut connection,
            "account-a",
            id,
            "大阪の会議",
            &oversized_body,
        )
        .expect_err("page limit must reject an update that needs additional pages");
        assert!(matches!(
            error,
            rusqlite::Error::SqliteFailure(error, _)
                if error.code == rusqlite::ErrorCode::DiskFull
        ));
        assert!(connection.is_autocommit());
        assert_eq!(search(&connection, "account-a", "東京の"), vec![id]);
        assert_eq!(search(&connection, "account-a", "従来の"), vec![id]);
        assert!(search(&connection, "account-a", "大阪の").is_empty());
        assert!(search(&connection, "account-a", "xxx").is_empty());
        let stored_text: (String, String) = connection
            .query_row(
                "SELECT subject, body FROM message_search_documents WHERE id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("read canonical document after capacity failure");
        assert_eq!(
            stored_text,
            ("東京の会議".to_owned(), "従来の本文".to_owned())
        );
        assert_search_index_consistent(&connection);
    }

    {
        let connection =
            Connection::open(&database.path).expect("reopen persistent search database");
        connection
            .execute_batch("PRAGMA foreign_keys = ON;")
            .expect("enable foreign keys for reopened connection");
        assert_eq!(search(&connection, "account-a", "東京の"), vec![1]);
        assert_eq!(search(&connection, "account-a", "従来の"), vec![1]);
        assert!(search(&connection, "account-a", "大阪の").is_empty());
        assert!(search(&connection, "account-a", "xxx").is_empty());
        assert_search_index_consistent(&connection);
    }
    database
        .cleanup()
        .expect("remove temporary persistent search database");
}

#[test]
fn ac19_child_exits_with_uncommitted_search_write() {
    let Some(database_path) = std::env::var_os(CRASH_TEST_DB_ENV) else {
        return;
    };
    let database_path = PathBuf::from(database_path);
    assert_eq!(
        database_path.parent(),
        Some(std::env::temp_dir().as_path()),
        "crash-recovery fixture must be inside the system temporary directory"
    );
    let file_name = database_path
        .file_name()
        .and_then(|name| name.to_str())
        .expect("crash-recovery fixture must have a UTF-8 filename");
    assert!(
        file_name.starts_with("mail-client-search-") && file_name.ends_with(".sqlite"),
        "crash-recovery fixture must use the generated temporary-database name"
    );
    assert!(
        !fs::symlink_metadata(&database_path)
            .expect("inspect crash-recovery fixture path")
            .file_type()
            .is_symlink(),
        "crash-recovery fixture must not be a symbolic link"
    );
    let mut connection = Connection::open(&database_path).expect("open crash-recovery fixture");
    connection
        .execute_batch("PRAGMA wal_autocheckpoint = 0;")
        .expect("disable automatic checkpoint in crash-recovery child");
    let mode = std::env::var(CRASH_TEST_MODE_ENV)
        .expect("crash-recovery fixture requires a transaction mode");
    if mode == "hold-reindex" {
        let transaction = connection
            .transaction()
            .expect("begin partial normalization reindex");
        let stale_count: i64 = transaction
            .query_row(
                "SELECT COUNT(*) FROM message_search_documents
                 WHERE account_id = 'account-a' AND normalization_version < ?1",
                [SEARCH_NORMALIZATION_VERSION],
                |row| row.get(0),
            )
            .expect("count stale search documents");
        assert!(stale_count >= 2, "fixture needs multiple stale documents");
        let (message_id, subject, body) = transaction
            .query_row(
                "SELECT id, subject, body FROM message_search_documents
                 WHERE account_id = 'account-a' AND normalization_version < ?1
                 ORDER BY id LIMIT 1",
                [SEARCH_NORMALIZATION_VERSION],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .expect("read first stale document");
        assert_eq!(
            update_stale_search_document(&transaction, "account-a", message_id, &subject, &body,)
                .expect("normalize first stale document"),
            1
        );
        create_crash_test_ready_marker(&database_path)
            .expect("create reindex-child readiness marker");
        loop {
            thread::park_timeout(Duration::from_secs(60));
        }
    }

    let transaction = connection
        .transaction()
        .expect("begin uncommitted crash-recovery update");
    let updated = transaction
        .execute(
            "UPDATE message_search_documents
             SET subject = ?1
             WHERE id = 1 AND account_id = 'account-a'",
            ["大阪の会議"],
        )
        .expect("write canonical document and FTS trigger inside transaction");
    assert_eq!(updated, 1);
    match mode.as_str() {
        "uncommitted" => std::process::exit(CRASH_TEST_EXIT_CODE),
        "hold-uncommitted" => {
            create_crash_test_ready_marker(&database_path).expect("create child readiness marker");
            loop {
                thread::park_timeout(Duration::from_secs(60));
            }
        }
        "committed" => {
            transaction
                .commit()
                .expect("commit WAL transaction before child exit");
            std::process::exit(CRASH_TEST_COMMIT_EXIT_CODE);
        }
        _ => panic!("crash-recovery fixture requires a known transaction mode"),
    }
}

#[test]
fn ac19_process_exit_recovers_committed_and_uncommitted_wal_transactions() {
    let database = TemporaryDatabase::create();
    {
        let connection = Connection::open(&database.path).expect("open persistent search database");
        connection
            .execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;")
            .expect("configure durable WAL mode");
        create_schema(&connection);
        let id = insert_message_with_metadata(
            &connection,
            "account-a",
            "東京の会議",
            "従来の本文",
            &DEFAULT_METADATA,
        )
        .expect("insert committed search document");
        assert_eq!(id, 1);
    }

    let child_status =
        Command::new(std::env::current_exe().expect("resolve current integration-test executable"))
            .args([
                "--exact",
                "ac19_child_exits_with_uncommitted_search_write",
                "--nocapture",
            ])
            .env(CRASH_TEST_DB_ENV, &database.path)
            .env(CRASH_TEST_MODE_ENV, "uncommitted")
            .status()
            .expect("run child process that exits during an open transaction");
    assert_eq!(child_status.code(), Some(CRASH_TEST_EXIT_CODE));

    {
        let connection =
            Connection::open(&database.path).expect("reopen WAL database after child exit");
        connection
            .execute_batch("PRAGMA foreign_keys = ON;")
            .expect("enable foreign keys after reopen");
        let stored_subject: String = connection
            .query_row(
                "SELECT subject FROM message_search_documents
                 WHERE id = 1 AND account_id = 'account-a'",
                [],
                |row| row.get(0),
            )
            .expect("read recovered canonical search document");
        assert_eq!(stored_subject, "東京の会議");
        assert_eq!(search(&connection, "account-a", "東京の"), vec![1]);
        assert!(search(&connection, "account-a", "大阪の").is_empty());
        assert_eq!(search(&connection, "account-a", "従来の"), vec![1]);
        assert_search_index_consistent(&connection);
    }

    let child_status = kill_crash_test_child_after_ready(&database.path, "hold-uncommitted");
    assert!(
        !child_status.success(),
        "forcibly terminated WAL child must not report a successful exit"
    );

    {
        let connection =
            Connection::open(&database.path).expect("reopen WAL database after forced child kill");
        connection
            .execute_batch("PRAGMA foreign_keys = ON;")
            .expect("enable foreign keys after forced child kill");
        let stored_subject: String = connection
            .query_row(
                "SELECT subject FROM message_search_documents
                 WHERE id = 1 AND account_id = 'account-a'",
                [],
                |row| row.get(0),
            )
            .expect("read recovered canonical search document after forced child kill");
        assert_eq!(stored_subject, "東京の会議");
        assert_eq!(search(&connection, "account-a", "東京の"), vec![1]);
        assert!(search(&connection, "account-a", "大阪の").is_empty());
        assert_eq!(search(&connection, "account-a", "従来の"), vec![1]);
        assert_search_index_consistent(&connection);
    }

    let child_status =
        Command::new(std::env::current_exe().expect("resolve current integration-test executable"))
            .args([
                "--exact",
                "ac19_child_exits_with_uncommitted_search_write",
                "--nocapture",
            ])
            .env(CRASH_TEST_DB_ENV, &database.path)
            .env(CRASH_TEST_MODE_ENV, "committed")
            .status()
            .expect("run child process after committing a WAL transaction");
    assert_eq!(child_status.code(), Some(CRASH_TEST_COMMIT_EXIT_CODE));
    let mut wal_path = database.path.as_os_str().to_os_string();
    wal_path.push("-wal");
    let wal_bytes = fs::metadata(PathBuf::from(wal_path))
        .expect("committed WAL must remain before the parent reopens the database")
        .len();
    assert!(
        wal_bytes > 32,
        "committed WAL must contain transaction frames"
    );

    {
        let connection =
            Connection::open(&database.path).expect("reopen WAL database after committed exit");
        connection
            .execute_batch("PRAGMA foreign_keys = ON;")
            .expect("enable foreign keys after committed reopen");
        let stored_subject: String = connection
            .query_row(
                "SELECT subject FROM message_search_documents
                 WHERE id = 1 AND account_id = 'account-a'",
                [],
                |row| row.get(0),
            )
            .expect("read committed canonical search document");
        assert_eq!(stored_subject, "大阪の会議");
        assert!(search(&connection, "account-a", "東京の").is_empty());
        assert_eq!(search(&connection, "account-a", "大阪の"), vec![1]);
        assert_eq!(search(&connection, "account-a", "従来の"), vec![1]);
        assert_search_index_consistent(&connection);
    }
    database
        .cleanup()
        .expect("remove temporary WAL recovery database");
}

#[test]
fn ac19_forced_termination_rolls_back_partial_normalization_reindex() {
    let database = TemporaryDatabase::create();
    let (first_id, second_id, other_account_id) = {
        let connection = Connection::open(&database.path).expect("open reindex recovery database");
        connection
            .execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;")
            .expect("configure durable WAL mode");
        create_schema(&connection);
        let first_id = insert_message_with_metadata(
            &connection,
            "account-a",
            "legacy subject one",
            "legacy body one",
            &DEFAULT_METADATA,
        )
        .expect("insert first account-a message");
        let second_id = insert_message_with_metadata(
            &connection,
            "account-a",
            "legacy subject two",
            "legacy body two",
            &DEFAULT_METADATA,
        )
        .expect("insert second account-a message");
        let other_account_id = insert_message_with_metadata(
            &connection,
            "account-b",
            "legacy subject other",
            "legacy body other",
            &DEFAULT_METADATA,
        )
        .expect("insert account-b message");

        for (message_id, account_id, subject, body) in [
            (first_id, "account-a", "㍿ＡＢＣ", "東京 \nで\tｶﾞｽ商品"),
            (second_id, "account-a", "ＤＥＦ　大阪", "旧い \n本文"),
            (
                other_account_id,
                "account-b",
                "㍿ＧＨＩ",
                "京都 \nで\tｶﾞｽ商品",
            ),
        ] {
            connection
                .execute(
                    "UPDATE message_search_documents
                     SET subject = ?1, body = ?2, normalization_version = 0
                     WHERE id = ?3 AND account_id = ?4",
                    params![subject, body, message_id, account_id],
                )
                .expect("simulate stale normalization data");
        }
        assert!(search(&connection, "account-a", "株式会社").is_empty());
        assert!(search(&connection, "account-a", "東京 で").is_empty());
        assert!(search(&connection, "account-a", "DEF 大阪").is_empty());
        assert!(search(&connection, "account-b", "株式会社").is_empty());
        assert_search_index_consistent(&connection);
        (first_id, second_id, other_account_id)
    };

    let child_status = kill_crash_test_child_after_ready(&database.path, "hold-reindex");
    assert!(
        !child_status.success(),
        "forcibly terminated reindex child must not report a successful exit"
    );

    {
        let mut connection =
            Connection::open(&database.path).expect("reopen after reindex child termination");
        connection
            .execute_batch("PRAGMA foreign_keys = ON;")
            .expect("enable foreign keys after reindex recovery");
        let mut statement = connection
            .prepare(
                "SELECT id, subject, body, normalization_version
                 FROM message_search_documents
                 WHERE account_id = 'account-a'
                 ORDER BY id",
            )
            .expect("prepare recovered account-a documents");
        let recovered_documents = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .expect("read recovered account-a documents")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("collect recovered account-a documents");
        drop(statement);
        assert_eq!(
            recovered_documents,
            [
                (
                    first_id,
                    "㍿ＡＢＣ".to_owned(),
                    "東京 \nで\tｶﾞｽ商品".to_owned(),
                    0
                ),
                (
                    second_id,
                    "ＤＥＦ　大阪".to_owned(),
                    "旧い \n本文".to_owned(),
                    0
                ),
            ]
        );
        assert!(search(&connection, "account-a", "株式会社").is_empty());
        assert!(search(&connection, "account-a", "東京 で").is_empty());
        assert!(search(&connection, "account-a", "DEF 大阪").is_empty());
        assert_eq!(
            connection
                .query_row(
                    "SELECT normalization_version FROM message_search_documents
                     WHERE id = ?1 AND account_id = 'account-b'",
                    [other_account_id],
                    |row| row.get::<_, i64>(0),
                )
                .expect("read untouched account-b document version"),
            0
        );
        assert_search_index_consistent(&connection);

        assert_eq!(
            reindex_stale_search_documents(&mut connection, "account-a")
                .expect("retry account-a reindex after recovery"),
            2
        );
        assert_eq!(search(&connection, "account-a", "株式会社"), vec![first_id]);
        assert_eq!(search(&connection, "account-a", "東京 で"), vec![first_id]);
        assert_eq!(
            search(&connection, "account-a", "DEF 大阪"),
            vec![second_id]
        );
        assert!(search(&connection, "account-b", "株式会社").is_empty());
        assert_eq!(
            reindex_stale_search_documents(&mut connection, "account-a")
                .expect("verify account-a reindex is idempotent"),
            0
        );
        assert_search_index_consistent(&connection);
    }
    database
        .cleanup()
        .expect("remove temporary normalization reindex database");
}

#[test]
fn ac19_failed_search_document_insert_rolls_back_metadata_and_preserves_existing_documents() {
    let connection = create_index();
    insert_message(&connection, "account-a", "東京の会議", "");
    connection
        .execute(
            "CREATE TRIGGER reject_search_document_insert
             BEFORE INSERT ON message_search_documents
             WHEN new.subject = '大阪の会議'
             BEGIN
                 SELECT RAISE(ABORT, 'fixture rejected search-document insert');
             END",
            [],
        )
        .expect("install synthetic search-document write failure");

    let error = insert_message_with_metadata(
        &connection,
        "account-a",
        "大阪の会議",
        "",
        &DEFAULT_METADATA,
    )
    .expect_err("search-document insertion must fail");
    assert!(matches!(
        error,
        rusqlite::Error::SqliteFailure(error, _)
            if error.code == rusqlite::ErrorCode::ConstraintViolation
    ));
    assert_eq!(index_row_counts(&connection), (1, 1));
    assert_eq!(search(&connection, "account-a", "東京の"), vec![1]);
    assert!(search(&connection, "account-a", "大阪の").is_empty());
    assert!(
        connection.is_autocommit(),
        "failed insert left transaction open"
    );
    assert_search_index_consistent(&connection);

    connection
        .execute_batch("DROP TRIGGER reject_search_document_insert")
        .expect("remove synthetic search-document write failure");
    let id = insert_message_with_metadata(
        &connection,
        "account-a",
        "大阪の会議",
        "",
        &DEFAULT_METADATA,
    )
    .expect("insert after explicit fixture repair");
    assert_eq!(index_row_counts(&connection), (2, 2));
    assert_eq!(search(&connection, "account-a", "大阪の"), vec![id]);
    assert_eq!(search(&connection, "account-a", "東京の"), vec![1]);
    assert_search_index_consistent(&connection);
}

#[test]
fn ac19_update_reports_missing_search_document_without_mutating_other_accounts() {
    let mut connection = create_index();
    insert_message(&connection, "account-a", "東京の会議", "");
    insert_message(&connection, "account-b", "京都の会議", "");
    connection
        .execute("DELETE FROM message_search_documents WHERE id = 1", [])
        .expect("inject missing canonical search document");
    let counts_before = index_row_counts(&connection);

    let error = update_message_text(&mut connection, "account-a", 1, "大阪の会議", "")
        .expect_err("owned metadata without its search document must report an error");
    assert!(matches!(error, rusqlite::Error::QueryReturnedNoRows));
    assert_eq!(index_row_counts(&connection), counts_before);
    assert!(search(&connection, "account-a", "大阪の").is_empty());
    assert_eq!(search(&connection, "account-b", "京都の"), vec![2]);
    assert!(
        connection.is_autocommit(),
        "failed update left transaction open"
    );
}

#[test]
fn ac19_unfetched_body_is_excluded_until_body_index_update() {
    let mut connection = create_index();
    let id = insert_message_with_body_state(
        &connection,
        "account-a",
        "会議の概要",
        "未取得本文の秘密語",
        &DEFAULT_METADATA,
        false,
    )
    .expect("insert message with body not fetched");

    assert_eq!(search(&connection, "account-a", "会議の"), vec![id]);
    assert!(search(&connection, "account-a", "秘密語").is_empty());
    let before_fetch: (bool, String) = connection
        .query_row(
            "SELECT body_indexed, body FROM message_search_documents WHERE id = ?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("read not-fetched document state");
    assert_eq!(before_fetch, (false, String::new()));

    assert!(
        update_message_text(
            &mut connection,
            "account-a",
            id,
            "会議の概要",
            "未取得本文の秘密語"
        )
        .expect("index fetched body")
    );
    assert_eq!(search(&connection, "account-a", "秘密語"), vec![id]);
    let after_fetch: (bool, String) = connection
        .query_row(
            "SELECT body_indexed, body FROM message_search_documents WHERE id = ?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("read fetched document state");
    assert_eq!(after_fetch, (true, "未取得本文の秘密語".to_owned()));
    assert_search_index_consistent(&connection);
}

#[test]
fn ac19_rebuild_restores_missing_postings_from_canonical_documents() {
    let connection = create_index();
    insert_message(&connection, "account-a", "東京の会議", "");
    insert_message(&connection, "account-b", "東京の会議", "");

    connection
        .execute(
            "INSERT INTO message_fts (message_fts, rowid, account_id, subject, body)
             VALUES ('delete', 1, 'account-a', '東京の会議', '')",
            [],
        )
        .expect("inject missing FTS posting without changing canonical documents");
    assert!(search(&connection, "account-a", "東京の").is_empty());
    assert_eq!(search(&connection, "account-b", "東京の"), vec![2]);
    assert!(
        connection
            .execute(
                "INSERT INTO message_fts (message_fts, rank) VALUES ('integrity-check', 1)",
                [],
            )
            .is_err(),
        "rank-1 integrity check must detect a missing posting"
    );

    rebuild_search_index(&connection).expect("rebuild FTS from canonical content");

    assert_eq!(search(&connection, "account-a", "東京の"), vec![1]);
    assert_eq!(search(&connection, "account-b", "東京の"), vec![2]);
    let canonical_subject: String = connection
        .query_row(
            "SELECT subject FROM message_search_documents WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .expect("read unchanged canonical search document");
    assert_eq!(canonical_subject, "東京の会議");
    assert_search_index_consistent(&connection);
}

#[test]
fn ac19_rebuild_persists_across_database_reopen() {
    let database = TemporaryDatabase::create();
    {
        let connection = Connection::open(&database.path).expect("open persistent search database");
        create_schema(&connection);
        insert_message(&connection, "account-a", "東京の会議", "");
        insert_message(&connection, "account-b", "東京の会議", "");
        connection
            .execute(
                "INSERT INTO message_fts (message_fts, rowid, account_id, subject, body)
                 VALUES ('delete', 1, 'account-a', '東京の会議', '')",
                [],
            )
            .expect("inject missing FTS posting");
    }

    {
        let connection =
            Connection::open(&database.path).expect("reopen persistent search database");
        connection
            .execute_batch("PRAGMA foreign_keys = ON;")
            .expect("enable foreign keys for reopened connection");
        assert!(search(&connection, "account-a", "東京の").is_empty());
        assert_eq!(search(&connection, "account-b", "東京の"), vec![2]);
        assert!(
            connection
                .execute(
                    "INSERT INTO message_fts (message_fts, rank) VALUES ('integrity-check', 1)",
                    [],
                )
                .is_err(),
            "integrity check must detect persistent posting loss"
        );

        rebuild_search_index(&connection).expect("rebuild persistent FTS index");
        assert_eq!(search(&connection, "account-a", "東京の"), vec![1]);
        assert_eq!(search(&connection, "account-b", "東京の"), vec![2]);
        assert_search_index_consistent(&connection);
    }

    {
        let connection = Connection::open(&database.path).expect("reopen rebuilt search database");
        assert_eq!(search(&connection, "account-a", "東京の"), vec![1]);
        assert_eq!(search(&connection, "account-b", "東京の"), vec![2]);
        assert_search_index_consistent(&connection);
    }
    database
        .cleanup()
        .expect("remove temporary persistent search database");
}

#[test]
#[ignore = "resource-intensive 100k-message AC-18 performance benchmark"]
fn ac18_benchmark_100k_messages_and_100_scoped_queries() {
    let database = TemporaryDatabase::create();
    let mut connection = Connection::open(&database.path).expect("open benchmark SQLite");
    connection
        .execute_batch(
            "PRAGMA page_size = 4096;
             PRAGMA max_page_count = 2097152;
             PRAGMA cache_size = -8192;
             PRAGMA mmap_size = 0;
             PRAGMA temp_store = FILE;",
        )
        .expect("apply benchmark resource bounds");
    create_schema(&connection);

    for batch_start in (0..BENCHMARK_MESSAGE_COUNT).step_by(500) {
        let transaction = connection
            .transaction()
            .expect("begin benchmark insert batch");
        {
            let mut insert_metadata = transaction
                .prepare(
                    "INSERT INTO message_meta (account_id, folder_id, sender, received_at)
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .expect("prepare benchmark metadata insert");
            let mut insert_search_document = transaction
                .prepare(
                    "INSERT INTO message_search_documents
                     (id, account_id, subject, body, body_indexed) VALUES (?1, ?2, ?3, ?4, 1)",
                )
                .expect("prepare benchmark search-document insert");

            for message_number in batch_start..(batch_start + 500).min(BENCHMARK_MESSAGE_COUNT) {
                let account_number = message_number % 10;
                let account_id = format!("account-{account_number}");
                let folder_id = if (message_number / 1_000) % 2 == 0 {
                    "inbox"
                } else {
                    "archive"
                };
                let sender = if (message_number / 2_000) % 2 == 0 {
                    "alice@example.test"
                } else {
                    "bob@example.test"
                };
                let body = benchmark_body(
                    (message_number / 10) % BENCHMARK_QUERY_COUNT,
                    message_number,
                );
                insert_metadata
                    .execute(params![
                        account_id,
                        folder_id,
                        sender,
                        message_number as i64
                    ])
                    .expect("insert benchmark metadata");
                let rowid = transaction.last_insert_rowid();
                insert_search_document
                    .execute(params![rowid, account_id, "", normalize(&body)])
                    .expect("insert benchmark search document and FTS index");
            }
        }
        transaction.commit().expect("commit benchmark insert batch");

        let current_bytes = fs::metadata(&database.path)
            .expect("read benchmark database size")
            .len();
        assert!(
            current_bytes <= BENCHMARK_MAX_DATABASE_BYTES,
            "benchmark database exceeded the 8 GiB safety limit"
        );
    }

    let filter = SearchFilter {
        folder_id: Some("inbox"),
        sender: Some("alice@example.test"),
        received_from: Some(1_000),
        received_before: Some(90_000),
    };
    let mut durations = Vec::with_capacity(BENCHMARK_QUERY_COUNT);
    for bucket in 0..BENCHMARK_QUERY_COUNT {
        let query = format!("分類{bucket:03}");
        let started = Instant::now();
        let results = search_filtered(&connection, "account-0", &query, &filter);
        durations.push(started.elapsed());
        assert_eq!(
            results.len(),
            22,
            "unexpected scoped result count for bucket {bucket}"
        );
    }
    durations.sort_unstable();
    let p95 = durations[(BENCHMARK_QUERY_COUNT * 95).div_ceil(100) - 1];
    let page_count: i64 = connection
        .query_row("PRAGMA page_count", [], |row| row.get(0))
        .expect("read benchmark database page count");
    let page_size: i64 = connection
        .query_row("PRAGMA page_size", [], |row| row.get(0))
        .expect("read benchmark database page size");
    drop(connection);
    let database_bytes = fs::metadata(&database.path)
        .expect("read final benchmark database size")
        .len();

    eprintln!(
        "AC-18 synthetic benchmark: messages={BENCHMARK_MESSAGE_COUNT}, \
         average_body_bytes={BENCHMARK_BODY_BYTES}, queries={BENCHMARK_QUERY_COUNT}, \
         p95_ms={}, database_bytes={database_bytes}, page_count={page_count}, \
         page_size={page_size}",
        p95.as_secs_f64() * 1_000.0
    );
    assert!(
        p95 <= std::time::Duration::from_secs(1),
        "AC-18 search p95 exceeded 1 second"
    );
    database
        .cleanup()
        .expect("remove temporary benchmark database");
}
