//! Product database: per-connection configuration and forward-only versioned migrations.

use crate::search;
use rusqlite::{Connection, OpenFlags, params};
use std::{
    fmt,
    path::{Path, PathBuf},
};

pub struct Migration {
    pub version: i64,
    pub name: &'static str,
    pub sql: &'static str,
}

pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "search_index",
        sql: search::SCHEMA_SQL,
    },
    Migration {
        version: 2,
        name: "accounts_folders_messages",
        sql: MAIL_SCHEMA_SQL,
    },
    Migration {
        version: 3,
        name: "search_on_messages",
        sql: search::PRODUCT_SCHEMA_SQL,
    },
    Migration {
        version: 4,
        name: "sync_checkpoints",
        sql: SYNC_CHECKPOINTS_SCHEMA_SQL,
    },
    Migration {
        version: 5,
        name: "pending_flag_operations",
        sql: PENDING_OPERATIONS_SCHEMA_SQL,
    },
    Migration {
        version: 6,
        name: "coalesce_pending_flag_operations",
        sql: COALESCE_PENDING_OPERATIONS_SQL,
    },
    Migration {
        version: 7,
        name: "message_flag_overrides",
        sql: MESSAGE_FLAG_OVERRIDES_SQL,
    },
    Migration {
        version: 8,
        name: "unknown_pending_flag_state",
        sql: UNKNOWN_PENDING_FLAG_STATE_SQL,
    },
    Migration {
        version: 9,
        name: "cache_entries",
        sql: CACHE_ENTRIES_SCHEMA_SQL,
    },
    Migration {
        version: 10,
        name: "cache_eviction_state",
        sql: CACHE_EVICTION_STATE_SQL,
    },
];

const SYNC_CHECKPOINTS_SCHEMA_SQL: &str = "
    CREATE TABLE sync_checkpoints (
        folder_id TEXT PRIMARY KEY,
        account_id TEXT NOT NULL,
        epoch INTEGER NOT NULL CHECK (epoch >= 0),
        uidvalidity INTEGER NOT NULL CHECK (uidvalidity BETWEEN 1 AND 4294967295),
        committed_uid INTEGER NOT NULL CHECK (committed_uid BETWEEN 0 AND 4294967295),
        scan_state TEXT NOT NULL CHECK (scan_state IN ('initial', 'in_progress', 'complete')),
        FOREIGN KEY (folder_id, account_id)
            REFERENCES folders (id, account_id) ON DELETE CASCADE
    ) STRICT;
";

const PENDING_OPERATIONS_SCHEMA_SQL: &str = "
    CREATE TABLE pending_operations (
        id TEXT PRIMARY KEY CHECK (length(id) = 36),
        account_id TEXT NOT NULL REFERENCES accounts (id) ON DELETE RESTRICT,
        target_folder_id TEXT NOT NULL,
        target_uidvalidity INTEGER NOT NULL
            CHECK (target_uidvalidity BETWEEN 1 AND 4294967295),
        target_uid INTEGER NOT NULL CHECK (target_uid BETWEEN 1 AND 4294967295),
        kind TEXT NOT NULL CHECK (kind IN ('set_seen', 'set_flagged')),
        desired_state TEXT NOT NULL CHECK (desired_state IN ('0', '1')),
        base_modseq INTEGER CHECK (base_modseq >= 0),
        status TEXT NOT NULL DEFAULT 'pending'
            CHECK (status IN ('pending', 'in_progress', 'blocked_uidvalidity',
                              'blocked_conflict', 'completed')),
        attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
        next_retry_at INTEGER,
        FOREIGN KEY (target_folder_id, account_id)
            REFERENCES folders (id, account_id) ON DELETE RESTRICT
    ) STRICT;
    CREATE INDEX pending_operations_ready
        ON pending_operations (account_id, status, next_retry_at, id);
    CREATE INDEX pending_operations_target
        ON pending_operations
            (account_id, target_folder_id, target_uidvalidity, target_uid, status);
    CREATE TRIGGER pending_operation_target_immutable
        BEFORE UPDATE OF id, account_id, target_folder_id, target_uidvalidity, target_uid ON pending_operations
    BEGIN
        SELECT RAISE(ABORT, 'pending operation target is immutable');
    END;
";

const COALESCE_PENDING_OPERATIONS_SQL: &str = "
    CREATE UNIQUE INDEX pending_operations_one_pending_flag
        ON pending_operations
            (account_id, target_folder_id, target_uidvalidity, target_uid, kind)
        WHERE status = 'pending';
";

const MESSAGE_FLAG_OVERRIDES_SQL: &str = "
    ALTER TABLE messages ADD COLUMN seen_override INTEGER
        CHECK (seen_override IN (0, 1));
    ALTER TABLE messages ADD COLUMN flagged_override INTEGER
        CHECK (flagged_override IN (0, 1));
";

const UNKNOWN_PENDING_FLAG_STATE_SQL: &str = "
    DROP INDEX pending_operations_one_pending_flag;
    DROP INDEX pending_operations_ready;
    DROP INDEX pending_operations_target;
    DROP TRIGGER pending_operation_target_immutable;
    ALTER TABLE pending_operations RENAME TO pending_operations_v7;
    CREATE TABLE pending_operations (
        id TEXT PRIMARY KEY CHECK (length(id) = 36),
        account_id TEXT NOT NULL REFERENCES accounts (id) ON DELETE RESTRICT,
        target_folder_id TEXT NOT NULL,
        target_uidvalidity INTEGER NOT NULL
            CHECK (target_uidvalidity BETWEEN 1 AND 4294967295),
        target_uid INTEGER NOT NULL CHECK (target_uid BETWEEN 1 AND 4294967295),
        kind TEXT NOT NULL CHECK (kind IN ('set_seen', 'set_flagged')),
        desired_state TEXT NOT NULL CHECK (desired_state IN ('0', '1')),
        base_modseq INTEGER CHECK (base_modseq >= 0),
        status TEXT NOT NULL DEFAULT 'pending'
            CHECK (status IN ('pending', 'in_progress', 'blocked_uidvalidity',
                              'blocked_conflict', 'blocked_unknown', 'completed')),
        attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
        next_retry_at INTEGER,
        FOREIGN KEY (target_folder_id, account_id)
            REFERENCES folders (id, account_id) ON DELETE RESTRICT
    ) STRICT;
    INSERT INTO pending_operations
        (id, account_id, target_folder_id, target_uidvalidity, target_uid, kind,
         desired_state, base_modseq, status, attempts, next_retry_at)
    SELECT id, account_id, target_folder_id, target_uidvalidity, target_uid, kind,
           desired_state, base_modseq, status, attempts, next_retry_at
      FROM pending_operations_v7;
    DROP TABLE pending_operations_v7;
    CREATE INDEX pending_operations_ready
        ON pending_operations (account_id, status, next_retry_at, id);
    CREATE INDEX pending_operations_target
        ON pending_operations
            (account_id, target_folder_id, target_uidvalidity, target_uid, status);
    CREATE UNIQUE INDEX pending_operations_one_pending_flag
        ON pending_operations
            (account_id, target_folder_id, target_uidvalidity, target_uid, kind)
        WHERE status = 'pending';
    CREATE TRIGGER pending_operation_target_immutable
        BEFORE UPDATE OF id, account_id, target_folder_id, target_uidvalidity, target_uid ON pending_operations
    BEGIN
        SELECT RAISE(ABORT, 'pending operation target is immutable');
    END;
";

const CACHE_ENTRIES_SCHEMA_SQL: &str = "
    CREATE TABLE cache_entries (
        id TEXT PRIMARY KEY CHECK (length(id) = 36),
        account_id TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
        message_id INTEGER,
        kind TEXT NOT NULL CHECK (kind IN ('body', 'attachment', 'draft', 'outbox')),
        cache_key TEXT NOT NULL CHECK (length(cache_key) BETWEEN 1 AND 1024),
        size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
        last_accessed_at INTEGER NOT NULL CHECK (last_accessed_at >= 0),
        pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
        protected INTEGER NOT NULL DEFAULT 0 CHECK (protected IN (0, 1)),
        FOREIGN KEY (message_id, account_id)
            REFERENCES messages (id, account_id) ON DELETE CASCADE,
        CHECK (
            (kind IN ('draft', 'outbox') AND protected = 1)
            OR (kind NOT IN ('draft', 'outbox') AND protected = 0)
        )
    ) STRICT;
    CREATE UNIQUE INDEX cache_entries_account_key
        ON cache_entries (account_id, cache_key);
    CREATE INDEX cache_entries_lru
        ON cache_entries (account_id, protected, pinned, last_accessed_at, id);
";

const CACHE_EVICTION_STATE_SQL: &str = "
    ALTER TABLE cache_entries ADD COLUMN eviction_state TEXT NOT NULL DEFAULT 'active'
        CHECK (eviction_state IN ('active', 'evicting'));
    CREATE INDEX cache_entries_eviction_recovery
        ON cache_entries (account_id, eviction_state, id);
";

// Account scope is enforced by composite foreign keys so a folder or message can never be
// attached to another account's rows. IMAP references are account + folder + UIDVALIDITY + UID.
// No secret material is stored: `secret_ref` is an opaque handle into the OS secret store.
pub const MAIL_SCHEMA_SQL: &str = "
    CREATE TABLE accounts (
        id TEXT PRIMARY KEY CHECK (length(id) = 36),
        display_name TEXT NOT NULL,
        endpoints TEXT NOT NULL,
        username TEXT NOT NULL,
        auth_kind TEXT NOT NULL CHECK (auth_kind IN ('password', 'oauth2')),
        secret_ref TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('active', 'reauth_required', 'disabled'))
    ) STRICT;
    CREATE TABLE folders (
        id TEXT PRIMARY KEY,
        account_id TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
        server_name_raw TEXT NOT NULL,
        display_name TEXT NOT NULL,
        delimiter TEXT,
        special_use TEXT,
        uidvalidity INTEGER CHECK (uidvalidity BETWEEN 1 AND 4294967295),
        uidnext INTEGER CHECK (uidnext BETWEEN 1 AND 4294967296),
        highest_modseq INTEGER CHECK (highest_modseq >= 0),
        sync_epoch INTEGER NOT NULL DEFAULT 0 CHECK (sync_epoch >= 0),
        UNIQUE (account_id, server_name_raw),
        UNIQUE (id, account_id)
    ) STRICT;
    CREATE TABLE messages (
        id INTEGER PRIMARY KEY,
        account_id TEXT NOT NULL,
        folder_id TEXT NOT NULL,
        uidvalidity INTEGER NOT NULL CHECK (uidvalidity BETWEEN 1 AND 4294967295),
        uid INTEGER NOT NULL CHECK (uid BETWEEN 1 AND 4294967295),
        envelope TEXT NOT NULL,
        internal_date INTEGER,
        flags TEXT NOT NULL DEFAULT '[]',
        modseq INTEGER CHECK (modseq >= 0),
        body_state TEXT NOT NULL DEFAULT 'none'
            CHECK (body_state IN ('none', 'partial', 'complete')),
        UNIQUE (account_id, folder_id, uidvalidity, uid),
        UNIQUE (id, account_id),
        FOREIGN KEY (folder_id, account_id)
            REFERENCES folders (id, account_id) ON DELETE CASCADE
    ) STRICT;
    CREATE INDEX messages_folder_order ON messages (account_id, folder_id, internal_date, id);
";

const BUSY_TIMEOUT_MILLISECONDS: u64 = 5_000;

#[derive(Debug)]
pub enum DbError {
    Sqlite(rusqlite::Error),
    /// The database was written by a newer build; the original is left untouched.
    NewerSchema {
        database_version: i64,
        supported_version: i64,
    },
    /// An applied migration differs from the one this build ships.
    MigrationDrift {
        version: i64,
    },
    /// Applied versions are not a contiguous prefix of the shipped migrations.
    MigrationGap,
    BackupExists,
    WalUnavailable,
    Migration {
        version: i64,
        source: rusqlite::Error,
    },
}

impl fmt::Display for DbError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(error) => write!(formatter, "database error: {error}"),
            Self::NewerSchema {
                database_version,
                supported_version,
            } => write!(
                formatter,
                "database schema v{database_version} is newer than supported v{supported_version}"
            ),
            Self::MigrationDrift { version } => {
                write!(
                    formatter,
                    "applied migration v{version} does not match this build"
                )
            }
            Self::MigrationGap => write!(formatter, "applied migrations are not contiguous"),
            Self::BackupExists => write!(formatter, "pre-migration backup already exists"),
            Self::WalUnavailable => write!(formatter, "WAL journal mode could not be enabled"),
            Self::Migration { version, source } => {
                write!(
                    formatter,
                    "migration v{version} failed and was rolled back: {source}"
                )
            }
        }
    }
}

impl std::error::Error for DbError {}

impl From<rusqlite::Error> for DbError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

// FNV-1a detects drift of shipped migration text; it is not a security boundary.
pub fn checksum(sql: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in sql.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// Settings that SQLite does not persist across connections.
pub fn configure_connection(connection: &Connection) -> Result<(), DbError> {
    connection.pragma_update(None, "foreign_keys", true)?;
    connection.busy_timeout(std::time::Duration::from_millis(BUSY_TIMEOUT_MILLISECONDS))?;
    connection.pragma_update(None, "synchronous", "FULL")?;
    Ok(())
}

/// Opens (creating if needed) the file database, enables WAL and applies pending migrations.
pub fn open(path: &Path) -> Result<Connection, DbError> {
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    configure_connection(&connection)?;
    let mode: String =
        connection.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(DbError::WalUnavailable);
    }
    migrate(&connection, MIGRATIONS, Some(path))?;
    Ok(connection)
}

pub fn schema_version(connection: &Connection) -> Result<i64, DbError> {
    ensure_migration_table(connection)?;
    Ok(connection.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |row| row.get(0),
    )?)
}

fn ensure_migration_table(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY CHECK (version > 0),
            applied_at TEXT NOT NULL,
            checksum TEXT NOT NULL
        )",
    )
}

/// Applies pending migrations one transaction each. Existing databases are first copied with
/// `VACUUM INTO` when `backup_source` is given; a failed migration leaves the prior state intact.
pub fn migrate(
    connection: &Connection,
    migrations: &[Migration],
    backup_source: Option<&Path>,
) -> Result<(), DbError> {
    ensure_migration_table(connection)?;
    let applied: Vec<(i64, String)> = connection
        .prepare("SELECT version, checksum FROM schema_migrations ORDER BY version")?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;

    let supported_version = migrations.last().map_or(0, |migration| migration.version);
    if let Some((database_version, _)) = applied.last()
        && *database_version > supported_version
    {
        return Err(DbError::NewerSchema {
            database_version: *database_version,
            supported_version,
        });
    }
    for (index, (version, stored_checksum)) in applied.iter().enumerate() {
        let migration = migrations.get(index).ok_or(DbError::MigrationGap)?;
        if migration.version != *version {
            return Err(DbError::MigrationGap);
        }
        if checksum(migration.sql) != *stored_checksum {
            return Err(DbError::MigrationDrift { version: *version });
        }
    }

    let pending = &migrations[applied.len()..];
    if pending.is_empty() {
        return Ok(());
    }
    if !applied.is_empty()
        && let Some(source) = backup_source
    {
        backup_before_migration(connection, source, applied.len() as i64, supported_version)?;
    }

    for migration in pending {
        apply(connection, migration).map_err(|source| DbError::Migration {
            version: migration.version,
            source,
        })?;
    }
    Ok(())
}

fn apply(connection: &Connection, migration: &Migration) -> rusqlite::Result<()> {
    connection.execute_batch("BEGIN IMMEDIATE")?;
    let result = connection
        .execute_batch(migration.sql)
        .and_then(|()| {
            connection.execute(
                "INSERT INTO schema_migrations (version, applied_at, checksum)
                 VALUES (?1, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), ?2)",
                params![migration.version, checksum(migration.sql)],
            )
        })
        .and_then(|_| connection.execute_batch("COMMIT"));
    if result.is_err() {
        let _ = connection.execute_batch("ROLLBACK");
    }
    result
}

pub fn backup_path(source: &Path, from_version: i64, to_version: i64) -> PathBuf {
    let mut name = source.as_os_str().to_owned();
    name.push(format!(
        ".pre-migration-v{from_version}-to-v{to_version}.bak"
    ));
    PathBuf::from(name)
}

fn backup_before_migration(
    connection: &Connection,
    source: &Path,
    from_version: i64,
    to_version: i64,
) -> Result<(), DbError> {
    let destination = backup_path(source, from_version, to_version);
    if destination.exists() {
        return Err(DbError::BackupExists);
    }
    let destination = destination.to_str().ok_or(DbError::BackupExists)?;
    connection.execute("VACUUM INTO ?1", params![destination])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TemporaryDirectory(PathBuf);

    impl TemporaryDirectory {
        fn new(label: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "mail-client-db-{label}-{}-{nonce}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TemporaryDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const V1: Migration = Migration {
        version: 1,
        name: "one",
        sql: "CREATE TABLE one (id INTEGER PRIMARY KEY);",
    };
    const V2: Migration = Migration {
        version: 2,
        name: "two",
        sql: "CREATE TABLE two (id INTEGER PRIMARY KEY);",
    };
    const V2_BROKEN: Migration = Migration {
        version: 2,
        name: "broken",
        sql: "CREATE TABLE two (id INTEGER PRIMARY KEY); CREATE TABLE one (id INTEGER);",
    };

    fn table_exists(connection: &Connection, name: &str) -> bool {
        connection
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name = ?1",
                [name],
                |row| row.get::<_, i64>(0),
            )
            .expect("query sqlite_master")
            == 1
    }

    #[test]
    fn shipped_migrations_build_the_search_schema_and_are_idempotent() {
        let connection = Connection::open_in_memory().expect("open");
        configure_connection(&connection).expect("configure");
        migrate(&connection, MIGRATIONS, None).expect("first migrate");
        migrate(&connection, MIGRATIONS, None).expect("second migrate is a no-op");
        assert_eq!(schema_version(&connection).expect("version"), 10);
        assert!(table_exists(&connection, "message_fts"));
        assert!(table_exists(&connection, "messages"));
        assert!(table_exists(&connection, "sync_checkpoints"));
        assert!(table_exists(&connection, "pending_operations"));
        let message_columns: i64 = connection
            .query_row(
                "SELECT count(*) FROM pragma_table_info('messages')
                 WHERE name IN ('seen_override', 'flagged_override')",
                [],
                |row| row.get(0),
            )
            .expect("message flag overrides");
        assert_eq!(message_columns, 2);
        let stored: String = connection
            .query_row(
                "SELECT checksum FROM schema_migrations WHERE version = 1",
                [],
                |row| row.get(0),
            )
            .expect("checksum row");
        assert_eq!(stored, checksum(search::SCHEMA_SQL));
    }

    #[test]
    fn newer_schema_is_rejected_without_modification() {
        let connection = Connection::open_in_memory().expect("open");
        migrate(&connection, &[V1, V2], None).expect("migrate to v2");
        let error = migrate(&connection, &[V1], None).expect_err("downgrade must fail");
        assert!(matches!(
            error,
            DbError::NewerSchema {
                database_version: 2,
                supported_version: 1
            }
        ));
        assert!(table_exists(&connection, "two"));
    }

    #[test]
    fn drifted_or_gapped_history_is_rejected() {
        let connection = Connection::open_in_memory().expect("open");
        migrate(&connection, &[V1], None).expect("migrate");
        let drifted = Migration {
            version: 1,
            name: "one",
            sql: "CREATE TABLE one (id INTEGER PRIMARY KEY, extra TEXT);",
        };
        assert!(matches!(
            migrate(&connection, &[drifted], None),
            Err(DbError::MigrationDrift { version: 1 })
        ));
        connection
            .execute("UPDATE schema_migrations SET version = 2", [])
            .expect("simulate gap");
        assert!(matches!(
            migrate(&connection, &[V1, V2], None),
            Err(DbError::MigrationGap)
        ));
    }

    #[test]
    fn failed_migration_rolls_back_and_preserves_a_consistent_backup() {
        let directory = TemporaryDirectory::new("rollback");
        let path = directory.0.join("mail.db");
        {
            let connection = Connection::open(&path).expect("open");
            migrate(&connection, &[V1], Some(&path)).expect("v1");
            connection
                .execute("INSERT INTO one (id) VALUES (42)", [])
                .expect("seed row");
            let error = migrate(&connection, &[V1, V2_BROKEN], Some(&path))
                .expect_err("broken migration must fail");
            assert!(matches!(error, DbError::Migration { version: 2, .. }));
            assert_eq!(schema_version(&connection).expect("version"), 1);
            assert!(!table_exists(&connection, "two"));
            let retained: i64 = connection
                .query_row("SELECT id FROM one", [], |row| row.get(0))
                .expect("original data kept");
            assert_eq!(retained, 42);
        }
        let backup = Connection::open(backup_path(&path, 1, 2)).expect("open backup");
        let value: i64 = backup
            .query_row("SELECT id FROM one", [], |row| row.get(0))
            .expect("backup has data");
        assert_eq!(value, 42);
    }

    #[test]
    fn existing_backup_is_never_overwritten() {
        let directory = TemporaryDirectory::new("backup-exists");
        let path = directory.0.join("mail.db");
        let connection = Connection::open(&path).expect("open");
        migrate(&connection, &[V1], Some(&path)).expect("v1");
        std::fs::write(backup_path(&path, 1, 2), b"keep").expect("pre-existing backup");
        assert!(matches!(
            migrate(&connection, &[V1, V2], Some(&path)),
            Err(DbError::BackupExists)
        ));
        assert_eq!(schema_version(&connection).expect("version"), 1);
        assert_eq!(
            std::fs::read(backup_path(&path, 1, 2)).expect("read"),
            b"keep"
        );
    }

    #[test]
    fn open_enables_wal_foreign_keys_full_sync_and_a_working_search_schema() {
        let directory = TemporaryDirectory::new("open");
        let path = directory.0.join("mail.db");
        let connection = open(&path).expect("open product database");
        let mode: String = connection
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .expect("journal_mode");
        let foreign_keys: i64 = connection
            .pragma_query_value(None, "foreign_keys", |row| row.get(0))
            .expect("foreign_keys");
        let synchronous: i64 = connection
            .pragma_query_value(None, "synchronous", |row| row.get(0))
            .expect("synchronous");
        assert_eq!(mode.to_ascii_lowercase(), "wal");
        assert_eq!(foreign_keys, 1);
        assert_eq!(synchronous, 2);
        add_account(&connection, ACCOUNT_A);
        add_folder(&connection, "inbox", ACCOUNT_A, "INBOX");
        add_message(&connection, ACCOUNT_A, "inbox", 1, 1).expect("message row");
        assert!(
            search::index_message_document(
                &connection,
                ACCOUNT_A,
                1,
                "件名テスト",
                "a@example.test",
                "本文",
                true
            )
            .expect("index through migrated schema")
        );
        search::check_search_index_integrity(&connection).expect("integrity");
        drop(connection);
        let reopened = open(&path).expect("reopen is idempotent");
        assert_eq!(schema_version(&reopened).expect("version"), 10);
    }

    fn migrated() -> Connection {
        let connection = Connection::open_in_memory().expect("open");
        configure_connection(&connection).expect("configure");
        migrate(&connection, MIGRATIONS, None).expect("migrate");
        connection
    }

    const ACCOUNT_A: &str = "00000000-0000-4000-8000-00000000000a";
    const ACCOUNT_B: &str = "00000000-0000-4000-8000-00000000000b";

    fn add_account(connection: &Connection, id: &str) {
        connection
            .execute(
                "INSERT INTO accounts (id, display_name, endpoints, username, auth_kind, secret_ref, state)
                 VALUES (?1, 'name', '{}', 'user', 'password', 'ref', 'active')",
                [id],
            )
            .expect("insert account");
    }

    fn add_folder(connection: &Connection, id: &str, account: &str, name: &str) {
        connection
            .execute(
                "INSERT INTO folders (id, account_id, server_name_raw, display_name)
                 VALUES (?1, ?2, ?3, ?3)",
                [id, account, name],
            )
            .expect("insert folder");
    }

    fn add_message(
        connection: &Connection,
        account: &str,
        folder: &str,
        uidvalidity: i64,
        uid: i64,
    ) -> rusqlite::Result<usize> {
        connection.execute(
            "INSERT INTO messages (account_id, folder_id, uidvalidity, uid, envelope)
             VALUES (?1, ?2, ?3, ?4, '{}')",
            params![account, folder, uidvalidity, uid],
        )
    }

    #[test]
    fn v2_upgrade_from_an_existing_v1_database_keeps_a_backup() {
        let directory = TemporaryDirectory::new("v1-to-v2");
        let path = directory.0.join("mail.db");
        let connection = Connection::open(&path).expect("open");
        migrate(&connection, &MIGRATIONS[..1], Some(&path)).expect("v1");
        migrate(&connection, &MIGRATIONS[..2], Some(&path)).expect("v2");
        assert_eq!(schema_version(&connection).expect("version"), 2);
        let backup = Connection::open(backup_path(&path, 1, 2)).expect("open backup");
        assert_eq!(schema_version(&backup).expect("backup version"), 1);
        assert!(!table_exists(&backup, "messages"));
    }

    #[test]
    fn v4_upgrade_from_an_existing_v3_database_keeps_a_backup() {
        let directory = TemporaryDirectory::new("v3-to-v4");
        let path = directory.0.join("mail.db");
        let connection = Connection::open(&path).expect("open");
        migrate(&connection, &MIGRATIONS[..3], Some(&path)).expect("v3");
        migrate(&connection, &MIGRATIONS[..4], Some(&path)).expect("v4");
        assert_eq!(schema_version(&connection).expect("version"), 4);
        assert!(table_exists(&connection, "sync_checkpoints"));
        let backup = Connection::open(backup_path(&path, 3, 4)).expect("open backup");
        assert_eq!(schema_version(&backup).expect("backup version"), 3);
        assert!(!table_exists(&backup, "sync_checkpoints"));
    }

    #[test]
    fn v5_upgrade_from_an_existing_v4_database_keeps_a_backup() {
        let directory = TemporaryDirectory::new("v4-to-v5");
        let path = directory.0.join("mail.db");
        let connection = Connection::open(&path).expect("open");
        migrate(&connection, &MIGRATIONS[..4], Some(&path)).expect("v4");
        migrate(&connection, &MIGRATIONS[..5], Some(&path)).expect("v5");
        assert_eq!(schema_version(&connection).expect("version"), 5);
        assert!(table_exists(&connection, "pending_operations"));
        let backup = Connection::open(backup_path(&path, 4, 5)).expect("open backup");
        assert_eq!(schema_version(&backup).expect("backup version"), 4);
        assert!(!table_exists(&backup, "pending_operations"));
    }

    #[test]
    fn v6_upgrade_adds_pending_operation_coalescing_index_and_keeps_a_backup() {
        let directory = TemporaryDirectory::new("v5-to-v6");
        let path = directory.0.join("mail.db");
        let connection = Connection::open(&path).expect("open");
        migrate(&connection, &MIGRATIONS[..5], Some(&path)).expect("v5");
        migrate(&connection, &MIGRATIONS[..6], Some(&path)).expect("v6");
        assert_eq!(schema_version(&connection).expect("version"), 6);
        let index_exists: bool = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master
                 WHERE type = 'index' AND name = 'pending_operations_one_pending_flag')",
                [],
                |row| row.get(0),
            )
            .expect("index");
        assert!(index_exists);
        let backup = Connection::open(backup_path(&path, 5, 6)).expect("open backup");
        assert_eq!(schema_version(&backup).expect("backup version"), 5);
        let backup_index_exists: bool = backup
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master
                 WHERE type = 'index' AND name = 'pending_operations_one_pending_flag')",
                [],
                |row| row.get(0),
            )
            .expect("backup index");
        assert!(!backup_index_exists);
    }

    #[test]
    fn v7_upgrade_adds_nullable_flag_overrides_and_keeps_a_backup() {
        let directory = TemporaryDirectory::new("v6-to-v7");
        let path = directory.0.join("mail.db");
        let connection = Connection::open(&path).expect("open");
        migrate(&connection, &MIGRATIONS[..6], Some(&path)).expect("v6");
        migrate(&connection, &MIGRATIONS[..7], Some(&path)).expect("v7");
        assert_eq!(schema_version(&connection).expect("version"), 7);
        let columns: i64 = connection
            .query_row(
                "SELECT count(*) FROM pragma_table_info('messages')
                 WHERE name IN ('seen_override', 'flagged_override')",
                [],
                |row| row.get(0),
            )
            .expect("flag override columns");
        assert_eq!(columns, 2);
        let backup = Connection::open(backup_path(&path, 6, 7)).expect("open backup");
        assert_eq!(schema_version(&backup).expect("backup version"), 6);
        let backup_columns: i64 = backup
            .query_row(
                "SELECT count(*) FROM pragma_table_info('messages')
                 WHERE name IN ('seen_override', 'flagged_override')",
                [],
                |row| row.get(0),
            )
            .expect("backup columns");
        assert_eq!(backup_columns, 0);
    }

    #[test]
    fn v8_upgrade_preserves_pending_operations_and_accepts_unknown_state() {
        let directory = TemporaryDirectory::new("v7-to-v8");
        let path = directory.0.join("mail.db");
        let connection = Connection::open(&path).expect("open");
        migrate(&connection, &MIGRATIONS[..7], Some(&path)).expect("v7");
        add_account(&connection, ACCOUNT_A);
        add_folder(&connection, "inbox", ACCOUNT_A, "INBOX");
        add_message(&connection, ACCOUNT_A, "inbox", 5, 1).expect("message");
        connection
            .execute(
                "INSERT INTO pending_operations
                 (id, account_id, target_folder_id, target_uidvalidity, target_uid,
                  kind, desired_state, base_modseq, status, attempts)
                 VALUES ('dddddddd-dddd-4ddd-8ddd-dddddddddddd', ?1, 'inbox',
                         5, 1, 'set_seen', '1', 7, 'pending', 1)",
                [ACCOUNT_A],
            )
            .expect("seed operation");
        migrate(&connection, &MIGRATIONS[..8], Some(&path)).expect("v8");
        assert_eq!(schema_version(&connection).expect("version"), 8);
        let count: i64 = connection
            .query_row(
                "SELECT count(*) FROM pending_operations WHERE status = 'pending'",
                [],
                |row| row.get(0),
            )
            .expect("preserved operation");
        assert_eq!(count, 1);
        assert!(
            connection
                .execute(
                    "UPDATE pending_operations SET status = 'blocked_unknown'
                     WHERE id = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd'",
                    [],
                )
                .is_ok()
        );
        let backup = Connection::open(backup_path(&path, 7, 8)).expect("open backup");
        assert_eq!(schema_version(&backup).expect("backup version"), 7);
    }

    #[test]
    fn v9_and_v10_upgrades_preserve_cache_entries_and_keep_backups() {
        let directory = TemporaryDirectory::new("v8-to-v9");
        let path = directory.0.join("mail.db");
        let connection = Connection::open(&path).expect("open");
        migrate(&connection, &MIGRATIONS[..8], Some(&path)).expect("v8");
        add_account(&connection, ACCOUNT_A);
        add_folder(&connection, "inbox", ACCOUNT_A, "INBOX");
        migrate(&connection, &MIGRATIONS[..9], Some(&path)).expect("v9");
        assert_eq!(schema_version(&connection).expect("version"), 9);
        connection
            .execute(
                "INSERT INTO cache_entries
                 (id, account_id, kind, cache_key, size_bytes, last_accessed_at, pinned, protected)
                 VALUES ('aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', ?1, 'draft',
                         'draft-key', 100, 1, 0, 1)",
                [ACCOUNT_A],
            )
            .expect("protected draft cache entry");
        migrate(&connection, MIGRATIONS, Some(&path)).expect("v10");
        assert_eq!(schema_version(&connection).expect("version"), 10);
        let eviction_state: String = connection
            .query_row(
                "SELECT eviction_state FROM cache_entries WHERE cache_key = 'draft-key'",
                [],
                |row| row.get(0),
            )
            .expect("preserved cache entry state");
        assert_eq!(eviction_state, "active");
        let v9_backup = Connection::open(backup_path(&path, 8, 9)).expect("open v9 backup");
        assert_eq!(schema_version(&v9_backup).expect("backup version"), 8);
        assert!(!table_exists(&v9_backup, "cache_entries"));
        let v10_backup = Connection::open(backup_path(&path, 9, 10)).expect("open v10 backup");
        assert_eq!(schema_version(&v10_backup).expect("backup version"), 9);
        assert!(table_exists(&v10_backup, "cache_entries"));
    }

    #[test]
    fn messages_cannot_reference_another_accounts_folder() {
        let connection = migrated();
        add_account(&connection, ACCOUNT_A);
        add_account(&connection, ACCOUNT_B);
        add_folder(&connection, "folder-a", ACCOUNT_A, "INBOX");
        assert_eq!(
            add_message(&connection, ACCOUNT_A, "folder-a", 1, 1).expect("own folder"),
            1
        );
        assert!(add_message(&connection, ACCOUNT_B, "folder-a", 1, 1).is_err());
        assert!(add_message(&connection, ACCOUNT_A, "missing", 1, 1).is_err());
    }

    #[test]
    fn imap_reference_is_unique_per_uidvalidity_and_uids_stay_in_u32_range() {
        let connection = migrated();
        add_account(&connection, ACCOUNT_A);
        add_folder(&connection, "folder-a", ACCOUNT_A, "INBOX");
        add_message(&connection, ACCOUNT_A, "folder-a", 7, 1).expect("first");
        assert!(add_message(&connection, ACCOUNT_A, "folder-a", 7, 1).is_err());
        add_message(&connection, ACCOUNT_A, "folder-a", 8, 1)
            .expect("same UID under a new UIDVALIDITY is a different message");
        for (uidvalidity, uid) in [(7, 0), (7, 4_294_967_296), (0, 5), (4_294_967_296, 5)] {
            assert!(
                add_message(&connection, ACCOUNT_A, "folder-a", uidvalidity, uid).is_err(),
                "{uidvalidity}/{uid}"
            );
        }
        add_message(&connection, ACCOUNT_A, "folder-a", 7, 4_294_967_295).expect("max u32 UID");
    }

    #[test]
    fn folder_names_are_unique_per_account_and_account_values_are_constrained() {
        let connection = migrated();
        add_account(&connection, ACCOUNT_A);
        add_account(&connection, ACCOUNT_B);
        add_folder(&connection, "folder-a", ACCOUNT_A, "INBOX");
        add_folder(&connection, "folder-b", ACCOUNT_B, "INBOX");
        assert!(
            connection
                .execute(
                    "INSERT INTO folders (id, account_id, server_name_raw, display_name)
                     VALUES ('dup', ?1, 'INBOX', 'x')",
                    [ACCOUNT_A],
                )
                .is_err()
        );
        for (id, auth_kind, state) in [
            ("short", "password", "active"),
            (ACCOUNT_A, "password", "active"),
            (
                "00000000-0000-4000-8000-00000000000c",
                "plaintext",
                "active",
            ),
            (
                "00000000-0000-4000-8000-00000000000d",
                "password",
                "unknown",
            ),
        ] {
            assert!(
                connection
                    .execute(
                        "INSERT INTO accounts (id, display_name, endpoints, username, auth_kind, secret_ref, state)
                         VALUES (?1, 'n', '{}', 'u', ?2, 'r', ?3)",
                        [id, auth_kind, state],
                    )
                    .is_err(),
                "{id}/{auth_kind}/{state}"
            );
        }
    }

    #[test]
    fn v3_refuses_to_drop_existing_poc_search_rows_and_rolls_back() {
        let connection = Connection::open_in_memory().expect("open");
        configure_connection(&connection).expect("configure");
        migrate(&connection, &MIGRATIONS[..2], None).expect("v2");
        search::index_message(
            &connection,
            ACCOUNT_A,
            "件名",
            "本文",
            &search::MessageMetadata {
                folder_id: "inbox",
                sender: "a@example.test",
                received_at: 0,
            },
            true,
        )
        .expect("seed PoC row");
        let error = migrate(&connection, MIGRATIONS, None).expect_err("must refuse");
        assert!(matches!(error, DbError::Migration { version: 3, .. }));
        assert_eq!(schema_version(&connection).expect("version"), 2);
        let rows: i64 = connection
            .query_row("SELECT count(*) FROM message_meta", [], |row| row.get(0))
            .expect("PoC rows kept");
        assert_eq!(rows, 1);
    }

    #[test]
    fn search_runs_on_messages_and_stays_consistent_through_deletes() {
        let connection = migrated();
        add_account(&connection, ACCOUNT_A);
        add_account(&connection, ACCOUNT_B);
        add_folder(&connection, "folder-a", ACCOUNT_A, "INBOX");
        add_folder(&connection, "folder-b", ACCOUNT_B, "INBOX");
        add_message(&connection, ACCOUNT_A, "folder-a", 1, 1).expect("a");
        add_message(&connection, ACCOUNT_B, "folder-b", 1, 1).expect("b");
        let id_of = |account: &str| -> i64 {
            connection
                .query_row(
                    "SELECT id FROM messages WHERE account_id = ?1",
                    [account],
                    |row| row.get(0),
                )
                .expect("id")
        };
        let (a, b) = (id_of(ACCOUNT_A), id_of(ACCOUNT_B));
        let index = |account: &str, id: i64| {
            search::index_message_document(
                &connection,
                account,
                id,
                "東京会議の件",
                "Sender@Example.test",
                "",
                false,
            )
            .expect("index")
        };
        assert!(index(ACCOUNT_A, a));
        assert!(index(ACCOUNT_B, b));
        assert!(index(ACCOUNT_A, a), "re-indexing replaces the document");
        assert!(
            !index(ACCOUNT_A, b),
            "a foreign message must not be indexed"
        );
        let found = |account: &str| {
            search::search_filtered(
                &connection,
                account,
                "東京会議",
                &search::SearchFilter {
                    sender: Some("sender@example.test"),
                    ..Default::default()
                },
            )
            .expect("search")
        };
        assert_eq!(found(ACCOUNT_A), vec![a]);
        assert_eq!(found(ACCOUNT_B), vec![b]);
        search::check_search_index_integrity(&connection).expect("integrity after index");
        connection
            .execute("DELETE FROM accounts WHERE id = ?1", [ACCOUNT_A])
            .expect("delete account");
        assert!(found(ACCOUNT_A).is_empty());
        assert_eq!(found(ACCOUNT_B), vec![b]);
        search::check_search_index_integrity(&connection).expect("integrity after cascade");
        assert!(
            connection
                .execute("UPDATE messages SET account_id = ?1", [ACCOUNT_A])
                .is_err(),
            "account_id is immutable"
        );
    }

    #[test]
    fn deleting_an_account_removes_only_its_folders_and_messages() {
        let connection = migrated();
        add_account(&connection, ACCOUNT_A);
        add_account(&connection, ACCOUNT_B);
        add_folder(&connection, "folder-a", ACCOUNT_A, "INBOX");
        add_folder(&connection, "folder-b", ACCOUNT_B, "INBOX");
        add_message(&connection, ACCOUNT_A, "folder-a", 1, 1).expect("a");
        add_message(&connection, ACCOUNT_B, "folder-b", 1, 1).expect("b");
        connection
            .execute("DELETE FROM accounts WHERE id = ?1", [ACCOUNT_A])
            .expect("delete account");
        let count = |table: &str| -> i64 {
            connection
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .expect("count")
        };
        assert_eq!(
            (count("accounts"), count("folders"), count("messages")),
            (1, 1, 1)
        );
    }
}
