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

pub const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "search_index",
    sql: search::SCHEMA_SQL,
}];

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
        assert_eq!(schema_version(&connection).expect("version"), 1);
        assert!(table_exists(&connection, "message_fts"));
        let stored: String = connection
            .query_row("SELECT checksum FROM schema_migrations", [], |row| {
                row.get(0)
            })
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
        search::index_message(
            &connection,
            "account-a",
            "件名テスト",
            "本文",
            &search::MessageMetadata {
                folder_id: "inbox",
                sender: "a@example.test",
                received_at: 0,
            },
            true,
        )
        .expect("index through migrated schema");
        search::check_search_index_integrity(&connection).expect("integrity");
        drop(connection);
        let reopened = open(&path).expect("reopen is idempotent");
        assert_eq!(schema_version(&reopened).expect("version"), 1);
    }
}
