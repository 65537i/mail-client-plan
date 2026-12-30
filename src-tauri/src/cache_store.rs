//! Account-scoped cache metadata and fail-safe LRU eviction planning.
//! This module does not delete blob files or silently discard protected mail.

use rusqlite::{Connection, OptionalExtension, params};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheEntry {
    pub id: String,
    pub account_id: String,
    pub message_id: Option<i64>,
    pub kind: CacheKind,
    pub cache_key: String,
    pub size_bytes: i64,
    pub last_accessed_at: i64,
    pub pinned: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheKind {
    Body,
    Attachment,
    Draft,
    Outbox,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheEvictionPlan {
    pub current_bytes: i64,
    pub quota_bytes: i64,
    pub candidates: Vec<CacheEntry>,
    pub planned_bytes: i64,
    pub remaining_bytes_to_free: i64,
}

impl CacheKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Body => "body",
            Self::Attachment => "attachment",
            Self::Draft => "draft",
            Self::Outbox => "outbox",
        }
    }

    fn protected(self) -> i64 {
        i64::from(matches!(self, Self::Draft | Self::Outbox))
    }
}

#[derive(Debug)]
pub enum CacheError {
    InvalidEntry,
    Sqlite(rusqlite::Error),
}

impl From<rusqlite::Error> for CacheError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

fn valid_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes[8] == b'-'
        && bytes[13] == b'-'
        && bytes[18] == b'-'
        && bytes[23] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| matches!(index, 8 | 13 | 18 | 23) || byte.is_ascii_hexdigit())
}

fn validate_entry(entry: &CacheEntry) -> Result<(), CacheError> {
    if !valid_uuid(&entry.id)
        || !valid_uuid(&entry.account_id)
        || entry.cache_key.is_empty()
        || entry.cache_key.len() > 1024
        || entry.size_bytes < 0
        || entry.last_accessed_at < 0
    {
        return Err(CacheError::InvalidEntry);
    }
    Ok(())
}

pub fn upsert_cache_entry(
    connection: &mut Connection,
    entry: &CacheEntry,
) -> Result<(), CacheError> {
    validate_entry(entry)?;
    let transaction = connection.transaction()?;
    transaction.execute(
        "INSERT INTO cache_entries
            (id, account_id, message_id, kind, cache_key, size_bytes,
             last_accessed_at, pinned, protected)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT (account_id, cache_key) DO UPDATE SET
            id = excluded.id,
            message_id = excluded.message_id,
            kind = excluded.kind,
            size_bytes = excluded.size_bytes,
            last_accessed_at = excluded.last_accessed_at,
            pinned = excluded.pinned,
            protected = excluded.protected",
        params![
            entry.id,
            entry.account_id,
            entry.message_id,
            entry.kind.as_str(),
            entry.cache_key,
            entry.size_bytes,
            entry.last_accessed_at,
            i64::from(entry.pinned),
            entry.kind.protected(),
        ],
    )?;
    transaction.commit()?;
    Ok(())
}

pub fn pin_cache_entry(
    connection: &mut Connection,
    account_id: &str,
    cache_key: &str,
    pinned: bool,
) -> Result<bool, CacheError> {
    if !valid_uuid(account_id) || cache_key.is_empty() || cache_key.len() > 1024 {
        return Err(CacheError::InvalidEntry);
    }
    let updated = connection.execute(
        "UPDATE cache_entries SET pinned = ?1
         WHERE account_id = ?2 AND cache_key = ?3",
        params![i64::from(pinned), account_id, cache_key],
    )?;
    Ok(updated == 1)
}

pub fn touch_cache_access(
    connection: &Connection,
    account_id: &str,
    cache_key: &str,
    accessed_at: i64,
) -> Result<bool, CacheError> {
    if !valid_uuid(account_id) || cache_key.is_empty() || cache_key.len() > 1024 || accessed_at < 0
    {
        return Err(CacheError::InvalidEntry);
    }
    let updated = connection.execute(
        "UPDATE cache_entries
         SET last_accessed_at = MAX(last_accessed_at, ?1)
         WHERE account_id = ?2 AND cache_key = ?3",
        params![accessed_at, account_id, cache_key],
    )?;
    Ok(updated == 1)
}

pub fn plan_cache_eviction(
    connection: &Connection,
    account_id: &str,
    quota_bytes: i64,
    limit: usize,
) -> Result<CacheEvictionPlan, CacheError> {
    if !valid_uuid(account_id) || quota_bytes < 0 || !(1..=1_000).contains(&limit) {
        return Err(CacheError::InvalidEntry);
    }
    let total: i64 = connection
        .query_row(
            "SELECT COALESCE(SUM(size_bytes), 0)
             FROM cache_entries
             WHERE account_id = ?1",
            params![account_id],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(0);
    if total <= quota_bytes {
        return Ok(CacheEvictionPlan {
            current_bytes: total,
            quota_bytes,
            candidates: Vec::new(),
            planned_bytes: 0,
            remaining_bytes_to_free: 0,
        });
    }
    let mut deficit = total - quota_bytes;
    let mut statement = connection.prepare(
        "SELECT id, account_id, message_id, kind, cache_key, size_bytes,
                last_accessed_at, pinned
         FROM cache_entries
         WHERE account_id = ?1 AND protected = 0 AND pinned = 0
         ORDER BY last_accessed_at ASC, id ASC
         LIMIT ?2",
    )?;
    let rows = statement.query_map(
        params![account_id, i64::try_from(limit).unwrap_or(i64::MAX)],
        |row| {
            let kind: String = row.get(3)?;
            let kind = match kind.as_str() {
                "body" => CacheKind::Body,
                "attachment" => CacheKind::Attachment,
                "draft" => CacheKind::Draft,
                "outbox" => CacheKind::Outbox,
                _ => return Err(rusqlite::Error::InvalidQuery),
            };
            Ok(CacheEntry {
                id: row.get(0)?,
                account_id: row.get(1)?,
                message_id: row.get(2)?,
                kind,
                cache_key: row.get(4)?,
                size_bytes: row.get(5)?,
                last_accessed_at: row.get(6)?,
                pinned: row.get::<_, i64>(7)? != 0,
            })
        },
    )?;
    let mut candidates = Vec::new();
    let mut planned_bytes = 0;
    for row in rows {
        let entry = row?;
        planned_bytes += entry.size_bytes;
        deficit -= entry.size_bytes;
        candidates.push(entry);
        if deficit <= 0 {
            break;
        }
    }
    Ok(CacheEvictionPlan {
        current_bytes: total,
        quota_bytes,
        candidates,
        planned_bytes,
        remaining_bytes_to_free: deficit.max(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    const ACCOUNT: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";

    fn store() -> Connection {
        let connection = Connection::open_in_memory().expect("open");
        db::configure_connection(&connection).expect("configure");
        db::migrate(&connection, db::MIGRATIONS, None).expect("migrate");
        connection
            .execute(
                "INSERT INTO accounts
                 (id, display_name, endpoints, username, auth_kind, secret_ref, state)
                 VALUES (?1, 'A', '{}', 'a', 'password', 'ref-a', 'active')",
                params![ACCOUNT],
            )
            .expect("account");
        connection
    }

    fn entry(id: &str, key: &str, kind: CacheKind, size: i64, accessed: i64) -> CacheEntry {
        CacheEntry {
            id: id.to_owned(),
            account_id: ACCOUNT.to_owned(),
            message_id: None,
            kind,
            cache_key: key.to_owned(),
            size_bytes: size,
            last_accessed_at: accessed,
            pinned: false,
        }
    }

    #[test]
    fn lru_eviction_excludes_pinned_draft_and_outbox_entries() {
        let mut db = store();
        upsert_cache_entry(
            &mut db,
            &entry(
                "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
                "old-body",
                CacheKind::Body,
                40,
                1,
            ),
        )
        .expect("old body");
        upsert_cache_entry(
            &mut db,
            &entry(
                "cccccccc-cccc-cccc-cccc-cccccccccccc",
                "new-body",
                CacheKind::Body,
                40,
                2,
            ),
        )
        .expect("new body");
        upsert_cache_entry(
            &mut db,
            &entry(
                "dddddddd-dddd-dddd-dddd-dddddddddddd",
                "draft",
                CacheKind::Draft,
                100,
                0,
            ),
        )
        .expect("draft");
        upsert_cache_entry(
            &mut db,
            &entry(
                "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
                "outbox",
                CacheKind::Outbox,
                100,
                0,
            ),
        )
        .expect("outbox");
        assert!(pin_cache_entry(&mut db, ACCOUNT, "new-body", true,).expect("pin"));

        let plan = plan_cache_eviction(&db, ACCOUNT, 240, 10).expect("plan");
        assert_eq!(plan.candidates.len(), 1);
        assert_eq!(plan.candidates[0].cache_key, "old-body");
        assert_eq!(plan.current_bytes, 280);
        assert_eq!(plan.planned_bytes, 40);
        assert_eq!(plan.remaining_bytes_to_free, 0);
    }

    #[test]
    fn eviction_plan_reports_unmet_quota_when_only_protected_entries_remain() {
        let mut db = store();
        upsert_cache_entry(
            &mut db,
            &entry(
                "dddddddd-dddd-dddd-dddd-dddddddddddd",
                "draft",
                CacheKind::Draft,
                100,
                0,
            ),
        )
        .expect("draft");
        upsert_cache_entry(
            &mut db,
            &entry(
                "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
                "outbox",
                CacheKind::Outbox,
                100,
                0,
            ),
        )
        .expect("outbox");

        let plan = plan_cache_eviction(&db, ACCOUNT, 50, 10).expect("plan");
        assert!(plan.candidates.is_empty());
        assert_eq!(plan.current_bytes, 200);
        assert_eq!(plan.planned_bytes, 0);
        assert_eq!(plan.remaining_bytes_to_free, 150);
    }

    #[test]
    fn cache_access_updates_only_owned_entry_and_never_moves_lru_backwards() {
        let mut db = store();
        upsert_cache_entry(
            &mut db,
            &entry(
                "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
                "body",
                CacheKind::Body,
                40,
                10,
            ),
        )
        .expect("body");
        let account_b = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        db.execute(
            "INSERT INTO accounts
             (id, display_name, endpoints, username, auth_kind, secret_ref, state)
             VALUES (?1, 'B', '{}', 'b', 'password', 'ref-b', 'active')",
            params![account_b],
        )
        .expect("second account");
        let mut foreign_entry = entry(
            "cccccccc-cccc-cccc-cccc-cccccccccccc",
            "body",
            CacheKind::Body,
            40,
            30,
        );
        foreign_entry.account_id = account_b.to_owned();
        upsert_cache_entry(&mut db, &foreign_entry).expect("same key in second account");

        assert!(touch_cache_access(&db, ACCOUNT, "body", 20).expect("touch"));
        assert!(touch_cache_access(&db, ACCOUNT, "body", 5).expect("older touch"));
        assert!(!touch_cache_access(&db, ACCOUNT, "missing", 30).expect("missing"));
        let accessed_at: i64 = db
            .query_row(
                "SELECT last_accessed_at FROM cache_entries
                 WHERE account_id = ?1 AND cache_key = 'body'",
                params![ACCOUNT],
                |row| row.get(0),
            )
            .expect("timestamp");
        assert_eq!(accessed_at, 20);
        let foreign_accessed_at: i64 = db
            .query_row(
                "SELECT last_accessed_at FROM cache_entries
                 WHERE account_id = ?1 AND cache_key = 'body'",
                params![account_b],
                |row| row.get(0),
            )
            .expect("foreign timestamp");
        assert_eq!(foreign_accessed_at, 30);
    }

    #[test]
    fn cache_entry_rejects_invalid_identity_size_and_key() {
        let mut db = store();
        let invalid = [
            entry("not-a-uuid", "body", CacheKind::Body, 1, 1),
            entry(
                "ffffffff-ffff-ffff-ffff-ffffffffffff",
                "",
                CacheKind::Body,
                1,
                1,
            ),
            entry(
                "ffffffff-ffff-ffff-ffff-ffffffffffff",
                "body",
                CacheKind::Body,
                -1,
                1,
            ),
        ];
        for entry in invalid {
            assert!(matches!(
                upsert_cache_entry(&mut db, &entry),
                Err(CacheError::InvalidEntry)
            ));
        }
    }
}
