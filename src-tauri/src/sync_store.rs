//! Persistence boundary for IMAP sync results. Network code hands over parsed metadata; this
//! module owns the SQL. A batch and its folder checkpoint are committed in one transaction, and
//! a batch produced for an older epoch is rejected instead of being applied.

use rusqlite::{Connection, OptionalExtension, params};

use crate::search;

pub struct SyncedMessage<'a> {
    pub uid: u32,
    pub internal_date: Option<i64>,
    /// JSON array text produced by the IMAP adapter.
    pub flags: &'a str,
    pub modseq: Option<u64>,
    /// JSON envelope text produced by the IMAP adapter.
    pub envelope: &'a str,
    pub subject: &'a str,
    pub sender: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImapMailboxIdentity {
    pub account_id: String,
    pub folder_id: String,
    pub uidvalidity: u32,
    pub uidnext: u32,
}

pub fn validate_synced_message(message: &SyncedMessage<'_>) -> Result<(), SyncError> {
    if message.uid == 0 || message.internal_date.is_some_and(|value| value < 0) {
        return Err(SyncError::InvalidOperation);
    }
    if let Some(modseq) = message.modseq
        && i64::try_from(modseq).is_err()
    {
        return Err(SyncError::InvalidCheckpoint);
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub struct BatchOutcome {
    /// Epoch the caller must use for the next batch of this folder.
    pub epoch: i64,
    /// True when UIDVALIDITY changed and the cached messages of the folder were discarded.
    pub reset: bool,
    pub stored: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanState {
    Initial,
    InProgress,
    Complete,
}

pub struct BatchContext<'a> {
    pub account_id: &'a str,
    pub folder_id: &'a str,
    pub expected_epoch: i64,
    pub uidvalidity: u32,
    pub uidnext: u64,
    pub committed_uid: u32,
    pub scan_state: ScanState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlagKind {
    Seen,
    Flagged,
}

impl FlagKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Seen => "set_seen",
            Self::Flagged => "set_flagged",
        }
    }
}

pub struct FlagOperation<'a> {
    pub id: &'a str,
    pub account_id: &'a str,
    pub folder_id: &'a str,
    pub uidvalidity: u32,
    pub uid: u32,
    pub kind: FlagKind,
    pub desired_state: bool,
    pub base_modseq: Option<u64>,
}

impl ScanState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::InProgress => "in_progress",
            Self::Complete => "complete",
        }
    }
}

#[derive(Debug)]
pub enum SyncError {
    UnknownFolder,
    /// The batch was produced for an epoch that is no longer current.
    StaleEpoch,
    StaleMessage,
    InvalidCheckpoint,
    InvalidOperation,
    Sqlite(rusqlite::Error),
}

impl From<rusqlite::Error> for SyncError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

pub fn queue_flag_operation(
    connection: &mut Connection,
    operation: &FlagOperation<'_>,
) -> Result<String, SyncError> {
    if !valid_uuid(operation.id)
        || operation.uidvalidity == 0
        || operation.uid == 0
        || operation
            .base_modseq
            .is_some_and(|value| i64::try_from(value).is_err())
    {
        return Err(SyncError::InvalidOperation);
    }
    let transaction = connection.transaction()?;
    let exists: bool = transaction.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM messages
             WHERE account_id = ?1 AND folder_id = ?2
               AND uidvalidity = ?3 AND uid = ?4
         )",
        params![
            operation.account_id,
            operation.folder_id,
            operation.uidvalidity,
            operation.uid
        ],
        |row| row.get(0),
    )?;
    if !exists {
        return Err(SyncError::StaleMessage);
    }
    transaction.execute(
        "INSERT INTO pending_operations
         (id, account_id, target_folder_id, target_uidvalidity, target_uid, kind,
          desired_state, base_modseq)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT
             (account_id, target_folder_id, target_uidvalidity, target_uid, kind)
             WHERE status = 'pending'
         DO UPDATE SET desired_state = excluded.desired_state,
                       base_modseq = excluded.base_modseq,
                       attempts = 0, next_retry_at = NULL",
        params![
            operation.id,
            operation.account_id,
            operation.folder_id,
            operation.uidvalidity,
            operation.uid,
            operation.kind.as_str(),
            if operation.desired_state { "1" } else { "0" },
            operation
                .base_modseq
                .map(i64::try_from)
                .transpose()
                .map_err(|_| { SyncError::InvalidOperation })?
        ],
    )?;
    let id: String = transaction.query_row(
        "SELECT id FROM pending_operations
         WHERE account_id = ?1 AND target_folder_id = ?2
           AND target_uidvalidity = ?3 AND target_uid = ?4
           AND kind = ?5 AND status = 'pending'",
        params![
            operation.account_id,
            operation.folder_id,
            operation.uidvalidity,
            operation.uid,
            operation.kind.as_str()
        ],
        |row| row.get(0),
    )?;
    let updated = match operation.kind {
        FlagKind::Seen => transaction.execute(
            "UPDATE messages SET seen_override = ?1
             WHERE account_id = ?2 AND folder_id = ?3 AND uidvalidity = ?4 AND uid = ?5",
            params![
                operation.desired_state,
                operation.account_id,
                operation.folder_id,
                operation.uidvalidity,
                operation.uid
            ],
        )?,
        FlagKind::Flagged => transaction.execute(
            "UPDATE messages SET flagged_override = ?1
             WHERE account_id = ?2 AND folder_id = ?3 AND uidvalidity = ?4 AND uid = ?5",
            params![
                operation.desired_state,
                operation.account_id,
                operation.folder_id,
                operation.uidvalidity,
                operation.uid
            ],
        )?,
    };
    if updated != 1 {
        return Err(SyncError::StaleMessage);
    }
    transaction.commit()?;
    Ok(id)
}

pub fn flag_override(
    connection: &Connection,
    account_id: &str,
    folder_id: &str,
    uidvalidity: u32,
    uid: u32,
    kind: FlagKind,
) -> Result<Option<bool>, SyncError> {
    let column = match kind {
        FlagKind::Seen => "seen_override",
        FlagKind::Flagged => "flagged_override",
    };
    let value: Option<i64> = connection
        .query_row(
            &format!(
                "SELECT {column} FROM messages
                 WHERE account_id = ?1 AND folder_id = ?2 AND uidvalidity = ?3 AND uid = ?4"
            ),
            params![account_id, folder_id, uidvalidity, uid],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(SyncError::StaleMessage)?;
    match value {
        None => Ok(None),
        Some(0) => Ok(Some(false)),
        Some(1) => Ok(Some(true)),
        Some(_) => Err(SyncError::InvalidOperation),
    }
}

pub fn begin_pending_flag_operation(
    connection: &mut Connection,
    operation_id: &str,
) -> Result<PendingFlagOperation, SyncError> {
    if !valid_uuid(operation_id) {
        return Err(SyncError::InvalidOperation);
    }
    let transaction = connection.transaction()?;
    type ReplayRow = (
        String,
        i64,
        i64,
        i64,
        Option<i64>,
        String,
        String,
        Option<i64>,
        i64,
    );
    let row: Option<ReplayRow> = transaction
        .query_row(
            "SELECT id, target_uidvalidity, target_uid, CAST(desired_state AS INTEGER),
                    base_modseq, kind, account_id, next_retry_at, attempts
             FROM pending_operations
             WHERE id = ?1 AND status = 'pending'",
            [operation_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                    row.get(8)?,
                ))
            },
        )
        .optional()?;
    let (id, uidvalidity, uid, desired_state, base_modseq, kind, account_id, _, attempts) =
        row.ok_or(SyncError::InvalidOperation)?;
    let changed = transaction.execute(
        "UPDATE pending_operations SET status = 'in_progress', attempts = attempts + 1
         WHERE id = ?1 AND status = 'pending'",
        [id.as_str()],
    )?;
    if changed != 1 {
        return Err(SyncError::InvalidOperation);
    }
    transaction.commit()?;
    Ok(PendingFlagOperation {
        id,
        account_id,
        uidvalidity: u32::try_from(uidvalidity).map_err(|_| SyncError::InvalidOperation)?,
        uid: u32::try_from(uid).map_err(|_| SyncError::InvalidOperation)?,
        kind: if kind == "set_seen" {
            FlagKind::Seen
        } else {
            FlagKind::Flagged
        },
        desired_state: desired_state == 1,
        base_modseq,
        attempts: attempts + 1,
    })
}

pub struct PendingFlagOperation {
    pub id: String,
    pub account_id: String,
    pub uidvalidity: u32,
    pub uid: u32,
    pub kind: FlagKind,
    pub desired_state: bool,
    pub base_modseq: Option<i64>,
    pub attempts: i64,
}

pub fn complete_pending_flag_operation(
    connection: &mut Connection,
    operation_id: &str,
) -> Result<bool, SyncError> {
    if !valid_uuid(operation_id) {
        return Err(SyncError::InvalidOperation);
    }
    let transaction = connection.transaction()?;
    let operation: Option<(String, i64, i64, i64, Option<i64>, String)> = transaction
        .query_row(
            "SELECT id, target_uidvalidity, target_uid, CAST(desired_state AS INTEGER),
                    base_modseq, kind
             FROM pending_operations
             WHERE id = ?1 AND status = 'in_progress'",
            [operation_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()?;
    let Some((id, uidvalidity, uid, desired_state, _, kind)) = operation else {
        return Ok(false);
    };
    let account_id: String = transaction.query_row(
        "SELECT account_id FROM pending_operations WHERE id = ?1",
        [id.as_str()],
        |row| row.get(0),
    )?;
    let folder_id: String = transaction.query_row(
        "SELECT target_folder_id FROM pending_operations WHERE id = ?1",
        [id.as_str()],
        |row| row.get(0),
    )?;
    let newer_pending: i64 = transaction.query_row(
        "SELECT count(*) FROM pending_operations
         WHERE account_id = ?1 AND target_folder_id = ?2
           AND target_uidvalidity = ?3 AND target_uid = ?4
           AND kind = ?5 AND status = 'pending'",
        params![account_id, folder_id, uidvalidity, uid, kind],
        |row| row.get(0),
    )?;
    let changed = transaction.execute(
        "UPDATE pending_operations SET status = 'completed', next_retry_at = NULL
         WHERE id = ?1 AND status = 'in_progress'",
        [id.as_str()],
    )?;
    if changed != 1 {
        return Err(SyncError::InvalidOperation);
    }
    if newer_pending == 0 {
        match kind.as_str() {
            "set_seen" => {
                transaction.execute(
                    "UPDATE messages SET seen_override = NULL
                     WHERE account_id = ?1 AND folder_id = ?2
                       AND uidvalidity = ?3 AND uid = ?4
                       AND seen_override = ?5",
                    params![account_id, folder_id, uidvalidity, uid, desired_state],
                )?;
            }
            "set_flagged" => {
                transaction.execute(
                    "UPDATE messages SET flagged_override = NULL
                     WHERE account_id = ?1 AND folder_id = ?2
                       AND uidvalidity = ?3 AND uid = ?4
                       AND flagged_override = ?5",
                    params![account_id, folder_id, uidvalidity, uid, desired_state],
                )?;
            }
            _ => return Err(SyncError::InvalidOperation),
        }
    }
    transaction.commit()?;
    Ok(true)
}

pub fn recover_in_progress_flag_operations(
    connection: &mut Connection,
) -> Result<usize, SyncError> {
    let transaction = connection.transaction()?;
    let changed = transaction.execute(
        "UPDATE pending_operations
         SET status = 'pending', next_retry_at = NULL
         WHERE status = 'in_progress'",
        [],
    )?;
    transaction.commit()?;
    Ok(changed)
}

pub fn retry_delay_milliseconds(attempts: i64) -> i64 {
    if attempts <= 1 {
        1_000
    } else {
        let shift = u32::try_from(attempts.saturating_sub(1))
            .unwrap_or(31)
            .min(31);
        1_000_i64
            .checked_mul(1_i64.checked_shl(shift).unwrap_or(i64::MAX))
            .unwrap_or(300_000)
            .clamp(1_000, 300_000)
    }
}

pub fn fail_pending_flag_operation(
    connection: &mut Connection,
    operation_id: &str,
    failed_at_milliseconds: i64,
) -> Result<i64, SyncError> {
    if !valid_uuid(operation_id) || failed_at_milliseconds < 0 {
        return Err(SyncError::InvalidOperation);
    }
    let transaction = connection.transaction()?;
    let attempts: Option<i64> = transaction
        .query_row(
            "SELECT attempts FROM pending_operations
             WHERE id = ?1 AND status = 'in_progress'",
            [operation_id],
            |row| row.get(0),
        )
        .optional()?;
    let attempts = attempts.ok_or(SyncError::InvalidOperation)?;
    let retry_at = failed_at_milliseconds
        .checked_add(retry_delay_milliseconds(attempts))
        .ok_or(SyncError::InvalidOperation)?;
    let changed = transaction.execute(
        "UPDATE pending_operations
         SET status = 'pending', next_retry_at = ?1
         WHERE id = ?2 AND status = 'in_progress'",
        params![retry_at, operation_id],
    )?;
    if changed != 1 {
        return Err(SyncError::InvalidOperation);
    }
    transaction.commit()?;
    Ok(retry_at)
}

pub fn ready_pending_flag_operations(
    connection: &Connection,
    now_milliseconds: i64,
    limit: usize,
) -> Result<Vec<PendingFlagOperation>, SyncError> {
    if now_milliseconds < 0 || !(1..=500).contains(&limit) {
        return Err(SyncError::InvalidOperation);
    }
    let mut statement = connection.prepare(
        "SELECT id, account_id, target_folder_id, target_uidvalidity, target_uid,
                kind, CAST(desired_state AS INTEGER), base_modseq, attempts
         FROM pending_operations
         WHERE status = 'pending'
           AND (next_retry_at IS NULL OR next_retry_at <= ?1)
         ORDER BY account_id, next_retry_at IS NOT NULL, next_retry_at, id
         LIMIT ?2",
    )?;
    let rows = statement.query_map(
        params![now_milliseconds, i64::try_from(limit).unwrap_or(i64::MAX)],
        |row| {
            let kind: String = row.get(5)?;
            Ok(PendingFlagOperation {
                id: row.get(0)?,
                account_id: row.get(1)?,
                uidvalidity: u32::try_from(row.get::<_, i64>(3)?).map_err(|_| {
                    rusqlite::Error::InvalidColumnType(
                        3,
                        "target_uidvalidity".to_owned(),
                        rusqlite::types::Type::Integer,
                    )
                })?,
                uid: u32::try_from(row.get::<_, i64>(4)?).map_err(|_| {
                    rusqlite::Error::InvalidColumnType(
                        4,
                        "target_uid".to_owned(),
                        rusqlite::types::Type::Integer,
                    )
                })?,
                kind: if kind == "set_seen" {
                    FlagKind::Seen
                } else if kind == "set_flagged" {
                    FlagKind::Flagged
                } else {
                    return Err(rusqlite::Error::InvalidQuery);
                },
                desired_state: row.get::<_, i64>(6)? == 1,
                base_modseq: row.get(7)?,
                attempts: row.get(8)?,
            })
        },
    )?;
    let mut operations = Vec::new();
    for operation in rows {
        operations.push(operation?);
    }
    Ok(operations)
}

pub fn mark_pending_flag_operation_unknown(
    connection: &mut Connection,
    operation_id: &str,
) -> Result<bool, SyncError> {
    if !valid_uuid(operation_id) {
        return Err(SyncError::InvalidOperation);
    }
    let transaction = connection.transaction()?;
    let changed = transaction.execute(
        "UPDATE pending_operations
         SET status = 'blocked_unknown', next_retry_at = NULL
         WHERE id = ?1 AND status = 'in_progress'",
        [operation_id],
    )?;
    transaction.commit()?;
    Ok(changed == 1)
}

fn valid_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && [8, 13, 18, 23]
            .into_iter()
            .all(|index| bytes[index] == b'-')
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| [8, 13, 18, 23].contains(&index) || byte.is_ascii_hexdigit())
}

pub fn apply_batch(
    connection: &mut Connection,
    context: &BatchContext<'_>,
    batch: &[SyncedMessage<'_>],
) -> Result<BatchOutcome, SyncError> {
    let BatchContext {
        account_id,
        folder_id,
        expected_epoch,
        uidvalidity,
        uidnext,
        committed_uid: checkpoint_uid,
        scan_state,
    } = context;
    if batch.len() > 1_000 {
        return Err(SyncError::InvalidOperation);
    }
    for message in batch {
        validate_synced_message(message)?;
    }
    if !(1..=4_294_967_296).contains(uidnext)
        || u64::from(*checkpoint_uid) >= *uidnext
        || batch.iter().any(|message| message.uid > *checkpoint_uid)
    {
        return Err(SyncError::InvalidCheckpoint);
    }
    let transaction = connection.transaction()?;
    let folder: Option<(Option<i64>, i64)> = transaction
        .query_row(
            "SELECT uidvalidity, sync_epoch FROM folders WHERE id = ?1 AND account_id = ?2",
            params![folder_id, account_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let (stored_validity, mut epoch) = folder.ok_or(SyncError::UnknownFolder)?;
    if epoch != *expected_epoch {
        return Err(SyncError::StaleEpoch);
    }
    let reset = stored_validity.is_some_and(|value| value != i64::from(*uidvalidity));
    if reset {
        // Old UIDs must never be applied to the new mailbox generation.
        transaction.execute(
            "UPDATE pending_operations
             SET status = 'blocked_uidvalidity', next_retry_at = NULL
             WHERE account_id = ?1 AND target_folder_id = ?2
               AND target_uidvalidity != ?3
               AND status IN ('pending', 'in_progress')",
            params![account_id, folder_id, uidvalidity],
        )?;
        transaction.execute(
            "DELETE FROM messages WHERE folder_id = ?1 AND account_id = ?2",
            params![folder_id, account_id],
        )?;
        epoch += 1;
    }
    let previous_checkpoint: Option<(i64, i64, i64)> = transaction
        .query_row(
            "SELECT epoch, uidvalidity, committed_uid FROM sync_checkpoints
             WHERE folder_id = ?1 AND account_id = ?2",
            params![folder_id, account_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    if let Some((checkpoint_epoch, checkpoint_validity, previous_uid)) = previous_checkpoint
        && !reset
        && checkpoint_epoch == epoch
        && checkpoint_validity == i64::from(*uidvalidity)
        && i64::from(*checkpoint_uid) < previous_uid
    {
        return Err(SyncError::InvalidCheckpoint);
    }
    transaction.execute(
        "UPDATE folders SET uidvalidity = ?1, uidnext = ?2, sync_epoch = ?3
         WHERE id = ?4 AND account_id = ?5",
        params![
            uidvalidity,
            i64::try_from(*uidnext).map_err(|_| SyncError::InvalidCheckpoint)?,
            epoch,
            folder_id,
            account_id
        ],
    )?;
    for message in batch {
        transaction.execute(
            "INSERT INTO messages
             (account_id, folder_id, uidvalidity, uid, internal_date, flags, modseq, envelope)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT (account_id, folder_id, uidvalidity, uid) DO UPDATE SET
                 internal_date = excluded.internal_date, flags = excluded.flags,
                 modseq = excluded.modseq, envelope = excluded.envelope",
            params![
                account_id,
                folder_id,
                uidvalidity,
                message.uid,
                message.internal_date,
                message.flags,
                message
                    .modseq
                    .map(i64::try_from)
                    .transpose()
                    .map_err(|_| SyncError::InvalidCheckpoint)?,
                message.envelope
            ],
        )?;
        if let Some(server_modseq) = message.modseq {
            transaction.execute(
                "UPDATE pending_operations
                 SET status = 'blocked_conflict', next_retry_at = NULL
                 WHERE account_id = ?1 AND target_folder_id = ?2
                   AND target_uidvalidity = ?3 AND target_uid = ?4
                   AND base_modseq IS NOT NULL
                   AND base_modseq != ?5
                   AND status IN ('pending', 'in_progress')",
                params![
                    account_id,
                    folder_id,
                    uidvalidity,
                    message.uid,
                    i64::try_from(server_modseq).map_err(|_| SyncError::InvalidCheckpoint)?
                ],
            )?;
        }
        let id: i64 = transaction.query_row(
            "SELECT id FROM messages
             WHERE account_id = ?1 AND folder_id = ?2 AND uidvalidity = ?3 AND uid = ?4",
            params![account_id, folder_id, uidvalidity, message.uid],
            |row| row.get(0),
        )?;
        // Re-synced metadata must not erase a body that was already indexed.
        let indexed: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM message_search_documents WHERE id = ?1 AND account_id = ?2)",
            params![id, account_id],
            |row| row.get(0),
        )?;
        if !indexed {
            search::write_message_document(
                &transaction,
                account_id,
                id,
                message.subject,
                message.sender,
                "",
                false,
            )?;
        } else if !search::update_message_metadata(
            &transaction,
            account_id,
            id,
            message.subject,
            message.sender,
        )? {
            return Err(SyncError::Sqlite(rusqlite::Error::QueryReturnedNoRows));
        }
    }
    transaction.execute(
        "INSERT INTO sync_checkpoints
         (folder_id, account_id, epoch, uidvalidity, committed_uid, scan_state)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT (folder_id) DO UPDATE SET
             account_id = excluded.account_id, epoch = excluded.epoch,
             uidvalidity = excluded.uidvalidity, committed_uid = excluded.committed_uid,
             scan_state = excluded.scan_state",
        params![
            folder_id,
            account_id,
            epoch,
            uidvalidity,
            checkpoint_uid,
            scan_state.as_str()
        ],
    )?;
    transaction.commit()?;
    Ok(BatchOutcome {
        epoch,
        reset,
        stored: batch.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{db, search_api};

    const ACCOUNT: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";

    fn store() -> Connection {
        let connection = Connection::open_in_memory().expect("open");
        db::configure_connection(&connection).expect("configure");
        db::migrate(&connection, db::MIGRATIONS, None).expect("migrate");
        connection
            .execute_batch(&format!(
                "INSERT INTO accounts (id, display_name, endpoints, username, auth_kind, secret_ref, state)
                 VALUES ('{ACCOUNT}', 'n', '{{}}', 'u', 'password', 'r', 'active');
                 INSERT INTO folders (id, account_id, server_name_raw, display_name)
                 VALUES ('inbox', '{ACCOUNT}', 'INBOX', 'INBOX');"
            ))
            .expect("seed");
        connection
    }

    fn message<'a>(uid: u32, subject: &'a str, flags: &'a str) -> SyncedMessage<'a> {
        SyncedMessage {
            uid,
            internal_date: Some(1_000 + i64::from(uid)),
            flags,
            modseq: Some(7),
            envelope: "{}",
            subject,
            sender: "Sender@Example.test",
        }
    }

    fn search(connection: &mut Connection, query: &str) -> Vec<String> {
        let request = search_api::SearchRequest {
            account_id: ACCOUNT.to_owned(),
            query: query.to_owned(),
            folder_id: None,
            sender: None,
            received_from: None,
            received_before: None,
            cursor: None,
            limit: None,
        };
        search_api::search_messages(connection, &request)
            .expect("search")
            .ids
    }

    fn run(
        connection: &mut Connection,
        expected_epoch: i64,
        uidvalidity: u32,
        uidnext: u64,
        committed_uid: u32,
        scan_state: ScanState,
        batch: &[SyncedMessage<'_>],
    ) -> Result<BatchOutcome, SyncError> {
        apply_batch(
            connection,
            &BatchContext {
                account_id: ACCOUNT,
                folder_id: "inbox",
                expected_epoch,
                uidvalidity,
                uidnext,
                committed_uid,
                scan_state,
            },
            batch,
        )
    }

    fn flag_operation<'a>(
        id: &'a str,
        account_id: &'a str,
        folder_id: &'a str,
        uidvalidity: u32,
        uid: u32,
    ) -> FlagOperation<'a> {
        FlagOperation {
            id,
            account_id,
            folder_id,
            uidvalidity,
            uid,
            kind: FlagKind::Seen,
            desired_state: true,
            base_modseq: Some(7),
        }
    }

    #[test]
    fn synced_messages_become_searchable_and_resync_is_idempotent() {
        let mut db = store();
        let batch = [message(1, "東京会議", "[]"), message(2, "大阪出張", "[]")];
        let outcome = run(&mut db, 0, 5, 3, 2, ScanState::Complete, &batch).expect("batch");
        assert!(matches!(
            run(&mut db, 0, 5, 3, 1, ScanState::InProgress, &[]),
            Err(SyncError::InvalidCheckpoint)
        ));
        assert_eq!(
            outcome,
            BatchOutcome {
                epoch: 0,
                reset: false,
                stored: 2
            }
        );
        assert_eq!(search(&mut db, "東京会議").len(), 1);
        let again = [message(1, "東京会議・更新", "[\"\\\\Seen\"]")];
        run(&mut db, 0, 5, 3, 2, ScanState::Complete, &again).expect("resync");
        let (count, flags): (i64, String) = db
            .query_row(
                "SELECT count(*), max(flags) FROM messages WHERE uid = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("row");
        assert_eq!((count, flags.as_str()), (1, "[\"\\\\Seen\"]"));
        assert_eq!(search(&mut db, "東京会議・更新").len(), 1);
        search::check_search_index_integrity(&db).expect("integrity");
    }

    #[test]
    fn resync_keeps_an_already_indexed_body() {
        let mut db = store();
        run(
            &mut db,
            0,
            5,
            2,
            1,
            ScanState::Complete,
            &[message(1, "旧題テスト・件名", "[]")],
        )
        .expect("a");
        let id: i64 = db
            .query_row("SELECT id FROM messages", [], |row| row.get(0))
            .expect("id");
        search::update_message_text(&mut db, ACCOUNT, id, "旧題テスト・件名", "本文の検索語")
            .expect("body");
        run(
            &mut db,
            0,
            5,
            2,
            1,
            ScanState::Complete,
            &[message(1, "更新題テスト・件名", "[]")],
        )
        .expect("b");
        assert!(search(&mut db, "旧題テスト").is_empty());
        assert_eq!(search(&mut db, "更新題テスト").len(), 1);
        assert_eq!(search(&mut db, "検索語").len(), 1);
    }

    #[test]
    fn checkpoints_are_monotonic_and_support_the_maximum_uidnext() {
        let mut db = store();
        run(
            &mut db,
            0,
            5,
            4_294_967_296,
            u32::MAX,
            ScanState::Complete,
            &[message(u32::MAX, "最大UID", "[]")],
        )
        .expect("maximum UID");
        let checkpoint: (i64, i64, i64, String) = db
            .query_row(
                "SELECT epoch, uidvalidity, committed_uid, scan_state FROM sync_checkpoints",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .expect("checkpoint");
        assert_eq!(
            checkpoint,
            (0, 5, i64::from(u32::MAX), "complete".to_owned())
        );
        assert!(matches!(
            run(&mut db, 0, 5, 10, 2, ScanState::InProgress, &[]),
            Err(SyncError::InvalidCheckpoint)
        ));
        let stored_uid: i64 = db
            .query_row("SELECT committed_uid FROM sync_checkpoints", [], |row| {
                row.get(0)
            })
            .expect("checkpoint unchanged");
        assert_eq!(stored_uid, i64::from(u32::MAX));
    }

    #[test]
    fn pending_flag_operation_replays_once_then_resolves_override() {
        let mut db = store();
        run(
            &mut db,
            0,
            5,
            2,
            1,
            ScanState::Complete,
            &[message(1, "対象メール", "[]")],
        )
        .expect("message");
        let operation = flag_operation(
            "99999999-9999-4999-8999-999999999999",
            ACCOUNT,
            "inbox",
            5,
            1,
        );
        let id = queue_flag_operation(&mut db, &operation).expect("queue");
        let replay = begin_pending_flag_operation(&mut db, &id).expect("begin");
        assert_eq!(replay.uid, 1);
        assert!(replay.desired_state);
        assert_eq!(replay.base_modseq, Some(7));
        assert!(complete_pending_flag_operation(&mut db, &id).expect("complete"));
        let status: String = db
            .query_row(
                "SELECT status FROM pending_operations WHERE id = ?1",
                [&id],
                |row| row.get(0),
            )
            .expect("status");
        assert_eq!(status, "completed");
        assert_eq!(
            flag_override(&db, ACCOUNT, "inbox", 5, 1, FlagKind::Seen).expect("override"),
            None
        );
    }

    #[test]
    fn process_restart_requeues_in_progress_flags_without_autocompleting_them() {
        let mut db = store();
        run(
            &mut db,
            0,
            5,
            2,
            1,
            ScanState::Complete,
            &[message(1, "対象メール", "[]")],
        )
        .expect("message");
        let operation = flag_operation(
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            ACCOUNT,
            "inbox",
            5,
            1,
        );
        let id = queue_flag_operation(&mut db, &operation).expect("queue");
        begin_pending_flag_operation(&mut db, &id).expect("mark in progress");
        assert_eq!(
            recover_in_progress_flag_operations(&mut db).expect("recovery"),
            1
        );
        let status: String = db
            .query_row(
                "SELECT status FROM pending_operations WHERE id = ?1",
                [&id],
                |row| row.get(0),
            )
            .expect("status");
        assert_eq!(status, "pending");
        assert_eq!(
            flag_override(&db, ACCOUNT, "inbox", 5, 1, FlagKind::Seen).expect("override"),
            Some(true)
        );
        let replay = begin_pending_flag_operation(&mut db, &id).expect("retry after recovery");
        assert_eq!(replay.attempts, 2);
        assert!(replay.desired_state);
    }

    #[test]
    fn batch_adapter_rejects_invalid_uid_negative_date_modseq_and_oversize_batch() {
        let mut db = store();
        let invalid = [
            SyncedMessage {
                uid: 0,
                internal_date: Some(1),
                flags: "[]",
                modseq: None,
                envelope: "{}",
                subject: "件名",
                sender: "sender@example.test",
            },
            SyncedMessage {
                uid: 1,
                internal_date: Some(-1),
                flags: "[]",
                modseq: None,
                envelope: "{}",
                subject: "件名",
                sender: "sender@example.test",
            },
        ];
        assert!(matches!(
            apply_batch(
                &mut db,
                &BatchContext {
                    account_id: ACCOUNT,
                    folder_id: "inbox",
                    expected_epoch: 0,
                    uidvalidity: 5,
                    uidnext: 2,
                    committed_uid: 1,
                    scan_state: ScanState::Complete,
                },
                &invalid[..1],
            ),
            Err(SyncError::InvalidOperation)
        ));
        assert!(matches!(
            apply_batch(
                &mut db,
                &BatchContext {
                    account_id: ACCOUNT,
                    folder_id: "inbox",
                    expected_epoch: 0,
                    uidvalidity: 5,
                    uidnext: 2,
                    committed_uid: 1,
                    scan_state: ScanState::Complete,
                },
                &invalid[1..],
            ),
            Err(SyncError::InvalidOperation)
        ));
        let oversized: Vec<SyncedMessage<'_>> = (0..1001)
            .map(|index| SyncedMessage {
                uid: u32::try_from(index + 1).unwrap(),
                internal_date: None,
                flags: "[]",
                modseq: None,
                envelope: "{}",
                subject: "件名",
                sender: "sender@example.test",
            })
            .collect();
        assert!(matches!(
            apply_batch(
                &mut db,
                &BatchContext {
                    account_id: ACCOUNT,
                    folder_id: "inbox",
                    expected_epoch: 0,
                    uidvalidity: 5,
                    uidnext: 2_000,
                    committed_uid: 1_000,
                    scan_state: ScanState::Complete,
                },
                &oversized,
            ),
            Err(SyncError::InvalidOperation)
        ));
    }

    #[test]
    fn failed_in_progress_operation_waits_for_bounded_exponential_retry() {
        let mut db = store();
        run(
            &mut db,
            0,
            5,
            2,
            1,
            ScanState::Complete,
            &[message(1, "対象メール", "[]")],
        )
        .expect("message");
        let operation = flag_operation(
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            ACCOUNT,
            "inbox",
            5,
            1,
        );
        let id = queue_flag_operation(&mut db, &operation).expect("queue");
        begin_pending_flag_operation(&mut db, &id).expect("begin");
        let first_retry = fail_pending_flag_operation(&mut db, &id, 10_000).expect("first failure");
        assert_eq!(first_retry, 11_000);
        let status: (String, i64) = db
            .query_row(
                "SELECT status, next_retry_at FROM pending_operations WHERE id = ?1",
                [&id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("retry state");
        assert_eq!(status, ("pending".to_owned(), 11_000));
        begin_pending_flag_operation(&mut db, &id).expect("second attempt");
        let second_retry =
            fail_pending_flag_operation(&mut db, &id, 20_000).expect("second failure");
        assert_eq!(second_retry, 22_000);
        assert_eq!(retry_delay_milliseconds(1), 1_000);
        assert_eq!(retry_delay_milliseconds(100), 300_000);
    }

    #[test]
    fn ready_retry_worker_returns_due_operations_only_and_caps_results() {
        let mut db = store();
        run(
            &mut db,
            0,
            5,
            2,
            1,
            ScanState::Complete,
            &[message(1, "対象メール", "[]")],
        )
        .expect("message");
        let operation = flag_operation(
            "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
            ACCOUNT,
            "inbox",
            5,
            1,
        );
        let id = queue_flag_operation(&mut db, &operation).expect("queue");
        let ready = ready_pending_flag_operations(&db, 10_000, 100).expect("ready");
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].id, id);

        begin_pending_flag_operation(&mut db, &id).expect("begin");
        fail_pending_flag_operation(&mut db, &id, 10_000).expect("schedule");
        assert!(
            ready_pending_flag_operations(&db, 10_999, 100)
                .expect("before retry")
                .is_empty()
        );
        assert_eq!(
            ready_pending_flag_operations(&db, 11_000, 100)
                .expect("at retry")
                .len(),
            1
        );
        assert!(matches!(
            ready_pending_flag_operations(&db, 10_000, 0),
            Err(SyncError::InvalidOperation)
        ));
        assert!(matches!(
            ready_pending_flag_operations(&db, -1, 100),
            Err(SyncError::InvalidOperation)
        ));
    }

    #[test]
    fn unknown_result_is_blocked_and_never_requeued() {
        let mut db = store();
        run(
            &mut db,
            0,
            5,
            2,
            1,
            ScanState::Complete,
            &[message(1, "対象メール", "[]")],
        )
        .expect("message");
        let operation = flag_operation(
            "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
            ACCOUNT,
            "inbox",
            5,
            1,
        );
        let id = queue_flag_operation(&mut db, &operation).expect("queue");
        begin_pending_flag_operation(&mut db, &id).expect("begin");
        assert!(mark_pending_flag_operation_unknown(&mut db, &id).expect("unknown"));
        let status: (String, Option<i64>) = db
            .query_row(
                "SELECT status, next_retry_at FROM pending_operations WHERE id = ?1",
                [&id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("unknown state");
        assert_eq!(status, ("blocked_unknown".to_owned(), None));
        assert_eq!(
            recover_in_progress_flag_operations(&mut db).expect("recovery"),
            0
        );
        assert_eq!(
            flag_override(&db, ACCOUNT, "inbox", 5, 1, FlagKind::Seen).expect("override"),
            Some(true)
        );
    }

    #[test]
    fn sync_modseq_change_blocks_pending_flag_as_a_conflict() {
        let mut db = store();
        run(
            &mut db,
            0,
            5,
            2,
            1,
            ScanState::Complete,
            &[message(1, "対象メール", "[]")],
        )
        .expect("message");
        let operation = flag_operation(
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            ACCOUNT,
            "inbox",
            5,
            1,
        );
        let id = queue_flag_operation(&mut db, &operation).expect("queue");
        let mut changed = message(1, "対象メール", "[]");
        changed.modseq = Some(8);
        run(&mut db, 0, 5, 2, 1, ScanState::Complete, &[changed]).expect("resync");
        let status: String = db
            .query_row(
                "SELECT status FROM pending_operations WHERE id = ?1",
                [&id],
                |row| row.get(0),
            )
            .expect("status");
        assert_eq!(status, "blocked_conflict");
        assert_eq!(
            flag_override(&db, ACCOUNT, "inbox", 5, 1, FlagKind::Seen).expect("override"),
            Some(true)
        );
    }

    #[test]
    fn uidvalidity_change_discards_old_uids_and_bumps_the_epoch() {
        let mut db = store();
        run(
            &mut db,
            0,
            5,
            2,
            1,
            ScanState::Complete,
            &[message(1, "旧メール", "[]")],
        )
        .expect("old");
        queue_flag_operation(
            &mut db,
            &flag_operation(
                "11111111-1111-4111-8111-111111111111",
                ACCOUNT,
                "inbox",
                5,
                1,
            ),
        )
        .expect("queue before UIDVALIDITY change");
        let outcome = run(
            &mut db,
            0,
            6,
            2,
            1,
            ScanState::Complete,
            &[message(1, "新メール", "[]")],
        )
        .expect("new generation");
        assert_eq!((outcome.epoch, outcome.reset), (1, true));
        assert!(search(&mut db, "旧メール").is_empty());
        assert_eq!(search(&mut db, "新メール").len(), 1);
        let operation: (String, String, i64, i64) = db
            .query_row(
                "SELECT status, desired_state, target_uidvalidity, target_uid
                 FROM pending_operations WHERE id = ?1",
                ["11111111-1111-4111-8111-111111111111"],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .expect("stale operation retained");
        assert_eq!(
            operation,
            ("blocked_uidvalidity".to_owned(), "1".to_owned(), 5, 1)
        );
        search::check_search_index_integrity(&db).expect("integrity");
        assert!(matches!(
            run(
                &mut db,
                0,
                6,
                3,
                2,
                ScanState::Complete,
                &[message(2, "遅延", "[]")]
            ),
            Err(SyncError::StaleEpoch)
        ));
    }

    #[test]
    fn a_failing_batch_rolls_back_everything_including_the_checkpoint() {
        let mut db = store();
        run(
            &mut db,
            0,
            5,
            3,
            1,
            ScanState::Complete,
            &[message(1, "旧メール", "[]")],
        )
        .expect("initial state");
        queue_flag_operation(
            &mut db,
            &flag_operation(
                "22222222-2222-4222-8222-222222222222",
                ACCOUNT,
                "inbox",
                5,
                1,
            ),
        )
        .expect("queue");
        let bad = [message(1, "成功前", "[]"), message(0, "不正UID", "[]")];
        assert!(run(&mut db, 0, 6, 9, 1, ScanState::Complete, &bad).is_err());
        let (messages, validity): (i64, Option<i64>) = db
            .query_row(
                "SELECT (SELECT count(*) FROM messages), uidvalidity FROM folders",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("state");
        assert_eq!((messages, validity), (1, Some(5)));
        let status: String = db
            .query_row(
                "SELECT status FROM pending_operations WHERE id = ?1",
                ["22222222-2222-4222-8222-222222222222"],
                |row| row.get(0),
            )
            .expect("operation rollback");
        assert_eq!(status, "pending");
    }

    #[test]
    fn queued_flag_operations_are_scoped_and_account_deletion_cannot_drop_them() {
        let mut db = store();
        run(
            &mut db,
            0,
            5,
            2,
            1,
            ScanState::Complete,
            &[message(1, "対象メール", "[]")],
        )
        .expect("message");
        queue_flag_operation(
            &mut db,
            &flag_operation(
                "33333333-3333-4333-8333-333333333333",
                ACCOUNT,
                "inbox",
                5,
                1,
            ),
        )
        .expect("queue desired state");
        let other = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        assert!(matches!(
            queue_flag_operation(
                &mut db,
                &flag_operation("44444444-4444-4444-8444-444444444444", other, "inbox", 5, 1)
            ),
            Err(SyncError::StaleMessage)
        ));
        assert!(
            db.execute("DELETE FROM accounts WHERE id = ?1", [ACCOUNT])
                .is_err(),
            "pending operations must not be silently deleted with their account"
        );
        let count: i64 = db
            .query_row("SELECT count(*) FROM pending_operations", [], |row| {
                row.get(0)
            })
            .expect("retained operation");
        assert_eq!(count, 1);
    }

    #[test]
    fn pending_desired_flags_coalesce_per_account_message_and_flag() {
        let mut db = store();
        run(
            &mut db,
            0,
            5,
            2,
            1,
            ScanState::Complete,
            &[message(1, "対象メール", "[]")],
        )
        .expect("message");
        let first = flag_operation(
            "55555555-5555-4555-8555-555555555555",
            ACCOUNT,
            "inbox",
            5,
            1,
        );
        let first_id = queue_flag_operation(&mut db, &first).expect("first desired state");
        let mut replacement = flag_operation(
            "66666666-6666-4666-8666-666666666666",
            ACCOUNT,
            "inbox",
            5,
            1,
        );
        replacement.desired_state = false;
        replacement.base_modseq = Some(8);
        assert_eq!(
            queue_flag_operation(&mut db, &replacement).expect("coalesced state"),
            first_id
        );
        let (count, desired, base_modseq): (i64, String, i64) = db
            .query_row(
                "SELECT count(*), max(desired_state), max(base_modseq)
                 FROM pending_operations WHERE kind = 'set_seen'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .expect("coalesced operation");
        assert_eq!((count, desired.as_str(), base_modseq), (1, "0", 8));
        assert_eq!(
            flag_override(&db, ACCOUNT, "inbox", 5, 1, FlagKind::Seen).expect("override"),
            Some(false)
        );

        let mut other_kind = flag_operation(
            "77777777-7777-4777-8777-777777777777",
            ACCOUNT,
            "inbox",
            5,
            1,
        );
        other_kind.kind = FlagKind::Flagged;
        assert_eq!(
            queue_flag_operation(&mut db, &other_kind).expect("different flag"),
            other_kind.id
        );
        assert_eq!(
            flag_override(&db, ACCOUNT, "inbox", 5, 1, FlagKind::Flagged)
                .expect("flagged override"),
            Some(true)
        );
        run(
            &mut db,
            0,
            5,
            2,
            1,
            ScanState::Complete,
            &[message(1, "対象メール更新", "[\"\\\\Seen\"]")],
        )
        .expect("metadata resync");
        assert_eq!(
            flag_override(&db, ACCOUNT, "inbox", 5, 1, FlagKind::Seen)
                .expect("seen override survives sync"),
            Some(false)
        );
        assert_eq!(
            flag_override(&db, ACCOUNT, "inbox", 5, 1, FlagKind::Flagged)
                .expect("flagged override survives sync"),
            Some(true)
        );
        let count: i64 = db
            .query_row("SELECT count(*) FROM pending_operations", [], |row| {
                row.get(0)
            })
            .expect("operations");
        assert_eq!(count, 2);
    }

    #[test]
    fn flag_override_and_pending_operation_roll_back_together() {
        let mut db = store();
        run(
            &mut db,
            0,
            5,
            2,
            1,
            ScanState::Complete,
            &[message(1, "対象メール", "[]")],
        )
        .expect("message");
        db.execute_batch(
            "CREATE TRIGGER reject_seen_override
             BEFORE UPDATE OF seen_override ON messages
             WHEN new.seen_override = 1
             BEGIN
                 SELECT RAISE(ABORT, 'synthetic local override failure');
             END;",
        )
        .expect("trigger");
        assert!(
            queue_flag_operation(
                &mut db,
                &flag_operation(
                    "88888888-8888-4888-8888-888888888888",
                    ACCOUNT,
                    "inbox",
                    5,
                    1
                )
            )
            .is_err()
        );
        let count: i64 = db
            .query_row("SELECT count(*) FROM pending_operations", [], |row| {
                row.get(0)
            })
            .expect("no partial operation");
        assert_eq!(count, 0);
        assert_eq!(
            flag_override(&db, ACCOUNT, "inbox", 5, 1, FlagKind::Seen).expect("unchanged"),
            None
        );
    }

    #[test]
    fn folders_of_other_accounts_are_unknown() {
        let mut db = store();
        let other = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        assert!(matches!(
            apply_batch(
                &mut db,
                &BatchContext {
                    account_id: other,
                    folder_id: "inbox",
                    expected_epoch: 0,
                    uidvalidity: 5,
                    uidnext: 2,
                    committed_uid: 0,
                    scan_state: ScanState::Initial,
                },
                &[]
            ),
            Err(SyncError::UnknownFolder)
        ));
    }
}
