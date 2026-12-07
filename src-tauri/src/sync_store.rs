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
    InvalidCheckpoint,
    Sqlite(rusqlite::Error),
}

impl From<rusqlite::Error> for SyncError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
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
        let bad = [message(1, "成功前", "[]"), message(0, "不正UID", "[]")];
        assert!(run(&mut db, 0, 5, 9, 2, ScanState::Complete, &bad).is_err());
        let (messages, validity): (i64, Option<i64>) = db
            .query_row(
                "SELECT (SELECT count(*) FROM messages), uidvalidity FROM folders",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("state");
        assert_eq!((messages, validity), (0, None));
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
