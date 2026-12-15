//! Account/folder/UIDVALIDITY attachment for IMAP metadata batches.
//! This module deliberately contains no network code or credential handling.

use crate::sync_store::{
    BatchContext, BatchOutcome, ImapMailboxIdentity, ScanState, SyncError, SyncedMessage,
    apply_batch,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImapFetchedUid {
    pub uid: u32,
    pub internal_date: Option<i64>,
    pub flags: String,
    pub modseq: Option<u64>,
    pub envelope: String,
    pub subject: String,
    pub sender: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UidSearchCompletion {
    Complete,
    MissingCompletion,
    WrongTag,
    Rejected,
    MissingSearchData,
    DuplicateUids,
    InvalidUids,
    ReadError,
    UnexpectedResponse,
}

pub fn normalize_uid_search_completion(
    completion: UidSearchCompletion,
    uids: &[u32],
    limit: usize,
) -> Result<Vec<u32>, SyncError> {
    if completion != UidSearchCompletion::Complete {
        return Err(SyncError::InvalidOperation);
    }
    if !(1..=1_000).contains(&limit) || uids.len() > limit {
        return Err(SyncError::InvalidOperation);
    }
    let mut seen = std::collections::HashSet::with_capacity(uids.len());
    let mut normalized = Vec::with_capacity(uids.len());
    for uid in uids {
        if *uid == 0 || !seen.insert(*uid) {
            return Err(SyncError::InvalidOperation);
        }
        normalized.push(*uid);
    }
    Ok(normalized)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UidFetchBatch {
    pub uids: Vec<u32>,
}

pub fn build_uid_fetch_batches(
    identity: &ImapMailboxIdentity,
    expected_epoch: i64,
    uids: &[u32],
    batch_size: usize,
) -> Result<Vec<UidFetchBatch>, SyncError> {
    if identity.account_id.is_empty()
        || identity.folder_id.is_empty()
        || identity.uidvalidity == 0
        || identity.uidnext == 0
        || expected_epoch < 0
        || !(1..=1_000).contains(&batch_size)
        || uids.len() > 1_000
    {
        return Err(SyncError::InvalidOperation);
    }

    let mut normalized = uids.to_vec();
    let mut seen = std::collections::HashSet::with_capacity(normalized.len());
    for uid in &normalized {
        if *uid == 0 || *uid >= identity.uidnext || !seen.insert(*uid) {
            return Err(SyncError::InvalidOperation);
        }
    }
    normalized.sort_unstable();

    Ok(normalized
        .chunks(batch_size)
        .map(|uids| UidFetchBatch {
            uids: uids.to_vec(),
        })
        .collect())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UidFetchRequest {
    pub account_id: String,
    pub server_name_raw: String,
    pub uidvalidity: u32,
    pub uidnext: u32,
    pub completion: UidSearchCompletion,
    pub uids: Vec<u32>,
    pub batch_size: usize,
}

pub fn prepare_uid_fetch_batches(
    connection: &Connection,
    request: &UidFetchRequest,
) -> Result<Vec<UidFetchBatch>, SyncError> {
    let normalized = normalize_uid_search_completion(request.completion, &request.uids, 1_000)?;
    let prepared = prepare_mailbox_sync_identity(
        connection,
        &request.account_id,
        &request.server_name_raw,
        request.uidvalidity,
        request.uidnext,
    )?;
    if prepared.uidvalidity_changed {
        return Err(SyncError::InvalidCheckpoint);
    }
    build_uid_fetch_batches(
        &prepared.identity,
        prepared.next_epoch,
        &normalized,
        request.batch_size,
    )
}

pub fn validate_fetched_uid_set(
    uids: &[ImapFetchedUid],
    limit: usize,
) -> Result<Vec<ImapFetchedUid>, SyncError> {
    if !(1..=1_000).contains(&limit) {
        return Err(SyncError::InvalidOperation);
    }
    if uids.len() > limit {
        return Err(SyncError::InvalidOperation);
    }
    let mut seen = std::collections::HashSet::with_capacity(uids.len());
    let mut validated = Vec::with_capacity(uids.len());
    for message in uids {
        if message.uid == 0
            || !seen.insert(message.uid)
            || message.internal_date.is_some_and(|value| value < 0)
        {
            return Err(SyncError::InvalidOperation);
        }
        if let Some(modseq) = message.modseq
            && i64::try_from(modseq).is_err()
        {
            return Err(SyncError::InvalidCheckpoint);
        }
        validated.push(message.clone());
    }
    Ok(validated)
}

pub fn build_metadata_batch<'a>(
    identity: &'a ImapMailboxIdentity,
    expected_epoch: i64,
    committed_uid: u32,
    scan_state: ScanState,
    fetched: &'a [ImapFetchedUid],
) -> Result<(BatchContext<'a>, Vec<SyncedMessage<'a>>), SyncError> {
    if identity.account_id.is_empty()
        || identity.folder_id.is_empty()
        || identity.uidvalidity == 0
        || committed_uid >= identity.uidnext
        || fetched.len() > 1_000
        || expected_epoch < 0
    {
        return Err(SyncError::InvalidOperation);
    }
    let mut batch = Vec::with_capacity(fetched.len());
    for message in fetched {
        if message.uid == 0
            || message.uid > committed_uid
            || message.internal_date.is_some_and(|value| value < 0)
            || message.flags.len() > 65_536
            || message.envelope.len() > 1_048_576
            || message.subject.len() > 65_536
            || message.sender.len() > 16_384
        {
            return Err(SyncError::InvalidOperation);
        }
        let flags: Value =
            serde_json::from_str(&message.flags).map_err(|_| SyncError::InvalidOperation)?;
        if !flags.is_array()
            || flags.as_array().is_some_and(|values| {
                values.len() > 256 || values.iter().any(|value| !value.is_string())
            })
        {
            return Err(SyncError::InvalidOperation);
        }
        let envelope: Value =
            serde_json::from_str(&message.envelope).map_err(|_| SyncError::InvalidOperation)?;
        if !envelope.is_object() {
            return Err(SyncError::InvalidOperation);
        }
        if let Some(modseq) = message.modseq
            && i64::try_from(modseq).is_err()
        {
            return Err(SyncError::InvalidCheckpoint);
        }
        batch.push(SyncedMessage {
            uid: message.uid,
            internal_date: message.internal_date,
            flags: &message.flags,
            modseq: message.modseq,
            envelope: &message.envelope,
            subject: &message.subject,
            sender: &message.sender,
        });
    }
    Ok((
        BatchContext {
            account_id: &identity.account_id,
            folder_id: &identity.folder_id,
            expected_epoch,
            uidvalidity: identity.uidvalidity,
            uidnext: u64::from(identity.uidnext),
            committed_uid,
            scan_state,
        },
        batch,
    ))
}

pub fn apply_metadata_batch(
    connection: &mut Connection,
    identity: &ImapMailboxIdentity,
    expected_epoch: i64,
    committed_uid: u32,
    scan_state: ScanState,
    fetched: &[ImapFetchedUid],
) -> Result<BatchOutcome, SyncError> {
    let (context, batch) =
        build_metadata_batch(identity, expected_epoch, committed_uid, scan_state, fetched)?;
    apply_batch(connection, &context, &batch)
}

pub fn resolve_mailbox_identity(
    connection: &Connection,
    account_id: &str,
    server_name_raw: &str,
    uidvalidity: u32,
    uidnext: u32,
) -> Result<ImapMailboxIdentity, SyncError> {
    if account_id.is_empty() || server_name_raw.is_empty() || uidvalidity == 0 || uidnext == 0 {
        return Err(SyncError::InvalidOperation);
    }
    let row: Option<(String, Option<i64>, Option<i64>)> = connection
        .query_row(
            "SELECT id, uidvalidity, uidnext
             FROM folders
             WHERE account_id = ?1 AND server_name_raw = ?2",
            params![account_id, server_name_raw],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(SyncError::Sqlite)?;
    let (folder_id, stored_uidvalidity, stored_uidnext) = row.ok_or(SyncError::UnknownFolder)?;
    let _ = stored_uidvalidity;
    let _ = stored_uidnext;
    Ok(ImapMailboxIdentity {
        account_id: account_id.to_owned(),
        folder_id,
        uidvalidity,
        uidnext,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxSyncIdentity {
    pub identity: ImapMailboxIdentity,
    pub uidvalidity_changed: bool,
    pub next_epoch: i64,
}

pub fn prepare_mailbox_sync_identity(
    connection: &Connection,
    account_id: &str,
    server_name_raw: &str,
    uidvalidity: u32,
    uidnext: u32,
) -> Result<MailboxSyncIdentity, SyncError> {
    let identity = resolve_mailbox_identity(
        connection,
        account_id,
        server_name_raw,
        uidvalidity,
        uidnext,
    )?;
    let (stored_uidvalidity, sync_epoch): (Option<i64>, i64) = connection
        .query_row(
            "SELECT uidvalidity, sync_epoch
             FROM folders
             WHERE account_id = ?1 AND server_name_raw = ?2",
            params![account_id, server_name_raw],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(SyncError::Sqlite)?
        .ok_or(SyncError::UnknownFolder)?;
    let uidvalidity_changed =
        stored_uidvalidity.is_some_and(|stored| stored != i64::from(uidvalidity));
    let next_epoch = if uidvalidity_changed {
        sync_epoch
            .checked_add(1)
            .ok_or(SyncError::InvalidOperation)?
    } else {
        sync_epoch
    };
    Ok(MailboxSyncIdentity {
        identity,
        uidvalidity_changed,
        next_epoch,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fetched(uid: u32) -> ImapFetchedUid {
        ImapFetchedUid {
            uid,
            internal_date: Some(1_700_000_000),
            flags: "[]".to_owned(),
            modseq: Some(7),
            envelope: "{}".to_owned(),
            subject: "東京会議".to_owned(),
            sender: "sender@example.test".to_owned(),
        }
    }

    #[test]
    fn adapter_attaches_account_folder_uidvalidity_and_uid() {
        let fetched = [fetched(8)];
        let identity = ImapMailboxIdentity {
            account_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".to_owned(),
            folder_id: "inbox".to_owned(),
            uidvalidity: 4242,
            uidnext: 9,
        };
        let (context, batch) =
            build_metadata_batch(&identity, 0, 8, ScanState::Complete, &fetched).expect("batch");
        assert_eq!(context.account_id, "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
        assert_eq!(context.folder_id, "inbox");
        assert_eq!(context.uidvalidity, 4242);
        assert_eq!(context.uidnext, 9);
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].uid, 8);
    }

    #[test]
    fn adapter_rejects_foreign_uid_shape() {
        let invalid_uid = [fetched(0)];
        let identity = ImapMailboxIdentity {
            account_id: "account".to_owned(),
            folder_id: "inbox".to_owned(),
            uidvalidity: 4242,
            uidnext: 9,
        };
        assert!(matches!(
            build_metadata_batch(&identity, 0, 8, ScanState::Complete, &invalid_uid),
            Err(SyncError::InvalidOperation)
        ));
        let negative_date = [ImapFetchedUid {
            uid: 9,
            internal_date: Some(-1),
            ..fetched(9)
        }];
        assert!(matches!(
            build_metadata_batch(&identity, 0, 8, ScanState::Complete, &negative_date),
            Err(SyncError::InvalidOperation)
        ));
    }

    #[test]
    fn adapter_rejects_invalid_json_and_oversized_metadata() {
        let identity = ImapMailboxIdentity {
            account_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".to_owned(),
            folder_id: "inbox".to_owned(),
            uidvalidity: 4242,
            uidnext: 9,
        };
        let invalid_flags = [ImapFetchedUid {
            flags: "[1]".to_owned(),
            ..fetched(8)
        }];
        assert!(matches!(
            build_metadata_batch(&identity, 0, 8, ScanState::Complete, &invalid_flags),
            Err(SyncError::InvalidOperation)
        ));
        let invalid_envelope = [ImapFetchedUid {
            envelope: "[]".to_owned(),
            ..fetched(8)
        }];
        assert!(matches!(
            build_metadata_batch(&identity, 0, 8, ScanState::Complete, &invalid_envelope),
            Err(SyncError::InvalidOperation)
        ));
        let malformed_json = [ImapFetchedUid {
            envelope: "{".to_owned(),
            ..fetched(8)
        }];
        assert!(matches!(
            build_metadata_batch(&identity, 0, 8, ScanState::Complete, &malformed_json),
            Err(SyncError::InvalidOperation)
        ));
        let oversized = [ImapFetchedUid {
            subject: "x".repeat(65_537),
            ..fetched(8)
        }];
        assert!(matches!(
            build_metadata_batch(&identity, 0, 8, ScanState::Complete, &oversized),
            Err(SyncError::InvalidOperation)
        ));
    }

    #[test]
    fn identical_uids_and_folder_names_stay_separate_by_account_and_uidvalidity() {
        let fetched_messages = [fetched(8)];
        let account_a = ImapMailboxIdentity {
            account_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".to_owned(),
            folder_id: "inbox".to_owned(),
            uidvalidity: 4242,
            uidnext: 9,
        };
        let account_b = ImapMailboxIdentity {
            account_id: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb".to_owned(),
            folder_id: "inbox".to_owned(),
            uidvalidity: 4242,
            uidnext: 9,
        };
        let changed_epoch = ImapMailboxIdentity {
            account_id: account_a.account_id.clone(),
            folder_id: "inbox".to_owned(),
            uidvalidity: 4243,
            uidnext: 51,
        };
        let (context_a, batch_a) =
            build_metadata_batch(&account_a, 0, 8, ScanState::Complete, &fetched_messages)
                .expect("a");
        let (context_b, batch_b) =
            build_metadata_batch(&account_b, 0, 8, ScanState::Complete, &fetched_messages)
                .expect("b");
        let changed_epoch_messages = [fetched(50)];
        let (context_epoch, batch_epoch) = build_metadata_batch(
            &changed_epoch,
            1,
            50,
            ScanState::Complete,
            &changed_epoch_messages,
        )
        .expect("epoch");

        assert_ne!(context_a.account_id, context_b.account_id);
        assert_eq!(batch_a[0].uid, batch_b[0].uid);
        assert_eq!(context_a.uidvalidity, 4242);
        assert_eq!(context_b.uidvalidity, 4242);
        assert_ne!(context_a.uidvalidity, context_epoch.uidvalidity);
        assert_eq!(batch_epoch[0].uid, 50);
        assert_ne!(context_a.folder_id, "");
        assert_ne!(context_b.folder_id, "");
    }

    #[test]
    fn candidate_metadata_batch_is_persisted_with_account_folder_and_uidvalidity() {
        let mut connection = Connection::open_in_memory().expect("open");
        crate::db::configure_connection(&connection).expect("configure");
        crate::db::migrate(&connection, crate::db::MIGRATIONS, None).expect("migrate");
        connection
            .execute(
                "INSERT INTO accounts
                 (id, display_name, endpoints, username, auth_kind, secret_ref, state)
                 VALUES (?1, 'candidate', '{}', 'user', 'password', 'ref', 'active')",
                ["aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"],
            )
            .expect("account");
        connection
            .execute(
                "INSERT INTO folders
                 (id, account_id, server_name_raw, display_name, uidvalidity, uidnext)
                 VALUES ('inbox', ?1, 'INBOX', 'INBOX', NULL, 9)",
                ["aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"],
            )
            .expect("folder");
        let identity = ImapMailboxIdentity {
            account_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".to_owned(),
            folder_id: "inbox".to_owned(),
            uidvalidity: 4242,
            uidnext: 9,
        };
        let fetched = [fetched(8)];
        let outcome = apply_metadata_batch(
            &mut connection,
            &identity,
            0,
            8,
            ScanState::Complete,
            &fetched,
        )
        .expect("persist candidate metadata");
        assert!(!outcome.reset);
        assert_eq!(outcome.stored, 1);
        let row: (i64, i64, String, String) = connection
            .query_row(
                "SELECT uidvalidity, uid, sender, envelope
                 FROM messages WHERE account_id = ?1",
                ["aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .expect("stored message");
        assert_eq!(
            row,
            (4242, 8, "sender@example.test".to_owned(), "{}".to_owned())
        );
    }

    #[test]
    fn mailbox_identity_resolves_account_scoped_server_name() {
        let connection = Connection::open_in_memory().expect("open");
        crate::db::configure_connection(&connection).expect("configure");
        crate::db::migrate(&connection, crate::db::MIGRATIONS, None).expect("migrate");
        connection
            .execute(
                "INSERT INTO accounts
                 (id, display_name, endpoints, username, auth_kind, secret_ref, state)
                 VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'a', '{}', 'u',
                         'password', 'r', 'active'),
                        ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'b', '{}', 'u',
                         'password', 'r', 'active')",
                [],
            )
            .expect("accounts");
        connection
            .execute(
                "INSERT INTO folders
                 (id, account_id, server_name_raw, display_name, uidvalidity, uidnext)
                 VALUES ('inbox-a', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
                         'INBOX', 'INBOX', 4242, 9),
                        ('inbox-b', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
                         'INBOX', 'INBOX', 4242, 9)",
                [],
            )
            .expect("folders");
        let a = resolve_mailbox_identity(
            &connection,
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "INBOX",
            4242,
            9,
        )
        .expect("a");
        let b = resolve_mailbox_identity(
            &connection,
            "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
            "INBOX",
            4242,
            9,
        )
        .expect("b");
        assert_eq!(
            (a.folder_id.as_str(), b.folder_id.as_str()),
            ("inbox-a", "inbox-b")
        );
        assert!(matches!(
            resolve_mailbox_identity(
                &connection,
                "cccccccc-cccc-cccc-cccc-cccccccccccc",
                "INBOX",
                4242,
                9,
            ),
            Err(SyncError::UnknownFolder)
        ));
    }

    #[test]
    fn mailbox_sync_identity_detects_uidvalidity_reset() {
        let connection = Connection::open_in_memory().expect("open");
        crate::db::configure_connection(&connection).expect("configure");
        crate::db::migrate(&connection, crate::db::MIGRATIONS, None).expect("migrate");
        connection
            .execute(
                "INSERT INTO accounts
                 (id, display_name, endpoints, username, auth_kind, secret_ref, state)
                 VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'a', '{}', 'u',
                         'password', 'r', 'active')",
                [],
            )
            .expect("account");
        connection
            .execute(
                "INSERT INTO folders
                 (id, account_id, server_name_raw, display_name, uidvalidity, uidnext, sync_epoch)
                 VALUES ('inbox-a', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
                         'INBOX', 'INBOX', 4242, 9, 3)",
                [],
            )
            .expect("folder");

        let same = prepare_mailbox_sync_identity(
            &connection,
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "INBOX",
            4242,
            9,
        )
        .expect("same epoch");
        assert!(!same.uidvalidity_changed);
        assert_eq!(same.next_epoch, 3);
        let changed = prepare_mailbox_sync_identity(
            &connection,
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "INBOX",
            4243,
            51,
        )
        .expect("changed epoch");
        assert!(changed.uidvalidity_changed);
        assert_eq!(changed.next_epoch, 4);
    }

    #[test]
    fn candidate_uid_sets_reject_duplicate_zero_and_oversized_sets() {
        let one = fetched(8);
        assert_eq!(
            validate_fetched_uid_set(std::slice::from_ref(&one), 100).expect("valid"),
            vec![one.clone()]
        );
        assert!(matches!(
            validate_fetched_uid_set(&[one.clone(), one], 100),
            Err(SyncError::InvalidOperation)
        ));
        let zero = fetched(0);
        assert!(matches!(
            validate_fetched_uid_set(&[zero], 100),
            Err(SyncError::InvalidOperation)
        ));
        let oversized: Vec<ImapFetchedUid> = (1..=101).map(fetched).collect();
        assert!(matches!(
            validate_fetched_uid_set(&oversized, 100),
            Err(SyncError::InvalidOperation)
        ));
    }

    #[test]
    fn uid_search_only_accepts_complete_tagged_ok_without_duplicates() {
        assert_eq!(
            normalize_uid_search_completion(UidSearchCompletion::Complete, &[8, 9], 100)
                .expect("complete"),
            vec![8, 9]
        );
        for completion in [
            UidSearchCompletion::MissingCompletion,
            UidSearchCompletion::WrongTag,
            UidSearchCompletion::Rejected,
            UidSearchCompletion::MissingSearchData,
            UidSearchCompletion::DuplicateUids,
            UidSearchCompletion::InvalidUids,
            UidSearchCompletion::ReadError,
            UidSearchCompletion::UnexpectedResponse,
        ] {
            assert!(matches!(
                normalize_uid_search_completion(completion, &[8], 100),
                Err(SyncError::InvalidOperation)
            ));
        }
        assert!(matches!(
            normalize_uid_search_completion(UidSearchCompletion::Complete, &[8, 8], 100),
            Err(SyncError::InvalidOperation)
        ));
        assert!(matches!(
            normalize_uid_search_completion(UidSearchCompletion::Complete, &[0], 100),
            Err(SyncError::InvalidOperation)
        ));
    }

    #[test]
    fn uid_search_result_is_split_into_bounded_uid_fetch_batches() {
        let identity = ImapMailboxIdentity {
            account_id: "account-a".to_owned(),
            folder_id: "folder-a".to_owned(),
            uidvalidity: 4242,
            uidnext: 12,
        };
        let batches = build_uid_fetch_batches(&identity, 3, &[11, 8, 9, 10], 2)
            .expect("bounded FETCH batches");
        assert_eq!(
            batches,
            vec![
                UidFetchBatch { uids: vec![8, 9] },
                UidFetchBatch { uids: vec![10, 11] },
            ]
        );
        assert!(matches!(
            build_uid_fetch_batches(&identity, 3, &[12], 2),
            Err(SyncError::InvalidOperation)
        ));
        assert!(matches!(
            build_uid_fetch_batches(&identity, 3, &[8, 8], 2),
            Err(SyncError::InvalidOperation)
        ));
    }
}
