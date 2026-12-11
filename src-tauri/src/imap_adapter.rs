//! Account/folder/UIDVALIDITY attachment for IMAP metadata batches.
//! This module deliberately contains no network code or credential handling.

use crate::sync_store::{BatchContext, ImapMailboxIdentity, ScanState, SyncError, SyncedMessage};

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
        {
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
}
