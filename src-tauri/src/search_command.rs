//! Tauri command for `search_messages`. Business rules live in `search_api`; this layer only
//! checks the caller, serializes access to the single database connection and maps errors.

use crate::{
    db,
    search_api::{self, SearchApiError, SearchRequest, SearchResponse},
    sync_store,
};
use rusqlite::Connection;
use std::sync::Mutex;
use tauri::{Manager, WebviewWindow};

pub const COMMAND_NAME: &str = "search_messages";
const ALLOWED_WINDOW_LABEL: &str = "main";

pub struct SearchState(Mutex<Connection>);

impl SearchState {
    pub fn new(connection: Connection) -> Self {
        Self(Mutex::new(connection))
    }
}

/// Opens the profile database (never silently recreating or discarding it) and registers state.
pub fn init<R: tauri::Runtime>(app: &tauri::App<R>) -> Result<(), Box<dyn std::error::Error>> {
    let directory = app.path().app_data_dir()?;
    std::fs::create_dir_all(&directory)?;
    let mut connection = db::open(&directory.join("mail.db"))?;
    sync_store::recover_in_progress_flag_operations(&mut connection)
        .map_err(|error| format!("failed to recover pending flag operations: {error:?}"))?;
    app.manage(SearchState::new(connection));
    Ok(())
}

// Defense in depth: the capability already limits this command to the main window, and
// untrusted message content must never be rendered in a window with this label.
fn ensure_trusted_caller(label: &str) -> Result<(), SearchApiError> {
    if label == ALLOWED_WINDOW_LABEL {
        Ok(())
    } else {
        Err(SearchApiError::Forbidden)
    }
}

pub fn run_search(
    state: &SearchState,
    caller_label: &str,
    request: &SearchRequest,
) -> Result<SearchResponse, SearchApiError> {
    ensure_trusted_caller(caller_label)?;
    let mut connection = state.0.lock().map_err(|_| SearchApiError::Internal)?;
    search_api::search_messages(&mut connection, request)
}

#[tauri::command(async)]
pub fn search_messages(
    window: WebviewWindow,
    state: tauri::State<'_, SearchState>,
    request: SearchRequest,
) -> Result<SearchResponse, SearchApiError> {
    run_search(&state, window.label(), &request)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> SearchState {
        let connection = Connection::open_in_memory().expect("open");
        db::configure_connection(&connection).expect("configure");
        db::migrate(&connection, db::MIGRATIONS, None).expect("migrate");
        SearchState::new(connection)
    }

    fn request() -> SearchRequest {
        SearchRequest {
            account_id: "a".to_owned(),
            query: "東京会議".to_owned(),
            folder_id: None,
            sender: None,
            received_from: None,
            received_before: None,
            cursor: None,
            limit: None,
        }
    }

    #[test]
    fn only_the_main_window_may_search() {
        let state = state();
        assert!(run_search(&state, "main", &request()).is_ok());
        for label in ["", "message-body", "main2", "Main"] {
            assert_eq!(
                run_search(&state, label, &request()),
                Err(SearchApiError::Forbidden)
            );
        }
    }

    #[test]
    fn a_poisoned_connection_lock_is_an_internal_error_not_a_panic() {
        let state = state();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = state.0.lock().expect("lock");
            panic!("poison the mutex");
        }));
        assert_eq!(
            run_search(&state, "main", &request()),
            Err(SearchApiError::Internal)
        );
    }

    #[test]
    fn startup_state_recovery_moves_in_progress_operations_back_to_pending() {
        let mut connection = Connection::open_in_memory().expect("open");
        db::configure_connection(&connection).expect("configure");
        db::migrate(&connection, db::MIGRATIONS, None).expect("migrate");
        connection
            .execute_batch(
                "INSERT INTO accounts
                 (id, display_name, endpoints, username, auth_kind, secret_ref, state)
                 VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'n', '{}', 'u',
                         'password', 'r', 'active');
                 INSERT INTO folders (id, account_id, server_name_raw, display_name)
                 VALUES ('inbox', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
                         'INBOX', 'INBOX');
                 INSERT INTO messages
                 (account_id, folder_id, uidvalidity, uid, envelope)
                 VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'inbox', 5, 1, '{}');
                 INSERT INTO pending_operations
                 (id, account_id, target_folder_id, target_uidvalidity, target_uid,
                  kind, desired_state, base_modseq, status, attempts)
                 VALUES ('ffffffff-ffff-4fff-8fff-ffffffffffff',
                         'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'inbox', 5, 1,
                         'set_seen', '1', 7, 'in_progress', 1);",
            )
            .expect("seed");
        assert_eq!(
            sync_store::recover_in_progress_flag_operations(&mut connection).expect("recover"),
            1
        );
        let status: String = connection
            .query_row(
                "SELECT status FROM pending_operations
                 WHERE id = 'ffffffff-ffff-4fff-8fff-ffffffffffff'",
                [],
                |row| row.get(0),
            )
            .expect("status");
        assert_eq!(status, "pending");
    }
}
