//! Validated, bounded search use case for the `search_messages` IPC contract.
//! All input is untrusted: it is validated here and never reaches SQL as text.

use crate::search::{
    self, SHORT_SEARCH_MAX_INPUT_BYTES, SearchError, SearchFilter, ShortSearchError, normalize,
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

pub const DEFAULT_LIMIT: u32 = 50;
pub const MAX_LIMIT: u32 = 200;
const MAX_IDENTIFIER_BYTES: usize = 128;
const MAX_SENDER_BYTES: usize = 320;
const MAX_CURSOR_BYTES: usize = 18;
// Timestamps stay inside the JavaScript safe-integer range.
const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SearchRequest {
    pub account_id: String,
    pub query: String,
    pub folder_id: Option<String>,
    pub sender: Option<String>,
    pub received_from: Option<i64>,
    pub received_before: Option<i64>,
    pub cursor: Option<String>,
    pub limit: Option<u32>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchResponse {
    /// Database ids as strings so they survive JavaScript number precision.
    pub ids: Vec<String>,
    pub next_cursor: Option<String>,
    pub truncated: bool,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum SearchApiError {
    InvalidRequest {
        field: &'static str,
    },
    ScopeRequired,
    ScopeTooBroad,
    /// Deliberately carries no database detail.
    Internal,
    Forbidden,
}

fn invalid(field: &'static str) -> SearchApiError {
    SearchApiError::InvalidRequest { field }
}

fn validate_identifier(value: &str, field: &'static str) -> Result<(), SearchApiError> {
    if value.is_empty() || value.len() > MAX_IDENTIFIER_BYTES || value.chars().any(char::is_control)
    {
        return Err(invalid(field));
    }
    Ok(())
}

fn parse_cursor(cursor: &str) -> Result<i64, SearchApiError> {
    if cursor.is_empty()
        || cursor.len() > MAX_CURSOR_BYTES
        || !cursor.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(invalid("cursor"));
    }
    match cursor.parse::<i64>() {
        Ok(value) if value > 0 => Ok(value),
        _ => Err(invalid("cursor")),
    }
}

fn validate_timestamp(value: Option<i64>, field: &'static str) -> Result<(), SearchApiError> {
    match value {
        Some(value) if !(-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&value) => {
            Err(invalid(field))
        }
        _ => Ok(()),
    }
}

pub fn search_messages(
    connection: &mut Connection,
    request: &SearchRequest,
) -> Result<SearchResponse, SearchApiError> {
    validate_identifier(&request.account_id, "accountId")?;
    if let Some(folder_id) = &request.folder_id {
        validate_identifier(folder_id, "folderId")?;
    }
    if let Some(sender) = &request.sender
        && (sender.is_empty() || sender.len() > MAX_SENDER_BYTES)
    {
        return Err(invalid("sender"));
    }
    validate_timestamp(request.received_from, "receivedFrom")?;
    validate_timestamp(request.received_before, "receivedBefore")?;
    if request.query.len() > SHORT_SEARCH_MAX_INPUT_BYTES {
        return Err(invalid("query"));
    }
    let limit = request.limit.unwrap_or(DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(invalid("limit"));
    }
    let after_id = request.cursor.as_deref().map(parse_cursor).transpose()?;

    let query_length = normalize(&request.query).chars().count();
    if query_length == 0 {
        return Err(invalid("query"));
    }
    if query_length >= 3 {
        return search_trigram(connection, request, after_id, limit);
    }
    search_short(connection, request, after_id, limit)
}

fn search_trigram(
    connection: &Connection,
    request: &SearchRequest,
    after_id: Option<i64>,
    limit: u32,
) -> Result<SearchResponse, SearchApiError> {
    let filter = SearchFilter {
        folder_id: request.folder_id.as_deref(),
        sender: request.sender.as_deref(),
        received_from: request.received_from,
        received_before: request.received_before,
    };
    let mut ids = search::search_page(
        connection,
        &request.account_id,
        &request.query,
        &filter,
        after_id,
        Some(i64::from(limit) + 1),
    )
    .map_err(|error| match error {
        SearchError::InvalidQuery(_) => invalid("query"),
        SearchError::Sqlite(_) => SearchApiError::Internal,
    })?;
    let truncated = ids.len() > limit as usize;
    ids.truncate(limit as usize);
    let next_cursor = if truncated {
        ids.last().map(i64::to_string)
    } else {
        None
    };
    Ok(SearchResponse {
        ids: ids.iter().map(i64::to_string).collect(),
        next_cursor,
        truncated,
    })
}

// One- and two-character queries are scoped, capped LIKE scans with no paging: the caller
// must name the folder and narrow filters that the LIKE path cannot honor are refused.
fn search_short(
    connection: &mut Connection,
    request: &SearchRequest,
    after_id: Option<i64>,
    limit: u32,
) -> Result<SearchResponse, SearchApiError> {
    let folder_id = request
        .folder_id
        .as_deref()
        .ok_or(SearchApiError::ScopeRequired)?;
    if after_id.is_some() {
        return Err(invalid("cursor"));
    }
    if request.sender.is_some() {
        return Err(invalid("sender"));
    }
    if request.received_from.is_some() {
        return Err(invalid("receivedFrom"));
    }
    if request.received_before.is_some() {
        return Err(invalid("receivedBefore"));
    }
    let result =
        search::search_short_query(connection, &request.account_id, folder_id, &request.query)
            .map_err(|error| match error {
                ShortSearchError::InvalidQuery => invalid("query"),
                ShortSearchError::MissingScope => SearchApiError::ScopeRequired,
                ShortSearchError::ScopeTooBroad => SearchApiError::ScopeTooBroad,
                ShortSearchError::Sqlite(_) => SearchApiError::Internal,
            })?;
    let mut ids = result.ids;
    let truncated = result.truncated || ids.len() > limit as usize;
    ids.truncate(limit as usize);
    Ok(SearchResponse {
        ids: ids.iter().map(i64::to_string).collect(),
        next_cursor: None,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    // Account ids are UUID-length in the schema; tests keep short aliases.
    fn acct(name: &str) -> String {
        match name {
            "a" | "b" => name.repeat(36),
            other => other.to_owned(),
        }
    }

    fn connection() -> Connection {
        let connection = Connection::open_in_memory().expect("open");
        db::configure_connection(&connection).expect("configure");
        db::migrate(&connection, db::MIGRATIONS, None).expect("migrate");
        connection
    }

    fn add(connection: &Connection, account: &str, folder: &str, subject: &str) -> i64 {
        let account = acct(account);
        connection
            .execute(
                "INSERT OR IGNORE INTO accounts
                 (id, display_name, endpoints, username, auth_kind, secret_ref, state)
                 VALUES (?1, 'n', '{}', 'u', 'password', 'r', 'active')",
                [&account],
            )
            .expect("account");
        connection
            .execute(
                "INSERT OR IGNORE INTO folders (id, account_id, server_name_raw, display_name)
                 VALUES (?1, ?2, ?1, ?1)",
                [folder, account.as_str()],
            )
            .expect("folder");
        connection
            .execute(
                "INSERT INTO messages (account_id, folder_id, uidvalidity, uid, internal_date, envelope)
                 VALUES (?1, ?2, 1,
                   (SELECT coalesce(max(uid), 0) + 1 FROM messages WHERE folder_id = ?2),
                   10, '{}')",
                [account.as_str(), folder],
            )
            .expect("message");
        let id = connection.last_insert_rowid();
        assert!(
            search::index_message_document(
                connection,
                &account,
                id,
                subject,
                "a@example.test",
                "",
                true
            )
            .expect("index")
        );
        id
    }

    fn request(account: &str, query: &str) -> SearchRequest {
        SearchRequest {
            account_id: acct(account),
            query: query.to_owned(),
            folder_id: None,
            sender: None,
            received_from: None,
            received_before: None,
            cursor: None,
            limit: None,
        }
    }

    #[test]
    fn keyset_pages_cover_every_match_once_in_order() {
        let mut db = connection();
        let expected: Vec<String> = (0..5)
            .map(|_| add(&db, "a", "inbox", "東京会議").to_string())
            .collect();
        let mut collected = Vec::new();
        let mut cursor = None;
        let mut pages = 0;
        loop {
            let mut req = request("a", "東京会議");
            req.limit = Some(2);
            req.cursor = cursor.clone();
            let page = search_messages(&mut db, &req).expect("page");
            assert!(page.ids.len() <= 2);
            collected.extend(page.ids);
            pages += 1;
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(pages, 3);
        assert_eq!(collected, expected);
    }

    #[test]
    fn results_never_cross_accounts_even_with_a_foreign_cursor() {
        let mut db = connection();
        add(&db, "b", "inbox-b", "秘密の会議");
        let foreign = add(&db, "b", "inbox-b", "秘密の会議");
        let own = add(&db, "a", "inbox", "秘密の会議");
        let response = search_messages(&mut db, &request("a", "秘密の会議")).expect("search");
        assert_eq!(response.ids, vec![own.to_string()]);
        let mut req = request("a", "秘密の会議");
        req.cursor = Some((foreign - 1).to_string());
        let response = search_messages(&mut db, &req).expect("search");
        assert_eq!(response.ids, vec![own.to_string()]);
    }

    #[test]
    fn limits_and_identifiers_are_validated() {
        let mut db = connection();
        for limit in [0, MAX_LIMIT + 1] {
            let mut req = request("a", "東京会議");
            req.limit = Some(limit);
            assert_eq!(search_messages(&mut db, &req), Err(invalid("limit")));
        }
        assert_eq!(
            search_messages(&mut db, &request("", "東京会議")),
            Err(invalid("accountId"))
        );
        assert_eq!(
            search_messages(&mut db, &request("a\u{0}b", "東京会議")),
            Err(invalid("accountId"))
        );
        assert_eq!(
            search_messages(&mut db, &request("a", &"x".repeat(257))),
            Err(invalid("query"))
        );
        assert_eq!(
            search_messages(&mut db, &request("a", "   ")),
            Err(invalid("query"))
        );
        for cursor in ["", "-1", "0", "abc", "1e3", "9999999999999999999"] {
            let mut req = request("a", "東京会議");
            req.cursor = Some(cursor.to_owned());
            assert_eq!(search_messages(&mut db, &req), Err(invalid("cursor")));
        }
        let mut req = request("a", "東京会議");
        req.received_from = Some(i64::MAX);
        assert_eq!(search_messages(&mut db, &req), Err(invalid("receivedFrom")));
    }

    #[test]
    fn short_queries_need_a_folder_and_refuse_unsupported_options() {
        let mut db = connection();
        let id = add(&db, "a", "inbox", "東京");
        add(&db, "a", "other", "東京");
        assert_eq!(
            search_messages(&mut db, &request("a", "東")),
            Err(SearchApiError::ScopeRequired)
        );
        let mut req = request("a", "東");
        req.folder_id = Some("inbox".to_owned());
        let response = search_messages(&mut db, &req).expect("short search");
        assert_eq!(response.ids, vec![id.to_string()]);
        assert_eq!(response.next_cursor, None);
        req.cursor = Some("1".to_owned());
        assert_eq!(search_messages(&mut db, &req), Err(invalid("cursor")));
        req.cursor = None;
        req.sender = Some("a@example.test".to_owned());
        assert_eq!(search_messages(&mut db, &req), Err(invalid("sender")));
    }

    #[test]
    fn query_syntax_is_treated_as_a_literal_phrase() {
        let mut db = connection();
        add(&db, "a", "inbox", "東京会議");
        for query in [
            "\"東京",
            "東京 OR 会議 NEAR",
            "* 東京会議",
            "東京'; DROP TABLE x;--",
        ] {
            assert!(
                search_messages(&mut db, &request("a", query)).is_ok(),
                "{query}"
            );
        }
    }

    #[test]
    fn storage_errors_do_not_leak_database_detail() {
        let mut db = connection();
        db.execute_batch("DROP TABLE message_fts").expect("drop");
        assert_eq!(
            search_messages(&mut db, &request("a", "東京会議")),
            Err(SearchApiError::Internal)
        );
    }
}
