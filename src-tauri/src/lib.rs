#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default();

    #[cfg(all(feature = "security-test", feature = "search-ipc"))]
    let builder = builder.invoke_handler(tauri::generate_handler![
        secret_store_probe,
        search_command::search_messages
    ]);
    #[cfg(all(feature = "security-test", not(feature = "search-ipc")))]
    let builder = builder.invoke_handler(tauri::generate_handler![secret_store_probe]);
    #[cfg(all(feature = "search-ipc", not(feature = "security-test")))]
    let builder = builder.invoke_handler(tauri::generate_handler![search_command::search_messages]);

    #[cfg(all(feature = "search-ipc", not(feature = "smoke-test")))]
    let builder = builder.setup(|app| {
        search_command::init(app)?;
        Ok(())
    });

    #[cfg(feature = "security-test")]
    let builder = builder
        .plugin(tauri_plugin_wdio::init())
        .plugin(tauri_plugin_wdio_webdriver::init());

    #[cfg(feature = "smoke-test")]
    let builder = builder.setup(|app| {
        #[cfg(feature = "search-ipc")]
        search_command::init(app)?;
        let handle = app.handle().clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(2));
            handle.exit(0);
        });
        Ok(())
    });

    builder
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(feature = "security-test")]
#[tauri::command]
fn secret_store_probe(
    operation: String,
    run_id: String,
    value: Option<String>,
) -> SecretStoreProbeResult {
    if run_id.is_empty()
        || run_id.len() > 64
        || !run_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return SecretStoreProbeResult::Error("invalid synthetic test identifier".to_string());
    }

    let username = format!("security-test-{run_id}");
    let entry = match keyring::Entry::new("com.example.mailclient.security-test", &username) {
        Ok(entry) => entry,
        Err(error) => {
            return SecretStoreProbeResult::Error(format!("secure store unavailable: {error}"));
        }
    };

    secret_store_operation(&entry, &operation, value.as_deref())
}

#[cfg(feature = "security-test")]
trait SecretStoreEntry {
    fn set_password(&self, password: &str) -> Result<(), String>;
    fn get_password(&self) -> Result<String, String>;
    fn delete_credential(&self) -> Result<(), String>;
}

#[cfg(feature = "security-test")]
impl SecretStoreEntry for keyring::Entry {
    fn set_password(&self, password: &str) -> Result<(), String> {
        keyring::Entry::set_password(self, password).map_err(|error| error.to_string())
    }

    fn get_password(&self) -> Result<String, String> {
        keyring::Entry::get_password(self).map_err(|error| error.to_string())
    }

    fn delete_credential(&self) -> Result<(), String> {
        keyring::Entry::delete_credential(self).map_err(|error| error.to_string())
    }
}

#[cfg(feature = "security-test")]
fn secret_store_operation(
    entry: &impl SecretStoreEntry,
    operation: &str,
    value: Option<&str>,
) -> SecretStoreProbeResult {
    let result = match operation {
        "store" => {
            let Some(secret) = value else {
                return SecretStoreProbeResult::Error("test secret is required".to_string());
            };
            entry
                .set_password(secret)
                .map(|()| "stored".to_string())
                .map_err(|error| format!("secure store write failed: {error}"))
        }
        "read" => entry
            .get_password()
            .map_err(|error| format!("secure store read failed: {error}")),
        "delete" => entry
            .delete_credential()
            .map(|()| "deleted".to_string())
            .map_err(|error| format!("secure store delete failed: {error}")),
        _ => Err("unsupported secret-store test operation".to_string()),
    };

    match result {
        Ok(value) => SecretStoreProbeResult::Success(value),
        Err(error) => SecretStoreProbeResult::Error(error),
    }
}

#[cfg(feature = "security-test")]
#[derive(serde::Serialize)]
#[serde(tag = "status", content = "message", rename_all = "camelCase")]
enum SecretStoreProbeResult {
    Success(String),
    Error(String),
}

#[cfg(all(test, feature = "security-test"))]
mod secret_store_rejection_tests {
    use std::cell::RefCell;

    use super::{
        SecretStoreEntry, SecretStoreProbeResult, secret_store_operation, secret_store_probe,
    };

    #[derive(Default)]
    struct RefusingEntry {
        calls: RefCell<Vec<&'static str>>,
    }

    impl SecretStoreEntry for RefusingEntry {
        fn set_password(&self, _password: &str) -> Result<(), String> {
            self.calls.borrow_mut().push("store");
            Err("access denied".to_string())
        }

        fn get_password(&self) -> Result<String, String> {
            self.calls.borrow_mut().push("read");
            Err("access denied".to_string())
        }

        fn delete_credential(&self) -> Result<(), String> {
            self.calls.borrow_mut().push("delete");
            Err("access denied".to_string())
        }
    }

    #[test]
    fn access_denied_is_reported_without_fallback_or_other_operations() {
        let cases = [
            ("store", "secure store write failed: access denied"),
            ("read", "secure store read failed: access denied"),
            ("delete", "secure store delete failed: access denied"),
        ];

        for (operation, expected_error) in cases {
            let entry = RefusingEntry::default();
            let result = secret_store_operation(
                &entry,
                operation,
                Some("SYNTHETIC-SECRET-STORE-ACCESS-DENIED"),
            );
            match result {
                SecretStoreProbeResult::Error(message) => assert_eq!(message, expected_error),
                SecretStoreProbeResult::Success(_) => {
                    panic!("{operation} must not succeed after store access is denied")
                }
            }
            assert_eq!(*entry.calls.borrow(), [operation]);
        }
    }

    #[test]
    fn missing_synthetic_secret_is_rejected_before_backend_access() {
        let entry = RefusingEntry::default();
        let result = secret_store_operation(&entry, "store", None);

        match result {
            SecretStoreProbeResult::Error(message) => {
                assert_eq!(message, "test secret is required")
            }
            SecretStoreProbeResult::Success(_) => panic!("missing secret must not be stored"),
        }
        assert!(entry.calls.borrow().is_empty());
    }

    #[test]
    fn invalid_synthetic_ids_are_rejected_before_keyring_entry_creation() {
        let invalid_ids = [
            String::new(),
            "../not-a-test-id".to_string(),
            "contains spaces".to_string(),
            "underscore_is_not_allowed".to_string(),
            "non-ascii-é".to_string(),
            "x".repeat(65),
        ];

        for run_id in invalid_ids {
            let result = secret_store_probe(
                "store".to_string(),
                run_id,
                Some("SYNTHETIC-SECRET-STORE-INVALID-ID".to_string()),
            );
            match result {
                SecretStoreProbeResult::Error(message) => {
                    assert_eq!(message, "invalid synthetic test identifier")
                }
                SecretStoreProbeResult::Success(_) => {
                    panic!("invalid synthetic test identifier must be rejected")
                }
            }
        }
    }
}

#[cfg(all(test, feature = "security-test", target_os = "windows"))]
mod secret_store_windows_rejection_tests {
    use super::{SecretStoreProbeResult, secret_store_probe};

    // Windows Credential Manager cannot be locked or denied on demand, so this covers the
    // real backend rejecting a blob above its size limit and leaving nothing readable.
    #[test]
    fn oversized_secret_is_rejected_by_real_store_and_not_persisted() {
        let run_id = format!("windows-oversize-{}", std::process::id());
        let oversized = "A".repeat(4000);

        match secret_store_probe("store".to_string(), run_id.clone(), Some(oversized)) {
            SecretStoreProbeResult::Error(message) => {
                assert!(
                    message.starts_with("secure store write failed:"),
                    "{message}"
                );
                assert!(!message.contains("AAAA"), "error must not echo the secret");
            }
            SecretStoreProbeResult::Success(_) => panic!("oversized secret must not be stored"),
        }
        match secret_store_probe("read".to_string(), run_id.clone(), None) {
            SecretStoreProbeResult::Error(message) => {
                assert!(
                    message.starts_with("secure store read failed:"),
                    "{message}"
                );
            }
            SecretStoreProbeResult::Success(_) => panic!("rejected secret must not be readable"),
        }
        let _ = secret_store_probe("delete".to_string(), run_id, None);
    }
}

#[cfg(all(
    test,
    feature = "security-test",
    any(target_os = "linux", target_os = "macos")
))]
mod secret_store_unavailable_tests {
    use std::{
        fs,
        path::Path,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };

    use super::{SecretStoreProbeResult, secret_store_probe};

    const CHILD_MARKER: &str = "MAIL_CLIENT_SECRET_STORE_UNAVAILABLE_CHILD";
    const SYNTHETIC_SECRET: &str = "SYNTHETIC-SECRET-STORE-FAILURE";

    fn contains_secret(dir: &Path) -> bool {
        fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .any(|entry| {
                let path = entry.path();
                if path.is_dir() {
                    contains_secret(&path)
                } else {
                    fs::read(&path).is_ok_and(|bytes| {
                        bytes
                            .windows(SYNTHETIC_SECRET.len())
                            .any(|window| window == SYNTHETIC_SECRET.as_bytes())
                    })
                }
            })
    }

    #[test]
    fn unavailable_secret_service_fails_closed_without_home_writes() {
        if std::env::var_os(CHILD_MARKER).is_some() {
            let result = secret_store_probe(
                "store".to_string(),
                "isolated-test-run".to_string(),
                Some(SYNTHETIC_SECRET.to_string()),
            );
            match result {
                SecretStoreProbeResult::Error(message) => assert!(
                    message.starts_with("secure store unavailable:")
                        || message.starts_with("secure store write failed:"),
                    "unavailable secret store must report an explicit store error"
                ),
                SecretStoreProbeResult::Success(_) => {
                    panic!("store must not succeed without an isolated secret store")
                }
            }
            return;
        }

        let home = std::env::temp_dir().join(format!(
            "mail-client-secret-store-unavailable-{}",
            std::process::id()
        ));
        fs::create_dir(&home).expect("create isolated test home");
        let bus_address = format!("unix:path={}", home.join("missing-session-bus").display());

        let mut command = Command::new(std::env::current_exe().expect("resolve test executable"));
        command
            .args([
                "--exact",
                "secret_store_unavailable_tests::unavailable_secret_service_fails_closed_without_home_writes",
            ])
            .env(CHILD_MARKER, "1")
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env("XDG_DATA_HOME", home.join(".local/share"))
            .env("XDG_CACHE_HOME", home.join(".cache"))
            .env("DBUS_SESSION_BUS_ADDRESS", bus_address)
            .env_remove("DBUS_STARTER_ADDRESS")
            .env_remove("DBUS_STARTER_BUS_TYPE")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = command
            .spawn()
            .expect("run isolated secret store test process");
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = child.try_wait().expect("poll isolated test process") {
                break Some(status);
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(100));
        };

        let home_is_empty = fs::read_dir(&home).map(|mut entries| entries.next().is_none());
        let secret_written = contains_secret(&home);
        let cleanup = fs::remove_dir_all(&home);
        cleanup.expect("remove isolated test home");

        let status = status.expect("isolated secret store test timed out");
        assert!(
            status.success(),
            "isolated secret store test failed with status {:?}",
            status.code()
        );
        assert!(
            !secret_written,
            "failed secret store access must not write the secret to the home directory"
        );
        if cfg!(target_os = "linux") {
            assert!(
                home_is_empty.expect("inspect isolated test home"),
                "failed Secret Service access must not create files in the home directory"
            );
        }
    }
}
#[cfg(feature = "search")]
pub mod cache_store;
#[cfg(feature = "search")]
pub mod db;
#[cfg(feature = "search")]
pub mod imap_adapter;
#[cfg(feature = "search")]
pub mod search;
#[cfg(feature = "search")]
pub mod search_api;
#[cfg(feature = "search-ipc")]
pub mod search_command;
#[cfg(feature = "search")]
pub mod sync_store;

#[cfg(feature = "mime-poc")]
pub mod mime_poc;

#[cfg(feature = "mime-bounded-poc")]
pub mod mime_bounded_poc;
