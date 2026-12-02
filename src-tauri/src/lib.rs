#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default();

    #[cfg(feature = "security-test")]
    let builder = builder.invoke_handler(tauri::generate_handler![secret_store_probe]);

    #[cfg(feature = "security-test")]
    let builder = builder
        .plugin(tauri_plugin_wdio::init())
        .plugin(tauri_plugin_wdio_webdriver::init());

    #[cfg(feature = "smoke-test")]
    let builder = builder.setup(|app| {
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

    let result = match operation.as_str() {
        "store" => {
            let Some(secret) = value else {
                return SecretStoreProbeResult::Error("test secret is required".to_string());
            };
            entry
                .set_password(&secret)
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

#[cfg(all(test, feature = "security-test", target_os = "linux"))]
mod secret_store_unavailable_tests {
    use std::{fs, process::Command};

    use super::{SecretStoreProbeResult, secret_store_probe};

    const CHILD_MARKER: &str = "MAIL_CLIENT_SECRET_STORE_UNAVAILABLE_CHILD";

    #[test]
    fn unavailable_secret_service_fails_closed_without_home_writes() {
        if std::env::var_os(CHILD_MARKER).is_some() {
            let result = secret_store_probe(
                "store".to_string(),
                "isolated-test-run".to_string(),
                Some("SYNTHETIC-SECRET-STORE-FAILURE".to_string()),
            );
            match result {
                SecretStoreProbeResult::Error(message) => assert!(
                    message.starts_with("secure store unavailable:")
                        || message.starts_with("secure store write failed:"),
                    "unavailable Secret Service must report an explicit store error"
                ),
                SecretStoreProbeResult::Success(_) => {
                    panic!("store must not succeed without a Secret Service")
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

        let child = Command::new(std::env::current_exe().expect("resolve test executable"))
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
            .output();

        let home_is_empty = fs::read_dir(&home).map(|mut entries| entries.next().is_none());
        let cleanup = fs::remove_dir_all(&home);
        cleanup.expect("remove isolated test home");

        let child = child.expect("run isolated Secret Service test process");
        assert!(
            child.status.success(),
            "isolated Secret Service test failed with status {:?}",
            child.status.code()
        );
        assert!(
            home_is_empty.expect("inspect isolated test home"),
            "failed Secret Service access must not create files in the home directory"
        );
    }
}
#[cfg(feature = "mime-poc")]
pub mod mime_poc;

#[cfg(feature = "mime-bounded-poc")]
pub mod mime_bounded_poc;
