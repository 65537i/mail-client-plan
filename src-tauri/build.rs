fn main() {
    let mut commands: Vec<&'static str> = Vec::new();
    if std::env::var_os("CARGO_FEATURE_SECURITY_TEST").is_some() {
        commands.push("secret_store_probe");
    }
    if std::env::var_os("CARGO_FEATURE_SEARCH_IPC").is_some() {
        commands.push("search_messages");
    }

    if commands.is_empty() {
        tauri_build::build();
    } else {
        // The build script is short-lived; leaking satisfies the manifest's 'static bound.
        let commands: &'static [&'static str] = Box::leak(commands.into_boxed_slice());
        tauri_build::try_build(
            tauri_build::Attributes::new()
                .app_manifest(tauri_build::AppManifest::new().commands(commands)),
        )
        .expect("failed to build app command permissions");
    }
}
