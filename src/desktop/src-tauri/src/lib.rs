//! SNS Vault desktop: one window showing the vault app (src/app, built into
//! ../www). The vault — keys, items, the WebAssembly core — runs inside that
//! page exactly as on the website; this shell only gives it a window.
//!
//! Deliberately empty of native power: no commands, no plugins, no file or
//! shell access granted to the page (capabilities/default.json grants nothing).

pub fn run() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("SNS Vault could not start");
}
