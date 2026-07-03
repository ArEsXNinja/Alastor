pub mod models;
pub mod commands;
pub mod isolation;

use std::sync::{Arc, Mutex};
use std::collections::HashMap;

use commands::analysis::{
    submit_job, get_job, list_jobs, delete_job,
    load_history, get_history_job, delete_history_job, clear_history,
    JobStore,
};
use commands::system::{get_system_info, get_system_metrics};
use isolation::{preflight_isolation, IsolationRuntime};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let job_store: JobStore = Arc::new(Mutex::new(HashMap::new()));
    let isolation_runtime = IsolationRuntime::new();

    tauri::Builder::default()
        .manage(job_store)
        .manage(isolation_runtime)
        .plugin(tauri_plugin_os::init())
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            submit_job,
            get_job,
            list_jobs,
            delete_job,
            get_system_info,
            get_system_metrics,
            preflight_isolation,
            load_history,
            get_history_job,
            delete_history_job,
            clear_history,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
