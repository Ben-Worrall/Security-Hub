mod commands;
mod compare;
mod email;
mod history;
mod ids;
mod jobs;
mod net;
mod pcap;
mod pcap_analyzer;
mod report;
mod scanner;
mod settings;
mod text;
mod vuln;

/// Tests that open sockets or files take turns, so the leak check sees only its own.
#[cfg(test)]
static IO_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

use std::sync::Arc;

use tauri::Manager;

use commands::{AppInfo, AppState};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .setup(|app| {
            let path = app.path().app_config_dir()?.join("settings.json");
            let (settings, settings_error) = settings::load(&path);
            let history = settings.save_history.then(|| {
                let dir = app.path().app_data_dir().map(|d| d.join("history"));
                dir.ok()
                    .map(|d| Arc::new(history::History::open(d, settings.max_result_bytes)))
            });
            let history = history.flatten();
            app.manage(AppState {
                jobs: jobs::JobManager::new(settings.clone()).with_history(history.clone()),
                settings,
                info: AppInfo {
                    version: app.package_info().version.to_string(),
                    settings_path: path.display().to_string(),
                    settings_error,
                    history_enabled: history.is_some(),
                },
                history,
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::submit_job,
            commands::submit_file,
            commands::save_report,
            commands::get_job,
            commands::list_jobs,
            commands::cancel_job,
            commands::list_history,
            commands::delete_history,
            commands::clear_history,
            commands::compare_scans,
            commands::app_info,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Security Hub");
}
