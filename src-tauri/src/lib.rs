mod commands;
mod email;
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
            app.manage(AppState {
                jobs: jobs::JobManager::new(settings.clone()),
                settings,
                info: AppInfo {
                    version: app.package_info().version.to_string(),
                    settings_path: path.display().to_string(),
                    settings_error,
                },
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
            commands::app_info,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Security Hub");
}
