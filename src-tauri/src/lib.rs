mod commands;
mod jobs;
mod net;
mod scanner;
mod settings;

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
            commands::get_job,
            commands::list_jobs,
            commands::cancel_job,
            commands::app_info,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Security Hub");
}
