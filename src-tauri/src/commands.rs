//! The only functions the window can call. Every input is validated here;
//! the UI's own checks are a convenience, not a security boundary.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::State;

use crate::jobs::{JobManager, JobView, StopCheck, ToolFuture};
use crate::net::{parse_ports, parse_target, InputError};
use crate::scanner::{run_scan, ScanParams};
use crate::settings::Settings;

pub struct AppState {
    pub jobs: JobManager,
    pub settings: Settings,
    pub info: AppInfo,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub version: String,
    pub settings_path: String,
    pub settings_error: Option<String>,
}

fn default_ports() -> String {
    "1-1024".into()
}
fn default_timeout() -> u64 {
    500
}
fn default_concurrency() -> u64 {
    100
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PortScanInput {
    target: String,
    #[serde(default = "default_ports")]
    ports: String,
    #[serde(default = "default_timeout")]
    timeout_ms: u64,
    #[serde(default = "default_concurrency")]
    concurrency: u64,
    #[serde(default = "default_true")]
    grab_banners: bool,
}

fn port_scan_params(raw: serde_json::Value, settings: &Settings) -> Result<ScanParams, InputError> {
    let input: PortScanInput =
        serde_json::from_value(raw).map_err(|e| InputError(format!("Invalid input: {e}")))?;
    if !(50..=5000).contains(&input.timeout_ms) {
        return Err(InputError(
            "Connect timeout must be between 50 and 5000 ms".into(),
        ));
    }
    if !(1..=256).contains(&input.concurrency) {
        return Err(InputError(
            "Parallel connections must be between 1 and 256".into(),
        ));
    }
    let hosts = parse_target(&input.target, &settings.allowed, settings.max_hosts_per_job)?;
    let ports = parse_ports(&input.ports, 65_535)?;
    let probes = hosts.len() * ports.len();
    if probes > settings.max_probes_per_job {
        return Err(InputError(format!(
            "This scan needs {probes} probes; the limit is {}. Use fewer hosts or ports.",
            settings.max_probes_per_job
        )));
    }
    Ok(ScanParams {
        hosts,
        ports,
        timeout: Duration::from_millis(input.timeout_ms),
        concurrency: input.concurrency as usize,
        grab_banners: input.grab_banners,
    })
}

fn valid_job_id(id: &str) -> bool {
    (16..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[tauri::command]
pub fn submit_job(
    state: State<'_, AppState>,
    tool: String,
    params: serde_json::Value,
) -> Result<JobView, String> {
    match tool.as_str() {
        "port-scanner" => {
            let scan = port_scan_params(params, &state.settings).map_err(|e| e.0)?;
            state
                .jobs
                .submit("port-scanner", move |stop: StopCheck| -> ToolFuture {
                    Box::pin(async move {
                        serde_json::to_value(run_scan(scan, stop).await)
                            .map_err(|_| "Could not encode result".to_string())
                    })
                })
        }
        _ => Err("Unknown tool".into()),
    }
}

#[tauri::command]
pub fn get_job(state: State<'_, AppState>, id: String) -> Result<JobView, String> {
    if !valid_job_id(&id) {
        return Err("Invalid job id".into());
    }
    state.jobs.get(&id).ok_or_else(|| "Job not found".into())
}

#[tauri::command]
pub fn list_jobs(state: State<'_, AppState>) -> Vec<JobView> {
    state.jobs.list(50)
}

#[tauri::command]
pub fn cancel_job(state: State<'_, AppState>, id: String) -> Result<JobView, String> {
    if !valid_job_id(&id) {
        return Err("Invalid job id".into());
    }
    state.jobs.cancel(&id).ok_or_else(|| "Job not found".into())
}

#[tauri::command]
pub fn app_info(state: State<'_, AppState>) -> AppInfo {
    state.info.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn s() -> Settings {
        crate::settings::parse(r#"{"allowedTargets": "127.0.0.0/8,10.0.0.0/8"}"#).unwrap()
    }

    #[test]
    fn applies_defaults() {
        let p = port_scan_params(json!({"target": "127.0.0.1"}), &s()).unwrap();
        assert_eq!(
            (
                p.hosts.len(),
                p.ports.len(),
                p.timeout.as_millis(),
                p.concurrency
            ),
            (1, 1024, 500, 100)
        );
    }

    #[test]
    fn rejects_bad_input() {
        for bad in [
            json!({}),
            json!({"target": "8.8.8.8"}),
            json!({"target": "127.0.0.1", "unknown": 1}),
            json!({"target": "127.0.0.1", "timeout_ms": 10}),
            json!({"target": "127.0.0.1", "concurrency": 10_000}),
            json!({"target": "127.0.0.1", "concurrency": 1.5}),
            json!({"target": "127.0.0.1", "concurrency": -1}),
            json!({"target": "127.0.0.1", "grab_banners": "yes"}),
            json!({"target": "127.0.0.1", "timeout_ms": "500"}),
            json!({"target": ["127.0.0.1"]}),
            json!(null),
            json!("127.0.0.1"),
        ] {
            assert!(port_scan_params(bad.clone(), &s()).is_err(), "{bad}");
        }
    }

    #[test]
    fn probe_limit() {
        let mut settings = s();
        settings.max_probes_per_job = 100;
        let e = port_scan_params(json!({"target": "127.0.0.1", "ports": "1-1000"}), &settings)
            .unwrap_err();
        assert!(e.0.contains("probes"));
    }

    #[test]
    fn job_id_format() {
        assert!(valid_job_id("abcdefghijklmnopqrstuv"));
        for bad in [
            "short",
            "../../etc/passwd/xxxxxxxx",
            &"a".repeat(33),
            "abcdefghijklmnop qrst",
        ] {
            assert!(!valid_job_id(bad), "{bad}");
        }
    }
}
