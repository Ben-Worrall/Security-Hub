//! The only functions the window can call. Every input is validated here;
//! the UI's own checks are a convenience, not a security boundary.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::ipc::{InvokeBody, Request};
use tauri::{AppHandle, Manager, State};

use crate::jobs::{JobManager, JobView, StopCheck, ToolFuture};
use crate::net::{is_hostname, parse_ports, parse_target, InputError};
use crate::scanner::{run_scan, ScanParams};
use crate::settings::Settings;
use crate::vuln::{run_vuln_scan, VulnParams};

const MAX_CAPTURE_BYTES: usize = 25 * 1024 * 1024;
const MAX_EMAIL_BYTES: usize = 10 * 1024 * 1024;
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
/// At most this many hostname lookups run at once, so the window can't tie up
/// the resolver's thread pool.
static DNS_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
const VULN_DEFAULT_PORTS: &str =
    "21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1433,1521,2049,3306,3389,5432,5900,6379,8000,8008,8080,8443,8888,9200,27017";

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
    #[serde(default)]
    allow_public: bool,
}

fn vuln_ports() -> String {
    VULN_DEFAULT_PORTS.into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VulnScanInput {
    target: String,
    #[serde(default = "vuln_ports")]
    ports: String,
    #[serde(default = "default_timeout")]
    timeout_ms: u64,
    #[serde(default = "default_concurrency")]
    concurrency: u64,
    #[serde(default = "default_true")]
    safe_checks: bool,
    #[serde(default)]
    allow_public: bool,
}

fn invalid(e: serde_json::Error) -> InputError {
    InputError(format!("Invalid input: {e}"))
}

/// A checked scan plus the target as shown in results ("192.168.1.0/24", or
/// "home.dyndns.org (82.1.2.3)" for a hostname).
struct Checked<T> {
    params: T,
    target: String,
}

/// If `target` is a hostname, look it up once and return its first IPv4
/// address; the scan then uses that address only. Otherwise return it as is.
async fn resolve(target: &str) -> Result<(String, String), InputError> {
    let target = target.trim();
    if !is_hostname(target) {
        return Ok((target.to_string(), target.to_string()));
    }
    let _slot = DNS_SLOTS
        .try_acquire()
        .map_err(|_| InputError("Too many name lookups at once; try again".into()))?;
    let name = target.trim_end_matches('.').to_ascii_lowercase();
    let lookup = tokio::net::lookup_host((name.as_str(), 0));
    let addrs = match tokio::time::timeout(DNS_TIMEOUT, lookup).await {
        Err(_) => return Err(InputError(format!("Looking up {name} timed out"))),
        Ok(Err(_)) => return Err(InputError(format!("Could not find an address for {name}"))),
        Ok(Ok(addrs)) => addrs,
    };
    let ip = addrs
        .filter_map(|a| match a.ip() {
            std::net::IpAddr::V4(v4) => Some(v4),
            std::net::IpAddr::V6(_) => None,
        })
        .next()
        .ok_or_else(|| InputError(format!("{name} has no IPv4 address")))?;
    Ok((ip.to_string(), format!("{name} ({ip})")))
}

async fn vuln_scan_params(
    raw: serde_json::Value,
    settings: &Settings,
) -> Result<Checked<VulnParams>, InputError> {
    let input: VulnScanInput = serde_json::from_value(raw).map_err(invalid)?;
    let (ip, target) = resolve(&input.target).await?;
    let scan = check_scan(
        PortScanInput {
            target: ip,
            ports: input.ports,
            timeout_ms: input.timeout_ms,
            concurrency: input.concurrency,
            grab_banners: true,
            allow_public: input.allow_public,
        },
        settings,
    )?;
    Ok(Checked {
        params: VulnParams {
            scan,
            safe_checks: input.safe_checks,
        },
        target,
    })
}

async fn port_scan_params(
    raw: serde_json::Value,
    settings: &Settings,
) -> Result<Checked<ScanParams>, InputError> {
    let mut input: PortScanInput = serde_json::from_value(raw).map_err(invalid)?;
    let (ip, target) = resolve(&input.target).await?;
    input.target = ip;
    Ok(Checked {
        params: check_scan(input, settings)?,
        target,
    })
}

/// Encode a result and record which target it was for.
fn encode_with_target<T: Serialize>(
    result: &T,
    target: String,
) -> Result<serde_json::Value, String> {
    let mut v = serde_json::to_value(result).map_err(|_| "Could not encode result".to_string())?;
    if let Some(summary) = v
        .get_mut("summary")
        .and_then(serde_json::Value::as_object_mut)
    {
        summary.insert("target".into(), serde_json::Value::String(target));
    }
    Ok(v)
}

fn check_scan(input: PortScanInput, settings: &Settings) -> Result<ScanParams, InputError> {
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
    let hosts = parse_target(
        &input.target,
        &settings.allowed,
        settings.max_hosts_per_job,
        input.allow_public,
    )?;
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
pub async fn submit_job(
    state: State<'_, AppState>,
    tool: String,
    params: serde_json::Value,
) -> Result<JobView, String> {
    match tool.as_str() {
        "port-scanner" => {
            let Checked { params, target } = port_scan_params(params, &state.settings)
                .await
                .map_err(|e| e.0)?;
            state
                .jobs
                .submit("port-scanner", move |stop: StopCheck| -> ToolFuture {
                    Box::pin(
                        async move { encode_with_target(&run_scan(params, stop).await, target) },
                    )
                })
        }
        "vuln-scanner" => {
            let Checked { params, target } = vuln_scan_params(params, &state.settings)
                .await
                .map_err(|e| e.0)?;
            state
                .jobs
                .submit("vuln-scanner", move |stop: StopCheck| -> ToolFuture {
                    Box::pin(async move {
                        encode_with_target(&run_vuln_scan(params, stop).await, target)
                    })
                })
        }
        _ => Err("Unknown tool".into()),
    }
}

/// Run a CPU-bound file analysis off the async runtime.
fn file_job<T, F>(
    state: &AppState,
    tool: &'static str,
    data: Vec<u8>,
    analyze: F,
) -> Result<JobView, String>
where
    T: serde::Serialize,
    F: FnOnce(&[u8], &dyn Fn() -> bool) -> Result<T, String> + Send + 'static,
{
    state
        .jobs
        .submit(tool, move |stop: StopCheck| -> ToolFuture {
            Box::pin(async move {
                let outcome = tauri::async_runtime::spawn_blocking(move || {
                    let result = analyze(&data, &*stop);
                    drop(data); // free the file as soon as it is parsed
                    result.and_then(|r| {
                        serde_json::to_value(r).map_err(|_| "Could not encode result".to_string())
                    })
                })
                .await;
                outcome.map_err(|_| "Analysis failed".to_string())?
            })
        })
}

/// Tools that read a file. The window sends the file's bytes as the raw
/// request body and the tool name in a header, so no file path ever crosses
/// into this process and nothing is read from disk on the window's behalf.
#[tauri::command]
pub fn submit_file(state: State<'_, AppState>, request: Request<'_>) -> Result<JobView, String> {
    let tool = request
        .headers()
        .get("x-tool")
        .and_then(|v| v.to_str().ok())
        .ok_or("Missing tool")?;
    let InvokeBody::Raw(bytes) = request.body() else {
        return Err("Expected file contents".into());
    };
    let limit = match tool {
        "pcap-analyzer" | "intrusion-detector" => MAX_CAPTURE_BYTES,
        "phishing-analyzer" => MAX_EMAIL_BYTES,
        _ => return Err("Unknown tool".into()),
    };
    if bytes.is_empty() {
        return Err("The file is empty".into());
    }
    if bytes.len() > limit {
        return Err(format!(
            "File is too large (limit {} MB)",
            limit / (1024 * 1024)
        ));
    }
    let data = bytes.clone();
    match tool {
        "pcap-analyzer" => file_job(&state, "pcap-analyzer", data, crate::pcap_analyzer::analyze),
        "intrusion-detector" => file_job(&state, "intrusion-detector", data, crate::ids::detect),
        _ => file_job(&state, "phishing-analyzer", data, |d, _stop| {
            crate::email::analyze(d)
        }),
    }
}

/// Save a finished job's report into the Downloads folder. The report is
/// built here from the stored result, and the file name is chosen here, so
/// the window cannot pick a path or write arbitrary content.
#[tauri::command]
pub fn save_report(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    format: String,
) -> Result<String, String> {
    if !valid_job_id(&id) {
        return Err("Invalid job id".into());
    }
    let job = state.jobs.get(&id).ok_or("Job not found")?;
    let result = job
        .result
        .as_ref()
        .ok_or("This job has no results to save")?;
    let (contents, ext) = match format.as_str() {
        "json" => (
            serde_json::to_string_pretty(result).map_err(|_| "Could not encode result")?,
            "json",
        ),
        "html" if job.tool == "vuln-scanner" => (
            crate::report::vuln_html(result, &state.info.version),
            "html",
        ),
        "md" if job.tool == "vuln-scanner" => (crate::report::vuln_markdown(result), "md"),
        _ => return Err("Unsupported report format".into()),
    };
    let dir = app
        .path()
        .download_dir()
        .or_else(|_| app.path().document_dir())
        .map_err(|_| "Could not find your Downloads folder")?;
    crate::report::write_new(&dir, &job.tool, ext, contents.as_bytes())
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

    #[tokio::test]
    async fn applies_defaults() {
        let Checked { params: p, target } = port_scan_params(json!({"target": "127.0.0.1"}), &s())
            .await
            .unwrap();
        assert_eq!(target, "127.0.0.1");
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

    #[tokio::test]
    async fn rejects_bad_input() {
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
            json!({"target": "127.0.0.1", "allow_public": "yes"}),
            json!({"target": "224.0.0.1", "allow_public": true}),
            json!({"target": "not a host!", "allow_public": true}),
        ] {
            assert!(port_scan_params(bad.clone(), &s()).await.is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn public_target_needs_permission() {
        let blocked = vuln_scan_params(json!({"target": "203.0.113.7"}), &s()).await;
        assert!(blocked.is_err());
        let ok = vuln_scan_params(json!({"target": "203.0.113.7", "allow_public": true}), &s())
            .await
            .unwrap();
        assert_eq!(
            ok.params.scan.hosts,
            vec![std::net::Ipv4Addr::new(203, 0, 113, 7)]
        );
    }

    /// No network needed: a failed lookup is reported by name, and an IP
    /// target passes through unchanged.
    #[tokio::test]
    async fn hostname_is_resolved_once_and_checked() {
        // A name in the reserved .invalid domain never resolves.
        let e = port_scan_params(json!({"target": "nothing.invalid"}), &s())
            .await
            .err()
            .unwrap();
        assert!(e.0.contains("nothing.invalid"), "{}", e.0);

        let (ip, label) = resolve("192.168.1.0/24").await.unwrap();
        assert_eq!(
            (ip.as_str(), label.as_str()),
            ("192.168.1.0/24", "192.168.1.0/24")
        );
    }

    #[test]
    fn result_records_target() {
        let v = encode_with_target(
            &json!({"summary": {"open": 1}}),
            "a.example (1.2.3.4)".into(),
        )
        .unwrap();
        assert_eq!(v["summary"]["target"], "a.example (1.2.3.4)");
    }

    #[tokio::test]
    async fn probe_limit() {
        let mut settings = s();
        settings.max_probes_per_job = 100;
        let e = port_scan_params(json!({"target": "127.0.0.1", "ports": "1-1000"}), &settings)
            .await
            .err()
            .unwrap();
        assert!(e.0.contains("probes"));
    }

    /// The real IPC path: raw bytes in the body, tool name in a header.
    #[test]
    fn submit_file_over_ipc() {
        use tauri::ipc::{CallbackFn, InvokeBody};
        use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets, INVOKE_KEY};
        use tauri::webview::InvokeRequest;

        let settings = s();
        let app = mock_builder()
            .manage(AppState {
                jobs: JobManager::new(settings.clone()),
                settings,
                info: AppInfo {
                    version: "test".into(),
                    settings_path: String::new(),
                    settings_error: None,
                },
            })
            .invoke_handler(tauri::generate_handler![submit_file, get_job])
            .build(mock_context(noop_assets()))
            .unwrap();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .unwrap();
        let call = |cmd: &str, body: InvokeBody, tool: Option<&str>| {
            let mut headers = tauri::http::HeaderMap::new();
            if let Some(t) = tool {
                headers.insert("x-tool", t.parse().unwrap());
            }
            get_ipc_response(
                &webview,
                InvokeRequest {
                    cmd: cmd.into(),
                    callback: CallbackFn(0),
                    error: CallbackFn(1),
                    // The window's origin differs by platform.
                    url: if cfg!(windows) {
                        "http://tauri.localhost"
                    } else {
                        "tauri://localhost"
                    }
                    .parse()
                    .unwrap(),
                    body,
                    headers,
                    invoke_key: INVOKE_KEY.into(),
                },
            )
            .map(|r| r.deserialize::<serde_json::Value>().unwrap())
        };

        let frame = crate::pcap::tests::eth_ipv4(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            17,
            &crate::pcap::tests::udp(4000, 53, &crate::pcap::tests::dns_q("lab.test")),
        );
        let file = crate::pcap::tests::pcap_file(&[frame]);
        let job = call(
            "submit_file",
            InvokeBody::Raw(file.clone()),
            Some("pcap-analyzer"),
        )
        .unwrap();
        let id = job["id"].as_str().unwrap().to_string();
        let mut done = serde_json::Value::Null;
        for _ in 0..100 {
            done = call(
                "get_job",
                InvokeBody::Json(serde_json::json!({ "id": id })),
                None,
            )
            .unwrap();
            if done["status"] == "succeeded" {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(done["status"], "succeeded", "{done}");
        assert_eq!(done["result"]["dns_queries"][0]["name"], "lab.test");

        // Missing header, unknown tool, JSON instead of bytes, empty and oversized files.
        assert!(call("submit_file", InvokeBody::Raw(file.clone()), None).is_err());
        assert!(call("submit_file", InvokeBody::Raw(file), Some("rm -rf")).is_err());
        assert!(call(
            "submit_file",
            InvokeBody::Json(serde_json::json!({})),
            Some("pcap-analyzer")
        )
        .is_err());
        assert!(call(
            "submit_file",
            InvokeBody::Raw(Vec::new()),
            Some("pcap-analyzer")
        )
        .is_err());
        let big = vec![0u8; MAX_EMAIL_BYTES + 1];
        let err = call(
            "submit_file",
            InvokeBody::Raw(big),
            Some("phishing-analyzer"),
        )
        .unwrap_err();
        assert!(err.as_str().unwrap().contains("too large"));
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
