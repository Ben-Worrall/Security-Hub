//! Optional settings.json in the app's config folder. Unknown keys and
//! out-of-range values are rejected, and the safe defaults are used instead,
//! so a bad file can never loosen the limits.

use std::path::Path;
use std::time::Duration;

use serde::Deserialize;

use crate::net::{parse_allowlist, Cidr};

// Loopback plus the private (RFC 1918) ranges used by home labs.
const DEFAULT_ALLOWED: &str = "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";

#[derive(Debug, Clone)]
pub struct Settings {
    pub allowed: Vec<Cidr>,
    pub max_concurrent_jobs: usize,
    pub max_active_jobs: usize,
    pub max_stored_jobs: usize,
    pub job_ttl: Duration,
    pub job_timeout: Duration,
    pub max_hosts_per_job: usize,
    pub max_probes_per_job: usize,
    pub max_result_bytes: usize,
    /// Keep finished results on disk (History). Off = nothing is written.
    pub save_history: bool,
}

impl Default for Settings {
    fn default() -> Self {
        RawSettings::default()
            .validate()
            .expect("default settings are valid")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
struct RawSettings {
    allowed_targets: String,
    max_concurrent_jobs: u64,
    max_active_jobs: u64,
    max_stored_jobs: u64,
    job_ttl_seconds: u64,
    job_timeout_seconds: u64,
    max_hosts_per_job: u64,
    max_probes_per_job: u64,
    save_history: bool,
}

impl Default for RawSettings {
    fn default() -> Self {
        Self {
            allowed_targets: DEFAULT_ALLOWED.into(),
            max_concurrent_jobs: 2,
            max_active_jobs: 10,
            max_stored_jobs: 100,
            job_ttl_seconds: 3600,
            job_timeout_seconds: 300,
            max_hosts_per_job: 256,
            max_probes_per_job: 20_000,
            save_history: true,
        }
    }
}

fn in_range(name: &str, v: u64, min: u64, max: u64) -> Result<usize, String> {
    if (min..=max).contains(&v) {
        Ok(v as usize)
    } else {
        Err(format!("{name} must be between {min} and {max}"))
    }
}

impl RawSettings {
    fn validate(self) -> Result<Settings, String> {
        let max_active_jobs = in_range("maxActiveJobs", self.max_active_jobs, 1, 100)?;
        let max_stored_jobs = in_range("maxStoredJobs", self.max_stored_jobs, 1, 10_000)?;
        if max_stored_jobs < max_active_jobs {
            return Err("maxStoredJobs must be at least maxActiveJobs".into());
        }
        Ok(Settings {
            allowed: parse_allowlist(&self.allowed_targets)?,
            max_concurrent_jobs: in_range("maxConcurrentJobs", self.max_concurrent_jobs, 1, 8)?,
            max_active_jobs,
            max_stored_jobs,
            job_ttl: Duration::from_secs(in_range(
                "jobTtlSeconds",
                self.job_ttl_seconds,
                60,
                604_800,
            )? as u64),
            job_timeout: Duration::from_secs(in_range(
                "jobTimeoutSeconds",
                self.job_timeout_seconds,
                5,
                3600,
            )? as u64),
            max_hosts_per_job: in_range("maxHostsPerJob", self.max_hosts_per_job, 1, 65_536)?,
            max_probes_per_job: in_range("maxProbesPerJob", self.max_probes_per_job, 1, 1_000_000)?,
            max_result_bytes: 2 * 1024 * 1024,
            save_history: self.save_history,
        })
    }
}

pub fn parse(text: &str) -> Result<Settings, String> {
    let value: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    // serde would also accept a JSON array for a struct; only objects make sense here.
    if !value.is_object() {
        return Err("settings.json must contain a JSON object".into());
    }
    serde_json::from_value::<RawSettings>(value)
        .map_err(|e| e.to_string())?
        .validate()
}

/// Load settings.json if present. Returns the settings and any error to show.
pub fn load(path: &Path) -> (Settings, Option<String>) {
    match std::fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Settings::default(), None),
        Err(e) => (
            Settings::default(),
            Some(format!("settings.json ignored: {e}")),
        ),
        Ok(text) => match parse(&text) {
            Ok(s) => (s, None),
            Err(e) => (
                Settings::default(),
                Some(format!("settings.json ignored: {e}")),
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_overrides() {
        let s = parse(r#"{"maxProbesPerJob": 500, "allowedTargets": "10.10.0.0/16"}"#).unwrap();
        assert_eq!(s.max_probes_per_job, 500);
        assert_eq!(s.max_active_jobs, 10);
        assert!(s.save_history);
        assert!(!parse(r#"{"saveHistory": false}"#).unwrap().save_history);
    }

    #[test]
    fn rejects_bad_files() {
        for bad in [
            r#"{"maxProbesPerJob": 0}"#,
            r#"{"maxProbesPerJob": "5"}"#,
            r#"{"unknownSetting": 1}"#,
            r#"{"allowedTargets": 5}"#,
            r#"{"allowedTargets": "0.0.0.1/0"}"#,
            r#"{"maxStoredJobs": 1, "maxActiveJobs": 5}"#,
            r#"[]"#,
            "not json",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn missing_file_uses_defaults_without_error() {
        let (s, err) = load(Path::new("/definitely/not/here/settings.json"));
        assert!(err.is_none());
        assert_eq!(s.max_probes_per_job, 20_000);
    }
}
