//! Bounded background job runner.
//!
//! - at most `max_concurrent_jobs` jobs run at once (semaphore); the rest wait;
//! - at most `max_active_jobs` jobs may be queued or running (else "queue full");
//! - finished jobs are dropped after `job_ttl`, and the store never holds more
//!   than `max_stored_jobs`;
//! - results larger than `max_result_bytes` are discarded.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::history::History;
use crate::settings::Settings;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

impl Status {
    fn active(self) -> bool {
        matches!(self, Status::Queued | Status::Running)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct JobView {
    pub id: String,
    pub tool: String,
    pub status: Status,
    pub created_at: f64,
    pub started_at: Option<f64>,
    pub finished_at: Option<f64>,
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
}

struct Job {
    view: JobView,
    finished: Option<Instant>,
    cancel: Arc<AtomicBool>,
}

/// What a tool's run receives: a check for "stop now" (cancelled or timed out).
pub type StopCheck = Arc<dyn Fn() -> bool + Send + Sync>;
pub type ToolFuture = Pin<Box<dyn Future<Output = Result<serde_json::Value, String>> + Send>>;

pub struct JobManager {
    jobs: Arc<Mutex<Vec<Job>>>, // insertion order = oldest first; small (<= max_stored_jobs)
    slots: Arc<Semaphore>,
    settings: Settings,
    history: Option<Arc<History>>,
}

/// Job ids are 22 URL-safe base64 characters; this also accepts the test ids.
/// Nothing else is ever used as a file name or looked up.
pub fn valid_id(id: &str) -> bool {
    (16..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

fn new_id() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("OS random number generator unavailable");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes) // unguessable, 22 chars
}

impl JobManager {
    pub fn new(settings: Settings) -> Self {
        Self {
            jobs: Arc::new(Mutex::new(Vec::new())),
            slots: Arc::new(Semaphore::new(settings.max_concurrent_jobs)),
            settings,
            history: None,
        }
    }

    /// Also save every finished job that has results to `history`.
    pub fn with_history(mut self, history: Option<Arc<History>>) -> Self {
        self.history = history;
        self
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Job>> {
        // A panic while holding the lock can't leave the list half-updated
        // (every update is a single assignment), so recover from poisoning.
        self.jobs.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queue a job. `make_run` builds the tool's future once a slot is free.
    pub fn submit<F>(&self, tool: &str, make_run: F) -> Result<JobView, String>
    where
        F: FnOnce(StopCheck) -> ToolFuture + Send + 'static,
    {
        let cancel = Arc::new(AtomicBool::new(false));
        let view = {
            let mut jobs = self.lock();
            prune(&mut jobs, &self.settings);
            if jobs.iter().filter(|j| j.view.status.active()).count()
                >= self.settings.max_active_jobs
            {
                return Err("Too many jobs in progress, try again shortly".into());
            }
            let view = JobView {
                id: new_id(),
                tool: tool.to_string(),
                status: Status::Queued,
                created_at: now(),
                started_at: None,
                finished_at: None,
                error: None,
                result: None,
            };
            jobs.push(Job {
                view: view.clone(),
                finished: None,
                cancel: cancel.clone(),
            });
            prune(&mut jobs, &self.settings);
            view
        };

        let (jobs, slots, id) = (self.jobs.clone(), self.slots.clone(), view.id.clone());
        let history = self.history.clone();
        let (timeout, max_result) = (self.settings.job_timeout, self.settings.max_result_bytes);
        // Tauri's runtime, so this works from both sync and async commands.
        tauri::async_runtime::spawn(async move {
            let Ok(_permit) = slots.acquire_owned().await else {
                return;
            };
            let update = |f: &mut dyn FnMut(&mut Job)| {
                let mut list = jobs.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(job) = list.iter_mut().find(|j| j.view.id == id) {
                    f(job);
                }
            };
            if cancel.load(Ordering::Relaxed) {
                return; // cancelled while queued; cancel() already marked it
            }
            update(&mut |j| {
                j.view.status = Status::Running;
                j.view.started_at = Some(now());
            });

            let deadline = Instant::now() + timeout;
            let stop_flag = cancel.clone();
            let should_stop: StopCheck =
                Arc::new(move || stop_flag.load(Ordering::Relaxed) || Instant::now() >= deadline);
            let outcome = make_run(should_stop).await;

            let (status, mut result, mut error) = match outcome {
                Ok(value)
                    if serde_json::to_vec(&value).map_or(usize::MAX, |v| v.len()) > max_result =>
                {
                    (Status::Failed, None, Some("Result too large".to_string()))
                }
                Ok(value) if cancel.load(Ordering::Relaxed) => {
                    (Status::Cancelled, Some(value), None)
                }
                Ok(value) if Instant::now() >= deadline => (
                    Status::Failed,
                    Some(value),
                    Some("Job hit the time limit; results are partial".to_string()),
                ),
                Ok(value) => (Status::Succeeded, Some(value), None),
                Err(message) => (Status::Failed, None, Some(message)),
            };
            let mut finished_view = None;
            update(&mut |j| {
                j.view.status = status;
                j.view.result = result.take();
                j.view.error = error.take();
                j.view.finished_at = Some(now());
                j.finished = Some(Instant::now());
                if history.is_some() && j.view.result.is_some() {
                    finished_view = Some(j.view.clone());
                }
            });
            if let (Some(history), Some(view)) = (history, finished_view) {
                // File writes happen off the async threads. A failed save only
                // loses the history entry, never the live result.
                let _ = tauri::async_runtime::spawn_blocking(move || history.record(&view)).await;
            }
        });
        Ok(view)
    }

    pub fn get(&self, id: &str) -> Option<JobView> {
        let mut jobs = self.lock();
        prune(&mut jobs, &self.settings);
        jobs.iter()
            .find(|j| j.view.id == id)
            .map(|j| j.view.clone())
    }

    pub fn list(&self, limit: usize) -> Vec<JobView> {
        let mut jobs = self.lock();
        prune(&mut jobs, &self.settings);
        jobs.iter()
            .rev()
            .take(limit)
            .map(|j| JobView {
                result: None,
                ..j.view.clone()
            })
            .collect()
    }

    pub fn cancel(&self, id: &str) -> Option<JobView> {
        let mut jobs = self.lock();
        let job = jobs.iter_mut().find(|j| j.view.id == id)?;
        job.cancel.store(true, Ordering::Relaxed);
        if job.view.status == Status::Queued {
            job.view.status = Status::Cancelled;
            job.view.finished_at = Some(now());
            job.finished = Some(Instant::now());
        }
        Some(JobView {
            result: None,
            ..job.view.clone()
        })
    }
}

fn prune(jobs: &mut Vec<Job>, settings: &Settings) {
    let ttl: Duration = settings.job_ttl;
    jobs.retain(|j| j.view.status.active() || j.finished.is_none_or(|f| f.elapsed() < ttl));
    // Over the cap: drop the oldest finished jobs. Active jobs are never
    // dropped, and max_active_jobs <= max_stored_jobs keeps this bounded.
    let mut excess = jobs.len().saturating_sub(settings.max_stored_jobs);
    jobs.retain(|j| {
        if excess > 0 && !j.view.status.active() {
            excess -= 1;
            false
        } else {
            true
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(f: impl FnOnce(&mut Settings)) -> Settings {
        let mut s = Settings::default();
        f(&mut s);
        s
    }

    fn quick(value: serde_json::Value) -> impl FnOnce(StopCheck) -> ToolFuture {
        move |_| Box::pin(async move { Ok(value) })
    }

    async fn settle(m: &JobManager) {
        for _ in 0..500 {
            if m.list(10_000).iter().all(|j| !j.status.active()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("jobs did not finish");
    }

    #[tokio::test]
    async fn finished_jobs_are_saved_to_history() {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("history-test-jobs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let history = Arc::new(History::open(dir.clone(), 1024 * 1024));
        let m = JobManager::new(Settings::default()).with_history(Some(history.clone()));
        let job = m
            .submit(
                "port-scanner",
                quick(serde_json::json!({"summary": {"target": "10.0.0.1", "open": 3}})),
            )
            .unwrap();
        // A failed job without results is not saved.
        m.submit("port-scanner", |_| {
            Box::pin(async { Err("boom".to_string()) })
        })
        .unwrap();
        settle(&m).await;
        for _ in 0..200 {
            if !history.list().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let saved = History::open(dir.clone(), 1024 * 1024).list();
        assert_eq!(saved.len(), 1);
        assert_eq!(
            (saved[0].id.as_str(), saved[0].label.as_str()),
            (job.id.as_str(), "10.0.0.1 · 3 open")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn store_is_bounded() {
        let m = JobManager::new(settings(|s| {
            s.max_stored_jobs = 5;
            s.max_active_jobs = 5;
        }));
        for _ in 0..50 {
            m.submit("t", quick(serde_json::json!({}))).unwrap();
            settle(&m).await;
        }
        assert!(m.list(10_000).len() <= 5);
    }

    #[tokio::test]
    async fn queue_limit() {
        let m = JobManager::new(settings(|s| {
            s.max_active_jobs = 2;
            s.max_concurrent_jobs = 1;
        }));
        let forever = || |_: StopCheck| -> ToolFuture { Box::pin(std::future::pending()) };
        m.submit("t", forever()).unwrap();
        m.submit("t", forever()).unwrap();
        assert!(m.submit("t", forever()).is_err());
    }

    #[tokio::test]
    async fn concurrency_limit() {
        let m = JobManager::new(settings(|s| s.max_concurrent_jobs = 2));
        let running = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peak = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for _ in 0..6 {
            let (running, peak) = (running.clone(), peak.clone());
            m.submit("t", move |_| -> ToolFuture {
                Box::pin(async move {
                    let n = running.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(n, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    running.fetch_sub(1, Ordering::SeqCst);
                    Ok(serde_json::json!({}))
                })
            })
            .unwrap();
        }
        settle(&m).await;
        assert_eq!(peak.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn oversized_result_dropped() {
        let m = JobManager::new(settings(|s| s.max_result_bytes = 100));
        let job = m
            .submit("t", quick(serde_json::json!({ "x": "y".repeat(1000) })))
            .unwrap();
        settle(&m).await;
        let got = m.get(&job.id).unwrap();
        assert_eq!(
            (got.status, got.result, got.error.as_deref()),
            (Status::Failed, None, Some("Result too large"))
        );
    }

    #[tokio::test]
    async fn cancel_queued_and_running() {
        let m = JobManager::new(settings(|s| s.max_concurrent_jobs = 1));
        let looping = || {
            |stop: StopCheck| -> ToolFuture {
                Box::pin(async move {
                    while !stop() {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    Ok(serde_json::json!({}))
                })
            }
        };
        let running = m.submit("t", looping()).unwrap();
        let queued = m.submit("t", looping()).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        m.cancel(&queued.id);
        m.cancel(&running.id);
        settle(&m).await;
        assert_eq!(m.get(&running.id).unwrap().status, Status::Cancelled);
        assert_eq!(m.get(&queued.id).unwrap().status, Status::Cancelled);
    }

    #[tokio::test]
    async fn timeout_marks_failed() {
        let m = JobManager::new(settings(|s| s.job_timeout = Duration::from_millis(50)));
        let job = m
            .submit("t", |stop: StopCheck| -> ToolFuture {
                Box::pin(async move {
                    while !stop() {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    Ok(serde_json::json!({}))
                })
            })
            .unwrap();
        settle(&m).await;
        let got = m.get(&job.id).unwrap();
        assert_eq!(got.status, Status::Failed);
        assert!(got.error.unwrap().contains("time limit"));
    }

    #[tokio::test]
    async fn ids_are_unguessable() {
        let m = JobManager::new(Settings::default());
        let ids: std::collections::HashSet<String> = (0..5)
            .map(|_| m.submit("t", quick(serde_json::json!({}))).unwrap().id)
            .collect();
        assert_eq!(ids.len(), 5);
        assert!(ids.iter().all(|id| id.len() == 22
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')));
    }
}
