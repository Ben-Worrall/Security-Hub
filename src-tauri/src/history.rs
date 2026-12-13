//! Saved results, so past runs survive a restart and scans can be compared.
//!
//! Stored in the app's own data folder: `index.json` (a short list of
//! entries) plus one `<id>.json` per result. Everything read back is treated
//! as untrusted, since any program on the computer could edit these files:
//! sizes are capped, ids must match the app's own id format (so a tampered
//! index can't point at other files), unknown tools are dropped, and a broken
//! file is ignored instead of crashing the app.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::jobs::{valid_id, JobView, Status};

/// Oldest entries (and their files) are deleted beyond this.
pub const MAX_ENTRIES: usize = 200;
const MAX_INDEX_BYTES: u64 = 1024 * 1024;
const MAX_LABEL_CHARS: usize = 120;
const ORPHAN_MIN_AGE: Duration = Duration::from_secs(600);
const TOOLS: [&str; 5] = [
    "port-scanner",
    "vuln-scanner",
    "pcap-analyzer",
    "intrusion-detector",
    "phishing-analyzer",
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub id: String,
    pub tool: String,
    pub status: Status,
    pub created_at: f64,
    pub finished_at: Option<f64>,
    /// One line to recognise the run by, e.g. the target or the email subject.
    pub label: String,
}

impl Entry {
    fn is_valid(&self) -> bool {
        valid_id(&self.id)
            && TOOLS.contains(&self.tool.as_str())
            && self.label.chars().count() <= MAX_LABEL_CHARS
    }
}

pub struct History {
    dir: PathBuf,
    index: Mutex<Vec<Entry>>, // oldest first
    max_result_bytes: u64,
}

/// Read a file only if it is no larger than `max` bytes.
fn read_capped(path: &Path, max: u64) -> Option<Vec<u8>> {
    let file = fs::File::open(path).ok()?;
    if file.metadata().ok()?.len() > max {
        return None;
    }
    let mut buf = Vec::new();
    // `take` also covers a file that grows after the size check.
    file.take(max + 1).read_to_end(&mut buf).ok()?;
    (buf.len() as u64 <= max).then_some(buf)
}

/// Write to a temporary file first, then rename it into place, so a crash
/// mid-write never leaves a half-written file.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

/// Delete result files the index doesn't list (left by a crash, a damaged
/// index, or entries dropped over the limit) and leftover temporary files,
/// so disk use can't grow without bound. Only `.json` and `.tmp` files
/// directly in the history folder are touched, and only once they are
/// `min_age` old, so a second copy of the app running at the same time
/// can't lose a result it is still saving.
fn remove_orphans(dir: &Path, index: &[Entry], min_age: Duration) {
    let Ok(listing) = fs::read_dir(dir) else {
        return;
    };
    let keep: std::collections::HashSet<&str> = index.iter().map(|e| e.id.as_str()).collect();
    for item in listing.flatten().take(10_000) {
        let name = item.file_name();
        let Some(name) = name.to_str() else { continue };
        let orphan = match name.rsplit_once('.') {
            Some((_, "tmp")) => true,
            Some((stem, "json")) => name != "index.json" && !keep.contains(stem),
            _ => false,
        };
        // file_type doesn't follow links; removing a link never touches its target.
        let is_dir = item.file_type().is_ok_and(|t| t.is_dir());
        let old_enough = item
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age >= min_age);
        if orphan && !is_dir && old_enough {
            let _ = fs::remove_file(item.path());
        }
    }
}

fn short(text: &str) -> String {
    // `clean` may add an ellipsis after the limit, hence the - 1.
    crate::text::clean(text, MAX_LABEL_CHARS - 1)
}

/// A one-line description of a result, for the history list.
pub fn label(tool: &str, result: &Value) -> String {
    let sum = result.get("summary").unwrap_or(&Value::Null);
    let str_of = |k: &str| sum.get(k).and_then(Value::as_str).unwrap_or("");
    let num = |k: &str| sum.get(k).and_then(Value::as_u64).unwrap_or(0);
    let text = match tool {
        "port-scanner" => format!("{} · {} open", str_of("target"), num("open")),
        "vuln-scanner" => format!("{} · {} risk", str_of("target"), str_of("risk")),
        "pcap-analyzer" => format!("{} packets", num("packets")),
        "intrusion-detector" => format!(
            "{} packets · {} high, {} medium",
            num("packets"),
            num("high"),
            num("medium")
        ),
        "phishing-analyzer" => format!("{} · {}", str_of("verdict"), str_of("subject")),
        _ => String::new(),
    };
    short(&text)
}

impl History {
    /// Open (or start) the history in `dir`. A missing or broken index just
    /// means an empty history.
    pub fn open(dir: PathBuf, max_result_bytes: usize) -> Self {
        // Entries are read one by one, so a single bad entry is dropped
        // instead of hiding the whole history.
        let raw: Vec<Value> = read_capped(&dir.join("index.json"), MAX_INDEX_BYTES)
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let mut index: Vec<Entry> = raw
            .into_iter()
            .filter_map(|v| Entry::deserialize(v).ok())
            .filter(Entry::is_valid)
            .collect();
        let mut seen = std::collections::HashSet::new();
        index.retain(|e| seen.insert(e.id.clone()));
        let start = index.len().saturating_sub(MAX_ENTRIES);
        index.drain(..start);
        remove_orphans(&dir, &index, ORPHAN_MIN_AGE);
        Self {
            dir,
            index: Mutex::new(index),
            max_result_bytes: max_result_bytes as u64,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Entry>> {
        self.index.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The id has already been checked, so this stays inside `dir`.
    fn result_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    fn save_index(&self, index: &[Entry]) -> Result<(), String> {
        let bytes = serde_json::to_vec(index).map_err(|_| "Could not encode history")?;
        write_atomic(&self.dir.join("index.json"), &bytes)
            .map_err(|_| "Could not save history".to_string())
    }

    /// Save a finished job that has results.
    pub fn record(&self, job: &JobView) -> Result<(), String> {
        let result = job.result.as_ref().ok_or("No result to save")?;
        if !valid_id(&job.id) || !TOOLS.contains(&job.tool.as_str()) {
            return Err("Not saved".into());
        }
        let entry = Entry {
            id: job.id.clone(),
            tool: job.tool.clone(),
            status: job.status,
            created_at: job.created_at,
            finished_at: job.finished_at,
            label: label(&job.tool, result),
        };
        let bytes = serde_json::to_vec(result).map_err(|_| "Could not encode result")?;
        if bytes.len() as u64 > self.max_result_bytes {
            return Err("Result too large to save".into());
        }
        let mut index = self.lock();
        fs::create_dir_all(&self.dir).map_err(|_| "Could not create history folder")?;
        write_atomic(&self.result_path(&entry.id), &bytes).map_err(|_| "Could not save result")?;
        index.retain(|e| e.id != entry.id);
        index.push(entry);
        while index.len() > MAX_ENTRIES {
            let old = index.remove(0);
            let _ = fs::remove_file(self.result_path(&old.id));
        }
        self.save_index(&index)
    }

    /// Newest first.
    pub fn list(&self) -> Vec<Entry> {
        self.lock().iter().rev().cloned().collect()
    }

    /// A saved run with its result, in the same shape as a live job.
    pub fn get(&self, id: &str) -> Option<JobView> {
        let entry = self.lock().iter().find(|e| e.id == id).cloned()?;
        let bytes = read_capped(&self.result_path(&entry.id), self.max_result_bytes)?;
        let result: Value = serde_json::from_slice(&bytes).ok()?;
        if !result.is_object() {
            return None;
        }
        Some(JobView {
            id: entry.id,
            tool: entry.tool,
            status: entry.status,
            created_at: entry.created_at,
            started_at: None,
            finished_at: entry.finished_at,
            error: None,
            result: Some(result),
        })
    }

    pub fn delete(&self, id: &str) -> Result<(), String> {
        let mut index = self.lock();
        let before = index.len();
        index.retain(|e| e.id != id);
        if index.len() == before {
            return Err("Not found in history".into());
        }
        let _ = fs::remove_file(self.result_path(id));
        self.save_index(&index)
    }

    pub fn clear(&self) -> Result<(), String> {
        let mut index = self.lock();
        for e in index.drain(..) {
            let _ = fs::remove_file(self.result_path(&e.id));
        }
        self.save_index(&index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn test_dir(name: &str) -> PathBuf {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("history-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn job(n: u32) -> JobView {
        JobView {
            id: format!("job-id-number-{n:08}"),
            tool: "port-scanner".into(),
            status: Status::Succeeded,
            created_at: f64::from(n),
            started_at: None,
            finished_at: Some(f64::from(n) + 1.0),
            error: None,
            result: Some(json!({"summary": {"target": "10.0.0.1", "open": n}, "open_ports": []})),
        }
    }

    #[test]
    fn saves_reloads_deletes_and_clears() {
        let dir = test_dir("basic");
        let h = History::open(dir.clone(), 1024 * 1024);
        h.record(&job(1)).unwrap();
        h.record(&job(2)).unwrap();
        assert_eq!(h.list()[0].label, "10.0.0.1 · 2 open");

        // A new instance (an app restart) sees the same history.
        let h = History::open(dir.clone(), 1024 * 1024);
        assert_eq!(h.list().len(), 2);
        let got = h.get(&job(1).id).unwrap();
        assert_eq!(got.result, job(1).result);

        h.delete(&job(1).id).unwrap();
        assert!(h.get(&job(1).id).is_none());
        assert!(!dir.join(format!("{}.json", job(1).id)).exists());
        assert!(h.delete("job-id-number-99999999").is_err());

        h.clear().unwrap();
        assert!(h.list().is_empty());
        assert!(!dir.join(format!("{}.json", job(2).id)).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn keeps_only_the_newest_entries() {
        let dir = test_dir("limit");
        let h = History::open(dir.clone(), 1024 * 1024);
        for n in 0..(MAX_ENTRIES as u32 + 5) {
            h.record(&job(n)).unwrap();
        }
        assert_eq!(h.list().len(), MAX_ENTRIES);
        assert!(h.get(&job(0).id).is_none());
        assert!(!dir.join(format!("{}.json", job(0).id)).exists());
        let files = fs::read_dir(&dir).unwrap().count();
        assert_eq!(files, MAX_ENTRIES + 1); // results + index
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_files_are_ignored() {
        let dir = test_dir("tamper");
        fs::create_dir_all(&dir).unwrap();
        let outside = dir.parent().unwrap().join("outside.json");
        fs::write(&outside, r#"{"secret": 1}"#).unwrap();
        let bad = json!([
            {"id": "../outside", "tool": "port-scanner", "status": "succeeded", "created_at": 1.0, "finished_at": null, "label": "x"},
            {"id": "job-id-number-00000001", "tool": "rm -rf", "status": "succeeded", "created_at": 1.0, "finished_at": null, "label": "x"},
            {"id": "job-id-number-00000002", "tool": "port-scanner", "status": "succeeded", "created_at": 1.0, "finished_at": null, "label": "x", "extra": 1},
            {"id": "job-id-number-00000003", "tool": "port-scanner", "status": "succeeded", "created_at": 1.0, "finished_at": null, "label": "ok"}
        ]);
        fs::write(dir.join("index.json"), bad.to_string()).unwrap();
        // Bad entries are dropped one by one; the good one survives.
        let ids: Vec<String> = History::open(dir.clone(), 1024)
            .list()
            .into_iter()
            .map(|e| e.id)
            .collect();
        assert_eq!(ids, ["job-id-number-00000003"]);

        let only_bad_ids = json!([
            {"id": "../outside", "tool": "port-scanner", "status": "succeeded", "created_at": 1.0, "finished_at": null, "label": "x"},
            {"id": "job-id-number-00000003", "tool": "port-scanner", "status": "succeeded", "created_at": 1.0, "finished_at": null, "label": "ok"}
        ]);
        fs::write(dir.join("index.json"), only_bad_ids.to_string()).unwrap();
        let h = History::open(dir.clone(), 1024);
        assert_eq!(h.list().len(), 1);
        assert!(h.get("../outside").is_none());

        // Oversized, broken or non-object result files are not loaded.
        let p = dir.join("job-id-number-00000003.json");
        fs::write(&p, "x".repeat(2000)).unwrap();
        assert!(h.get("job-id-number-00000003").is_none());
        fs::write(&p, "not json").unwrap();
        assert!(h.get("job-id-number-00000003").is_none());
        fs::write(&p, "[1,2]").unwrap();
        assert!(h.get("job-id-number-00000003").is_none());

        fs::write(dir.join("index.json"), "garbage").unwrap();
        assert!(History::open(dir.clone(), 1024).list().is_empty());
        let _ = fs::remove_file(outside);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn orphaned_files_are_cleaned_up() {
        let dir = test_dir("orphans");
        let h = History::open(dir.clone(), 1024 * 1024);
        h.record(&job(1)).unwrap();
        let kept = dir.join(format!("{}.json", job(1).id));
        let orphan = dir.join("job-id-number-00000009.json");
        let tmp = dir.join("index.tmp");
        let unrelated = dir.join("notes.txt");
        let subdir = dir.join("folder.json");
        for p in [&orphan, &tmp, &unrelated] {
            fs::write(p, "x").unwrap();
        }
        fs::create_dir(&subdir).unwrap();

        // Fresh files are left alone (another copy of the app may be saving them).
        let h = History::open(dir.clone(), 1024 * 1024);
        assert_eq!(h.list().len(), 1);
        assert!(orphan.exists() && tmp.exists());

        remove_orphans(&dir, &h.list(), Duration::ZERO);
        assert!(kept.exists() && unrelated.exists() && subdir.exists());
        assert!(!orphan.exists() && !tmp.exists());

        // With a damaged index, the unlisted results are cleaned up too.
        remove_orphans(&dir, &[], Duration::ZERO);
        assert!(!kept.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn labels_are_short_and_clean() {
        let email = json!({"summary": {"verdict": "Suspicious", "subject": format!("Pay now\u{202e}{}", "x".repeat(300))}});
        let l = label("phishing-analyzer", &email);
        assert!(l.starts_with("Suspicious · Pay now"));
        assert!(l.chars().count() <= MAX_LABEL_CHARS);
        assert!(!l.contains('\u{202e}'));
        assert_eq!(
            label(
                "intrusion-detector",
                &json!({"summary": {"packets": 5, "high": 1, "medium": 0}})
            ),
            "5 packets · 1 high, 0 medium"
        );
    }
}
