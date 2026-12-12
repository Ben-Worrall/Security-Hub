//! Compare two saved scans of the same kind: which ports opened or closed,
//! which services changed, and (for vulnerability scans) which findings are
//! new or fixed. Inputs are stored results, read leniently: a missing field
//! counts as empty rather than an error.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Port {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub banner: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub host: String,
    pub port: u16,
    pub severity: String,
    pub title: String,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Changed {
    pub before: Port,
    pub after: Port,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Diff {
    pub opened: Vec<Port>,
    pub closed: Vec<Port>,
    pub changed: Vec<Changed>,
    pub unchanged: usize,
    pub new_findings: Vec<Finding>,
    pub fixed_findings: Vec<Finding>,
    /// False if either scan stopped early, so "closed" may just be "not reached".
    pub both_complete: bool,
    pub same_target: bool,
}

/// Sort key: IP numerically, then port. Unparseable hosts sort first.
fn key(host: &str, port: u16) -> (u32, String, u16) {
    let ip = host.parse::<Ipv4Addr>().map(u32::from).unwrap_or(0);
    (ip, host.to_string(), port)
}

fn list<T: for<'de> Deserialize<'de>>(result: &Value, field: &str) -> Vec<T> {
    result
        .get(field)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|v| T::deserialize(v).ok())
                .collect()
        })
        .unwrap_or_default()
}

fn summary_bool(result: &Value, field: &str) -> bool {
    result
        .pointer(&format!("/summary/{field}"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn summary_str<'a>(result: &'a Value, field: &str) -> &'a str {
    result
        .pointer(&format!("/summary/{field}"))
        .and_then(Value::as_str)
        .unwrap_or("")
}

pub fn compare(old: &Value, new: &Value) -> Diff {
    let ports = |r: &Value| -> BTreeMap<(u32, String, u16), Port> {
        list::<Port>(r, "open_ports")
            .into_iter()
            .map(|p| (key(&p.host, p.port), p))
            .collect()
    };
    let (before, after) = (ports(old), ports(new));
    let mut diff = Diff {
        opened: Vec::new(),
        closed: Vec::new(),
        changed: Vec::new(),
        unchanged: 0,
        new_findings: Vec::new(),
        fixed_findings: Vec::new(),
        both_complete: summary_bool(old, "complete") && summary_bool(new, "complete"),
        same_target: summary_str(old, "target") == summary_str(new, "target"),
    };
    for (k, p) in &after {
        match before.get(k) {
            None => diff.opened.push(p.clone()),
            Some(b) if b.service != p.service || b.banner != p.banner => {
                diff.changed.push(Changed {
                    before: b.clone(),
                    after: p.clone(),
                });
            }
            Some(_) => diff.unchanged += 1,
        }
    }
    diff.closed = before
        .iter()
        .filter(|(k, _)| !after.contains_key(*k))
        .map(|(_, p)| p.clone())
        .collect();

    let findings = |r: &Value| -> BTreeMap<(u32, String, u16, String), Finding> {
        list::<Finding>(r, "findings")
            .into_iter()
            .map(|f| {
                let (ip, host, port) = key(&f.host, f.port);
                ((ip, host, port, f.title.clone()), f)
            })
            .collect()
    };
    let (old_f, new_f) = (findings(old), findings(new));
    diff.new_findings = new_f
        .iter()
        .filter(|(k, _)| !old_f.contains_key(*k))
        .map(|(_, f)| f.clone())
        .collect();
    diff.fixed_findings = old_f
        .iter()
        .filter(|(k, _)| !new_f.contains_key(*k))
        .map(|(_, f)| f.clone())
        .collect();
    diff
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn port(host: &str, port: u16, banner: Option<&str>) -> Value {
        json!({"host": host, "port": port, "service": "ssh", "banner": banner})
    }

    #[test]
    fn finds_opened_closed_changed_and_findings() {
        let old = json!({
            "summary": {"complete": true, "target": "10.0.0.0/30"},
            "open_ports": [port("10.0.0.1", 22, Some("OpenSSH_8.9")), port("10.0.0.1", 80, None), port("10.0.0.2", 443, None)],
            "findings": [
                {"host": "10.0.0.1", "port": 22, "severity": "high", "title": "Old SSH", "description": "x"},
                {"host": "10.0.0.2", "port": 443, "severity": "low", "title": "Missing header"}
            ]
        });
        let new = json!({
            "summary": {"complete": true, "target": "10.0.0.0/30"},
            "open_ports": [port("10.0.0.1", 22, Some("OpenSSH_9.8")), port("10.0.0.2", 443, None), port("10.0.0.2", 3389, None)],
            "findings": [
                {"host": "10.0.0.2", "port": 443, "severity": "low", "title": "Missing header"},
                {"host": "10.0.0.2", "port": 3389, "severity": "medium", "title": "RDP exposed"}
            ]
        });
        let d = compare(&old, &new);
        assert_eq!(d.opened.iter().map(|p| p.port).collect::<Vec<_>>(), [3389]);
        assert_eq!(d.closed.iter().map(|p| p.port).collect::<Vec<_>>(), [80]);
        assert_eq!(d.changed.len(), 1);
        assert_eq!(d.changed[0].after.banner.as_deref(), Some("OpenSSH_9.8"));
        assert_eq!(d.unchanged, 1);
        assert_eq!(d.new_findings[0].title, "RDP exposed");
        assert_eq!(d.fixed_findings[0].title, "Old SSH");
        assert!(d.both_complete && d.same_target);
    }

    #[test]
    fn tolerates_missing_or_odd_fields() {
        let d = compare(
            &json!({}),
            &json!({"open_ports": [1, "x", {"host": "a"}, port("1.2.3.4", 22, None)]}),
        );
        assert_eq!(d.opened.len(), 1);
        assert!(!d.both_complete);
        assert!(d.closed.is_empty() && d.new_findings.is_empty());
        let d = compare(&json!(null), &json!([1, 2]));
        assert_eq!(d.unchanged, 0);
    }

    #[test]
    fn ports_sort_numerically() {
        let new = json!({"open_ports": [port("10.0.0.10", 22, None), port("10.0.0.9", 22, None), port("10.0.0.9", 21, None)]});
        let d = compare(&json!({}), &new);
        let order: Vec<_> = d
            .opened
            .iter()
            .map(|p| format!("{}:{}", p.host, p.port))
            .collect();
        assert_eq!(order, ["10.0.0.9:21", "10.0.0.9:22", "10.0.0.10:22"]);
    }
}
