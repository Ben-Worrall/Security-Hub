//! Offline intrusion detection: signature and behaviour rules run over a
//! capture file. Passwords seen in cleartext are reported but always masked.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

use base64::Engine;
use serde::Serialize;

use crate::pcap::{decode, dns_query, http_request, walk, L4, TCP_ACK, TCP_SYN};
use crate::text::clean_ascii;

const MAX_KEYS: usize = 50_000;
const MAX_ALERTS: usize = 200;

const PORT_SCAN_PORTS: usize = 20;
const SWEEP_HOSTS: usize = 10;
const SYN_FLOOD_PER_SEC: u32 = 100;
const DNS_LONG_NAME: usize = 100;
const DNS_LONG_LABEL: usize = 50;
const DNS_MANY_SUBDOMAINS: usize = 50;

const SUSPICIOUS_PORTS: &[(u16, &str)] = &[
    (4444, "Metasploit's default listener port"),
    (1337, "a port popular with backdoors"),
    (31337, "a classic backdoor port (Back Orifice)"),
    (6667, "IRC, often used for botnet command and control"),
    (5555, "Android debug bridge, often abused by malware"),
    (12345, "the NetBus trojan port"),
];

#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
}

#[derive(Serialize, Debug)]
pub struct Alert {
    pub rule: &'static str,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    pub source: Option<String>,
    pub target: Option<String>,
    pub first_seen: f64,
    pub count: u64,
}

#[derive(Serialize)]
pub struct Summary {
    pub packets: usize,
    pub format: &'static str,
    pub high: usize,
    pub medium: usize,
    pub warning: Option<String>,
    pub complete: bool,
}

#[derive(Serialize)]
pub struct Report {
    pub summary: Summary,
    pub alerts: Vec<Alert>,
    pub rules: Vec<&'static str>,
}

pub const RULES: [&str; 7] = [
    "Port scan (one source, many ports)",
    "Ping sweep (one source, many hosts)",
    "SYN flood (burst of connection attempts)",
    "ARP spoofing (IP claimed by a new MAC)",
    "Cleartext credentials (FTP, POP3, IMAP, HTTP Basic, Telnet)",
    "DNS tunnelling (long or numerous subdomains)",
    "Traffic to known backdoor ports",
];

/// Insert into a set unless it is already at the size cap.
fn add<T: std::hash::Hash + Eq>(set: &mut HashSet<T>, v: T) {
    if set.len() < MAX_KEYS {
        set.insert(v);
    }
}

fn mac(m: [u8; 6]) -> String {
    m.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Never show any part of a password, not even its length.
fn mask(secret: &str) -> &'static str {
    if secret.is_empty() {
        "(empty)"
    } else {
        "••••••••"
    }
}

#[derive(Default)]
struct State {
    // first-seen time per alert key, and repeat counts
    alerts: HashMap<String, Alert>,
    syn_targets: HashMap<IpAddr, (HashSet<(IpAddr, u16)>, f64)>,
    syn_acked: HashSet<(IpAddr, u16, IpAddr)>,
    echo_targets: HashMap<IpAddr, (HashSet<IpAddr>, f64)>,
    syn_bucket: HashMap<(IpAddr, u16, i64), u32>,
    arp_table: HashMap<Ipv4Addr, [u8; 6]>,
    dns_subdomains: HashMap<String, (HashSet<String>, f64, IpAddr)>,
    ftp_user: HashMap<(IpAddr, IpAddr), String>,
}

impl State {
    fn alert(&mut self, key: String, make: impl FnOnce() -> Alert) {
        if let Some(a) = self.alerts.get_mut(&key) {
            a.count += 1;
        } else if self.alerts.len() < MAX_ALERTS * 4 {
            self.alerts.insert(key, make());
        }
    }

    fn credential(
        &mut self,
        ts: f64,
        proto: &str,
        src: IpAddr,
        dst: IpAddr,
        user: &str,
        secret: &str,
    ) {
        let user = clean_ascii(user.as_bytes(), 64);
        let shown = mask(secret);
        self.alert(format!("cred|{proto}|{src}|{dst}|{user}"), || Alert {
            rule: "cleartext-credentials",
            severity: Severity::High,
            title: format!("{proto} login sent in cleartext"),
            detail: format!(
                "User \"{user}\" logged in with password {shown} (hidden here). Anyone on the network path can read it; use an encrypted protocol."
            ),
            source: Some(src.to_string()),
            target: Some(dst.to_string()),
            first_seen: ts,
            count: 1,
        });
    }
}

/// The part of a name that identifies the owner, e.g. "a.b.example.com" -> "example.com".
fn base_domain(name: &str) -> String {
    let labels: Vec<&str> = name.split('.').collect();
    let n = labels.len();
    if n <= 2 {
        return name.to_string();
    }
    let two_level = ["co", "com", "org", "net", "ac", "gov", "edu"].contains(&labels[n - 2])
        && labels[n - 1].len() == 2;
    let keep = if two_level { 3 } else { 2 };
    labels[n.saturating_sub(keep)..].join(".")
}

fn line_command<'a>(payload: &'a [u8], cmd: &str) -> Option<&'a str> {
    let text = std::str::from_utf8(payload.get(..payload.len().min(512))?).ok()?;
    let line = text.lines().next()?.trim_end();
    let (word, rest) = line.split_once(' ')?;
    word.eq_ignore_ascii_case(cmd).then_some(rest.trim())
}

pub fn detect(data: &[u8], stop: &dyn Fn() -> bool) -> Result<Report, String> {
    let mut st = State::default();

    let info = walk(data, stop, |frame| {
        let ts = frame.ts;
        let p = decode(frame.link_type, frame.data);

        if let (Some(arp), Some(_)) = (p.arp, p.src_mac) {
            // Replies and announcements bind an IP to a MAC.
            if arp.op == 2 || arp.sender_ip == arp.target_ip {
                match st.arp_table.get(&arp.sender_ip).copied() {
                    Some(old) if old != arp.sender_mac => {
                        let ip = arp.sender_ip;
                        st.alert(format!("arp|{ip}|{}", mac(arp.sender_mac)), || Alert {
                            rule: "arp-spoofing",
                            severity: Severity::High,
                            title: format!("{ip} moved to a different MAC address"),
                            detail: format!(
                                "{ip} was at {} and is now claimed by {}. This is how ARP spoofing (man-in-the-middle) looks, unless the device was replaced.",
                                mac(old),
                                mac(arp.sender_mac)
                            ),
                            source: Some(mac(arp.sender_mac)),
                            target: Some(ip.to_string()),
                            first_seen: ts,
                            count: 1,
                        });
                        st.arp_table.insert(ip, arp.sender_mac);
                    }
                    Some(_) => {}
                    None if st.arp_table.len() < MAX_KEYS => {
                        st.arp_table.insert(arp.sender_ip, arp.sender_mac);
                    }
                    None => {}
                }
            }
        }

        let Some((src, dst)) = p.ip else { return };
        match p.l4 {
            L4::Tcp {
                sport,
                dport,
                flags,
                payload,
            } => {
                if flags & TCP_SYN != 0 && flags & TCP_ACK == 0 {
                    let entry = st
                        .syn_targets
                        .entry(src)
                        .or_insert_with(|| (HashSet::new(), ts));
                    add(&mut entry.0, (dst, dport));
                    let bucket = st
                        .syn_bucket
                        .entry((dst, dport, ts.floor() as i64))
                        .or_insert(0);
                    *bucket += 1;
                    if *bucket == SYN_FLOOD_PER_SEC {
                        st.alert(format!("synflood|{dst}|{dport}"), || Alert {
                            rule: "syn-flood",
                            severity: Severity::High,
                            title: format!("SYN flood against {dst}:{dport}"),
                            detail: format!(
                                "{SYN_FLOOD_PER_SEC}+ connection attempts to {dst}:{dport} within one second. A denial-of-service pattern."
                            ),
                            source: None,
                            target: Some(format!("{dst}:{dport}")),
                            first_seen: ts,
                            count: 1,
                        });
                    }
                    if st.syn_bucket.len() > MAX_KEYS {
                        st.syn_bucket.clear(); // old buckets only matter for one second
                    }
                } else if flags & TCP_SYN != 0 && st.syn_acked.len() < MAX_KEYS {
                    // SYN-ACK: the port answered, so the attempt was a real connection.
                    st.syn_acked.insert((src, sport, dst));
                }

                if let Some(&(_, why)) = SUSPICIOUS_PORTS.iter().find(|(p, _)| *p == dport) {
                    if flags & TCP_SYN != 0 && flags & TCP_ACK == 0 {
                        st.alert(format!("port|{src}|{dst}|{dport}"), || Alert {
                            rule: "suspicious-port",
                            severity: Severity::Medium,
                            title: format!("Connection to port {dport}"),
                            detail: format!("{src} connected to {dst}:{dport}, {why}."),
                            source: Some(src.to_string()),
                            target: Some(format!("{dst}:{dport}")),
                            first_seen: ts,
                            count: 1,
                        });
                    }
                }

                if payload.is_empty() {
                    if dport == 23 && flags & TCP_SYN != 0 && flags & TCP_ACK == 0 {
                        st.alert(format!("telnet|{src}|{dst}"), || Alert {
                            rule: "cleartext-credentials",
                            severity: Severity::Medium,
                            title: "Telnet session".into(),
                            detail: format!("{src} opened a Telnet session to {dst}. Telnet sends everything, including the login, in cleartext; use SSH."),
                            source: Some(src.to_string()),
                            target: Some(dst.to_string()),
                            first_seen: ts,
                            count: 1,
                        });
                    }
                    return;
                }
                match dport {
                    21 | 110 => {
                        let proto = if dport == 21 { "FTP" } else { "POP3" };
                        if let Some(user) = line_command(payload, "USER") {
                            if st.ftp_user.len() < MAX_KEYS {
                                st.ftp_user.insert((src, dst), user.to_string());
                            }
                        } else if let Some(pass) = line_command(payload, "PASS") {
                            let user = st
                                .ftp_user
                                .remove(&(src, dst))
                                .unwrap_or_else(|| "?".into());
                            st.credential(ts, proto, src, dst, &user, pass);
                        }
                    }
                    143 => {
                        if let Some(rest) = std::str::from_utf8(&payload[..payload.len().min(512)])
                            .ok()
                            .and_then(|t| t.lines().next())
                            .and_then(|l| l.split_once(' '))
                            .and_then(|(_, r)| line_command(r.as_bytes(), "LOGIN"))
                        {
                            let mut parts = rest.split_whitespace();
                            let user = parts.next().unwrap_or("?").trim_matches('"').to_string();
                            let pass = parts.next().unwrap_or("").trim_matches('"').to_string();
                            st.credential(ts, "IMAP", src, dst, &user, &pass);
                        }
                    }
                    _ => {
                        if let Some(req) = http_request(payload) {
                            if let Some(b64) = req.basic_auth {
                                let decoded = base64::engine::general_purpose::STANDARD
                                    .decode(b64.as_bytes())
                                    .ok()
                                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                                    .unwrap_or_default();
                                let (user, pass) = decoded.split_once(':').unwrap_or(("?", ""));
                                st.credential(ts, "HTTP Basic auth", src, dst, user, pass);
                            }
                        }
                    }
                }
            }
            L4::Udp {
                dport: 53, payload, ..
            } => {
                let Some(name) = dns_query(payload) else {
                    return;
                };
                let longest = name.split('.').map(str::len).max().unwrap_or(0);
                if name.len() >= DNS_LONG_NAME || longest >= DNS_LONG_LABEL {
                    let base = base_domain(&name);
                    st.alert(format!("dnslong|{src}|{base}"), || Alert {
                        rule: "dns-tunnelling",
                        severity: Severity::Medium,
                        title: format!("Unusually long DNS name under {base}"),
                        detail: format!(
                            "{src} looked up a {}-character name. Very long names can carry data out of a network (DNS tunnelling).",
                            name.len()
                        ),
                        source: Some(src.to_string()),
                        target: Some(base.clone()),
                        first_seen: ts,
                        count: 1,
                    });
                }
                let base = base_domain(&name);
                if base != name && st.dns_subdomains.len() < MAX_KEYS {
                    let entry = st
                        .dns_subdomains
                        .entry(base)
                        .or_insert_with(|| (HashSet::new(), ts, src));
                    add(&mut entry.0, name);
                }
            }
            L4::Icmp { kind: 8, v6: false }
            | L4::Icmp {
                kind: 128,
                v6: true,
            } => {
                let entry = st
                    .echo_targets
                    .entry(src)
                    .or_insert_with(|| (HashSet::new(), ts));
                add(&mut entry.0, dst);
            }
            _ => {}
        }
        if st.syn_targets.len() > MAX_KEYS || st.echo_targets.len() > MAX_KEYS {
            // A capture this varied is not a single scanner; stop growing.
            st.syn_targets.retain(|_, (s, _)| s.len() > 1);
            st.echo_targets.retain(|_, (s, _)| s.len() > 1);
        }
    })?;

    // Behaviour rules that need the whole capture.
    let syn_targets = std::mem::take(&mut st.syn_targets);
    for (src, (targets, first)) in syn_targets {
        let ports: HashSet<u16> = targets.iter().map(|(_, p)| *p).collect();
        if ports.len() < PORT_SCAN_PORTS {
            continue;
        }
        let hosts: HashSet<IpAddr> = targets.iter().map(|(h, _)| *h).collect();
        let open = targets
            .iter()
            .filter(|(h, p)| st.syn_acked.contains(&(*h, *p, src)))
            .count();
        let target = if hosts.len() == 1 {
            hosts.iter().next().map(ToString::to_string)
        } else {
            Some(format!("{} hosts", hosts.len()))
        };
        st.alert(format!("scan|{src}"), || Alert {
            rule: "port-scan",
            severity: Severity::High,
            title: format!("Port scan from {src}"),
            detail: format!(
                "{src} tried {} ports on {} host(s); {open} answered. Many connection attempts to different ports is what a port scanner does.",
                ports.len(),
                hosts.len()
            ),
            source: Some(src.to_string()),
            target,
            first_seen: first,
            count: targets.len() as u64,
        });
    }
    let echo_targets = std::mem::take(&mut st.echo_targets);
    for (src, (hosts, first)) in echo_targets {
        if hosts.len() >= SWEEP_HOSTS {
            st.alert(format!("sweep|{src}"), || Alert {
                rule: "ping-sweep",
                severity: Severity::Medium,
                title: format!("Ping sweep from {src}"),
                detail: format!("{src} pinged {} different hosts, which is how attackers map which machines are up.", hosts.len()),
                source: Some(src.to_string()),
                target: Some(format!("{} hosts", hosts.len())),
                first_seen: first,
                count: hosts.len() as u64,
            });
        }
    }
    let dns_subdomains = std::mem::take(&mut st.dns_subdomains);
    for (base, (names, first, src)) in dns_subdomains {
        if names.len() >= DNS_MANY_SUBDOMAINS {
            st.alert(format!("dnsmany|{base}"), || Alert {
                rule: "dns-tunnelling",
                severity: Severity::Medium,
                title: format!("{} different subdomains of {base}", names.len()),
                detail: format!(
                    "Lookups of many unique names under one domain can be data leaving the network over DNS (first seen from {src})."
                ),
                source: Some(src.to_string()),
                target: Some(base.clone()),
                first_seen: first,
                count: names.len() as u64,
            });
        }
    }

    let mut alerts: Vec<Alert> = st.alerts.into_values().collect();
    alerts.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.first_seen.total_cmp(&b.first_seen))
            .then_with(|| a.title.cmp(&b.title))
    });
    alerts.truncate(MAX_ALERTS);
    let by = |s| alerts.iter().filter(|a| a.severity == s).count();
    Ok(Report {
        summary: Summary {
            packets: info.packets,
            format: info.format,
            high: by(Severity::High),
            medium: by(Severity::Medium),
            warning: info.warning,
            complete: !info.stopped,
        },
        alerts,
        rules: RULES.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap::tests::*;

    fn arp_reply(mac: [u8; 6], ip: [u8; 4]) -> Vec<u8> {
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&mac);
        f.extend_from_slice(&[0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 2]);
        f.extend_from_slice(&mac);
        f.extend_from_slice(&ip);
        f.extend_from_slice(&[0; 6]);
        f.extend_from_slice(&[10, 0, 0, 99]);
        f
    }

    fn rules(r: &Report) -> Vec<&str> {
        r.alerts.iter().map(|a| a.rule).collect()
    }

    #[test]
    fn detects_port_scan_and_sweep() {
        let mut frames: Vec<Vec<u8>> = (1..=40)
            .map(|port| {
                eth_ipv4(
                    [10, 0, 0, 66],
                    [10, 0, 0, 1],
                    6,
                    &tcp(40000, port, TCP_SYN, b""),
                )
            })
            .collect();
        for host in 1..=12 {
            frames.push(eth_ipv4(
                [10, 0, 0, 66],
                [10, 0, 0, host],
                1,
                &[8, 0, 0, 0, 0, 0, 0, 0],
            ));
        }
        let r = detect(&pcap_file(&frames), &|| false).unwrap();
        assert!(rules(&r).contains(&"port-scan"), "{:?}", r.alerts);
        assert!(rules(&r).contains(&"ping-sweep"));
        assert_eq!(r.summary.high, 1);
    }

    #[test]
    fn detects_arp_spoofing() {
        let r = detect(
            &pcap_file(&[
                arp_reply([2, 0, 0, 0, 0, 1], [10, 0, 0, 1]),
                arp_reply([2, 0, 0, 0, 0, 2], [10, 0, 0, 1]),
            ]),
            &|| false,
        )
        .unwrap();
        assert_eq!(rules(&r), vec!["arp-spoofing"]);
    }

    #[test]
    fn masks_cleartext_passwords() {
        let r = detect(
            &pcap_file(&[
                eth_ipv4(
                    [10, 0, 0, 5],
                    [10, 0, 0, 21],
                    6,
                    &tcp(5000, 21, 0x18, b"USER alice\r\n"),
                ),
                eth_ipv4(
                    [10, 0, 0, 5],
                    [10, 0, 0, 21],
                    6,
                    &tcp(5000, 21, 0x18, b"PASS hunter2secret\r\n"),
                ),
                eth_ipv4(
                    [10, 0, 0, 5],
                    [10, 0, 0, 80],
                    6,
                    &tcp(
                        5001,
                        80,
                        0x18,
                        b"GET / HTTP/1.1\r\nAuthorization: Basic YWRtaW46c2VjcmV0\r\n\r\n",
                    ),
                ),
            ]),
            &|| false,
        )
        .unwrap();
        let text = serde_json::to_string(&r.alerts).unwrap();
        assert!(text.contains("alice") && text.contains("admin"));
        assert!(
            !text.contains("hunter2") && !text.contains("secret"),
            "{text}"
        );
        assert_eq!(r.summary.high, 2);
    }

    #[test]
    fn detects_dns_tunnelling() {
        let long = format!("{}.exfil.example.com", "a".repeat(60));
        let mut frames = vec![eth_ipv4(
            [10, 0, 0, 5],
            [10, 0, 0, 1],
            17,
            &udp(4000, 53, &dns_q(&long)),
        )];
        for i in 0..60 {
            frames.push(eth_ipv4(
                [10, 0, 0, 5],
                [10, 0, 0, 1],
                17,
                &udp(4000, 53, &dns_q(&format!("x{i}.tunnel.example.org"))),
            ));
        }
        let r = detect(&pcap_file(&frames), &|| false).unwrap();
        assert_eq!(rules(&r), vec!["dns-tunnelling", "dns-tunnelling"]);
    }

    #[test]
    fn quiet_traffic_has_no_alerts() {
        let frames: Vec<Vec<u8>> = (0..30)
            .map(|_| {
                eth_ipv4(
                    [10, 0, 0, 5],
                    [10, 0, 0, 1],
                    17,
                    &udp(4000, 53, &dns_q("example.com")),
                )
            })
            .collect();
        assert!(detect(&pcap_file(&frames), &|| false)
            .unwrap()
            .alerts
            .is_empty());
    }

    #[test]
    fn helpers() {
        assert_eq!(base_domain("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(base_domain("x.example.com"), "example.com");
        assert_eq!(mask("hunter2"), mask("x"));
        assert_eq!(mask(""), "(empty)");
    }
}
