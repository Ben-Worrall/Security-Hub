//! PCAP analyzer: a traffic summary of a capture file.

use std::collections::HashMap;
use std::net::IpAddr;

use serde::Serialize;

use crate::pcap::{decode, dns_query, http_request, tls_sni, walk, L4};

/// Distinct keys tracked per table, so a huge capture cannot exhaust memory.
const MAX_KEYS: usize = 50_000;
const TOP: usize = 15;
const TOP_NAMES: usize = 50;

#[derive(Serialize)]
pub struct Summary {
    pub format: &'static str,
    pub link_types: Vec<String>,
    pub packets: usize,
    pub bytes: u64,
    pub start: Option<f64>,
    pub end: Option<f64>,
    pub duration_s: f64,
    pub warning: Option<String>,
    pub complete: bool,
}

#[derive(Serialize)]
pub struct Count {
    pub name: String,
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Serialize)]
pub struct Conversation {
    pub a: String,
    pub b: String,
    pub protocol: String,
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Serialize)]
pub struct Named {
    pub name: String,
    pub count: u64,
}

#[derive(Serialize)]
pub struct Analysis {
    pub summary: Summary,
    pub protocols: Vec<Count>,
    pub top_talkers: Vec<Count>,
    pub conversations: Vec<Conversation>,
    pub top_ports: Vec<Count>,
    pub dns_queries: Vec<Named>,
    pub tls_servers: Vec<Named>,
    pub http_requests: Vec<Named>,
}

#[derive(Default, Clone, Copy)]
struct Tally {
    packets: u64,
    bytes: u64,
}

fn bump<K: std::hash::Hash + Eq>(map: &mut HashMap<K, Tally>, key: K, bytes: u64) {
    let len = map.len();
    if let Some(t) = map.get_mut(&key) {
        t.packets += 1;
        t.bytes += bytes;
    } else if len < MAX_KEYS {
        map.insert(key, Tally { packets: 1, bytes });
    }
}

fn count(map: &mut HashMap<String, u64>, key: String) {
    let len = map.len();
    if let Some(n) = map.get_mut(&key) {
        *n += 1;
    } else if len < MAX_KEYS {
        map.insert(key, 1);
    }
}

fn top_counts(map: HashMap<String, Tally>, n: usize) -> Vec<Count> {
    let mut v: Vec<Count> = map
        .into_iter()
        .map(|(name, t)| Count {
            name,
            packets: t.packets,
            bytes: t.bytes,
        })
        .collect();
    v.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.name.cmp(&b.name)));
    v.truncate(n);
    v
}

fn top_named(map: HashMap<String, u64>) -> Vec<Named> {
    let mut v: Vec<Named> = map
        .into_iter()
        .map(|(name, count)| Named { name, count })
        .collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    v.truncate(TOP_NAMES);
    v
}

pub fn link_name(lt: u16) -> String {
    match lt {
        0 => "Loopback".into(),
        1 => "Ethernet".into(),
        12 | 14 | 101 => "Raw IP".into(),
        113 => "Linux cooked".into(),
        276 => "Linux cooked v2".into(),
        other => format!("Link type {other}"),
    }
}

fn app_protocol(port: u16) -> Option<&'static str> {
    Some(match port {
        20 | 21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 | 465 | 587 => "SMTP",
        53 => "DNS",
        67 | 68 => "DHCP",
        80 | 8080 | 8000 => "HTTP",
        110 => "POP3",
        123 => "NTP",
        137..=139 => "NetBIOS",
        143 => "IMAP",
        161 | 162 => "SNMP",
        443 | 8443 => "TLS",
        445 => "SMB",
        3389 => "RDP",
        5353 => "mDNS",
        _ => return None,
    })
}

/// The server side of a connection: a well-known port if either is one, else the lower.
fn service_port(sport: u16, dport: u16) -> u16 {
    match (app_protocol(sport), app_protocol(dport)) {
        (Some(_), None) => sport,
        (None, Some(_)) => dport,
        _ => sport.min(dport),
    }
}

pub fn analyze(data: &[u8], stop: &dyn Fn() -> bool) -> Result<Analysis, String> {
    let mut bytes_total = 0u64;
    let (mut start, mut end): (Option<f64>, Option<f64>) = (None, None);
    let mut protocols: HashMap<String, Tally> = HashMap::new();
    let mut talkers: HashMap<IpAddr, Tally> = HashMap::new();
    let mut convs: HashMap<(IpAddr, IpAddr, &'static str), Tally> = HashMap::new();
    let mut ports: HashMap<String, Tally> = HashMap::new();
    let mut dns: HashMap<String, u64> = HashMap::new();
    let mut tls: HashMap<String, u64> = HashMap::new();
    let mut http: HashMap<String, u64> = HashMap::new();

    let info = walk(data, stop, |frame| {
        let len = u64::from(frame.orig_len);
        bytes_total += len;
        if frame.ts > 0.0 {
            start = Some(start.map_or(frame.ts, |s| s.min(frame.ts)));
            end = Some(end.map_or(frame.ts, |e| e.max(frame.ts)));
        }
        let p = decode(frame.link_type, frame.data);
        let transport = match &p.l4 {
            L4::Tcp { .. } => "TCP",
            L4::Udp { .. } => "UDP",
            L4::Icmp { v6: false, .. } => "ICMP",
            L4::Icmp { v6: true, .. } => "ICMPv6",
            L4::Other(_) | L4::None => "",
        };
        let label = match (&p.l4, p.arp, p.ip) {
            (L4::Tcp { sport, dport, .. } | L4::Udp { sport, dport, .. }, _, _) => {
                app_protocol(*dport)
                    .or_else(|| app_protocol(*sport))
                    .unwrap_or(transport)
            }
            (L4::Icmp { .. }, _, _) => transport,
            (_, Some(_), _) => "ARP",
            (L4::Other(_), _, Some((IpAddr::V4(_), _))) => "Other IPv4",
            (L4::Other(_), _, Some((IpAddr::V6(_), _))) => "Other IPv6",
            _ => "Other",
        };
        bump(&mut protocols, label.to_string(), len);

        let Some((src, dst)) = p.ip else { return };
        bump(&mut talkers, src, len);
        if dst != src {
            bump(&mut talkers, dst, len);
        }
        let (a, b) = if src <= dst { (src, dst) } else { (dst, src) };
        bump(&mut convs, (a, b, transport), len);

        match p.l4 {
            L4::Udp { dport, payload, .. } if dport == 53 || dport == 5353 => {
                if let Some(name) = dns_query(payload) {
                    count(&mut dns, name);
                }
                bump(&mut ports, format!("{dport}/udp"), len);
            }
            L4::Tcp {
                sport,
                dport,
                payload,
                ..
            } => {
                if !payload.is_empty() {
                    if let Some(name) = tls_sni(payload) {
                        count(&mut tls, name);
                    } else if let Some(req) = http_request(payload) {
                        let host = req.host.unwrap_or_else(|| dst.to_string());
                        count(&mut http, format!("{} {}{}", req.method, host, req.path));
                    }
                }
                bump(
                    &mut ports,
                    format!("{}/tcp", service_port(sport, dport)),
                    len,
                );
            }
            L4::Udp { sport, dport, .. } => bump(
                &mut ports,
                format!("{}/udp", service_port(sport, dport)),
                len,
            ),
            _ => {}
        }
    })?;

    let talkers = talkers
        .into_iter()
        .map(|(ip, t)| (ip.to_string(), t))
        .collect();
    let mut conversations: Vec<Conversation> = convs
        .into_iter()
        .map(|((a, b, proto), t)| Conversation {
            a: a.to_string(),
            b: b.to_string(),
            protocol: if proto.is_empty() {
                "IP".into()
            } else {
                proto.into()
            },
            packets: t.packets,
            bytes: t.bytes,
        })
        .collect();
    conversations.sort_by(|x, y| y.bytes.cmp(&x.bytes).then_with(|| x.a.cmp(&y.a)));
    conversations.truncate(TOP);

    let duration_s = match (start, end) {
        (Some(s), Some(e)) => ((e - s) * 1000.0).round() / 1000.0,
        _ => 0.0,
    };
    Ok(Analysis {
        summary: Summary {
            format: info.format,
            link_types: info.link_types.iter().map(|&l| link_name(l)).collect(),
            packets: info.packets,
            bytes: bytes_total,
            start,
            end,
            duration_s,
            complete: !info.stopped,
            warning: info.warning,
        },
        protocols: top_counts(protocols, 30),
        top_talkers: top_counts(talkers, TOP),
        conversations,
        top_ports: top_counts(ports, TOP),
        dns_queries: top_named(dns),
        tls_servers: top_named(tls),
        http_requests: top_named(http),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap::tests::*;
    use crate::pcap::TCP_SYN;

    #[test]
    fn summarises_traffic() {
        let file = pcap_file(&[
            eth_ipv4(
                [10, 0, 0, 5],
                [10, 0, 0, 1],
                17,
                &udp(40000, 53, &dns_q("lab.example")),
            ),
            eth_ipv4(
                [10, 0, 0, 5],
                [10, 0, 0, 1],
                17,
                &udp(40001, 53, &dns_q("lab.example")),
            ),
            eth_ipv4(
                [10, 0, 0, 5],
                [10, 0, 0, 9],
                6,
                &tcp(50000, 80, TCP_SYN, b""),
            ),
            eth_ipv4(
                [10, 0, 0, 5],
                [10, 0, 0, 9],
                6,
                &tcp(
                    50000,
                    80,
                    0x18,
                    b"GET /admin HTTP/1.1\r\nHost: intranet\r\n\r\n",
                ),
            ),
        ]);
        let a = analyze(&file, &|| false).unwrap();
        assert_eq!(a.summary.packets, 4);
        assert_eq!(a.summary.duration_s, 3.0);
        assert!(a.summary.complete);
        assert_eq!(a.dns_queries[0].name, "lab.example");
        assert_eq!(a.dns_queries[0].count, 2);
        assert_eq!(a.http_requests[0].name, "GET intranet/admin");
        assert_eq!(a.top_talkers[0].name, "10.0.0.5");
        assert!(a
            .protocols
            .iter()
            .any(|p| p.name == "DNS" && p.packets == 2));
        assert!(a
            .protocols
            .iter()
            .any(|p| p.name == "HTTP" && p.packets == 2));
    }

    #[test]
    fn rejects_non_captures() {
        assert!(analyze(b"hello world, not a capture", &|| false).is_err());
        assert!(analyze(b"", &|| false).is_err());
    }

    #[test]
    fn stops_when_asked() {
        let frame = eth_ipv4([10, 0, 0, 5], [10, 0, 0, 1], 6, &tcp(1, 2, TCP_SYN, b""));
        let file = pcap_file(&vec![frame; 10]);
        let a = analyze(&file, &|| true).unwrap();
        assert!(!a.summary.complete);
    }
}
