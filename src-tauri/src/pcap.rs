//! Offline capture reader (pcap and pcapng) and packet decoder.
//!
//! Capture files are untrusted input, and a panic would close the app
//! (release builds abort on panic), so every read is bounds-checked with
//! `get` and every length is checked before it is used.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAX_FRAME: usize = 262_144;
const MAX_INTERFACES: usize = 1024;

#[derive(Debug, PartialEq, Eq)]
pub struct CaptureInfo {
    pub format: &'static str,
    pub packets: usize,
    pub link_types: Vec<u16>,
    /// Set when the file ended early or a block was malformed; packets before it were read.
    pub warning: Option<String>,
    pub stopped: bool,
}

pub struct Frame<'a> {
    pub ts: f64,
    pub orig_len: u32,
    pub link_type: u16,
    pub data: &'a [u8],
}

fn take(d: &[u8], off: usize, n: usize) -> Option<&[u8]> {
    d.get(off..off.checked_add(n)?)
}
fn u16_at(d: &[u8], off: usize, le: bool) -> Option<u16> {
    let b: [u8; 2] = take(d, off, 2)?.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(b)
    } else {
        u16::from_be_bytes(b)
    })
}
fn u32_at(d: &[u8], off: usize, le: bool) -> Option<u32> {
    let b: [u8; 4] = take(d, off, 4)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    })
}
fn be16(d: &[u8], off: usize) -> Option<u16> {
    u16_at(d, off, false)
}

/// Walk every packet in a pcap or pcapng file. `stop` is polled now and then;
/// when it returns true the walk ends early with `stopped` set.
pub fn walk(
    data: &[u8],
    stop: &dyn Fn() -> bool,
    mut on_frame: impl FnMut(&Frame),
) -> Result<CaptureInfo, String> {
    let magic = take(data, 0, 4).ok_or("File is too small to be a capture")?;
    match magic {
        [0xd4, 0xc3, 0xb2, 0xa1] => classic(data, true, 1e6, stop, &mut on_frame),
        [0xa1, 0xb2, 0xc3, 0xd4] => classic(data, false, 1e6, stop, &mut on_frame),
        [0x4d, 0x3c, 0xb2, 0xa1] => classic(data, true, 1e9, stop, &mut on_frame),
        [0xa1, 0xb2, 0x3c, 0x4d] => classic(data, false, 1e9, stop, &mut on_frame),
        [0x0a, 0x0d, 0x0d, 0x0a] => pcapng(data, stop, &mut on_frame),
        _ => Err("Not a pcap or pcapng file".into()),
    }
}

fn classic(
    data: &[u8],
    le: bool,
    frac: f64,
    stop: &dyn Fn() -> bool,
    on_frame: &mut dyn FnMut(&Frame),
) -> Result<CaptureInfo, String> {
    let link = u32_at(data, 20, le).ok_or("Capture header is incomplete")?;
    let link_type = u16::try_from(link & 0x0fff_ffff).unwrap_or(u16::MAX);
    let mut info = CaptureInfo {
        format: "pcap",
        packets: 0,
        link_types: vec![link_type],
        warning: None,
        stopped: false,
    };
    let mut off = 24;
    while off < data.len() {
        if info.packets % 4096 == 0 && stop() {
            info.stopped = true;
            break;
        }
        let rec = (|| {
            let sec = u32_at(data, off, le)?;
            let sub = u32_at(data, off + 4, le)?;
            let incl = u32_at(data, off + 8, le)? as usize;
            let orig = u32_at(data, off + 12, le)?;
            Some((sec, sub, incl, orig))
        })();
        let Some((sec, sub, incl, orig)) = rec else {
            info.warning = Some("File ends in the middle of a packet header".into());
            break;
        };
        if incl > MAX_FRAME {
            info.warning = Some(format!(
                "Malformed packet record after {} packets",
                info.packets
            ));
            break;
        }
        let Some(frame) = take(data, off + 16, incl) else {
            info.warning = Some("File ends in the middle of a packet".into());
            break;
        };
        on_frame(&Frame {
            ts: f64::from(sec) + f64::from(sub) / frac,
            orig_len: orig,
            link_type,
            data: frame,
        });
        info.packets += 1;
        off += 16 + incl;
    }
    Ok(info)
}

struct Iface {
    link_type: u16,
    ts_div: f64,
}

fn pcapng(
    data: &[u8],
    stop: &dyn Fn() -> bool,
    on_frame: &mut dyn FnMut(&Frame),
) -> Result<CaptureInfo, String> {
    let mut info = CaptureInfo {
        format: "pcapng",
        packets: 0,
        link_types: Vec::new(),
        warning: None,
        stopped: false,
    };
    let mut ifaces: Vec<Iface> = Vec::new();
    let mut le = true;
    let mut off = 0;
    let mut blocks = 0usize;
    while off < data.len() {
        blocks += 1;
        if blocks % 4096 == 0 && stop() {
            info.stopped = true;
            break;
        }
        if take(data, off, 4) == Some(&[0x0a, 0x0d, 0x0d, 0x0a]) {
            // Section header: its byte-order magic sets the endianness for the section.
            le = match take(data, off + 8, 4) {
                Some([0x4d, 0x3c, 0x2b, 0x1a]) => true,
                Some([0x1a, 0x2b, 0x3c, 0x4d]) => false,
                _ => {
                    info.warning = Some("Malformed section header".into());
                    break;
                }
            };
            ifaces.clear();
        }
        let (Some(kind), Some(total)) = (u32_at(data, off, le), u32_at(data, off + 4, le)) else {
            info.warning = Some("File ends in the middle of a block".into());
            break;
        };
        let total = total as usize;
        if total < 12 || total % 4 != 0 || take(data, off, total).is_none() {
            info.warning = Some(format!("Malformed block after {} packets", info.packets));
            break;
        }
        let body = &data[off + 8..off + total - 4]; // in range: checked just above
        match kind {
            1 => {
                if ifaces.len() >= MAX_INTERFACES {
                    info.warning = Some("Too many capture interfaces".into());
                    break;
                }
                let link_type = u16_at(body, 0, le).unwrap_or(u16::MAX);
                if !info.link_types.contains(&link_type) {
                    info.link_types.push(link_type);
                }
                ifaces.push(Iface {
                    link_type,
                    ts_div: if_tsresol(body, le),
                });
            }
            6 | 2 => {
                // Enhanced packet block (6) or the obsolete packet block (2).
                let parsed = if kind == 6 {
                    (|| {
                        Some((
                            u32_at(body, 0, le)? as usize,
                            u32_at(body, 4, le)?,
                            u32_at(body, 8, le)?,
                            u32_at(body, 12, le)? as usize,
                            u32_at(body, 16, le)?,
                        ))
                    })()
                } else {
                    (|| {
                        Some((
                            usize::from(u16_at(body, 0, le)?),
                            u32_at(body, 4, le)?,
                            u32_at(body, 8, le)?,
                            u32_at(body, 12, le)? as usize,
                            u32_at(body, 16, le)?,
                        ))
                    })()
                };
                let Some((iface, hi, lo, cap, orig)) = parsed else {
                    info.warning = Some("Malformed packet block".into());
                    break;
                };
                let (Some(ifc), Some(frame)) = (ifaces.get(iface), take(body, 20, cap)) else {
                    info.warning = Some(format!(
                        "Malformed packet block after {} packets",
                        info.packets
                    ));
                    break;
                };
                if cap <= MAX_FRAME {
                    let ticks = (u64::from(hi) << 32) | u64::from(lo);
                    on_frame(&Frame {
                        ts: ticks as f64 / ifc.ts_div,
                        orig_len: orig,
                        link_type: ifc.link_type,
                        data: frame,
                    });
                    info.packets += 1;
                }
            }
            3 => {
                // Simple packet block: always interface 0, no timestamp.
                let (Some(ifc), Some(orig)) = (ifaces.first(), u32_at(body, 0, le)) else {
                    info.warning = Some("Malformed simple packet block".into());
                    break;
                };
                let cap = (orig as usize)
                    .min(body.len().saturating_sub(4))
                    .min(MAX_FRAME);
                if let Some(frame) = take(body, 4, cap) {
                    on_frame(&Frame {
                        ts: 0.0,
                        orig_len: orig,
                        link_type: ifc.link_type,
                        data: frame,
                    });
                    info.packets += 1;
                }
            }
            _ => {} // name resolution, statistics, custom blocks: not needed
        }
        off += total;
    }
    if info.link_types.is_empty() && info.packets == 0 && info.warning.is_none() {
        info.warning = Some("No interfaces or packets in this file".into());
    }
    Ok(info)
}

/// The interface's timestamp resolution (option 9); default is microseconds.
fn if_tsresol(body: &[u8], le: bool) -> f64 {
    let mut off = 8;
    while let (Some(code), Some(len)) = (u16_at(body, off, le), u16_at(body, off + 2, le)) {
        let len = usize::from(len);
        if code == 0 {
            break;
        }
        if code == 9 && len == 1 {
            if let Some(&v) = body.get(off + 4) {
                let exp = i32::from(v & 0x7f).min(60);
                return if v & 0x80 == 0 {
                    10f64.powi(exp)
                } else {
                    2f64.powi(exp)
                };
            }
        }
        off += 4 + len.div_ceil(4) * 4;
    }
    1e6
}

// ---------------------------------------------------------------- decoding

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arp {
    pub op: u16,
    pub sender_mac: [u8; 6],
    pub sender_ip: Ipv4Addr,
    pub target_ip: Ipv4Addr,
}

#[derive(Debug, PartialEq, Eq)]
pub enum L4<'a> {
    None,
    Tcp {
        sport: u16,
        dport: u16,
        flags: u8,
        payload: &'a [u8],
    },
    Udp {
        sport: u16,
        dport: u16,
        payload: &'a [u8],
    },
    Icmp {
        kind: u8,
        v6: bool,
    },
    Other(u8),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Packet<'a> {
    pub src_mac: Option<[u8; 6]>,
    pub arp: Option<Arp>,
    pub ip: Option<(IpAddr, IpAddr)>,
    pub l4: L4<'a>,
}

pub const TCP_SYN: u8 = 0x02;
pub const TCP_ACK: u8 = 0x10;

pub fn decode<'a>(link_type: u16, d: &'a [u8]) -> Packet<'a> {
    let mut p = Packet {
        src_mac: None,
        arp: None,
        ip: None,
        l4: L4::None,
    };
    let (ethertype, rest) = match link_type {
        1 => {
            let (Some(src), Some(mut et)) = (take(d, 6, 6), be16(d, 12)) else {
                return p;
            };
            p.src_mac = src.try_into().ok();
            let mut off = 14;
            for _ in 0..2 {
                if et == 0x8100 || et == 0x88a8 {
                    let Some(next) = be16(d, off + 2) else {
                        return p;
                    };
                    et = next;
                    off += 4;
                }
            }
            (et, d.get(off..).unwrap_or_default())
        }
        113 => (be16(d, 14).unwrap_or(0), d.get(16..).unwrap_or_default()),
        276 => (be16(d, 0).unwrap_or(0), d.get(20..).unwrap_or_default()),
        0 => {
            // BSD loopback: address family in the capturing host's byte order.
            let fam = u32_at(d, 0, true).map(|v| if v > 0xffff { v.swap_bytes() } else { v });
            let et = match fam {
                Some(2) => 0x0800,
                Some(24 | 28 | 30) => 0x86dd,
                _ => 0,
            };
            (et, d.get(4..).unwrap_or_default())
        }
        12 | 14 | 101 => match d.first().map(|b| b >> 4) {
            Some(4) => (0x0800, d),
            Some(6) => (0x86dd, d),
            _ => (0, d),
        },
        _ => return p,
    };
    match ethertype {
        0x0800 => ipv4(rest, &mut p),
        0x86dd => ipv6(rest, &mut p),
        0x0806 => p.arp = arp(rest),
        _ => {}
    }
    p
}

fn arp(d: &[u8]) -> Option<Arp> {
    // Ethernet + IPv4 ARP only (hardware 1, protocol 0x0800, sizes 6 and 4).
    if be16(d, 0)? != 1 || be16(d, 2)? != 0x0800 || d.get(4..6)? != [6, 4] {
        return None;
    }
    let ip = |off| -> Option<Ipv4Addr> {
        let b: [u8; 4] = take(d, off, 4)?.try_into().ok()?;
        Some(Ipv4Addr::from(b))
    };
    Some(Arp {
        op: be16(d, 6)?,
        sender_mac: take(d, 8, 6)?.try_into().ok()?,
        sender_ip: ip(14)?,
        target_ip: ip(24)?,
    })
}

fn ipv4<'a>(d: &'a [u8], p: &mut Packet<'a>) {
    let Some(&vihl) = d.first() else { return };
    let ihl = usize::from(vihl & 0x0f) * 4;
    if vihl >> 4 != 4 || ihl < 20 {
        return;
    }
    let (Some(src), Some(dst), Some(&proto), Some(frag), Some(total)) = (
        take(d, 12, 4),
        take(d, 16, 4),
        d.get(9),
        be16(d, 6),
        be16(d, 2),
    ) else {
        return;
    };
    let src: [u8; 4] = src.try_into().unwrap_or_default();
    let dst: [u8; 4] = dst.try_into().unwrap_or_default();
    p.ip = Some((Ipv4Addr::from(src).into(), Ipv4Addr::from(dst).into()));
    // Trim Ethernet padding using the IP total length, when it is sensible.
    let end = usize::from(total).clamp(ihl, d.len().max(ihl));
    let payload = d.get(ihl..end.min(d.len())).unwrap_or_default();
    if frag & 0x1fff != 0 {
        p.l4 = L4::Other(proto); // later fragment: no transport header
        return;
    }
    transport(proto, payload, false, p);
}

fn ipv6<'a>(d: &'a [u8], p: &mut Packet<'a>) {
    if d.first().map(|b| b >> 4) != Some(6) {
        return;
    }
    let (Some(src), Some(dst), Some(&first_next), Some(plen)) =
        (take(d, 8, 16), take(d, 24, 16), d.get(6), be16(d, 4))
    else {
        return;
    };
    let src: [u8; 16] = src.try_into().unwrap_or_default();
    let dst: [u8; 16] = dst.try_into().unwrap_or_default();
    p.ip = Some((Ipv6Addr::from(src).into(), Ipv6Addr::from(dst).into()));
    let end = (40 + usize::from(plen)).min(d.len());
    let mut next = first_next;
    let mut off = 40;
    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
                let (Some(&n), Some(&len)) = (d.get(off), d.get(off + 1)) else {
                    return;
                };
                next = n;
                off += (usize::from(len) + 1) * 8;
            }
            44 => {
                let (Some(&n), Some(frag)) = (d.get(off), be16(d, off + 2)) else {
                    return;
                };
                if frag & 0xfff8 != 0 {
                    p.l4 = L4::Other(n);
                    return;
                }
                next = n;
                off += 8;
            }
            _ => break,
        }
    }
    transport(next, d.get(off..end).unwrap_or_default(), true, p);
}

fn transport<'a>(proto: u8, d: &'a [u8], v6: bool, p: &mut Packet<'a>) {
    p.l4 = match proto {
        6 => {
            let (Some(sport), Some(dport), Some(&doff), Some(&flags)) =
                (be16(d, 0), be16(d, 2), d.get(12), d.get(13))
            else {
                return p.l4 = L4::Other(6);
            };
            let hl = usize::from(doff >> 4) * 4;
            L4::Tcp {
                sport,
                dport,
                flags,
                payload: d.get(hl.max(20)..).unwrap_or_default(),
            }
        }
        17 => {
            let (Some(sport), Some(dport), Some(len)) = (be16(d, 0), be16(d, 2), be16(d, 4)) else {
                return p.l4 = L4::Other(17);
            };
            let end = usize::from(len).clamp(8, d.len().max(8)).min(d.len());
            L4::Udp {
                sport,
                dport,
                payload: d.get(8..end).unwrap_or_default(),
            }
        }
        1 | 58 => match d.first() {
            Some(&kind) => L4::Icmp { kind, v6 },
            None => L4::Other(proto),
        },
        other => L4::Other(other),
    };
}

// --------------------------------------------------- application protocols

/// The first question in a DNS query (not a response), lowercased, if well formed.
pub fn dns_query(payload: &[u8]) -> Option<String> {
    let flags = be16(payload, 2)?;
    if flags & 0x8000 != 0 || be16(payload, 4)? == 0 {
        return None;
    }
    let mut name = String::new();
    let mut off = 12;
    loop {
        let len = usize::from(*payload.get(off)?);
        if len == 0 {
            break;
        }
        if len > 63 || name.len() + len > 253 {
            return None; // compression pointer or oversized: not a normal query
        }
        let label = take(payload, off + 1, len)?;
        if !name.is_empty() {
            name.push('.');
        }
        for &b in label {
            let c = b.to_ascii_lowercase();
            name.push(if c.is_ascii_alphanumeric() || c == b'-' || c == b'_' {
                c as char
            } else {
                '?'
            });
        }
        off += 1 + len;
    }
    (!name.is_empty()).then_some(name)
}

/// The server name (SNI) from a TLS ClientHello at the start of a TCP payload.
pub fn tls_sni(d: &[u8]) -> Option<String> {
    if *d.first()? != 22 || *d.get(5)? != 1 {
        return None;
    }
    let mut off = 5 + 4 + 2 + 32; // record header, handshake header, version, random
    off += 1 + usize::from(*d.get(off)?); // session id
    off += 2 + usize::from(be16(d, off)?); // cipher suites
    off += 1 + usize::from(*d.get(off)?); // compression methods
    let ext_end = off + 2 + usize::from(be16(d, off)?);
    off += 2;
    while off + 4 <= ext_end {
        let (kind, len) = (be16(d, off)?, usize::from(be16(d, off + 2)?));
        if kind == 0 {
            let name_len = usize::from(be16(d, off + 7)?);
            if *d.get(off + 6)? != 0 {
                return None;
            }
            let name = take(d, off + 9, name_len)?;
            return Some(crate::text::clean_ascii(name, 253).to_ascii_lowercase());
        }
        off += 4 + len;
    }
    None
}

pub struct HttpRequest {
    pub method: String,
    pub host: Option<String>,
    pub path: String,
    pub basic_auth: Option<String>,
}

const METHODS: [&str; 8] = [
    "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT",
];

/// An HTTP/1.x request line and the headers we care about.
pub fn http_request(d: &[u8]) -> Option<HttpRequest> {
    let head = &d[..d.len().min(4096)];
    let space = head.iter().position(|&b| b == b' ')?;
    let method = std::str::from_utf8(&head[..space]).ok()?;
    if !METHODS.contains(&method) {
        return None;
    }
    let mut lines = head.split(|&b| b == b'\n');
    let first = lines.next()?;
    let mut parts = first.split(|&b| b == b' ');
    let _ = parts.next();
    let path = crate::text::clean_ascii(parts.next()?, 200);
    if !parts.next().is_some_and(|v| v.starts_with(b"HTTP/1.")) {
        return None;
    }
    let mut req = HttpRequest {
        method: method.into(),
        host: None,
        path,
        basic_auth: None,
    };
    for line in lines {
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let (name, value) = (&line[..colon], line.get(colon + 1..).unwrap_or_default());
        let value = value.trim_ascii();
        if name.eq_ignore_ascii_case(b"host") {
            req.host = Some(crate::text::clean_ascii(value, 253).to_ascii_lowercase());
        } else if name.eq_ignore_ascii_case(b"authorization")
            && value.len() > 6
            && value[..6].eq_ignore_ascii_case(b"basic ")
        {
            req.basic_auth = Some(String::from_utf8_lossy(value[6..].trim_ascii()).into_owned());
        }
    }
    Some(req)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Build an Ethernet + IPv4 + TCP/UDP frame for tests.
    pub fn eth_ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) -> Vec<u8> {
        let mut f = vec![0, 1, 2, 3, 4, 5, 0xaa, 0xbb, 0xcc, 0, 0, 1, 0x08, 0x00];
        let total = u16::try_from(20 + l4.len()).unwrap();
        f.extend_from_slice(&[
            0x45,
            0,
            (total >> 8) as u8,
            total as u8,
            0,
            0,
            0,
            0,
            64,
            proto,
            0,
            0,
        ]);
        f.extend_from_slice(&src);
        f.extend_from_slice(&dst);
        f.extend_from_slice(l4);
        f
    }

    pub fn tcp(sport: u16, dport: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&sport.to_be_bytes());
        t.extend_from_slice(&dport.to_be_bytes());
        t.extend_from_slice(&[0; 8]);
        t.extend_from_slice(&[0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        t.extend_from_slice(payload);
        t
    }

    pub fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut u = Vec::new();
        u.extend_from_slice(&sport.to_be_bytes());
        u.extend_from_slice(&dport.to_be_bytes());
        u.extend_from_slice(&u16::try_from(8 + payload.len()).unwrap().to_be_bytes());
        u.extend_from_slice(&[0, 0]);
        u.extend_from_slice(payload);
        u
    }

    pub fn dns_q(name: &str) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        q
    }

    /// A little-endian classic pcap file holding `frames` (Ethernet), one per second.
    pub fn pcap_file(frames: &[Vec<u8>]) -> Vec<u8> {
        let mut f = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
        f.extend_from_slice(&[0; 8]);
        f.extend_from_slice(&65535u32.to_le_bytes());
        f.extend_from_slice(&1u32.to_le_bytes());
        for (i, fr) in frames.iter().enumerate() {
            f.extend_from_slice(&(1_700_000_000 + i as u32).to_le_bytes());
            f.extend_from_slice(&0u32.to_le_bytes());
            f.extend_from_slice(&(fr.len() as u32).to_le_bytes());
            f.extend_from_slice(&(fr.len() as u32).to_le_bytes());
            f.extend_from_slice(fr);
        }
        f
    }

    fn never() -> bool {
        false
    }

    #[test]
    fn reads_classic_pcap() {
        let frame = eth_ipv4(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            17,
            &udp(5353, 53, &dns_q("example.com")),
        );
        let file = pcap_file(&[frame.clone(), frame]);
        let mut seen = Vec::new();
        let info = walk(&file, &never, |f| {
            seen.push((f.ts, decode(f.link_type, f.data).ip))
        })
        .unwrap();
        assert_eq!((info.format, info.packets, info.warning), ("pcap", 2, None));
        assert_eq!(seen[1].0, 1_700_000_001.0);
        assert_eq!(seen[0].1.unwrap().1.to_string(), "10.0.0.2");
    }

    #[test]
    fn reads_pcapng() {
        let frame = eth_ipv4(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            6,
            &tcp(1234, 80, TCP_SYN, b""),
        );
        let mut f = Vec::new();
        // Section header block
        f.extend_from_slice(&[0x0a, 0x0d, 0x0d, 0x0a]);
        f.extend_from_slice(&28u32.to_le_bytes());
        f.extend_from_slice(&0x1a2b3c4du32.to_le_bytes());
        f.extend_from_slice(&[1, 0, 0, 0]);
        f.extend_from_slice(&u64::MAX.to_le_bytes());
        f.extend_from_slice(&28u32.to_le_bytes());
        // Interface description block: Ethernet, tsresol 10^9
        f.extend_from_slice(&1u32.to_le_bytes());
        f.extend_from_slice(&32u32.to_le_bytes());
        f.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
        f.extend_from_slice(&[9, 0, 1, 0, 9, 0, 0, 0]);
        f.extend_from_slice(&[0, 0, 0, 0]);
        f.extend_from_slice(&32u32.to_le_bytes());
        // Enhanced packet block
        let padded = frame.len().div_ceil(4) * 4;
        let total = (32 + padded) as u32;
        f.extend_from_slice(&6u32.to_le_bytes());
        f.extend_from_slice(&total.to_le_bytes());
        f.extend_from_slice(&0u32.to_le_bytes());
        let ticks: u64 = 2_000_000_000;
        f.extend_from_slice(&((ticks >> 32) as u32).to_le_bytes());
        f.extend_from_slice(&(ticks as u32).to_le_bytes());
        f.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        f.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        f.extend_from_slice(&frame);
        f.resize(f.len() + padded - frame.len(), 0);
        f.extend_from_slice(&total.to_le_bytes());

        let mut got = Vec::new();
        let info = walk(&f, &never, |fr| {
            got.push(fr.ts);
            assert!(matches!(
                decode(fr.link_type, fr.data).l4,
                L4::Tcp {
                    dport: 80,
                    flags: TCP_SYN,
                    ..
                }
            ));
        })
        .unwrap();
        assert_eq!(
            (info.format, info.packets, info.warning),
            ("pcapng", 1, None)
        );
        assert_eq!(got, vec![2.0]);
    }

    #[test]
    fn decodes_app_protocols() {
        assert_eq!(
            dns_query(&dns_q("WWW.Example.com")).as_deref(),
            Some("www.example.com")
        );
        let req = http_request(b"GET /login HTTP/1.1\r\nHost: Lab.local\r\nAuthorization: Basic YWRtaW46c2VjcmV0\r\n\r\n").unwrap();
        assert_eq!(
            (req.method.as_str(), req.path.as_str(), req.host.as_deref()),
            ("GET", "/login", Some("lab.local"))
        );
        assert_eq!(req.basic_auth.as_deref(), Some("YWRtaW46c2VjcmV0"));
        assert!(http_request(b"HELLO world").is_none());

        // Minimal ClientHello carrying SNI "lab.test"
        let name = b"lab.test";
        let ext_data_len = (2 + 1 + 2 + name.len()) as u16;
        let mut ext = vec![0, 0];
        ext.extend_from_slice(&ext_data_len.to_be_bytes());
        ext.extend_from_slice(&((1 + 2 + name.len()) as u16).to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        ext.extend_from_slice(name);
        let mut hello = vec![22, 3, 1, 0, 0, 1, 0, 0, 0, 3, 3];
        hello.extend_from_slice(&[0; 32]);
        hello.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        hello.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hello.extend_from_slice(&ext);
        assert_eq!(tls_sni(&hello).as_deref(), Some("lab.test"));
    }

    #[test]
    fn hostile_input_never_panics() {
        // Truncations and random mutations of valid files and frames.
        let frame = eth_ipv4(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            6,
            &tcp(1, 2, 0x12, b"GET / HTTP/1.1\r\n"),
        );
        let file = pcap_file(&[frame.clone(), frame.clone()]);
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut rand = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for cut in 0..file.len() {
            let _ = walk(&file[..cut], &never, |f| {
                let _ = decode(f.link_type, f.data);
            });
        }
        for _ in 0..20_000 {
            let mut bytes = if rand() % 2 == 0 {
                file.clone()
            } else {
                frame.clone()
            };
            for _ in 0..(rand() % 8 + 1) {
                let i = (rand() as usize) % bytes.len();
                bytes[i] = rand() as u8;
            }
            let _ = walk(&bytes, &never, |f| {
                let _ = decode(f.link_type, f.data);
            });
            for lt in [0u16, 1, 12, 101, 113, 276] {
                if let L4::Tcp { payload, .. } | L4::Udp { payload, .. } = decode(lt, &bytes).l4 {
                    let _ = (dns_query(payload), tls_sni(payload), http_request(payload));
                }
            }
            let _ = (dns_query(&bytes), tls_sni(&bytes), http_request(&bytes));
        }
    }
}
