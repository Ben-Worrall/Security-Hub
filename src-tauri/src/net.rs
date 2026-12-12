//! Validation of scan targets and port lists.
//!
//! Targets here are IPv4 addresses or CIDR ranges. A hostname is resolved
//! once by the caller (see `commands.rs`) and the resulting address is checked
//! here like any other, then scanned directly, so the name can't later point
//! somewhere else (DNS rebinding).

use std::net::Ipv4Addr;
use std::str::FromStr;

/// User input that failed validation. The message is safe to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputError(pub String);

impl std::fmt::Display for InputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn err<T>(msg: impl Into<String>) -> Result<T, InputError> {
    Err(InputError(msg.into()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    base: u32,
    prefix: u8,
}

impl Cidr {
    fn mask(prefix: u8) -> u32 {
        if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        }
    }

    fn contains(&self, ip: u32) -> bool {
        ip & Self::mask(self.prefix) == self.base
    }
}

/// Strict IPv4 parse: digits and dots only, no leading zeros (Rust's parser
/// rejects them), so "010.1.1.1" can't be read two different ways.
fn parse_ipv4(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    Ipv4Addr::from_str(text).ok().map(u32::from)
}

fn split_cidr(text: &str) -> Option<(u32, u8)> {
    let mut parts = text.split('/');
    let ip = parse_ipv4(parts.next()?)?;
    let prefix = match parts.next() {
        None => 32,
        Some(p) if !p.is_empty() && p.len() <= 2 && p.bytes().all(|b| b.is_ascii_digit()) => {
            p.parse::<u8>().ok().filter(|&n| n <= 32)?
        }
        Some(_) => return None,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((ip, prefix))
}

/// Parse "10.0.0.0/8,192.168.1.0/24". Every entry needs a prefix and no host bits.
pub fn parse_allowlist(raw: &str) -> Result<Vec<Cidr>, String> {
    let mut out = Vec::new();
    for part in raw.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let bad = || format!("Invalid network in allowedTargets: {part}");
        if !part.contains('/') {
            return Err(bad());
        }
        let (base, prefix) = split_cidr(part).ok_or_else(bad)?;
        if base & Cidr::mask(prefix) != base {
            return Err(format!("Host bits set in allowedTargets entry: {part}"));
        }
        out.push(Cidr { base, prefix });
    }
    if out.is_empty() {
        return Err("allowedTargets must contain at least one network".into());
    }
    Ok(out)
}

/// True if `ip` is inside one of the allowed (local) networks.
pub fn is_allowed(ip: Ipv4Addr, allowed: &[Cidr]) -> bool {
    allowed.iter().any(|c| c.contains(u32::from(ip)))
}

/// Addresses that are never scanned, even with permission given: "this
/// network" (0.0.0.0/8), multicast (224.0.0.0/4), and reserved/broadcast
/// (240.0.0.0/4, which includes 255.255.255.255).
const NEVER_SCAN: [Cidr; 3] = [
    Cidr {
        base: 0x0000_0000,
        prefix: 8,
    },
    Cidr {
        base: 0xE000_0000,
        prefix: 4,
    },
    Cidr {
        base: 0xF000_0000,
        prefix: 4,
    },
];

/// Return the hosts of an IP or CIDR range. Without `allow_public` every host
/// must be inside the allowlist; with it, any ordinary unicast address is
/// allowed (the user has confirmed they may scan it).
pub fn parse_target(
    raw: &str,
    allowed: &[Cidr],
    max_hosts: usize,
    allow_public: bool,
) -> Result<Vec<Ipv4Addr>, InputError> {
    let text = raw.trim();
    if text.contains(':') {
        return err("IPv6 targets are not supported yet");
    }
    if text.is_empty() || text.len() > 18 {
        return err("Target must be an IPv4 address, CIDR range or hostname");
    }
    let Some((ip, prefix)) = split_cidr(text) else {
        return err("Target must be an IPv4 address, CIDR range or hostname");
    };

    // Count before expanding, so a huge range is never built in memory.
    let size: u64 = 1u64 << (32 - u32::from(prefix));
    if size > max_hosts as u64 + 2 {
        return err(format!("Target range is too large (max {max_hosts} hosts)"));
    }
    let network = ip & Cidr::mask(prefix);
    // /31 and /32 have no network or broadcast address to skip.
    let (first, last) = if prefix >= 31 {
        (u64::from(network), u64::from(network) + size - 1)
    } else {
        (u64::from(network) + 1, u64::from(network) + size - 2)
    };

    let hosts: Vec<u32> = (first..=last).map(|n| n as u32).collect();
    if hosts.len() > max_hosts {
        return err(format!("Target range is too large (max {max_hosts} hosts)"));
    }
    if hosts
        .iter()
        .any(|&h| NEVER_SCAN.iter().any(|c| c.contains(h)))
    {
        return err("Target includes multicast, broadcast or reserved addresses");
    }
    if !allow_public && !hosts.iter().all(|&h| allowed.iter().any(|c| c.contains(h))) {
        return err(
            "Target is outside your local networks. To scan a public address, confirm you own it or have permission.",
        );
    }
    Ok(hosts.into_iter().map(Ipv4Addr::from).collect())
}

/// True for a DNS name such as "home.dyndns.org": letters, digits and
/// hyphens in dot-separated labels, at least one dot, and a last label that
/// isn't all digits (so it can't be mistaken for an IP address).
pub fn is_hostname(raw: &str) -> bool {
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if name.is_empty() || name.len() > 253 || !name.contains('.') {
        return false;
    }
    let labels_ok = name.split('.').all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    let last = name.rsplit('.').next().unwrap_or("");
    labels_ok && !last.bytes().all(|b| b.is_ascii_digit())
}

/// Parse "22,80,8000-8100" into a sorted list of unique ports.
pub fn parse_ports(raw: &str, max_ports: usize) -> Result<Vec<u16>, InputError> {
    let text = raw.trim();
    if text.is_empty()
        || text.len() > 512
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b',' || b == b'-' || b == b' ')
    {
        return err("Ports must look like 22,80,1000-2000");
    }
    let mut ports = std::collections::BTreeSet::new();
    for part in text.replace(' ', "").split(',').filter(|p| !p.is_empty()) {
        let bounds: Vec<&str> = part.split('-').collect();
        if bounds.len() > 2 || bounds.iter().any(|b| b.is_empty() || b.len() > 5) {
            return err(format!("Invalid port range: {part}"));
        }
        // Up to 5 digits, so these parse as u32 without overflow.
        let start: u32 = bounds[0]
            .parse()
            .map_err(|_| InputError(format!("Invalid port: {part}")))?;
        let end: u32 = bounds
            .get(1)
            .unwrap_or(&bounds[0])
            .parse()
            .map_err(|_| InputError(format!("Invalid port: {part}")))?;
        if start > end {
            return err(format!("Invalid port range: {part}"));
        }
        if start < 1 || end > 65_535 {
            return err("Ports must be between 1 and 65535");
        }
        if ports.len() + (end - start + 1) as usize > max_ports {
            return err(format!("Too many ports (max {max_ports})"));
        }
        ports.extend((start..=end).map(|p| p as u16));
    }
    if ports.is_empty() {
        return err("No ports given");
    }
    Ok(ports.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed() -> Vec<Cidr> {
        parse_allowlist("127.0.0.0/8,192.168.0.0/16").unwrap()
    }

    #[test]
    fn single_ip_and_ranges() {
        assert_eq!(
            parse_target("192.168.1.5", &allowed(), 256, false).unwrap(),
            vec![Ipv4Addr::new(192, 168, 1, 5)]
        );
        assert_eq!(
            parse_target("192.168.1.0/30", &allowed(), 256, false).unwrap(),
            vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(192, 168, 1, 2)]
        );
        assert_eq!(
            parse_target("192.168.1.4/31", &allowed(), 256, false)
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn rejects_outside_allowlist_or_too_large() {
        for t in ["8.8.8.8", "192.169.0.1", "0.0.0.0/0", "192.0.0.0/8"] {
            assert!(parse_target(t, &allowed(), 256, false).is_err(), "{t}");
        }
    }

    #[test]
    fn rejects_junk() {
        for t in [
            "example.com",
            "localhost",
            "",
            "192.168.1.1; rm -rf /",
            "::1",
            "192.168.01.1",
            "1.2.3",
            "1.2.3.4/33",
            "1.2.3.4/8/8",
            "1.2.3.4/",
            "1.2.3.4/-1",
            " 1.2.3.4 /24",
        ] {
            assert!(parse_target(t, &allowed(), 256, false).is_err(), "{t:?}");
        }
    }

    #[test]
    fn public_needs_permission() {
        let msg = parse_target("8.8.8.8", &allowed(), 256, false)
            .unwrap_err()
            .0;
        assert!(msg.contains("permission"), "{msg}");
        assert_eq!(
            parse_target("8.8.8.8", &allowed(), 256, true).unwrap(),
            vec![Ipv4Addr::new(8, 8, 8, 8)]
        );
        assert_eq!(
            parse_target("203.0.113.0/24", &allowed(), 256, true)
                .unwrap()
                .len(),
            254
        );
        // The size limit still applies with permission given.
        assert!(parse_target("8.0.0.0/8", &allowed(), 256, true).is_err());
    }

    #[test]
    fn special_addresses_always_blocked() {
        for t in [
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
            "223.255.255.0/23",
        ] {
            assert!(parse_target(t, &allowed(), 256, true).is_err(), "{t}");
        }
    }

    #[test]
    fn hostnames() {
        for ok in [
            "home.dyndns.org",
            "my-pc.duckdns.org",
            "a.b",
            "example.com.",
            "x1.no-ip.biz",
        ] {
            assert!(is_hostname(ok), "{ok}");
        }
        let long_label = format!("{}.com", "a".repeat(64));
        let too_long = format!("{}com", "abcdefghi.".repeat(26));
        for bad in [
            "",
            "localhost",
            "1.2.3.4",
            "1.2.3.4/24",
            "-bad.com",
            "bad-.com",
            "a..b",
            ".com",
            "exa mple.com",
            "exa_mple.com",
            "ex\u{e4}mple.com",
            "a.com;ls",
            "a.com:80",
            "http://a.com",
            long_label.as_str(),
            too_long.as_str(),
        ] {
            assert!(!is_hostname(bad), "{bad:?}");
        }
    }

    #[test]
    fn huge_range_refused_without_expanding() {
        let start = std::time::Instant::now();
        assert!(parse_target("127.0.0.0/8", &allowed(), 256, false)
            .unwrap_err()
            .0
            .contains("too large"));
        assert!(start.elapsed().as_millis() < 50);
    }

    #[test]
    fn ports() {
        assert_eq!(
            parse_ports("22, 80,8000-8002,22", 65_535).unwrap(),
            vec![22, 80, 8000, 8001, 8002]
        );
        for bad in [
            "0", "65536", "10-5", "1--5", "a", "80;ls", "", "-", "1-", "1-2-3", "999999",
            "1-999999",
        ] {
            assert!(parse_ports(bad, 65_535).is_err(), "{bad:?}");
        }
        assert!(parse_ports(&"1,".repeat(300), 65_535).is_err());
        assert!(parse_ports("1-65535", 100)
            .unwrap_err()
            .0
            .contains("Too many"));
    }

    #[test]
    fn allowlist_validation() {
        for bad in [
            "not-a-network",
            "192.168.1.1/16",
            " , ",
            "10.0.0.0",
            "10.0.0.0/33",
        ] {
            assert!(parse_allowlist(bad).is_err(), "{bad:?}");
        }
    }
}
