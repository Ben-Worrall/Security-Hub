//! Vulnerability scanner: a port scan, then non-destructive checks on each
//! open service (known vulnerable versions, missing authentication, risky
//! exposure, weak HTTP configuration). It only connects to the hosts the
//! port scan was allowed to reach, and it never sends exploit payloads.

use std::net::SocketAddr;
use std::time::Duration;

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::jobs::StopCheck;
use crate::scanner::{run_scan, OpenPort, ScanParams, ScanResult};
use crate::text::clean_ascii;

const CHECK_TIMEOUT: Duration = Duration::from_secs(4);
const READ_LIMIT: usize = 16 * 1024;
const CHECK_CONCURRENCY: usize = 16;
const HTTP_PORTS: [u16; 6] = [80, 8000, 8008, 8080, 8888, 9200];

#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Serialize, Debug, Clone)]
pub struct Finding {
    pub host: String,
    pub port: u16,
    pub severity: Severity,
    pub title: String,
    pub description: String,
    pub remediation: String,
    pub evidence: Option<String>,
    pub references: Vec<String>,
}

#[derive(Serialize)]
pub struct Summary {
    pub hosts: usize,
    pub open_ports: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub risk: &'static str,
    pub duration_s: f64,
    pub complete: bool,
    pub safe_checks: bool,
}

#[derive(Serialize)]
pub struct Report {
    pub summary: Summary,
    pub findings: Vec<Finding>,
    pub open_ports: Vec<OpenPort>,
}

pub struct VulnParams {
    pub scan: ScanParams,
    pub safe_checks: bool,
}

struct F<'a> {
    port: &'a OpenPort,
}

impl F<'_> {
    fn finding(
        &self,
        severity: Severity,
        title: &str,
        description: &str,
        remediation: &str,
        evidence: Option<String>,
        references: &[&str],
    ) -> Finding {
        Finding {
            host: self.port.host.clone(),
            port: self.port.port,
            severity,
            title: title.into(),
            description: description.into(),
            remediation: remediation.into(),
            evidence: evidence.map(|e| clean_ascii(e.as_bytes(), 200)),
            references: references.iter().map(|r| (*r).to_string()).collect(),
        }
    }
}

/// True if `text` contains `product version` followed by a non-version character,
/// so "proftpd 1.3.5" matches "ProFTPD 1.3.5 Server" but not "ProFTPD 1.3.5a".
fn has_version(text: &str, needle: &str) -> bool {
    let hay = text.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = hay[from..].find(needle) {
        let end = from + i + needle.len();
        match hay.as_bytes().get(end) {
            Some(b) if b.is_ascii_alphanumeric() || *b == b'.' => from = end,
            _ => return true,
        }
    }
    false
}

/// The OpenSSH version in a banner like "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3", as (major, minor).
fn openssh_version(banner: &str) -> Option<(u32, u32)> {
    let rest = &banner[banner.find("OpenSSH_")? + 8..];
    let mut nums = rest.split(|c: char| !c.is_ascii_digit());
    Some((nums.next()?.parse().ok()?, nums.next()?.parse().ok()?))
}

/// Findings from the service's banner alone.
fn banner_findings(p: &OpenPort) -> Vec<Finding> {
    p.banner
        .as_deref()
        .map_or_else(Vec::new, |b| version_findings(p, b))
}

/// Known vulnerable versions named in a banner or a Server header.
fn version_findings(p: &OpenPort, banner: &str) -> Vec<Finding> {
    let f = F { port: p };
    let mut out = Vec::new();
    let ev = || Some(banner.to_string());
    let sigs: [(&str, Severity, &str, &str, &str); 6] = [
        ("vsftpd 2.3.4", Severity::Critical, "vsftpd 2.3.4 backdoor", "This vsftpd release was shipped with a backdoor that opens a root shell on port 6200.", "CVE-2011-2523"),
        ("proftpd 1.3.5", Severity::Critical, "ProFTPD 1.3.5 mod_copy file copy", "Unauthenticated users can copy files on the server through SITE CPFR/CPTO, which leads to remote code execution.", "CVE-2015-3306"),
        ("apache/2.4.49", Severity::Critical, "Apache 2.4.49 path traversal", "Crafted URLs can read files outside the web root and, with CGI enabled, run commands.", "CVE-2021-41773"),
        ("apache/2.4.50", Severity::Critical, "Apache 2.4.50 path traversal", "The fix for CVE-2021-41773 was incomplete; the same file read and command execution are possible.", "CVE-2021-42013"),
        ("unrealircd 3.2.8.1", Severity::Critical, "UnrealIRCd 3.2.8.1 backdoor", "Some downloads of this release contained a backdoor that runs commands sent by anyone.", "CVE-2010-2075"),
        ("microsoft-iis/6.0", Severity::High, "IIS 6.0 WebDAV buffer overflow", "IIS 6.0 is long out of support; its WebDAV service has a remotely exploitable overflow.", "CVE-2017-7269"),
    ];
    for (needle, severity, title, description, cve) in sigs {
        if has_version(banner, needle) {
            out.push(f.finding(
                severity,
                title,
                description,
                "Upgrade to a supported, patched release.",
                ev(),
                &[cve],
            ));
        }
    }
    if let Some((major, minor)) = openssh_version(banner) {
        if (major, minor) >= (8, 5) && (major, minor) <= (9, 7) {
            out.push(f.finding(
                Severity::High,
                "OpenSSH may be vulnerable to regreSSHion",
                "OpenSSH 8.5p1 to 9.7p1 have a race condition in the login timeout handler that can give remote root code execution. Linux distributions often back-port the fix without changing the version number.",
                "Upgrade OpenSSH to 9.8p1 or later, or confirm your OS package includes the fix.",
                ev(),
                &["CVE-2024-6387"],
            ));
        } else if major < 7 {
            out.push(f.finding(
                Severity::Medium,
                "Outdated OpenSSH",
                "OpenSSH releases before 7.0 are years out of support and have many published vulnerabilities.",
                "Upgrade OpenSSH to a current release.",
                ev(),
                &[],
            ));
        }
    }
    out
}

/// Findings from the port being open at all.
fn exposure_findings(p: &OpenPort) -> Vec<Finding> {
    let f = F { port: p };
    let (severity, title, description, remediation, refs): (Severity, &str, &str, &str, &[&str]) = match p.port {
        23 => (Severity::High, "Telnet enabled", "Telnet sends logins and every command in cleartext.", "Disable Telnet and use SSH.", &[]),
        21 => (Severity::Medium, "FTP sends logins in cleartext", "Plain FTP does not encrypt the username, password or files.", "Use SFTP or FTPS instead.", &[]),
        445 => (Severity::Medium, "SMB exposed", "SMB is a frequent attack target (for example EternalBlue / MS17-010).", "Restrict SMB to trusted hosts, disable SMBv1 and keep the system patched.", &["MS17-010"]),
        139 => (Severity::Low, "NetBIOS session service exposed", "Legacy NetBIOS can leak host and share names.", "Disable NetBIOS over TCP/IP if it is not needed.", &[]),
        3389 => (Severity::Medium, "Remote Desktop exposed", "RDP is a common brute-force and exploit target (for example BlueKeep).", "Restrict RDP to a VPN or trusted hosts, require Network Level Authentication and patch.", &["CVE-2019-0708"]),
        3306 | 5432 | 1433 | 1521 | 27017 => (Severity::Medium, "Database reachable over the network", "The database port accepts connections from other machines.", "Bind the database to localhost or firewall it to the application servers only, and require strong authentication.", &[]),
        2049 => (Severity::Medium, "NFS exposed", "Misconfigured NFS exports can let anyone mount and read files.", "Limit exports to specific hosts and avoid no_root_squash.", &[]),
        111 => (Severity::Low, "rpcbind exposed", "rpcbind reveals which RPC services run on the host.", "Firewall rpcbind if it is not needed.", &[]),
        5900..=5910 => (Severity::Medium, "VNC exposed", "VNC is a frequent brute-force target and is often unencrypted.", "Tunnel VNC over SSH or a VPN and use a strong password.", &[]),
        6379 => (Severity::Low, "Redis exposed", "Redis is designed for trusted networks only.", "Bind Redis to localhost or a private interface.", &[]),
        _ => return Vec::new(),
    };
    vec![f.finding(severity, title, description, remediation, None, refs)]
}

async fn connect(addr: SocketAddr) -> Option<TcpStream> {
    timeout(Duration::from_secs(2), TcpStream::connect(addr))
        .await
        .ok()?
        .ok()
}

async fn read_some(stream: &mut TcpStream, limit: usize) -> Vec<u8> {
    let mut buf = vec![0u8; limit.min(READ_LIMIT)];
    let mut len = 0;
    // Read until the peer closes, the buffer is full or it goes quiet.
    while len < buf.len() {
        match timeout(Duration::from_millis(1500), stream.read(&mut buf[len..])).await {
            Ok(Ok(n)) if n > 0 => len += n,
            _ => break,
        }
    }
    buf.truncate(len);
    buf
}

async fn line_reply(stream: &mut TcpStream) -> String {
    let mut buf = [0u8; 512];
    match timeout(Duration::from_millis(2000), stream.read(&mut buf)).await {
        Ok(Ok(n)) => String::from_utf8_lossy(&buf[..n]).into_owned(),
        _ => String::new(),
    }
}

async fn check_ftp_anonymous(p: &OpenPort, addr: SocketAddr) -> Option<Finding> {
    let mut s = connect(addr).await?;
    if !line_reply(&mut s).await.starts_with("220") {
        return None;
    }
    s.write_all(b"USER anonymous\r\n").await.ok()?;
    if !line_reply(&mut s).await.starts_with("331") {
        return None;
    }
    s.write_all(b"PASS anonymous@example.com\r\n").await.ok()?;
    let reply = line_reply(&mut s).await;
    let _ = s.write_all(b"QUIT\r\n").await;
    reply.starts_with("230").then(|| {
        F { port: p }.finding(
            Severity::High,
            "Anonymous FTP login allowed",
            "Anyone can log in to this FTP server without a password.",
            "Disable anonymous access unless the server is meant to be public, and never allow anonymous uploads.",
            Some(reply.lines().next().unwrap_or_default().to_string()),
            &[],
        )
    })
}

async fn check_redis(p: &OpenPort, addr: SocketAddr) -> Option<Finding> {
    let mut s = connect(addr).await?;
    s.write_all(b"PING\r\n").await.ok()?;
    let reply = line_reply(&mut s).await;
    reply.starts_with("+PONG").then(|| {
        F { port: p }.finding(
            Severity::Critical,
            "Redis has no password",
            "Redis answered commands without authentication. Attackers use this to read data and to write files that give them a shell.",
            "Set requirepass (or ACL users), enable protected-mode and bind Redis to localhost.",
            Some("PING -> +PONG".into()),
            &[],
        )
    })
}

async fn check_vnc(p: &OpenPort, addr: SocketAddr) -> Option<Finding> {
    let mut s = connect(addr).await?;
    let mut version = [0u8; 12];
    timeout(Duration::from_secs(2), s.read_exact(&mut version))
        .await
        .ok()?
        .ok()?;
    if !version.starts_with(b"RFB 003.") {
        return None;
    }
    let minor = std::str::from_utf8(&version[8..11])
        .ok()?
        .parse::<u32>()
        .ok()?;
    let no_auth = if minor < 7 {
        s.write_all(b"RFB 003.003\n").await.ok()?;
        let mut kind = [0u8; 4];
        timeout(Duration::from_secs(2), s.read_exact(&mut kind))
            .await
            .ok()?
            .ok()?;
        u32::from_be_bytes(kind) == 1
    } else {
        s.write_all(b"RFB 003.008\n").await.ok()?;
        let mut count = [0u8; 1];
        timeout(Duration::from_secs(2), s.read_exact(&mut count))
            .await
            .ok()?
            .ok()?;
        let mut kinds = vec![0u8; usize::from(count[0])];
        timeout(Duration::from_secs(2), s.read_exact(&mut kinds))
            .await
            .ok()?
            .ok()?;
        kinds.contains(&1)
    };
    no_auth.then(|| {
        F { port: p }.finding(
            Severity::Critical,
            "VNC allows access without a password",
            "The VNC server offers the \"None\" security type, so anyone can view and control the desktop.",
            "Require a password (or better, only allow VNC through an SSH tunnel or VPN).",
            Some(clean_ascii(&version, 20)),
            &[],
        )
    })
}

struct HttpReply {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpReply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn parse_http(raw: &[u8]) -> Option<HttpReply> {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.lines();
    let status = lines.next()?.split_whitespace().nth(1)?.parse().ok()?;
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .take(100)
        .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
        .collect();
    Some(HttpReply {
        status,
        headers,
        body: body.chars().take(8192).collect(),
    })
}

async fn http_get(addr: SocketAddr, path: &str) -> Option<HttpReply> {
    let mut s = connect(addr).await?;
    let req = format!(
        "GET {path} HTTP/1.0\r\nHost: {}\r\nUser-Agent: SecurityHub-VulnScan\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        addr.ip()
    );
    s.write_all(req.as_bytes()).await.ok()?;
    parse_http(&read_some(&mut s, READ_LIMIT).await)
}

fn http_findings(p: &OpenPort, root: &HttpReply, git: Option<&HttpReply>) -> Vec<Finding> {
    let f = F { port: p };
    let mut out = Vec::new();
    if let Some(server) = root
        .header("server")
        .filter(|v| v.chars().any(|c| c.is_ascii_digit()))
    {
        out.push(f.finding(
            Severity::Low,
            "Web server version disclosed",
            "The Server header reveals the exact software version, which helps attackers pick exploits.",
            "Hide the version (for example ServerTokens Prod in Apache, server_tokens off in nginx).",
            Some(format!("Server: {server}")),
            &[],
        ));
        out.extend(version_findings(p, &format!("Server: {server}")));
    }
    if let Some(powered) = root.header("x-powered-by") {
        let eol = powered.to_ascii_lowercase().contains("php/5.")
            || powered.to_ascii_lowercase().contains("php/7.");
        out.push(f.finding(
            if eol { Severity::Medium } else { Severity::Low },
            if eol {
                "End-of-life PHP version"
            } else {
                "Technology disclosed in X-Powered-By"
            },
            if eol {
                "This PHP version no longer receives security fixes."
            } else {
                "The X-Powered-By header reveals the framework and often its version."
            },
            if eol {
                "Upgrade to a supported PHP release and remove the header (expose_php = Off)."
            } else {
                "Remove the X-Powered-By header."
            },
            Some(format!("X-Powered-By: {powered}")),
            &[],
        ));
    }
    let missing: Vec<&str> = [
        ("content-security-policy", "Content-Security-Policy"),
        ("x-content-type-options", "X-Content-Type-Options"),
        ("x-frame-options", "X-Frame-Options"),
    ]
    .into_iter()
    .filter(|(h, _)| root.header(h).is_none())
    .map(|(_, label)| label)
    .collect();
    if !missing.is_empty() && root.status < 400 {
        out.push(f.finding(
            Severity::Low,
            "Missing security headers",
            "These headers protect browsers against cross-site scripting, MIME sniffing and clickjacking.",
            "Add the missing headers in the web server or application configuration.",
            Some(missing.join(", ")),
            &[],
        ));
    }
    let body = root.body.to_ascii_lowercase();
    if body.contains("<title>index of /") {
        out.push(f.finding(
            Severity::Medium,
            "Directory listing enabled",
            "Visitors can browse every file in the folder, including backups and config files.",
            "Turn off directory indexes (Options -Indexes in Apache, autoindex off in nginx).",
            None,
            &[],
        ));
    }
    if body.contains("type=\"password\"")
        || body.contains("type='password'")
        || body.contains("type=password")
    {
        out.push(f.finding(
            Severity::Medium,
            "Login form over unencrypted HTTP",
            "Passwords typed into this page travel in cleartext.",
            "Serve the site over HTTPS and redirect HTTP to HTTPS.",
            None,
            &[],
        ));
    }
    if body.contains("\"cluster_name\"") && body.contains("\"tagline\"") {
        out.push(f.finding(
            Severity::High,
            "Elasticsearch open without authentication",
            "Anyone who can reach this port can read, change or delete the indexed data.",
            "Enable Elasticsearch security (authentication and TLS) and firewall the port.",
            None,
            &[],
        ));
    }
    if let Some(g) = git.filter(|g| g.status == 200 && g.body.starts_with("ref: ")) {
        out.push(f.finding(
            Severity::High,
            "Git repository exposed",
            "The site's .git folder is downloadable, so the full source code and its history (often including secrets) can be recovered.",
            "Block access to /.git in the web server and remove it from the web root.",
            Some(format!("/.git/HEAD -> {}", g.body.lines().next().unwrap_or_default())),
            &[],
        ));
    }
    out
}

async fn active_checks(p: OpenPort) -> Vec<Finding> {
    let Ok(ip) = p.host.parse() else {
        return Vec::new();
    };
    let addr = SocketAddr::new(ip, p.port);
    let banner = p.banner.clone().unwrap_or_default();
    let mut out = Vec::new();
    let work = async {
        if p.port == 21
            || (banner.starts_with("220") && banner.to_ascii_lowercase().contains("ftp"))
        {
            out.extend(check_ftp_anonymous(&p, addr).await);
        }
        if p.port == 6379 {
            out.extend(check_redis(&p, addr).await);
        }
        if (5900..=5910).contains(&p.port) || banner.starts_with("RFB ") {
            out.extend(check_vnc(&p, addr).await);
        }
        if HTTP_PORTS.contains(&p.port) || banner.starts_with("HTTP/") {
            if let Some(root) = http_get(addr, "/").await {
                let git = http_get(addr, "/.git/HEAD").await;
                out.extend(http_findings(&p, &root, git.as_ref()));
            }
        }
    };
    let _ = timeout(CHECK_TIMEOUT * 3, work).await;
    out
}

fn dedupe(findings: &mut Vec<Finding>) {
    let mut seen = std::collections::HashSet::new();
    findings.retain(|f| seen.insert((f.host.clone(), f.port, f.title.clone())));
}

pub async fn run_vuln_scan(params: VulnParams, should_stop: StopCheck) -> Report {
    let started = std::time::Instant::now();
    let host_count = params.scan.hosts.len();
    let ScanResult {
        summary,
        open_ports,
    } = run_scan(params.scan, should_stop.clone()).await;
    let mut findings: Vec<Finding> = Vec::new();
    for p in &open_ports {
        findings.extend(banner_findings(p));
        findings.extend(exposure_findings(p));
    }
    let mut complete = summary.complete;
    if params.safe_checks {
        let mut pending = open_ports.clone().into_iter();
        let mut set = JoinSet::new();
        loop {
            while set.len() < CHECK_CONCURRENCY && !should_stop() {
                let Some(p) = pending.next() else { break };
                set.spawn(active_checks(p));
            }
            match set.join_next().await {
                Some(Ok(found)) => findings.extend(found),
                Some(Err(_)) => {}
                None => break,
            }
        }
        if pending.next().is_some() {
            complete = false;
        }
    }
    // A confirmed "no password" finding replaces the generic exposure note for that port.
    let confirmed: Vec<(String, u16)> = findings
        .iter()
        .filter(|f| {
            matches!(
                f.title.as_str(),
                "Redis has no password" | "VNC allows access without a password"
            )
        })
        .map(|f| (f.host.clone(), f.port))
        .collect();
    findings.retain(|f| {
        !(matches!(f.title.as_str(), "VNC exposed" | "Redis exposed")
            && confirmed.contains(&(f.host.clone(), f.port)))
    });
    dedupe(&mut findings);
    findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.host.cmp(&b.host))
            .then_with(|| a.port.cmp(&b.port))
    });
    let by = |s| findings.iter().filter(|f| f.severity == s).count();
    let (critical, high, medium, low) = (
        by(Severity::Critical),
        by(Severity::High),
        by(Severity::Medium),
        by(Severity::Low),
    );
    let risk = if critical > 0 {
        "Critical"
    } else if high > 0 {
        "High"
    } else if medium > 0 {
        "Medium"
    } else if low > 0 {
        "Low"
    } else {
        "None found"
    };
    Report {
        summary: Summary {
            hosts: host_count,
            open_ports: open_ports.len(),
            critical,
            high,
            medium,
            low,
            risk,
            duration_s: (started.elapsed().as_secs_f64() * 100.0).round() / 100.0,
            complete,
            safe_checks: params.safe_checks,
        },
        findings,
        open_ports,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use tokio::net::TcpListener;

    fn port(port: u16, banner: Option<&str>) -> OpenPort {
        OpenPort {
            host: "127.0.0.1".into(),
            port,
            service: String::new(),
            banner: banner.map(Into::into),
        }
    }

    #[test]
    fn version_matching() {
        assert!(has_version(
            "220 ProFTPD 1.3.5 Server (Debian)",
            "proftpd 1.3.5"
        ));
        assert!(!has_version("220 ProFTPD 1.3.5a Server", "proftpd 1.3.5"));
        assert!(!has_version("220 ProFTPD 1.3.51", "proftpd 1.3.5"));
        assert!(has_version("220 (vsFTPd 2.3.4)", "vsftpd 2.3.4"));
        assert_eq!(
            openssh_version("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"),
            Some((9, 6))
        );
        assert_eq!(openssh_version("SSH-2.0-dropbear"), None);
    }

    #[test]
    fn banner_and_exposure_rules() {
        let titles = |v: Vec<Finding>| v.into_iter().map(|f| f.title).collect::<Vec<_>>();
        assert_eq!(
            titles(banner_findings(&port(21, Some("220 (vsFTPd 2.3.4)")))),
            vec!["vsftpd 2.3.4 backdoor"]
        );
        assert_eq!(
            titles(banner_findings(&port(22, Some("SSH-2.0-OpenSSH_9.6p1")))),
            vec!["OpenSSH may be vulnerable to regreSSHion"]
        );
        assert!(banner_findings(&port(22, Some("SSH-2.0-OpenSSH_9.9"))).is_empty());
        assert_eq!(
            titles(exposure_findings(&port(23, None))),
            vec!["Telnet enabled"]
        );
        assert!(exposure_findings(&port(443, None)).is_empty());
    }

    #[test]
    fn http_rules() {
        let root = parse_http(b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\nX-Powered-By: PHP/5.6.40\r\n\r\n<html><title>Index of /</title><input type=\"password\">").unwrap();
        let git = parse_http(b"HTTP/1.1 200 OK\r\n\r\nref: refs/heads/main\n").unwrap();
        let found: Vec<String> = http_findings(&port(80, None), &root, Some(&git))
            .into_iter()
            .map(|f| f.title)
            .collect();
        for want in [
            "Web server version disclosed",
            "Apache 2.4.49 path traversal",
            "End-of-life PHP version",
            "Missing security headers",
            "Directory listing enabled",
            "Login form over unencrypted HTTP",
            "Git repository exposed",
        ] {
            assert!(found.iter().any(|f| f == want), "missing {want}: {found:?}");
        }
        let hardened = parse_http(b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Security-Policy: default-src 'self'\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n\r\nhello").unwrap();
        assert!(http_findings(&port(80, None), &hardened, None).is_empty());
    }

    /// A fake Redis with no password and a fake anonymous FTP server on loopback.
    #[tokio::test]
    async fn active_checks_against_local_services() {
        let _turn = crate::IO_TEST_LOCK.lock().await;
        let redis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ftp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (redis_port, ftp_port) = (
            redis.local_addr().unwrap().port(),
            ftp.local_addr().unwrap().port(),
        );
        tokio::spawn(async move {
            while let Ok((mut s, _)) = redis.accept().await {
                let mut buf = [0u8; 64];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"+PONG\r\n").await;
            }
        });
        tokio::spawn(async move {
            while let Ok((mut s, _)) = ftp.accept().await {
                let mut buf = [0u8; 64];
                let _ = s.write_all(b"220 FTP ready\r\n").await;
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"331 Password please\r\n").await;
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"230 Login successful\r\n").await;
                let _ = s.read(&mut buf).await;
            }
        });
        let addr = |p| SocketAddr::new(Ipv4Addr::LOCALHOST.into(), p);
        let r = check_redis(&port(6379, None), addr(redis_port))
            .await
            .unwrap();
        assert_eq!(r.severity, Severity::Critical);
        let f = check_ftp_anonymous(&port(21, None), addr(ftp_port))
            .await
            .unwrap();
        assert_eq!(f.title, "Anonymous FTP login allowed");

        // Whole pipeline: scan both ports, then run the checks.
        let report = run_vuln_scan(
            VulnParams {
                scan: ScanParams {
                    hosts: vec![Ipv4Addr::LOCALHOST],
                    ports: vec![redis_port, ftp_port],
                    timeout: Duration::from_millis(500),
                    concurrency: 4,
                    grab_banners: true,
                    max_rate: None,
                },
                safe_checks: true,
            },
            Arc::new(|| false),
        )
        .await;
        assert_eq!(report.summary.open_ports, 2);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.title == "Anonymous FTP login allowed"),
            "{:?}",
            report.findings
        );
        assert!(report.summary.complete);
    }
}
