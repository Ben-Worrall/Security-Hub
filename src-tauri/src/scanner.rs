//! TCP connect port scanner.
//!
//! Uses ordinary TCP connections (no raw sockets), so it needs no admin
//! rights and works the same on Windows, macOS and Linux.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const MAX_BANNER_BYTES: usize = 512;
const MAX_BANNER_CHARS: usize = 200;
const BANNER_TIMEOUT: Duration = Duration::from_millis(1000);
const HTTP_PORTS: [u16; 5] = [80, 8000, 8008, 8080, 8888];

const COMMON_SERVICES: &[(u16, &str)] = &[
    (21, "ftp"),
    (22, "ssh"),
    (23, "telnet"),
    (25, "smtp"),
    (53, "dns"),
    (80, "http"),
    (110, "pop3"),
    (111, "rpcbind"),
    (135, "msrpc"),
    (139, "netbios-ssn"),
    (143, "imap"),
    (443, "https"),
    (445, "microsoft-ds"),
    (465, "smtps"),
    (587, "submission"),
    (993, "imaps"),
    (995, "pop3s"),
    (1433, "mssql"),
    (1521, "oracle"),
    (2049, "nfs"),
    (3306, "mysql"),
    (3389, "rdp"),
    (5432, "postgresql"),
    (5900, "vnc"),
    (6379, "redis"),
    (8000, "http-alt"),
    (8080, "http-proxy"),
    (8443, "https-alt"),
    (9200, "elasticsearch"),
    (27017, "mongodb"),
];

const BANNER_HINTS: &[(&str, &str)] = &[
    ("SSH-", "ssh"),
    ("HTTP/", "http"),
    ("220", "ftp/smtp"),
    ("+OK", "pop3"),
    ("* OK", "imap"),
    ("RFB ", "vnc"),
];

#[derive(Debug)]
pub struct ScanParams {
    pub hosts: Vec<Ipv4Addr>,
    pub ports: Vec<u16>,
    pub timeout: Duration,
    pub concurrency: usize,
    pub grab_banners: bool,
    /// Most probes started per second across all workers (None = no limit).
    /// Used for public targets so a scan doesn't look like an attack.
    pub max_rate: Option<u32>,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct OpenPort {
    pub host: String,
    pub port: u16,
    pub service: String,
    pub banner: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Summary {
    pub hosts: usize,
    pub ports_per_host: usize,
    pub open: usize,
    pub closed: usize,
    pub filtered: usize,
    pub duration_s: f64,
    pub complete: bool,
}

#[derive(Debug, Serialize)]
pub struct ScanResult {
    pub summary: Summary,
    pub open_ports: Vec<OpenPort>,
}

enum State {
    Open(Option<String>),
    Closed,
    Filtered,
}

/// Keep printable ASCII only, so a hostile service cannot inject markup or control codes.
pub fn sanitize_banner(raw: &[u8]) -> Option<String> {
    let text: String = raw
        .iter()
        .map(|&b| {
            if (32..127).contains(&b) {
                b as char
            } else {
                ' '
            }
        })
        .collect();
    let cleaned: String = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(MAX_BANNER_CHARS)
        .collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

pub fn guess_service(port: u16, banner: Option<&str>) -> String {
    if let Some(b) = banner {
        if let Some((_, name)) = BANNER_HINTS
            .iter()
            .find(|(prefix, _)| b.starts_with(prefix))
        {
            return (*name).to_string();
        }
    }
    COMMON_SERVICES
        .iter()
        .find(|(p, _)| *p == port)
        .map_or("unknown", |(_, n)| n)
        .to_string()
}

async fn read_banner(stream: &mut TcpStream, port: u16) -> Option<String> {
    let mut buf = [0u8; MAX_BANNER_BYTES];
    let mut n = timeout(BANNER_TIMEOUT, stream.read(&mut buf))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(0);
    // Silent HTTP servers wait for a request: send a minimal one, once.
    if n == 0
        && HTTP_PORTS.contains(&port)
        && timeout(BANNER_TIMEOUT, stream.write_all(b"HEAD / HTTP/1.0\r\n\r\n"))
            .await
            .is_ok_and(|r| r.is_ok())
    {
        n = timeout(BANNER_TIMEOUT, stream.read(&mut buf))
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(0);
    }
    sanitize_banner(&buf[..n])
}

async fn probe(addr: SocketAddr, connect_timeout: Duration, grab_banner: bool) -> State {
    match timeout(connect_timeout, TcpStream::connect(addr)).await {
        Err(_) => State::Filtered,
        Ok(Err(e)) => match e.kind() {
            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset => {
                State::Closed
            }
            _ => State::Filtered,
        },
        // The stream is dropped (and the socket closed) when this arm ends.
        Ok(Ok(mut stream)) => State::Open(if grab_banner {
            read_banner(&mut stream, addr.port()).await
        } else {
            None
        }),
    }
}

#[derive(Default)]
struct WorkerTally {
    open: Vec<OpenPort>,
    closed: usize,
    filtered: usize,
}

/// Scan every host/port pair. `should_stop` is checked before each probe.
pub async fn run_scan(
    params: ScanParams,
    should_stop: Arc<dyn Fn() -> bool + Send + Sync>,
) -> ScanResult {
    let started = Instant::now();
    let total = params.hosts.len() * params.ports.len();
    let params = Arc::new(params);
    let next = Arc::new(AtomicUsize::new(0));
    // Shared pacing: each probe takes the next free time slot.
    let pacer = params.max_rate.filter(|&r| r > 0).map(|rate| {
        (
            Duration::from_secs(1) / rate,
            Arc::new(tokio::sync::Mutex::new(Instant::now())),
        )
    });

    // A fixed pool of workers pulls probes from a shared counter, so at most
    // `concurrency` sockets are open at once and memory stays flat.
    let mut workers = tokio::task::JoinSet::new();
    for _ in 0..params.concurrency.min(total).max(1) {
        let (params, next, should_stop) = (params.clone(), next.clone(), should_stop.clone());
        let pacer = pacer.clone();
        workers.spawn(async move {
            let mut tally = WorkerTally::default();
            loop {
                if should_stop() {
                    break;
                }
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= total {
                    break;
                }
                if let Some((interval, slot)) = &pacer {
                    let start = {
                        let mut next_slot = slot.lock().await;
                        let start = (*next_slot).max(Instant::now());
                        *next_slot = start + *interval;
                        start
                    };
                    tokio::time::sleep_until(start.into()).await;
                    if should_stop() {
                        break;
                    }
                }
                let host = params.hosts[i / params.ports.len()];
                let port = params.ports[i % params.ports.len()];
                match probe(
                    SocketAddr::from((host, port)),
                    params.timeout,
                    params.grab_banners,
                )
                .await
                {
                    State::Open(banner) => tally.open.push(OpenPort {
                        host: host.to_string(),
                        port,
                        service: guess_service(port, banner.as_deref()),
                        banner,
                    }),
                    State::Closed => tally.closed += 1,
                    State::Filtered => tally.filtered += 1,
                }
            }
            tally
        });
    }

    let mut all = WorkerTally::default();
    while let Some(joined) = workers.join_next().await {
        if let Ok(t) = joined {
            all.open.extend(t.open);
            all.closed += t.closed;
            all.filtered += t.filtered;
        }
    }
    all.open.sort_by_key(|o| {
        (
            o.host.parse::<Ipv4Addr>().map(u32::from).unwrap_or(0),
            o.port,
        )
    });

    ScanResult {
        summary: Summary {
            hosts: params.hosts.len(),
            ports_per_host: params.ports.len(),
            open: all.open.len(),
            closed: all.closed,
            filtered: all.filtered,
            duration_s: (started.elapsed().as_secs_f64() * 100.0).round() / 100.0,
            // Complete only if every probe ran (false after cancel or timeout).
            complete: all.open.len() + all.closed + all.filtered == total,
        },
        open_ports: all.open,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// Local server that sends a hostile-looking banner, then closes.
    async fn banner_server() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let _ = sock
                    .write_all(b"SSH-2.0-TestServer\r\n\x1b[31m<script>x</script>")
                    .await;
            }
        });
        port
    }

    async fn free_port() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    }

    fn params(ports: Vec<u16>) -> ScanParams {
        ScanParams {
            hosts: vec![Ipv4Addr::LOCALHOST],
            ports,
            timeout: Duration::from_millis(300),
            concurrency: 20,
            grab_banners: true,
            max_rate: None,
        }
    }

    fn never() -> Arc<dyn Fn() -> bool + Send + Sync> {
        Arc::new(|| false)
    }

    #[tokio::test]
    async fn finds_open_port_banner_and_closed_port() {
        let open = banner_server().await;
        let closed = free_port().await;
        let r = run_scan(params(vec![open, closed]), never()).await;
        // Windows retries a refused connection for about a second, so with a
        // short timeout a closed port can show as filtered there.
        let closed_or_filtered = if cfg!(windows) {
            r.summary.closed + r.summary.filtered
        } else {
            r.summary.closed
        };
        assert_eq!(
            (r.summary.open, closed_or_filtered, r.summary.complete),
            (1, 1, true)
        );
        let entry = &r.open_ports[0];
        assert_eq!((entry.port, entry.service.as_str()), (open, "ssh"));
        let banner = entry.banner.as_deref().unwrap();
        assert!(banner.starts_with("SSH-2.0-TestServer"));
        assert!(!banner.contains('\x1b'));
    }

    #[tokio::test]
    async fn banner_grab_can_be_disabled() {
        let open = banner_server().await;
        let mut p = params(vec![open]);
        p.grab_banners = false;
        assert_eq!(run_scan(p, never()).await.open_ports[0].banner, None);
    }

    #[tokio::test]
    async fn rate_limit_spaces_out_probes() {
        let mut p = params((1..=21).collect());
        p.timeout = Duration::from_millis(100);
        p.max_rate = Some(50); // one probe every 20 ms
        let started = Instant::now();
        let r = run_scan(p, never()).await;
        let s = r.summary;
        assert_eq!(s.open + s.closed + s.filtered, 21);
        // 21 probes need 20 gaps of 20 ms, even with 20 workers.
        assert!(
            started.elapsed() >= Duration::from_millis(390),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn cancellation_stops_and_reports_incomplete() {
        let r = run_scan(params((1..2000).collect()), Arc::new(|| true)).await;
        assert!(!r.summary.complete);
        assert_eq!(r.summary.open + r.summary.closed + r.summary.filtered, 0);
    }

    #[tokio::test]
    async fn unroutable_host_is_filtered_within_timeout() {
        let start = Instant::now();
        let mut p = params(vec![80, 81]);
        p.hosts = vec![Ipv4Addr::new(192, 0, 2, 1)]; // TEST-NET-1, never routed
        p.timeout = Duration::from_millis(200);
        let r = run_scan(p, never()).await;
        assert_eq!(r.summary.open, 0);
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn sanitize_and_guess() {
        assert_eq!(sanitize_banner(b""), None);
        assert_eq!(sanitize_banner(&[0, 1, 2]), None);
        assert_eq!(sanitize_banner(&[b'A'; 5000]).unwrap().len(), 200);
        assert_eq!(
            sanitize_banner(b"OK\xe9 ready").as_deref(),
            Some("OK ready")
        );
        assert_eq!(guess_service(2222, Some("SSH-2.0-OpenSSH")), "ssh");
        assert_eq!(guess_service(3306, None), "mysql");
        assert_eq!(guess_service(40000, None), "unknown");
    }

    /// Leak check: repeated scans must not leave sockets open.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn no_socket_leak_over_repeated_scans() {
        let _turn = crate::IO_TEST_LOCK.lock().await;
        let open = banner_server().await;
        let ports: Vec<u16> = std::iter::once(open).chain(20000..20200).collect();
        let fds = || -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .flatten()
                .map(|e| {
                    std::fs::read_link(e.path())
                        .map(|t| t.display().to_string())
                        .unwrap_or_default()
                })
                .filter(|t| t.starts_with("socket:")) // other tests' runtimes open epoll fds in parallel
                .collect();
            v.sort();
            v
        };
        run_scan(params(ports.clone()), never()).await; // warm-up
        let before = fds();
        for _ in 0..10 {
            run_scan(params(ports.clone()), never()).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let after = fds();
        assert!(
            after.len() <= before.len() + 2,
            "sockets {before:?} -> {after:?}"
        );
    }
}
