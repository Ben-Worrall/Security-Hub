//! Phishing email analyzer: reads a raw email (.eml), checks its headers,
//! links, attachments and wording, and scores how likely it is to be phishing.
//! Nothing in the email is opened, fetched or run.

use std::collections::HashSet;

use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine;
use serde::Serialize;

use crate::text::{clean, is_deceptive};

const MAX_HEADER_BYTES: usize = 256 * 1024;
const MAX_HEADERS: usize = 500;
const MAX_DEPTH: usize = 6;
const MAX_PARTS: usize = 200;
const MAX_TEXT: usize = 1024 * 1024;
const MAX_LINKS: usize = 100;
const MAX_ATTACHMENTS: usize = 50;

const SHORTENERS: &[&str] = &[
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
    "rb.gy",
    "t.ly",
];
const RISKY_TLDS: &[&str] = &[
    "zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf", "work", "rest", "cam",
];
const FREEMAIL: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "yahoo.com",
    "aol.com",
    "proton.me",
    "protonmail.com",
    "icloud.com",
    "gmx.com",
    "gmx.net",
    "mail.ru",
    "yandex.com",
];
/// Brand keyword and the domains that really belong to it.
const BRANDS: &[(&str, &[&str])] = &[
    ("paypal", &["paypal.com"]),
    (
        "microsoft",
        &[
            "microsoft.com",
            "live.com",
            "office.com",
            "microsoftonline.com",
            "outlook.com",
        ],
    ),
    ("office365", &["microsoft.com", "office.com"]),
    ("apple", &["apple.com", "icloud.com"]),
    ("icloud", &["icloud.com", "apple.com"]),
    (
        "amazon",
        &["amazon.com", "amazon.co.uk", "amazon.de", "amazonaws.com"],
    ),
    ("netflix", &["netflix.com"]),
    ("google", &["google.com", "gmail.com", "googlemail.com"]),
    (
        "facebook",
        &["facebook.com", "facebookmail.com", "meta.com"],
    ),
    ("instagram", &["instagram.com"]),
    ("linkedin", &["linkedin.com"]),
    ("dropbox", &["dropbox.com"]),
    ("docusign", &["docusign.com", "docusign.net"]),
    ("dhl", &["dhl.com", "dhl.de"]),
    ("fedex", &["fedex.com"]),
    ("wellsfargo", &["wellsfargo.com"]),
    ("coinbase", &["coinbase.com"]),
    ("binance", &["binance.com"]),
];
const PRESSURE: &[&str] = &[
    "urgent",
    "immediately",
    "act now",
    "within 24 hours",
    "within 48 hours",
    "suspended",
    "will be closed",
    "verify your account",
    "verify your identity",
    "confirm your",
    "unusual activity",
    "unusual sign-in",
    "security alert",
    "password expires",
    "password will expire",
    "update your payment",
    "payment failed",
    "payment declined",
    "wire transfer",
    "gift card",
    "bitcoin",
    "click here",
    "reset your password",
    "final notice",
    "limited time",
    "your account has been",
];
const EXEC_EXT: &[&str] = &[
    "exe", "scr", "js", "jse", "vbs", "vbe", "bat", "cmd", "com", "pif", "msi", "hta", "lnk",
    "ps1", "jar", "wsf", "cpl", "reg",
];
const RISKY_EXT: &[&str] = &[
    "html", "htm", "shtml", "svg", "iso", "img", "vhd", "docm", "xlsm", "pptm", "one",
];
const ARCHIVE_EXT: &[&str] = &["zip", "rar", "7z", "gz", "tar", "cab"];

#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
    Low,
    Info,
}

#[derive(Serialize, Debug)]
pub struct Finding {
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    pub points: u32,
}

#[derive(Serialize, Default)]
pub struct Summary {
    pub subject: String,
    pub from_name: String,
    pub from_address: String,
    pub reply_to: Option<String>,
    pub return_path: Option<String>,
    pub to: String,
    pub date: String,
    pub score: u32,
    pub verdict: &'static str,
}

#[derive(Serialize, Default)]
pub struct Authentication {
    pub spf: Option<String>,
    pub dkim: Option<String>,
    pub dmarc: Option<String>,
}

#[derive(Serialize)]
pub struct Hop {
    pub from: String,
    pub by: String,
    pub date: String,
}

#[derive(Serialize)]
pub struct Link {
    pub url: String,
    pub host: String,
    pub text: Option<String>,
    pub flags: Vec<String>,
}

#[derive(Serialize)]
pub struct Attachment {
    pub filename: String,
    pub content_type: String,
    pub size: usize,
    pub flags: Vec<String>,
}

#[derive(Serialize)]
pub struct Analysis {
    pub summary: Summary,
    pub authentication: Authentication,
    pub received: Vec<Hop>,
    pub links: Vec<Link>,
    pub attachments: Vec<Attachment>,
    pub findings: Vec<Finding>,
}

// ------------------------------------------------------------------ parsing

type Headers = Vec<(String, String)>;

fn header<'a>(h: &'a Headers, name: &str) -> Option<&'a str> {
    h.iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Split a message (or MIME part) into unfolded headers and body.
fn split_message(raw: &[u8]) -> (Headers, &[u8]) {
    let limit = raw.len().min(MAX_HEADER_BYTES);
    let (head_end, body_start) = raw[..limit]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, i + 4))
        .or_else(|| {
            raw[..limit]
                .windows(2)
                .position(|w| w == b"\n\n")
                .map(|i| (i, i + 2))
        })
        .unwrap_or((limit, limit));
    let head = String::from_utf8_lossy(&raw[..head_end]);
    let mut headers: Headers = Vec::new();
    for line in head.lines() {
        if line.starts_with([' ', '\t']) {
            if let Some((_, v)) = headers.last_mut() {
                if v.len() < 16 * 1024 {
                    v.push(' ');
                    v.push_str(line.trim());
                }
            }
        } else if let Some((name, value)) = line.split_once(':') {
            if headers.len() >= MAX_HEADERS {
                break;
            }
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    (headers, raw.get(body_start..).unwrap_or_default())
}

fn lenient_b64() -> GeneralPurpose {
    GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
    )
}

fn decode_b64(data: &[u8]) -> Vec<u8> {
    let mut compact: Vec<u8> = data
        .iter()
        .copied()
        .filter(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/')
        .collect();
    if compact.len() % 4 == 1 {
        compact.pop(); // a lone trailing character can never decode
    }
    lenient_b64().decode(&compact).unwrap_or_default()
}

fn decode_qp(data: &[u8], header_mode: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        match data[i] {
            b'=' => {
                let hex = |b: u8| (b as char).to_digit(16);
                match (data.get(i + 1).copied(), data.get(i + 2).copied()) {
                    (Some(b'\r'), Some(b'\n')) => i += 3,
                    (Some(b'\n'), _) => i += 2,
                    (Some(a), Some(b)) if hex(a).is_some() && hex(b).is_some() => {
                        out.push((hex(a).unwrap_or(0) * 16 + hex(b).unwrap_or(0)) as u8);
                        i += 3;
                    }
                    _ => {
                        out.push(b'=');
                        i += 1;
                    }
                }
            }
            b'_' if header_mode => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

fn to_text(bytes: &[u8], charset: &str) -> String {
    match charset.to_ascii_lowercase().as_str() {
        "iso-8859-1" | "latin1" | "windows-1252" | "cp1252" | "iso-8859-15" => {
            bytes.iter().map(|&b| b as char).collect()
        }
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// Decode RFC 2047 encoded words like =?UTF-8?B?...?= in a header value.
fn decode_words(value: &str) -> String {
    let mut out = String::new();
    let mut rest = value;
    let mut after_word = false;
    for _ in 0..50 {
        let Some(start) = rest.find("=?") else { break };
        let parsed = (|| {
            let after = &rest[start + 2..];
            let (charset, after) = after.split_once('?')?;
            let (enc, after) = after.split_once('?')?;
            let end = after.find("?=")?;
            Some((charset, enc, &after[..end], &after[end + 2..]))
        })();
        let Some((charset, enc, text, tail)) = parsed else {
            break;
        };
        let before = &rest[..start];
        if !(after_word && before.trim().is_empty()) {
            out.push_str(before); // whitespace between two encoded words is dropped
        }
        let bytes = if enc.eq_ignore_ascii_case("b") {
            decode_b64(text.as_bytes())
        } else {
            decode_qp(text.as_bytes(), true)
        };
        out.push_str(&to_text(&bytes, charset));
        after_word = true;
        rest = tail;
    }
    out.push_str(rest);
    out
}

fn param(value: &str, name: &str) -> Option<String> {
    for part in value.split(';').skip(1) {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let k = k.trim();
        if k.eq_ignore_ascii_case(name) || k.eq_ignore_ascii_case(&format!("{name}*")) {
            let v = v.trim().trim_matches('"');
            // RFC 2231 form: utf-8''file%20name.pdf
            let v = v.rsplit_once("''").map_or(v, |(_, s)| s);
            return Some(percent_decode(v));
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if let Some(v) = s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Default)]
struct Parts {
    text: String,
    html: String,
    attachments: Vec<(String, String, usize)>,
    count: usize,
}

fn walk_part(headers: &Headers, body: &[u8], depth: usize, parts: &mut Parts) {
    parts.count += 1;
    if depth > MAX_DEPTH || parts.count > MAX_PARTS {
        return;
    }
    let ctype_raw = header(headers, "content-type").unwrap_or("text/plain");
    let ctype = ctype_raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let disposition = header(headers, "content-disposition").unwrap_or("");
    let filename = param(disposition, "filename")
        .or_else(|| param(ctype_raw, "name"))
        .map(|f| decode_words(&f));

    if ctype.starts_with("multipart/") {
        let Some(boundary) =
            param(ctype_raw, "boundary").filter(|b| !b.is_empty() && b.len() <= 200)
        else {
            return;
        };
        let delim = format!("--{boundary}");
        let text = body;
        let mut sections = Vec::new();
        let mut pos = 0;
        while let Some(i) = find(&text[pos..], delim.as_bytes()) {
            sections.push(pos + i);
            pos += i + delim.len();
            if sections.len() > MAX_PARTS {
                break;
            }
        }
        for w in sections.windows(2) {
            let start = w[0] + delim.len();
            let chunk = &text[start..w[1]];
            if chunk.starts_with(b"--") {
                break;
            }
            let chunk = chunk
                .strip_prefix(b"\r\n")
                .or_else(|| chunk.strip_prefix(b"\n"))
                .unwrap_or(chunk);
            let (h, b) = split_message(chunk);
            walk_part(&h, b, depth + 1, parts);
        }
        return;
    }
    if ctype == "message/rfc822" {
        let (h, b) = split_message(body);
        walk_part(&h, b, depth + 1, parts);
        return;
    }
    let encoding = header(headers, "content-transfer-encoding")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let is_attachment =
        filename.is_some() || disposition.to_ascii_lowercase().starts_with("attachment");
    if is_attachment || !(ctype == "text/plain" || ctype == "text/html") {
        if parts.attachments.len() < MAX_ATTACHMENTS {
            let size = if encoding == "base64" {
                body.iter()
                    .filter(|b| b.is_ascii_alphanumeric() || **b == b'+' || **b == b'/')
                    .count()
                    * 3
                    / 4
            } else {
                body.len()
            };
            parts
                .attachments
                .push((filename.unwrap_or_else(|| "(no name)".into()), ctype, size));
        }
        return;
    }
    let decoded = match encoding.as_str() {
        "base64" => decode_b64(body),
        "quoted-printable" => decode_qp(body, false),
        _ => body.to_vec(),
    };
    let charset = param(ctype_raw, "charset").unwrap_or_else(|| "utf-8".into());
    let out = if ctype == "text/html" {
        &mut parts.html
    } else {
        &mut parts.text
    };
    if out.len() < MAX_TEXT {
        let text = to_text(&decoded, &charset);
        let room = MAX_TEXT - out.len();
        out.extend(text.chars().take(room));
        out.push('\n');
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

// ----------------------------------------------------------- addresses/URLs

/// (display name, address) from a From/Reply-To style header value.
fn parse_address(value: &str) -> (String, String) {
    let value = decode_words(value);
    if let (Some(lt), Some(gt)) = (value.rfind('<'), value.rfind('>')) {
        if lt < gt {
            let name = value[..lt].trim().trim_matches('"').trim().to_string();
            return (name, value[lt + 1..gt].trim().to_ascii_lowercase());
        }
    }
    let addr = value
        .split_whitespace()
        .find(|t| t.contains('@'))
        .unwrap_or("")
        .trim_matches(|c| c == '<' || c == '>' || c == '"');
    (String::new(), addr.to_ascii_lowercase())
}

fn domain_of(addr: &str) -> &str {
    addr.rsplit_once('@')
        .map_or("", |(_, d)| d.trim_end_matches('>'))
}

/// The registrable part of a host: "a.b.example.co.uk" -> "example.co.uk".
fn base_domain(host: &str) -> String {
    let labels: Vec<&str> = host
        .trim_end_matches('.')
        .split('.')
        .filter(|l| !l.is_empty())
        .collect();
    let n = labels.len();
    if n <= 2 {
        return labels.join(".");
    }
    let two_level = ["co", "com", "org", "net", "ac", "gov", "edu", "ne", "or"]
        .contains(&labels[n - 2])
        && labels[n - 1].len() == 2;
    labels[n - if two_level { 3 } else { 2 }..].join(".")
}

fn is_ip(host: &str) -> bool {
    host.starts_with('[')
        || (host.split('.').count() == 4
            && host
                .split('.')
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())))
}

/// Host of a URL, and whether it hides a destination behind "user@".
fn url_host(url: &str) -> Option<(String, bool)> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#', '\\']).next()?;
    let (has_userinfo, hostport) = match authority.rsplit_once('@') {
        Some((_, h)) => (true, h),
        None => (false, authority),
    };
    let host = if hostport.starts_with('[') {
        hostport.split(']').next().map(|h| format!("{h}]"))?
    } else {
        hostport.split(':').next()?.to_string()
    };
    (!host.is_empty()).then(|| (host.to_ascii_lowercase(), has_userinfo))
}

fn decode_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&#38;", "&")
        .replace("&quot;", "\"")
        .replace("&#x2F;", "/")
        .replace("&#47;", "/")
}

fn strip_tags(html: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for c in html.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            c if !in_tag => out.push(c),
            _ => {}
        }
    }
    decode_entities(&out)
}

/// Links as (url, anchor text) from HTML anchors and bare URLs in text.
fn extract_links(text: &str, html: &str) -> Vec<(String, Option<String>)> {
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    let mut seen = HashSet::new();
    let lower = html.to_ascii_lowercase();
    let mut pos = 0;
    while out.len() < MAX_LINKS * 2 {
        let Some(i) = lower[pos..].find("<a") else {
            break;
        };
        let start = pos + i;
        let Some(tag_end) = lower[start..].find('>').map(|e| start + e) else {
            break;
        };
        let tag = &html[start..tag_end];
        let tag_lower = &lower[start..tag_end];
        let close = lower[tag_end..]
            .find("</a")
            .map_or(lower.len(), |e| tag_end + e);
        if let Some(h) = tag_lower.find("href=") {
            let v = &tag[h + 5..];
            let href = if let Some(q) = v.strip_prefix('"') {
                q.split('"').next()
            } else if let Some(q) = v.strip_prefix('\'') {
                q.split('\'').next()
            } else {
                v.split(|c: char| c.is_whitespace() || c == '>').next()
            }
            .unwrap_or("");
            let href = decode_entities(href.trim());
            if href.starts_with("http://") || href.starts_with("https://") {
                let anchor = clean(&strip_tags(html.get(tag_end + 1..close).unwrap_or("")), 120);
                seen.insert(anchor.clone()); // a URL shown as link text is not itself a link
                if seen.insert(href.clone()) {
                    out.push((href, (!anchor.is_empty()).then_some(anchor)));
                }
            }
        }
        pos = close.max(tag_end + 1).min(lower.len());
    }
    let plain = format!("{text}\n{}", strip_tags(html));
    for scheme in ["https://", "http://"] {
        let mut pos = 0;
        while let Some(i) = plain[pos..].find(scheme) {
            let start = pos + i;
            let end = plain[start..]
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']')
                })
                .map_or(plain.len(), |e| start + e);
            let url = plain[start..end]
                .trim_end_matches(['.', ',', ';'])
                .to_string();
            if seen.insert(url.clone()) && out.len() < MAX_LINKS * 2 {
                out.push((url, None));
            }
            pos = end.max(start + scheme.len());
        }
    }
    out.truncate(MAX_LINKS);
    out
}

fn looks_like_domain(text: &str) -> Option<String> {
    let t = text.trim().to_ascii_lowercase();
    let candidate = if t.contains("://") {
        url_host(&t)?.0
    } else {
        t.split(['/', ' '])
            .next()?
            .trim_start_matches("www.")
            .to_string()
    };
    let ok = candidate.contains('.')
        && candidate
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
        && candidate
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    ok.then_some(candidate)
}

fn brand_mismatch(host_or_name: &str, real_domain: &str) -> Option<&'static str> {
    let text = host_or_name.to_ascii_lowercase();
    let base = base_domain(real_domain);
    BRANDS
        .iter()
        .find(|(brand, domains)| {
            text.contains(brand)
                && !domains
                    .iter()
                    .any(|d| base == *d || base.ends_with(&format!(".{d}")))
        })
        .map(|(brand, _)| *brand)
}

fn brand_label(brand: &str) -> &str {
    match brand {
        "paypal" => "PayPal",
        "microsoft" => "Microsoft",
        "office365" => "Office 365",
        "apple" => "Apple",
        "icloud" => "iCloud",
        "amazon" => "Amazon",
        "netflix" => "Netflix",
        "google" => "Google",
        "facebook" => "Facebook",
        "instagram" => "Instagram",
        "linkedin" => "LinkedIn",
        "dropbox" => "Dropbox",
        "docusign" => "DocuSign",
        "dhl" => "DHL",
        "fedex" => "FedEx",
        "wellsfargo" => "Wells Fargo",
        "coinbase" => "Coinbase",
        "binance" => "Binance",
        other => other,
    }
}

/// Each flag: (kind, description, points). Points count once per kind per email.
fn link_flags(
    url: &str,
    host: &str,
    userinfo: bool,
    text: Option<&str>,
) -> Vec<(&'static str, String, u32)> {
    let mut flags = Vec::new();
    if is_ip(host) {
        flags.push((
            "ip",
            "Goes to an IP address instead of a domain".to_string(),
            15,
        ));
    }
    if userinfo {
        flags.push((
            "userinfo",
            "Contains @, which hides the real destination".to_string(),
            15,
        ));
    }
    if host.split('.').any(|l| l.starts_with("xn--")) {
        flags.push((
            "punycode",
            "Punycode domain (possible lookalike letters)".to_string(),
            15,
        ));
    }
    let base = if is_ip(host) {
        host.to_string()
    } else {
        base_domain(host)
    };
    if SHORTENERS.contains(&base.as_str()) {
        flags.push((
            "shortener",
            "Link shortener hides the destination".to_string(),
            10,
        ));
    }
    if let Some(brand) = brand_mismatch(host, host).map(brand_label) {
        flags.push((
            "brand",
            format!("Uses the name \"{brand}\" on a domain that is not {brand}'s"),
            20,
        ));
    }
    if let Some(shown) = text.and_then(looks_like_domain) {
        if base_domain(&shown) != base {
            flags.push((
                "mismatch",
                format!("Text says {shown} but the link goes to {base}"),
                25,
            ));
        }
    }
    if host
        .rsplit('.')
        .next()
        .is_some_and(|tld| RISKY_TLDS.contains(&tld))
    {
        flags.push((
            "tld",
            "Top-level domain often used for abuse".to_string(),
            5,
        ));
    }
    if url.starts_with("http://") {
        flags.push(("http", "Not encrypted (http)".to_string(), 2));
    }
    flags
}

fn attachment_flags(name: &str) -> Vec<(String, u32, Severity)> {
    let mut flags = Vec::new();
    if name.chars().any(is_deceptive) {
        flags.push((
            "File name uses hidden right-to-left characters to fake its extension".to_string(),
            30,
            Severity::High,
        ));
    }
    let lower: String = name
        .chars()
        .filter(|c| !is_deceptive(*c))
        .collect::<String>()
        .to_ascii_lowercase();
    let pieces: Vec<&str> = lower.rsplit('.').collect();
    let ext = if pieces.len() > 1 { pieces[0] } else { "" };
    if EXEC_EXT.contains(&ext) {
        flags.push((
            format!(".{ext} files run code when opened"),
            30,
            Severity::High,
        ));
    } else if RISKY_EXT.contains(&ext) {
        flags.push((
            format!(".{ext} files are often used to deliver malware or fake login pages"),
            15,
            Severity::Medium,
        ));
    } else if ARCHIVE_EXT.contains(&ext) {
        flags.push((
            "Archives can hide malicious files from scanners".to_string(),
            5,
            Severity::Low,
        ));
    }
    if pieces.len() > 2
        && ["pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"].contains(&pieces[1])
        && !ext.is_empty()
        && ext != pieces[1]
    {
        flags.push((
            format!(
                "Double extension .{}.{ext} disguises the file type",
                pieces[1]
            ),
            20,
            Severity::High,
        ));
    }
    flags
}

/// Pull "spf=pass" style results out of Authentication-Results headers.
fn auth_results(headers: &Headers) -> Authentication {
    let mut auth = Authentication::default();
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("authentication-results") {
            continue;
        }
        let lower = value.to_ascii_lowercase();
        for (key, slot) in [
            ("spf=", &mut auth.spf),
            ("dkim=", &mut auth.dkim),
            ("dmarc=", &mut auth.dmarc),
        ] {
            if slot.is_some() {
                continue;
            }
            if let Some(i) = lower.find(key) {
                let v: String = lower[i + key.len()..]
                    .chars()
                    .take_while(char::is_ascii_alphabetic)
                    .collect();
                if !v.is_empty() {
                    *slot = Some(v);
                }
            }
        }
    }
    if auth.spf.is_none() {
        if let Some(v) = header(headers, "received-spf") {
            let word: String = v
                .trim()
                .chars()
                .take_while(char::is_ascii_alphabetic)
                .collect();
            if !word.is_empty() {
                auth.spf = Some(word.to_ascii_lowercase());
            }
        }
    }
    auth
}

fn received_hops(headers: &Headers) -> Vec<Hop> {
    headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("received"))
        .take(20)
        .map(|(_, v)| {
            let (route, date) = v.rsplit_once(';').unwrap_or((v, ""));
            let field = |key: &str| {
                let lower = route.to_ascii_lowercase();
                lower
                    .find(key)
                    .map(|i| {
                        let rest = &route[i + key.len()..];
                        let end = rest
                            .to_ascii_lowercase()
                            .find(" by ")
                            .filter(|_| key == "from ")
                            .unwrap_or(rest.len());
                        let rest = &rest[..end];
                        let end = rest.find([';']).unwrap_or(rest.len());
                        clean(&rest[..end], 120)
                    })
                    .unwrap_or_default()
            };
            let by = field("by ");
            let by = by
                .split(" with ")
                .next()
                .unwrap_or("")
                .split(" id ")
                .next()
                .unwrap_or("")
                .to_string();
            Hop {
                from: field("from "),
                by,
                date: clean(date, 60),
            }
        })
        .collect()
}

// ---------------------------------------------------------------- analysis

pub fn analyze(raw: &[u8]) -> Result<Analysis, String> {
    let (headers, body) = split_message(raw);
    if header(&headers, "from").is_none()
        && header(&headers, "subject").is_none()
        && header(&headers, "received").is_none()
    {
        return Err("This doesn't look like an email. Paste the full raw message (with headers) or open a .eml file.".into());
    }
    let mut parts = Parts::default();
    walk_part(&headers, body, 0, &mut parts);

    let mut findings: Vec<Finding> = Vec::new();
    let mut add = |severity, title: String, detail: String, points| {
        findings.push(Finding {
            severity,
            title,
            detail,
            points,
        })
    };

    let subject = decode_words(header(&headers, "subject").unwrap_or(""));
    let (from_name, from_addr) = parse_address(header(&headers, "from").unwrap_or(""));
    let reply_to = header(&headers, "reply-to")
        .map(|v| parse_address(v).1)
        .filter(|a| !a.is_empty());
    let return_path = header(&headers, "return-path")
        .map(|v| parse_address(v).1)
        .filter(|a| !a.is_empty());
    let from_domain = domain_of(&from_addr).to_string();
    let from_base = base_domain(&from_domain);

    // Sender authentication
    let auth = auth_results(&headers);
    fn res(v: &Option<String>) -> &str {
        v.as_deref().unwrap_or("")
    }
    match res(&auth.dmarc) {
        "fail" => add(Severity::High, "DMARC failed".into(), "The sender's domain says mail like this should be rejected; the From address is very likely forged.".into(), 30),
        "pass" => add(Severity::Info, "DMARC passed".into(), format!("The message really came from a server allowed to send for {from_base}. That does not make the domain itself trustworthy."), 0),
        _ => {}
    }
    match res(&auth.spf) {
        "fail" => add(
            Severity::High,
            "SPF failed".into(),
            "The sending server is not allowed to send mail for this domain.".into(),
            20,
        ),
        "softfail" => add(
            Severity::Medium,
            "SPF soft fail".into(),
            "The sending server is probably not allowed to send mail for this domain.".into(),
            10,
        ),
        _ => {}
    }
    if res(&auth.dkim) == "fail" {
        add(
            Severity::Medium,
            "DKIM signature failed".into(),
            "The message was changed in transit or the signature was forged.".into(),
            15,
        );
    }
    if auth.spf.is_none() && auth.dkim.is_none() && auth.dmarc.is_none() {
        add(Severity::Info, "No authentication results".into(), "The email has no SPF/DKIM/DMARC results, so the sender cannot be verified. Results are added by the receiving mail server; export the email from your mail client to include them.".into(), 0);
    }

    // Sender identity
    if let Some(rt) = &reply_to {
        let rt_base = base_domain(domain_of(rt));
        if !rt_base.is_empty() && rt_base != from_base {
            add(Severity::Medium, "Replies go to a different domain".into(), format!("Sent from {from_base} but replies go to {rt_base}. Scammers do this to receive your answer."), 15);
        }
    }
    if let Some(rp) = &return_path {
        let rp_base = base_domain(domain_of(rp));
        if !rp_base.is_empty() && rp_base != from_base {
            add(Severity::Low, "Envelope sender differs from From".into(), format!("Bounce address is at {rp_base}. Common for mailing services, but also for spoofed mail."), 5);
        }
    }
    if let Some(shown) = from_name.split_whitespace().find(|t| t.contains('@')) {
        let shown = shown
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '@' && c != '.')
            .to_ascii_lowercase();
        if !shown.is_empty() && shown != from_addr {
            add(
                Severity::High,
                "Display name shows a different address".into(),
                format!("The name shows {shown}, but the mail is really from {from_addr}."),
                25,
            );
        }
    }
    if let Some(brand) = brand_mismatch(&from_name, &from_domain).map(brand_label) {
        add(
            Severity::High,
            format!("Claims to be {brand}, sent from {from_base}"),
            format!(
                "The sender name mentions {brand}, but the address is not on a {brand} domain."
            ),
            20,
        );
    }
    let org_words = [
        "support", "security", "team", "billing", "admin", "service", "bank", "helpdesk", "account",
    ];
    let name_lower = from_name.to_ascii_lowercase();
    if FREEMAIL.contains(&from_base.as_str()) && org_words.iter().any(|w| name_lower.contains(w)) {
        add(Severity::Medium, "Organisation name on a free email account".into(), format!("\"{}\" is sending from a free {from_base} address. Real companies use their own domain.", clean(&from_name, 60)), 15);
    }
    if from_name.chars().chain(subject.chars()).any(is_deceptive) {
        add(
            Severity::Medium,
            "Hidden characters in sender or subject".into(),
            "Zero-width or right-to-left characters are used to dodge filters or fake text.".into(),
            15,
        );
    }
    if header(&headers, "message-id").is_none() {
        add(
            Severity::Low,
            "No Message-ID".into(),
            "Real mail servers almost always add one; bulk or forged mail often lacks it.".into(),
            5,
        );
    }

    // Links
    let mut links = Vec::new();
    let mut link_points: Vec<(&str, u32)> = Vec::new();
    for (url, text) in extract_links(&parts.text, &parts.html) {
        let Some((host, userinfo)) = url_host(&url) else {
            continue;
        };
        let flags = link_flags(&url, &host, userinfo, text.as_deref());
        for (kind, _, p) in &flags {
            if !link_points.iter().any(|(k, _)| k == kind) {
                link_points.push((kind, *p));
            }
        }
        links.push(Link {
            url: clean(&url, 300),
            host: clean(&host, 120),
            text: text.map(|t| clean(&t, 120)),
            flags: flags.into_iter().map(|(_, f, _)| clean(&f, 160)).collect(),
        });
    }
    let flagged = links
        .iter()
        .filter(|l| l.flags.iter().any(|f| f != "Not encrypted (http)"))
        .count();
    if flagged > 0 {
        let points: u32 = link_points.iter().map(|(_, p)| p).sum::<u32>().min(40);
        add(
            if points >= 15 {
                Severity::High
            } else {
                Severity::Medium
            },
            format!(
                "{flagged} suspicious link{}",
                if flagged == 1 { "" } else { "s" }
            ),
            "See the links list for what is wrong with each.".into(),
            points,
        );
    }

    // Attachments
    let mut attachments = Vec::new();
    for (name, ctype, size) in parts.attachments {
        let flags = attachment_flags(&name);
        if let Some(worst) = flags.iter().map(|f| f.2).min() {
            let detail = flags
                .iter()
                .map(|f| f.0.as_str())
                .collect::<Vec<_>>()
                .join(". ");
            let points = flags.iter().map(|f| f.1).sum::<u32>().min(35);
            add(
                worst,
                format!("Risky attachment: {}", clean(&name, 80)),
                format!("{detail}."),
                points,
            );
        }
        attachments.push(Attachment {
            filename: clean(&name, 120),
            content_type: clean(&ctype, 80),
            size,
            flags: flags.into_iter().map(|(f, _, _)| f).collect(),
        });
    }

    // Wording
    let words =
        format!("{subject}\n{}\n{}", parts.text, strip_tags(&parts.html)).to_ascii_lowercase();
    let hits: Vec<&str> = PRESSURE
        .iter()
        .copied()
        .filter(|p| words.contains(p))
        .collect();
    if !hits.is_empty() {
        let points = (hits.len() as u32 * 5).min(25);
        add(
            if hits.len() >= 3 {
                Severity::Medium
            } else {
                Severity::Low
            },
            "Pressure or urgency wording".into(),
            format!(
                "Uses phrases like \"{}\". Phishing rushes you so you don't stop to check.",
                hits.iter()
                    .take(4)
                    .copied()
                    .collect::<Vec<_>>()
                    .join("\", \"")
            ),
            points,
        );
    }

    let score = findings.iter().map(|f| f.points).sum::<u32>().min(100);
    findings.sort_by(|a, b| b.points.cmp(&a.points).then(a.severity.cmp(&b.severity)));
    let verdict = match score {
        60.. => "Likely phishing",
        30..=59 => "Suspicious",
        _ => "Low risk",
    };
    Ok(Analysis {
        summary: Summary {
            subject: clean(&subject, 200),
            from_name: clean(&from_name, 120),
            from_address: clean(&from_addr, 120),
            reply_to: reply_to.map(|r| clean(&r, 120)),
            return_path: return_path.map(|r| clean(&r, 120)),
            to: clean(&decode_words(header(&headers, "to").unwrap_or("")), 200),
            date: clean(header(&headers, "date").unwrap_or(""), 60),
            score,
            verdict,
        },
        authentication: Authentication {
            spf: auth.spf.map(|s| clean(&s, 20)),
            dkim: auth.dkim.map(|s| clean(&s, 20)),
            dmarc: auth.dmarc.map(|s| clean(&s, 20)),
        },
        received: received_hops(&headers),
        links,
        attachments,
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHISH: &str = "Received: from mail.evil-host.ru (mail.evil-host.ru [203.0.113.9]) by mx.example.com with ESMTP id abc; Tue, 1 Dec 2026 10:00:00 +0000\r
Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=paypal.com; dkim=none; dmarc=fail header.from=paypal.com\r
From: \"PayPal Security <service@paypal.com>\" <alerts@paypa1-secure.top>\r
Reply-To: help@collector.example.net\r
Subject: =?UTF-8?B?VXJnZW50OiB5b3VyIGFjY291bnQgaGFzIGJlZW4gc3VzcGVuZGVk?=\r
To: you@example.com\r
MIME-Version: 1.0\r
Content-Type: multipart/mixed; boundary=\"b1\"\r
\r
--b1\r
Content-Type: text/html; charset=utf-8\r
Content-Transfer-Encoding: quoted-printable\r
\r
<p>Unusual activity detected. Verify your account within 24 hours.</p>\r
<a href=3D\"http://203.0.113.9/login\">https://www.paypal.com/signin</a>\r
<a href=3D\"https://bit.ly/x\">here</a>\r
--b1\r
Content-Type: application/octet-stream; name=\"invoice.pdf.exe\"\r
Content-Disposition: attachment; filename=\"invoice.pdf.exe\"\r
Content-Transfer-Encoding: base64\r
\r
TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAA=\r
--b1--\r
";

    const CLEAN: &str = "Received: from mail.example.org by mx.example.com; Tue, 1 Dec 2026 10:00:00 +0000\r
Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=example.org; dkim=pass header.d=example.org; dmarc=pass\r
From: Alice Smith <alice@example.org>\r
To: bob@example.com\r
Subject: Lunch on Friday?\r
Message-ID: <123@example.org>\r
Date: Tue, 1 Dec 2026 10:00:00 +0000\r
Content-Type: text/plain; charset=utf-8\r
\r
Hi Bob, are we still on for lunch? The menu is at https://example.org/menu\r
";

    #[test]
    fn flags_a_phishing_email() {
        let a = analyze(PHISH.as_bytes()).unwrap();
        assert_eq!(a.summary.verdict, "Likely phishing", "{:?}", a.findings);
        assert_eq!(a.summary.subject, "Urgent: your account has been suspended");
        assert_eq!(a.summary.from_address, "alerts@paypa1-secure.top");
        assert_eq!(a.authentication.dmarc.as_deref(), Some("fail"));
        let titles: Vec<&str> = a.findings.iter().map(|f| f.title.as_str()).collect();
        for want in [
            "DMARC failed",
            "SPF failed",
            "Display name shows a different address",
            "Replies go to a different domain",
        ] {
            assert!(titles.contains(&want), "missing {want}: {titles:?}");
        }
        let ip_link = a.links.iter().find(|l| l.host == "203.0.113.9").unwrap();
        assert!(ip_link.flags.iter().any(|f| f.contains("IP address")));
        assert!(
            ip_link
                .flags
                .iter()
                .any(|f| f.contains("Text says www.paypal.com")
                    || f.contains("Text says paypal.com")),
            "{:?}",
            ip_link.flags
        );
        assert!(a
            .links
            .iter()
            .any(|l| l.flags.iter().any(|f| f.contains("shortener"))));
        let att = &a.attachments[0];
        assert_eq!(att.filename, "invoice.pdf.exe");
        assert!(att.flags.iter().any(|f| f.contains("Double extension")));
        assert_eq!(a.received[0].by, "mx.example.com");
    }

    #[test]
    fn clean_email_is_low_risk() {
        let a = analyze(CLEAN.as_bytes()).unwrap();
        assert_eq!(a.summary.verdict, "Low risk");
        assert_eq!(a.summary.score, 0, "{:?}", a.findings);
        assert_eq!(a.links.len(), 1);
        assert!(a.links[0].flags.is_empty());
    }

    #[test]
    fn rejects_non_email() {
        assert!(analyze(b"just some words").is_err());
    }

    #[test]
    fn helpers() {
        assert_eq!(
            decode_words("=?utf-8?Q?Hello_World?= =?utf-8?Q?!?="),
            "Hello World!"
        );
        assert_eq!(decode_words("plain"), "plain");
        assert_eq!(
            url_host("https://user@evil.com:8080/x"),
            Some(("evil.com".into(), true))
        );
        assert_eq!(base_domain("login.paypal.com.evil.co.uk"), "evil.co.uk");
        assert!(brand_mismatch("paypal-login.com", "paypal-login.com").is_some());
        assert!(brand_mismatch("www.paypal.com", "www.paypal.com").is_none());
        assert!(attachment_flags("report\u{202E}fdp.exe")
            .iter()
            .any(|f| f.2 == Severity::High));
        assert!(attachment_flags("photo.jpg").is_empty());
    }

    #[test]
    fn hostile_input_never_panics() {
        let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
        let mut rand = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let base = PHISH.as_bytes();
        for cut in (0..base.len()).step_by(7) {
            let _ = analyze(&base[..cut]);
        }
        for _ in 0..3000 {
            let mut bytes = base.to_vec();
            for _ in 0..(rand() % 10 + 1) {
                let i = (rand() as usize) % bytes.len();
                bytes[i] = rand() as u8;
            }
            let _ = analyze(&bytes);
        }
        // Deep nesting and many parts stay bounded.
        let mut nested =
            String::from("From: a@b.c\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n");
        for _ in 0..500 {
            nested.push_str("--x\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n");
        }
        let _ = analyze(nested.as_bytes());
    }
}
