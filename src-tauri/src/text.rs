//! Cleaning for text that comes from untrusted sources (network traffic,
//! email, service banners) before it reaches the UI or a report.

/// Characters that can disguise text: bidi overrides/isolates and zero-width marks.
pub fn is_deceptive(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

/// Drop control and deceptive characters, collapse whitespace, cap the length.
pub fn clean(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0;
    let mut pending_space = false;
    for c in s.chars() {
        if c.is_whitespace() || c.is_control() || is_deceptive(c) {
            pending_space = !out.is_empty();
            continue;
        }
        if count >= max_chars {
            out.push('…');
            break;
        }
        if pending_space {
            out.push(' ');
            count += 1;
            pending_space = false;
        }
        out.push(c);
        count += 1;
    }
    out
}

/// Bytes to printable ASCII (anything else becomes a space), then [`clean`].
pub fn clean_ascii(raw: &[u8], max_chars: usize) -> String {
    let s: String = raw
        .iter()
        .map(|&b| {
            if (32..127).contains(&b) {
                b as char
            } else {
                ' '
            }
        })
        .collect();
    clean(&s, max_chars)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans() {
        assert_eq!(clean("  a\r\n\tb\u{0}c  ", 10), "a b c");
        assert_eq!(clean("invoice\u{202E}fdp.exe", 50), "invoice fdp.exe");
        assert_eq!(clean("abcdef", 3), "abc…");
        assert_eq!(clean_ascii(b"SSH-2.0\x1b[31m\xff", 50), "SSH-2.0 [31m");
    }
}
