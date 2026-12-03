//! Small dependency-free encoding helpers shared by every layer.

/// Encodes bytes as standard Base64 (with padding).
pub fn base64_encode(data: &[u8]) -> String {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::new();
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i];
        let b1 = if i + 1 < data.len() { data[i + 1] } else { 0 };
        let b2 = if i + 2 < data.len() { data[i + 2] } else { 0 };

        result.push(CHARSET[(b0 >> 2) as usize] as char);
        result.push(CHARSET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);

        if i + 1 < data.len() {
            result.push(CHARSET[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            result.push('=');
        }

        if i + 2 < data.len() {
            result.push(CHARSET[(b2 & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
        i += 3;
    }
    result
}

/// Decodes standard Base64, ignoring characters outside the alphabet.
pub fn base64_decode(data: &str) -> Option<Vec<u8>> {
    let mut result = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0;

    for b in data.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => continue,
        } as u32;

        buf = (buf << 6) | val;
        bits += 6;

        if bits >= 8 {
            bits -= 8;
            result.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(result)
}

/// Makes a string safe to print on a terminal or write to a log.
///
/// Control characters (including ANSI escape introducers) are replaced, so a
/// hostile SSID or router response cannot rewrite the terminal or forge log
/// lines. Printable Unicode is preserved.
pub fn sanitize_display(input: &str) -> String {
    input
        .chars()
        .map(|ch| if ch.is_control() { '\u{FFFD}' } else { ch })
        .collect()
}

/// Gently sanitizes interactive user input without mangling printable text,
/// internal spaces, punctuation, or Unicode. Removes control characters (such
/// as `\r`, `\n`, `\0`, `\t`, and terminal escapes) and optionally trims outer
/// whitespace.
pub fn sanitize_user_input(input: &str, trim_outer: bool) -> String {
    let cleaned: String = input.chars().filter(|ch| !ch.is_control()).collect();
    if trim_outer {
        cleaned.trim().to_string()
    } else {
        cleaned
    }
}

/// Truncates on a character boundary and appends an ellipsis when shortened.
pub fn truncate_display(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_string();
    }
    let mut out: String = input.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// Percent-encodes everything except RFC 3986 unreserved characters.
pub fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{:02X}", b));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_and_pads() {
        let cases: &[&[u8]] = &[b"", b"f", b"fo", b"foo", b"foobar", b"\x00\xFF\x10"];
        for case in cases {
            let encoded = base64_encode(case);
            assert_eq!(base64_decode(&encoded).as_deref(), Some(*case));
        }
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"f"), "Zg==");
    }

    #[test]
    fn url_encoding_preserves_unreserved_characters() {
        assert_eq!(url_encode("aZ09-_.~"), "aZ09-_.~");
        assert_eq!(url_encode("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9");
    }

    #[test]
    fn display_sanitising_removes_terminal_control() {
        assert_eq!(sanitize_display("Cafe\u{1b}[2J"), "Cafe\u{FFFD}[2J");
        assert_eq!(sanitize_display("a\nb"), "a\u{FFFD}b");
        assert_eq!(sanitize_display("normal ✓"), "normal ✓");
        assert_eq!(truncate_display("abcdef", 3), "abc…");
        assert_eq!(truncate_display("abc", 3), "abc");
    }

    #[test]
    fn user_input_sanitizing_strips_control_chars_gently() {
        assert_eq!(
            sanitize_user_input("  Office Wi-Fi \r\n", true),
            "Office Wi-Fi"
        );
        assert_eq!(
            sanitize_user_input("alice+tag@example.com\u{1b}[2J", true),
            "alice+tag@example.com[2J"
        );
        assert_eq!(sanitize_user_input("Cafe's  Net!", true), "Cafe's  Net!");
        assert_eq!(sanitize_user_input("  p@ss word  ", false), "  p@ss word  ");
    }
}
