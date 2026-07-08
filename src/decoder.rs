//! Decoding utilities for base64, hex, octal, and escape sequences.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;

/// Attempt to base64-decode a string using standard and URL-safe alphabets.
/// Returns the decoded bytes as a lossy UTF-8 string.
pub fn decode_base64(input: &str) -> Option<String> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.len() < 4 {
        return None;
    }
    // Try standard alphabet.
    if let Ok(bytes) = STANDARD.decode(&cleaned) {
        if let Ok(s) = String::from_utf8(bytes) {
            return Some(s);
        }
    }
    // Try URL-safe no-pad.
    if let Ok(bytes) = URL_SAFE_NO_PAD.decode(&cleaned) {
        if let Ok(s) = String::from_utf8(bytes) {
            return Some(s);
        }
    }
    // Try with padding stripped/added.
    let padded = match cleaned.len() % 4 {
        2 => format!("{}==", cleaned),
        3 => format!("{}=", cleaned),
        _ => cleaned.clone(),
    };
    if let Ok(bytes) = STANDARD.decode(&padded) {
        if let Ok(s) = String::from_utf8(bytes) {
            return Some(s);
        }
    }
    None
}

/// Heuristic: does the string look like valid base64?
pub fn looks_like_base64(input: &str) -> bool {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.len() < 8 {
        return false;
    }
    // Base64 alphabet (standard + URL-safe).
    let valid = cleaned.chars().all(|c| {
        c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '-' || c == '_' || c == '='
    });
    if !valid {
        return false;
    }
    // Must decode successfully to something printable-ish.
    decode_base64(&cleaned).is_some()
}

/// Decode `\xNN` hex escape sequences into the corresponding characters.
pub fn decode_hex_escapes(input: &str) -> String {
    let mut out = String::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 3 < bytes.len() && bytes[i] == b'\\' && bytes[i + 1] == b'x' {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 2]), hex_val(bytes[i + 3])) {
                let val = (h << 4) | l;
                if let Some(ch) = char::from_u32(val as u32) {
                    out.push(ch);
                } else {
                    out.push(val as char);
                }
                i += 4;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

/// Decode `\NNN` octal escape sequences (1-3 octal digits).
pub fn decode_octal_escapes(input: &str) -> String {
    let mut out = String::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() && (bytes[i + 1] as char).is_digit(8) {
            let mut val: u32 = 0;
            let mut j = i + 1;
            let mut count = 0;
            while j < bytes.len() && count < 3 {
                if let Some(d) = (bytes[j] as char).to_digit(8) {
                    val = val * 8 + d;
                    j += 1;
                    count += 1;
                } else {
                    break;
                }
            }
            if let Some(ch) = char::from_u32(val & 0xFF) {
                out.push(ch);
            }
            i = j;
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

/// Decode ANSI-C quoting escapes inside `$'...'`: `\xNN`, `\NNN`, `\n`, `\t`, etc.
pub fn decode_ansi_c(input: &str) -> String {
    let mut out = String::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let n = bytes[i + 1];
            let mut advanced = false;
            let decoded = match n {
                b'n' => Some('\n'),
                b't' => Some('\t'),
                b'r' => Some('\r'),
                b'\\' => Some('\\'),
                b'\'' => Some('\''),
                b'"' => Some('"'),
                b'a' => Some('\x07'),
                b'b' => Some('\x08'),
                b'f' => Some('\x0c'),
                b'v' => Some('\x0b'),
                b'e' => Some('\x1b'),
                b'0'..=b'7' => {
                    // Octal escape (up to 3 digits).
                    let mut val: u32 = 0;
                    let mut j = i + 1;
                    let mut count = 0;
                    while j < bytes.len() && count < 3 {
                        if let Some(d) = (bytes[j] as char).to_digit(8) {
                            val = val * 8 + d;
                            j += 1;
                            count += 1;
                        } else {
                            break;
                        }
                    }
                    i = j;
                    advanced = true;
                    char::from_u32(val & 0xFF)
                }
                b'x' if i + 3 < bytes.len() => {
                    if let (Some(h), Some(l)) = (hex_val(bytes[i + 2]), hex_val(bytes[i + 3])) {
                        let val = (h << 4) | l;
                        i += 4;
                        advanced = true;
                        return_char(val)
                    } else {
                        i += 2;
                        advanced = true;
                        Some('\\')
                    }
                }
                _ => Some(n as char),
            };
            if let Some(ch) = decoded {
                out.push(ch);
            }
            if !advanced {
                i += 2;
            }
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

/// Decode printf-style escape sequences (`\xNN`, `\NNN`, `\n`, `\t`).
pub fn decode_printf_escapes(input: &str) -> String {
    // printf escapes are essentially the same as ANSI-C quoting.
    decode_ansi_c(input)
}

/// Decode a hex string (e.g. "414243") into the corresponding bytes as a
/// lossy UTF-8 string.
pub fn decode_hex_string(input: &str) -> Option<String> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.len() < 4 || cleaned.len() % 2 != 0 {
        return None;
    }
    if !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = Vec::with_capacity(cleaned.len() / 2);
    let chars: Vec<char> = cleaned.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let h = hex_val(chars[i] as u8)?;
        let l = hex_val(chars[i + 1] as u8)?;
        bytes.push((h << 4) | l);
        i += 2;
    }
    String::from_utf8(bytes).ok()
}

/// Apply ROT13 to a string.
pub fn rot13(input: &str) -> String {
    input
        .chars()
        .map(|c| {
            let code = c as u32;
            if c.is_ascii_uppercase() {
                char::from_u32((code - b'A' as u32 + 13) % 26 + b'A' as u32).unwrap_or(c)
            } else if c.is_ascii_lowercase() {
                char::from_u32((code - b'a' as u32 + 13) % 26 + b'a' as u32).unwrap_or(c)
            } else {
                c
            }
        })
        .collect()
}

/// Reverse a string.
pub fn reverse(input: &str) -> String {
    input.chars().rev().collect()
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn return_char(val: u8) -> Option<char> {
    char::from_u32(val as u32)
}

/// Shannon entropy in bits per character (0-8). Used to flag high-entropy
/// strings that are likely encoded payloads.
pub fn shannon_entropy(input: &str) -> f64 {
    if input.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for b in input.bytes() {
        counts[b as usize] += 1;
    }
    let len = input.len() as f64;
    let mut entropy = 0.0;
    for &count in counts.iter() {
        if count == 0 {
            continue;
        }
        let p = count as f64 / len;
        entropy -= p * p.log2();
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_base64_decode() {
        assert_eq!(decode_base64("aGVsbG8="), Some("hello".to_string()));
        assert_eq!(
            decode_base64("Y2F0IC9ldGMvcGFzc3dk"),
            Some("cat /etc/passwd".to_string())
        );
    }

    #[test]
    fn test_hex_escapes() {
        assert_eq!(decode_hex_escapes("\\x63\\x61\\x74"), "cat");
        assert_eq!(decode_hex_escapes("normal \\x41 text"), "normal A text");
    }

    #[test]
    fn test_octal_escapes() {
        assert_eq!(decode_octal_escapes("\\143\\141\\164"), "cat");
    }

    #[test]
    fn test_ansi_c() {
        assert_eq!(decode_ansi_c(r"\x63\x61\x74"), "cat");
        assert_eq!(decode_ansi_c(r"hello\nworld"), "hello\nworld");
    }

    #[test]
    fn test_hex_string() {
        assert_eq!(decode_hex_string("636174"), Some("cat".to_string()));
        assert_eq!(decode_hex_string("zz"), None);
    }

    #[test]
    fn test_rot13() {
        assert_eq!(rot13("hello"), "uryyb");
        assert_eq!(rot13("uryyb"), "hello");
    }

    #[test]
    fn test_reverse() {
        assert_eq!(reverse("dlrow"), "world");
    }

    #[test]
    fn test_entropy() {
        let e = shannon_entropy("aaaaaaaaaa");
        assert!(e < 0.1);
        let e2 = shannon_entropy("abcdefghij");
        assert!(e2 > 3.0);
    }
}
