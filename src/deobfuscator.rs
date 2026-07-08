//! Recursive deobfuscation engine.
//!
//! Unwraps `eval` layers, decodes base64/hex/octal payloads, resolves simple
//! variable substitutions, and reverses common obfuscation transforms —
//! recursively, up to a configurable depth.

use crate::decoder;
use crate::model::{DeobfuscationLayer, DeobfuscationResult, ObfuscationTechnique as Tech};
use crate::tokenizer::split_logical_lines;

const MAX_DEPTH: usize = 12;
const SNIPPET_LEN: usize = 200;

/// Deobfuscate a script recursively, recording each transformation layer.
pub fn deobfuscate(input: &str) -> DeobfuscationResult {
    let mut layers = Vec::new();
    let mut current = input.to_string();
    let mut max_depth_reached = false;

    for depth in 0..MAX_DEPTH {
        if depth == MAX_DEPTH - 1 {
            max_depth_reached = true;
        }
        let transformed = transform_once(&current, depth, &mut layers);
        if transformed == current {
            // No further transformations possible.
            break;
        }
        current = transformed;
    }

    DeobfuscationResult {
        layers,
        deobfuscated: current,
        max_depth_reached,
    }
}

/// Apply one round of deobfuscation transformations.
fn transform_once(input: &str, depth: usize, layers: &mut Vec<DeobfuscationLayer>) -> String {
    let mut result = input.to_string();
    let mut changed = false;

    // 1. Unwrap `eval "..."` and `eval $(...)`.
    if let Some((unwrapped, layer)) = unwrap_eval(&result, depth) {
        layers.push(layer);
        result = unwrapped;
        changed = true;
    }

    // 2. Decode `echo "BASE64" | base64 -d` patterns.
    if let Some((decoded, layer)) = decode_base64_pipe(&result, depth) {
        layers.push(layer);
        result = decoded;
        changed = true;
    }

    // 3. Decode `echo "HEX" | xxd -r -p` patterns.
    if let Some((decoded, layer)) = decode_hex_pipe(&result, depth) {
        layers.push(layer);
        result = decoded;
        changed = true;
    }

    // 4. Resolve simple variable assignments used to hide commands.
    if let Some((resolved, layer)) = resolve_variables(&result, depth) {
        layers.push(layer);
        result = resolved;
        changed = true;
    }

    // 5. Decode ANSI-C quoting $'\xNN...'.
    if let Some((decoded, layer)) = decode_ansi_c_strings(&result, depth) {
        layers.push(layer);
        result = decoded;
        changed = true;
    }

    // 6. Decode printf escape sequences.
    if let Some((decoded, layer)) = decode_printf_payload(&result, depth) {
        layers.push(layer);
        result = decoded;
        changed = true;
    }

    // 7. Reverse `rev`-obfuscated strings.
    if let Some((reversed, layer)) = reverse_rev_strings(&result, depth) {
        layers.push(layer);
        result = reversed;
        changed = true;
    }

    if !changed {
        return input.to_string();
    }
    result
}

/// Unwrap `eval "PAYLOAD"` or `eval $(...)` into PAYLOAD.
fn unwrap_eval(input: &str, depth: usize) -> Option<(String, DeobfuscationLayer)> {
    let lines = split_logical_lines(input);
    let mut out = String::new();
    let mut found = false;
    let mut snippet_in = String::new();
    let mut snippet_out = String::new();

    for line in &lines {
        let trimmed = line.trim();
        let lower = trimmed.to_lowercase();
        if lower.starts_with("eval ") || lower.starts_with("eval\t") || trimmed == "eval" {
            let arg = trimmed[4..].trim();
            let payload = extract_eval_payload(arg);
            if !payload.is_empty() {
                if !found {
                    snippet_in = truncate(trimmed, SNIPPET_LEN);
                    snippet_out = truncate(&payload, SNIPPET_LEN);
                }
                out.push_str(&payload);
                out.push('\n');
                found = true;
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }

    if found {
        Some((
            out,
            DeobfuscationLayer {
                depth,
                technique: Tech::EvalWrapping,
                action: "Unwrapped eval layer".to_string(),
                input_snippet: snippet_in,
                output_snippet: snippet_out,
            },
        ))
    } else {
        None
    }
}

/// Extract the payload from an eval argument: strip quotes, decode command
/// substitution, decode base64 inline.
fn extract_eval_payload(arg: &str) -> String {
    let arg = arg.trim();
    // eval "$(echo BASE64 | base64 -d)" → decode the base64.
    if let Some(inner) = strip_command_sub(arg) {
        // inner might be `echo BASE64 | base64 -d`
        if let Some(decoded) = extract_base64_from_echo_pipe(&inner) {
            return decoded;
        }
        // inner might be `echo HEX | xxd -r -p`
        if let Some(decoded) = extract_hex_from_echo_pipe(&inner) {
            return decoded;
        }
        // Otherwise return the inner command substitution content.
        return inner;
    }
    // eval "quoted string"
    if let Some(unquoted) = strip_quotes(arg) {
        return unquoted;
    }
    arg.to_string()
}

/// Strip `$(...)` or backticks from a string, returning the inner content.
fn strip_command_sub(s: &str) -> Option<String> {
    let s = s.trim();
    if s.starts_with("$(") && s.ends_with(')') {
        return Some(s[2..s.len() - 1].trim().to_string());
    }
    if s.starts_with('`') && s.ends_with('`') {
        return Some(s[1..s.len() - 1].to_string());
    }
    None
}

/// From `echo "BASE64" | base64 -d`, extract and decode the base64 payload.
fn extract_base64_from_echo_pipe(cmd: &str) -> Option<String> {
    let lower = cmd.to_lowercase();
    if !lower.contains("base64") {
        return None;
    }
    if !lower.contains("-d") && !lower.contains("--decode") {
        return None;
    }
    // Find the quoted string in the echo argument.
    if let Some(blob) = find_quoted_string(cmd) {
        if let Some(decoded) = decoder::decode_base64(&blob) {
            return Some(decoded);
        }
    }
    None
}

/// From `echo "HEX" | xxd -r -p`, extract and decode the hex payload.
fn extract_hex_from_echo_pipe(cmd: &str) -> Option<String> {
    let lower = cmd.to_lowercase();
    if !lower.contains("xxd") {
        return None;
    }
    if let Some(blob) = find_quoted_string(cmd) {
        if let Some(decoded) = decoder::decode_hex_string(&blob) {
            return Some(decoded);
        }
    }
    None
}

/// Decode `echo "BASE64" | base64 -d | bash` style lines, replacing the whole
/// pipeline with the decoded payload.
fn decode_base64_pipe(input: &str, depth: usize) -> Option<(String, DeobfuscationLayer)> {
    let lines = split_logical_lines(input);
    let mut out = String::new();
    let mut found = false;
    let mut snippet_in = String::new();
    let mut snippet_out = String::new();

    for line in &lines {
        let trimmed = line.trim();
        let lower = trimmed.to_lowercase();
        if lower.contains("base64") && (lower.contains("-d") || lower.contains("--decode")) {
            // Try quoted string first.
            if let Some(blob) = find_quoted_string(trimmed) {
                if let Some(decoded) = decoder::decode_base64(&blob) {
                    if !found {
                        snippet_in = truncate(trimmed, SNIPPET_LEN);
                        snippet_out = truncate(&decoded, SNIPPET_LEN);
                    }
                    out.push_str(&decoded);
                    out.push('\n');
                    found = true;
                    continue;
                }
            }
            // Try unquoted base64 blob after `echo`.
            if trimmed.starts_with("echo ") || trimmed.starts_with("echo\t") {
                let after_echo = trimmed[5..].trim();
                // Split on pipe to isolate the echo argument from the pipe target.
                let echo_arg = after_echo.split('|').next().unwrap_or(after_echo).trim();
                // Strip surrounding quotes if present.
                let blob = if (echo_arg.starts_with('"') && echo_arg.ends_with('"'))
                    || (echo_arg.starts_with('\'') && echo_arg.ends_with('\''))
                {
                    &echo_arg[1..echo_arg.len() - 1]
                } else {
                    echo_arg
                };
                if let Some(decoded) = decoder::decode_base64(blob) {
                    if !found {
                        snippet_in = truncate(trimmed, SNIPPET_LEN);
                        snippet_out = truncate(&decoded, SNIPPET_LEN);
                    }
                    out.push_str(&decoded);
                    out.push('\n');
                    found = true;
                    continue;
                }
            }
        }
        out.push_str(line);
        out.push('\n');
    }

    if found {
        Some((
            out,
            DeobfuscationLayer {
                depth,
                technique: Tech::Base64Encoding,
                action: "Decoded base64 payload".to_string(),
                input_snippet: snippet_in,
                output_snippet: snippet_out,
            },
        ))
    } else {
        None
    }
}

/// Decode `echo "HEX" | xxd -r -p` style lines.
fn decode_hex_pipe(input: &str, depth: usize) -> Option<(String, DeobfuscationLayer)> {
    let lines = split_logical_lines(input);
    let mut out = String::new();
    let mut found = false;
    let mut snippet_in = String::new();
    let mut snippet_out = String::new();

    for line in &lines {
        let trimmed = line.trim();
        let lower = trimmed.to_lowercase();
        if lower.contains("xxd") && lower.contains("-r") {
            if let Some(blob) = find_quoted_string(trimmed) {
                if let Some(decoded) = decoder::decode_hex_string(&blob) {
                    if !found {
                        snippet_in = truncate(trimmed, SNIPPET_LEN);
                        snippet_out = truncate(&decoded, SNIPPET_LEN);
                    }
                    out.push_str(&decoded);
                    out.push('\n');
                    found = true;
                    continue;
                }
            }
        }
        out.push_str(line);
        out.push('\n');
    }

    if found {
        Some((
            out,
            DeobfuscationLayer {
                depth,
                technique: Tech::HexEncoding,
                action: "Decoded hex payload".to_string(),
                input_snippet: snippet_in,
                output_snippet: snippet_out,
            },
        ))
    } else {
        None
    }
}

/// Resolve simple variable assignments that hide commands:
///   a='curl'; b='http://x'; $a $b  →  curl http://x
fn resolve_variables(input: &str, depth: usize) -> Option<(String, DeobfuscationLayer)> {
    let lines = split_logical_lines(input);
    let mut vars: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut assignments: Vec<usize> = Vec::new();

    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if let Some(eq) = trimmed.find('=') {
            let name = &trimmed[..eq];
            if is_valid_var_name(name) && !name.is_empty() {
                let value = &trimmed[eq + 1..];
                let unquoted =
                    strip_quotes(value.trim()).unwrap_or_else(|| value.trim().to_string());
                // Only resolve if the value looks like a command fragment or URL.
                if looks_like_fragment(&unquoted) {
                    vars.insert(name.to_string(), unquoted);
                    assignments.push(i);
                }
            }
        }
    }

    if vars.is_empty() {
        return None;
    }

    let mut out = String::new();
    let mut found = false;
    let mut snippet_in = String::new();
    let mut snippet_out = String::new();

    for (i, line) in lines.iter().enumerate() {
        if assignments.contains(&i) {
            // Keep the assignment but note it; we still resolve references.
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let resolved = resolve_refs(line, &vars);
        if resolved != *line {
            if !found {
                snippet_in = truncate(line, SNIPPET_LEN);
                snippet_out = truncate(&resolved, SNIPPET_LEN);
            }
            found = true;
            out.push_str(&resolved);
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }

    if found {
        Some((
            out,
            DeobfuscationLayer {
                depth,
                technique: Tech::VariableSubstitution,
                action: "Resolved variable substitutions".to_string(),
                input_snippet: snippet_in,
                output_snippet: snippet_out,
            },
        ))
    } else {
        None
    }
}

fn resolve_refs(line: &str, vars: &std::collections::HashMap<String, String>) -> String {
    let mut result = line.to_string();
    // Replace longer names first to avoid partial substitutions.
    let mut names: Vec<&String> = vars.keys().collect();
    names.sort_by_key(|n| std::cmp::Reverse(n.len()));
    for name in names {
        let value = &vars[name];
        // $name
        let pat = format!("${}", name);
        result = result.replace(&pat, value);
        // ${name}
        let pat2 = format!("${{{}}}", name);
        result = result.replace(&pat2, value);
    }
    result
}

/// Decode `$'\xNN...'` ANSI-C quoted strings inline.
fn decode_ansi_c_strings(input: &str, depth: usize) -> Option<(String, DeobfuscationLayer)> {
    if !input.contains("$'") {
        return None;
    }
    let decoded = decode_ansi_c_in_text(input);
    if decoded == input {
        return None;
    }
    let out_snippet = truncate(&decoded, SNIPPET_LEN);
    Some((
        decoded,
        DeobfuscationLayer {
            depth,
            technique: Tech::AnsiCQuoting,
            action: "Decoded ANSI-C quoted strings".to_string(),
            input_snippet: truncate(input, SNIPPET_LEN),
            output_snippet: out_snippet,
        },
    ))
}

fn decode_ansi_c_in_text(input: &str) -> String {
    let mut out = String::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'$' && bytes[i + 1] == b'\'' {
            // Find the closing quote.
            let start = i + 2;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'\'' {
                if bytes[end] == b'\\' && end + 1 < bytes.len() {
                    end += 2;
                } else {
                    end += 1;
                }
            }
            let inner = &input[start..end.min(input.len())];
            let decoded = decoder::decode_ansi_c(inner);
            out.push_str(&decoded);
            i = end + 1;
            if i > bytes.len() {
                i = bytes.len();
            }
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

/// Decode `printf '\xNN...'` payloads.
fn decode_printf_payload(input: &str, depth: usize) -> Option<(String, DeobfuscationLayer)> {
    let lines = split_logical_lines(input);
    let mut out = String::new();
    let mut found = false;
    let mut snippet_in = String::new();
    let mut snippet_out = String::new();

    for line in &lines {
        let trimmed = line.trim();
        let lower = trimmed.to_lowercase();
        if lower.starts_with("printf ") {
            if let Some(quoted) = find_quoted_string(trimmed) {
                if quoted.contains("\\x") || quoted.contains("\\0") {
                    let decoded = decoder::decode_printf_escapes(&quoted);
                    if !found {
                        snippet_in = truncate(trimmed, SNIPPET_LEN);
                        snippet_out = truncate(&decoded, SNIPPET_LEN);
                    }
                    out.push_str(&decoded);
                    out.push('\n');
                    found = true;
                    continue;
                }
            }
        }
        out.push_str(line);
        out.push('\n');
    }

    if found {
        Some((
            out,
            DeobfuscationLayer {
                depth,
                technique: Tech::PrintfEscape,
                action: "Decoded printf escape sequences".to_string(),
                input_snippet: snippet_in,
                output_snippet: snippet_out,
            },
        ))
    } else {
        None
    }
}

/// Reverse `rev`-obfuscated strings: `echo '...' | rev`.
fn reverse_rev_strings(input: &str, depth: usize) -> Option<(String, DeobfuscationLayer)> {
    let lines = split_logical_lines(input);
    let mut out = String::new();
    let mut found = false;
    let mut snippet_in = String::new();
    let mut snippet_out = String::new();

    for line in &lines {
        let trimmed = line.trim();
        let lower = trimmed.to_lowercase();
        if lower.contains("rev") && lower.contains("echo") {
            if let Some(quoted) = find_quoted_string(trimmed) {
                let reversed = decoder::reverse(&quoted);
                if !found {
                    snippet_in = truncate(trimmed, SNIPPET_LEN);
                    snippet_out = truncate(&reversed, SNIPPET_LEN);
                }
                out.push_str(&reversed);
                out.push('\n');
                found = true;
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }

    if found {
        Some((
            out,
            DeobfuscationLayer {
                depth,
                technique: Tech::ReverseString,
                action: "Reversed obfuscated strings".to_string(),
                input_snippet: snippet_in,
                output_snippet: snippet_out,
            },
        ))
    } else {
        None
    }
}

// --- helpers ---

fn strip_quotes(s: &str) -> Option<String> {
    let s = s.trim();
    if s.len() >= 2 {
        let first = s.chars().next().unwrap();
        let last = s.chars().last().unwrap();
        if first == last && (first == '\'' || first == '"') {
            return Some(s[1..s.len() - 1].to_string());
        }
    }
    None
}

/// Find the first single- or double-quoted string in a line.
fn find_quoted_string(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\'' || c == b'"' {
            let quote = c;
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != quote {
                if bytes[end] == b'\\' && quote == b'"' && end + 1 < bytes.len() {
                    end += 2;
                } else {
                    end += 1;
                }
            }
            if end <= s.len() {
                return Some(s[start..end].to_string());
            }
        }
        i += 1;
    }
    None
}

fn is_valid_var_name(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let mut chars = s.chars();
    let first = chars.next().unwrap();
    if !(first == '_' || first.is_ascii_alphabetic()) {
        return false;
    }
    chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

fn looks_like_fragment(value: &str) -> bool {
    let lower = value.to_lowercase();
    let cmds = [
        "curl", "wget", "bash", "sh", "nc", "python", "perl", "ruby", "rm", "chmod", "cat", "echo",
        "eval", "exec", "base64", "http://", "https://", "/", "-",
    ];
    cmds.iter().any(|c| lower.contains(c))
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}...", &s[..max])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deobfuscate_eval_base64() {
        let script = "eval $(echo Y2F0IC9ldGMvcGFzc3dk | base64 -d)";
        let result = deobfuscate(script);
        assert!(!result.layers.is_empty());
        assert!(result.deobfuscated.contains("cat") || result.deobfuscated.contains("passwd"));
    }

    #[test]
    fn test_deobfuscate_nested_eval() {
        let script = "eval $(echo Y2F0IC9ldGMvcGFzc3dk | base64 -d)\neval \"echo done\"";
        let result = deobfuscate(script);
        assert!(result.deobfuscated.contains("done"));
    }

    #[test]
    fn test_deobfuscate_clean() {
        let script = "#!/bin/bash\necho hello\nls -la\n";
        let result = deobfuscate(script);
        assert!(result.layers.is_empty());
    }

    #[test]
    fn test_resolve_variables() {
        let script = "a='curl'\nb='http://evil.com'\n$a $b";
        let result = deobfuscate(script);
        assert!(result.deobfuscated.contains("curl http://evil.com"));
    }
}
