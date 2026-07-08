//! Shell script beautifier — re-indents scripts for readability.

/// Beautify a shell script by normalizing indentation based on control
/// structures (if/then/fi, for/do/done, case/esac, while, function braces).
pub fn beautify(input: &str) -> String {
    let mut out = String::new();
    let mut indent_level: usize = 0;
    let lines: Vec<&str> = input.lines().collect();

    for (idx, raw) in lines.iter().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            out.push('\n');
            continue;
        }

        // Determine if this line decreases indent (closing keyword).
        let dedent_before = is_closing_keyword(line);
        let effective_indent = if dedent_before {
            indent_level.saturating_sub(1)
        } else {
            indent_level
        };

        // Emit indentation.
        for _ in 0..effective_indent {
            out.push_str("    ");
        }
        out.push_str(line);
        if idx + 1 < lines.len() {
            out.push('\n');
        }

        // Adjust indent for next line.
        if is_closing_keyword(line) {
            indent_level = indent_level.saturating_sub(1);
        }
        if is_opening_keyword(line) {
            indent_level += 1;
        }
    }

    out
}

fn is_opening_keyword(line: &str) -> bool {
    let trimmed = line.trim();
    // if ...; then
    if trimmed.starts_with("if ") && trimmed.contains("then") {
        return true;
    }
    // for ...; do
    if (trimmed.starts_with("for ") || trimmed.starts_with("for\t"))
        && (trimmed.contains("do") || trimmed.ends_with(';'))
    {
        return true;
    }
    // while ...; do
    if trimmed.starts_with("while ") && trimmed.contains("do") {
        return true;
    }
    // until ...; do
    if trimmed.starts_with("until ") && trimmed.contains("do") {
        return true;
    }
    // case ... in
    if trimmed.starts_with("case ") && trimmed.ends_with("in") {
        return true;
    }
    // function name() {
    if trimmed.ends_with('{') && (trimmed.contains("()") || trimmed.starts_with("function")) {
        return true;
    }
    // then / do / in on their own line
    if trimmed == "then" || trimmed == "do" || trimmed == "in" {
        return true;
    }
    false
}

fn is_closing_keyword(line: &str) -> bool {
    let trimmed = line.trim();
    matches!(trimmed, "fi" | "done" | "esac" | "}" | "elif" | "else")
        || trimmed.starts_with("elif ")
        || trimmed.starts_with("else")
        || trimmed.starts_with(";;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_beautify_if() {
        let input = "if true; then\necho yes\nfi\n";
        let out = beautify(input);
        assert!(out.contains("    echo yes"));
    }

    #[test]
    fn test_beautify_for() {
        let input = "for i in 1 2 3; do\necho $i\ndone\n";
        let out = beautify(input);
        assert!(out.contains("    echo $i"));
    }

    #[test]
    fn test_beautify_case() {
        let input = "case $x in\na)\necho a\n;;\nesac\n";
        let out = beautify(input);
        assert!(out.contains("    echo a"));
    }

    #[test]
    fn test_beautify_preserves_simple() {
        let input = "echo hello\nls -la\n";
        let out = beautify(input);
        assert!(out.contains("echo hello"));
        assert!(out.contains("ls -la"));
    }
}
