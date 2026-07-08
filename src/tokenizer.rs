//! A pragmatic shell tokenizer.
//!
//! This is NOT a full POSIX shell parser. It tokenizes enough structure to
//! support deobfuscation analysis: words, quoted strings, variable references,
//! command/process substitution, operators, comments, and heredocs.

use crate::model::{Token, TokenKind};

/// A shell tokenizer that scans a script into tokens.
pub struct Tokenizer<'a> {
    input: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
}

impl<'a> Tokenizer<'a> {
    pub fn new(input: &'a str) -> Self {
        Self {
            input: input.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    /// Tokenize the entire input.
    pub fn tokenize(mut self) -> Vec<Token> {
        let mut tokens = Vec::new();
        while let Some(tok) = self.next_token() {
            tokens.push(tok);
        }
        tokens
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.input.get(self.pos + offset).copied()
    }

    fn advance(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.pos += 1;
        if c == b'\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(c)
    }

    fn skip_whitespace_inline(&mut self) {
        while let Some(c) = self.peek() {
            if c == b' ' || c == b'\t' {
                self.advance();
            } else {
                break;
            }
        }
    }

    fn next_token(&mut self) -> Option<Token> {
        // Skip leading whitespace (but not newlines).
        self.skip_whitespace_inline();
        let c = self.peek()?;

        let line = self.line;
        let col = self.col;

        // Newline.
        if c == b'\n' {
            self.advance();
            return Some(Token {
                kind: TokenKind::Newline,
                value: "\n".to_string(),
                line,
                col,
            });
        }

        // Line continuation: backslash-newline.
        if c == b'\\' && self.peek_at(1) == Some(b'\n') {
            self.advance();
            self.advance();
            return self.next_token();
        }

        // Comment.
        if c == b'#' {
            let mut value = String::new();
            while let Some(ch) = self.peek() {
                if ch == b'\n' {
                    break;
                }
                value.push(ch as char);
                self.advance();
            }
            return Some(Token {
                kind: TokenKind::Comment,
                value,
                line,
                col,
            });
        }

        // Operators.
        if let Some(op) = self.try_operator() {
            return Some(Token {
                kind: TokenKind::Operator,
                value: op,
                line,
                col,
            });
        }

        // Single-quoted string.
        if c == b'\'' {
            return Some(self.read_single_quote(line, col));
        }

        // Double-quoted string.
        if c == b'"' {
            return Some(self.read_double_quote(line, col));
        }

        // ANSI-C quoting: $'...'
        if c == b'$' && self.peek_at(1) == Some(b'\'') {
            self.advance(); // $
            return Some(self.read_ansi_c(line, col));
        }

        // Variable reference: $name, ${...}, ${!name}
        if c == b'$' {
            if let Some(tok) = self.try_dollar(line, col) {
                return Some(tok);
            }
        }

        // Backtick command substitution.
        if c == b'`' {
            return Some(self.read_backtick(line, col));
        }

        // Heredoc: <<DELIM or <<-DELIM
        if c == b'<' && self.peek_at(1) == Some(b'<') && self.peek_at(2) != Some(b'<') {
            return Some(self.read_heredoc(line, col));
        }

        // Otherwise, a bare word.
        Some(self.read_word(line, col))
    }

    fn try_operator(&mut self) -> Option<String> {
        let c = self.peek()?;
        let next = self.peek_at(1);
        // Two-char operators.
        if let Some(b) = next {
            let op = match (c, b) {
                (b'|', b'|') => "||",
                (b'&', b'&') => "&&",
                (b'>', b'>') => ">>",
                (b'<', b'<') => "<<",
                (b'&', b'>') => "&>",
                (b'>', b'&') => ">&",
                (b'<', b'&') => "<&",
                (b'|', b'&') => "|&",
                _ => "",
            };
            if !op.is_empty() {
                self.advance();
                self.advance();
                return Some(op.to_string());
            }
        }
        // Three-char operators.
        if c == b'&' && next == Some(b'>') && self.peek_at(2) == Some(b'>') {
            self.advance();
            self.advance();
            self.advance();
            return Some("&>>".to_string());
        }
        if c == b'>' && next == Some(b'>') && self.peek_at(2) == Some(b'&') {
            self.advance();
            self.advance();
            self.advance();
            return Some(">>&".to_string());
        }
        // Single-char operators.
        let single = match c {
            b'|' => "|",
            b'&' => "&",
            b';' => ";",
            b'>' => ">",
            b'<' => "<",
            b'(' => "(",
            b')' => ")",
            _ => return None,
        };
        self.advance();
        Some(single.to_string())
    }

    fn read_single_quote(&mut self, line: usize, col: usize) -> Token {
        self.advance(); // opening '
        let mut value = String::new();
        while let Some(c) = self.peek() {
            if c == b'\'' {
                self.advance();
                break;
            }
            value.push(c as char);
            self.advance();
        }
        Token {
            kind: TokenKind::SingleQuote,
            value,
            line,
            col,
        }
    }

    fn read_double_quote(&mut self, line: usize, col: usize) -> Token {
        self.advance(); // opening "
        let mut value = String::new();
        while let Some(c) = self.peek() {
            if c == b'"' {
                self.advance();
                break;
            }
            if c == b'\\' {
                // Escape inside double quotes: keep the backslash and next char.
                value.push('\\');
                self.advance();
                if let Some(n) = self.peek() {
                    value.push(n as char);
                    self.advance();
                }
                continue;
            }
            if c == b'$' {
                // Capture inline expansions within the double-quoted string.
                if self.peek_at(1) == Some(b'{') {
                    let (expansion, consumed) = read_braced_expansion(&self.input[self.pos..]);
                    value.push_str(&expansion);
                    for _ in 0..consumed {
                        self.advance();
                    }
                    continue;
                }
            }
            value.push(c as char);
            self.advance();
        }
        Token {
            kind: TokenKind::DoubleQuote,
            value,
            line,
            col,
        }
    }

    fn read_ansi_c(&mut self, line: usize, col: usize) -> Token {
        self.advance(); // opening '
        let mut value = String::new();
        while let Some(c) = self.peek() {
            if c == b'\'' {
                self.advance();
                break;
            }
            value.push(c as char);
            self.advance();
        }
        Token {
            kind: TokenKind::AnsiCString,
            value,
            line,
            col,
        }
    }

    fn try_dollar(&mut self, line: usize, col: usize) -> Option<Token> {
        // $((...)) arithmetic
        if self.peek_at(1) == Some(b'(') && self.peek_at(2) == Some(b'(') {
            self.advance(); // $
            self.advance(); // (
            self.advance(); // (
            let body = read_balanced(&self.input[self.pos..], b'(', b')');
            let consumed = body.len();
            for _ in 0..consumed {
                self.advance();
            }
            // consume closing ))
            if self.peek() == Some(b')') {
                self.advance();
            }
            if self.peek() == Some(b')') {
                self.advance();
            }
            return Some(Token {
                kind: TokenKind::Variable,
                value: format!("$(({}))", body),
                line,
                col,
            });
        }
        // $(...) command substitution
        if self.peek_at(1) == Some(b'(') {
            self.advance(); // $
            self.advance(); // (
            let body = read_balanced(&self.input[self.pos..], b'(', b')');
            let consumed = body.len();
            for _ in 0..consumed {
                self.advance();
            }
            if self.peek() == Some(b')') {
                self.advance();
            }
            return Some(Token {
                kind: TokenKind::CommandSub,
                value: body,
                line,
                col,
            });
        }
        // ${...} braced expansion
        if self.peek_at(1) == Some(b'{') {
            self.advance(); // $
            let (expansion, consumed) = read_braced_expansion(&self.input[self.pos..]);
            for _ in 0..consumed {
                self.advance();
            }
            return Some(Token {
                kind: TokenKind::Variable,
                value: expansion,
                line,
                col,
            });
        }
        // $name — simple variable
        if let Some(n) = self.peek_at(1) {
            if n == b'_' || n.is_ascii_alphabetic() {
                self.advance(); // $
                let mut name = String::new();
                while let Some(ch) = self.peek() {
                    if ch == b'_' || ch.is_ascii_alphanumeric() {
                        name.push(ch as char);
                        self.advance();
                    } else {
                        break;
                    }
                }
                return Some(Token {
                    kind: TokenKind::Variable,
                    value: name,
                    line,
                    col,
                });
            }
            // $? $# $@ $* $! $$ $0-$9
            if n == b'?'
                || n == b'#'
                || n == b'@'
                || n == b'*'
                || n == b'!'
                || n == b'$'
                || n.is_ascii_digit()
            {
                self.advance();
                self.advance();
                return Some(Token {
                    kind: TokenKind::Variable,
                    value: (n as char).to_string(),
                    line,
                    col,
                });
            }
        }
        None
    }

    fn read_backtick(&mut self, line: usize, col: usize) -> Token {
        self.advance(); // opening `
        let mut value = String::new();
        while let Some(c) = self.peek() {
            if c == b'`' {
                self.advance();
                break;
            }
            if c == b'\\' {
                self.advance();
                if let Some(n) = self.peek() {
                    if n == b'`' || n == b'\\' || n == b'$' {
                        value.push(n as char);
                        self.advance();
                        continue;
                    }
                    value.push('\\');
                }
                continue;
            }
            value.push(c as char);
            self.advance();
        }
        Token {
            kind: TokenKind::CommandSub,
            value,
            line,
            col,
        }
    }

    fn read_heredoc(&mut self, line: usize, col: usize) -> Token {
        self.advance(); // <
        self.advance(); // <
        let mut strip_tabs = false;
        if self.peek() == Some(b'-') {
            strip_tabs = true;
            self.advance();
        }
        self.skip_whitespace_inline();
        // Read delimiter (may be quoted).
        let quoted = matches!(self.peek(), Some(b'"') | Some(b'\''));
        let delim = if quoted {
            let q = self.advance().unwrap();
            let mut d = String::new();
            while let Some(c) = self.peek() {
                if c == q {
                    self.advance();
                    break;
                }
                d.push(c as char);
                self.advance();
            }
            d
        } else {
            let mut d = String::new();
            while let Some(c) = self.peek() {
                if c == b'\n' || c == b' ' || c == b'\t' {
                    break;
                }
                d.push(c as char);
                self.advance();
            }
            d
        };
        // Consume rest of line up to newline.
        while let Some(c) = self.peek() {
            if c == b'\n' {
                self.advance();
                break;
            }
            self.advance();
        }
        // Read heredoc body until delimiter line.
        let mut body = String::new();
        loop {
            let start = self.pos;
            // Read a line.
            let mut line_text = String::new();
            while let Some(c) = self.peek() {
                if c == b'\n' {
                    break;
                }
                line_text.push(c as char);
                self.advance();
            }
            let trimmed = if strip_tabs {
                line_text.trim_start_matches('\t').to_string()
            } else {
                line_text.clone()
            };
            if trimmed == delim {
                // consume the newline after delimiter line
                if self.peek() == Some(b'\n') {
                    self.advance();
                }
                break;
            }
            body.push_str(&line_text);
            body.push('\n');
            if self.peek() == Some(b'\n') {
                self.advance();
            }
            if self.pos == start && self.peek().is_none() {
                break;
            }
        }
        let _ = quoted; // quoted heredocs disable expansion (noted for future use)
        Token {
            kind: TokenKind::Heredoc,
            value: body,
            line,
            col,
        }
    }

    fn read_word(&mut self, line: usize, col: usize) -> Token {
        let mut value = String::new();
        while let Some(c) = self.peek() {
            if c == b' '
                || c == b'\t'
                || c == b'\n'
                || c == b'|'
                || c == b'&'
                || c == b';'
                || c == b'>'
                || c == b'<'
                || c == b'('
                || c == b')'
                || c == b'"'
                || c == b'\''
                || c == b'`'
                || c == b'#'
            {
                break;
            }
            if c == b'\\' {
                // Backslash escape: keep next char literally.
                self.advance();
                if let Some(n) = self.peek() {
                    value.push(n as char);
                    self.advance();
                }
                continue;
            }
            value.push(c as char);
            self.advance();
        }
        Token {
            kind: TokenKind::Word,
            value,
            line,
            col,
        }
    }
}

/// Read a `${...}` braced expansion, returning the full text including braces
/// and the number of bytes consumed.
fn read_braced_expansion(input: &[u8]) -> (String, usize) {
    if input.first() != Some(&b'{') {
        return (String::new(), 0);
    }
    let mut depth = 0i32;
    let mut out = String::new();
    let mut i = 0;
    while i < input.len() {
        let c = input[i];
        if c == b'{' {
            depth += 1;
        } else if c == b'}' {
            depth -= 1;
            out.push(c as char);
            i += 1;
            if depth == 0 {
                return (out, i);
            }
            continue;
        }
        out.push(c as char);
        i += 1;
    }
    (out, i)
}

/// Read balanced delimiters starting at the current position, returning the
/// inner content (excluding the outermost closing delimiter).
fn read_balanced(input: &[u8], open: u8, close: u8) -> String {
    let mut depth = 0i32;
    let mut out = String::new();
    let mut i = 0;
    while i < input.len() {
        let c = input[i];
        if c == open {
            depth += 1;
            out.push(c as char);
        } else if c == close {
            depth -= 1;
            if depth == 0 {
                return out;
            }
            out.push(c as char);
        } else {
            out.push(c as char);
        }
        i += 1;
    }
    out
}

/// Split a script into logical lines (statements), respecting quotes and
/// line continuations. This is used by the beautifier and detector.
pub fn split_logical_lines(input: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\\' && !in_single {
            // Line continuation or escape.
            current.push(c);
            if let Some(&next) = chars.peek() {
                if next == '\n' {
                    chars.next();
                    current.push('\n');
                    continue;
                }
                current.push(next);
                chars.next();
            }
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            current.push(c);
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            current.push(c);
            continue;
        }
        if c == '\n' && !in_single && !in_double {
            current.push(c);
            lines.push(current.trim_end().to_string());
            current.clear();
            continue;
        }
        current.push(c);
    }
    if !current.trim().is_empty() {
        lines.push(current.trim_end().to_string());
    }
    lines
}
