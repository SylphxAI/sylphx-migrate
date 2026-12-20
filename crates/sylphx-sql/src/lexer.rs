//! Clean-room PostgreSQL 19 SQL lexer.

use crate::{
    span::{Span, byte_offset_to_pg_position, syntax_error},
    token::{Keyword, Token, TokenKind},
};
use sylphx_pg_error::PgError;

mod number;
mod operator;
mod quoted;

/// Tokenize an entire PostgreSQL 19 SQL input into a `Vec<Token>` terminated by `TokenKind::Eof`.
pub fn tokenize(sql: &str) -> Result<Vec<Token>, PgError> {
    Lexer::new(sql).tokenize_all()
}

/// Stateful scanner over a UTF-8 SQL string.
pub struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    nul: Option<usize>,
    client_errors: bool,
    truncations: Vec<String>,
}

impl<'a> Lexer<'a> {
    /// Start scanning a SQL string.
    pub fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            nul: src.as_bytes().iter().position(|&byte| byte == 0),
            client_errors: false,
            truncations: Vec::new(),
        }
    }

    pub(crate) fn for_client(src: &'a str) -> Self {
        Self {
            client_errors: true,
            ..Self::new(src)
        }
    }

    pub(crate) fn tokenize_all_with_notices(
        mut self,
    ) -> Result<(Vec<Token>, Vec<String>), PgError> {
        let mut tokens = Vec::new();
        loop {
            let tok = self.next_token()?;
            let eof = matches!(tok.kind, TokenKind::Eof);
            tokens.push(tok);
            if eof {
                break;
            }
        }
        Ok((tokens, self.truncations))
    }

    pub(crate) fn truncate_ident(&mut self, mut value: String) -> String {
        if self.client_errors && value.len() > 63 {
            let orig = value.clone();
            let cut = value.floor_char_boundary(63);
            value.truncate(cut);
            self.truncations.push(format!(
                "identifier \"{orig}\" will be truncated to \"{value}\""
            ));
        }
        value
    }

    fn token_error(&self, start: usize, message: &str) -> PgError {
        if self.client_errors {
            let token = &self.src[start..self.pos];
            syntax_error(self.src, start, format!("{message} at or near \"{token}\""))
        } else {
            syntax_error(self.src, start, message)
        }
    }

    fn skip_ident_tail(&mut self) {
        while self.peek().is_some_and(is_ident_cont) {
            self.pos += 1;
        }
    }

    /// Return PostgreSQL's 1-based character offset (`scanner_errposition`) for a byte offset.
    pub fn position_at(&self, byte_offset: usize) -> u32 {
        byte_offset_to_pg_position(self.src, byte_offset)
    }

    /// Scan the remaining input, including the end-of-input token.
    pub fn tokenize_all(self) -> Result<Vec<Token>, PgError> {
        self.tokenize_all_with_notices().map(|(tokens, _)| tokens)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn advance(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_whitespace_and_comments(&mut self) -> Result<bool, PgError> {
        self.skip_ws_inner(true)
    }

    /// PostgreSQL string literal continuation only permits whitespace and `--` line comments
    /// containing at least one newline; `/* ... */` block comments break continuation.
    fn skip_string_continuation_ws(&mut self) -> bool {
        self.skip_ws_inner(false).unwrap_or(false)
    }

    fn skip_ws_inner(&mut self, allow_block_comments: bool) -> Result<bool, PgError> {
        let mut saw_newline = false;
        loop {
            while let Some(b) = self.peek() {
                if b == b'\n' || b == b'\r' {
                    saw_newline = true;
                    self.pos += 1;
                } else if matches!(b, b' ' | b'\t' | 0x0b | 0x0c) {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.peek() == Some(b'-') && self.peek_at(1) == Some(b'-') {
                self.pos += 2;
                while let Some(b) = self.peek() {
                    if matches!(b, b'\n' | b'\r') {
                        break;
                    }
                    self.pos += 1;
                }
                continue;
            }
            if allow_block_comments && self.peek() == Some(b'/') && self.peek_at(1) == Some(b'*') {
                let open_pos = self.pos;
                self.pos += 2;
                let mut depth: usize = 1;
                while depth > 0 {
                    match (self.peek(), self.peek_at(1)) {
                        (Some(b'/'), Some(b'*')) => {
                            depth += 1;
                            self.pos += 2;
                        }
                        (Some(b'*'), Some(b'/')) => {
                            depth -= 1;
                            self.pos += 2;
                        }
                        (Some(b'\n' | b'\r'), _) => {
                            saw_newline = true;
                            self.pos += 1;
                        }
                        (Some(_), _) => self.pos += 1,
                        (None, _) => {
                            return Err(syntax_error(
                                self.src,
                                open_pos,
                                "unterminated /* comment",
                            ));
                        }
                    }
                }
                continue;
            }
            return Ok(saw_newline);
        }
    }

    /// Scan the next token, or return EOF at the end.
    pub fn next_token(&mut self) -> Result<Token, PgError> {
        if let Some(pos) = self.nul {
            return Err(syntax_error(self.src, pos, "NUL byte in SQL input"));
        }
        self.skip_whitespace_and_comments()?;
        let start = self.pos;
        let Some(b) = self.peek() else {
            return Ok(Token {
                kind: TokenKind::Eof,
                span: Span::new(start, start),
            });
        };

        match b {
            b'"' => return self.lex_quoted_ident(),
            b'\'' => return self.lex_standard_string(),
            b'U' | b'u' if self.peek_at(1) == Some(b'&') => match self.peek_at(2) {
                Some(b'\'') => return self.lex_unicode_string(),
                Some(b'"') => return self.lex_unicode_ident(),
                _ => {}
            },
            b'E' | b'e' if self.peek_at(1) == Some(b'\'') => return self.lex_escape_string(),
            b'B' | b'b' if self.peek_at(1) == Some(b'\'') => {
                return self.lex_prefixed_string(false);
            }
            b'X' | b'x' if self.peek_at(1) == Some(b'\'') => return self.lex_prefixed_string(true),
            b'N' | b'n' if self.peek_at(1) == Some(b'\'') => {
                self.pos += 1;
                return self.lex_standard_string();
            }
            _ => {}
        }

        // Dollar-quoted strings $$...$$ / $tag$...$tag$ OR positional parameter $1
        if b == b'$'
            && let Some(tok) = self.try_lex_dollar_or_param()?
        {
            return Ok(tok);
        }

        // Numeric literals (digits, or '.' followed by ASCII digit)
        if b.is_ascii_digit() || (b == b'.' && self.peek_at(1).is_some_and(|c| c.is_ascii_digit()))
        {
            return self.lex_number();
        }

        // Unquoted identifier or keyword
        if is_ident_start(b) {
            return self.lex_ident_or_keyword();
        }

        // Punctuation and operators
        self.lex_punct_or_op()
    }

    fn try_lex_dollar_or_param(&mut self) -> Result<Option<Token>, PgError> {
        let start = self.pos;
        // Positional parameter: $1, $2, ...
        if self.peek_at(1).is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
            let num_start = self.pos;
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
            if self.peek().is_some_and(is_ident_start) {
                self.skip_ident_tail();
                return Err(self.token_error(start, "trailing junk after parameter"));
            }
            let num_str = &self.src[num_start..self.pos];
            let index: i32 = num_str
                .parse()
                .map_err(|_| self.token_error(start, "parameter number too large"))?;
            if index <= 0 {
                return Err(syntax_error(self.src, start, "there is no parameter $0"));
            }
            return Ok(Some(Token {
                kind: TokenKind::Param(index as u32),
                span: Span::new(start, self.pos),
            }));
        }

        // Dollar-quoted string: $$...$$ or $tag$...$tag$
        if let Some(tag_end) = self.scan_dollar_tag() {
            let tag = &self.src[start..=tag_end];
            let body_start = tag_end + 1;
            let Some(rel_close) = self.src[body_start..].find(tag) else {
                return Err(syntax_error(
                    self.src,
                    start,
                    "unterminated dollar-quoted string",
                ));
            };
            let content = self.src[body_start..body_start + rel_close].to_owned();
            self.pos = body_start + rel_close + tag.len();
            return Ok(Some(Token {
                kind: TokenKind::StringLit(content),
                span: Span::new(start, self.pos),
            }));
        }

        Ok(None)
    }

    fn scan_dollar_tag(&self) -> Option<usize> {
        let mut i = self.pos + 1;
        if i >= self.bytes.len() {
            return None;
        }
        if self.bytes[i] == b'$' {
            return Some(i);
        }
        if !is_ident_start(self.bytes[i]) {
            return None;
        }
        i += 1;
        while i < self.bytes.len() {
            let b = self.bytes[i];
            if b == b'$' {
                return Some(i);
            }
            if !is_ident_cont(b) {
                return None;
            }
            i += 1;
        }
        None
    }

    fn lex_ident_or_keyword(&mut self) -> Result<Token, PgError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if is_ident_cont(b) {
                self.pos += 1;
            } else {
                break;
            }
        }
        let raw = &self.src[start..self.pos];
        let kind = if let Some(kw) = Keyword::from_ascii_case_insensitive(raw) {
            TokenKind::Keyword(kw)
        } else {
            let value = self.truncate_ident(raw.to_ascii_lowercase());
            TokenKind::Ident {
                value,
                quoted: false,
            }
        };
        Ok(Token {
            kind,
            span: Span::new(start, self.pos),
        })
    }
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}
