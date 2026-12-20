//! Escape string literals (E'...'), including escaped bytes and Unicode scalars.

use super::unicode::{
    ensure_no_pending_surrogate_at, hex_val, push_unicode_escape_codepoint,
    unicode_escape_syntax_error,
};
use crate::{
    lexer::Lexer,
    span::{Span, error_at, syntax_error},
    token::{Token, TokenKind},
};
use sylphx_pg_error::{PgError, SqlState};

impl Lexer<'_> {
    pub(in crate::lexer) fn lex_escape_string(&mut self) -> Result<Token, PgError> {
        let start = self.pos;
        self.pos += 1; // 'E' or 'e'
        let mut state = EscapePieceState::default();
        let mut out = String::new();
        self.read_continued_pieces(|lex| lex.read_escape_string_piece(&mut out, &mut state))?;
        flush_escape_bytes(self.src, &mut out, &mut state)?;
        ensure_no_pending_surrogate_at(
            self.src,
            state.pending_surrogate,
            state.last_close_quote_pos,
            Some("'"),
        )?;
        Ok(Token {
            kind: TokenKind::StringLit(out),
            span: Span::new(start, self.pos),
        })
    }

    fn read_escape_string_piece(
        &mut self,
        out: &mut String,
        state: &mut EscapePieceState,
    ) -> Result<(), PgError> {
        let start = self.pos;
        self.pos += 1; // opening '\''
        loop {
            if self.pos >= self.bytes.len() {
                return Err(syntax_error(self.src, start, "unterminated quoted string"));
            }
            let ch_pos = self.pos;
            let ch = self.src[self.pos..].chars().next().unwrap();
            self.pos += ch.len_utf8();
            match ch {
                '\'' => {
                    if self.peek() == Some(b'\'') {
                        flush_escape_bytes(self.src, out, state)?;
                        ensure_no_pending_surrogate_at(
                            self.src,
                            state.pending_surrogate,
                            ch_pos,
                            Some("'"),
                        )?;
                        self.pos += 1;
                        out.push('\'');
                    } else {
                        state.last_close_quote_pos = ch_pos;
                        return Ok(());
                    }
                }
                '\\' => {
                    let esc_pos = ch_pos;
                    if self.pos >= self.bytes.len() {
                        return Err(syntax_error(self.src, start, "unterminated quoted string"));
                    }
                    let next = self.src[self.pos..].chars().next().unwrap();
                    self.pos += next.len_utf8();
                    if matches!(next, 'u' | 'U') {
                        flush_escape_bytes(self.src, out, state)?;
                        let digits = if next == 'u' { 4 } else { 8 };
                        let mut val: u32 = 0;
                        for _ in 0..digits {
                            let d = self.peek().and_then(hex_val).ok_or_else(|| {
                                unicode_escape_syntax_error(
                                    self.src,
                                    esc_pos,
                                    "Unicode escapes must be \\uXXXX or \\UXXXXXXXX.",
                                )
                            })?;
                            val = (val << 4) | u32::from(d);
                            self.pos += 1;
                        }
                        let esc_slice = &self.src[esc_pos..self.pos];
                        push_unicode_escape_codepoint(
                            out,
                            &mut state.pending_surrogate,
                            val,
                            self.src,
                            esc_pos,
                            Some(esc_slice),
                        )?;
                        continue;
                    }
                    ensure_no_pending_surrogate_at(
                        self.src,
                        state.pending_surrogate,
                        esc_pos,
                        Some("\\"),
                    )?;
                    match next {
                        'x' => {
                            let mut val: u32 = 0;
                            let mut count = 0;
                            while count < 2 {
                                if let Some(d) = self.peek().and_then(hex_val) {
                                    val = (val << 4) | u32::from(d);
                                    self.pos += 1;
                                    count += 1;
                                } else {
                                    break;
                                }
                            }
                            if count == 0 {
                                return Err(syntax_error(
                                    self.src,
                                    esc_pos,
                                    "invalid hexadecimal escape sequence",
                                ));
                            }
                            state.push_byte((val & 0xff) as u8, esc_pos);
                        }
                        '0'..='7' => {
                            let mut val: u32 = (next as u32) - ('0' as u32);
                            for _ in 0..2 {
                                if let Some(b @ b'0'..=b'7') = self.peek() {
                                    val = (val << 3) | u32::from(b - b'0');
                                    self.pos += 1;
                                } else {
                                    break;
                                }
                            }
                            state.push_byte((val & 0xff) as u8, esc_pos);
                        }
                        other => {
                            flush_escape_bytes(self.src, out, state)?;
                            match other {
                                'b' => out.push('\u{0008}'),
                                'f' => out.push('\u{000C}'),
                                'n' => out.push('\n'),
                                'r' => out.push('\r'),
                                't' => out.push('\t'),
                                '\\' => out.push('\\'),
                                '\'' => out.push('\''),
                                '"' => out.push('"'),
                                c => out.push(c),
                            }
                        }
                    }
                }
                other => {
                    flush_escape_bytes(self.src, out, state)?;
                    ensure_no_pending_surrogate_at(
                        self.src,
                        state.pending_surrogate,
                        ch_pos,
                        Some(&self.src[ch_pos..self.pos]),
                    )?;
                    out.push(other);
                }
            }
        }
    }
}

#[derive(Default)]
struct EscapePieceState {
    pending_surrogate: Option<(u32, usize)>,
    pending_bytes: Vec<u8>,
    bytes_start: Option<usize>,
    last_close_quote_pos: usize,
}

impl EscapePieceState {
    fn push_byte(&mut self, b: u8, pos: usize) {
        if self.bytes_start.is_none() {
            self.bytes_start = Some(pos);
        }
        self.pending_bytes.push(b);
    }
}

fn flush_escape_bytes(
    src: &str,
    out: &mut String,
    state: &mut EscapePieceState,
) -> Result<(), PgError> {
    if state.pending_bytes.is_empty() {
        return Ok(());
    }
    let pos = state.bytes_start.take().unwrap_or(0);
    let invalid_byte = |bad: u8| {
        error_at(
            src,
            pos,
            SqlState::CHARACTER_NOT_IN_REPERTOIRE,
            format!("invalid UTF-8 byte: 0x{bad:02x}"),
        )
    };
    if state.pending_bytes.contains(&0) {
        state.pending_bytes.clear();
        return Err(invalid_byte(0));
    }
    let res = match std::str::from_utf8(&state.pending_bytes) {
        Ok(valid) => {
            out.push_str(valid);
            Ok(())
        }
        Err(e) => Err(invalid_byte(state.pending_bytes[e.valid_up_to()])),
    };
    state.pending_bytes.clear();
    res
}
