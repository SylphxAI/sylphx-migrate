//! Quoted identifiers, standard and bit strings, and shared quote scanning.

use crate::{
    lexer::Lexer,
    span::{Span, syntax_error},
    token::{Token, TokenKind},
};
use std::num::NonZeroU32;
use sylphx_pg_error::{PgError, PgErrorDetail, SqlState};

mod escape;
mod unicode;

impl Lexer<'_> {
    pub(super) fn lex_quoted_ident(&mut self) -> Result<Token, PgError> {
        let start = self.pos;
        let out = self.read_delimited_piece(b'"', "unterminated quoted identifier")?;
        self.finish_quoted_ident(start, self.pos, out)
    }

    fn finish_quoted_ident(
        &mut self,
        start: usize,
        end: usize,
        value: String,
    ) -> Result<Token, PgError> {
        if value.is_empty() {
            return Err(syntax_error(
                self.src,
                start,
                "zero-length delimited identifier at or near \"\"\"\"",
            ));
        }
        let value = self.truncate_ident(value);
        Ok(Token {
            kind: TokenKind::Ident {
                value,
                quoted: true,
            },
            span: Span::new(start, end),
        })
    }

    /// Scan a `'...'` or `"..."` delimited piece, unescaping doubled delimiters (`''` / `""`),
    /// passing each decoded `(char, byte_offset)` to `push` and returning the closing quote offset.
    fn scan_delimited_piece(
        &mut self,
        quote: u8,
        unterminated_msg: &str,
        mut push: impl FnMut(char, usize),
    ) -> Result<usize, PgError> {
        let start = self.pos;
        let quote_ch = quote as char;
        self.pos += 1; // opening delimiter
        loop {
            if self.pos >= self.bytes.len() {
                return Err(syntax_error(self.src, start, unterminated_msg));
            }
            let ch_pos = self.pos;
            let ch = self.src[self.pos..].chars().next().unwrap();
            self.pos += ch.len_utf8();
            if ch == quote_ch {
                if self.peek() == Some(quote) {
                    self.pos += 1;
                    push(quote_ch, ch_pos);
                } else {
                    return Ok(ch_pos);
                }
            } else {
                push(ch, ch_pos);
            }
        }
    }

    fn read_delimited_piece_into(
        &mut self,
        quote: u8,
        unterminated_msg: &str,
        out: &mut String,
    ) -> Result<(), PgError> {
        self.scan_delimited_piece(quote, unterminated_msg, |ch, _| out.push(ch))
            .map(|_| ())
    }

    fn read_delimited_piece(
        &mut self,
        quote: u8,
        unterminated_msg: &str,
    ) -> Result<String, PgError> {
        let mut out = String::new();
        self.read_delimited_piece_into(quote, unterminated_msg, &mut out)?;
        Ok(out)
    }

    /// Read newline-continued single-quoted pieces, returning the last piece's result.
    fn read_continued_pieces<T>(
        &mut self,
        mut read_piece: impl FnMut(&mut Self) -> Result<T, PgError>,
    ) -> Result<T, PgError> {
        loop {
            let piece = read_piece(self)?;
            let end = self.pos;
            if self.skip_string_continuation_ws() && self.peek() == Some(b'\'') {
                continue;
            }
            self.pos = end;
            return Ok(piece);
        }
    }

    fn read_plain_string(&mut self) -> Result<String, PgError> {
        let mut out = String::new();
        self.read_continued_pieces(|lex| {
            lex.read_delimited_piece_into(b'\'', "unterminated quoted string", &mut out)
        })?;
        Ok(out)
    }

    pub(super) fn lex_standard_string(&mut self) -> Result<Token, PgError> {
        let start = self.pos;
        let out = self.read_plain_string()?;
        Ok(Token {
            kind: TokenKind::StringLit(out),
            span: Span::new(start, self.pos),
        })
    }

    pub(super) fn lex_prefixed_string(&mut self, is_hex: bool) -> Result<Token, PgError> {
        let start = self.pos;
        self.pos += 1; // B/X prefix
        let out = self.read_plain_string()?;
        let radix = if is_hex { 16 } else { 2 };
        if let Some(c) = out.chars().find(|c| !c.is_digit(radix)) {
            let base = if is_hex { "hexadecimal" } else { "binary" };
            return Err(PgError::error(
                SqlState::INVALID_TEXT_REPRESENTATION,
                format!("\"{c}\" is not a valid {base} digit"),
            )
            .with_diagnostics(PgErrorDetail {
                position: NonZeroU32::new(self.position_at(start)),
                ..Default::default()
            }));
        }
        let kind = if is_hex {
            TokenKind::HexStringLit(out)
        } else {
            TokenKind::BitStringLit(out)
        };
        Ok(Token {
            kind,
            span: Span::new(start, self.pos),
        })
    }
}
