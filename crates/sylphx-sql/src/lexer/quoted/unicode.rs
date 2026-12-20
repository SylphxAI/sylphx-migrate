//! Unicode delimited tokens (U&...), UESCAPE, and scalar/surrogate decoding.

use crate::{
    lexer::{Lexer, is_ident_cont, is_ident_start},
    span::{Span, syntax_error},
    token::{Token, TokenKind},
};
use sylphx_pg_error::PgError;

impl Lexer<'_> {
    pub(in crate::lexer) fn lex_unicode_string(&mut self) -> Result<Token, PgError> {
        let start = self.pos;
        self.pos += 2; // U&
        let mut raw = Vec::new();
        let end_quote_pos = self.read_continued_pieces(|lex| {
            lex.scan_delimited_piece(b'\'', "unterminated quoted string", |ch, pos| {
                raw.push((ch, pos))
            })
        })?;
        let esc_char = self.try_lex_uescape()?;
        let decoded = decode_unicode_escapes(&raw, end_quote_pos, esc_char, self.src)?;
        Ok(Token {
            kind: TokenKind::StringLit(decoded),
            span: Span::new(start, self.pos),
        })
    }

    pub(in crate::lexer) fn lex_unicode_ident(&mut self) -> Result<Token, PgError> {
        let start = self.pos;
        self.pos += 2; // U&
        let mut raw = Vec::new();
        let end_quote_pos =
            self.scan_delimited_piece(b'"', "unterminated quoted identifier", |ch, pos| {
                raw.push((ch, pos))
            })?;
        let esc_char = self.try_lex_uescape()?;
        let decoded = decode_unicode_escapes(&raw, end_quote_pos, esc_char, self.src)?;
        self.finish_quoted_ident(start, self.pos, decoded)
    }

    /// Scan optional `UESCAPE 'c'` immediately following a `U&'...'` or `U&"..."` token.
    fn try_lex_uescape(&mut self) -> Result<char, PgError> {
        let saved = self.pos;
        self.skip_whitespace_and_comments()?;
        let kw_start = self.pos;
        if self.peek().is_some_and(is_ident_start) {
            while self.peek().is_some_and(is_ident_cont) {
                self.pos += 1;
            }
            if self.src[kw_start..self.pos].eq_ignore_ascii_case("uescape") {
                self.skip_whitespace_and_comments()?;
                let lit_start = self.pos;
                if self.peek() != Some(b'\'') {
                    let near = if lit_start >= self.bytes.len() {
                        "at end of input".to_owned()
                    } else {
                        let end = if is_ident_start(self.bytes[lit_start]) {
                            let mut e = lit_start;
                            while self.bytes.get(e).copied().is_some_and(is_ident_cont) {
                                e += 1;
                            }
                            e
                        } else if self.bytes[lit_start].is_ascii_digit() {
                            let mut e = lit_start;
                            while self
                                .bytes
                                .get(e)
                                .copied()
                                .is_some_and(|b| b.is_ascii_digit())
                            {
                                e += 1;
                            }
                            e
                        } else {
                            lit_start + self.src[lit_start..].chars().next().unwrap().len_utf8()
                        };
                        format!("at or near \"{}\"", &self.src[lit_start..end])
                    };
                    return Err(syntax_error(
                        self.src,
                        lit_start,
                        format!("UESCAPE must be followed by a simple string literal {near}"),
                    ));
                }
                let esc_str = self.read_delimited_piece(b'\'', "unterminated quoted string")?;
                let raw_lit = &self.src[lit_start..self.pos];
                let mut chars = esc_str.chars();
                let ch = chars
                    .next()
                    .filter(|&c| {
                        chars.next().is_none()
                            && c.is_ascii()
                            && !c.is_ascii_hexdigit()
                            && !c.is_ascii_whitespace()
                            && !matches!(c, '+' | '\'' | '"')
                    })
                    .ok_or_else(|| {
                        syntax_error(
                            self.src,
                            lit_start,
                            format!("invalid Unicode escape character at or near \"{raw_lit}\""),
                        )
                    })?;
                return Ok(ch);
            }
        }
        self.pos = saved;
        Ok('\\')
    }
}

pub(super) fn unicode_escape_syntax_error(
    src: &str,
    pos: usize,
    hint: impl Into<String>,
) -> PgError {
    syntax_error(src, pos, "invalid Unicode escape").with_hint(hint)
}

fn unicode_err_with_near(src: &str, pos: usize, msg: &str, near: Option<&str>) -> PgError {
    match near {
        Some(tok) => syntax_error(src, pos, format!("{msg} at or near \"{tok}\"")),
        None => syntax_error(src, pos, msg),
    }
}

pub(super) fn ensure_no_pending_surrogate_at(
    src: &str,
    pending_surrogate: Option<(u32, usize)>,
    err_pos: usize,
    near: Option<&str>,
) -> Result<(), PgError> {
    if pending_surrogate.is_some() {
        return Err(unicode_err_with_near(
            src,
            err_pos,
            "invalid Unicode surrogate pair",
            near,
        ));
    }
    Ok(())
}

pub(super) fn push_unicode_escape_codepoint(
    out: &mut String,
    pending_surrogate: &mut Option<(u32, usize)>,
    val: u32,
    src: &str,
    err_pos: usize,
    near: Option<&str>,
) -> Result<(), PgError> {
    if val > 0x10_FFFF {
        return Err(unicode_err_with_near(
            src,
            err_pos,
            "invalid Unicode escape value",
            near,
        ));
    }
    if let Some((hi, _)) = pending_surrogate.take() {
        if (0xDC00..=0xDFFF).contains(&val) {
            let cp = 0x10000 + ((hi - 0xD800) << 10) + (val - 0xDC00);
            out.push(char::from_u32(cp).unwrap());
            return Ok(());
        }
        return Err(unicode_err_with_near(
            src,
            err_pos,
            "invalid Unicode surrogate pair",
            near,
        ));
    }
    if (0xD800..=0xDBFF).contains(&val) {
        *pending_surrogate = Some((val, err_pos));
    } else if (0xDC00..=0xDFFF).contains(&val) {
        return Err(unicode_err_with_near(
            src,
            err_pos,
            "invalid Unicode surrogate pair",
            near,
        ));
    } else if val == 0 {
        return Err(unicode_err_with_near(
            src,
            err_pos,
            "invalid Unicode escape value",
            near,
        ));
    } else {
        let c = char::from_u32(val).ok_or_else(|| {
            unicode_err_with_near(src, err_pos, "invalid Unicode escape value", near)
        })?;
        out.push(c);
    }
    Ok(())
}

/// Decode `U&'...'` / `U&"..."` Unicode escape sequences using `esc` (`\XXXX`, `\+XXXXXX`, `\\`).
fn decode_unicode_escapes(
    chars: &[(char, usize)],
    end_quote_pos: usize,
    esc: char,
    src: &str,
) -> Result<String, PgError> {
    let mut out = String::with_capacity(chars.len());
    let mut i = 0usize;
    let mut pending_surrogate: Option<(u32, usize)> = None;
    let hint = || format!("Unicode escapes must be {esc}XXXX or {esc}+XXXXXX.");

    while i < chars.len() {
        let (ch, ch_pos) = chars[i];
        if ch == esc {
            if i + 1 < chars.len() && chars[i + 1].0 == esc {
                ensure_no_pending_surrogate_at(src, pending_surrogate, ch_pos, None)?;
                out.push(esc);
                i += 2;
                continue;
            }
            let (digits, offset) = if i + 1 < chars.len() && chars[i + 1].0 == '+' {
                (6usize, 2usize)
            } else {
                (4usize, 1usize)
            };
            if i + offset + digits > chars.len() {
                return Err(unicode_escape_syntax_error(src, ch_pos, hint()));
            }
            let mut val: u32 = 0;
            for &(c, _) in &chars[i + offset..i + offset + digits] {
                if !c.is_ascii() {
                    return Err(unicode_escape_syntax_error(src, ch_pos, hint()));
                }
                let d = hex_val(c as u8)
                    .ok_or_else(|| unicode_escape_syntax_error(src, ch_pos, hint()))?;
                val = (val << 4) | u32::from(d);
            }
            i += offset + digits;
            push_unicode_escape_codepoint(
                &mut out,
                &mut pending_surrogate,
                val,
                src,
                ch_pos,
                None,
            )?;
        } else {
            ensure_no_pending_surrogate_at(src, pending_surrogate, ch_pos, None)?;
            out.push(ch);
            i += 1;
        }
    }
    ensure_no_pending_surrogate_at(src, pending_surrogate, end_quote_pos, None)?;
    Ok(out)
}

pub(super) fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
