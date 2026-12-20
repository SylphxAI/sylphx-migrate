//! Numeric literals and digit separators.

use super::{Lexer, is_ident_cont, is_ident_start};
use crate::{
    span::Span,
    token::{Token, TokenKind},
};
use sylphx_pg_error::PgError;

const TRAILING_JUNK: &str = "trailing junk after numeric literal";

impl Lexer<'_> {
    pub(super) fn lex_number(&mut self) -> Result<Token, PgError> {
        let start = self.pos;

        // Non-decimal integer literals: 0x..., 0o..., 0b...
        if self.peek() == Some(b'0')
            && let Some(radix_char @ (b'x' | b'X' | b'o' | b'O' | b'b' | b'B')) = self.peek_at(1)
        {
            let (radix, invalid, valid): (u32, &str, fn(u8) -> bool) = match radix_char {
                b'x' | b'X' => (16, "invalid hexadecimal integer", |c| c.is_ascii_hexdigit()),
                b'o' | b'O' => (8, "invalid octal integer", |c| matches!(c, b'0'..=b'7')),
                _ => (2, "invalid binary integer", |c| matches!(c, b'0' | b'1')),
            };
            self.pos += 2;
            let mut digits = String::new();
            self.scan_digits(&mut digits, true, valid);
            if digits.is_empty() && self.peek() == Some(b'_') {
                self.pos += 1;
            }
            // The radix marker itself can start the identifier suffix after 0.
            if self.peek().is_some_and(is_ident_cont) {
                self.skip_ident_tail();
                return Err(self.token_error(start, TRAILING_JUNK));
            }
            if digits.is_empty() {
                return Err(self.token_error(start, invalid));
            }
            let normalized = match u128::from_str_radix(&digits, radix) {
                Ok(v) => v.to_string(),
                Err(_) => self.src[start..self.pos].replace('_', ""),
            };
            return Ok(Token {
                kind: TokenKind::IntLit(normalized),
                span: Span::new(start, self.pos),
            });
        }

        let mut is_float = false;
        let mut clean = String::new();

        let dec = |b: u8| b.is_ascii_digit();
        let mut digit_start = start;
        self.scan_digits(&mut clean, false, dec);

        // Fractional part: consume '.' only if not '..' range operator.
        if self.peek() == Some(b'.') && self.peek_at(1) != Some(b'.') {
            is_float = true;
            clean.push('.');
            self.pos += 1;
            digit_start = self.pos;
            self.scan_digits(&mut clean, false, dec);
        }

        // Exponent part: e[+-]?digits
        let mut unsigned_exponent = false;
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            clean.push('e');
            self.pos += 1;
            let signed = if let Some(sign @ (b'+' | b'-')) = self.peek() {
                clean.push(sign as char);
                self.pos += 1;
                true
            } else {
                false
            };
            if !self.peek().is_some_and(dec) {
                // A failed signed exponent ends at the sign. Without a sign,
                // the exponent marker can start an identifier suffix.
                if !signed {
                    self.skip_ident_tail();
                }
                return Err(self.token_error(start, TRAILING_JUNK));
            }
            unsigned_exponent = !signed;
            digit_start = self.pos;
            self.scan_digits(&mut clean, false, dec);
        }

        // A dollar sign continues but cannot start an identifier. A separator
        // within the final digit run or an unsigned exponent can start one.
        if self.peek().is_some_and(is_ident_start)
            || (self.peek() == Some(b'$')
                && (unsigned_exponent || self.bytes[digit_start..self.pos].contains(&b'_')))
        {
            self.skip_ident_tail();
            return Err(self.token_error(start, TRAILING_JUNK));
        }
        let kind = if is_float {
            TokenKind::FloatLit(clean)
        } else {
            TokenKind::IntLit(clean)
        };
        Ok(Token {
            kind,
            span: Span::new(start, self.pos),
        })
    }

    fn scan_digits(
        &mut self,
        out: &mut String,
        leading_separator: bool,
        valid: impl Fn(u8) -> bool,
    ) {
        let mut allow_separator = leading_separator;
        while let Some(b) = self.peek() {
            if valid(b) {
                out.push(b as char);
                allow_separator = true;
                self.pos += 1;
            } else if b == b'_' && allow_separator && self.peek_at(1).is_some_and(&valid) {
                allow_separator = false;
                self.pos += 1;
            } else {
                break;
            }
        }
    }
}
