//! Punctuation and PostgreSQL operator boundaries.

use super::Lexer;
use crate::{
    span::{Span, syntax_error},
    token::{Token, TokenKind},
};
use sylphx_pg_error::PgError;

impl Lexer<'_> {
    pub(super) fn lex_punct_or_op(&mut self) -> Result<Token, PgError> {
        let start = self.pos;
        let b = self.peek().unwrap();
        let next = self.peek_at(1);

        // Structural delimiters.
        let delim = match (b, next) {
            (b'(', _) => Some((TokenKind::LParen, 1)),
            (b')', _) => Some((TokenKind::RParen, 1)),
            (b'[', _) => Some((TokenKind::LBracket, 1)),
            (b']', _) => Some((TokenKind::RBracket, 1)),
            (b'{', _) => Some((TokenKind::LBrace, 1)),
            (b'}', _) => Some((TokenKind::RBrace, 1)),
            (b',', _) => Some((TokenKind::Comma, 1)),
            (b';', _) => Some((TokenKind::Semi, 1)),
            (b'.', Some(b'.')) => Some((TokenKind::DotDot, 2)),
            (b'.', _) => Some((TokenKind::Dot, 1)),
            (b':', Some(b':')) => Some((TokenKind::ColonColon, 2)),
            (b':', Some(b'=')) => Some((TokenKind::ColonEq, 2)),
            (b':', _) => Some((TokenKind::Colon, 1)),
            _ => None,
        };
        if let Some((kind, len)) = delim {
            self.pos += len;
            return Ok(Token {
                kind,
                span: Span::new(start, self.pos),
            });
        }

        // PostgreSQL multi-character operator scanning rules:
        // Valid operator chars: ~ ! @ # ^ & | ` ? + - * / < > = %
        if is_op_char(b) {
            let mut end = self.pos;
            while end < self.bytes.len() && is_op_char(self.bytes[end]) {
                // Stop before '--' or '/*' comment starters inside an operator sequence.
                if end + 1 < self.bytes.len() {
                    let pair = (self.bytes[end], self.bytes[end + 1]);
                    if pair == (b'-', b'-') || pair == (b'/', b'*') {
                        break;
                    }
                }
                end += 1;
            }
            // PostgreSQL rule: a multi-character operator cannot end in '+' or '-' unless
            // it also contains at least one non-SQL-standard operator char (`~!@#%^&|`?`).
            while end > start + 1
                && matches!(self.bytes[end - 1], b'+' | b'-')
                && !self.bytes[start..end]
                    .iter()
                    .any(|&c| is_special_op_char(c))
            {
                end -= 1;
            }
            let op = &self.src[start..end];
            self.pos = end;
            let kind = match op {
                "=>" => TokenKind::FatArrow,
                "*" => TokenKind::Star,
                "+" => TokenKind::Plus,
                "-" => TokenKind::Minus,
                "/" => TokenKind::Slash,
                "%" => TokenKind::Percent,
                "^" => TokenKind::Caret,
                "=" => TokenKind::Eq,
                "!=" | "<>" => TokenKind::NotEq,
                "<" => TokenKind::Lt,
                "<=" => TokenKind::LtEq,
                ">" => TokenKind::Gt,
                ">=" => TokenKind::GtEq,
                other => TokenKind::Op(other.to_owned()),
            };
            return Ok(Token {
                kind,
                span: Span::new(start, self.pos),
            });
        }

        self.advance();
        Err(syntax_error(
            self.src,
            start,
            format!("unexpected character '{}'", b as char),
        ))
    }
}

fn is_op_char(b: u8) -> bool {
    matches!(
        b,
        b'~' | b'!'
            | b'@'
            | b'#'
            | b'^'
            | b'&'
            | b'|'
            | b'`'
            | b'?'
            | b'+'
            | b'-'
            | b'*'
            | b'/'
            | b'<'
            | b'>'
            | b'='
            | b'%'
    )
}
fn is_special_op_char(b: u8) -> bool {
    matches!(
        b,
        b'~' | b'!' | b'@' | b'#' | b'^' | b'&' | b'|' | b'`' | b'?'
    )
}
