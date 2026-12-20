//! Recursive-descent parser entry points and shared production helpers.

use crate::{
    ast::{Ident, Name, TypeName},
    ast_expr::{Expr, Literal, TextLiteral},
    lexer::Lexer,
    span::{error_at, syntax_error},
    token::{Keyword as K, Token, TokenKind as T},
};
use std::num::NonZeroU32;
use sylphx_pg_error::{PgError, SqlState};

mod cursor;
mod replica;
pub use replica::is_replica_select;
mod standalone_type;
mod statement;
pub use standalone_type::parse_type_name;
pub use statement::{parse_client_sql, parse_client_sql_with_notices, parse_sql};

pub(crate) type Result<T> = std::result::Result<T, PgError>;
// Bound both call-stack depth and iterative AST extension. Generated trees can
// safely be deparsed, compared, cloned and dropped without unbounded recursion.
const MAX_DEPTH: usize = 64;
const MAX_EXPR_HEIGHT: usize = 256;

#[derive(Clone, Copy)]
enum SyntaxMessage {
    Redacted,
    Client,
}

fn parser_with_notices(
    sql: &str,
    syntax_message: SyntaxMessage,
) -> Result<(Parser<'_>, Vec<String>)> {
    let (tokens, notices) = match syntax_message {
        SyntaxMessage::Redacted => Lexer::new(sql),
        SyntaxMessage::Client => Lexer::for_client(sql),
    }
    .tokenize_all_with_notices()?;
    let mut closes = vec![None; tokens.len()];
    let mut opens = Vec::new();
    for (i, token) in tokens.iter().enumerate() {
        match token.kind {
            T::LParen => opens.push(i),
            T::RParen => {
                if let Some(open) = opens.pop() {
                    closes[open] = Some(i);
                }
            }
            T::Semi => opens.clear(),
            _ => {}
        }
    }
    // Token spans are monotone. Convert byte offsets in a single pass rather
    // than counting the entire prefix for each literal in a large VALUES list.
    let positions = (!sql.is_ascii()).then(|| {
        let (mut byte, mut chars) = (0, 1_usize);
        tokens
            .iter()
            .map(|token| {
                chars += sql[byte..token.span.start].chars().count();
                byte = token.span.start;
                chars
            })
            .collect()
    });
    Ok((
        Parser {
            sql,
            syntax_message,
            tokens,
            positions,
            closes,
            pos: 0,
            depth: 0,
            expr_height: 0,
            schema_element_target: None,
            last_offset_pos: None,
        },
        notices,
    ))
}

pub(crate) struct Parser<'a> {
    sql: &'a str,
    syntax_message: SyntaxMessage,
    pub(crate) schema_element_target: Option<std::num::NonZeroU32>,
    pub(crate) last_offset_pos: Option<std::num::NonZeroU32>,
    tokens: Vec<Token>,
    positions: Option<Vec<usize>>,
    closes: Vec<Option<usize>>,
    pub(crate) pos: usize,
    depth: usize,
    pub(crate) expr_height: usize,
}

impl Parser<'_> {
    pub(crate) fn find_keyword_position(
        &self,
        start_idx: usize,
        end_idx: usize,
        kw: K,
    ) -> Option<NonZeroU32> {
        let end = end_idx.min(self.tokens.len());
        let idx = (start_idx..end).find(|&i| self.tokens[i].kind == T::Keyword(kw))?;
        let offset = self
            .positions
            .as_ref()
            .map_or(self.tokens[idx].span.start + 1, |p| p[idx]);
        NonZeroU32::new(u32::try_from(offset).ok()?)
    }

    pub(crate) fn nested<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.check_depth(0)?;
        self.depth += 1;
        let r = f(self);
        self.depth -= 1;
        r
    }

    fn too_complex(&self) -> PgError {
        error_at(
            self.sql,
            self.tokens[self.pos].span.start,
            SqlState::STATEMENT_TOO_COMPLEX,
            "SQL nesting limit exceeded",
        )
    }

    pub(crate) fn check_depth(&self, extra: usize) -> Result<()> {
        if self.depth + extra >= MAX_DEPTH {
            Err(self.too_complex())
        } else {
            Ok(())
        }
    }

    pub(crate) fn check_expr_height(&self, extra: usize) -> Result<()> {
        if self.depth + extra >= MAX_EXPR_HEIGHT {
            Err(self.too_complex())
        } else {
            Ok(())
        }
    }

    pub(crate) fn after_parens(&self, n: usize) -> Option<usize> {
        Some(self.closes.get(self.pos + n).copied().flatten()? + 1 - self.pos)
    }
    pub(crate) fn checkpoint<V>(
        &mut self,
        parse: impl FnOnce(&mut Self) -> Result<V>,
    ) -> Option<V> {
        let pos = self.pos;
        let result = parse(self).ok();
        if result.is_none() {
            self.pos = pos;
        }
        result
    }

    pub(crate) fn peek(&self) -> &T {
        self.nth(0)
    }
    pub(crate) fn nth(&self, n: usize) -> &T {
        &self.tokens[(self.pos + n).min(self.tokens.len() - 1)].kind
    }
    pub(crate) fn bump(&mut self) -> T {
        let t = self.peek().clone();
        self.skip();
        t
    }
    pub(crate) fn skip(&mut self) {
        if !self.at(&T::Eof) {
            self.pos += 1;
        }
    }
    pub(crate) fn at(&self, t: &T) -> bool {
        self.peek() == t
    }
    pub(crate) fn eat(&mut self, t: &T) -> bool {
        if self.at(t) {
            self.skip();
            true
        } else {
            false
        }
    }
    pub(crate) fn kw(&mut self, k: K) -> bool {
        self.eat(&T::Keyword(k))
    }
    pub(crate) fn is_kw(&self, k: K) -> bool {
        self.at(&T::Keyword(k))
    }
    pub(crate) fn is_word(&self, word: &str) -> bool {
        self.nth_word(0, word)
    }

    pub(crate) fn nth_word(&self, n: usize, word: &str) -> bool {
        match self.nth(n) {
            T::Keyword(k) => k.as_str() == word,
            T::Ident {
                value,
                quoted: false,
            } => value == word,
            _ => false,
        }
    }
    pub(crate) fn word(&mut self, word: &str) -> bool {
        if self.is_word(word) {
            self.skip();
            true
        } else {
            false
        }
    }
    pub(crate) fn require(&mut self, t: &T, expected: &str) -> Result<()> {
        if self.eat(t) {
            Ok(())
        } else {
            Err(self.expected(expected))
        }
    }
    pub(crate) fn need(&mut self, k: K) -> Result<()> {
        self.require(&T::Keyword(k), k.as_str())
    }
    pub(crate) fn need_word(&mut self, word: &str) -> Result<()> {
        if self.word(word) {
            Ok(())
        } else {
            Err(self.expected(word))
        }
    }
    pub(crate) fn invalid_syntax(&self, message: &'static str) -> PgError {
        syntax_error(self.sql, self.tokens[self.pos].span.start, message)
    }

    pub(crate) fn offset(&self) -> usize {
        self.tokens[self.pos].span.start
    }

    pub(crate) fn error_at_offset(
        &self,
        offset: usize,
        code: SqlState,
        message: &'static str,
    ) -> PgError {
        error_at(self.sql, offset, code, message)
    }

    pub(crate) fn error_at_position_only(
        &self,
        offset: usize,
        code: SqlState,
        message: &'static str,
    ) -> PgError {
        let mut err = PgError::new(sylphx_pg_error::Severity::Error, code, message);
        if let Some(pos) =
            std::num::NonZeroU32::new(crate::span::byte_offset_to_pg_position(self.sql, offset))
        {
            err = err.with_diagnostics(sylphx_pg_error::PgErrorDetail {
                position: Some(pos),
                ..Default::default()
            });
        }
        err
    }

    pub(crate) fn expected(&self, what: &str) -> PgError {
        let span = self.tokens[self.pos].span;
        let eof = self.at(&T::Eof);
        let message = match self.syntax_message {
            SyntaxMessage::Client if eof => "syntax error at end of input".into(),
            SyntaxMessage::Client => {
                let token = &self.sql[span.start..span.end];
                format!("syntax error at or near \"{token}\"")
            }
            SyntaxMessage::Redacted if eof => format!("expected {what} at end of input"),
            SyntaxMessage::Redacted => format!("expected {what}"),
        };
        syntax_error(self.sql, span.start, message)
    }
    pub(crate) fn can_ident(&self) -> bool {
        matches!(self.peek(), T::Ident { .. })
            || matches!(self.peek(), T::Keyword(k) if !k.is_reserved())
    }
    pub(crate) fn ident(&mut self) -> Result<Ident> {
        if self.can_ident() {
            self.label()
        } else {
            Err(self.expected("identifier"))
        }
    }
    pub(crate) fn label(&mut self) -> Result<Ident> {
        if matches!(self.peek(), T::Ident { .. } | T::Keyword(_)) {
            Ok(match self.bump() {
                T::Ident { value, .. } => value,
                T::Keyword(k) => k.as_str().into(),
                _ => unreachable!(),
            })
        } else {
            Err(self.expected("identifier"))
        }
    }
    pub(crate) fn name(&mut self) -> Result<Name> {
        let mut out = vec![self.ident()?];
        while self.eat(&T::Dot) {
            out.push(self.label()?);
        }
        Ok(out)
    }
    pub(crate) fn relation_name(&mut self) -> Result<(Name, bool)> {
        let only = self.kw(K::Only);
        let name = if only && self.at(&T::LParen) {
            self.parens(Self::name)?
        } else {
            self.name()?
        };
        if !only {
            self.eat(&T::Star);
        }
        Ok((name, only))
    }
    pub(crate) fn ddl_target(&mut self) -> Result<Name> {
        self.schema_element_target = Some(self.position());
        self.name()
    }

    pub(crate) fn position(&self) -> NonZeroU32 {
        self.position_at(self.pos)
    }

    pub(crate) fn direct_column_start(&self) -> Option<NonZeroU32> {
        if !matches!(self.syntax_message, SyntaxMessage::Client) {
            return None;
        }
        Some(self.inner_position())
    }

    pub(crate) fn inner_position(&self) -> NonZeroU32 {
        let mut pos = self.pos;
        while self.tokens[pos].kind == T::LParen {
            pos += 1;
        }
        self.position_at(pos)
    }

    fn position_at(&self, index: usize) -> NonZeroU32 {
        let position = self.positions.as_ref().map_or_else(
            || self.tokens[index].span.start + 1,
            |positions| positions[index],
        );
        NonZeroU32::new(u32::try_from(position).unwrap_or(u32::MAX))
            .expect("one-based source position")
    }

    pub(crate) fn text_literal(&mut self) -> Result<TextLiteral> {
        let position = self.position();
        Ok(TextLiteral::located(self.string()?, position))
    }

    pub(crate) fn string_content_position(&self) -> Option<NonZeroU32> {
        if !matches!(self.peek(), T::StringLit(_)) {
            return None;
        }
        let start = self.tokens[self.pos].span.start;
        let slice = self.sql.get(start..)?;
        let delim_chars = if slice.starts_with('\'') {
            1
        } else if slice.starts_with("E'") || slice.starts_with("e'") {
            2
        } else {
            let rest = slice.strip_prefix('$')?;
            rest.find('$').map(|end| slice[..end + 2].chars().count())?
        };
        NonZeroU32::new(self.position().get().saturating_add(delim_chars as u32))
    }

    pub(crate) fn string(&mut self) -> Result<String> {
        let T::StringLit(s) = self.peek() else {
            return Err(self.expected("string literal"));
        };
        let s = s.clone();
        self.skip();
        Ok(s)
    }
    pub(crate) fn list<V>(&mut self, mut f: impl FnMut(&mut Self) -> Result<V>) -> Result<Vec<V>> {
        let mut out = vec![f(self)?];
        while self.eat(&T::Comma) {
            out.push(f(self)?);
        }
        Ok(out)
    }
    pub(crate) fn parens<V>(&mut self, f: impl FnOnce(&mut Self) -> Result<V>) -> Result<V> {
        self.require(&T::LParen, "'('")?;
        let v = f(self)?;
        self.require(&T::RParen, "')'")?;
        Ok(v)
    }
    pub(crate) fn columns(&mut self) -> Result<Vec<Ident>> {
        if self.at(&T::LParen) {
            self.parens(|p| p.list(Self::ident))
        } else {
            Ok(Vec::new())
        }
    }
    pub(crate) fn predicate(&mut self, keyword: K) -> Result<Option<Expr>> {
        if self.kw(keyword) {
            Ok(Some(self.expr()?))
        } else {
            Ok(None)
        }
    }
    pub(crate) fn argument_type(&mut self) -> Result<(Option<Ident>, TypeName)> {
        let start = self.pos;
        let ty = self.type_name()?;
        if self.can_ident() && !self.is_kw(K::Default) {
            self.pos = start;
            let name = self.ident()?;
            Ok((Some(name), self.type_name()?))
        } else {
            Ok((None, ty))
        }
    }
    pub(crate) fn type_name(&mut self) -> Result<TypeName> {
        let mut ty = self.type_head()?;
        ty.array = self.type_array()?;
        Ok(ty)
    }
    pub(crate) fn type_head(&mut self) -> Result<TypeName> {
        let position = Some(self.position());
        let quoted = matches!(self.peek(), T::Ident { quoted: true, .. });
        let mut name = self.name()?;
        let simple = !quoted && name.len() == 1;
        // Multiword built-in spellings normalize to their catalog identifiers.
        if simple {
            let normalized = match name[0].as_str() {
                "double" if self.word("precision") => Some("float8"),
                "character" | "char" if self.word("varying") => Some("varchar"),
                "bit" if self.word("varying") => Some("varbit"),
                _ => None,
            };
            if let Some(n) = normalized {
                name[0] = n.into();
            }
        }
        let mut modifiers = self.type_modifiers()?;
        let suffix = if modifiers.is_empty()
            && self.at(&T::Percent)
            && *self.nth(1) == T::Keyword(K::Type)
        {
            self.skip();
            self.skip();
            Some("%TYPE")
        } else if simple && matches!(name[0].as_str(), "time" | "timestamp") {
            if self.kw(K::With) {
                self.need_word("time")?;
                self.need_word("zone")?;
                Some("WITH TIME ZONE")
            } else if self.kw(K::Without) {
                self.need_word("time")?;
                self.need_word("zone")?;
                Some("WITHOUT TIME ZONE")
            } else {
                None
            }
        } else if simple && name[0] == "interval" && modifiers.is_empty() {
            self.interval_suffix(&mut modifiers)?
        } else {
            None
        };
        let builtin = simple
            && matches!(
                name[0].as_str(),
                "bigint"
                    | "smallint"
                    | "int"
                    | "integer"
                    | "real"
                    | "float"
                    | "float8"
                    | "decimal"
                    | "dec"
                    | "numeric"
                    | "bool"
                    | "boolean"
                    | "char"
                    | "character"
                    | "varchar"
                    | "varbit"
                    | "bit"
                    | "time"
                    | "timestamp"
                    | "timestamptz"
                    | "interval"
                    | "serial"
                    | "smallserial"
                    | "bigserial"
            );
        Ok(TypeName {
            position,
            cast_position: None,
            name,
            builtin,
            modifiers,
            array: Vec::new(),
            suffix,
        })
    }
    pub(crate) fn interval_suffix(
        &mut self,
        modifiers: &mut Vec<Expr>,
    ) -> Result<Option<&'static str>> {
        let T::Keyword(first) = *self.peek() else {
            return Ok(None);
        };
        let mut suffix = match first {
            K::Year => "YEAR",
            K::Month => "MONTH",
            K::Day => "DAY",
            K::Hour => "HOUR",
            K::Minute => "MINUTE",
            K::Second => "SECOND",
            _ => return Ok(None),
        };
        self.skip();
        let mut last = first;
        if matches!(first, K::Year | K::Day | K::Hour | K::Minute) && self.kw(K::To) {
            let T::Keyword(end) = *self.peek() else {
                return Err(self.expected("a valid interval end field"));
            };
            suffix = match (first, end) {
                (K::Year, K::Month) => "YEAR TO MONTH",
                (K::Day, K::Hour) => "DAY TO HOUR",
                (K::Day, K::Minute) => "DAY TO MINUTE",
                (K::Day, K::Second) => "DAY TO SECOND",
                (K::Hour, K::Minute) => "HOUR TO MINUTE",
                (K::Hour, K::Second) => "HOUR TO SECOND",
                (K::Minute, K::Second) => "MINUTE TO SECOND",
                _ => return Err(self.expected("a valid interval end field")),
            };
            last = end;
            self.skip();
        }
        if last == K::Second && self.eat(&T::LParen) {
            let T::IntLit(precision) = self.peek() else {
                return Err(self.expected("an integer interval precision"));
            };
            if crate::parser_typed_literal::parse_precision(precision)
                .is_none_or(|p| p > i32::MAX as u32)
            {
                return Err(self.expected("an integer interval precision"));
            }
            modifiers.push(Expr::Literal(Literal::Integer(precision.clone())));
            self.skip();
            self.require(&T::RParen, "')'")?;
        }
        Ok(Some(suffix))
    }
    fn type_array(&mut self) -> Result<Vec<Option<String>>> {
        let mut array = Vec::new();
        // ARRAY permits one optional bound; the bracket-only form can repeat.
        let keyword = self.kw(K::Array);
        while self.eat(&T::LBracket) {
            let bound = if let T::IntLit(n) = self.peek() {
                let n = n.clone();
                self.skip();
                Some(n)
            } else {
                None
            };
            self.require(&T::RBracket, "']'")?;
            array.push(bound);
            if keyword {
                return Ok(array);
            }
        }
        if keyword {
            array.push(None);
        }
        Ok(array)
    }
    fn type_modifiers(&mut self) -> Result<Vec<Expr>> {
        if self.at(&T::LParen) {
            self.parens(|p| p.list(Self::expr))
        } else {
            Ok(vec![])
        }
    }
}
