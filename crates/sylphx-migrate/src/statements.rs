//! Shared source boundaries for migration planning, schema directives and shadow replay.

use sylphx_sql::{lexer::Lexer, token::TokenKind};

/// Project each nonempty statement directly into its caller's result type.
/// Keep leading trivia across empty statements for schema directives, but
/// exclude it and trailing comments from the executable token span.
pub(crate) fn split<'a, T>(
    sql: &'a str,
    mut project: impl FnMut(&'a str, &'a str) -> T,
) -> Result<Vec<T>, String> {
    let mut lexer = Lexer::new(sql);
    let mut out = Vec::new();
    let mut previous = 0;
    let mut start = None;
    let mut end = 0;
    loop {
        let token = lexer.next_token().map_err(|error| error.to_string())?;
        match token.kind {
            TokenKind::Semi | TokenKind::Eof => {
                if let Some(first) = start.take() {
                    out.push(project(&sql[previous..first], &sql[first..end]));
                    previous = token.span.end;
                }
                if token.kind.is_eof() {
                    return Ok(out);
                }
            }
            _ => {
                start.get_or_insert(token.span.start);
                end = token.span.end;
            }
        }
    }
}

use crate::MigrateError;
use sylphx_sql::{lexer::tokenize, token::Token};

/// One nonempty SQL statement borrowed from the input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SqlStatementSpan<'a> {
    /// One-based statement number, ignoring empty statements.
    pub index: usize,
    /// One-based line of the first token.
    pub line: usize,
    /// Byte offsets from first token to delimiter (exclusive), or EOF.
    pub span: std::ops::Range<usize>,
    /// Original source at the byte range.
    pub sql: &'a str,
    /// Adjacent standalone comment lines, including the two dashes, in source order.
    pub leading_comments: Vec<&'a str>,
}

pub(crate) fn leading_comments(sql: &str, lower: usize, start: usize) -> Vec<&str> {
    let mut before = sql[lower..start].trim_end_matches([' ', '\t']);
    let mut comments = Vec::new();
    while let Some(prefix) = before
        .strip_suffix("\r\n")
        .or_else(|| before.strip_suffix(['\n', '\r']))
    {
        let line = prefix.rsplit(['\n', '\r']).next().unwrap_or_default();
        let offset = prefix.len() - line.len();
        if !line.trim_ascii_start().starts_with("--") || (offset == 0 && lower != 0) {
            break;
        }
        before = &prefix[..offset];
        // A line starting with dashes may actually close a nested block.
        if line.contains("*/") && tokenize(before).is_err() {
            break;
        }
        comments.push(line.trim_ascii());
    }
    comments.reverse();
    comments
}

pub(crate) fn lines(text: &str) -> usize {
    text.bytes().filter(|b| matches!(b, b'\r' | b'\n')).count() - text.matches("\r\n").count()
}

pub(crate) fn spans<'a>(sql: &'a str, tokens: &[Token]) -> Vec<SqlStatementSpan<'a>> {
    let mut result = Vec::new();
    let mut lower = 0;
    let mut first = None;
    let mut line = 1;
    let mut previous = 0;
    for t in tokens {
        if matches!(t.kind, TokenKind::Semi | TokenKind::Eof) {
            if let Some(start) = first.take() {
                let span = start..t.span.start;
                line += lines(&sql[previous..start]);
                previous = start;
                result.push(SqlStatementSpan {
                    index: result.len() + 1,
                    line,
                    sql: &sql[span.clone()],
                    span,
                    leading_comments: leading_comments(sql, lower, start),
                });
            }
            lower = t.span.end;
        } else {
            first.get_or_insert(t.span.start);
        }
    }
    result
}

/// Split on lexer-visible semicolons without interpreting quoted bodies or comments.
pub fn split_sql_statement_spans(sql: &str) -> Result<Vec<SqlStatementSpan<'_>>, MigrateError> {
    let tokens = tokenize(sql).map_err(|_| MigrateError::SqlParse {
        detail: crate::SQL_LEX_ERROR.into(),
    })?;
    Ok(spans(sql, &tokens))
}
