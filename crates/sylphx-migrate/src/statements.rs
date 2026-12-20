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
