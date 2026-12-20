use super::{K, SyntaxMessage, T, parser_with_notices};
use crate::{ast_expr::Expr, visit::query_expressions};

/// Conservative syntax screen for a single standby SELECT, not authorization.
/// Assumes trusted schemas, operators, views and built-in function resolution;
/// the parser cannot inspect catalog volatility or implicit conversions.
pub fn is_replica_select(sql: &str) -> bool {
    let Ok((mut parser, _)) = parser_with_notices(sql, SyntaxMessage::Redacted) else {
        return false;
    };
    if !matches!(parser.peek(), T::Keyword(K::Select | K::With)) {
        return false;
    }
    // Check *all* scopes on the parser's existing tokens. The expression
    // visitor skips non-query CTE bodies, locks and sampling arguments.
    if parser.tokens.iter().any(|token| {
        matches!(
            token.kind,
            T::Keyword(
                K::Insert
                    | K::Update
                    | K::Delete
                    | K::Merge
                    | K::For
                    | K::Into
                    | K::Tablesample
                    | K::Operator
            )
        )
    }) {
        return false;
    }
    let Ok(mut query) = parser.query() else {
        return false;
    };
    parser.eat(&T::Semi);
    if !parser.at(&T::Eof) {
        return false;
    }
    query_expressions(&mut query, &mut |expr| match expr {
        Expr::Call(call) => {
            let name = match call.name.as_slice() {
                [name] => name,
                [schema, name] if schema == "pg_catalog" => name,
                _ => return Err(()),
            };
            match name.as_str() {
                "count" | "sum" | "avg" | "min" | "max" | "lower" | "upper" | "length" | "abs" => {
                    Ok(())
                }
                _ => Err(()),
            }
        }
        Expr::CustomOperator(..) | Expr::Cast(..) | Expr::TypedLiteral(..) => Err(()),
        _ => Ok(()),
    })
    .is_ok()
}
