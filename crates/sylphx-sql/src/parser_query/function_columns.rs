//! Distinguish aliases from a top-level function column definition list.

use crate::{
    ast::Ident,
    ast_expr::Expr,
    ast_query::{Relation, RowsFromFunction},
    parser::{Parser, Result},
    token::TokenKind as T,
};
use sylphx_pg_error::{PgError, PgErrorDetail, SqlState};

impl Parser<'_> {
    pub(super) fn factor_columns(
        &mut self,
        source: Relation,
        named: bool,
        rows_from: bool,
    ) -> Result<(Relation, Vec<Ident>)> {
        // Only a named alias can introduce an untyped column-name list.
        if named && matches!(self.nth(2), T::Comma | T::RParen) {
            return Ok((source, self.columns()?));
        }
        let (position, columns) =
            self.parens(|p| Ok((p.position(), p.list(|p| Ok((p.ident()?, p.type_name()?)))?)))?;
        let invalid = |message: &'static str, hint: Option<&str>| {
            PgError::error(SqlState::SYNTAX_ERROR, message).with_diagnostics(PgErrorDetail {
                position: Some(position),
                hint: hint.map(str::to_owned),
                ..Default::default()
            })
        };
        let (mut functions, ordinality) = match source {
            Relation::Function(function) => (
                vec![RowsFromFunction {
                    function,
                    columns: vec![],
                    columns_position: None,
                }],
                false,
            ),
            Relation::RowsFrom {
                functions,
                ordinality,
            } => (functions, ordinality),
            _ => {
                return Err(invalid(
                    "column definition list is only allowed for functions returning record",
                    None,
                ));
            }
        };
        // PG checks conflicts before attaching the outer list to a single
        // function. Per-item lists inside ROWS FROM can accompany ordinality.
        if functions.iter().any(|f| !f.columns.is_empty()) {
            return Err(invalid(
                "multiple column definition lists are not allowed for the same function",
                None,
            ));
        }
        if functions.len() != 1 || expands_unnest(&functions[0].function) {
            return Err(if rows_from {
                invalid(
                    "ROWS FROM() with multiple functions cannot have a column definition list",
                    Some(
                        "Put a separate column definition list for each function inside ROWS FROM().",
                    ),
                )
            } else {
                invalid(
                    "UNNEST() with multiple arguments cannot have a column definition list",
                    Some(
                        "Use separate UNNEST() calls inside ROWS FROM(), and attach a column definition list to each one.",
                    ),
                )
            });
        }
        if ordinality {
            return Err(invalid(
                "WITH ORDINALITY cannot be used with a column definition list",
                Some("Put the column definition list inside ROWS FROM()."),
            ));
        }
        functions[0].columns = columns;
        functions[0].columns_position = Some(position);
        Ok((
            Relation::RowsFrom {
                functions,
                ordinality,
            },
            vec![],
        ))
    }
}

// Only a plain, unqualified multi-argument UNNEST expands into multiple SRFs.
fn expands_unnest(expr: &Expr) -> bool {
    matches!(expr, Expr::Call(call) if call.name == ["unnest"]
        && call.args.len() > 1 && !call.distinct && call.order.is_empty()
        && call.filter.is_none() && call.over.is_none() && !matches!(call.args.last(), Some(Expr::Variadic(_))))
}
