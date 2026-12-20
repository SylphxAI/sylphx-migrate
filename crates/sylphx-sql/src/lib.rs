//! PostgreSQL SQL frontend and execution boundary. Authorization and execution belong to the session.

/// A SQL statement and separately bound parameters in positional order.
#[derive(Debug)]
pub struct Request<'a, T> {
    /// Statement text.
    pub statement: &'a str,
    /// Bound parameter values, not interpolated into statement text.
    pub parameters: &'a [T],
}

/// Executes SQL within the authenticated session held by the implementation.
pub trait Session {
    /// Engine parameter value.
    type Parameter;
    /// Engine statement result.
    type Output;
    /// Engine execution error.
    type Error;

    /// Executes a request under this session's authorization and transaction state.
    fn execute(
        &mut self,
        request: Request<'_, Self::Parameter>,
    ) -> Result<Self::Output, Self::Error>;
}

pub mod ast;
pub mod ast_comment;
pub mod ast_ctas;
pub mod ast_ddl;
pub mod ast_expr;
mod ast_function;
pub mod ast_maintenance;
pub mod ast_merge;
pub mod ast_query;
pub mod deparse;
mod deparse_ddl;
mod deparse_expr;
mod deparse_query;
mod deparse_security;
mod deparse_sequence;
pub mod lexer;
mod materialized_ivm;
pub mod parser;
mod parser_column;
mod parser_comment;
mod parser_ctas;
mod parser_ddl;
mod parser_dml;
mod parser_expr;
mod parser_function;
mod parser_maintenance;
mod parser_primary;
mod parser_query;
mod parser_security;
mod parser_sequence;
mod parser_string;
mod parser_typed_literal;
mod parser_xml;
mod parser_xmltable;
pub mod span;
pub mod token;
pub mod visit;

pub use ast::Statement;
pub use deparse::{StatementSafetySummary, deparse, deparse_sql};
pub use parser::{parse_client_sql, parse_client_sql_with_notices, parse_sql, parse_type_name};
