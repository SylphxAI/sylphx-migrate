//! Function definition syntax.

use crate::{
    ast::{Ident, Name, Statement, TypeName},
    ast_expr::Expr,
};
use std::num::NonZeroU32;

/// Function definition with an opaque SQL/procedural body.
#[derive(Clone, Debug, Eq)]
pub struct Function {
    /// OR REPLACE modifier.
    pub replace: bool,
    /// True for `CREATE PROCEDURE`, false for `CREATE FUNCTION`.
    pub is_procedure: bool,
    /// Qualified function or procedure name.
    pub name: Name,
    /// Function arguments.
    pub args: Vec<FunctionArg>,
    /// Return type and whether it returns SETOF.
    pub returns: Option<(TypeName, bool)>,
    /// Columns of RETURNS TABLE, when explicitly declared.
    pub table_returns: Vec<(Ident, TypeName)>,
    /// Language name.
    pub language: Ident,
    /// AS string body and optional second string.
    pub body: Vec<String>,
    /// Optional 1-based character position of the first character inside the AS body literal.
    pub body_position: Option<NonZeroU32>,
    /// SQL-standard `RETURN expr` body, analyzed when the function is created.
    pub sql_body: Option<Expr>,
    /// SQL-standard `BEGIN ATOMIC ... END` statement body.
    pub sql_atomic: Option<Vec<AtomicStatement>>,
    /// Flag attributes, e.g. STABLE or SECURITY DEFINER.
    pub attributes: Vec<&'static str>,
    /// Optional 1-based source position for each entry in `attributes`.
    pub attribute_positions: Vec<Option<NonZeroU32>>,
    /// Function options with an argument.
    pub options: Vec<FunctionOption>,
    /// Function-local configuration clauses, applied at invocation time.
    pub settings: Vec<FunctionSetting>,
}

impl PartialEq for Function {
    fn eq(&self, other: &Self) -> bool {
        self.replace == other.replace
            && self.is_procedure == other.is_procedure
            && self.name == other.name
            && self.args == other.args
            && self.returns == other.returns
            && self.table_returns == other.table_returns
            && self.language == other.language
            && self.body == other.body
            && self.sql_body == other.sql_body
            && self.sql_atomic == other.sql_atomic
            && self.attributes == other.attributes
            && self.options == other.options
            && self.settings == other.settings
    }
}

/// Configuration applied while a function is running.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FunctionSetting {
    /// Explicit SET name TO values.
    Set(Name, Vec<Expr>),
    /// SET name FROM CURRENT.
    FromCurrent(Name),
}

/// Function argument definition.
#[derive(Clone, Debug, Eq)]
pub struct FunctionArg {
    /// Optional IN, OUT, INOUT or VARIADIC mode.
    pub mode: Option<&'static str>,
    /// Optional argument name.
    pub name: Option<Ident>,
    /// Argument type.
    pub ty: TypeName,
    /// Optional default expression.
    pub default: Option<Expr>,
    /// Optional 1-based source position of this parameter declaration.
    pub position: Option<NonZeroU32>,
}

impl PartialEq for FunctionArg {
    fn eq(&self, other: &Self) -> bool {
        self.mode == other.mode
            && self.name == other.name
            && self.ty == other.ty
            && self.default == other.default
    }
}

/// A statement inside a SQL-standard `BEGIN ATOMIC ... END` function body.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AtomicStatement {
    /// Any SQL statement (SELECT, INSERT, UPDATE, DELETE, MERGE, CALL, etc.).
    Statement(Statement),
    /// SQL-standard `RETURN expr;`.
    Return(Expr),
}

/// A CREATE FUNCTION option carrying a value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FunctionOption {
    /// PARALLEL UNSAFE, RESTRICTED, or SAFE.
    Parallel(&'static str),
    /// Estimated execution cost, kept as exact decimal syntax.
    Cost(String),
    /// Estimated row count, kept as exact decimal syntax.
    Rows(String),
    /// Planner support function name.
    Support(Vec<String>),
}
