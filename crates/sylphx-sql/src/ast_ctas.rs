//! Query-backed table creation syntax.

use crate::{
    ast::{Execute, Ident, Name},
    ast_query::Query,
};

/// The relation created from a query's output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QueryTable {
    /// Destination relation as written.
    pub name: Name,
    /// TEMPORARY or UNLOGGED, when specified.
    pub persistence: Option<&'static str>,
    /// Explicit output column names (CREATE TABLE AS only).
    pub columns: Vec<Ident>,
    /// Access method, if supplied.
    pub method: Option<Ident>,
    /// Optional `TABLESPACE <name>`.
    pub tablespace: Option<Ident>,
    /// Optional `WITH (reloptions)` storage parameters.
    pub options: Vec<crate::ast_ddl::RelOption>,
    /// Whether an ON COMMIT clause was written explicitly.
    pub on_commit_explicit: bool,
    /// Temporary table ON COMMIT DELETE ROWS option.
    pub on_commit_delete_rows: bool,
    /// Temporary table ON COMMIT DROP option.
    pub on_commit_drop: bool,
}

/// CREATE TABLE AS or SELECT INTO.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateTableAs {
    /// Destination and optional creation attributes.
    pub table: QueryTable,
    /// Source query, with any SELECT INTO target removed from the query tree.
    pub query: Query,
    /// True if written as SELECT INTO.
    pub select_into: bool,
    /// Whether an existing relation should be left alone.
    pub if_not_exists: bool,
    /// Whether to create only the schema, without evaluating the source rows.
    pub no_data: bool,
}

/// CREATE TABLE AS EXECUTE, resolved to a query within the session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateTableAsExecute {
    /// Destination and optional creation attributes.
    pub table: QueryTable,
    /// Prepared statement name and argument expressions.
    pub execute: Execute,
    /// Whether an existing relation should be left alone.
    pub if_not_exists: bool,
    /// Whether to create only the schema, without evaluating the source rows.
    pub no_data: bool,
}
