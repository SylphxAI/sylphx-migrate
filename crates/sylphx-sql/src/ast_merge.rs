//! MERGE keeps the join qualification separate from each ordered action.

use crate::{
    ast::{Assignment, Ident, InsertIndirection, InsertOverride, Item, Name},
    ast_expr::Expr,
    ast_query::{TableRef, With},
};

/// Conditional data change over a source joined to a target table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Merge {
    /// Outer common table expressions.
    pub with: Option<With>,
    /// Target relation.
    pub table: Name,
    /// Exclude inherited children.
    pub only: bool,
    /// Optional target qualifier.
    pub alias: Option<Ident>,
    /// The USING relation.
    pub source: TableRef,
    /// Join qualification, evaluated before action predicates.
    pub on: Expr,
    /// Ordered action list (first qualifying action of the match kind wins).
    pub when: Vec<When>,
    /// Optional RETURNING WITH (OLD AS alias) alias.
    pub returning_old: Option<Ident>,
    /// Optional RETURNING WITH (NEW AS alias) alias.
    pub returning_new: Option<Ident>,
    /// Output projection.
    pub returning: Vec<Item>,
}

/// The two unmatched sides have different visible namespaces and actions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Match {
    /// Both source and target are present.
    Matched,
    /// Only the source is present.
    ByTarget,
    /// Only the target is present.
    BySource,
}

/// An action and its optional additional qualification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct When {
    /// Join outcome the action applies to.
    pub kind: Match,
    /// An additional AND qualification.
    pub predicate: Option<Expr>,
    /// Action taken if this is the first qualifying clause of its kind.
    pub action: Action,
}

/// The data change selected for a candidate row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Action {
    /// Insert a VALUES row or the defaults.
    Insert {
        /// Explicit target columns, or positional if empty.
        columns: Vec<Ident>,
        /// Optional per-column indirections (`col.field`, `col[idx]`), parallel to `columns`.
        column_indirections: Vec<Vec<InsertIndirection>>,
        /// Identity override, if present.
        overriding: Option<InsertOverride>,
        /// Absent for DEFAULT VALUES.
        values: Option<Vec<Expr>>,
    },
    /// Update target columns.
    Update(Vec<Assignment>),
    /// Delete the target row.
    Delete,
    /// Do not write or emit a result row.
    Nothing,
}
