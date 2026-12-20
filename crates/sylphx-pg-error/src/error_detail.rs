//! Optional structured fields of a SQL diagnostic.

use std::num::NonZeroU32;

/// Optional diagnostic fields. Object names should be supplied separately, not parsed
/// from a human-readable message.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PgErrorDetail {
    /// Secondary explanation of the problem.
    pub detail: Option<String>,
    /// Suggestion for resolving the problem.
    pub hint: Option<String>,
    /// One-based character position in the original statement, not a byte offset.
    pub position: Option<NonZeroU32>,
    /// One-based character position in the internally generated query.
    pub internal_position: Option<NonZeroU32>,
    /// Internally generated query associated with the diagnostic.
    pub internal_query: Option<String>,
    /// Context such as the current procedural call stack.
    pub context: Option<String>,
    /// Name of the associated schema.
    pub schema: Option<String>,
    /// Name of the associated table.
    pub table: Option<String>,
    /// Name of the associated column.
    pub column: Option<String>,
    /// Name of the associated data type.
    pub datatype: Option<String>,
    /// Name of the associated constraint.
    pub constraint: Option<String>,
}
