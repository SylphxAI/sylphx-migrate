//! VACUUM and ANALYZE syntax, independent of any physical storage model.

use crate::ast::{Ident, Name};

/// A PostgreSQL relation maintenance command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Maintenance {
    /// True for VACUUM (which can also request ANALYZE).
    pub vacuum: bool,
    /// Options in input order; a repeated option uses its last value.
    pub options: Vec<MaintenanceOption>,
    /// Explicit targets; empty means the current database.
    pub relations: Vec<MaintenanceRelation>,
}

/// A maintenance option and its optional argument.
#[derive(Clone, Debug)]
pub struct MaintenanceOption {
    /// One-based source position of the option name, if parsed from SQL.
    pub position: Option<std::num::NonZeroU32>,
    /// Decoded option name.
    pub name: Ident,
    /// Argument, if supplied.
    pub value: Option<MaintenanceValue>,
}

impl PartialEq for MaintenanceOption {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.value == other.value
    }
}

impl Eq for MaintenanceOption {}

/// An argument in a utility command's option list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MaintenanceValue {
    /// Keyword or quoted string, decoded.
    Text(String),
    /// Numeric literal, preserving its spelling for option validation.
    Number(String),
}

/// A relation and optional list of columns to analyze.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaintenanceRelation {
    /// Relation name as written.
    pub name: Name,
    /// Whether ONLY was specified.
    pub only: bool,
    /// Column names in input order.
    pub columns: Vec<Ident>,
}
