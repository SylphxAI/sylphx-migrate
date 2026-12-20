//! User-defined range and multirange definitions.

use crate::ast::{Name, TypeName};

/// CREATE TYPE ... AS RANGE.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateRange {
    /// Qualified name of the range type.
    pub name: Name,
    /// Explicit options, in statement order.
    pub options: Vec<RangeOption>,
}

/// A clause in a range definition. Names are resolved by the catalog, not the parser.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RangeOption {
    /// Type of the range bounds.
    Subtype(TypeName),
    /// B-tree operator class used to order the bounds.
    SubtypeOpclass(Name),
    /// Collation of the bounds.
    Collation(Name),
    /// Function used to canonicalize the range.
    Canonical(Name),
    /// Function computing the distance between two bounds.
    SubtypeDiff(Name),
    /// Explicit name of the corresponding multirange type.
    MultirangeTypeName(Name),
}
