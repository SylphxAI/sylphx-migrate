use super::Object;
use crate::{
    ast::{Ident, Name, TypeName},
    ast_expr::{Expr, OperatorName},
};

/// One partition expression and its optional explicit operator class.
#[derive(Clone, Debug, Eq)]
pub struct PartitionKey {
    /// Bound input expression.
    pub expr: Expr,
    /// Optional qualified class name.
    pub class: Option<Name>,
    /// Optional 1-based character offset of the key expression.
    pub position: Option<std::num::NonZeroU32>,
}

impl PartialEq for PartitionKey {
    fn eq(&self, other: &Self) -> bool {
        self.expr == other.expr && self.class == other.class
    }
}

/// A new operator class with numbered operator and support-function entries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateOperatorClass {
    /// Class name in the creation namespace.
    pub name: Name,
    /// Whether this class is the default for its type and access method.
    pub default: bool,
    /// Input type.
    pub input: TypeName,
    /// Index access method, also used by partitioning.
    pub method: Ident,
    /// Optional explicit operator family name (`FAMILY family_name`).
    pub family: Option<Name>,
    /// Definition entries in SQL order.
    pub entries: Vec<OperatorClassEntry>,
}

/// A numbered operator or support function in a class.
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum OperatorClassEntry {
    /// Strategy number, operator, and optional explicit operand types.
    Operator(i64, OperatorName, Option<(TypeName, TypeName)>),
    /// Support number and a function reference with its exact signature.
    Function(i64, Object),
    /// STORAGE data type clause.
    Storage(TypeName),
}

/// The parent and bound of a new declarative partition.
#[derive(Clone, Debug, Eq)]
pub struct PartitionOf {
    /// Qualified parent table.
    pub parent: Name,
    /// Bound in the parent's key space.
    pub bound: PartitionBound,
    /// Optional 1-based offset of `DEFAULT` / `FROM` / `IN` / `WITH`.
    pub bound_position: Option<std::num::NonZeroU32>,
    /// Optional 1-based offsets of each element in `FOR VALUES IN (...)`.
    pub list_positions: Vec<std::num::NonZeroU32>,
}

impl PartialEq for PartitionOf {
    fn eq(&self, other: &Self) -> bool {
        self.parent == other.parent && self.bound == other.bound
    }
}

/// A declarative partition bound, before coercion to the parent's key types.
#[derive(Clone, Debug, Eq)]
pub enum PartitionBound {
    /// The complement of all explicit sibling bounds.
    Default,
    /// Inclusive lower and exclusive upper tuple, plus optional source positions.
    Range(
        Vec<Expr>,
        Vec<Expr>,
        Vec<std::num::NonZeroU32>,
        Vec<std::num::NonZeroU32>,
    ),
    /// A set of values (possibly including NULL).
    List(Vec<Expr>),
    /// Hash modulus and remainder (validated at execution).
    Hash(i32, i32),
}

impl PartialEq for PartitionBound {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Default, Self::Default) => true,
            (Self::Range(l1, h1, ..), Self::Range(l2, h2, ..)) => l1 == l2 && h1 == h2,
            (Self::List(a), Self::List(b)) => a == b,
            (Self::Hash(m1, r1), Self::Hash(m2, r2)) => m1 == m2 && r1 == r2,
            _ => false,
        }
    }
}
