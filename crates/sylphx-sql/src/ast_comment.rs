//! COMMENT ON object metadata syntax.

use crate::{
    ast::{Name, TypeName},
    ast_ddl::{Object, ObjectKind},
};

/// Object category and its required addressing syntax.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommentKind {
    /// Object with a name, and an optional signature for functions.
    Object(ObjectKind),
    /// A relation's column, written as a qualified column name.
    Column,
    /// A constraint named relative to a table.
    Constraint,
    /// A trigger named relative to a table (`COMMENT ON TRIGGER t ON tbl`).
    Trigger,
    /// A rule named relative to a table or view (`COMMENT ON RULE r ON tbl`).
    Rule,
    /// A constraint named relative to a domain (`COMMENT ON CONSTRAINT c ON DOMAIN d`).
    DomainConstraint,
    /// A SQL type name.
    Type,
    /// An event trigger name.
    EventTrigger,
    /// A logical replication subscription name.
    Subscription,
    /// A logical replication publication name.
    Publication,
    /// A database name.
    Database,
}

impl CommentKind {
    pub(crate) fn sql(self) -> &'static str {
        match self {
            Self::Object(kind) => kind.sql(),
            Self::Column => "COLUMN",
            Self::Constraint | Self::DomainConstraint => "CONSTRAINT",
            Self::Trigger => "TRIGGER",
            Self::Rule => "RULE",
            Self::Type => "TYPE",
            Self::EventTrigger => "EVENT TRIGGER",
            Self::Subscription => "SUBSCRIPTION",
            Self::Publication => "PUBLICATION",
            Self::Database => "DATABASE",
        }
    }
}

/// A comment replacement or deletion.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Comment {
    /// Target category.
    pub kind: CommentKind,
    /// Address of a named object; empty when `ty` is present.
    pub object: Object,
    /// Relation after ON for a constraint.
    pub on: Option<Name>,
    /// Type syntax if the target is a type.
    pub ty: Option<TypeName>,
    /// Text to store; NULL removes the comment.
    pub text: Option<String>,
}
