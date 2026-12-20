//! ALTER TABLE syntax.

use super::{Column, Constraint, Identity, IdentityOption, PartitionBound, Principal, RelOption};
use crate::{
    ast::{Ident, Name, TypeName},
    ast_expr::Expr,
};

/// ALTER TABLE target and ordered actions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AlterTable {
    /// IF EXISTS guard.
    pub if_exists: bool,
    /// ONLY suppresses inherited targets.
    pub only: bool,
    /// True when parsed from `ALTER MATERIALIZED VIEW`.
    pub materialized: bool,
    /// True when parsed from `ALTER FOREIGN TABLE`.
    pub foreign: bool,
    /// Qualified table name.
    pub name: Name,
    /// Requested actions in SQL order.
    pub actions: Vec<AlterAction>,
}

/// Target mode for `ALTER TABLE ... REPLICA IDENTITY`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplicaIdentity {
    /// `REPLICA IDENTITY DEFAULT`.
    Default,
    /// `REPLICA IDENTITY FULL`.
    Full,
    /// `REPLICA IDENTITY NOTHING`.
    Nothing,
    /// `REPLICA IDENTITY USING INDEX <name>`.
    UsingIndex(Ident),
}

/// Optional one-based SQL source position ignored by semantic AST equality.
#[derive(Clone, Copy, Debug, Default, Eq)]
pub struct SourcePos(pub Option<std::num::NonZeroU32>);

impl PartialEq for SourcePos {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

/// Partition detach mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DetachMode {
    /// Detach in the current transaction.
    Immediate,
    /// Publish pending detach before draining old users.
    Concurrently,
    /// Finish an interrupted concurrent detach.
    Finalize,
}

/// Requested timing for a foreign key. No request leaves timing unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConstraintTiming {
    /// NOT DEFERRABLE (always immediate).
    NotDeferrable,
    /// DEFERRABLE INITIALLY IMMEDIATE.
    InitiallyImmediate,
    /// DEFERRABLE INITIALLY DEFERRED.
    InitiallyDeferred,
}

/// Target of an `ALTER TABLE ... ENABLE/DISABLE TRIGGER` action.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TriggerTarget {
    /// A single named trigger.
    Named(Ident),
    /// `ALL` triggers on the table.
    All,
    /// `USER` triggers on the table.
    User,
}

/// Firing mode of an `ALTER TABLE ... ENABLE/DISABLE TRIGGER` action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TriggerEnableMode {
    /// `ENABLE TRIGGER` (`'O'`).
    Origin,
    /// `ENABLE ALWAYS TRIGGER` (`'A'`).
    Always,
    /// `ENABLE REPLICA TRIGGER` (`'R'`).
    Replica,
    /// `DISABLE TRIGGER` (`'D'`).
    Disabled,
}

impl TriggerEnableMode {
    /// PostgreSQL `pg_trigger.tgenabled` char code.
    pub fn pg_char(self) -> u8 {
        match self {
            Self::Origin => b'O',
            Self::Always => b'A',
            Self::Replica => b'R',
            Self::Disabled => b'D',
        }
    }
}

/// Supported ALTER TABLE action.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AlterAction {
    /// ENABLE, DISABLE, FORCE or NO FORCE ROW LEVEL SECURITY.
    RowSecurity(&'static str),
    /// ENABLE [ALWAYS | REPLICA] or DISABLE TRIGGER <name | ALL | USER>.
    Trigger(TriggerTarget, TriggerEnableMode),
    /// `ENABLE [ALWAYS | REPLICA]` or `DISABLE RULE <name>`.
    Rule(Ident, TriggerEnableMode),
    /// OWNER TO a named or session-relative role.
    Owner(Principal),
    /// INHERIT or NO INHERIT: parent relation, and whether to attach.
    Inherit(Name, bool),
    /// OF <type_name>: bind table to a composite type.
    OfType(TypeName),
    /// NOT OF: unbind a typed table from its composite type.
    NotOf,
    /// SET WITHOUT OIDS: legacy no-op.
    SetWithoutOids,
    /// Attach an existing table with the specified partition bound, bound keyword position, and first value position.
    AttachPartition(Name, PartitionBound, SourcePos, SourcePos),
    /// Detach a partition.
    DetachPartition(Name, DetachMode),
    /// ADD COLUMN: existence guard and definition.
    AddColumn(bool, Column),
    /// DROP COLUMN: existence guard, name and behavior (true for CASCADE).
    DropColumn(bool, Ident, Option<bool>),
    /// ADD CONSTRAINT.
    AddConstraint {
        /// Constraint definition.
        constraint: Constraint,
        /// Skip checking pre-existing rows, but enforce subsequent writes.
        not_valid: bool,
    },
    /// Adopt an existing unique index as the backing index for a constraint.
    AddConstraintUsingIndex {
        /// Optional constraint and resulting index name.
        name: Option<Ident>,
        /// Existing index in the table's schema.
        index: Ident,
        /// Whether to enforce a primary key rather than UNIQUE.
        primary: bool,
        /// One-based Unicode character offset of the constraint clause when parsed.
        position: SourcePos,
    },
    /// Validate an existing constraint by name.
    ValidateConstraint(Ident),
    /// Change enforcement, timing, and/or inheritance of an existing constraint.
    AlterConstraint {
        /// Existing constraint name.
        name: Ident,
        /// ENFORCED or NOT ENFORCED; absent preserves the current setting.
        enforced: Option<bool>,
        /// Requested timing; absent preserves the current setting.
        timing: Option<ConstraintTiming>,
        /// INHERIT (`Some(true)`) or NO INHERIT (`Some(false)`); absent preserves current setting.
        inherit: Option<bool>,
    },
    /// DROP CONSTRAINT: existence guard, name and behavior.
    DropConstraint(bool, Ident, Option<bool>),
    /// RENAME CONSTRAINT: old and new names.
    RenameConstraint(Ident, Ident),
    /// RENAME COLUMN: old and new names.
    RenameColumn(Ident, Ident),
    /// RENAME TO new table name.
    Rename(Ident),
    /// SET SCHEMA name.
    Schema(Ident),
    /// SET TABLESPACE name.
    SetTablespace(Ident),
    /// SET ACCESS METHOD { name | DEFAULT }.
    SetAccessMethod(Option<Ident>),
    /// Choose the default CLUSTER index, or forget the current one.
    ClusterIndex(Option<Ident>),
    /// Set logical replication identity mode.
    ReplicaIdentity(ReplicaIdentity),
    /// SET LOGGED (true) or SET UNLOGGED (false).
    SetLogged(bool),
    /// SET or RESET persistent relation options.
    StorageOptions {
        /// True for RESET, which removes the named options.
        reset: bool,
        /// Options in statement order.
        options: Vec<RelOption>,
    },
    /// ALTER COLUMN SET/DROP NOT NULL.
    Null(Ident, bool),
    /// ALTER COLUMN SET/DROP DEFAULT.
    Default(Ident, Option<Expr>),
    /// ADD GENERATED ... AS IDENTITY.
    AddIdentity(Ident, Identity),
    /// SET GENERATED, SET sequence options, and/or RESTART.
    SetIdentity(Ident, Vec<IdentityOption>),
    /// DROP IDENTITY with an optional IF EXISTS guard.
    DropIdentity(Ident, bool),
    /// DROP EXPRESSION with an optional IF EXISTS guard.
    DropExpression(Ident, bool),
    /// SET EXPRESSION AS (expr) on a generated column.
    SetExpression(Ident, Expr),
    /// ALTER COLUMN SET STORAGE: column name and requested mode.
    SetStorage(Ident, Ident),
    /// ALTER COLUMN SET COMPRESSION: column name and requested method.
    SetCompression(Ident, Ident),
    /// ALTER COLUMN SET STATISTICS: column name and target (`-1` for `DEFAULT`).
    SetStatistics(Ident, i32),
    /// ALTER COLUMN SET (option = value, ...) attribute options.
    ColumnOptions(Ident, Vec<super::RelOption>),
    /// ALTER COLUMN name RESET (opt1, ...).
    ResetColumnOptions(Ident, Vec<Ident>),
    /// ALTER FOREIGN TABLE OPTIONS (...).
    GenericOptions(Vec<super::GenericOption>),
    /// ALTER FOREIGN TABLE ALTER COLUMN <col> OPTIONS (...).
    ColumnGenericOptions(Ident, Vec<super::GenericOption>),
    /// ALTER COLUMN TYPE with optional COLLATE and USING expression.
    Type(
        crate::ast_expr::ColumnName,
        TypeName,
        Option<crate::ast_expr::ColumnName>,
        Option<Expr>,
    ),
}
