//! Statement roots and shared SQL syntax nodes.

use crate::{
    ast_ddl::Ddl,
    ast_expr::{Call, Expr},
    ast_query::{Query, With},
};

/// A decoded SQL identifier, with unquoted names folded by the scanner.
pub type Ident = String;
/// A dotted name, in source order (for example, schema then table).
pub type Name = Vec<Ident>;

/// SQL type syntax, resolved to a catalog type only during binding.
#[derive(Clone, Debug)]
pub struct TypeName {
    /// One-based position of the source type name, if parsed from SQL.
    pub position: Option<std::num::NonZeroU32>,
    /// One-based position of the enclosing `CAST` keyword, if parsed from `CAST(... AS ...)`.
    pub cast_position: Option<std::num::NonZeroU32>,
    /// Qualified type name.
    pub name: Name,
    /// Whether the name uses a PostgreSQL built-in SQL type spelling. A bare
    /// SERIAL, SMALLSERIAL or BIGSERIAL column type is marked here as well.
    pub builtin: bool,
    /// Type modifiers, such as precision and scale.
    pub modifiers: Vec<Expr>,
    /// Array bounds, in declaration order; `None` is an unspecified bound.
    pub array: Vec<Option<String>>,
    /// Multiword type suffix, e.g. `WITH TIME ZONE`.
    pub suffix: Option<&'static str>,
}

// Locations annotate diagnostics without distinguishing equivalent type syntax.
impl PartialEq for TypeName {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.builtin == other.builtin
            && self.modifiers == other.modifiers
            && self.array == other.array
            && self.suffix == other.suffix
    }
}

impl Eq for TypeName {}

/// Parsed SQL. This tree carries no catalog bindings or authorization decisions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Statement {
    /// SELECT, VALUES or a compound query.
    Query(Box<Query>),
    /// CREATE TABLE AS or SELECT INTO.
    CreateTableAs(Box<crate::ast_ctas::CreateTableAs>),
    /// CREATE TABLE AS EXECUTE a named prepared query.
    CreateTableAsExecute(Box<crate::ast_ctas::CreateTableAsExecute>),
    /// INSERT, UPDATE or DELETE with an optional common table expression list.
    Dml(Box<DataChange>),
    /// Conditional data changes driven by a target/source join.
    Merge(Box<crate::ast_merge::Merge>),
    /// Schema, relation or security definition.
    Ddl(Box<Ddl>),
    /// COPY between a SQL relation/query and a client stream or server file.
    Copy(Box<Copy>),
    /// VACUUM or ANALYZE.
    Maintenance(Box<crate::ast_maintenance::Maintenance>),
    /// Synchronize the storage backend.
    Checkpoint(Vec<OptionValue>),
    /// Load a shared library into the current session.
    Load(String),
    /// Anonymous procedural code executed without registering a routine.
    Do {
        /// Decoded code string.
        code: String,
        /// Language name (defaults to plpgsql).
        language: Ident,
        /// Optional 1-based character position of the first character inside the DO code literal.
        body_position: crate::ast_ddl::SourcePos,
    },
    /// SQL `CALL` invocation of a stored procedure.
    Call(Box<Call>),
    /// EXPLAIN with optional options.
    Explain(Box<Explain>),
    /// Name a SELECT or data-changing statement for this session.
    Prepare {
        /// Session-local name.
        name: Ident,
        /// Declared parameter types, possibly empty for inference.
        types: Vec<TypeName>,
        /// Statement to execute later.
        statement: Box<Statement>,
    },
    /// Execute a named prepared statement.
    Execute(Execute),
    /// Release a named statement, or all named statements if absent.
    Deallocate(Option<Ident>),
    /// Reset session resources and settings.
    DiscardAll,
    /// Drop objects owned by the current temporary namespace.
    DiscardTemp,
    /// Clear only cached sequence state for the session.
    DiscardSequences,
    /// Declare a named SQL cursor over a query.
    DeclareCursor(Box<DeclareCursor>),
    /// Fetch or move a named SQL cursor.
    FetchCursor(FetchCursor),
    /// Close one named SQL cursor, or all cursors.
    CloseCursor(Option<Ident>),
    /// Transaction control.
    Transaction(Transaction),
    /// Explicit heavyweight table locking.
    LockTable(LockTable),
    /// Session variable command.
    Setting(Setting),
    /// Subscribe to notifications on a channel.
    Listen(String),
    /// Unsubscribe from a channel, or from all channels if absent.
    Unlisten(Option<String>),
    /// Send a notification on a channel.
    Notify {
        /// Channel identifier as parsed.
        channel: String,
        /// Decoded payload, if supplied.
        payload: Option<String>,
    },
}

/// Options for DECLARE CURSOR.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeclareCursor {
    /// Cursor name in the current connection.
    pub name: Ident,
    /// Return rows in binary format (`DECLARE ... BINARY CURSOR`).
    pub binary: bool,
    /// Explicit scroll mode, if supplied.
    pub scroll: Option<bool>,
    /// Retain the cursor after a successful commit.
    pub hold: bool,
    /// Read query bound to the declaration snapshot.
    pub query: Query,
}

/// Fetch/move direction and position.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CursorDirection {
    /// Count of rows to advance, or all remaining rows.
    Forward(Option<i64>),
    /// Count of rows to retreat, or all preceding rows.
    Backward(Option<i64>),
    /// Position relative to the start (or end if negative).
    Absolute(i64),
    /// Position relative to the current cursor position.
    Relative(i64),
}

/// FETCH or MOVE for a SQL cursor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FetchCursor {
    /// Cursor name in the current connection.
    pub name: Ident,
    /// Requested position or direction.
    pub direction: CursorDirection,
    /// Report count without returning rows.
    pub move_only: bool,
}

/// SQL EXECUTE command and its argument expressions.
#[derive(Clone, Debug)]
pub struct Execute {
    /// Session-local prepared statement name.
    pub name: Ident,
    /// Argument expressions, in parameter order.
    pub args: Vec<Expr>,
    /// One-based source positions of the argument expressions, if available.
    pub arg_positions: Vec<Option<std::num::NonZeroU32>>,
}

// Cursor metadata does not distinguish otherwise equivalent statements.
impl PartialEq for Execute {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.args == other.args
    }
}

impl Eq for Execute {}

/// A LOCK TABLE command, preserving the user-supplied acquisition order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LockTable {
    /// Each relation and whether ONLY excludes its descendants.
    pub relations: Vec<(Name, bool)>,
    /// Requested lock mode.
    pub mode: TableLockMode,
    /// Return an error rather than wait for a conflicting lock.
    pub nowait: bool,
}

/// PostgreSQL heavyweight relation lock modes in increasing mode-number order.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum TableLockMode {
    /// ACCESS SHARE
    AccessShare,
    /// ROW SHARE
    RowShare,
    /// ROW EXCLUSIVE
    RowExclusive,
    /// SHARE UPDATE EXCLUSIVE
    ShareUpdateExclusive,
    /// SHARE
    Share,
    /// SHARE ROW EXCLUSIVE
    ShareRowExclusive,
    /// EXCLUSIVE
    Exclusive,
    /// ACCESS EXCLUSIVE (the default)
    AccessExclusive,
}

impl TableLockMode {
    /// PostgreSQL SQL spelling of the mode.
    pub fn sql(self) -> &'static str {
        use TableLockMode::*;
        match self {
            AccessShare => "ACCESS SHARE",
            RowShare => "ROW SHARE",
            RowExclusive => "ROW EXCLUSIVE",
            ShareUpdateExclusive => "SHARE UPDATE EXCLUSIVE",
            Share => "SHARE",
            ShareRowExclusive => "SHARE ROW EXCLUSIVE",
            Exclusive => "EXCLUSIVE",
            AccessExclusive => "ACCESS EXCLUSIVE",
        }
    }
}

/// Expression projected by SELECT or RETURNING.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Item {
    /// Projected expression.
    pub expr: Expr,
    /// Explicit or implicit output name.
    pub alias: Option<Ident>,
}

/// DML statement, optionally preceded by common table expressions.
/// Source coordinates do not participate in semantic AST equality.
#[derive(Clone, Debug, Eq)]
pub struct DataChange {
    /// Common table expressions visible to this statement.
    pub with: Option<With>,
    /// Table being written.
    pub table: Name,
    /// One-based character position of the target table name.
    pub table_position: Option<std::num::NonZeroU32>,
    /// Whether UPDATE/DELETE excludes inherited descendants.
    pub only: bool,
    /// Alias of the write target.
    pub alias: Option<Ident>,
    /// Operation and its clauses.
    pub action: WriteAction,
    /// Cursor identifying the current row of a positioned UPDATE or DELETE.
    pub current_of: Option<Ident>,
    /// Optional custom alias for `OLD` in `RETURNING WITH (OLD AS ...)`.
    pub returning_old: Option<Ident>,
    /// Optional custom alias for `NEW` in `RETURNING WITH (NEW AS ...)`.
    pub returning_new: Option<Ident>,
    /// Output expressions evaluated against affected rows.
    pub returning: Vec<Item>,
}

impl PartialEq for DataChange {
    fn eq(&self, other: &Self) -> bool {
        self.with == other.with
            && self.table == other.table
            && self.only == other.only
            && self.alias == other.alias
            && self.action == other.action
            && self.current_of == other.current_of
            && self.returning_old == other.returning_old
            && self.returning_new == other.returning_new
            && self.returning == other.returning
    }
}

/// One target-column assignment.
/// Source coordinates do not participate in semantic AST equality.
#[derive(Clone, Debug, Eq)]
pub struct Assignment {
    /// Column to write, or the first name of a dotted target.
    pub column: Ident,
    /// Field names after the first name, as in `SET col.field = ...`.
    pub fields: Vec<Ident>,
    /// Subscript expressions after the column name, as in `SET col['a'][0] = ...`.
    pub subscripts: Vec<Expr>,
    /// Ordered field/subscript/slice indirection path on the target column.
    pub indirection: Vec<InsertIndirection>,
    /// One-based character position of the first target name.
    pub position: std::num::NonZeroU32,
    /// New value or DEFAULT; one element of a decomposed `(a, b) = ROW(...)`.
    pub value: Expr,
    /// One-based character position of the value or its row source.
    pub value_position: std::num::NonZeroU32,
    /// Column number and width of a `(a, b) = (SELECT ...)` group. Each
    /// member holds the same sub-SELECT, which runs once per row.
    pub multi: Option<(usize, usize)>,
}

impl PartialEq for Assignment {
    fn eq(&self, other: &Self) -> bool {
        self.column == other.column
            && self.fields == other.fields
            && self.subscripts == other.subscripts
            && self.indirection == other.indirection
            && self.value == other.value
            && self.multi == other.multi
    }
}

/// Indirection step on a DML target column (`col.field`, `col[idx]`, or `col[lo:hi]`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InsertIndirection {
    /// Composite subfield access (`.field`).
    Field(Ident),
    /// Array/JSONB subscript access (`[expr]`).
    Subscript(Expr),
    /// Array slice access (`[lower:upper]`, either bound optional).
    Slice(Option<Expr>, Option<Expr>),
}

/// INSERT, UPDATE or DELETE operation.
#[derive(Clone, Debug, Eq)]
pub enum WriteAction {
    /// INSERT specifying values, defaults or a source query.
    Insert {
        /// Target columns; empty when omitted.
        columns: Vec<Ident>,
        /// Optional per-column indirection paths (empty when all targets are plain columns).
        column_indirections: Vec<Vec<InsertIndirection>>,
        /// Optional one-based character positions of each target column.
        column_positions: Vec<std::num::NonZeroU32>,
        /// Optional one-based character positions of each VALUES expression per row.
        value_positions: Vec<Vec<std::num::NonZeroU32>>,
        /// Identity override, when explicitly requested.
        overriding: Option<InsertOverride>,
        /// Source rows; absent for DEFAULT VALUES.
        source: Option<Box<Query>>,
        /// Optional conflict handling.
        conflict: Option<Box<Conflict>>,
    },
    /// UPDATE assignments, optionally using other relations and a filter.
    Update {
        /// Column writes.
        assignments: Vec<Assignment>,
        /// FROM relations.
        from: Vec<crate::ast_query::TableRef>,
        /// WHERE predicate.
        filter: Option<Expr>,
    },
    /// DELETE, with optional source relations and filtering.
    Delete {
        /// USING relations.
        using: Vec<crate::ast_query::TableRef>,
        /// WHERE predicate.
        filter: Option<Expr>,
    },
}

impl PartialEq for WriteAction {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Insert {
                    columns: c1,
                    column_indirections: i1,
                    overriding: o1,
                    source: s1,
                    conflict: k1,
                    ..
                },
                Self::Insert {
                    columns: c2,
                    column_indirections: i2,
                    overriding: o2,
                    source: s2,
                    conflict: k2,
                    ..
                },
            ) => c1 == c2 && i1 == i2 && o1 == o2 && s1 == s2 && k1 == k2,
            (
                Self::Update {
                    assignments: a1,
                    from: f1,
                    filter: w1,
                },
                Self::Update {
                    assignments: a2,
                    from: f2,
                    filter: w2,
                },
            ) => a1 == a2 && f1 == f2 && w1 == w2,
            (
                Self::Delete {
                    using: u1,
                    filter: w1,
                },
                Self::Delete {
                    using: u2,
                    filter: w2,
                },
            ) => u1 == u2 && w1 == w2,
            _ => false,
        }
    }
}

/// Mode of the INSERT OVERRIDING clause for identity columns.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InsertOverride {
    /// OVERRIDING SYSTEM VALUE: permit explicit values for GENERATED ALWAYS.
    System,
    /// OVERRIDING USER VALUE: disregard explicit identity values.
    User,
}

/// ON CONFLICT target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConflictTarget {
    /// Match a named constraint.
    Constraint(Ident),
    /// Infer an index from expressions and an optional predicate.
    Index(Vec<Expr>, Option<Expr>),
}

/// ON CONFLICT inference and action.
#[derive(Clone, Debug)]
pub struct Conflict {
    /// Inference target, required for DO UPDATE and DO SELECT.
    pub target: Option<ConflictTarget>,
    /// Optional operator class name per inference element in `ConflictTarget::Index`.
    pub target_opclasses: Vec<Option<Name>>,
    /// One-based source position of the `ON CONFLICT` clause, for diagnostics.
    pub position: Option<std::num::NonZeroU32>,
    /// One-based source position of the `ON CONFLICT (...)` inference clause, for diagnostics.
    pub target_position: Option<std::num::NonZeroU32>,
    /// Lock strength for DO SELECT; an empty string means no tuple lock.
    pub select: Option<&'static str>,
    /// DO UPDATE assignments; empty for DO NOTHING.
    pub assignments: Vec<Assignment>,
    /// Optional conflict action WHERE predicate.
    pub filter: Option<Expr>,
}

impl PartialEq for Conflict {
    fn eq(&self, other: &Self) -> bool {
        self.target == other.target
            && self.target_opclasses == other.target_opclasses
            && self.select == other.select
            && self.assignments == other.assignments
            && self.filter == other.filter
    }
}

impl Eq for Conflict {}

/// Key/value option where both the name and value are SQL data.
#[derive(Clone, Debug)]
pub struct OptionValue {
    /// One-based source position of the option name, for diagnostics.
    pub position: Option<std::num::NonZeroU32>,
    /// Option name.
    pub name: Ident,
    /// Optional argument.
    pub value: Option<Expr>,
}

impl PartialEq for OptionValue {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.value == other.value
    }
}

impl Eq for OptionValue {}

/// COPY source relation or parenthesized SQL statement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CopySource {
    /// Table name and optional column list.
    Table(Name, Vec<Ident>),
    /// Parenthesized source statement.
    Query(Box<Statement>),
}

/// SQL COPY command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Copy {
    /// Table or query being copied.
    pub source: CopySource,
    /// Input or output endpoint.
    pub endpoint: CopyEndpoint,
    /// WITH options.
    pub options: Vec<OptionValue>,
    /// Optional filter for COPY FROM.
    pub filter: Option<Expr>,
}

/// Endpoint of a COPY statement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CopyEndpoint {
    /// COPY FROM STDIN.
    FromStdin,
    /// COPY FROM a server-side file.
    FromFile(String),
    /// COPY TO STDOUT.
    ToStdout,
    /// COPY TO a server-side file.
    ToFile(String),
}

/// EXPLAIN and the statement whose plan is requested.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Explain {
    /// EXPLAIN options.
    pub options: Vec<OptionValue>,
    /// Statement being explained.
    pub statement: Statement,
}

/// SQL transaction and savepoint commands.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Transaction {
    /// BEGIN (or START TRANSACTION) with its modes in source order.
    Begin(Vec<TransactionMode>),
    /// SET TRANSACTION with a nonempty list of modes in source order.
    Set(Vec<TransactionMode>),
    /// SET TRANSACTION SNAPSHOT with an exported snapshot identifier.
    SetSnapshot(String),
    /// SET SESSION CHARACTERISTICS AS TRANSACTION changes future transaction defaults.
    SetSession(Vec<TransactionMode>),
    /// COMMIT, with optional chaining.
    Commit(Option<bool>),
    /// ROLLBACK, with optional chaining.
    Rollback(Option<bool>),
    /// PREPARE TRANSACTION, with the coordinator's opaque transaction ID.
    Prepare(String),
    /// A commit or rollback decision for a prepared transaction.
    FinishPrepared {
        /// The coordinator's transaction ID.
        gid: String,
        /// True for commit; false for rollback.
        commit: bool,
    },
    /// SAVEPOINT name.
    Savepoint(Ident),
    /// ROLLBACK TO SAVEPOINT name.
    RollbackTo(Ident),
    /// RELEASE SAVEPOINT name.
    Release(Ident),
}

/// One BEGIN or START TRANSACTION mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransactionMode {
    /// ISOLATION LEVEL level.
    Isolation(IsolationLevel),
    /// READ ONLY when true, READ WRITE when false.
    ReadOnly(bool),
    /// DEFERRABLE when true, NOT DEFERRABLE when false.
    Deferrable(bool),
}

/// SQL transaction isolation levels.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IsolationLevel {
    /// READ UNCOMMITTED.
    ReadUncommitted,
    /// READ COMMITTED.
    ReadCommitted,
    /// REPEATABLE READ.
    RepeatableRead,
    /// SERIALIZABLE.
    Serializable,
}

/// SQL configuration commands.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Setting {
    /// SET SESSION name (or SET LOCAL when the first field is true).
    Set(bool, Name, Vec<Expr>),
    /// SET CONSTRAINTS (ALL | name [, ...]) (DEFERRED | IMMEDIATE).
    /// An empty list represents `ALL`; the boolean is `true` for `DEFERRED`.
    SetConstraints(Vec<Name>, bool),
    /// RESET name (absent for ALL).
    Reset(Option<Name>),
    /// SHOW name (absent for ALL).
    Show(Option<Name>),
}
