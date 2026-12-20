//! Definition and security statement syntax.

mod alter;
mod partition;
mod range;
mod sequence;
pub use alter::*;
pub use partition::*;
pub use range::*;
pub use sequence::*;

use crate::{
    ast::{Ident, Name, Statement, TypeName},
    ast_expr::{Expr, OperatorName},
    ast_query::{Query, TableName},
};

/// Context in which a user-defined cast can be invoked automatically.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CastContext {
    /// Only via explicit CAST / `::`.
    Explicit,
    /// Implicit in assignments and explicit casts.
    Assignment,
    /// Implicit in expressions, function arguments, assignments, and explicit casts.
    Implicit,
}

/// Relation-level rewrite rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rule {
    /// Replace a rule with the same name on the target.
    pub replace: bool,
    /// Rule identity within the target.
    pub name: Ident,
    /// The triggering SQL command.
    pub event: &'static str,
    /// Relation on which the rule is defined.
    pub table: Name,
    /// Optional condition over the OLD and NEW rewrite relations.
    pub predicate: Option<Expr>,
    /// Whether matching results replace the original command.
    pub instead: bool,
    /// Ordered actions; empty denotes DO NOTHING.
    pub actions: Vec<Statement>,
}

/// Changes to the layout of a named composite.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompositeAction {
    /// Add a new attribute at the end of the layout (`cascade`).
    Add(Column, bool),
    /// Drop an attribute by name.
    Drop {
        /// Attribute name to drop.
        name: Ident,
        /// Ignore missing attribute when true.
        if_exists: bool,
        /// Propagate to dependent objects/typed tables when true.
        cascade: bool,
    },
    /// Change the data type of an existing attribute.
    Type {
        /// Attribute name to alter.
        name: Ident,
        /// New attribute type.
        ty: TypeName,
        /// Propagate to typed tables when true.
        cascade: bool,
    },
    /// Rename an existing attribute.
    Rename {
        /// Existing attribute name.
        old: Ident,
        /// New attribute name.
        new: Ident,
        /// Propagate to typed tables when true.
        cascade: bool,
    },
}

/// Event trigger definition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateEventTrigger {
    /// Trigger name.
    pub name: Ident,
    /// Event name (`login`, `ddl_command_start`, `ddl_command_end`, `table_rewrite`, `sql_drop`).
    pub event: Ident,
    /// Optional `WHEN <var> IN (<values>)` filter clauses.
    pub filters: Vec<(Ident, Vec<String>)>,
    /// Handler function name.
    pub function: Name,
}

/// Action for `ALTER EVENT TRIGGER`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EventTriggerAction {
    /// Change firing mode (`ENABLE [REPLICA|ALWAYS] | DISABLE`).
    Mode(EventTriggerMode),
    /// Change owner (`OWNER TO <principal>`).
    Owner(Principal),
    /// Rename event trigger (`RENAME TO <ident>`).
    Rename(Ident),
}

/// Firing mode of an event trigger.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventTriggerMode {
    /// Enabled in origin and local sessions.
    Origin,
    /// Enabled in replica sessions.
    Replica,
    /// Enabled regardless of session replication role.
    Always,
    /// Disabled in all sessions.
    Disabled,
}

/// Definition of a binary SQL operator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateOperator {
    /// Possibly schema-qualified symbol.
    pub name: OperatorName,
    /// Left and right operand types.
    pub args: (Option<TypeName>, Option<TypeName>),
    /// Name of the implementing function.
    pub function: Name,
    /// Operator taking the operands in reverse order.
    pub commutator: Option<OperatorName>,
    /// Operator taking the same operands with a negated result.
    pub negator: Option<OperatorName>,
    /// Declared hash join capability.
    pub hashes: bool,
    /// Declared merge join capability.
    pub merges: bool,
    /// Optional restriction selectivity estimator function.
    pub restrict: Option<Name>,
    /// Optional join selectivity estimator function.
    pub join: Option<Name>,
    /// Unrecognized operator attributes (reported as WARNING by DDL).
    pub unrecognized: Vec<Ident>,
}

/// Option value in `ALTER OPERATOR ... SET (...)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AlterOperatorValue {
    /// `NONE` (clears an optional estimator).
    None,
    /// Boolean flag (`true` when bare or `= true`, `false` when `= false`).
    Bool(bool),
    /// Function name (`RESTRICT`, `JOIN`).
    Name(Name),
    /// Operator reference (`COMMUTATOR`, `NEGATOR`).
    Operator(OperatorName),
}

/// `ALTER OPERATOR name (left, right) SET (...)` definition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AlterOperator {
    /// Possibly schema-qualified symbol.
    pub name: OperatorName,
    /// Left and right operand types (`None` for prefix left arg).
    pub args: (Option<TypeName>, TypeName),
    /// Attribute assignments in source order.
    pub options: Vec<(Ident, AlterOperatorValue)>,
}

/// One or more operator signatures to remove.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DropOperator {
    /// Skip missing signatures.
    pub if_exists: bool,
    /// Operators and exact operand types.
    pub objects: Vec<(OperatorName, (Option<TypeName>, TypeName))>,
    /// Explicit CASCADE (true), RESTRICT (false), or the default.
    pub cascade: Option<bool>,
}

/// `CREATE [OR REPLACE] AGGREGATE` definition (old or new syntax).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateAggregate {
    /// OR REPLACE modifier.
    pub replace: bool,
    /// Qualified aggregate name.
    pub name: Name,
    /// Argument types for modern syntax (`None` for old syntax, `Some(vec![])` for `(*)`).
    pub args: Option<Vec<TypeName>>,
    /// Number of direct arguments before `ORDER BY` for ordered-set aggregates.
    pub direct_args: Option<usize>,
    /// Per-argument VARIADIC flag aligned with `args`.
    pub variadic_args: Vec<bool>,
    /// Key-value definition options in source order.
    pub options: Vec<(Ident, String)>,
}

/// Generic metadata action shared by `ALTER <object> {RENAME TO | OWNER TO | SET SCHEMA}`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AlterObjectAction {
    /// `RENAME TO new_name`.
    Rename(Ident),
    /// `OWNER TO new_owner`.
    Owner(Principal),
    /// `SET SCHEMA new_schema`.
    Schema(Ident),
}

/// Entry added by `ALTER OPERATOR FAMILY ... ADD`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OpFamilyAddEntry {
    /// `OPERATOR strategy op [(left, right)] [FOR ORDER BY family]`.
    Operator {
        /// Strategy number.
        strategy: i64,
        /// Operator name.
        operator: OperatorName,
        /// Optional operand types.
        args: Option<(TypeName, TypeName)>,
        /// Optional `FOR ORDER BY <sortfamily>` clause.
        order_by: Option<Name>,
    },
    /// `FUNCTION support_num [(left [, right])] func(args)`.
    Function {
        /// Support function number.
        strategy: i64,
        /// Optional explicit associated data types `(left [, right])`.
        types: Option<Vec<TypeName>>,
        /// Function name and signature.
        function: Object,
    },
    /// `STORAGE type` (parsed so executor can emit exact PG error).
    Storage(TypeName),
}

/// Entry dropped by `ALTER OPERATOR FAMILY ... DROP`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OpFamilyDropEntry {
    /// `OPERATOR strategy (types...)`.
    Operator(i64, Vec<TypeName>),
    /// `FUNCTION support_num (types...)`.
    Function(i64, Vec<TypeName>),
}

/// Action for `ALTER OPERATOR FAMILY`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AlterOpFamilyAction {
    /// `ADD <entries>`.
    Add(Vec<OpFamilyAddEntry>),
    /// `DROP <entries>`.
    Drop(Vec<OpFamilyDropEntry>),
    /// `RENAME TO` / `OWNER TO` / `SET SCHEMA`.
    Meta(AlterObjectAction),
}

/// `ALTER AGGREGATE name (args) {RENAME TO | OWNER TO | SET SCHEMA}`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AlterAggregate {
    /// Qualified aggregate name.
    pub name: Name,
    /// Argument types (`vec![]` for `(*)`).
    pub args: Vec<TypeName>,
    /// Number of direct arguments before `ORDER BY`, if ordered-set.
    pub direct_args: Option<usize>,
    /// Per-argument VARIADIC flag aligned with `args`.
    pub variadic_args: Vec<bool>,
    /// Generic metadata action.
    pub action: AlterObjectAction,
}

/// Catalog definition and privilege commands.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Ddl {
    /// SECURITY LABEL with an optional provider. This engine has no providers.
    SecurityLabel(Box<SecurityLabel>),
    /// COMMENT ON object.
    Comment(Box<crate::ast_comment::Comment>),
    /// CREATE DATABASE.
    CreateDatabase(Box<CreateDatabase>),
    /// DROP DATABASE.
    DropDatabase(Box<DropDatabase>),
    /// Define a publication membership rule.
    CreatePublication(Ident, PublicationScope, Vec<RelOption>),
    /// Alter a publication's options, membership, owner, name, or reset it.
    AlterPublication(Box<AlterPublication>),
    /// DROP PUBLICATION: existence guard, names, and drop behavior.
    DropPublication(bool, Vec<Ident>, Option<bool>),
    /// CREATE SCHEMA, optionally with embedded object definitions.
    Schema(Box<CreateSchema>),
    /// CREATE TYPE name, reserving a shell for a later base-type definition.
    CreateShellType(Name),
    /// CREATE COLLATION for a builtin locale: name, guard, and options.
    CreateCollation(Name, bool, Vec<(crate::ast_expr::TextLiteral, String)>),
    /// DROP COLLATION: names, existence guard, and drop behavior.
    DropCollation(Vec<Name>, bool, Option<bool>),
    /// CREATE DOMAIN with a name, base type, optional collation, and constraints.
    CreateDomain(Name, Box<TypeName>, Option<Name>, Vec<Constraint>),
    /// ALTER DOMAIN with a transactional constraint change.
    AlterDomain(Name, Box<DomainAction>),
    /// CREATE CAST (source AS target) WITHOUT FUNCTION [AS ASSIGNMENT | AS IMPLICIT].
    CreateBinaryCast(Box<(TypeName, TypeName)>, CastContext),
    /// CREATE CAST (source AS target) WITH INOUT [AS ASSIGNMENT | AS IMPLICIT].
    CreateInoutCast(Box<(TypeName, TypeName)>, CastContext),
    /// A cast implemented by a scalar function with explicit, assignment, or implicit context.
    CreateFunctionCast(Box<(TypeName, TypeName)>, Object, CastContext),
    /// Drop a cast by its source and target types.
    DropCast(Box<(TypeName, TypeName)>, bool),
    /// CREATE OPERATOR.
    CreateOperator(Box<CreateOperator>),
    /// ALTER OPERATOR ... SET (...).
    AlterOperator(Box<AlterOperator>),
    /// `ALTER OPERATOR name (left, right) {OWNER TO | SET SCHEMA}`.
    AlterOperatorMeta {
        /// Operator name.
        name: OperatorName,
        /// Left (optional for prefix) and right operand types.
        args: (Option<TypeName>, TypeName),
        /// Metadata action (`OWNER TO` or `SET SCHEMA`).
        action: AlterObjectAction,
    },
    /// Register support routines and operators for partition keys.
    CreateOperatorClass(Box<CreateOperatorClass>),
    /// `CREATE OPERATOR FAMILY <name> USING <method>`.
    CreateOperatorFamily {
        /// Operator family name.
        name: Name,
        /// Index access method.
        method: Ident,
    },
    /// `ALTER OPERATOR CLASS <name> USING <method> {RENAME TO | OWNER TO | SET SCHEMA}`.
    AlterOperatorClass {
        /// Operator class name.
        name: Name,
        /// Index access method.
        method: Ident,
        /// Metadata action.
        action: AlterObjectAction,
    },
    /// `ALTER OPERATOR FAMILY <name> USING <method> {ADD | DROP | RENAME TO | OWNER TO | SET SCHEMA}`.
    AlterOperatorFamily {
        /// Operator family name.
        name: Name,
        /// Index access method (e.g. `btree`, `hash`).
        method: Ident,
        /// Family alteration action.
        action: AlterOpFamilyAction,
    },
    /// `CREATE [OR REPLACE] [TRUSTED] [PROCEDURAL] LANGUAGE <name> [HANDLER <fn>]`.
    CreateLanguage {
        /// `OR REPLACE` modifier.
        replace: bool,
        /// `TRUSTED` modifier.
        trusted: bool,
        /// Language name.
        name: Ident,
        /// Optional handler function.
        handler: Option<Name>,
    },
    /// Generic `ALTER <object> <name> {RENAME TO | OWNER TO | SET SCHEMA}`.
    AlterGeneric {
        /// Object kind (`Conversion`, `ForeignDataWrapper`, `Server`, `Language`, `Statistics`, `TextSearch*`).
        kind: ObjectKind,
        /// Qualified or unqualified object name.
        name: Name,
        /// Metadata action.
        action: AlterObjectAction,
    },
    /// Remove an operator class (name, method and drop behavior).
    DropOperatorClass(bool, Name, Ident, Option<bool>),
    /// Remove an operator family (guard, name, method and drop behavior).
    DropOperatorFamily(bool, Name, Ident, Option<bool>),
    /// DROP OPERATOR.
    DropOperator(Box<DropOperator>),
    /// CREATE AGGREGATE.
    CreateAggregate(Box<CreateAggregate>),
    /// ALTER AGGREGATE ... RENAME TO ....
    AlterAggregate(Box<AlterAggregate>),
    /// `CREATE [DEFAULT] CONVERSION`.
    CreateConversion {
        /// DEFAULT conversion modifier.
        default: bool,
        /// Qualified conversion name.
        name: Name,
        /// Source encoding name.
        source: String,
        /// Destination encoding name.
        dest: String,
        /// Implementing conversion function name.
        function: Name,
    },
    /// CREATE TEXT SEARCH {PARSER | DICTIONARY | TEMPLATE | CONFIGURATION}.
    CreateTextSearch {
        /// Specific text search object class.
        kind: ObjectKind,
        /// Qualified object name.
        name: Name,
        /// Option key-value pairs in source order.
        options: Vec<TsOption>,
    },
    /// `ALTER TEXT SEARCH DICTIONARY name ( option [= value], ... )`.
    AlterTextSearchDictionary {
        /// Qualified dictionary name.
        name: Name,
        /// Updated option key-value pairs in source order.
        options: Vec<TsOption>,
    },
    /// `ALTER TEXT SEARCH CONFIGURATION name {ADD|ALTER|DROP} MAPPING ...`.
    AlterTextSearchConfiguration {
        /// Qualified configuration name.
        name: Name,
        /// Configuration mapping action.
        action: AlterTsConfigAction,
    },
    /// CREATE TYPE with named base-type options.
    DefineBaseType(Name, Vec<(Ident, TypeName)>),
    /// CREATE TYPE AS ENUM: qualified name and labels in declaration order.
    CreateEnum(Name, Vec<String>),
    /// CREATE TYPE AS a named composite, in attribute order.
    CreateComposite(Name, Vec<Column>),
    /// ALTER TYPE with one or more composite attribute actions.
    AlterComposite(Name, Vec<CompositeAction>),
    /// CREATE TYPE AS RANGE.
    CreateRange(Box<CreateRange>),
    /// ALTER TYPE ADD VALUE: name, existence guard, label, and optional neighbor (after, label).
    AddEnumValue(Name, bool, String, Option<(bool, String)>),
    /// ALTER TYPE RENAME VALUE: enum name, old label, and new label.
    RenameEnumValue(Name, String, String),
    /// ALTER TYPE RENAME TO: qualified old name and unqualified new name.
    RenameType(Name, Ident),
    /// ALTER TYPE OWNER TO: qualified type name and new owner.
    AlterTypeOwner(Name, Principal),
    /// ALTER TYPE SET (...): update base-type properties.
    AlterTypeSet(Name, Vec<(Ident, TypeName)>),
    /// ALTER TYPE SET SCHEMA: qualified type name and destination schema.
    AlterTypeSchema(Name, Ident),
    /// `ALTER [MATERIALIZED] VIEW [IF EXISTS] ... OWNER TO ...`.
    AlterViewOwner {
        /// Whether this targets a materialized view.
        materialized: bool,
        /// IF EXISTS guard.
        if_exists: bool,
        /// Qualified view name.
        name: Name,
        /// New owner role.
        owner: Principal,
    },
    /// `ALTER VIEW [IF EXISTS] ... SET (...) | RESET (...)`.
    AlterViewOptions {
        /// IF EXISTS guard.
        if_exists: bool,
        /// Qualified view name.
        name: Name,
        /// Options to set (`SET (...)`).
        set: Vec<RelOption>,
        /// Option names to reset (`RESET (...)`).
        reset: Vec<Name>,
    },
    /// `ALTER VIEW [IF EXISTS] ... ALTER [COLUMN] col SET DEFAULT expr | DROP DEFAULT`.
    AlterViewColumnDefault {
        /// IF EXISTS guard.
        if_exists: bool,
        /// Qualified view name.
        name: Name,
        /// Target view column name.
        column: Ident,
        /// Default expression (`Some`) or `DROP DEFAULT` (`None`).
        default: Option<Expr>,
    },
    /// `ALTER VIEW [IF EXISTS] ... RENAME [COLUMN] old TO new`.
    AlterViewRenameColumn {
        /// IF EXISTS guard.
        if_exists: bool,
        /// Qualified view name.
        name: Name,
        /// Current column name.
        from: Ident,
        /// Replacement column name.
        to: Ident,
    },
    /// `ALTER LARGE OBJECT <oid> OWNER TO <principal>`.
    AlterLargeObjectOwner {
        /// Large object OID as parsed decimal text.
        oid: Ident,
        /// New owner role.
        owner: Principal,
    },
    /// CREATE TABLE.
    Table(Box<CreateTable>),
    /// ALTER TABLE.
    AlterTable(Box<AlterTable>),
    /// CREATE SEQUENCE.
    CreateSequence(Box<CreateSequence>),
    /// ALTER SEQUENCE.
    AlterSequence(Box<AlterSequence>),
    /// CREATE INDEX.
    Index(Box<CreateIndex>),
    /// ALTER INDEX ... SET (storage parameters).
    AlterIndex(Name, Vec<RelOption>),
    /// ALTER INDEX ... RENAME TO new_name.
    RenameIndex(Name, Ident, bool),
    /// ALTER INDEX ... ALTER COLUMN position SET STATISTICS target.
    IndexStatistics(Name, i64, i64, SourcePos),
    /// ALTER INDEX ... ATTACH PARTITION child_index.
    AttachIndexPartition(Name, Name),
    /// CLUSTER one table (or all previously clustered tables), optionally choosing an ordering index.
    Cluster(Option<Name>, Option<Ident>),
    /// PG19 `REPACK [ (options) ] [ table [ (columns) ] [ USING INDEX [ index ] ] ]`.
    Repack(Box<Repack>),
    /// Change the tablespace of an existing index.
    AlterIndexTablespace(Name, Ident),
    /// `ALTER {TABLE|INDEX|MATERIALIZED VIEW} ALL IN TABLESPACE ... SET TABLESPACE ...`.
    AlterAllInTablespace {
        /// Object kind (`Table`, `Index`, or `MaterializedView`).
        kind: ObjectKind,
        /// Source tablespace name.
        tablespace: Ident,
        /// Optional `OWNED BY` role list.
        owned_by: Vec<Principal>,
        /// Target tablespace name.
        target: Ident,
        /// Optional `NOWAIT` modifier.
        nowait: bool,
    },
    /// `REINDEX (options) {INDEX|TABLE|SCHEMA} [CONCURRENTLY] name`.
    ReindexSpec(Box<ReindexSpec>),
    /// Rebuild an existing index in place.
    Reindex(Name, bool),
    /// Rebuild the indexes of a table, optionally concurrently.
    ReindexTable(Name, bool),
    /// Rebuild each indexed relation in a schema.
    ReindexSchema(Ident, bool),
    /// CREATE VIEW: replacement flag, name, column aliases, options, query and temporary flag.
    View(bool, Name, Vec<Ident>, Vec<RelOption>, Box<Query>, bool),
    /// Materialized view name, output aliases, defining query, WITH NO DATA flag, IF NOT EXISTS flag, optional USING access method, and WITH storage/IVM options.
    MaterializedView(
        Name,
        Vec<Ident>,
        Box<Query>,
        bool,
        bool,
        Option<Ident>,
        Vec<RelOption>,
    ),
    /// Refresh a materialized view: name, CONCURRENTLY flag, and WITH NO DATA flag.
    RefreshMaterializedView(Name, bool, bool),
    /// CREATE or ALTER ROLE.
    Role(Box<Role>),
    /// GRANT or REVOKE privileges or role membership.
    Grant(Box<Grant>),
    /// ALTER DEFAULT PRIVILEGES GRANT or REVOKE.
    AlterDefaultPrivileges(Box<DefaultPrivileges>),
    /// CREATE POLICY.
    Policy(Box<Policy>),
    /// ALTER POLICY.
    AlterPolicy(Box<AlterPolicy>),
    /// CREATE RULE.
    Rule(Box<Rule>),
    /// CREATE FUNCTION or CREATE PROCEDURE.
    Function(Box<Function>),
    /// Change the schema or owner of an existing function.
    AlterFunction(Box<Object>, FunctionAction),
    /// Change the schema or owner of an existing procedure.
    AlterProcedure(Box<Object>, FunctionAction),
    /// Change a function or procedure without specifying its kind.
    AlterRoutine(Box<Object>, FunctionAction),
    /// Register a foreign user mapping (`CREATE USER MAPPING FOR ... SERVER ...`).
    CreateUserMapping {
        /// IF NOT EXISTS guard.
        if_not_exists: bool,
        /// Target role (or PUBLIC / CURRENT_USER / etc.).
        user: Principal,
        /// Foreign server name.
        server: Ident,
        /// Generic options (`OPTIONS (k 'v', ...)`).
        options: Vec<GenericOption>,
    },
    /// Alter a foreign user mapping (`ALTER USER MAPPING FOR ... SERVER ... OPTIONS (...)`).
    AlterUserMapping {
        /// Target role (or PUBLIC / CURRENT_USER / etc.).
        user: Principal,
        /// Foreign server name.
        server: Ident,
        /// Generic option actions (`ADD`/`SET`/`DROP`).
        options: Vec<GenericOption>,
    },
    /// Drop a foreign user mapping (`DROP USER MAPPING [IF EXISTS] FOR ... SERVER ...`).
    DropUserMapping {
        /// IF EXISTS guard.
        if_exists: bool,
        /// Target role (or PUBLIC / CURRENT_USER / etc.).
        user: Principal,
        /// Foreign server name.
        server: Ident,
    },
    /// Register a transform (`CREATE [OR REPLACE] TRANSFORM FOR <type> LANGUAGE <lang> (...)`).
    CreateTransform {
        /// OR REPLACE clause.
        replace: bool,
        /// Target data type.
        ty: TypeName,
        /// Procedural language name.
        language: Ident,
    },
    /// Register a logical replication subscription (`CREATE SUBSCRIPTION ...`).
    CreateSubscription(Box<CreateSubscription>),
    /// Alter a logical replication subscription (`ALTER SUBSCRIPTION ...`).
    AlterSubscription(Box<AlterSubscription>),
    /// Drop a logical replication subscription (`DROP SUBSCRIPTION [IF EXISTS] <name>`).
    DropSubscription {
        /// IF EXISTS guard.
        if_exists: bool,
        /// Subscription name.
        name: Ident,
    },
    /// `ALTER FOREIGN DATA WRAPPER <name> { CONNECTION <fn> | NO CONNECTION }`.
    AlterForeignDataWrapperConnection {
        /// Wrapper name.
        name: Ident,
        /// Connection function name, or `None` for `NO CONNECTION`.
        function: Option<Name>,
    },
    /// `ALTER FOREIGN DATA WRAPPER <name> [HANDLER/VALIDATOR/OPTIONS]`.
    AlterForeignDataWrapper {
        /// Wrapper name.
        name: Ident,
        /// `Some(Some(fn))` = HANDLER fn, `Some(None)` = NO HANDLER, `None` = unchanged.
        handler: Option<Option<Name>>,
        /// `Some(Some(fn))` = VALIDATOR fn, `Some(None)` = NO VALIDATOR, `None` = unchanged.
        validator: Option<Option<Name>>,
        /// Generic option actions (`ADD`/`SET`/`DROP`).
        options: Vec<GenericOption>,
    },
    /// `ALTER SERVER <name> [VERSION 'v'] [OPTIONS (...)]`.
    AlterForeignServer {
        /// Server name.
        name: Ident,
        /// New version if specified.
        version: Option<String>,
        /// Generic option actions (`ADD`/`SET`/`DROP`).
        options: Vec<GenericOption>,
    },
    /// Register a table or index access method (`CREATE ACCESS METHOD ...`).
    CreateAccessMethod(Box<CreateAccessMethod>),
    /// Register a foreign-data wrapper.
    CreateForeignDataWrapper {
        /// Wrapper name.
        name: Ident,
        /// Optional handler function name.
        handler: Option<Name>,
        /// Optional validator function name.
        validator: Option<Name>,
        /// Generic options.
        options: Vec<GenericOption>,
    },
    /// Register a foreign server and its foreign-data wrapper.
    CreateForeignServer {
        /// IF NOT EXISTS guard.
        if_not_exists: bool,
        /// Server name.
        name: Ident,
        /// Optional server type string.
        server_type: Option<String>,
        /// Optional server version string.
        version: Option<String>,
        /// Foreign-data wrapper name.
        wrapper: Ident,
        /// Generic options.
        options: Vec<GenericOption>,
    },
    /// Register a table descriptor bound to an existing foreign server.
    CreateForeignTable(Box<ForeignTable>),
    /// `IMPORT FOREIGN SCHEMA <remote> ... FROM SERVER <srv> INTO <local> [OPTIONS (...)]`.
    ImportForeignSchema {
        /// Remote schema name.
        remote_schema: Ident,
        /// Foreign server name.
        server: Ident,
        /// Target local schema name.
        local_schema: Ident,
        /// Generic options.
        options: Vec<GenericOption>,
    },
    /// CREATE STATISTICS.
    CreateStatistics(Box<CreateStatistics>),
    /// `ALTER STATISTICS [IF EXISTS] name SET STATISTICS target`.
    AlterStatisticsTarget {
        /// IF EXISTS guard.
        if_exists: bool,
        /// Qualified statistics object name.
        name: Name,
        /// Statistics target (`-1` for `DEFAULT`).
        target: i32,
    },
    /// CREATE TRIGGER.
    Trigger(Box<Trigger>),
    /// `ALTER TRIGGER <name> ON <table> RENAME TO <new_name>`.
    RenameTrigger {
        /// Existing trigger name.
        name: Ident,
        /// Target relation name.
        table: Name,
        /// Replacement trigger name.
        new_name: Ident,
    },
    /// `ALTER RULE <name> ON <table> RENAME TO <new_name>`.
    RenameRule {
        /// Existing rule name.
        name: Ident,
        /// Target relation name.
        table: Name,
        /// Replacement rule name.
        new_name: Ident,
    },
    /// Register an event trigger.
    CreateEventTrigger(Box<CreateEventTrigger>),
    /// `ALTER INDEX <name> ALTER COLUMN <ident> SET (...)` (parsed for exact PG error).
    AlterIndexColumnSet(Name),
    /// Modify an event trigger (mode, owner, or rename).
    AlterEventTrigger(Ident, EventTriggerAction),
    /// Drop an event trigger, optionally ignoring a missing name.
    DropEventTrigger(Ident, bool),
    /// DROP catalog objects.
    Drop(Box<DropObjects>),
    /// DROP OWNED BY a list of role specifications and optional drop behavior.
    DropOwned(Vec<Principal>, Option<bool>),
    /// TRUNCATE: relation targets, identity behavior, drop behavior.
    Truncate(Vec<TruncateTarget>, Option<bool>, Option<bool>),
    /// CREATE TABLESPACE.
    CreateTablespace(Box<CreateTablespace>),
    /// DROP TABLESPACE: IF EXISTS guard and name.
    DropTablespace(bool, Ident),
    /// ALTER TABLESPACE: stable object name and new options or name.
    AlterTablespace(Ident, TablespaceAction),
    /// ALTER SCHEMA: rename or transfer ownership of a schema.
    AlterSchema(Ident, SchemaAction),
    /// ALTER DATABASE: rename, owner, tablespace, or connection limit.
    AlterDatabase(Ident, DatabaseAction),
    /// REASSIGN OWNED: source roles and the destination role.
    ReassignOwned(Vec<Principal>, Principal),
}

/// Parenthesized `REINDEX (options)` specification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReindexSpec {
    /// `"INDEX"`, `"TABLE"`, or `"SCHEMA"`.
    pub kind: &'static str,
    /// Target object name.
    pub name: Name,
    /// Whether `CONCURRENTLY` was specified.
    pub concurrently: bool,
    /// Optional target `TABLESPACE` name.
    pub tablespace: Option<Ident>,
    /// Whether `VERBOSE` was specified.
    pub verbose: bool,
}

/// PG19 `REPACK` maintenance command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Repack {
    /// Parenthesized options (e.g., `ANALYZE`, `VERBOSE`, `CONCURRENTLY`).
    pub options: Vec<crate::ast::OptionValue>,
    /// Target relation name, or `None` for database-wide `REPACK`.
    pub table: Option<Name>,
    /// Optional column list (requires `ANALYZE`).
    pub columns: Vec<Ident>,
    /// `None` = no `USING INDEX`; `Some(None)` = `USING INDEX` with no explicit index name;
    /// `Some(Some(idx))` = `USING INDEX idx`.
    pub using_index: Option<Option<Ident>>,
}

/// One TRUNCATE relation, with its own inheritance scope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TruncateTarget {
    /// Possibly qualified name of the explicit target.
    pub name: Name,
    /// Do not recursively include inheritance children.
    pub only: bool,
}

/// Changes that preserve a function's catalog identity.
#[derive(Clone, Debug, Eq)]
pub enum FunctionAction {
    /// OWNER TO a role specification.
    Owner(Principal),
    /// SET SCHEMA to an existing schema.
    Schema(Ident),
    /// RENAME TO a new unqualified name.
    Rename(Ident),
    /// One or more SET / RESET parameter clauses.
    Settings(Vec<FunctionSettingChange>),
    /// Routine attribute clauses with optional source positions, plus value options.
    Attributes(
        Vec<(&'static str, Option<std::num::NonZeroU32>)>,
        Vec<FunctionOption>,
    ),
}

impl PartialEq for FunctionAction {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Owner(a), Self::Owner(b)) => a == b,
            (Self::Schema(a), Self::Schema(b)) => a == b,
            (Self::Rename(a), Self::Rename(b)) => a == b,
            (Self::Settings(a), Self::Settings(b)) => a == b,
            (Self::Attributes(a, ao), Self::Attributes(b, bo)) => {
                ao == bo && a.len() == b.len() && a.iter().zip(b).all(|((x, _), (y, _))| x == y)
            }
            _ => false,
        }
    }
}

/// One configuration parameter change in ALTER FUNCTION.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FunctionSettingChange {
    /// SET parameter TO/= value or FROM CURRENT.
    Set(FunctionSetting),
    /// RESET parameter, or RESET ALL when `None`.
    Reset(Option<Name>),
}

/// One table entry in a publication `FOR TABLE` / `ADD TABLE` / `SET TABLE` / `DROP TABLE` clause.
/// Source coordinates do not participate in semantic AST equality.
#[derive(Clone, Debug, Eq)]
pub struct PublicationTable {
    /// Target relation name.
    pub name: Name,
    /// Whether `ONLY` was specified (suppressing inheritance/partition expansion).
    pub only: bool,
    /// Optional explicit column list `(col1, col2, ...)`.
    pub columns: Vec<Ident>,
    /// Optional `WHERE (expr)` row filter expression.
    pub filter: Option<crate::ast_expr::Expr>,
    /// 1-based character offset of the `WHERE` expression inside parentheses.
    pub filter_pos: Option<std::num::NonZeroU32>,
}

impl PartialEq for PublicationTable {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.only == other.only
            && self.columns == other.columns
            && self.filter == other.filter
    }
}

/// Membership rules supported by publication metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PublicationScope {
    /// Publication with no initial object membership.
    Empty,
    /// All publishable tables except the named relations `(name, only)`.
    AllTables(Vec<(Name, bool)>),
    /// All publishable sequences.
    AllSequences,
    /// All publishable tables (except named relations `(name, only)`) and all publishable sequences.
    AllTablesAndSequences(Vec<(Name, bool)>),
    /// Explicitly listed schemas (`None` = `CURRENT_SCHEMA`) and tables.
    Objects {
        /// Schemas whose publishable tables are included (`None` = `CURRENT_SCHEMA`).
        schemas: Vec<Option<Ident>>,
        /// Explicitly listed publishable tables.
        tables: Vec<PublicationTable>,
    },
    /// Syntactically parsed but invalid object list (e.g. duplicate `ALL TABLES`).
    Invalid(&'static str),
}

/// ALTER PUBLICATION statement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AlterPublication {
    /// Publication name.
    pub name: Ident,
    /// Alteration action.
    pub action: AlterPublicationAction,
}

/// Action performed by ALTER PUBLICATION.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AlterPublicationAction {
    /// SET (options).
    SetOptions(Vec<RelOption>),
    /// ADD TABLE / TABLES IN SCHEMA.
    Add(PublicationScope),
    /// SET TABLE / TABLES IN SCHEMA.
    Set(PublicationScope),
    /// DROP TABLE / TABLES IN SCHEMA.
    Drop(PublicationScope),
    /// OWNER TO principal.
    Owner(Principal),
    /// RENAME TO new_name.
    Rename(Ident),
    /// RESET.
    Reset,
}

/// CREATE DATABASE within the supported SQL subset.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateDatabase {
    /// Name of the new database.
    pub name: Ident,
    /// Named owner. Omission and the unquoted DEFAULT keyword both use the current role.
    pub owner: Option<Ident>,
    /// Named template. Omission and the unquoted DEFAULT keyword both use template1.
    pub template: Option<Ident>,
    /// Declared encoding name, when specified.
    pub encoding: Option<Ident>,
    /// Declared LC_COLLATE locale, when specified.
    pub lc_collate: Option<Ident>,
    /// Declared LC_CTYPE locale, when specified.
    pub lc_ctype: Option<Ident>,
    /// Declared tablespace name, when specified.
    pub tablespace: Option<Ident>,
    /// Declared connection limit, when specified.
    pub connection_limit: Option<i32>,
    /// Declared copy strategy (`WAL_LOG` or `FILE_COPY`), when specified.
    pub strategy: Option<Ident>,
}

/// DROP DATABASE targets exactly one database, not a list of catalog objects.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DropDatabase {
    /// IF EXISTS guard.
    pub if_exists: bool,
    /// Name of the database to remove.
    pub name: Ident,
    /// Whether WITH (FORCE) was requested. Execution may refuse this option.
    pub force: bool,
}

/// Column definition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Column {
    /// Column name.
    pub name: Ident,
    /// Declared type.
    pub ty: TypeName,
    /// Explicit storage mode (`PLAIN`, `EXTERNAL`, `EXTENDED`, `MAIN`, `DEFAULT`), when present.
    pub storage: Option<Ident>,
    /// Explicit TOAST compression method (`pglz`, `lz4`, `default`), when present.
    pub compression: Option<Ident>,
    /// Explicit collation, when present (with `COLLATE` keyword position).
    pub collation: Option<crate::ast_expr::ColumnName>,
    /// Inline constraints and defaults.
    pub constraints: Vec<Constraint>,
    /// Foreign-data wrapper per-column `OPTIONS (...)`.
    pub fdw_options: Vec<GenericOption>,
}

/// Named or unnamed constraint.
#[derive(Clone, Debug, Eq)]
pub struct Constraint {
    /// CONSTRAINT name.
    pub name: Option<Ident>,
    /// Constraint body.
    pub kind: ConstraintKind,
    /// Non-key columns stored by the constraint index.
    pub include: Vec<Ident>,
    /// Whether the last primary/unique key column is marked WITHOUT OVERLAPS.
    pub without_overlaps: bool,
    /// Whether a UNIQUE constraint treats NULL values as not distinct.
    pub nulls_not_distinct: bool,
    /// Whether a PRIMARY KEY / UNIQUE constraint can be deferred.
    pub deferrable: bool,
    /// Whether a deferrable PRIMARY KEY / UNIQUE constraint is checked at commit by default.
    pub initially_deferred: bool,
    /// Optional `USING INDEX TABLESPACE <name>` on PRIMARY KEY / UNIQUE constraints.
    pub tablespace: Option<Ident>,
    /// One-based Unicode character offset of the constraint keyword when parsed.
    pub position: Option<std::num::NonZeroU32>,
}

impl PartialEq for Constraint {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.kind == other.kind
            && self.include == other.include
            && self.without_overlaps == other.without_overlaps
            && self.nulls_not_distinct == other.nulls_not_distinct
            && self.deferrable == other.deferrable
            && self.initially_deferred == other.initially_deferred
            && self.tablespace == other.tablespace
    }
}

/// Column or table constraint body.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConstraintKind {
    /// NOT NULL (true) or NULL (false) column qualifier.
    Null(bool),
    /// NOT NULL NO INHERIT column qualifier (PostgreSQL 18+).
    NullNoInherit,
    /// Column default expression.
    Default(Expr),
    /// Column generation through an identity sequence.
    Identity(Identity),
    /// A generation expression evaluated and stored on row writes.
    GeneratedStored(Expr),
    /// A PG 18+ virtual generation expression evaluated on read.
    GeneratedVirtual(Expr),
    /// Primary key; empty list for an inline column key.
    Primary(Vec<Ident>),
    /// Unique key; empty list for an inline column key.
    Unique(Vec<Ident>),
    /// An exclusion index with an access method, key/operator elements, and optional WHERE predicate.
    Exclude(Ident, Vec<ExcludeElement>, Option<Expr>),
    /// CHECK predicate and its attributes.
    Check(Expr, CheckAttributes),
    /// Foreign key columns, with no columns for inline REFERENCES, and referenced target.
    Foreign(Vec<Ident>, Reference),
    /// Table-level `NOT NULL <column> [NO INHERIT]` constraint (PostgreSQL 18+).
    TableNotNull(Ident, bool),
}

/// One element in an `EXCLUDE` constraint: `column_or_expr WITH op`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExcludeElement {
    /// Column name or parenthesized expression.
    pub expr: Expr,
    /// Exclusion comparison operator (e.g. `=`, `&&`).
    pub operator: String,
}

/// Attributes retained on a CHECK for execution, deparsing and SQL replay.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CheckAttributes {
    /// Whether this check is excluded from inheritance.
    pub no_inherit: bool,
    /// Explicit ENFORCED/NOT ENFORCED; omission defaults to enforced.
    pub enforcement: Option<bool>,
    /// One-based Unicode character offset of the ENFORCED/NOT ENFORCED clause when parsed.
    pub enforcement_position: SourcePos,
}

/// REFERENCES target and options.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Reference {
    /// Target relation.
    pub table: Name,
    /// Optional referenced column list.
    pub columns: Vec<Ident>,
    /// Whether the last local key column is marked PERIOD.
    pub period: bool,
    /// Whether the last explicitly referenced column is marked PERIOD.
    pub referenced_period: bool,
    /// ON DELETE action.
    pub delete: Option<&'static str>,
    /// Optional column list for ON DELETE SET NULL / SET DEFAULT.
    pub delete_columns: Vec<Ident>,
    /// ON UPDATE action.
    pub update: Option<&'static str>,
    /// MATCH FULL, SIMPLE or PARTIAL.
    pub match_kind: Option<&'static str>,
    /// Whether checking can be deferred.
    pub deferrable: bool,
    /// Check at transaction commit instead of statement end by default.
    pub initially_deferred: bool,
    /// Whether inserts and referenced-key changes enforce this constraint.
    pub enforced: bool,
}

/// Element of a CREATE TABLE definition, in source order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TableElement {
    /// Column definition.
    Column(Column),
    /// Local constraints and defaults on an inherited PARTITION OF column.
    PartitionColumn(Ident, Vec<Constraint>),
    /// Table constraint.
    Constraint(Constraint),
    /// LIKE source and ordered (include, option) operations.
    Like(TableName, Vec<(bool, &'static str)>),
}

/// Individual PostgreSQL LIKE options, excluding the ALL set operator.
pub const TABLE_LIKE_OPTIONS: &[&str] = &[
    "comments",
    "compression",
    "constraints",
    "defaults",
    "identity",
    "generated",
    "indexes",
    "statistics",
    "storage",
];

/// CREATE SCHEMA clauses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateSchema {
    /// IF NOT EXISTS guard.
    pub if_not_exists: bool,
    /// Explicit name; defaults to the authorization role's name.
    pub name: Option<Ident>,
    /// Authorization role, or the current role if omitted.
    pub owner: Option<Principal>,
    /// Embedded definitions in source order.
    pub elements: Vec<SchemaElement>,
}

/// One embedded definition, with the position of its target for diagnostics.
#[derive(Clone, Debug, Eq)]
pub struct SchemaElement {
    /// Object definition or grant.
    pub ddl: Ddl,
    /// One-based target offset in the original SQL text.
    pub position: Option<std::num::NonZeroU32>,
}

impl PartialEq for SchemaElement {
    fn eq(&self, other: &Self) -> bool {
        self.ddl == other.ddl
    }
}

/// Unsupported `FROM` clause shape recorded during `CREATE STATISTICS` parsing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CreateStatisticsFromError {
    /// More than one relation was listed in `FROM`.
    MultipleRelations,
    /// A non-relation item (join, subquery, function, TABLESAMPLE, etc.) was used in `FROM`.
    NonRelation,
}

/// CREATE STATISTICS definition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateStatistics {
    /// IF NOT EXISTS guard.
    pub if_not_exists: bool,
    /// Optional qualified statistics object name.
    pub name: Option<Name>,
    /// Optional statistics kinds (e.g. `ndistinct`, `dependencies`, `mcv`).
    pub kinds: Vec<Ident>,
    /// Target column references or expressions.
    pub exprs: Vec<Expr>,
    /// Target relation.
    pub table: crate::ast_query::TableName,
    /// Unsupported `FROM` clause error deferred to DDL execution.
    pub from_error: Option<CreateStatisticsFromError>,
}

/// Target kind for `CREATE ACCESS METHOD`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessMethodKind {
    /// Index access method (`TYPE INDEX`).
    Index,
    /// Table access method (`TYPE TABLE`).
    Table,
}

/// `CREATE ACCESS METHOD <name> TYPE {INDEX|TABLE} HANDLER <handler>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateAccessMethod {
    /// Access method name.
    pub name: Ident,
    /// Index or table access method.
    pub kind: AccessMethodKind,
    /// Handler function name.
    pub handler: Name,
}

/// Action on a generic FDW option (`ADD`, `SET`, or `DROP`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GenericOptionAction {
    /// Add a new option (default when omitted).
    Add,
    /// Update an existing option.
    Set,
    /// Remove an existing option.
    Drop,
}

/// One generic FDW option entry in `OPTIONS (...)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenericOption {
    /// Add, Set, or Drop action.
    pub action: GenericOptionAction,
    /// Option name.
    pub name: Ident,
    /// Option value (`None` for `DROP`).
    pub value: Option<String>,
}

/// CREATE FOREIGN TABLE descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForeignTable {
    /// Skip creation if a relation with this name exists.
    pub if_not_exists: bool,
    /// Target relation name.
    pub name: Name,
    /// Optional `PARTITION OF <parent> FOR VALUES ...` target.
    pub partition_of: Option<PartitionOf>,
    /// Declared column descriptors.
    pub columns: Vec<Column>,
    /// Per-column FDW options (`(col_name, options)`).
    pub column_options: Vec<(Ident, Vec<GenericOption>)>,
    /// Table-level constraints (e.g. `CHECK`, or rejected `UNIQUE`/`PRIMARY KEY`).
    pub constraints: Vec<Constraint>,
    /// LIKE clauses inside CREATE FOREIGN TABLE (...).
    pub likes: Vec<(crate::ast_query::TableName, Vec<(bool, &'static str)>)>,
    /// Optional `INHERITS (...)` parent table names.
    pub inherits: Vec<Name>,
    /// Server name, resolved transactionally.
    pub server: Ident,
    /// Generic table-level options (`OPTIONS (...)`).
    pub options: Vec<GenericOption>,
}

/// CREATE TABLE clauses.
#[derive(Clone, Debug, Eq)]
pub struct CreateTable {
    /// IF NOT EXISTS guard.
    pub if_not_exists: bool,
    /// TEMPORARY or UNLOGGED, when specified.
    pub persistence: Option<&'static str>,
    /// Qualified table name.
    pub name: Name,
    /// Optional 1-based offset of the table name.
    pub name_position: Option<std::num::NonZeroU32>,
    /// Columns and table constraints.
    pub elements: Vec<TableElement>,
    /// Access method such as heap or columnar.
    pub method: Option<Ident>,
    /// INHERITS parents, in declaration order.
    pub inherits: Vec<Name>,
    /// Declarative parent and bound (PARTITION OF).
    pub partition_of: Option<PartitionOf>,
    /// Standalone composite type for typed tables (OF type_name).
    pub of_type: Option<TypeName>,
    /// Partition strategy and keys.
    pub partition: Option<(&'static str, Vec<PartitionKey>)>,
    /// Unrecognized partitioning strategy name and offset, if written.
    pub invalid_partition_strategy: Option<(String, Option<std::num::NonZeroU32>)>,
    /// Whether an ON COMMIT clause was written explicitly.
    pub on_commit_explicit: bool,
    /// Truncate this temporary table at successful transaction commit.
    pub on_commit_delete_rows: bool,
    /// Drop this temporary table at successful transaction commit.
    pub on_commit_drop: bool,
    /// WITH (...) storage parameters, in written order.
    pub options: Vec<RelOption>,
    /// Explicit tablespace, if any.
    pub tablespace: Option<Ident>,
}

impl PartialEq for CreateTable {
    fn eq(&self, other: &Self) -> bool {
        self.if_not_exists == other.if_not_exists
            && self.persistence == other.persistence
            && self.name == other.name
            && self.elements == other.elements
            && self.method == other.method
            && self.inherits == other.inherits
            && self.partition_of == other.partition_of
            && self.of_type == other.of_type
            && self.partition == other.partition
            && self.invalid_partition_strategy.as_ref().map(|(s, _)| s)
                == other.invalid_partition_strategy.as_ref().map(|(s, _)| s)
            && self.on_commit_explicit == other.on_commit_explicit
            && self.on_commit_delete_rows == other.on_commit_delete_rows
            && self.on_commit_drop == other.on_commit_drop
            && self.options == other.options
            && self.tablespace == other.tablespace
    }
}

/// One `[namespace.]name[=value]` storage parameter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelOption {
    /// Parameter namespace such as `toast`.
    pub namespace: Option<Ident>,
    /// Parameter name.
    pub name: Ident,
    /// Value text as PostgreSQL's `defGetString` renders it; `None` when omitted.
    pub value: Option<String>,
}

/// CREATE INDEX target and clauses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateIndex {
    /// Whether the index enforces uniqueness.
    pub unique: bool,
    /// CONCURRENTLY modifier.
    pub concurrently: bool,
    /// IF NOT EXISTS guard.
    pub if_not_exists: bool,
    /// Optional index name (PostgreSQL can generate one).
    pub name: Option<Ident>,
    /// Indexed relation.
    pub table: Name,
    /// Whether the relation is marked ONLY.
    pub only: bool,
    /// Access method.
    pub method: Option<Ident>,
    /// Key expressions and ordering.
    pub keys: Vec<crate::ast_query::Order>,
    /// Optional operator class, in parallel with the index keys.
    pub opclasses: Vec<Option<Name>>,
    /// Optional operator class parameters, in parallel with the index keys.
    pub opclass_options: Vec<Vec<RelOption>>,
    /// INCLUDE columns.
    pub include: Vec<Ident>,
    /// Whether NULL values are treated as not distinct (NULLS NOT DISTINCT).
    pub nulls_not_distinct: bool,
    /// Index storage parameters.
    pub options: Vec<RelOption>,
    /// Optional `TABLESPACE <name>`.
    pub tablespace: Option<Ident>,
    /// Partial index predicate.
    pub filter: Option<Expr>,
}

/// Object class for DROP and privilege targets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectKind {
    /// Foreign-data wrapper.
    ForeignDataWrapper,
    /// A table descriptor bound to a foreign server.
    ForeignTable,
    /// Foreign server.
    ForeignServer,
    /// SQL type.
    Type,
    /// SQL domain.
    Domain,
    /// Schema.
    Schema,
    /// Table.
    Table,
    /// Index.
    Index,
    /// Sequence.
    Sequence,
    /// View.
    View,
    /// Stored materialized view.
    MaterializedView,
    /// Database.
    Database,
    /// Tablespace.
    Tablespace,
    /// Login or group role.
    Role,
    /// Row security policy.
    Policy,
    /// Rewrite rule.
    Rule,
    /// SQL function.
    Function,
    /// SQL procedure.
    Procedure,
    /// SQL routine (function or procedure).
    Routine,
    /// SQL aggregate.
    Aggregate,
    /// SQL operator.
    Operator,
    /// Relation trigger.
    Trigger,
    /// Encoding conversion.
    Conversion,
    /// Extension.
    Extension,
    /// Procedural language.
    Language,
    /// Access method.
    AccessMethod,
    /// Text search parser.
    TextSearchParser,
    /// Text search dictionary.
    TextSearchDictionary,
    /// Text search template.
    TextSearchTemplate,
    /// Text search configuration.
    TextSearchConfiguration,
    /// Extended statistics object.
    Statistics,
    /// Large object identified by OID.
    LargeObject,
}

/// Text search object option (`name [= value]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsOption {
    /// Option name (preserves original case when double-quoted).
    pub name: Ident,
    /// Option value, if specified.
    pub value: Option<String>,
    /// Whether the value was written as an unquoted numeric literal.
    pub numeric: bool,
}

/// Mapping modification action for `ALTER TEXT SEARCH CONFIGURATION`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlterTsConfigAction {
    /// `ADD MAPPING FOR <tokens> WITH <dicts>`.
    AddMapping {
        /// Parser token type names.
        tokens: Vec<Ident>,
        /// Ordered dictionary names.
        dicts: Vec<Name>,
    },
    /// `ALTER MAPPING [FOR <tokens>] WITH <dicts>`.
    AlterMapping {
        /// Optional parser token type names (empty means all mapped token types).
        tokens: Vec<Ident>,
        /// Ordered dictionary names.
        dicts: Vec<Name>,
    },
    /// `ALTER MAPPING [FOR <tokens>] REPLACE <old> WITH <new>`.
    ReplaceMapping {
        /// Optional parser token type names (empty means all mapped token types).
        tokens: Vec<Ident>,
        /// Existing dictionary to replace.
        old: Name,
        /// Replacement dictionary.
        new: Name,
    },
    /// `DROP MAPPING [IF EXISTS] FOR <tokens>`.
    DropMapping {
        /// Whether `IF EXISTS` was specified.
        if_exists: bool,
        /// Parser token type names.
        tokens: Vec<Ident>,
    },
}

/// Reference to a catalog object, with an optional function signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Object {
    /// Qualified name.
    pub name: Name,
    /// Function argument types if specified; empty signature differs from omitted.
    pub signature: Option<Vec<TypeName>>,
    /// Explicit parameter modes (`IN`, `OUT`, `INOUT`, `VARIADIC`) when given for procedures/routines.
    pub arg_modes: Vec<Option<&'static str>>,
}

/// DROP command, including every target in source order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DropObjects {
    /// Object class.
    pub kind: ObjectKind,
    /// Whether index removal is concurrent.
    pub concurrently: bool,
    /// Whether missing objects are ignored.
    pub if_exists: bool,
    /// All object targets.
    pub objects: Vec<Object>,
    /// Relation hosting a rule, policy or trigger.
    pub on: Option<Name>,
    /// CASCADE (true), RESTRICT (false), or omitted.
    pub cascade: Option<bool>,
}

/// CREATE or ALTER ROLE.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Role {
    /// True for ALTER.
    pub alter: bool,
    /// Role name.
    pub name: Ident,
    /// Role attributes in order.
    pub options: Vec<RoleOption>,
    /// New name for ALTER ROLE RENAME TO (exclusive with role attributes).
    pub rename_to: Option<Ident>,
}

/// Supported role attribute.
#[derive(Clone, Eq, PartialEq)]
pub enum RoleOption {
    /// Login, superuser, inheritance, replication or other flag keyword.
    Flag(&'static str),
    /// Role's password value (or NULL). Debug deliberately redacts the value.
    Password(Option<String>),
    /// Role password expiration.
    ValidUntil(String),
    /// Role connection limit.
    ConnectionLimit(i32),
    /// Existing roles that the new role will become a member of.
    InRole(Vec<Principal>),
    /// Existing roles to add as members of the new role.
    Members(Vec<Principal>),
    /// Existing roles to add as members with the ADMIN option.
    Admins(Vec<Principal>),
    /// Deprecated noise option `SYSID integer`, accepted with a notice.
    SysId(i32),
    /// Role-level configuration setting (`[IN DATABASE db] SET ...` or `RESET ...`).
    Setting(Option<Ident>, FunctionSettingChange),
}

impl std::fmt::Debug for RoleOption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Flag(flag) => f.debug_tuple("Flag").field(flag).finish(),
            Self::Password(_) => f.write_str("Password([redacted])"),
            Self::ValidUntil(value) => f.debug_tuple("ValidUntil").field(value).finish(),
            Self::ConnectionLimit(limit) => f.debug_tuple("ConnectionLimit").field(limit).finish(),
            Self::InRole(roles) => f.debug_tuple("InRole").field(roles).finish(),
            Self::Members(roles) => f.debug_tuple("Members").field(roles).finish(),
            Self::Admins(roles) => f.debug_tuple("Admins").field(roles).finish(),
            Self::SysId(id) => f.debug_tuple("SysId").field(id).finish(),
            Self::Setting(db, change) => f.debug_tuple("Setting").field(db).field(change).finish(),
        }
    }
}

/// Object privileges or role membership grant/revocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Grant {
    /// True for REVOKE.
    pub revoke: bool,
    /// Privilege names (or role names for membership).
    pub privileges: Vec<Ident>,
    /// Column-qualified privileges on a relation.
    pub column_privileges: Vec<ColumnPrivilege>,
    /// ALL PRIVILEGES shorthand.
    pub all: bool,
    /// Privilege target (absent for role membership).
    pub target: Option<GrantTarget>,
    /// Grantees in source order.
    pub grantees: Vec<Principal>,
    /// WITH GRANT OPTION or GRANT OPTION FOR (object privileges only).
    pub option: bool,
    /// Option updates, option-only revocations, and explicit grantor for role membership.
    pub membership: MembershipOptions,
    /// CASCADE (true), RESTRICT (false), or omitted.
    pub cascade: Option<bool>,
    /// True when parsed from `ALTER GROUP ... ADD/DROP USER`.
    pub alter_group: bool,
}

/// Catalog targets of an object grant or revocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GrantTarget {
    /// Explicit object references.
    Objects(ObjectKind, Vec<Object>),
    /// All existing tables and views in the named schemas.
    AllTables(Vec<Ident>),
    /// All existing sequences in the named schemas.
    AllSequences(Vec<Ident>),
    /// All existing functions (including aggregates) in the named schemas.
    AllFunctions(Vec<Ident>),
    /// All existing procedures in the named schemas.
    AllProcedures(Vec<Ident>),
    /// All existing routines (functions, aggregates, procedures) in the named schemas.
    AllRoutines(Vec<Ident>),
}

/// A privilege scoped to an explicit list of relation attributes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ColumnPrivilege {
    /// Privilege keyword, or `all` for all grantable column privileges.
    pub privilege: Ident,
    /// Target attribute names.
    pub columns: Vec<Ident>,
}

/// PostgreSQL role membership option names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MembershipOption {
    /// Allow delegation of the target role.
    Admin,
    /// Inherit privileges through this edge.
    Inherit,
    /// Allow SET ROLE through this edge.
    Set,
}

/// Typed role-only GRANT/REVOKE clauses, separate from object privilege options.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MembershipOptions {
    /// Values explicitly named by GRANT; absent values leave existing rows unchanged.
    pub grant: Vec<(MembershipOption, bool)>,
    /// For REVOKE, disable this option rather than deleting the membership.
    pub revoke: Option<MembershipOption>,
    /// Provenance role selected by GRANTED BY, if supplied.
    pub grantor: Option<Principal>,
}

/// ALTER DEFAULT PRIVILEGES clauses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DefaultPrivileges {
    /// Creator roles affected; empty defaults to the current user.
    pub for_roles: Vec<Principal>,
    /// Optional schema scope; empty applies database-wide.
    pub in_schemas: Vec<Ident>,
    /// True for REVOKE, false for GRANT.
    pub revoke: bool,
    /// Specific privilege names when `all` is false.
    pub privileges: Vec<Ident>,
    /// True for `ALL [PRIVILEGES]`.
    pub all: bool,
    /// Object category (`TABLES`, `SEQUENCES`, `FUNCTIONS`, `TYPES`, `SCHEMAS`).
    pub object_kind: ObjectKind,
    /// Principals receiving or losing the default privileges.
    pub grantees: Vec<Principal>,
    /// WITH GRANT OPTION (GRANT) or GRANT OPTION FOR (REVOKE).
    pub grant_option: bool,
    /// Explicit CASCADE (true), RESTRICT (false), or the default.
    pub cascade: Option<bool>,
}

/// Principal in a GRANT, REVOKE or policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Principal {
    /// Named role, including quoted spellings of special principals.
    Role(Ident),
    /// PUBLIC, CURRENT_USER, CURRENT_ROLE or SESSION_USER.
    Special(&'static str),
}

/// CREATE POLICY clauses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Policy name.
    pub name: Ident,
    /// Protected relation.
    pub table: Name,
    /// PERMISSIVE (true), RESTRICTIVE (false), or omitted.
    pub permissive: Option<bool>,
    /// Command scope, absent for implicit ALL.
    pub command: Option<&'static str>,
    /// Principals to whom the policy applies.
    pub roles: Vec<Principal>,
    /// Row visibility predicate.
    pub using: Option<Expr>,
    /// New-row validation predicate.
    pub check: Option<Expr>,
}

/// ALTER POLICY clauses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AlterPolicy {
    /// Existing policy name.
    pub name: Ident,
    /// Protected relation.
    pub table: Name,
    /// New policy name for RENAME TO, mutually exclusive with clause updates.
    pub rename_to: Option<Ident>,
    /// Replacement principals when TO is specified.
    pub roles: Option<Vec<Principal>>,
    /// Replacement row visibility predicate.
    pub using: Option<Expr>,
    /// Replacement new-row validation predicate.
    pub check: Option<Expr>,
}

pub use crate::ast_function::{
    AtomicStatement, Function, FunctionArg, FunctionOption, FunctionSetting,
};

/// `CREATE [CONSTRAINT] TRIGGER` definition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Trigger {
    /// OR REPLACE modifier.
    pub replace: bool,
    /// CONSTRAINT trigger modifier.
    pub constraint: bool,
    /// Trigger name.
    pub name: Ident,
    /// BEFORE, AFTER, or INSTEAD OF.
    pub timing: &'static str,
    /// Events with optional columns for UPDATE OF.
    pub events: Vec<(&'static str, Vec<Ident>)>,
    /// Triggered relation.
    pub table: Name,
    /// Optional FROM referenced_table_name for constraint triggers.
    pub referenced_table: Option<Name>,
    /// DEFERRABLE (`Some(true)`) or NOT DEFERRABLE (`Some(false)`).
    pub deferrable: Option<bool>,
    /// INITIALLY DEFERRED (`Some(true)`) or INITIALLY IMMEDIATE (`Some(false)`).
    pub initially_deferred: Option<bool>,
    /// `REFERENCING OLD TABLE [AS] name`.
    pub referencing_old: Option<Ident>,
    /// `REFERENCING NEW TABLE [AS] name`.
    pub referencing_new: Option<Ident>,
    /// FOR EACH ROW (true), STATEMENT (false), or unspecified.
    pub row: Option<bool>,
    /// WHEN predicate.
    pub when: Option<Expr>,
    /// One-based Unicode character offset of the WHEN expression when parsed.
    pub when_position: SourcePos,
    /// Trigger function name.
    pub function: Name,
    /// Trigger arguments are literal strings, not expressions evaluated at execution.
    pub args: Vec<String>,
}

/// CREATE TABLESPACE name [OWNER role] LOCATION 'dir' [WITH (options)].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateTablespace {
    /// Name of the new tablespace.
    pub name: Ident,
    /// Named owner; omission uses the current role.
    pub owner: Option<Ident>,
    /// Directory as written; empty requests an in-place tablespace.
    pub location: String,
    /// Storage parameters in source order: optional namespace, name, value text.
    pub options: Vec<(Option<Ident>, Ident, Option<String>)>,
}

/// Syntax for SECURITY LABEL on supported object categories.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecurityLabel {
    /// Provider name; absence requests the session's sole loaded provider.
    pub provider: Option<String>,
    /// Object to label.
    pub target: SecurityLabelTarget,
    /// Replacement label; NULL requests removal.
    pub label: Option<String>,
}

/// Target address for SECURITY LABEL.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SecurityLabelTarget {
    /// A table, optionally schema-qualified.
    Table(Name),
    /// A role name.
    Role(Ident),
}

/// ALTER DOMAIN constraint and attribute actions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DomainAction {
    /// ADD CHECK, optionally deferring the scan of existing rows.
    AddCheck(Option<Ident>, Expr, bool),
    /// ADD [CONSTRAINT name] NOT NULL.
    AddNotNull(Option<Ident>),
    /// SET NOT NULL.
    SetNotNull,
    /// DROP NOT NULL.
    DropNotNull,
    /// SET DEFAULT expr.
    SetDefault(Expr),
    /// DROP DEFAULT.
    DropDefault,
    /// DROP CONSTRAINT [IF EXISTS] name [RESTRICT | CASCADE].
    DropConstraint {
        /// Constraint name to drop.
        name: Ident,
        /// Ignore missing constraint when true.
        if_exists: bool,
        /// CASCADE when Some(true), RESTRICT when Some(false), omitted when None.
        cascade: Option<bool>,
    },
    /// Validate an existing CHECK against all stored values.
    Validate(Ident),
    /// OWNER TO a role specification.
    Owner(Principal),
    /// RENAME TO new_name.
    Rename(Ident),
    /// RENAME CONSTRAINT old TO new.
    RenameConstraint(Ident, Ident),
    /// SET SCHEMA new_schema.
    Schema(Ident),
}

/// Tablespace catalog changes that do not relocate storage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TablespaceAction {
    /// Replace the named reloptions without changing any others.
    Set(Vec<RelOption>),
    /// Remove named reloptions.
    Reset(Vec<Ident>),
    /// Rename this tablespace without changing its OID.
    Rename(Ident),
    /// Transfer tablespace ownership to another role.
    Owner(Principal),
}

/// Schema catalog changes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SchemaAction {
    /// Rename this schema without changing its OID.
    Rename(Ident),
    /// Transfer schema ownership to another role.
    Owner(Principal),
}

/// Database catalog changes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DatabaseAction {
    /// Rename this database without changing its OID.
    Rename(Ident),
    /// Transfer database ownership to another role.
    Owner(Principal),
    /// Change the default tablespace of this database.
    SetTablespace(Ident),
    /// Set the connection limit (-1 for unlimited).
    ConnectionLimit(i32),
}

/// Connection source for a logical replication subscription.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SubscriptionSource {
    /// `CONNECTION '<conninfo>'`
    Connection(String),
    /// `SERVER <server_name>`
    Server(Ident),
}

/// `CREATE SUBSCRIPTION <name> { CONNECTION '...' | SERVER <srv> } PUBLICATION ... [WITH (...)]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateSubscription {
    /// Subscription name.
    pub name: Ident,
    /// Connection string or foreign server.
    pub source: SubscriptionSource,
    /// Publication names.
    pub publications: Vec<Ident>,
    /// `WITH (...)` options.
    pub options: Vec<RelOption>,
}

/// Action in `ALTER SUBSCRIPTION <name> <action>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AlterSubscriptionAction {
    /// `CONNECTION '<conninfo>'`
    Connection(String),
    /// `SERVER <server_name>`
    Server(Ident),
    /// `SET PUBLICATION <pubs> [WITH (...)]`
    SetPublication(Vec<Ident>, Vec<RelOption>),
    /// `ADD PUBLICATION <pubs> [WITH (...)]`
    AddPublication(Vec<Ident>, Vec<RelOption>),
    /// `DROP PUBLICATION <pubs> [WITH (...)]`
    DropPublication(Vec<Ident>, Vec<RelOption>),
    /// `REFRESH PUBLICATION [WITH (...)]`
    RefreshPublication(Vec<RelOption>),
    /// `ENABLE`
    Enable,
    /// `DISABLE`
    Disable,
    /// `SET (...)`
    Set(Vec<RelOption>),
    /// `SKIP (...)`
    Skip(Vec<RelOption>),
    /// `RENAME TO <new_name>`
    Rename(Ident),
    /// `OWNER TO <role>`
    Owner(Principal),
}

/// `ALTER SUBSCRIPTION <name> <action>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AlterSubscription {
    /// Subscription name.
    pub name: Ident,
    /// Alteration action.
    pub action: AlterSubscriptionAction,
}
