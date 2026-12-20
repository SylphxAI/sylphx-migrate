//! Zero-lock-in multi-dialect SQL generation, lock-risk classification, and shadow driver traits.

use std::fmt;

use sylphx_sql::token::Keyword;

use crate::{
    ContentHash,
    declarative::{
        ColumnDef, ColumnType, ConstraintDef, ConstraintKindDef, DiffOp, IndexDef, PolicyDef,
        QualifiedName, SequenceDef, TableDef, ViewDef,
    },
    json::{JsonValue, insert},
};

/// Supported database dialects for declarative diffing, lock classification, and DDL generation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DialectKind {
    /// PostgreSQL (and wire-compatible engines including native `datad`).
    #[default]
    Postgres,
    /// MySQL 8.x (`InnoDB` online `ALGORITHM` clauses).
    Mysql,
    /// SQLite 3.35+.
    Sqlite,
}

impl DialectKind {
    /// Parses a case-insensitive dialect identifier (`postgres`, `mysql`, `sqlite`).
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" | "pg" | "datad" => Ok(Self::Postgres),
            "mysql" | "mysql8" => Ok(Self::Mysql),
            "sqlite" | "sqlite3" => Ok(Self::Sqlite),
            other => Err(format!(
                "unsupported dialect {other:?}; expected postgres, mysql, or sqlite"
            )),
        }
    }

    /// Canonical lowercase dialect string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
            Self::Sqlite => "sqlite",
        }
    }
}

impl fmt::Display for DialectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Relative production lock/availability risk of a DDL operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum LockRisk {
    /// Metadata-only or no table lock impact on concurrent traffic.
    None,
    /// Brief or shareable lock (`SHARE UPDATE EXCLUSIVE`, instant add-column, etc.).
    Low,
    /// Blocks concurrent DDL or brief write lock (`SHARE ROW EXCLUSIVE`, `DROP COLUMN` metadata).
    Medium,
    /// Blocks reads and/or writes (`ACCESS EXCLUSIVE` table rewrite or full scan).
    High,
}

impl LockRisk {
    /// Canonical lowercase risk string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

impl fmt::Display for LockRisk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Dialect-aware lock and safety classification for a schema diff operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LockClassification {
    /// Severity tier for concurrent application traffic.
    pub risk: LockRisk,
    /// Dialect lock mode or execution strategy label.
    pub lock_mode: &'static str,
    /// Whether concurrent `SELECT` queries are blocked while executing.
    pub blocks_reads: bool,
    /// Whether concurrent `INSERT`/`UPDATE`/`DELETE` writes are blocked.
    pub blocks_writes: bool,
    /// Whether this operation runs inside a transaction block.
    pub transactional: bool,
    /// Whether zero-downtime execution should route through the Online DDL state machine.
    pub requires_online_ddl: bool,
    /// Short explanation of why the operation carries this classification.
    pub reason: &'static str,
}

impl LockClassification {
    /// Converts this classification to a deterministic JSON object.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        insert(&mut obj, "risk", self.risk.as_str());
        insert(&mut obj, "lock_mode", self.lock_mode);
        insert(&mut obj, "blocks_reads", self.blocks_reads);
        insert(&mut obj, "blocks_writes", self.blocks_writes);
        insert(&mut obj, "transactional", self.transactional);
        insert(&mut obj, "requires_online_ddl", self.requires_online_ddl);
        insert(&mut obj, "reason", self.reason);
        JsonValue::Object(obj)
    }
}

/// A dialect-rendered plain SQL statement with execution boundary metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenderedStatement {
    /// Plain SQL statement without trailing semicolon.
    pub sql: String,
    /// Whether the statement executes inside an explicit transaction.
    pub transactional: bool,
    /// Optional `data-migrate:approve` code required by strict admission (`MIG002` or `MIG105`).
    pub requires_approval: Option<&'static str>,
}

impl RenderedStatement {
    /// Converts this rendered statement into a deterministic JSON object.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        insert(&mut obj, "sql", self.sql.as_str());
        insert(&mut obj, "transactional", self.transactional);
        insert(&mut obj, "requires_approval", self.requires_approval);
        JsonValue::Object(obj)
    }
}

/// Result returned by executing one SQL command against a [`ShadowSession`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShadowQueryResult {
    /// Command completion tag (e.g. `SELECT 1`, `CREATE TABLE`).
    pub tag: String,
    /// Result column names, if the command returned rows.
    pub columns: Vec<String>,
    /// Returned rows as UTF-8 text cells (`None` denotes SQL `NULL`).
    pub rows: Vec<Vec<Option<String>>>,
}

/// Diagnostic failure emitted by a [`ShadowSession`] or [`ShadowDriver`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShadowDriverError {
    /// Optional five-character SQLSTATE code when the engine returned a database error.
    pub sqlstate: Option<String>,
    /// Human-readable diagnostic message.
    pub message: String,
}

impl ShadowDriverError {
    /// Creates a driver error without SQLSTATE.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            sqlstate: None,
            message: message.into(),
        }
    }

    /// Creates a driver error carrying a database SQLSTATE.
    #[must_use]
    pub fn with_sqlstate(sqlstate: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            sqlstate: Some(sqlstate.into()),
            message: message.into(),
        }
    }
}

impl fmt::Display for ShadowDriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(code) = &self.sqlstate {
            write!(f, "[{code}] {}", self.message)
        } else {
            f.write_str(&self.message)
        }
    }
}

impl std::error::Error for ShadowDriverError {}

/// An isolated ephemeral database session used by the shadow proof engine.
pub trait ShadowSession {
    /// Executes one SQL statement and returns its completion tag and result rows.
    fn execute(&mut self, sql: &str) -> Result<ShadowQueryResult, ShadowDriverError>;

    /// Returns a deterministic SHA-256 digest of the current catalog objects and columns.
    fn catalog_digest(&mut self) -> Result<ContentHash, ShadowDriverError>;

    /// Executes `EXPLAIN <sql>` (or returns the query plan lines for `EXPLAIN` queries).
    fn explain_probe(&mut self, sql: &str) -> Result<Vec<String>, ShadowDriverError>;
}

/// Pluggable factory for isolated shadow/snapshot database instances (zero platform lock-in).
pub trait ShadowDriver {
    /// Human-readable driver identifier (e.g. `datad-in-process`, `postgres-wire`).
    fn name(&self) -> &'static str;

    /// Dialect targeted by this shadow driver.
    fn dialect(&self) -> DialectKind;

    /// Spins up a fresh isolated shadow database optionally pre-populated with schema & seed SQL.
    fn start_isolated(
        &self,
        schema_sql: Option<&str>,
        seed_sql: Option<&str>,
    ) -> Result<Box<dyn ShadowSession>, ShadowDriverError>;
}

/// Pluggable SQL dialect adapter decoupling AST diffing, lock classification, and DDL rendering.
pub trait DatabaseDialect {
    /// Dialect kind.
    fn kind(&self) -> DialectKind;

    /// Display name of this dialect.
    fn name(&self) -> &'static str;

    /// Quotes an identifier using this dialect's lexical rules.
    fn quote_ident(&self, ident: &str) -> String;

    /// Qualifies a relation or object name cleanly for this dialect.
    fn qualify(&self, name: &QualifiedName) -> String;

    /// Maps a canonical normalized [`ColumnType`] into native dialect DDL syntax.
    fn map_type(&self, ty: &ColumnType) -> String;

    /// Whether this dialect has separate `CREATE SCHEMA` namespaces.
    fn supports_schemas(&self) -> bool;

    /// Whether this dialect supports `CREATE INDEX CONCURRENTLY`.
    fn supports_concurrent_index(&self) -> bool;

    /// Whether this dialect supports two-step `ADD CONSTRAINT ... NOT VALID` + `VALIDATE CONSTRAINT`.
    fn supports_not_valid_constraints(&self) -> bool;

    /// Whether this dialect supports PostgreSQL-style `ENABLE/FORCE ROW LEVEL SECURITY` and policies.
    fn supports_rls(&self) -> bool;

    /// Classifies lock severity and online-DDL requirements for one diff operation.
    fn classify_op(&self, op: &DiffOp) -> LockClassification;

    /// Renders one diff operation into ordered plain SQL statements for this dialect.
    fn render_diff_op(&self, op: &DiffOp) -> Vec<RenderedStatement>;

    /// Renders session timeout prefix statements (if supported by this dialect).
    fn render_timeout_prefix(&self, lock_timeout_ms: u64, statement_timeout_ms: u64)
    -> Vec<String>;
}

/// Returns the built-in dialect implementation for [`DialectKind`].
#[must_use]
pub fn dialect_for(kind: DialectKind) -> Box<dyn DatabaseDialect> {
    match kind {
        DialectKind::Postgres => Box::new(PostgresDialect),
        DialectKind::Mysql => Box::new(MysqlDialect),
        DialectKind::Sqlite => Box::new(SqliteDialect),
    }
}

/// Tier-1 PostgreSQL (and native `datad`) dialect implementation.
#[derive(Clone, Copy, Debug, Default)]
pub struct PostgresDialect;

/// MySQL 8.x (`InnoDB`) dialect implementation.
#[derive(Clone, Copy, Debug, Default)]
pub struct MysqlDialect;

/// SQLite 3.35+ dialect implementation.
#[derive(Clone, Copy, Debug, Default)]
pub struct SqliteDialect;

fn double_quote_ident(ident: &str) -> String {
    let safe = ident
        .as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || *b == b'_')
        && ident
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !Keyword::from_lower(ident).is_some_and(Keyword::is_reserved);
    if safe {
        ident.to_owned()
    } else {
        format!("\"{}\"", ident.replace('"', "\"\""))
    }
}

fn render_pg_column(col: &ColumnDef, dialect: &PostgresDialect) -> String {
    let mut sql = format!(
        "{} {}",
        dialect.quote_ident(&col.name),
        dialect.map_type(&col.ty)
    );
    if let Some(identity) = &col.identity {
        sql.push(' ');
        sql.push_str(identity);
    }
    if let Some(generated) = &col.generated_sql {
        sql.push_str(" GENERATED ALWAYS AS (");
        sql.push_str(generated);
        sql.push_str(") STORED");
    }
    if let Some(default) = &col.default_sql {
        sql.push_str(" DEFAULT ");
        sql.push_str(default);
    }
    if !col.nullable {
        sql.push_str(" NOT NULL");
    }
    sql
}

fn render_constraint_body(c: &ConstraintDef, dialect: &dyn DatabaseDialect) -> String {
    format!(
        "CONSTRAINT {} {}",
        dialect.quote_ident(&c.name),
        render_constraint_kind(&c.kind, dialect)
    )
}

pub(crate) fn render_constraint_kind(
    kind: &ConstraintKindDef,
    dialect: &dyn DatabaseDialect,
) -> String {
    let cols = |list: &[String]| {
        list.iter()
            .map(|s| dialect.quote_ident(s))
            .collect::<Vec<_>>()
            .join(", ")
    };
    match kind {
        ConstraintKindDef::PrimaryKey { columns } => {
            format!("PRIMARY KEY ({})", cols(columns))
        }
        ConstraintKindDef::Unique {
            columns,
            nulls_not_distinct,
        } => {
            let mut s = String::from("UNIQUE");
            if *nulls_not_distinct {
                s.push_str(" NULLS NOT DISTINCT");
            }
            s.push_str(" (");
            s.push_str(&cols(columns));
            s.push(')');
            s
        }
        ConstraintKindDef::Check { expr_sql } => format!("CHECK ({expr_sql})"),
        ConstraintKindDef::ForeignKey {
            columns,
            ref_table,
            ref_columns,
            on_delete,
            on_update,
        } => {
            let mut s = format!(
                "FOREIGN KEY ({}) REFERENCES {} ({})",
                cols(columns),
                dialect.qualify(ref_table),
                cols(ref_columns)
            );
            if let Some(action) = on_delete {
                s.push_str(" ON DELETE ");
                s.push_str(action);
            }
            if let Some(action) = on_update {
                s.push_str(" ON UPDATE ");
                s.push_str(action);
            }
            s
        }
    }
}

fn render_create_table<D: DatabaseDialect>(
    table: &TableDef,
    dialect: &D,
    column: fn(&ColumnDef, &D) -> String,
) -> String {
    let mut elements = Vec::new();
    for col in &table.columns {
        elements.push(column(col, dialect));
    }
    for constraint in table.constraints.values() {
        elements.push(render_constraint_body(constraint, dialect));
    }
    format!(
        "CREATE TABLE {} (\n  {}\n)",
        dialect.qualify(&table.name),
        elements.join(",\n  ")
    )
}

fn render_simple_index(
    table: &QualifiedName,
    index: &IndexDef,
    dialect: &dyn DatabaseDialect,
) -> String {
    let unique = if index.unique { "UNIQUE " } else { "" };
    let keys = index
        .keys
        .iter()
        .map(|k| k.expr_sql.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "CREATE {unique}INDEX {} ON {} ({keys})",
        dialect.quote_ident(&index.name),
        dialect.qualify(table)
    )
}

fn render_pg_index(
    table: &QualifiedName,
    idx: &IndexDef,
    concurrent: bool,
    dialect: &PostgresDialect,
) -> String {
    let unique = if idx.unique { "UNIQUE " } else { "" };
    let conc = if concurrent { "CONCURRENTLY " } else { "" };
    let using = if idx.method == "btree" {
        String::new()
    } else {
        format!(" USING {}", idx.method)
    };
    let keys = idx
        .keys
        .iter()
        .map(|k| {
            let mut part = k.expr_sql.clone();
            if let Some(desc) = k.descending {
                part.push_str(if desc { " DESC" } else { " ASC" });
            }
            if let Some(nf) = k.nulls_first {
                part.push_str(if nf { " NULLS FIRST" } else { " NULLS LAST" });
            }
            part
        })
        .collect::<Vec<_>>()
        .join(", ");
    let mut sql = format!(
        "CREATE {unique}INDEX {conc}{} ON {}{using} ({keys})",
        dialect.quote_ident(&idx.name),
        dialect.qualify(table),
    );
    if !idx.include.is_empty() {
        let inc = idx
            .include
            .iter()
            .map(|c| dialect.quote_ident(c))
            .collect::<Vec<_>>()
            .join(", ");
        sql.push_str(" INCLUDE (");
        sql.push_str(&inc);
        sql.push(')');
    }
    if let Some(pred) = &idx.predicate_sql {
        sql.push_str(" WHERE ");
        sql.push_str(pred);
    }
    sql
}

fn render_pg_policy(
    table: &QualifiedName,
    policy: &PolicyDef,
    dialect: &PostgresDialect,
) -> String {
    let kind = if policy.permissive {
        "PERMISSIVE"
    } else {
        "RESTRICTIVE"
    };
    let roles = if policy.roles.is_empty() {
        "PUBLIC".to_owned()
    } else {
        policy
            .roles
            .iter()
            .map(|r| {
                if r.eq_ignore_ascii_case("PUBLIC") {
                    "PUBLIC".to_owned()
                } else {
                    dialect.quote_ident(r)
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut sql = format!(
        "CREATE POLICY {} ON {} AS {kind} FOR {} TO {roles}",
        dialect.quote_ident(&policy.name),
        dialect.qualify(table),
        policy.command
    );
    if let Some(u) = &policy.using_sql {
        sql.push_str(" USING (");
        sql.push_str(u);
        sql.push(')');
    }
    if let Some(c) = &policy.check_sql {
        sql.push_str(" WITH CHECK (");
        sql.push_str(c);
        sql.push(')');
    }
    sql
}

fn render_pg_sequence(seq: &SequenceDef, dialect: &PostgresDialect) -> String {
    let mut sql = format!("CREATE SEQUENCE {}", dialect.qualify(&seq.name));
    if let Some(ty) = &seq.data_type {
        sql.push_str(" AS ");
        sql.push_str(ty);
    }
    if let Some(inc) = seq.increment {
        sql.push_str(&format!(" INCREMENT BY {inc}"));
    }
    if let Some(min) = seq.min_value {
        sql.push_str(&format!(" MINVALUE {min}"));
    }
    if let Some(max) = seq.max_value {
        sql.push_str(&format!(" MAXVALUE {max}"));
    }
    if let Some(start) = seq.start {
        sql.push_str(&format!(" START WITH {start}"));
    }
    if let Some(cache) = seq.cache {
        sql.push_str(&format!(" CACHE {cache}"));
    }
    if seq.cycle {
        sql.push_str(" CYCLE");
    }
    sql
}

fn render_pg_view(view: &ViewDef, dialect: &PostgresDialect) -> String {
    let cols = if view.columns.is_empty() {
        String::new()
    } else {
        format!(
            " ({})",
            view.columns
                .iter()
                .map(|c| dialect.quote_ident(c))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    format!(
        "CREATE VIEW {}{cols} AS {}",
        dialect.qualify(&view.name),
        view.query_sql
    )
}

impl DatabaseDialect for PostgresDialect {
    fn kind(&self) -> DialectKind {
        DialectKind::Postgres
    }

    fn name(&self) -> &'static str {
        "PostgreSQL"
    }

    fn quote_ident(&self, ident: &str) -> String {
        double_quote_ident(ident)
    }

    fn qualify(&self, name: &QualifiedName) -> String {
        format!(
            "{}.{}",
            self.quote_ident(&name.schema),
            self.quote_ident(&name.name)
        )
    }

    fn map_type(&self, ty: &ColumnType) -> String {
        let mut base = match ty.canonical.as_str() {
            "integer" => "integer".to_owned(),
            "bigint" => "bigint".to_owned(),
            "smallint" => "smallint".to_owned(),
            "serial" => "serial".to_owned(),
            "bigserial" => "bigserial".to_owned(),
            "smallserial" => "smallserial".to_owned(),
            "boolean" => "boolean".to_owned(),
            "text" => "text".to_owned(),
            "varchar" => match &ty.modifiers[..] {
                [len] => format!("varchar({len})"),
                _ => "varchar".to_owned(),
            },
            "char" => match &ty.modifiers[..] {
                [len] => format!("char({len})"),
                _ => "char".to_owned(),
            },
            "numeric" => match &ty.modifiers[..] {
                [p] => format!("numeric({p})"),
                [p, s] => format!("numeric({p}, {s})"),
                _ => "numeric".to_owned(),
            },
            "real" => "real".to_owned(),
            "double precision" => "double precision".to_owned(),
            "timestamptz" => "timestamptz".to_owned(),
            "timestamp" => "timestamp".to_owned(),
            "date" => "date".to_owned(),
            "time" => "time".to_owned(),
            "timetz" => "timetz".to_owned(),
            "interval" => "interval".to_owned(),
            "uuid" => "uuid".to_owned(),
            "json" => "json".to_owned(),
            "jsonb" => "jsonb".to_owned(),
            "bytea" => "bytea".to_owned(),
            other => {
                if ty.modifiers.is_empty() {
                    other.to_owned()
                } else {
                    format!("{other}({})", ty.modifiers.join(", "))
                }
            }
        };
        for _ in 0..ty.array_dims {
            base.push_str("[]");
        }
        base
    }

    fn supports_schemas(&self) -> bool {
        true
    }

    fn supports_concurrent_index(&self) -> bool {
        true
    }

    fn supports_not_valid_constraints(&self) -> bool {
        true
    }

    fn supports_rls(&self) -> bool {
        true
    }

    fn classify_op(&self, op: &DiffOp) -> LockClassification {
        match op {
            DiffOp::CreateSchema(_)
            | DiffOp::CreateEnum(_)
            | DiffOp::AddEnumValue { .. }
            | DiffOp::CreateSequence(_)
            | DiffOp::CreateTable(_)
            | DiffOp::CreateView(_)
            | DiffOp::CreatePolicy { .. } => LockClassification {
                risk: LockRisk::None,
                lock_mode: "CREATE",
                blocks_reads: false,
                blocks_writes: false,
                transactional: true,
                requires_online_ddl: false,
                reason: "creates new catalog object without locking existing traffic",
            },
            DiffOp::EnableRls(_) | DiffOp::ForceRls(_) => LockClassification {
                risk: LockRisk::Low,
                lock_mode: "SHARE ROW EXCLUSIVE",
                blocks_reads: false,
                blocks_writes: false,
                transactional: true,
                requires_online_ddl: false,
                reason: "enables row-level security metadata on target table",
            },
            DiffOp::DisableRls(_) | DiffOp::NoForceRls(_) | DiffOp::DropPolicy { .. } => {
                LockClassification {
                    risk: LockRisk::Medium,
                    lock_mode: "SHARE ROW EXCLUSIVE",
                    blocks_reads: false,
                    blocks_writes: true,
                    transactional: true,
                    requires_online_ddl: false,
                    reason: "weakens or removes row-level security policy",
                }
            }
            DiffOp::AddColumn { column, .. } => {
                if column.nullable
                    || (column.default_sql.is_some() && !column.is_volatile_default())
                {
                    LockClassification {
                        risk: LockRisk::Low,
                        lock_mode: "ACCESS EXCLUSIVE (instant metadata)",
                        blocks_reads: false,
                        blocks_writes: false,
                        transactional: true,
                        requires_online_ddl: false,
                        reason: "metadata-only column addition without table rewrite",
                    }
                } else {
                    LockClassification {
                        risk: LockRisk::High,
                        lock_mode: "ACCESS EXCLUSIVE",
                        blocks_reads: true,
                        blocks_writes: true,
                        transactional: true,
                        requires_online_ddl: true,
                        reason: "non-null column without constant default requires expand/backfill/validate",
                    }
                }
            }
            DiffOp::AlterColumnDefault { .. } => LockClassification {
                risk: LockRisk::Low,
                lock_mode: "ACCESS EXCLUSIVE (metadata)",
                blocks_reads: false,
                blocks_writes: false,
                transactional: true,
                requires_online_ddl: false,
                reason: "metadata-only column default change",
            },
            DiffOp::AlterColumnNullability {
                not_null: false, ..
            } => LockClassification {
                risk: LockRisk::Low,
                lock_mode: "ACCESS EXCLUSIVE (metadata)",
                blocks_reads: false,
                blocks_writes: false,
                transactional: true,
                requires_online_ddl: false,
                reason: "dropping NOT NULL is metadata-only",
            },
            DiffOp::AlterColumnNullability { not_null: true, .. }
            | DiffOp::AlterColumnType { .. }
            | DiffOp::RenameColumn { .. } => LockClassification {
                risk: LockRisk::High,
                lock_mode: "ACCESS EXCLUSIVE",
                blocks_reads: true,
                blocks_writes: true,
                transactional: true,
                requires_online_ddl: true,
                reason: "breaking column rewrite or rename requires Expand -> DualWrite -> Backfill -> Swap -> Contract",
            },
            DiffOp::AddConstraint {
                not_valid: true, ..
            } => LockClassification {
                risk: LockRisk::Low,
                lock_mode: "SHARE ROW EXCLUSIVE",
                blocks_reads: false,
                blocks_writes: false,
                transactional: true,
                requires_online_ddl: false,
                reason: "NOT VALID enforces new writes immediately without scanning existing rows",
            },
            DiffOp::AddConstraint {
                not_valid: false, ..
            } => LockClassification {
                risk: LockRisk::High,
                lock_mode: "ACCESS EXCLUSIVE",
                blocks_reads: true,
                blocks_writes: true,
                transactional: true,
                requires_online_ddl: true,
                reason: "validating constraint inline scans table under heavyweight lock",
            },
            DiffOp::ValidateConstraint { .. } => LockClassification {
                risk: LockRisk::Low,
                lock_mode: "SHARE UPDATE EXCLUSIVE",
                blocks_reads: false,
                blocks_writes: false,
                transactional: true,
                requires_online_ddl: false,
                reason: "online constraint validation permits concurrent reads and writes",
            },
            DiffOp::CreateIndex {
                concurrent: true, ..
            } => LockClassification {
                risk: LockRisk::Low,
                lock_mode: "SHARE UPDATE EXCLUSIVE",
                blocks_reads: false,
                blocks_writes: false,
                transactional: false,
                requires_online_ddl: false,
                reason: "CONCURRENTLY builds index without blocking concurrent reads or writes",
            },
            DiffOp::CreateIndex {
                concurrent: false, ..
            } => LockClassification {
                risk: LockRisk::Medium,
                lock_mode: "SHARE",
                blocks_reads: false,
                blocks_writes: true,
                transactional: true,
                requires_online_ddl: false,
                reason: "non-concurrent index build blocks concurrent writes",
            },
            DiffOp::DropIndex {
                concurrent: true, ..
            } => LockClassification {
                risk: LockRisk::Low,
                lock_mode: "SHARE UPDATE EXCLUSIVE",
                blocks_reads: false,
                blocks_writes: false,
                transactional: false,
                requires_online_ddl: false,
                reason: "DROP INDEX CONCURRENTLY retires index without blocking traffic",
            },
            DiffOp::DropIndex {
                concurrent: false, ..
            }
            | DiffOp::DropConstraint { .. }
            | DiffOp::DropColumn { .. }
            | DiffOp::DropTable(_)
            | DiffOp::DropView(_)
            | DiffOp::DropSequence(_)
            | DiffOp::DropEnum(_)
            | DiffOp::DropSchema(_) => LockClassification {
                risk: LockRisk::High,
                lock_mode: "ACCESS EXCLUSIVE",
                blocks_reads: true,
                blocks_writes: true,
                transactional: true,
                requires_online_ddl: false,
                reason: "contract destructive DDL drops schema objects",
            },
        }
    }

    fn render_diff_op(&self, op: &DiffOp) -> Vec<RenderedStatement> {
        let tx = |sql: String, requires_approval| RenderedStatement {
            sql,
            transactional: true,
            requires_approval,
        };
        let non_tx = |sql: String, requires_approval| RenderedStatement {
            sql,
            transactional: false,
            requires_approval,
        };
        match op {
            DiffOp::CreateSchema(schema) => {
                vec![tx(
                    format!("CREATE SCHEMA IF NOT EXISTS {}", self.quote_ident(schema)),
                    None,
                )]
            }
            DiffOp::DropSchema(schema) => {
                vec![tx(
                    format!("DROP SCHEMA {}", self.quote_ident(schema)),
                    Some("MIG105"),
                )]
            }
            DiffOp::CreateEnum(e) => {
                let labels = e
                    .labels
                    .iter()
                    .map(|l| format!("'{}'", l.replace('\'', "''")))
                    .collect::<Vec<_>>()
                    .join(", ");
                vec![tx(
                    format!("CREATE TYPE {} AS ENUM ({labels})", self.qualify(&e.name)),
                    None,
                )]
            }
            DiffOp::AddEnumValue { name, label, after } => {
                let escaped = label.replace('\'', "''");
                let suffix = after
                    .as_ref()
                    .map(|prev| format!(" AFTER '{}'", prev.replace('\'', "''")))
                    .unwrap_or_default();
                vec![tx(
                    format!(
                        "ALTER TYPE {} ADD VALUE IF NOT EXISTS '{escaped}'{suffix}",
                        self.qualify(name)
                    ),
                    None,
                )]
            }
            DiffOp::DropEnum(name) => {
                vec![tx(
                    format!("DROP TYPE {}", self.qualify(name)),
                    Some("MIG105"),
                )]
            }
            DiffOp::CreateSequence(seq) => {
                vec![tx(render_pg_sequence(seq, self), Some("MIG002"))]
            }
            DiffOp::DropSequence(name) => {
                vec![tx(
                    format!("DROP SEQUENCE {}", self.qualify(name)),
                    Some("MIG105"),
                )]
            }
            DiffOp::CreateTable(table) => {
                vec![tx(render_create_table(table, self, render_pg_column), None)]
            }
            DiffOp::DropTable(name) => {
                vec![tx(
                    format!("DROP TABLE {}", self.qualify(name)),
                    Some("MIG105"),
                )]
            }
            DiffOp::AddColumn { table, column } => vec![tx(
                format!(
                    "ALTER TABLE {} ADD COLUMN {}",
                    self.qualify(table),
                    render_pg_column(column, self)
                ),
                None,
            )],
            DiffOp::DropColumn { table, column } => vec![tx(
                format!(
                    "ALTER TABLE {} DROP COLUMN {}",
                    self.qualify(table),
                    self.quote_ident(column)
                ),
                Some("MIG105"),
            )],
            DiffOp::AlterColumnNullability {
                table,
                column,
                not_null,
            } => {
                let action = if *not_null {
                    "SET NOT NULL"
                } else {
                    "DROP NOT NULL"
                };
                vec![tx(
                    format!(
                        "ALTER TABLE {} ALTER COLUMN {} {action}",
                        self.qualify(table),
                        self.quote_ident(column)
                    ),
                    None,
                )]
            }
            DiffOp::AlterColumnDefault {
                table,
                column,
                default_sql,
            } => {
                let action = match default_sql {
                    Some(expr) => format!("SET DEFAULT {expr}"),
                    None => "DROP DEFAULT".to_owned(),
                };
                vec![tx(
                    format!(
                        "ALTER TABLE {} ALTER COLUMN {} {action}",
                        self.qualify(table),
                        self.quote_ident(column)
                    ),
                    None,
                )]
            }
            DiffOp::AlterColumnType {
                table,
                column,
                to_type,
                ..
            } => vec![tx(
                format!(
                    "ALTER TABLE {} ALTER COLUMN {} TYPE {}",
                    self.qualify(table),
                    self.quote_ident(column),
                    self.map_type(to_type)
                ),
                None,
            )],
            DiffOp::RenameColumn {
                table,
                old_name,
                new_name,
            } => vec![tx(
                format!(
                    "ALTER TABLE {} RENAME COLUMN {} TO {}",
                    self.qualify(table),
                    self.quote_ident(old_name),
                    self.quote_ident(new_name)
                ),
                None,
            )],
            DiffOp::AddConstraint {
                table,
                constraint,
                not_valid,
            } => {
                let body = render_constraint_body(constraint, self);
                let suffix = if *not_valid { " NOT VALID" } else { "" };
                vec![tx(
                    format!("ALTER TABLE {} ADD {body}{suffix}", self.qualify(table)),
                    None,
                )]
            }
            DiffOp::ValidateConstraint {
                table,
                constraint_name,
            } => vec![tx(
                format!(
                    "ALTER TABLE {} VALIDATE CONSTRAINT {}",
                    self.qualify(table),
                    self.quote_ident(constraint_name)
                ),
                None,
            )],
            DiffOp::DropConstraint {
                table,
                constraint_name,
            } => vec![tx(
                format!(
                    "ALTER TABLE {} DROP CONSTRAINT {}",
                    self.qualify(table),
                    self.quote_ident(constraint_name)
                ),
                Some("MIG105"),
            )],
            DiffOp::CreateIndex {
                table,
                index,
                concurrent,
            } => {
                let sql = render_pg_index(table, index, *concurrent, self);
                if *concurrent {
                    vec![non_tx(sql, None)]
                } else {
                    vec![tx(sql, None)]
                }
            }
            DiffOp::DropIndex {
                table: _,
                index_name,
                concurrent,
            } => {
                let conc = if *concurrent { "CONCURRENTLY " } else { "" };
                let sql = format!("DROP INDEX {conc}{}", self.qualify(index_name));
                if *concurrent {
                    vec![non_tx(sql, Some("MIG105"))]
                } else {
                    vec![tx(sql, Some("MIG105"))]
                }
            }
            DiffOp::EnableRls(table) => vec![tx(
                format!(
                    "ALTER TABLE {} ENABLE ROW LEVEL SECURITY",
                    self.qualify(table)
                ),
                None,
            )],
            DiffOp::ForceRls(table) => vec![tx(
                format!(
                    "ALTER TABLE {} FORCE ROW LEVEL SECURITY",
                    self.qualify(table)
                ),
                None,
            )],
            DiffOp::DisableRls(table) => vec![tx(
                format!(
                    "ALTER TABLE {} DISABLE ROW LEVEL SECURITY",
                    self.qualify(table)
                ),
                Some("MIG105"),
            )],
            DiffOp::NoForceRls(table) => vec![tx(
                format!(
                    "ALTER TABLE {} NO FORCE ROW LEVEL SECURITY",
                    self.qualify(table)
                ),
                Some("MIG105"),
            )],
            DiffOp::CreatePolicy { table, policy } => {
                vec![tx(render_pg_policy(table, policy, self), None)]
            }
            DiffOp::DropPolicy { table, policy_name } => vec![tx(
                format!(
                    "DROP POLICY {} ON {}",
                    self.quote_ident(policy_name),
                    self.qualify(table)
                ),
                Some("MIG105"),
            )],
            DiffOp::CreateView(view) => vec![tx(render_pg_view(view, self), None)],
            DiffOp::DropView(name) => {
                vec![tx(
                    format!("DROP VIEW {}", self.qualify(name)),
                    Some("MIG105"),
                )]
            }
        }
    }

    fn render_timeout_prefix(
        &self,
        lock_timeout_ms: u64,
        statement_timeout_ms: u64,
    ) -> Vec<String> {
        vec![
            format!("SET lock_timeout = '{lock_timeout_ms}ms'"),
            format!("SET statement_timeout = '{statement_timeout_ms}ms'"),
        ]
    }
}

fn render_mysql_column(col: &ColumnDef, dialect: &MysqlDialect) -> String {
    let mut sql = format!(
        "{} {}",
        dialect.quote_ident(&col.name),
        dialect.map_type(&col.ty)
    );
    if !col.nullable {
        sql.push_str(" NOT NULL");
    }
    if matches!(
        col.ty.canonical.as_str(),
        "serial" | "bigserial" | "smallserial"
    ) || col.identity.is_some()
    {
        sql.push_str(" AUTO_INCREMENT");
    }
    if let Some(default) = &col.default_sql {
        sql.push_str(" DEFAULT ");
        sql.push_str(default);
    }
    sql
}

impl DatabaseDialect for MysqlDialect {
    fn kind(&self) -> DialectKind {
        DialectKind::Mysql
    }

    fn name(&self) -> &'static str {
        "MySQL 8"
    }

    fn quote_ident(&self, ident: &str) -> String {
        format!("`{}`", ident.replace('`', "``"))
    }

    fn qualify(&self, name: &QualifiedName) -> String {
        if name.schema == "public" {
            self.quote_ident(&name.name)
        } else {
            format!(
                "{}.{}",
                self.quote_ident(&name.schema),
                self.quote_ident(&name.name)
            )
        }
    }

    fn map_type(&self, ty: &ColumnType) -> String {
        match ty.canonical.as_str() {
            "integer" | "serial" => "INT".to_owned(),
            "bigint" | "bigserial" => "BIGINT".to_owned(),
            "smallint" | "smallserial" => "SMALLINT".to_owned(),
            "boolean" => "TINYINT(1)".to_owned(),
            "text" => "TEXT".to_owned(),
            "varchar" => match &ty.modifiers[..] {
                [len] => format!("VARCHAR({len})"),
                _ => "VARCHAR(255)".to_owned(),
            },
            "char" => match &ty.modifiers[..] {
                [len] => format!("CHAR({len})"),
                _ => "CHAR(1)".to_owned(),
            },
            "numeric" => match &ty.modifiers[..] {
                [p] => format!("DECIMAL({p})"),
                [p, s] => format!("DECIMAL({p}, {s})"),
                _ => "DECIMAL(38, 10)".to_owned(),
            },
            "real" => "FLOAT".to_owned(),
            "double precision" => "DOUBLE".to_owned(),
            "timestamptz" | "timestamp" => "DATETIME(6)".to_owned(),
            "date" => "DATE".to_owned(),
            "time" | "timetz" => "TIME(6)".to_owned(),
            "uuid" => "CHAR(36)".to_owned(),
            "json" | "jsonb" => "JSON".to_owned(),
            "bytea" => "LONGBLOB".to_owned(),
            other => {
                if ty.modifiers.is_empty() {
                    other.to_ascii_uppercase()
                } else {
                    format!(
                        "{}({})",
                        other.to_ascii_uppercase(),
                        ty.modifiers.join(", ")
                    )
                }
            }
        }
    }

    fn supports_schemas(&self) -> bool {
        false
    }

    fn supports_concurrent_index(&self) -> bool {
        false
    }

    fn supports_not_valid_constraints(&self) -> bool {
        false
    }

    fn supports_rls(&self) -> bool {
        false
    }

    fn classify_op(&self, op: &DiffOp) -> LockClassification {
        match op {
            DiffOp::CreateSchema(_)
            | DiffOp::CreateTable(_)
            | DiffOp::CreateView(_)
            | DiffOp::CreateEnum(_)
            | DiffOp::CreateSequence(_)
            | DiffOp::ValidateConstraint { .. }
            | DiffOp::EnableRls(_)
            | DiffOp::ForceRls(_)
            | DiffOp::DisableRls(_)
            | DiffOp::NoForceRls(_)
            | DiffOp::CreatePolicy { .. }
            | DiffOp::DropPolicy { .. } => LockClassification {
                risk: LockRisk::None,
                lock_mode: "NONE",
                blocks_reads: false,
                blocks_writes: false,
                transactional: false,
                requires_online_ddl: false,
                reason: "metadata creation or dialect-ignored policy",
            },
            DiffOp::AddColumn { column, .. }
                if column.nullable
                    || (column.default_sql.is_some() && !column.is_volatile_default()) =>
            {
                LockClassification {
                    risk: LockRisk::Low,
                    lock_mode: "ALGORITHM=INSTANT",
                    blocks_reads: false,
                    blocks_writes: false,
                    transactional: false,
                    requires_online_ddl: false,
                    reason: "InnoDB 8.0 instant metadata column addition",
                }
            }
            DiffOp::CreateIndex { .. } | DiffOp::DropIndex { .. } => LockClassification {
                risk: LockRisk::Low,
                lock_mode: "ALGORITHM=INPLACE, LOCK=NONE",
                blocks_reads: false,
                blocks_writes: false,
                transactional: false,
                requires_online_ddl: false,
                reason: "MySQL 8 online InnoDB secondary index build/drop",
            },
            DiffOp::RenameColumn { .. } | DiffOp::AlterColumnDefault { .. } => LockClassification {
                risk: LockRisk::Low,
                lock_mode: "ALGORITHM=INSTANT",
                blocks_reads: false,
                blocks_writes: false,
                transactional: false,
                requires_online_ddl: false,
                reason: "MySQL 8 instant column metadata update",
            },
            DiffOp::AddColumn { .. }
            | DiffOp::AlterColumnType { .. }
            | DiffOp::AlterColumnNullability { .. }
            | DiffOp::AddConstraint { .. } => LockClassification {
                risk: LockRisk::High,
                lock_mode: "ALGORITHM=COPY, LOCK=SHARED",
                blocks_reads: false,
                blocks_writes: true,
                transactional: false,
                requires_online_ddl: true,
                reason: "MySQL 8 table-copying alter requires shadow-table online DDL",
            },
            DiffOp::DropColumn { .. } => LockClassification {
                risk: LockRisk::Medium,
                lock_mode: "ALGORITHM=INSTANT/INPLACE",
                blocks_reads: false,
                blocks_writes: false,
                transactional: false,
                requires_online_ddl: false,
                reason: "contract column drop",
            },
            DiffOp::DropTable(_)
            | DiffOp::DropView(_)
            | DiffOp::DropConstraint { .. }
            | DiffOp::DropSchema(_)
            | DiffOp::DropEnum(_)
            | DiffOp::DropSequence(_)
            | DiffOp::AddEnumValue { .. } => LockClassification {
                risk: LockRisk::High,
                lock_mode: "METADATA LOCK EXCLUSIVE",
                blocks_reads: true,
                blocks_writes: true,
                transactional: false,
                requires_online_ddl: false,
                reason: "destructive schema drop or enum rebuild",
            },
        }
    }

    fn render_diff_op(&self, op: &DiffOp) -> Vec<RenderedStatement> {
        let stmt = |sql: String| RenderedStatement {
            sql,
            transactional: false,
            requires_approval: None,
        };
        match op {
            DiffOp::CreateSchema(schema) => {
                vec![stmt(format!(
                    "CREATE DATABASE IF NOT EXISTS {}",
                    self.quote_ident(schema)
                ))]
            }
            DiffOp::DropSchema(schema) => {
                vec![stmt(format!("DROP DATABASE {}", self.quote_ident(schema)))]
            }
            DiffOp::CreateTable(table) => {
                let sql = render_create_table(table, self, render_mysql_column);
                vec![stmt(format!("{sql} ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"))]
            }
            DiffOp::DropTable(name) => vec![stmt(format!("DROP TABLE {}", self.qualify(name)))],
            DiffOp::AddColumn { table, column } => vec![stmt(format!(
                "ALTER TABLE {} ADD COLUMN {}, ALGORITHM=INSTANT",
                self.qualify(table),
                render_mysql_column(column, self)
            ))],
            DiffOp::DropColumn { table, column } => vec![stmt(format!(
                "ALTER TABLE {} DROP COLUMN {}",
                self.qualify(table),
                self.quote_ident(column)
            ))],
            DiffOp::AlterColumnType {
                table,
                column,
                to_type,
                ..
            } => vec![stmt(format!(
                "ALTER TABLE {} MODIFY COLUMN {} {}",
                self.qualify(table),
                self.quote_ident(column),
                self.map_type(to_type)
            ))],
            DiffOp::AlterColumnNullability {
                table,
                column,
                not_null,
            } => {
                let note = if *not_null { "NOT NULL" } else { "NULL" };
                vec![stmt(format!(
                    "-- MySQL 8 requires full column type in MODIFY COLUMN; set {}.{}.{} {note}",
                    table.schema, table.name, column
                ))]
            }
            DiffOp::AlterColumnDefault {
                table,
                column,
                default_sql,
            } => {
                let clause = match default_sql {
                    Some(expr) => format!("SET DEFAULT {expr}"),
                    None => "DROP DEFAULT".to_owned(),
                };
                vec![stmt(format!(
                    "ALTER TABLE {} ALTER COLUMN {} {clause}",
                    self.qualify(table),
                    self.quote_ident(column)
                ))]
            }
            DiffOp::RenameColumn {
                table,
                old_name,
                new_name,
            } => vec![stmt(format!(
                "ALTER TABLE {} RENAME COLUMN {} TO {}, ALGORITHM=INSTANT",
                self.qualify(table),
                self.quote_ident(old_name),
                self.quote_ident(new_name)
            ))],
            DiffOp::AddConstraint {
                table, constraint, ..
            } => {
                let body = render_constraint_body(constraint, self);
                vec![stmt(format!(
                    "ALTER TABLE {} ADD {body}",
                    self.qualify(table)
                ))]
            }
            DiffOp::ValidateConstraint { .. } => Vec::new(),
            DiffOp::DropConstraint {
                table,
                constraint_name,
            } => vec![stmt(format!(
                "ALTER TABLE {} DROP CONSTRAINT {}",
                self.qualify(table),
                self.quote_ident(constraint_name)
            ))],
            DiffOp::CreateIndex { table, index, .. } => {
                let sql = render_simple_index(table, index, self);
                vec![stmt(format!("{sql} ALGORITHM=INPLACE LOCK=NONE"))]
            }
            DiffOp::DropIndex {
                table, index_name, ..
            } => vec![stmt(format!(
                "DROP INDEX {} ON {} ALGORITHM=INPLACE LOCK=NONE",
                self.quote_ident(&index_name.name),
                self.qualify(table)
            ))],
            DiffOp::CreateView(view) => vec![stmt(format!(
                "CREATE OR REPLACE VIEW {} AS {}",
                self.qualify(&view.name),
                view.query_sql
            ))],
            DiffOp::DropView(name) => vec![stmt(format!("DROP VIEW {}", self.qualify(name)))],
            DiffOp::CreateEnum(_)
            | DiffOp::AddEnumValue { .. }
            | DiffOp::DropEnum(_)
            | DiffOp::CreateSequence(_)
            | DiffOp::DropSequence(_)
            | DiffOp::EnableRls(_)
            | DiffOp::ForceRls(_)
            | DiffOp::DisableRls(_)
            | DiffOp::NoForceRls(_)
            | DiffOp::CreatePolicy { .. }
            | DiffOp::DropPolicy { .. } => Vec::new(),
        }
    }

    fn render_timeout_prefix(
        &self,
        lock_timeout_ms: u64,
        statement_timeout_ms: u64,
    ) -> Vec<String> {
        let secs = lock_timeout_ms.div_ceil(1_000).max(1);
        vec![
            format!("SET SESSION lock_wait_timeout = {secs}"),
            format!("SET SESSION max_execution_time = {statement_timeout_ms}"),
        ]
    }
}

fn render_sqlite_column(col: &ColumnDef, single_int_pk: bool, dialect: &SqliteDialect) -> String {
    let mut sql = format!(
        "{} {}",
        dialect.quote_ident(&col.name),
        dialect.map_type(&col.ty)
    );
    if single_int_pk {
        sql.push_str(" PRIMARY KEY");
    } else if !col.nullable {
        sql.push_str(" NOT NULL");
    }
    if let Some(default) = &col.default_sql {
        sql.push_str(" DEFAULT ");
        sql.push_str(default);
    }
    sql
}

impl DatabaseDialect for SqliteDialect {
    fn kind(&self) -> DialectKind {
        DialectKind::Sqlite
    }

    fn name(&self) -> &'static str {
        "SQLite 3"
    }

    fn quote_ident(&self, ident: &str) -> String {
        double_quote_ident(ident)
    }

    fn qualify(&self, name: &QualifiedName) -> String {
        if name.schema == "public" {
            self.quote_ident(&name.name)
        } else {
            self.quote_ident(&format!("{}__{}", name.schema, name.name))
        }
    }

    fn map_type(&self, ty: &ColumnType) -> String {
        match ty.canonical.as_str() {
            "integer" | "bigint" | "smallint" | "serial" | "bigserial" | "smallserial"
            | "boolean" => "INTEGER".to_owned(),
            "real" | "double precision" => "REAL".to_owned(),
            "numeric" => "NUMERIC".to_owned(),
            "bytea" => "BLOB".to_owned(),
            _ => "TEXT".to_owned(),
        }
    }

    fn supports_schemas(&self) -> bool {
        false
    }

    fn supports_concurrent_index(&self) -> bool {
        false
    }

    fn supports_not_valid_constraints(&self) -> bool {
        false
    }

    fn supports_rls(&self) -> bool {
        false
    }

    fn classify_op(&self, op: &DiffOp) -> LockClassification {
        match op {
            DiffOp::CreateTable(_)
            | DiffOp::CreateView(_)
            | DiffOp::CreateIndex { .. }
            | DiffOp::DropIndex { .. }
            | DiffOp::AddColumn { .. }
            | DiffOp::RenameColumn { .. } => LockClassification {
                risk: LockRisk::Low,
                lock_mode: "DATABASE WRITE LOCK (instant metadata)",
                blocks_reads: false,
                blocks_writes: true,
                transactional: true,
                requires_online_ddl: false,
                reason: "SQLite transactional metadata DDL",
            },
            DiffOp::AlterColumnType { .. }
            | DiffOp::AlterColumnNullability { .. }
            | DiffOp::AlterColumnDefault { .. }
            | DiffOp::AddConstraint { .. }
            | DiffOp::DropConstraint { .. } => LockClassification {
                risk: LockRisk::High,
                lock_mode: "SHADOW TABLE REBUILD",
                blocks_reads: false,
                blocks_writes: true,
                transactional: true,
                requires_online_ddl: true,
                reason: "SQLite requires create-copy-swap shadow table rebuild for column/constraint alters",
            },
            DiffOp::DropColumn { .. } | DiffOp::DropTable(_) | DiffOp::DropView(_) => {
                LockClassification {
                    risk: LockRisk::Medium,
                    lock_mode: "DATABASE WRITE LOCK",
                    blocks_reads: false,
                    blocks_writes: true,
                    transactional: true,
                    requires_online_ddl: false,
                    reason: "SQLite 3.35+ transactional drop",
                }
            }
            DiffOp::CreateSchema(_)
            | DiffOp::DropSchema(_)
            | DiffOp::CreateEnum(_)
            | DiffOp::AddEnumValue { .. }
            | DiffOp::DropEnum(_)
            | DiffOp::CreateSequence(_)
            | DiffOp::DropSequence(_)
            | DiffOp::ValidateConstraint { .. }
            | DiffOp::EnableRls(_)
            | DiffOp::ForceRls(_)
            | DiffOp::DisableRls(_)
            | DiffOp::NoForceRls(_)
            | DiffOp::CreatePolicy { .. }
            | DiffOp::DropPolicy { .. } => LockClassification {
                risk: LockRisk::None,
                lock_mode: "NOOP",
                blocks_reads: false,
                blocks_writes: false,
                transactional: true,
                requires_online_ddl: false,
                reason: "feature not applicable in SQLite",
            },
        }
    }

    fn render_diff_op(&self, op: &DiffOp) -> Vec<RenderedStatement> {
        let tx = |sql: String| RenderedStatement {
            sql,
            transactional: true,
            requires_approval: None,
        };
        match op {
            DiffOp::CreateTable(table) => {
                let single_pk = table.constraints.values().find_map(|c| match &c.kind {
                    ConstraintKindDef::PrimaryKey { columns } if columns.len() == 1 => {
                        Some(columns[0].as_str())
                    }
                    _ => None,
                });
                let single_int_pk_col = single_pk.filter(|pk_col| {
                    table.columns.iter().any(|c| {
                        c.name == *pk_col
                            && matches!(
                                c.ty.canonical.as_str(),
                                "integer" | "bigint" | "smallint" | "serial" | "bigserial"
                            )
                    })
                });
                let mut elements = Vec::new();
                for col in &table.columns {
                    elements.push(render_sqlite_column(
                        col,
                        single_int_pk_col == Some(col.name.as_str()),
                        self,
                    ));
                }
                for c in table.constraints.values() {
                    if let ConstraintKindDef::PrimaryKey { columns } = &c.kind
                        && columns.len() == 1
                        && single_int_pk_col == Some(columns[0].as_str())
                    {
                        continue;
                    }
                    elements.push(render_constraint_body(c, self));
                }
                vec![tx(format!(
                    "CREATE TABLE {} (\n  {}\n)",
                    self.qualify(&table.name),
                    elements.join(",\n  ")
                ))]
            }
            DiffOp::DropTable(name) => vec![tx(format!("DROP TABLE {}", self.qualify(name)))],
            DiffOp::AddColumn { table, column } => vec![tx(format!(
                "ALTER TABLE {} ADD COLUMN {}",
                self.qualify(table),
                render_sqlite_column(column, false, self)
            ))],
            DiffOp::DropColumn { table, column } => vec![tx(format!(
                "ALTER TABLE {} DROP COLUMN {}",
                self.qualify(table),
                self.quote_ident(column)
            ))],
            DiffOp::RenameColumn {
                table,
                old_name,
                new_name,
            } => vec![tx(format!(
                "ALTER TABLE {} RENAME COLUMN {} TO {}",
                self.qualify(table),
                self.quote_ident(old_name),
                self.quote_ident(new_name)
            ))],
            DiffOp::CreateIndex { table, index, .. } => {
                let mut sql = render_simple_index(table, index, self);
                if let Some(pred) = &index.predicate_sql {
                    sql.push_str(" WHERE ");
                    sql.push_str(pred);
                }
                vec![tx(sql)]
            }
            DiffOp::DropIndex { index_name, .. } => {
                vec![tx(format!(
                    "DROP INDEX {}",
                    self.quote_ident(&index_name.name)
                ))]
            }
            DiffOp::CreateView(view) => vec![tx(format!(
                "CREATE VIEW {} AS {}",
                self.qualify(&view.name),
                view.query_sql
            ))],
            DiffOp::DropView(name) => vec![tx(format!("DROP VIEW {}", self.qualify(name)))],
            DiffOp::AlterColumnType { table, column, .. }
            | DiffOp::AlterColumnNullability { table, column, .. }
            | DiffOp::AlterColumnDefault { table, column, .. } => vec![tx(format!(
                "-- SQLite requires 12-step shadow table rebuild to alter {}.{}",
                self.qualify(table),
                self.quote_ident(column)
            ))],
            DiffOp::AddConstraint {
                table, constraint, ..
            } => vec![tx(format!(
                "-- SQLite requires 12-step shadow table rebuild to add constraint {} on {}",
                self.quote_ident(&constraint.name),
                self.qualify(table)
            ))],
            DiffOp::DropConstraint {
                table,
                constraint_name,
            } => vec![tx(format!(
                "-- SQLite requires 12-step shadow table rebuild to drop constraint {} on {}",
                self.quote_ident(constraint_name),
                self.qualify(table)
            ))],
            DiffOp::CreateSchema(_)
            | DiffOp::DropSchema(_)
            | DiffOp::CreateEnum(_)
            | DiffOp::AddEnumValue { .. }
            | DiffOp::DropEnum(_)
            | DiffOp::CreateSequence(_)
            | DiffOp::DropSequence(_)
            | DiffOp::ValidateConstraint { .. }
            | DiffOp::EnableRls(_)
            | DiffOp::ForceRls(_)
            | DiffOp::DisableRls(_)
            | DiffOp::NoForceRls(_)
            | DiffOp::CreatePolicy { .. }
            | DiffOp::DropPolicy { .. } => Vec::new(),
        }
    }

    fn render_timeout_prefix(
        &self,
        lock_timeout_ms: u64,
        _statement_timeout_ms: u64,
    ) -> Vec<String> {
        vec![format!("PRAGMA busy_timeout = {lock_timeout_ms}")]
    }
}
