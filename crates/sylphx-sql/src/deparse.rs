//! Canonical SQL rendering and syntax-only migration classification.

use crate::{ast::*, ast_ddl::ObjectKind, ast_expr::Expr, ast_query::With};

mod dml;
mod safety;

/// Formats a statement as SQL without a trailing semicolon. The result contains
/// literal values (including role passwords), so it is not suitable for logging.
pub fn deparse(statement: &Statement) -> String {
    let mut w = Writer(String::new(), None);
    w.statement(statement);
    w.0
}

/// Renders SQL with a caller-supplied label for unaliased projections.
/// The policy is applied to nested targets, but never to an explicit alias.
pub fn deparse_with_implicit_aliases(
    statement: &Statement,
    implicit_alias: &dyn Fn(&Expr) -> Option<String>,
) -> String {
    let mut w = Writer(String::new(), Some(implicit_alias));
    w.statement(statement);
    w.0
}

/// Formats an expression as canonical SQL, with quoted identifiers.
pub fn deparse_expression(expr: &Expr) -> String {
    let mut w = Writer(String::new(), None);
    w.expr(expr);
    w.0
}

/// Binding power used to preserve grouping when displaying binary expressions.
pub fn display_operator_precedence(operator: &str) -> u8 {
    crate::parser_expr::binary_precedence(operator)
}

/// Formats a script, delimiting each nonempty statement with a semicolon.
pub fn deparse_sql(statements: &[Statement]) -> String {
    let mut w = Writer(String::new(), None);
    for (i, s) in statements.iter().enumerate() {
        if i > 0 {
            w.push("\n");
        }
        w.statement(s);
        w.push(";");
    }
    w.0
}

/// Definition class, retaining the object category for DROP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DdlKind {
    /// SECURITY LABEL.
    SecurityLabel,
    /// COMMENT ON.
    Comment,
    /// CREATE DATABASE.
    CreateDatabase,
    /// CREATE SCHEMA.
    CreateSchema,
    /// Define publication membership.
    CreatePublication,
    /// Alter a publication.
    AlterPublication,
    /// Remove a publication.
    DropPublication,
    /// CREATE TABLE.
    CreateTable,
    /// CREATE TYPE name (shell).
    CreateShellType,
    /// CREATE COLLATION.
    CreateCollation,
    /// DROP COLLATION.
    DropCollation,
    /// CREATE DOMAIN.
    CreateDomain,
    /// ALTER DOMAIN.
    AlterDomain,
    /// CREATE CAST WITHOUT FUNCTION.
    CreateBinaryCast,
    /// CREATE CAST WITH FUNCTION.
    CreateFunctionCast,
    /// DROP CAST.
    DropCast,
    /// CREATE OPERATOR.
    CreateOperator,
    /// ALTER OPERATOR.
    AlterOperator,
    /// CREATE OPERATOR CLASS.
    CreateOperatorClass,
    /// DROP OPERATOR CLASS.
    DropOperatorClass,
    /// DROP OPERATOR FAMILY.
    DropOperatorFamily,
    /// CREATE AGGREGATE.
    CreateAggregate,
    /// ALTER AGGREGATE.
    AlterAggregate,
    /// CREATE CONVERSION.
    CreateConversion,
    /// CREATE TEXT SEARCH object.
    CreateTextSearch,
    /// ALTER TEXT SEARCH object.
    AlterTextSearch,
    /// CREATE TYPE with base-type options.
    DefineBaseType,
    /// CREATE TYPE AS ENUM.
    CreateEnum,
    /// CREATE TYPE AS a named composite.
    CreateComposite,
    /// ALTER TYPE changing a composite layout.
    AlterComposite,
    /// CREATE TYPE AS RANGE.
    CreateRange,
    /// ALTER TYPE ADD VALUE.
    AddEnumValue,
    /// ALTER TYPE RENAME VALUE.
    RenameEnumValue,
    /// ALTER TYPE RENAME TO.
    RenameType,
    /// ALTER TYPE OWNER TO.
    AlterTypeOwner,
    /// ALTER TYPE SET (...).
    AlterTypeSet,
    /// `ALTER TYPE ... SET SCHEMA`.
    AlterTypeSchema,
    /// ALTER VIEW.
    AlterView,
    /// ALTER LARGE OBJECT.
    AlterLargeObject,
    /// ALTER MATERIALIZED VIEW.
    AlterMaterializedView,
    /// ALTER TABLE.
    AlterTable,
    /// CREATE SEQUENCE.
    CreateSequence,
    /// ALTER SEQUENCE.
    AlterSequence,
    /// CREATE INDEX.
    CreateIndex,
    /// ALTER INDEX.
    AlterIndex,
    /// CLUSTER.
    Cluster,
    /// REINDEX INDEX.
    Reindex,
    /// REINDEX SCHEMA.
    ReindexSchema,
    /// REINDEX TABLE CONCURRENTLY.
    ReindexTable,
    /// CREATE VIEW.
    CreateView,
    /// CREATE MATERIALIZED VIEW.
    CreateMaterializedView,
    /// REFRESH MATERIALIZED VIEW.
    RefreshMaterializedView,
    /// CREATE ROLE.
    CreateRole,
    /// ALTER ROLE.
    AlterRole,
    /// GRANT.
    Grant,
    /// REVOKE.
    Revoke,
    /// CREATE POLICY.
    CreatePolicy,
    /// ALTER POLICY.
    AlterPolicy,
    /// CREATE RULE.
    CreateRule,
    /// CREATE FUNCTION.
    CreateFunction,
    /// ALTER FUNCTION.
    AlterFunction,
    /// CREATE FOREIGN DATA WRAPPER.
    CreateForeignDataWrapper,
    /// CREATE SERVER.
    CreateForeignServer,
    /// CREATE FOREIGN TABLE.
    CreateForeignTable,
    /// CREATE STATISTICS.
    CreateStatistics,
    /// CREATE TRIGGER.
    CreateTrigger,
    /// DROP object or objects.
    Drop(ObjectKind),
    /// DROP OWNED BY.
    DropOwned,
    /// TRUNCATE.
    Truncate,
    /// CREATE TABLESPACE.
    CreateTablespace,
    /// ALTER TABLESPACE.
    AlterTablespace,
    /// ALTER SCHEMA.
    AlterSchema,
    /// ALTER DATABASE.
    AlterDatabase,
    /// REASSIGN OWNED.
    ReassignOwned,
    /// DROP TABLESPACE.
    DropTablespace,
}

/// A written catalog target. Unqualified names are never resolved through a search path here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SafetyTarget<'a> {
    /// Catalog qualification, if supplied.
    pub catalog: Option<&'a str>,
    /// Explicit schema qualification, or the object name for schema operations.
    pub schema: Option<&'a str>,
    /// Named relation, security object or other target, if applicable.
    pub object: Option<&'a str>,
    /// Complete name as parsed, in source order.
    pub name: &'a [Ident],
}

/// Syntax-only migration facts. Not an authorization or safety decision: callers
/// must reject unknown/non-DDL statements and apply their own policy after binding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatementSafetySummary<'a> {
    /// DDL category, absent for non-DDL statements.
    pub kind: Option<DdlKind>,
    /// Explicit primary targets. CREATE INDEX reports the indexed relation;
    /// DROP of a hosted object reports its ON relation separately.
    pub targets: Vec<SafetyTarget<'a>>,
    /// Relation hosting a dropped policy, rule or trigger.
    pub on_relation: Option<SafetyTarget<'a>>,
    /// Whether CREATE INDEX or DROP INDEX has CONCURRENTLY.
    pub concurrently: bool,
    /// True for DROP, TRUNCATE and ALTER TABLE DROP actions. Other commands can
    /// still be destructive after execution (for example, changing a column type).
    pub destructive: bool,
}

type ImplicitAlias<'a> = &'a dyn Fn(&Expr) -> Option<String>;
pub(crate) struct Writer<'a>(pub(crate) String, Option<ImplicitAlias<'a>>);

impl Writer<'_> {
    pub(crate) fn push(&mut self, s: &str) {
        self.0.push_str(s);
    }
    pub(crate) fn list<T>(&mut self, items: &[T], mut f: impl FnMut(&mut Self, &T)) {
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                self.push(", ");
            }
            f(self, item);
        }
    }
    pub(crate) fn ident(&mut self, name: &str) {
        self.push("\"");
        for c in name.chars() {
            if c == '"' {
                self.0.push('"');
            }
            self.0.push(c);
        }
        self.push("\"");
    }
    pub(crate) fn name(&mut self, name: &[Ident]) {
        for (i, part) in name.iter().enumerate() {
            if i > 0 {
                self.push(".");
            }
            self.ident(part);
        }
    }
    pub(crate) fn columns(&mut self, columns: &[Ident]) {
        if !columns.is_empty() {
            self.push(" (");
            self.list(columns, |w, i| w.ident(i));
            self.push(")");
        }
    }
    pub(crate) fn text(&mut self, s: &str) {
        if s.contains('\\') {
            self.push("E");
        }
        self.push("'");
        for c in s.chars() {
            if matches!(c, '\'' | '\\') {
                self.0.push(c);
            }
            self.0.push(c);
        }
        self.push("'");
    }
    pub(crate) fn type_name(&mut self, ty: &TypeName) {
        if ty.builtin {
            self.push(&ty.name[0]);
        } else {
            self.name(&ty.name);
        }
        let interval_suffix = ty.name.as_slice() == ["interval"] && ty.suffix.is_some();
        if interval_suffix {
            self.interval_suffix(ty);
        } else {
            self.type_modifiers(ty);
        }
        if !interval_suffix && let Some(s) = ty.suffix {
            if s != "%TYPE" {
                self.push(" ");
            }
            self.push(s);
        }
        for b in &ty.array {
            self.push("[");
            if let Some(b) = b {
                self.push(b);
            }
            self.push("]");
        }
    }
    pub(crate) fn interval_suffix(&mut self, ty: &TypeName) {
        if let Some(suffix) = ty.suffix {
            self.push(" ");
            self.push(suffix);
            self.type_modifiers(ty);
        }
    }
    fn type_modifiers(&mut self, ty: &TypeName) {
        if !ty.modifiers.is_empty() {
            self.push("(");
            self.list(&ty.modifiers, Self::expr);
            self.push(")");
        }
    }
    pub(crate) fn predicate(&mut self, keyword: &str, value: Option<&Expr>) {
        if let Some(value) = value {
            self.push(keyword);
            self.expr(value);
        }
    }
    pub(crate) fn paren_predicate(&mut self, keyword: &str, value: Option<&Expr>) {
        if let Some(value) = value {
            self.push(keyword);
            self.push("(");
            self.expr(value);
            self.push(")");
        }
    }
    pub(crate) fn item(&mut self, i: &Item) {
        self.expr(&i.expr);
        let inferred;
        let alias = if let Some(alias) = &i.alias {
            Some(alias.as_str())
        } else {
            inferred = self.1.and_then(|infer| infer(&i.expr));
            inferred.as_deref()
        };
        if let Some(alias) = alias {
            self.push(" AS ");
            self.ident(alias);
        }
    }
    pub(crate) fn execute(&mut self, spec: &Execute) {
        self.push("EXECUTE ");
        self.ident(&spec.name);
        if !spec.args.is_empty() {
            self.push(" (");
            self.list(&spec.args, |w, arg| w.expr(arg));
            self.push(")");
        }
    }

    pub(crate) fn statement(&mut self, s: &Statement) {
        match s {
            Statement::Query(q) => self.query(q),
            Statement::CreateTableAs(spec) => self.create_table_as(spec),
            Statement::CreateTableAsExecute(spec) => {
                self.create_table_as_prefix(&spec.table, spec.if_not_exists);
                self.execute(&spec.execute);
                if spec.no_data {
                    self.push(" WITH NO DATA");
                }
            }
            Statement::Dml(d) => self.dml(d),
            Statement::Merge(m) => self.merge(m),
            Statement::Ddl(d) => self.ddl(d),
            Statement::Copy(c) => self.copy(c),
            Statement::Do { code, language, .. } => {
                self.push("DO LANGUAGE ");
                self.ident(language);
                self.push(" ");
                self.text(code);
            }
            Statement::Call(call) => {
                self.push("CALL ");
                self.name(&call.name);
                self.push("(");
                self.list(&call.args, |w, arg| w.expr(arg));
                self.push(")");
            }
            Statement::Maintenance(spec) => self.maintenance(spec),
            Statement::Checkpoint(options) => {
                self.push("CHECKPOINT");
                self.options(options);
            }
            Statement::Load(path) => {
                self.push("LOAD ");
                self.text(path);
            }
            Statement::Explain(e) => {
                self.push("EXPLAIN");
                self.options(&e.options);
                self.push(" ");
                self.statement(&e.statement);
            }
            Statement::Prepare {
                name,
                types,
                statement,
            } => {
                self.push("PREPARE ");
                self.ident(name);
                if !types.is_empty() {
                    self.push(" (");
                    self.list(types, |w, ty| w.type_name(ty));
                    self.push(")");
                }
                self.push(" AS ");
                self.statement(statement);
            }
            Statement::Execute(spec) => self.execute(spec),
            Statement::DiscardAll => self.push("DISCARD ALL"),
            Statement::DiscardTemp => self.push("DISCARD TEMP"),
            Statement::DiscardSequences => self.push("DISCARD SEQUENCES"),
            Statement::Deallocate(name) => {
                self.push("DEALLOCATE ");
                if let Some(name) = name {
                    self.ident(name);
                } else {
                    self.push("ALL");
                }
            }
            Statement::DeclareCursor(c) => {
                self.push("DECLARE ");
                self.ident(&c.name);
                if c.binary {
                    self.push(" BINARY");
                }
                match c.scroll {
                    Some(true) => self.push(" SCROLL"),
                    Some(false) => self.push(" NO SCROLL"),
                    None => {}
                }
                self.push(" CURSOR");
                if c.hold {
                    self.push(" WITH HOLD");
                }
                self.push(" FOR ");
                self.query(&c.query);
            }
            Statement::FetchCursor(c) => {
                use crate::ast::CursorDirection::*;
                self.push(if c.move_only { "MOVE " } else { "FETCH " });
                let (direction, count) = match c.direction {
                    Forward(n) => ("FORWARD ", n),
                    Backward(n) => ("BACKWARD ", n),
                    Absolute(n) => ("ABSOLUTE ", Some(n)),
                    Relative(n) => ("RELATIVE ", Some(n)),
                };
                self.push(direction);
                self.push(&count.map_or_else(|| "ALL".into(), |n| n.to_string()));
                self.push(" FROM ");
                self.ident(&c.name);
            }
            Statement::CloseCursor(name) => {
                self.push("CLOSE ");
                if let Some(name) = name {
                    self.ident(name);
                } else {
                    self.push("ALL");
                }
            }
            Statement::Transaction(t) => self.transaction(t),
            Statement::LockTable(lock) => {
                self.push("LOCK TABLE ");
                self.list(&lock.relations, |w, (name, only)| {
                    if *only {
                        w.push("ONLY ");
                    }
                    w.name(name);
                });
                self.push(" IN ");
                self.push(lock.mode.sql());
                self.push(" MODE");
                if lock.nowait {
                    self.push(" NOWAIT");
                }
            }
            Statement::Setting(s) => self.setting(s),
            Statement::Listen(channel) => {
                self.push("LISTEN ");
                self.ident(channel);
            }
            Statement::Unlisten(Some(channel)) => {
                self.push("UNLISTEN ");
                self.ident(channel);
            }
            Statement::Unlisten(None) => self.push("UNLISTEN *"),
            Statement::Notify { channel, payload } => {
                self.push("NOTIFY ");
                self.ident(channel);
                if let Some(payload) = payload {
                    self.push(", ");
                    self.text(payload);
                }
            }
        }
    }
    pub(crate) fn options(&mut self, values: &[OptionValue]) {
        if !values.is_empty() {
            self.push(" (");
            self.list(values, |w, o| {
                w.ident(&o.name);
                if let Some(v) = &o.value {
                    w.push(" ");
                    w.expr(v);
                }
            });
            self.push(")");
        }
    }
    fn transaction(&mut self, t: &Transaction) {
        match t {
            Transaction::Begin(modes)
            | Transaction::Set(modes)
            | Transaction::SetSession(modes) => {
                self.push(match t {
                    Transaction::SetSession(_) => "SET SESSION CHARACTERISTICS AS TRANSACTION",
                    Transaction::Set(_) => "SET TRANSACTION",
                    _ => "BEGIN",
                });
                for (i, mode) in modes.iter().enumerate() {
                    self.push(if i == 0 { " " } else { ", " });
                    self.push(match mode {
                        TransactionMode::Isolation(level) => match level {
                            IsolationLevel::ReadUncommitted => "ISOLATION LEVEL READ UNCOMMITTED",
                            IsolationLevel::ReadCommitted => "ISOLATION LEVEL READ COMMITTED",
                            IsolationLevel::RepeatableRead => "ISOLATION LEVEL REPEATABLE READ",
                            IsolationLevel::Serializable => "ISOLATION LEVEL SERIALIZABLE",
                        },
                        TransactionMode::ReadOnly(true) => "READ ONLY",
                        TransactionMode::ReadOnly(false) => "READ WRITE",
                        TransactionMode::Deferrable(true) => "DEFERRABLE",
                        TransactionMode::Deferrable(false) => "NOT DEFERRABLE",
                    });
                }
            }
            Transaction::SetSnapshot(id) => {
                self.push("SET TRANSACTION SNAPSHOT ");
                self.text(id);
            }
            Transaction::Commit(chain) | Transaction::Rollback(chain) => {
                self.push(if matches!(t, Transaction::Commit(_)) {
                    "COMMIT"
                } else {
                    "ROLLBACK"
                });
                if let Some(chain) = chain {
                    self.push(if *chain {
                        " AND CHAIN"
                    } else {
                        " AND NO CHAIN"
                    });
                }
            }
            Transaction::Prepare(gid) => {
                self.push("PREPARE TRANSACTION ");
                self.text(gid);
            }
            Transaction::FinishPrepared { gid, commit } => {
                self.push(if *commit {
                    "COMMIT PREPARED "
                } else {
                    "ROLLBACK PREPARED "
                });
                self.text(gid);
            }
            Transaction::Savepoint(name) => {
                self.push("SAVEPOINT ");
                self.ident(name);
            }
            Transaction::RollbackTo(name) => {
                self.push("ROLLBACK TO SAVEPOINT ");
                self.ident(name);
            }
            Transaction::Release(name) => {
                self.push("RELEASE SAVEPOINT ");
                self.ident(name);
            }
        }
    }
    fn setting(&mut self, s: &Setting) {
        match s {
            Setting::Set(local, name, values) => {
                self.push(if *local { "SET LOCAL " } else { "SET " });
                match name.as_slice() {
                    [name] if name == "role" => self.push("ROLE "),
                    [name] if name == "session_authorization" => {
                        self.push("SESSION AUTHORIZATION ")
                    }
                    [name]
                        if name == "timezone"
                            && matches!(values.as_slice(),
                                [Expr::TypedLiteral(_, ty)] if ty.name.as_slice() == ["interval"] && ty.builtin
                            ) =>
                    {
                        self.push("TIME ZONE ")
                    }
                    _ => {
                        self.name(name);
                        self.push(" TO ");
                    }
                }
                self.list(values, Self::expr);
            }
            Setting::SetConstraints(names, deferred) => {
                self.push("SET CONSTRAINTS ");
                if names.is_empty() {
                    self.push("ALL");
                } else {
                    self.list(names, |w, n| w.name(n));
                }
                self.push(if *deferred { " DEFERRED" } else { " IMMEDIATE" });
            }
            Setting::Reset(name) | Setting::Show(name) => {
                self.push(if matches!(s, Setting::Reset(_)) {
                    "RESET "
                } else {
                    "SHOW "
                });
                match name.as_deref() {
                    Some([name]) if name == "session_authorization" => {
                        self.push("SESSION AUTHORIZATION")
                    }
                    Some([name]) if name == "role" => self.push("ROLE"),
                    Some(name) => self.name(name),
                    None => self.push("ALL"),
                }
            }
        }
    }
    pub(crate) fn with(&mut self, with: &With) {
        self.push(if with.recursive {
            "WITH RECURSIVE "
        } else {
            "WITH "
        });
        self.list(&with.ctes, |w, c| {
            w.ident(&c.name);
            w.columns(&c.columns);
            w.push(" AS ");
            if let Some(m) = c.materialized {
                w.push(if m {
                    "MATERIALIZED "
                } else {
                    "NOT MATERIALIZED "
                });
            }
            w.push("(");
            w.statement(&c.statement);
            w.push(")");
            if let Some(search) = &c.search {
                w.push(if search.depth_first {
                    " SEARCH DEPTH FIRST BY "
                } else {
                    " SEARCH BREADTH FIRST BY "
                });
                w.list(&search.by, |w, s| w.ident(s));
                w.push(" SET ");
                w.ident(&search.set);
            }
            if let Some(cycle) = &c.cycle {
                w.push(" CYCLE ");
                w.list(&cycle.columns, |w, s| w.ident(s));
                w.push(" SET ");
                w.ident(&cycle.set);
                if let Some((val, def)) = &cycle.mark {
                    w.push(" TO ");
                    w.expr(val);
                    w.push(" DEFAULT ");
                    w.expr(def);
                }
                w.push(" USING ");
                w.ident(&cycle.using);
            }
        });
        self.push(" ");
    }
}
