//! Single-snapshot live migration review. Never send migration SQL to the server.
use crate::{
    ColumnType, LiveMigrateError as Error, LiveMigrator, PlanningError, QualifiedName,
    sql_lint::parse_migration_sql,
};
use std::collections::{BTreeMap, BTreeSet};
use sylphx_pgwire::TxStatus::{Idle, InTransaction};
use sylphx_sql::{
    Statement,
    ast::{Setting, TableLockMode},
    ast_ddl::{AlterAction as A, ConstraintKind, Ddl, ObjectKind, TableElement},
    ast_expr::Expr,
};

/// Ordered, statement-numbered preflight diagnostics.
#[derive(Default, Debug)]
pub struct PreflightReport {
    /// Planned changes and any policy violations.
    pub changes: Vec<String>,
    /// At least one change is unsafe or cannot be proven safe.
    pub blocked: bool,
}

#[derive(Default)]
struct Relation {
    columns: BTreeMap<String, String>,
    created: bool,
}
type Catalog = BTreeMap<QualifiedName, Relation>;

// E strings escape both backslashes and quotes independently of session settings.
fn literal(value: &str) -> String {
    format!("E'{}'", value.replace('\\', "\\\\").replace('\'', "''"))
}

impl LiveMigrator<'_> {
    /// Inspect a pending PostgreSQL DDL script against a read-only catalog snapshot.
    /// Unqualified names refer to public. No ledger or migration SQL is executed.
    pub fn preflight(&self, sql: &str) -> Result<PreflightReport, Error> {
        let statements = parse_migration_sql(sql).map_err(PlanningError::from)?;
        let mut names = BTreeSet::new();
        for statement in &statements {
            visit(statement, |parts, _| {
                names.insert(QualifiedName::from_parts(parts, "public"));
            });
        }
        let mut catalog = Catalog::new();
        if !names.is_empty() {
            let values = names
                .iter()
                .map(|n| format!("({},{})", literal(&n.schema), literal(&n.name)))
                .collect::<Vec<_>>()
                .join(",");
            let mut conn = self.connect()?;
            for sql in [
                "BEGIN READ ONLY",
                "SET LOCAL search_path = pg_catalog",
                "SET LOCAL statement_timeout = '4s'",
                "SET LOCAL lock_timeout = '250ms'",
            ] {
                conn.query(sql, InTransaction)?;
            }
            let result = conn.query(
                &format!(
                    "SELECT n.nspname,c.relname,a.attname,format_type(a.atttypid,a.atttypmod)
              FROM (VALUES {values}) wanted(ns,rel)
              JOIN pg_namespace n ON n.nspname=wanted.ns::name
              JOIN pg_class c ON c.relnamespace=n.oid AND c.relname=wanted.rel::name
              LEFT JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped"
                ),
                InTransaction,
            )?;
            conn.query("ROLLBACK", Idle)?;
            for row in result.rows {
                let [Some(ns), Some(rel), col, ty] = row.as_slice() else {
                    return Err(Error::Protocol("invalid catalog row"));
                };
                let text = |v: &Vec<u8>| {
                    String::from_utf8(v.clone())
                        .map_err(|_| Error::Protocol("invalid catalog encoding"))
                };
                let table = catalog
                    .entry(QualifiedName::new(text(ns)?, text(rel)?))
                    .or_default();
                if let (Some(col), Some(ty)) = (col, ty) {
                    table.columns.insert(text(col)?, text(ty)?);
                }
            }
        }
        Ok(review(&statements, catalog))
    }
}

#[derive(Clone, Copy)]
enum Change<'a> {
    Create(&'a [TableElement]),
    Alter(&'a A),
    Index(&'a sylphx_sql::ast_ddl::CreateIndex),
    Drop(bool, bool),
    Exclusive,
    Other,
}
fn visit<'a>(stmt: &'a Statement, mut emit: impl FnMut(&'a [String], Change<'a>)) {
    match stmt {
        Statement::Ddl(ddl) => match ddl.as_ref() {
            Ddl::Table(t) => emit(&t.name, Change::Create(&t.elements)),
            Ddl::AlterTable(t) => {
                for a in &t.actions {
                    emit(&t.name, Change::Alter(a));
                }
            }
            Ddl::Index(i) => emit(&i.table, Change::Index(i)),
            Ddl::Drop(d) => {
                for o in &d.objects {
                    emit(
                        &o.name,
                        Change::Drop(d.kind == ObjectKind::Index, d.concurrently),
                    );
                }
            }
            Ddl::Truncate(t, ..) => {
                for target in t {
                    emit(&target.name, Change::Exclusive);
                }
            }
            _ => (),
        },
        Statement::LockTable(lock) => {
            for (name, _) in &lock.relations {
                emit(
                    name,
                    if lock.mode == TableLockMode::AccessExclusive {
                        Change::Exclusive
                    } else {
                        Change::Other
                    },
                );
            }
        }
        _ => (),
    }
}

fn review(statements: &[Statement], mut catalog: Catalog) -> PreflightReport {
    let mut report = PreflightReport::default();
    for (i, stmt) in statements.iter().enumerate() {
        if let Statement::Setting(Setting::Set(_, names, _)) = stmt
            && matches!(names.as_slice(),[s] if matches!(s.as_str(),"lock_timeout"|"statement_timeout"))
        {
            continue;
        }
        let mut seen = false;
        visit(stmt, |parts, change| {
            seen = true;
            let name = QualifiedName::from_parts(parts, "public");
            let mut reasons = Vec::new();
            let mut detail = String::new();
            if parts.len() > 2 || parts.iter().any(|p| p.len() > 63) {
                reasons.push("unsupported identifier");
            }
            if let Change::Create(elements) = change {
                if catalog.contains_key(&name) {
                    reasons.push("relation already exists");
                } else {
                    let mut table = Relation {
                        created: true,
                        ..Relation::default()
                    };
                    for el in elements {
                        if let TableElement::Column(c) = el {
                            table.columns.insert(
                                c.name.clone(),
                                ColumnType::from_ast(&c.ty).canonical_sql(),
                            );
                        }
                    }
                    catalog.insert(name.clone(), table);
                }
                detail.push_str("CREATE TABLE");
            } else if let Some(table) = catalog.get_mut(&name) {
                match change {
                    Change::Index(index) => {
                        detail = format!("CREATE INDEX {:?}", index.name);
                        let keys = index.keys.iter().filter_map(|key| match &key.expr {
                            Expr::Name(parts) => parts.last(),
                            _ => None,
                        });
                        for col in keys.chain(&index.include) {
                            if !table.columns.contains_key(col) {
                                detail.push_str(&format!(" {col:?}"));
                                reasons.push("missing column");
                            }
                        }
                        if !index.concurrently && !table.created {
                            reasons.push("missing CONCURRENTLY (blocks writes)");
                        }
                    }
                    Change::Drop(index, concurrent) => {
                        detail.push_str("DROP");
                        if !concurrent {
                            reasons.push("ACCESS EXCLUSIVE");
                            if index {
                                reasons.push("missing CONCURRENTLY");
                            }
                        }
                        catalog.remove(&name);
                    }
                    Change::Exclusive => reasons.push("ACCESS EXCLUSIVE"),
                    Change::Alter(action) => {
                        if !table.created
                            && !matches!(action, A::ValidateConstraint(_) | A::SetStatistics(..))
                        {
                            reasons.push("ACCESS EXCLUSIVE risk");
                        }
                        detail = alter(table, action, &mut reasons);
                    }
                    _ => reasons.push("unsupported lock"),
                }
            } else {
                reasons.push("missing relation");
            }
            report.blocked |= !reasons.is_empty();
            report.changes.push(format!(
                "{} {:?}.{:?} {detail} {}",
                i + 1,
                name.schema,
                name.name,
                reasons.join("; ")
            ));
        });
        if !seen {
            report.blocked = true;
            report
                .changes
                .push(format!("{} unsupported statement", i + 1));
        }
    }
    if report.changes.is_empty() {
        report.blocked = true;
        report.changes.push("no supported changes".into());
    }
    report
}

fn alter(table: &mut Relation, action: &A, reasons: &mut Vec<&'static str>) -> String {
    match action {
        A::Type(name, ty, _, using) => {
            let column = name.join(".");
            let new = ColumnType::from_ast(ty).canonical_sql();
            let Some(old) = table.columns.insert(column.clone(), new.clone()) else {
                reasons.push("missing column");
                return format!("TYPE {column:?}");
            };
            if !table.created && (using.is_some() || old != new) {
                reasons.push("unsafe column rewrite risk");
            }
            format!("TYPE {column:?} {old:?} -> {new:?}")
        }
        A::AddColumn(_, c) => {
            let ty = ColumnType::from_ast(&c.ty);
            let new = ty.canonical_sql();
            if table.columns.insert(c.name.clone(), new.clone()).is_some() {
                reasons.push("column already exists");
            }
            if !table.created
                && (matches!(
                    ty.canonical.as_str(),
                    "serial" | "bigserial" | "smallserial" | "serial2" | "serial4" | "serial8"
                ) || c
                    .constraints
                    .iter()
                    .any(|constraint| match &constraint.kind {
                        ConstraintKind::Identity(_) | ConstraintKind::GeneratedStored(_) => true,
                        ConstraintKind::Default(expr) => !matches!(expr, Expr::Literal(_)),
                        _ => false,
                    }))
            {
                reasons.push("unsafe column rewrite risk");
            }
            format!("ADD {:?} {new:?}", c.name)
        }
        A::DropColumn(_, col, ..) => {
            if table.columns.remove(col).is_none() {
                reasons.push("missing column");
            }
            format!("DROP {col:?}")
        }
        _ => "ALTER TABLE".into(),
    }
}
