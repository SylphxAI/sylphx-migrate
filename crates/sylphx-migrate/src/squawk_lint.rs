//! Squawk-grade PostgreSQL AST lock-safety and schema quality linter.
//!
//! Operates strictly on sylphx_sql's pure-Rust PostgreSQL AST and lexer with zero regex heuristics.
//! Produces deterministic, machine-actionable diagnostics with lock modes, line/column spans,
//! and safe zero-downtime rewrite hints for humans and AI coding agents.

mod alter_rules;
mod util;

use std::collections::BTreeSet;

use serde::Serialize;
use sylphx_sql::{
    Statement,
    ast_ddl::{Ddl, ObjectKind, TableElement},
    parse_sql,
};

use crate::statements::split;
pub use util::audit_migration_dir;
use util::{approved_codes, canon_name, finalize, is_extension_ddl, line_col};

/// Diagnostic severity for a migration safety rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LintSeverity {
    /// Blocking zero-downtime / lock-safety hazard.
    Error,
    /// Non-blocking schema quality or robustness advisory.
    Warning,
}

/// PostgreSQL lock level acquired by a statement during execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum PgLockMode {
    /// No blocking table lock acquired.
    #[serde(rename = "NONE")]
    None,
    /// Allows concurrent reads and writes; blocks concurrent schema changes / VACUUM.
    #[serde(rename = "SHARE UPDATE EXCLUSIVE")]
    ShareUpdateExclusive,
    /// Blocks concurrent writes (INSERT/UPDATE/DELETE) on the table.
    #[serde(rename = "SHARE")]
    Share,
    /// Blocks concurrent writes and concurrent schema/trigger/foreign-key changes.
    #[serde(rename = "SHARE ROW EXCLUSIVE")]
    ShareRowExclusive,
    /// Blocks ALL reads and writes on the table until completion.
    #[serde(rename = "ACCESS EXCLUSIVE")]
    AccessExclusive,
}

/// One structured AST lint diagnostic.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LintFinding {
    /// Optional source filename when auditing a directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Stable rule code (e.g. MIG110).
    pub code: &'static str,
    /// Human- and agent-readable rule slug (e.g. require-not-null-via-check).
    pub rule: &'static str,
    /// Severity level.
    pub severity: LintSeverity,
    /// PostgreSQL lock mode acquired by the flagged DDL.
    pub lock_mode: PgLockMode,
    /// One-based source line number.
    pub line: usize,
    /// One-based source column number.
    pub column: usize,
    /// Plain explanation of the hazard.
    pub message: String,
    /// Concrete zero-downtime rewrite suggestion.
    pub suggestion: String,
}

/// Complete structured report returned by [audit_migration_sql].
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LintReport {
    /// True when zero blocking errors are present (or zero warnings when strict_advisories).
    pub ok: bool,
    /// Total blocking error count.
    pub errors: usize,
    /// Total warning count.
    pub warnings: usize,
    /// Ordered findings in source order.
    pub findings: Vec<LintFinding>,
}

/// Options controlling [audit_migration_sql].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AuditOptions {
    /// Treat schema hygiene warnings as blocking failures.
    pub strict_advisories: bool,
}

/// Runs the full Squawk-grade PostgreSQL AST lock-safety and schema quality audit on sql.
#[must_use]
pub fn audit_migration_sql(sql: &str, options: AuditOptions) -> LintReport {
    let mut findings = Vec::new();
    let parts = match split(sql, |trivia, stmt| (trivia, stmt)) {
        Ok(s) => s,
        Err(err) => {
            findings.push(LintFinding {
                file: None,
                code: "MIG001",
                rule: "valid-sql-lex",
                severity: LintSeverity::Error,
                lock_mode: PgLockMode::None,
                line: 1,
                column: 1,
                message: format!("SQL tokenization failed: {err}"),
                suggestion: "Use valid UTF-8 PostgreSQL SQL syntax.".into(),
            });
            return finalize(findings, options);
        }
    };

    let mut fresh_tables: BTreeSet<String> = BTreeSet::new();
    let mut fresh_indexes: BTreeSet<String> = BTreeSet::new();
    let mut in_explicit_tx = false;
    let total_stmts = parts.len();

    for (trivia, stmt_src) in parts {
        let start = stmt_src.as_ptr() as usize - sql.as_ptr() as usize;
        let (line, column) = line_col(sql, start);
        let approved = approved_codes(trivia);
        if is_extension_ddl(stmt_src) {
            let upper = stmt_src.to_ascii_uppercase();
            if !upper.contains("IF NOT EXISTS")
                && !upper.contains("IF EXISTS")
                && !approved.contains("MIG119")
            {
                findings.push(LintFinding {
                    file: None,
                    code: "MIG119",
                    rule: "prefer-robust-stmts",
                    severity: LintSeverity::Warning,
                    lock_mode: PgLockMode::None,
                    line,
                    column,
                    message: "CREATE/DROP EXTENSION without IF [NOT] EXISTS.".into(),
                    suggestion: "Use CREATE EXTENSION IF NOT EXISTS or DROP EXTENSION IF EXISTS."
                        .into(),
                });
            }
            continue;
        }
        let parsed = match parse_sql(stmt_src) {
            Ok(stmts) => stmts,
            Err(err) => {
                if !approved.contains("MIG002") {
                    findings.push(LintFinding {
                        file: None,
                        code: "MIG002",
                        rule: "valid-sql-parse",
                        severity: LintSeverity::Error,
                        lock_mode: PgLockMode::None,
                        line,
                        column,
                        message: format!("SQL parse failed: {err}"),
                        suggestion: "Ensure statement conforms to valid PostgreSQL SQL grammar."
                            .into(),
                    });
                }
                continue;
            }
        };
        let Some(stmt) = parsed.first() else {
            continue;
        };

        let mut push = |finding: LintFinding| {
            if !approved.contains(finding.code) {
                findings.push(finding);
            }
        };

        match stmt {
            Statement::Transaction(_) => {
                in_explicit_tx = true;
                push(LintFinding {
                    file: None,
                    code: "MIG108",
                    rule: "no-explicit-transaction",
                    severity: LintSeverity::Error,
                    lock_mode: PgLockMode::None,
                    line,
                    column,
                    message: "Explicit transaction control inside migration file; the runner manages transaction boundaries.".into(),
                    suggestion: "Remove BEGIN/COMMIT/ROLLBACK from the migration SQL.".into(),
                });
            }
            Statement::LockTable(_) => {
                push(LintFinding {
                    file: None,
                    code: "MIG114",
                    rule: "ban-blocking-table-ops",
                    severity: LintSeverity::Error,
                    lock_mode: PgLockMode::AccessExclusive,
                    line,
                    column,
                    message: "LOCK TABLE acquires an explicit blocking table lock.".into(),
                    suggestion: "Avoid explicit LOCK TABLE in online migrations, or add -- sylphx-migrate:approve MIG114 <ticket>: <reason>.".into(),
                });
            }
            Statement::Maintenance(maint) => {
                let raw = format!("{maint:?}").to_ascii_uppercase();
                if raw.contains("FULL") {
                    push(LintFinding {
                        file: None,
                        code: "MIG114",
                        rule: "ban-blocking-table-ops",
                        severity: LintSeverity::Error,
                        lock_mode: PgLockMode::AccessExclusive,
                        line,
                        column,
                        message:
                            "VACUUM FULL rewrites the entire table under an ACCESS EXCLUSIVE lock."
                                .into(),
                        suggestion: "Use standard VACUUM or online-plan instead of VACUUM FULL."
                            .into(),
                    });
                }
            }
            Statement::Ddl(ddl) => {
                match ddl.as_ref() {
                    Ddl::Table(ct) => {
                        let tbl = canon_name(&ct.name);
                        fresh_tables.insert(tbl);
                        if !ct.if_not_exists {
                            push(LintFinding {
                            file: None,
                            code: "MIG119",
                            rule: "prefer-robust-stmts",
                            severity: LintSeverity::Warning,
                            lock_mode: PgLockMode::None,
                            line,
                            column,
                            message: "CREATE TABLE without IF NOT EXISTS is less resilient on partial retries.".into(),
                            suggestion: "Use CREATE TABLE IF NOT EXISTS ...".into(),
                        });
                        }
                        for elem in &ct.elements {
                            if let TableElement::Column(col) = elem {
                                alter_rules::audit_column_types(col, line, column, &mut push);
                            }
                        }
                    }
                    Ddl::Index(ci) => {
                        let tbl = canon_name(&ci.table);
                        if let Some(name) = &ci.name {
                            fresh_indexes.insert(name.to_ascii_lowercase());
                        }
                        if !ci.concurrently && !fresh_tables.contains(&tbl) {
                            push(LintFinding {
                                file: None,
                                code: "MIG104",
                                rule: "require-concurrent-index-creation",
                                severity: LintSeverity::Error,
                                lock_mode: PgLockMode::Share,
                                line,
                                column,
                                message: format!(
                                    "CREATE INDEX on existing table {tbl} without CONCURRENTLY blocks all writes."
                                ),
                                suggestion:
                                    "Use CREATE INDEX CONCURRENTLY in its own migration file."
                                        .into(),
                            });
                        }
                        if !ci.if_not_exists {
                            push(LintFinding {
                                file: None,
                                code: "MIG119",
                                rule: "prefer-robust-stmts",
                                severity: LintSeverity::Warning,
                                lock_mode: PgLockMode::None,
                                line,
                                column,
                                message: "CREATE INDEX without IF NOT EXISTS.".into(),
                                suggestion: "Use CREATE INDEX CONCURRENTLY IF NOT EXISTS ..."
                                    .into(),
                            });
                        }
                    }
                    Ddl::AlterTable(at) => {
                        let tbl = canon_name(&at.name);
                        let is_fresh = fresh_tables.contains(&tbl);
                        for action in &at.actions {
                            alter_rules::audit_alter_action(
                                &tbl, is_fresh, action, line, column, &mut push,
                            );
                        }
                    }
                    Ddl::Drop(drop) => {
                        if !drop.if_exists {
                            push(LintFinding {
                                file: None,
                                code: "MIG119",
                                rule: "prefer-robust-stmts",
                                severity: LintSeverity::Warning,
                                lock_mode: PgLockMode::None,
                                line,
                                column,
                                message: "DROP statement without IF EXISTS.".into(),
                                suggestion: "Add IF EXISTS for idempotent retry safety.".into(),
                            });
                        }
                        if drop.kind == ObjectKind::Index && !drop.concurrently {
                            let all_fresh = drop.objects.iter().all(|o| {
                                o.name.last().is_some_and(|n| {
                                    fresh_indexes.contains(&n.to_ascii_lowercase())
                                })
                            });
                            if !all_fresh {
                                push(LintFinding {
                                file: None,
                                code: "MIG116",
                                rule: "require-concurrent-index-deletion",
                                severity: LintSeverity::Error,
                                lock_mode: PgLockMode::AccessExclusive,
                                line,
                                column,
                                message: "DROP INDEX without CONCURRENTLY acquires ACCESS EXCLUSIVE lock on the parent table.".into(),
                                suggestion: "Use DROP INDEX CONCURRENTLY IF EXISTS <name>.".into(),
                            });
                            }
                        }
                    }
                    Ddl::Truncate(..) => {
                        push(LintFinding {
                        file: None,
                        code: "MIG114",
                        rule: "ban-blocking-table-ops",
                        severity: LintSeverity::Error,
                        lock_mode: PgLockMode::AccessExclusive,
                        line,
                        column,
                        message: "TRUNCATE acquires ACCESS EXCLUSIVE lock and destroys all rows immediately.".into(),
                        suggestion: "Use batched DELETE or add -- sylphx-migrate:approve MIG114 <ticket>: <reason>.".into(),
                    });
                    }
                    Ddl::Cluster(..) => {
                        push(LintFinding {
                        file: None,
                        code: "MIG114",
                        rule: "ban-blocking-table-ops",
                        severity: LintSeverity::Error,
                        lock_mode: PgLockMode::AccessExclusive,
                        line,
                        column,
                        message: "CLUSTER rewrites the entire table under an ACCESS EXCLUSIVE lock.".into(),
                        suggestion: "Avoid CLUSTER in online migrations; use online rewrite tools instead.".into(),
                    });
                    }
                    Ddl::Reindex(_, concurrently)
                    | Ddl::ReindexTable(_, concurrently)
                    | Ddl::ReindexSchema(_, concurrently)
                        if !concurrently =>
                    {
                        push(LintFinding {
                        file: None,
                        code: "MIG113",
                        rule: "require-concurrent-reindex",
                        severity: LintSeverity::Error,
                        lock_mode: PgLockMode::AccessExclusive,
                        line,
                        column,
                        message: "REINDEX without CONCURRENTLY blocks reads/writes on the target relation.".into(),
                        suggestion: "Use REINDEX INDEX CONCURRENTLY or REINDEX TABLE CONCURRENTLY.".into(),
                    });
                    }
                    Ddl::ReindexSpec(spec) if !spec.concurrently => {
                        push(LintFinding {
                        file: None,
                        code: "MIG113",
                        rule: "require-concurrent-reindex",
                        severity: LintSeverity::Error,
                        lock_mode: PgLockMode::AccessExclusive,
                        line,
                        column,
                        message: "REINDEX without CONCURRENTLY blocks reads/writes on the target relation.".into(),
                        suggestion: "Use REINDEX ... CONCURRENTLY.".into(),
                    });
                    }
                    Ddl::RefreshMaterializedView(_, concurrently, _) if !concurrently => {
                        push(LintFinding {
                        file: None,
                        code: "MIG121",
                        rule: "require-concurrent-refresh-matview",
                        severity: LintSeverity::Error,
                        lock_mode: PgLockMode::AccessExclusive,
                        line,
                        column,
                        message: "REFRESH MATERIALIZED VIEW without CONCURRENTLY blocks all SELECT queries on the view.".into(),
                        suggestion: "Create a unique index on the materialized view and use REFRESH MATERIALIZED VIEW CONCURRENTLY.".into(),
                    });
                    }
                    Ddl::RenameIndex(..) | Ddl::RenameType(..) | Ddl::RenameEnumValue(..) => {
                        push(LintFinding {
                        file: None,
                        code: "MIG111",
                        rule: "ban-rename-object",
                        severity: LintSeverity::Error,
                        lock_mode: PgLockMode::AccessExclusive,
                        line,
                        column,
                        message: "Renaming a database object breaks running older application replicas during rolling deploys.".into(),
                        suggestion: "Use Expand/Contract (add new object, deploy readers/writers, drop old in contract phase).".into(),
                    });
                    }
                    Ddl::AddEnumValue(..) if in_explicit_tx || total_stmts > 1 => {
                        push(LintFinding {
                        file: None,
                        code: "MIG118",
                        rule: "isolate-enum-add-value",
                        severity: LintSeverity::Warning,
                        lock_mode: PgLockMode::ShareUpdateExclusive,
                        line,
                        column,
                        message: "ALTER TYPE ... ADD VALUE combined with other statements cannot be used by newly added rows in the same transaction.".into(),
                        suggestion: "Place ALTER TYPE ... ADD VALUE IF NOT EXISTS in its own standalone migration file.".into(),
                    });
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    finalize(findings, options)
}

#[cfg(test)]
mod tests;
