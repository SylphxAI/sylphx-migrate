//! ALTER TABLE and column-type lock-safety rules for [super::audit_migration_sql].

use sylphx_sql::{
    ast::TypeName,
    ast_ddl::{AlterAction, Column, ConstraintKind},
    ast_expr::Expr,
};

use super::{LintFinding, LintSeverity, PgLockMode};

pub(super) fn audit_alter_action(
    tbl: &str,
    is_fresh: bool,
    action: &AlterAction,
    line: usize,
    column: usize,
    push: &mut impl FnMut(LintFinding),
) {
    match action {
        AlterAction::AddColumn(_if_not_exists, col) => {
            // PostgreSQL acquires brief ACCESS EXCLUSIVE on ADD COLUMN; avoid recommending
            // ADD COLUMN IF NOT EXISTS which can silently mask column-type drift.
            audit_column_types(col, line, column, push);
            if !is_fresh {
                let mut has_not_null = false;
                let mut has_value_source = false;
                for c in &col.constraints {
                    match &c.kind {
                        ConstraintKind::Null(true) | ConstraintKind::NullNoInherit => {
                            has_not_null = true;
                        }
                        ConstraintKind::Default(default_expr) => {
                            has_value_source = true;
                            if expr_is_volatile(default_expr) {
                                push(LintFinding {
                                    file: None,
                                    code: "MIG112",
                                    rule: "ban-volatile-default",
                                    severity: LintSeverity::Error,
                                    lock_mode: PgLockMode::AccessExclusive,
                                    line,
                                    column,
                                    message: format!("ADD COLUMN {} on {tbl} has a volatile DEFAULT expression that triggers a full table rewrite under ACCESS EXCLUSIVE lock.", col.name),
                                    suggestion: "Add the column nullable without a volatile default, set default for new rows, backfill in batches, then enforce NOT NULL via CHECK NOT VALID.".into(),
                                });
                            }
                        }
                        ConstraintKind::Identity(_) | ConstraintKind::GeneratedVirtual(_) => {
                            has_value_source = true;
                        }
                        ConstraintKind::GeneratedStored(_) => {
                            has_value_source = true;
                            push(LintFinding {
                                file: None,
                                code: "MIG102",
                                rule: "ban-stored-generated-column-rewrite",
                                severity: LintSeverity::Error,
                                lock_mode: PgLockMode::AccessExclusive,
                                line,
                                column,
                                message: format!("ADD COLUMN {} GENERATED ALWAYS ... STORED on {tbl} rewrites the entire table under ACCESS EXCLUSIVE lock.", col.name),
                                suggestion: "Use a VIRTUAL generated column (PG 18+) or add a nullable column, backfill in batches, and maintain via trigger/application.".into(),
                            });
                        }
                        ConstraintKind::Primary(_) | ConstraintKind::Unique(_) => push(LintFinding {
                            file: None,
                            code: "MIG115",
                            rule: "require-using-index-constraint",
                            severity: LintSeverity::Error,
                            lock_mode: PgLockMode::AccessExclusive,
                            line,
                            column,
                            message: format!("Inline PRIMARY KEY / UNIQUE on ADD COLUMN {} ({tbl}) builds an index while holding ACCESS EXCLUSIVE lock.", col.name),
                            suggestion: "Add the column first, build CREATE UNIQUE INDEX CONCURRENTLY, then ADD CONSTRAINT ... USING INDEX.".into(),
                        }),
                        ConstraintKind::Foreign(_, _) => push(LintFinding {
                            file: None,
                            code: "MIG103",
                            rule: "require-not-valid-constraint",
                            severity: LintSeverity::Error,
                            lock_mode: PgLockMode::ShareRowExclusive,
                            line,
                            column,
                            message: format!("Inline REFERENCES foreign key on ADD COLUMN {} ({tbl}) validates under lock without NOT VALID.", col.name),
                            suggestion: "Add the column first, then ADD CONSTRAINT ... FOREIGN KEY ... NOT VALID and VALIDATE CONSTRAINT in a separate migration.".into(),
                        }),
                        _ => {}
                    }
                }
                if has_not_null && !has_value_source {
                    push(LintFinding {
                        file: None,
                        code: "MIG110",
                        rule: "adding-not-nullable-field",
                        severity: LintSeverity::Error,
                        lock_mode: PgLockMode::AccessExclusive,
                        line,
                        column,
                        message: format!("ADD COLUMN {} NOT NULL on {tbl} without a constant DEFAULT fails on non-empty tables under ACCESS EXCLUSIVE lock.", col.name),
                        suggestion: "Add the column nullable (or with a constant DEFAULT on PG 11+), backfill in batches, then enforce NOT NULL via CHECK ... NOT VALID + VALIDATE CONSTRAINT.".into(),
                    });
                }
            }
        }
        AlterAction::Null(col, true) if !is_fresh => push(LintFinding {
            file: None,
            code: "MIG110",
            rule: "require-not-null-via-check",
            severity: LintSeverity::Error,
            lock_mode: PgLockMode::AccessExclusive,
            line,
            column,
            message: format!("SET NOT NULL on {tbl}.{} scans the entire table under ACCESS EXCLUSIVE lock unless proven by a validated CHECK constraint.", col),
            suggestion: format!("1) ALTER TABLE {tbl} ADD CONSTRAINT {tbl}_{}_nn CHECK ({} IS NOT NULL) NOT VALID; 2) VALIDATE CONSTRAINT (separate file); 3) SET NOT NULL (instant on PG 12+).", col, col),
        }),
        AlterAction::RenameColumn(old, new) if !is_fresh => push(LintFinding {
            file: None,
            code: "MIG111",
            rule: "ban-rename-object",
            severity: LintSeverity::Error,
            lock_mode: PgLockMode::AccessExclusive,
            line,
            column,
            message: format!("Renaming column {tbl}.{} -> {} breaks running old replicas during zero-downtime rollout.", old, new),
            suggestion: "Use sylphx-migrate online-plan (add new column, dual-write trigger, batched backfill, cutover, drop old in contract phase).".into(),
        }),
        AlterAction::Rename(new_name) if !is_fresh => push(LintFinding {
            file: None,
            code: "MIG111",
            rule: "ban-rename-object",
            severity: LintSeverity::Error,
            lock_mode: PgLockMode::AccessExclusive,
            line,
            column,
            message: format!("Renaming table {tbl} -> {} breaks active queries on running replicas.", new_name),
            suggestion: "Create the new table/view compatibly and migrate readers/writers before retiring the old name.".into(),
        }),
        AlterAction::Type(col, ..) if !is_fresh => push(LintFinding {
            file: None,
            code: "MIG102",
            rule: "ban-alter-column-type",
            severity: LintSeverity::Error,
            lock_mode: PgLockMode::AccessExclusive,
            line,
            column,
            message: format!("ALTER COLUMN TYPE on {tbl}.{} rewrites the table under ACCESS EXCLUSIVE lock.", col.last().map(|p| p.as_str()).unwrap_or("?")),
            suggestion: "Use sylphx-migrate online-plan to add a shadow column, dual-write, backfill, and swap without locking.".into(),
        }),
        AlterAction::AddConstraint { constraint, not_valid } if !is_fresh => match &constraint.kind {
            ConstraintKind::Primary(_) | ConstraintKind::Unique(_) => push(LintFinding {
                file: None,
                code: "MIG115",
                rule: "require-using-index-constraint",
                severity: LintSeverity::Error,
                lock_mode: PgLockMode::AccessExclusive,
                line,
                column,
                message: format!("ADD PRIMARY KEY / UNIQUE constraint on {tbl} builds an index while holding ACCESS EXCLUSIVE lock."),
                suggestion: "First run CREATE UNIQUE INDEX CONCURRENTLY <idx>, then ALTER TABLE ... ADD CONSTRAINT ... USING INDEX <idx>.".into(),
            }),
            ConstraintKind::Check(_, _) if !not_valid => push(LintFinding {
                file: None,
                code: "MIG103",
                rule: "require-not-valid-constraint",
                severity: LintSeverity::Error,
                lock_mode: PgLockMode::AccessExclusive,
                line,
                column,
                message: format!("ADD CHECK constraint on {tbl} without NOT VALID scans the table under ACCESS EXCLUSIVE lock."),
                suggestion: "Add the constraint with NOT VALID first, then run ALTER TABLE ... VALIDATE CONSTRAINT in a separate migration.".into(),
            }),
            ConstraintKind::Foreign(_, _) if !not_valid => push(LintFinding {
                file: None,
                code: "MIG103",
                rule: "require-not-valid-constraint",
                severity: LintSeverity::Error,
                lock_mode: PgLockMode::ShareRowExclusive,
                line,
                column,
                message: format!("ADD CHECK / FOREIGN KEY on {tbl} without NOT VALID scans the whole table under ACCESS EXCLUSIVE lock."),
                suggestion: "Add NOT VALID, then run ALTER TABLE ... VALIDATE CONSTRAINT in a separate migration.".into(),
            }),
            _ => {}
        },
        AlterAction::SetLogged(_) if !is_fresh => push(LintFinding {
            file: None,
            code: "MIG120",
            rule: "ban-set-logged-unlogged",
            severity: LintSeverity::Error,
            lock_mode: PgLockMode::AccessExclusive,
            line,
            column,
            message: format!("ALTER TABLE {tbl} SET LOGGED/UNLOGGED rewrites the entire table under ACCESS EXCLUSIVE lock."),
            suggestion: "Create a new table with desired persistence and migrate online.".into(),
        }),
        _ => {}
    }
}

pub(super) fn audit_column_types(
    col: &Column,
    line: usize,
    column: usize,
    push: &mut impl FnMut(LintFinding),
) {
    let base = type_base_name(&col.ty);
    match base.as_str() {
        "char" | "character" | "bpchar" => push(LintFinding {
            file: None,
            code: "MIG117",
            rule: "ban-char-field",
            severity: LintSeverity::Warning,
            lock_mode: PgLockMode::None,
            line,
            column,
            message: format!("Column {} uses fixed-length blank-padded {base}.", col.name),
            suggestion: "Prefer text (with an explicit CHECK length constraint if needed).".into(),
        }),
        "timestamp" => push(LintFinding {
            file: None,
            code: "MIG117",
            rule: "prefer-timestamptz",
            severity: LintSeverity::Warning,
            lock_mode: PgLockMode::None,
            line,
            column,
            message: format!("Column {} uses timestamp without time zone.", col.name),
            suggestion: "Prefer timestamptz (timestamp with time zone) to avoid timezone drift."
                .into(),
        }),
        "money" => push(LintFinding {
            file: None,
            code: "MIG117",
            rule: "ban-money-type",
            severity: LintSeverity::Warning,
            lock_mode: PgLockMode::None,
            line,
            column,
            message: format!("Column {} uses locale-dependent money type.", col.name),
            suggestion: "Prefer bigint minor units (cents) or numeric(p, s).".into(),
        }),
        "smallint" | "int2" | "int" | "int4" | "integer" | "serial" | "smallserial"
            if col
                .constraints
                .iter()
                .any(|c| matches!(c.kind, ConstraintKind::Primary(_))) =>
        {
            push(LintFinding {
                file: None,
                code: "MIG117",
                rule: "prefer-bigint-over-int",
                severity: LintSeverity::Warning,
                lock_mode: PgLockMode::None,
                line,
                column,
                message: format!(
                    "Primary key column {} uses 16/32-bit {base}, risking ID exhaustion at scale.",
                    col.name
                ),
                suggestion: "Prefer bigint (or bigint GENERATED ALWAYS AS IDENTITY).".into(),
            })
        }
        _ => {}
    }
}

fn type_base_name(ty: &TypeName) -> String {
    ty.name
        .last()
        .map(|p| p.to_ascii_lowercase())
        .unwrap_or_default()
}

fn expr_is_volatile(expr: &Expr) -> bool {
    let dbg = format!("{expr:?}").to_ascii_lowercase();
    [
        "random",
        "clock_timestamp",
        "timeofday",
        "gen_random_uuid",
        "uuid_generate_v1",
        "uuid_generate_v4",
        "nextval",
        "txid_current",
        "pg_current_xact_id",
    ]
    .iter()
    .any(|f| dbg.contains(f))
}
