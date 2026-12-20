//! Syntax-only migration linting through the canonical PostgreSQL AST.

use std::num::NonZeroU64;

use sylphx_sql::{
    Statement, StatementSafetySummary,
    ast::Setting,
    ast_ddl::{AlterAction, CreateTable, Ddl, TableElement},
    ast_expr::{Expr, Literal},
    parse_sql,
};

use crate::{
    MigrateError, MigrationFile, MigrationPlan, ReleasePhase, SafetyPolicy, SafetyViolation,
    StatementOp, evaluate_safety_gates,
};

/// Caller-provided conventions for classifying migration SQL.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SqlLintOptions {
    /// Column names that indicate tenant-scoped rows, compared ignoring ASCII case.
    pub tenant_key_columns: Vec<String>,
    /// Unquoted schema name to assume for unqualified tables, folded to ASCII lowercase.
    pub default_schema: String,
}

impl SqlLintOptions {
    /// Uses the supplied tenant-key columns and default schema instead of the defaults.
    #[must_use]
    pub fn new(
        tenant_key_columns: impl Into<Vec<String>>,
        default_schema: impl Into<String>,
    ) -> Self {
        Self {
            tenant_key_columns: tenant_key_columns.into(),
            default_schema: default_schema.into(),
        }
    }
}

impl Default for SqlLintOptions {
    fn default() -> Self {
        Self::new(
            ["org_id", "tenant_id", "project_id"].map(str::to_owned),
            "public",
        )
    }
}

/// The safety evaluation of one pending migration file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileSafetyReport {
    /// Version taken from the migration file.
    pub version: NonZeroU64,
    /// Slug taken from the migration file.
    pub slug: String,
    /// Release phase of the migration file.
    pub phase: ReleasePhase,
    /// Safety violations found in the file, empty if it passes.
    pub violations: Vec<SafetyViolation>,
}

pub(crate) fn has_implicit_columns(table: &CreateTable) -> bool {
    table.partition_of.is_some()
        || table.of_type.is_some()
        || !table.inherits.is_empty()
        || table.elements.iter().any(|element| {
            // Allow only explicit columns and constraints: cloning clauses such as LIKE
            // can synthesize columns that are not explicit Column items.
            #[allow(unreachable_patterns, clippy::match_like_matches_macro)]
            match element {
                TableElement::Column(_) | TableElement::Constraint(_) => false,
                _ => true,
            }
        })
}

/// Classifies SQL in source order, including each action in an ALTER TABLE list.
///
/// Malformed SQL and syntax outside the canonical parser's grammar are errors,
/// not unclassified operations. Query-backed creation and table definitions
/// with implicit columns are refused. Timeout assignments must be nonnegative integer
/// literals or quoted whole-number durations in PostgreSQL units, exactly
/// representable as signed 32-bit milliseconds. Ambiguous text spellings with
/// leading zeroes, defaults, expressions and durations needing rounding are
/// rejected. Resets are treated conservatively as disabling the timeout.
///
/// Relation names use the configured default schema when unqualified. The AST
/// already folds unquoted identifiers; case-sensitive quoted names stay distinct.
/// This is a static check, not a catalog/search-path resolver, transaction or
/// session-state simulator, or an authorization decision.
pub fn classify_sql_statements(
    sql: &str,
    options: &SqlLintOptions,
) -> Result<Vec<StatementOp>, MigrateError> {
    let statements = parse_migration_sql(sql)?;
    let schema = options.default_schema.to_ascii_lowercase();
    let mut ops = Vec::with_capacity(statements.len());
    for (index, statement) in statements.iter().enumerate() {
        let summary = StatementSafetySummary::inspect(statement);
        let canonical = |name: &[String]| canonical_relation(name, &schema);
        match statement {
            Statement::CreateTableAs(_) => {
                return Err(MigrateError::UnclassifiedSql {
                    statement: index + 1,
                });
            }
            Statement::Setting(setting) => ops.extend(classify_setting(setting)?),
            Statement::Ddl(ddl) => match ddl.as_ref() {
                Ddl::Table(table) if has_implicit_columns(table) => {
                    return Err(MigrateError::UnclassifiedSql {
                        statement: index + 1,
                    });
                }
                Ddl::Table(table) => ops.push(StatementOp::CreateTable {
                    name: canonical(&table.name),
                    has_tenant_key: table.elements.iter().any(|element| {
                        matches!(element, TableElement::Column(column) if options
                            .tenant_key_columns.iter().any(|key| key.eq_ignore_ascii_case(&column.name)))
                    }),
                }),
                Ddl::AlterTable(table) => {
                    let name = canonical(&table.name);
                    ops.extend(table.actions.iter().map(|action| alter_action(action, &name)));
                }
                Ddl::Index(_) => ops.push(StatementOp::CreateIndex {
                    concurrent: summary.concurrently,
                }),
                _ if summary.destructive => {
                    // Use the existing destructive marker for DROP and TRUNCATE,
                    // even when there is no more specific operation for the target.
                    ops.extend(summary.targets.iter().map(|target| StatementOp::DropTable {
                        name: if target.object.is_some() && summary.on_relation.is_none() {
                            canonical(target.name)
                        } else {
                            qualified_name(target.name)
                        },
                    }));
                }
                _ => ops.push(StatementOp::OtherDdl),
            },
            _ => ops.push(StatementOp::OtherDdl),
        }
    }
    Ok(ops)
}

pub(crate) fn parse_migration_sql(sql: &str) -> Result<Vec<Statement>, MigrateError> {
    parse_sql(sql).map_err(|error| MigrateError::SqlParse {
        detail: match error.diagnostics().and_then(|d| d.position) {
            Some(position) => format!("{error} at character {position}"),
            None => error.to_string(),
        },
    })
}

fn alter_action(action: &AlterAction, name: &str) -> StatementOp {
    match action {
        AlterAction::RowSecurity("ENABLE") => {
            StatementOp::EnableRowLevelSecurity { table: name.into() }
        }
        AlterAction::DropColumn(_, column, _) => StatementOp::DropColumn {
            table: name.into(),
            column: column.clone(),
        },
        AlterAction::DropConstraint(..) | AlterAction::DetachPartition(..) => {
            StatementOp::DropTable { name: name.into() }
        }
        AlterAction::Type(column, ..) => StatementOp::AlterColumnType {
            table: name.into(),
            column: column[0].clone(),
        },
        AlterAction::Trigger(..)
        | AlterAction::Rule(..)
        | AlterAction::OfType(_)
        | AlterAction::NotOf
        | AlterAction::SetWithoutOids
        | AlterAction::RowSecurity(_)
        | AlterAction::AddColumn(..)
        | AlterAction::AddConstraint { .. }
        | AlterAction::ValidateConstraint(_)
        | AlterAction::AlterConstraint { .. }
        | AlterAction::RenameConstraint(..)
        | AlterAction::RenameColumn(..)
        | AlterAction::Rename(_)
        | AlterAction::Schema(_)
        | AlterAction::SetTablespace(_)
        | AlterAction::SetAccessMethod(_)
        | AlterAction::Null(..)
        | AlterAction::Default(..)
        | AlterAction::Owner(_)
        | AlterAction::Inherit(..)
        | AlterAction::AttachPartition(..)
        | AlterAction::AddIdentity(..)
        | AlterAction::SetIdentity(..)
        | AlterAction::AddConstraintUsingIndex { .. }
        | AlterAction::DropIdentity(..)
        | AlterAction::DropExpression(..)
        | AlterAction::SetExpression(..)
        | AlterAction::SetStorage(..)
        | AlterAction::SetCompression(..)
        | AlterAction::SetStatistics(..)
        | AlterAction::ColumnOptions(..)
        | AlterAction::ResetColumnOptions(..)
        | AlterAction::GenericOptions(..)
        | AlterAction::ColumnGenericOptions(..)
        | AlterAction::ClusterIndex(_)
        | AlterAction::ReplicaIdentity(_)
        | AlterAction::SetLogged(_)
        | AlterAction::StorageOptions { .. } => StatementOp::OtherDdl,
    }
}

fn canonical_relation(name: &[String], default_schema: &str) -> String {
    if let [table] = name {
        format!("{}.{}", identifier(default_schema), identifier(table))
    } else {
        qualified_name(name)
    }
}

fn qualified_name(name: &[String]) -> String {
    name.iter()
        .map(|part| identifier(part))
        .collect::<Vec<_>>()
        .join(".")
}

fn identifier(part: &str) -> String {
    // Delimit unusual decoded identifiers so that embedded dots cannot make
    // distinct names compare equal (e.g. a."b.c" versus "a.b".c).
    if !part.is_empty()
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
    {
        part.to_owned()
    } else {
        format!("\"{}\"", part.replace('"', "\"\""))
    }
}

fn classify_setting(setting: &Setting) -> Result<Vec<StatementOp>, MigrateError> {
    const LOCK: &str = "lock_timeout";
    const STATEMENT: &str = "statement_timeout";

    let op = match setting {
        Setting::Set(_, name, values) => match setting_name(name) {
            Some(LOCK) => StatementOp::SetLockTimeout {
                millis: timeout_millis(LOCK, values)?,
            },
            Some(STATEMENT) => StatementOp::SetStatementTimeout {
                millis: timeout_millis(STATEMENT, values)?,
            },
            _ => StatementOp::OtherDdl,
        },
        Setting::Reset(None) => {
            return Ok(vec![
                StatementOp::SetLockTimeout { millis: 0 },
                StatementOp::SetStatementTimeout { millis: 0 },
            ]);
        }
        Setting::Reset(Some(name)) => match setting_name(name) {
            Some(LOCK) => StatementOp::SetLockTimeout { millis: 0 },
            Some(STATEMENT) => StatementOp::SetStatementTimeout { millis: 0 },
            _ => StatementOp::OtherDdl,
        },
        Setting::Show(_) | Setting::SetConstraints(..) => StatementOp::OtherDdl,
    };
    Ok(vec![op])
}

pub(crate) fn setting_name(name: &[String]) -> Option<&'static str> {
    let [name] = name else { return None };
    ["lock_timeout", "statement_timeout"]
        .into_iter()
        .find(|candidate| name.eq_ignore_ascii_case(candidate))
}

pub(crate) fn timeout_millis(setting: &str, values: &[Expr]) -> Result<u64, MigrateError> {
    let millis = match values {
        [Expr::Literal(Literal::Integer(n))] => n.parse().ok(),
        [Expr::Literal(Literal::Text(text))] => duration_millis(text),
        _ => None,
    };
    millis
        .filter(|&ms| ms <= i32::MAX as u64)
        .ok_or_else(|| MigrateError::InvalidSqlSetting {
            setting: setting.into(),
            detail: "expected one nonnegative duration literal in integer milliseconds".into(),
        })
}

fn duration_millis(text: &str) -> Option<u64> {
    let text = text.trim_ascii();
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    let (number, unit) = text.split_at(digits);
    // PostgreSQL interprets a leading zero in a string-valued GUC as octal.
    if number.len() > 1 && number.starts_with('0') {
        return None;
    }
    let value: u64 = number.parse().ok()?;
    let multiplier = match unit.trim_ascii_start() {
        "" | "ms" => 1,
        "us" if value.is_multiple_of(1_000) => return Some(value / 1_000),
        "s" => 1_000,
        "min" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return None,
    };
    value.checked_mul(multiplier)
}

/// Classifies SQL and applies the configured gates for the given release phase.
pub fn lint_migration_sql(
    phase: ReleasePhase,
    sql: &str,
    policy: &SafetyPolicy,
    options: &SqlLintOptions,
) -> Result<Vec<SafetyViolation>, MigrateError> {
    let ops = classify_sql_statements(sql, options)?;
    Ok(evaluate_safety_gates(phase, &ops, policy))
}

/// Lints a migration using its validated release phase and SQL text.
pub fn lint_migration_file(
    file: &MigrationFile,
    policy: &SafetyPolicy,
    options: &SqlLintOptions,
) -> Result<Vec<SafetyViolation>, MigrateError> {
    file.validate()?;
    lint_migration_sql(file.phase, &file.sql, policy, options)
}

/// Returns a report for each pending file in plan order, even for files with no violations.
/// Already-applied revisions are not linted. A classification error rejects the whole plan.
pub fn lint_migration_plan(
    plan: &MigrationPlan,
    policy: &SafetyPolicy,
    options: &SqlLintOptions,
) -> Result<Vec<FileSafetyReport>, MigrateError> {
    plan.pending
        .iter()
        .map(|file| {
            Ok(FileSafetyReport {
                version: file.version,
                slug: file.slug.clone(),
                phase: file.phase,
                violations: lint_migration_file(file, policy, options)?,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_table_inheritance() {
        assert_eq!(
            classify_sql_statements(
                "CREATE TABLE child PARTITION OF parent DEFAULT",
                &SqlLintOptions::default()
            ),
            Err(MigrateError::UnclassifiedSql { statement: 1 }),
        );
        for persistence in ["", "TEMP ", "UNLOGGED "] {
            for columns in ["id bigint", "id bigint, org_id bigint"] {
                let sql = format!("CREATE {persistence}TABLE child ({columns}) INHERITS (parent);");
                assert_eq!(
                    classify_sql_statements(&sql, &SqlLintOptions::default()),
                    Err(MigrateError::UnclassifiedSql { statement: 1 }),
                    "{sql}",
                );
            }
        }
    }
}
