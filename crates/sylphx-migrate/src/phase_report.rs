//! Evidence for the same phase decisions used by release planning.
use super::*;
use sylphx_sql::{lexer::tokenize, token::TokenKind};

/// First statement requiring a contract release.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContractStatementEvidence {
    /// PostgreSQL operation, without object names.
    pub kind: &'static str,
    /// One-based source line.
    pub line: usize,
    /// Source bytes, excluding the semicolon.
    pub span: std::ops::Range<usize>,
    /// At most 120 characters, omitting comments and masking string literals.
    pub redacted_excerpt: String,
}

/// Observed phase and independent declaration evidence, including for mixed files.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationPhaseReport {
    /// Contract takes precedence over expand; headers cannot reclassify SQL.
    pub phase: MigrationPhase,
    /// Initial comment header declares contract.
    pub has_contract_phase_header: bool,
    /// At least one action was additive.
    pub has_expand_statements: bool,
    /// Earliest contract operation in source order.
    pub first_contract: Option<ContractStatementEvidence>,
}

/// Check only the initial run of blank and line-comment lines.
#[must_use]
pub fn has_contract_phase_header(sql: &str) -> bool {
    sql.split(['\r', '\n'])
        .map(str::trim_ascii_start)
        .filter(|line| !line.is_empty())
        .map_while(|line| line.strip_prefix("--"))
        .any(|line| {
            line.split_ascii_whitespace()
                .eq(["migrate:phase", "contract"])
        })
}

/// Inspect without enforcing release authorization, header agreement or single-phase files.
pub fn inspect_migration_phase(sql: &str) -> Result<MigrationPhaseReport, MigrateError> {
    let statements = parse_migration_sql(sql)?;
    if statements.is_empty() {
        return Err(MigrateError::EmptySql {
            version: NonZeroU64::MIN,
        });
    }
    let spans = crate::split_sql_statement_spans(sql)?;
    if statements.len() != spans.len() {
        return Err(MigrateError::SqlParse {
            detail: "statement boundary mismatch".into(),
        });
    }
    let (has_expand_statements, first) = scan_phases(&statements)
        .map_err(|statement| MigrateError::UnclassifiedSql { statement })?;
    let first_contract = first.map(|hit| {
        let source = &spans[hit.index];
        ContractStatementEvidence {
            kind: hit.kind,
            line: source.line,
            span: source.span.clone(),
            redacted_excerpt: excerpt(source.sql),
        }
    });
    Ok(MigrationPhaseReport {
        phase: if first_contract.is_some() {
            MigrationPhase::Contract
        } else {
            MigrationPhase::Expand
        },
        has_contract_phase_header: has_contract_phase_header(sql),
        has_expand_statements,
        first_contract,
    })
}

fn excerpt(sql: &str) -> String {
    let Ok(tokens) = tokenize(sql) else {
        return String::new();
    };
    let mut result = String::new();
    let mut end = 0;
    for t in tokens.into_iter().take_while(|t| !t.kind.is_eof()) {
        if t.span.start > end {
            result.push(' ');
        }
        let raw = &sql[t.span.start..t.span.end];
        result.push_str(match t.kind {
            TokenKind::StringLit(_) if raw.starts_with('$') => "$$...$$",
            TokenKind::StringLit(_) | TokenKind::BitStringLit(_) | TokenKind::HexStringLit(_) => {
                "'...'"
            }
            _ => raw,
        });
        end = t.span.end;
    }
    result
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(120)
        .collect()
}

pub(super) fn kind(statement: &Statement) -> &'static str {
    let Statement::Ddl(ddl) = statement else {
        return "SQL";
    };
    match ddl.as_ref() {
        Ddl::Drop(d) => match d.kind {
            ObjectKind::Table => "DROP TABLE",
            ObjectKind::Schema => "DROP SCHEMA",
            ObjectKind::Function => "DROP FUNCTION",
            ObjectKind::Procedure => "DROP PROCEDURE",
            ObjectKind::Routine => "DROP ROUTINE",
            ObjectKind::Policy => "DROP POLICY",
            ObjectKind::Trigger => "DROP TRIGGER",
            ObjectKind::View | ObjectKind::MaterializedView => "DROP VIEW",
            ObjectKind::Index => "DROP INDEX",
            ObjectKind::Sequence => "DROP SEQUENCE",
            ObjectKind::Type => "DROP TYPE",
            ObjectKind::Domain => "DROP DOMAIN",
            ObjectKind::Rule => "DROP RULE",
            ObjectKind::Role => "DROP ROLE",
            _ => "DROP",
        },
        Ddl::DropOwned(..)
        | Ddl::DropCast(..)
        | Ddl::DropDatabase(..)
        | Ddl::DropPublication(..)
        | Ddl::DropCollation(..)
        | Ddl::DropTablespace(..)
        | Ddl::DropOperator(..)
        | Ddl::DropEventTrigger(..)
        | Ddl::DropSubscription { .. }
        | Ddl::DropUserMapping { .. } => "DROP",
        Ddl::Function(f) if f.is_procedure => "CREATE OR REPLACE PROCEDURE",
        Ddl::Function(_) => "CREATE OR REPLACE FUNCTION",
        Ddl::View(..) => "CREATE OR REPLACE VIEW",
        Ddl::Trigger(t) if t.replace => "CREATE OR REPLACE TRIGGER",
        Ddl::Trigger(t) if t.constraint => "CREATE CONSTRAINT TRIGGER",
        Ddl::Trigger(_) => "CREATE TRIGGER",
        Ddl::Rule(..) => "CREATE RULE",
        Ddl::Policy(_) => "CREATE POLICY",
        Ddl::Grant(_) => "REVOKE",
        Ddl::Truncate(..) => "TRUNCATE",
        Ddl::ReassignOwned(..) => "REASSIGN OWNED",
        Ddl::AlterDefaultPrivileges(_) => "ALTER DEFAULT PRIVILEGES",
        Ddl::AlterPolicy(_) => "ALTER POLICY",
        Ddl::AlterFunction(..) => "ALTER FUNCTION",
        Ddl::AlterProcedure(..) => "ALTER PROCEDURE",
        Ddl::AlterRoutine(..) => "ALTER ROUTINE",
        Ddl::Role(_) => "ALTER ROLE",
        Ddl::AlterSequence(_) => "ALTER SEQUENCE",
        Ddl::AlterDomain(..) => "ALTER DOMAIN",
        Ddl::AlterSchema(..) => "ALTER SCHEMA",
        Ddl::AlterDatabase(..) => "ALTER DATABASE",
        Ddl::AlterPublication(..) => "ALTER PUBLICATION",
        Ddl::AlterSubscription(..) => "ALTER SUBSCRIPTION",
        Ddl::AlterViewOwner { .. }
        | Ddl::AlterViewOptions { .. }
        | Ddl::AlterViewColumnDefault { .. }
        | Ddl::AlterViewRenameColumn { .. } => "ALTER VIEW",
        Ddl::AlterIndex(..)
        | Ddl::RenameIndex(..)
        | Ddl::IndexStatistics(..)
        | Ddl::AttachIndexPartition(..)
        | Ddl::AlterIndexColumnSet(..) => "ALTER INDEX",
        Ddl::AlterComposite(..)
        | Ddl::AddEnumValue(..)
        | Ddl::RenameEnumValue(..)
        | Ddl::RenameType(..)
        | Ddl::AlterTypeOwner(..)
        | Ddl::AlterTypeSet(..)
        | Ddl::AlterTypeSchema(..) => "ALTER TYPE",
        Ddl::CreateUserMapping { .. }
        | Ddl::CreateTransform { .. }
        | Ddl::CreateSubscription(..)
        | Ddl::CreateAccessMethod(..)
        | Ddl::CreateEventTrigger(..) => "CREATE",
        _ => "ALTER",
    }
}

pub(super) fn action_kind(action: &AlterAction) -> &'static str {
    match action {
        AlterAction::ValidateConstraint(_) => "VALIDATE CONSTRAINT",
        AlterAction::DropConstraint(..) => "DROP CONSTRAINT",
        AlterAction::DropColumn(..) => "DROP COLUMN",
        AlterAction::AlterConstraint { .. } => "ALTER CONSTRAINT",
        AlterAction::Null(_, true) => "SET NOT NULL",
        AlterAction::Default(..) => "ALTER COLUMN DEFAULT",
        AlterAction::Type(..) => "ALTER COLUMN TYPE",
        AlterAction::AddConstraint { .. } | AlterAction::AddConstraintUsingIndex { .. } => {
            "ADD CONSTRAINT"
        }
        AlterAction::AddColumn(_, c)
            if c.constraints.iter().any(|c| {
                !matches!(
                    c.kind,
                    ConstraintKind::Null(_)
                        | ConstraintKind::NullNoInherit
                        | ConstraintKind::TableNotNull(..)
                        | ConstraintKind::Default(_)
                )
            }) =>
        {
            "ADD COLUMN CONSTRAINT"
        }
        AlterAction::AddColumn(..) => "ADD COLUMN NOT NULL",
        AlterAction::RowSecurity(_) => "ALTER ROW LEVEL SECURITY",
        AlterAction::Rename(..)
        | AlterAction::RenameConstraint(..)
        | AlterAction::RenameColumn(..) => "RENAME",
        AlterAction::Owner(..) => "OWNER TO",
        AlterAction::Schema(..) => "SET SCHEMA",
        AlterAction::SetStorage(..)
        | AlterAction::SetCompression(..)
        | AlterAction::SetStatistics(..)
        | AlterAction::SetExpression(..)
        | AlterAction::DropExpression(..)
        | AlterAction::SetIdentity(..)
        | AlterAction::DropIdentity(..)
        | AlterAction::AddIdentity(..)
        | AlterAction::ColumnOptions(..)
        | AlterAction::ResetColumnOptions(..) => "ALTER COLUMN",
        _ => "ALTER TABLE",
    }
}
