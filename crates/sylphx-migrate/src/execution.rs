//! Execution boundaries for validated migrations, without executing any SQL.

use std::num::NonZeroU64;

use sylphx_sql::{
    Statement, StatementSafetySummary,
    ast::Setting,
    ast_ddl::{Ddl, ObjectKind},
    deparse::DdlKind,
};

use crate::concurrent_index::{
    ConcurrentIndex, ConcurrentIndexDeclaration, MAX_QUALIFIED_STATEMENT_TIMEOUT_MS,
};
use crate::filename::VersionMode;
use crate::phase::{PendingPhases, inspect_phase_with_versions, parse_file_with_versions};
use crate::sql_lint::{setting_name, timeout_millis};
use crate::{MigrationFile, MigrationPhase, MigrationPlan, PlanningError, ReleasePhasePolicy};

const LOCK: &str = "lock_timeout";
const STATEMENT: &str = "statement_timeout";
const MAX_PG_TIMEOUT_MS: u64 = i32::MAX as u64;

/// Whether executable SQL requires an explicit transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutionMode {
    /// Run the entire unit in one explicit transaction.
    Transactional,
    /// Run the one statement in autocommit, outside an explicit transaction.
    NonTransactional,
}

/// The phase gate and caller-chosen session timeout ceilings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutionPolicy {
    /// Phase enforcement for files and releases.
    pub phases: ReleasePhasePolicy,
    /// Default and maximum lock timeout, in positive milliseconds.
    pub max_lock_timeout_ms: u64,
    /// Default and maximum statement timeout, in positive milliseconds.
    pub max_statement_timeout_ms: u64,
}

impl Default for ExecutionPolicy {
    fn default() -> Self {
        Self {
            phases: ReleasePhasePolicy::default(),
            max_lock_timeout_ms: 5_000,
            max_statement_timeout_ms: 60_000,
        }
    }
}

/// One planned execution boundary containing original statement text in source order.
///
/// A database adapter must revalidate the plan against current history under its
/// writer lock. Apply both timeouts on an isolated session before executing the
/// unit (and restore them or discard the session afterwards). Match the canonical
/// parser's lexical settings, including standard-conforming strings. Execute each
/// non-transactional statement as a standalone command, not in a transaction
/// or in the same command message as SET or other SQL. Non-transactional units can
/// partially succeed as a file; the adapter must track incomplete history and
/// handle repair before retry, not blindly replay a failed file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionUnit<'a> {
    /// Migration to which the statements belong.
    pub version: NonZeroU64,
    /// Required transaction boundary.
    pub mode: ExecutionMode,
    /// Effective lock timeout, in milliseconds.
    pub lock_timeout_ms: u64,
    /// Effective statement timeout, in milliseconds.
    pub statement_timeout_ms: u64,
    /// Original SQL statements (without terminators), excluding timeout directives.
    /// May contain sensitive SQL literals; do not log this field or the unit.
    pub statements: Vec<&'a str>,
}

/// Plans one file without executing it. This classifies phase, execution mode,
/// and timeout bounds; callers still need catalog and authorization checks.
///
/// Concurrent CREATE/DROP INDEX and CREATE/DROP DATABASE are non-transactional.
/// REINDEX and VACUUM are not admitted by the phase gate.
/// A non-transactional file may contain only non-transactional statements and
/// leading timeout assignments; split other work into a separate file. A
/// transactional file yields one unit; non-transactional work yields one unit
/// per statement, in order.
///
/// Optional leading `SET [LOCAL] lock_timeout` / `SET [LOCAL] statement_timeout`
/// assignments override the defaults (last assignment wins). Every assignment
/// must be a supported positive literal no greater than the respective policy
/// ceiling. These directives become executor metadata, never SQL to replay.
/// RESET, explicit transaction control, and other session commands are rejected.
/// A timeout-only file produces no units and does not affect subsequent files.
pub fn plan_execution_units<'a>(
    file: &'a MigrationFile,
    policy: &ExecutionPolicy,
) -> Result<Vec<ExecutionUnit<'a>>, PlanningError> {
    validate_policy(policy)?;
    let (_, units) = plan_file(file, policy, VersionMode::Strict)?;
    Ok(units)
}

/// Plans all pending files in plan order or refuses the entire release.
/// This reapplies the AST phase gate except for verified historical pins.
/// Files never share execution units or inherit timeouts from each other.
pub fn plan_release_execution<'a>(
    plan: &'a MigrationPlan,
    policy: &ExecutionPolicy,
) -> Result<Vec<ExecutionUnit<'a>>, PlanningError> {
    plan_execution_with_versions(plan, policy, VersionMode::Strict)
}

pub(crate) fn plan_execution_with_versions<'a>(
    plan: &'a MigrationPlan,
    policy: &ExecutionPolicy,
    versions: VersionMode,
) -> Result<Vec<ExecutionUnit<'a>>, PlanningError> {
    validate_policy(policy)?;
    let mut units = Vec::new();
    let mut phases = PendingPhases::default();
    for file in &plan.pending {
        let (phase, file_units) = plan_file(file, policy, versions)?;
        phases.record(file.version, phase);
        units.extend(file_units);
    }
    phases.finish()?;
    Ok(units)
}

fn plan_file<'a>(
    file: &'a MigrationFile,
    policy: &ExecutionPolicy,
    versions: VersionMode,
) -> Result<(Option<MigrationPhase>, Vec<ExecutionUnit<'a>>), PlanningError> {
    if let Some(autocommit) = file.legacy_autocommit() {
        let statements = legacy_sources(file, autocommit)?;
        return Ok((
            crate::phase::reviewed_phase(&file.sql),
            vec![ExecutionUnit {
                version: file.version,
                mode: if autocommit {
                    ExecutionMode::NonTransactional
                } else {
                    ExecutionMode::Transactional
                },
                lock_timeout_ms: policy.max_lock_timeout_ms,
                statement_timeout_ms: policy.max_statement_timeout_ms,
                statements,
            }],
        ));
    }
    let concurrent_decl = ConcurrentIndexDeclaration::parse_leading(&file.sql, file.version)?;
    let statements = parse_file_with_versions(file, versions)?;
    let mut mode = None;
    let mut prefix = 0;
    let mut lock = policy.max_lock_timeout_ms;
    let mut statement_timeout = policy.max_statement_timeout_ms;
    for (index, statement) in statements.iter().enumerate() {
        if let Statement::Setting(Setting::Set(_, name, values)) = statement
            && let Some(name) = setting_name(name)
        {
            if mode.is_some() {
                return Err(PlanningError::InvalidTimeoutPlacement {
                    version: file.version,
                    statement: index + 1,
                });
            }
            let (timeout, max) = if name == LOCK {
                (&mut lock, policy.max_lock_timeout_ms)
            } else {
                (&mut statement_timeout, policy.max_statement_timeout_ms)
            };
            *timeout = timeout_millis(name, values)?;
            check_timeout(Some(file.version), name, *timeout, max)?;
            prefix += 1;
            continue;
        }
        let summary = StatementSafetySummary::inspect(statement);
        let next = if summary.concurrently
            || matches!(
                summary.kind,
                Some(
                    DdlKind::CreateDatabase
                        | DdlKind::Drop(ObjectKind::Database)
                        | DdlKind::CreateTablespace
                        | DdlKind::DropTablespace
                )
            ) {
            ExecutionMode::NonTransactional
        } else {
            ExecutionMode::Transactional
        };
        if mode.is_some_and(|mode| mode != next) {
            return Err(PlanningError::MixedExecutionModes {
                version: file.version,
            });
        }
        mode = Some(next);
    }
    let phase = inspect_phase_with_versions(file, &statements, &policy.phases, versions)?;
    if let Some(decl) = concurrent_decl {
        let valid_target = prefix == 0
            && mode == Some(ExecutionMode::NonTransactional)
            && matches!(
                statements.as_slice(),
                [Statement::Ddl(ddl)]
                    if matches!(
                        ddl.as_ref(),
                        Ddl::Index(idx)
                            if idx.concurrently
                                && ConcurrentIndex::from_ast(idx)
                                    .is_some_and(|parsed| parsed.matches_declaration(&decl))
                    )
            );
        if !valid_target {
            return Err(PlanningError::SafetyGate {
                version: file.version,
                rule: crate::concurrent_index::CONCURRENT_DECL_RULE,
            });
        }
        check_timeout(
            Some(file.version),
            LOCK,
            decl.lock_timeout_ms,
            policy.max_lock_timeout_ms,
        )?;
        let stmt_ceiling = policy
            .max_statement_timeout_ms
            .max(MAX_QUALIFIED_STATEMENT_TIMEOUT_MS);
        check_timeout(
            Some(file.version),
            STATEMENT,
            decl.statement_timeout_ms,
            stmt_ceiling,
        )?;
        lock = decl.lock_timeout_ms;
        statement_timeout = decl.statement_timeout_ms;
    }
    let Some(mode) = mode else {
        return Ok((phase, Vec::new()));
    };
    let mut sources = statement_sources(file, statements.len())?;
    sources.drain(..prefix);
    let unit = |statements| ExecutionUnit {
        version: file.version,
        mode,
        lock_timeout_ms: lock,
        statement_timeout_ms: statement_timeout,
        statements,
    };
    let all_concurrent_index_drops = !statements[prefix..].is_empty()
        && statements[prefix..].iter().all(|stmt| {
            matches!(
                stmt,
                Statement::Ddl(ddl)
                    if matches!(ddl.as_ref(), Ddl::Drop(drop) if drop.kind == ObjectKind::Index)
                        && StatementSafetySummary::inspect(stmt).concurrently
            )
        });
    let units = match mode {
        ExecutionMode::Transactional => vec![unit(sources)],
        ExecutionMode::NonTransactional if all_concurrent_index_drops => vec![unit(sources)],
        ExecutionMode::NonTransactional => sources.into_iter().map(|sql| unit(vec![sql])).collect(),
    };
    Ok((phase, units))
}

/// Returns the declared `statement_timeout_ms` when a migration carries a valid
/// leading `-- migration:concurrent-index-v1` header, or `None` otherwise.
#[must_use]
pub fn declared_concurrent_index_statement_timeout_ms(file: &MigrationFile) -> Option<u64> {
    ConcurrentIndexDeclaration::parse_leading(&file.sql, file.version)
        .ok()
        .flatten()
        .map(|decl| decl.statement_timeout_ms)
}

pub(crate) fn validate_policy(policy: &ExecutionPolicy) -> Result<(), PlanningError> {
    check_timeout(None, LOCK, policy.max_lock_timeout_ms, MAX_PG_TIMEOUT_MS)?;
    check_timeout(
        None,
        STATEMENT,
        policy.max_statement_timeout_ms,
        MAX_PG_TIMEOUT_MS,
    )
}

fn check_timeout(
    version: Option<NonZeroU64>,
    setting: &'static str,
    millis: u64,
    max_ms: u64,
) -> Result<(), PlanningError> {
    if !(1..=max_ms).contains(&millis) {
        return Err(PlanningError::TimeoutOutOfRange {
            version,
            setting,
            millis,
            max_ms,
        });
    }
    Ok(())
}

fn statement_sources(file: &MigrationFile, count: usize) -> Result<Vec<&str>, PlanningError> {
    let sources = lex_sources(file)?;
    if sources.len() != count {
        return Err(PlanningError::StatementBoundaryMismatch {
            version: file.version,
        });
    }
    Ok(sources)
}

// Keep the runner in control of the transaction and ledger receipt. A historical
// BEGIN; ... COMMIT; envelope is redundant inside the runner's transaction.
fn legacy_sources(file: &MigrationFile, autocommit: bool) -> Result<Vec<&str>, PlanningError> {
    let mut sql = lex_sources(file)?;
    if !autocommit
        && sql.first().is_some_and(|s| s.eq_ignore_ascii_case("BEGIN"))
        && sql.last().is_some_and(|s| s.eq_ignore_ascii_case("COMMIT"))
    {
        sql.pop();
        sql.remove(0);
    }
    if sql.is_empty()
        || sql.iter().any(|s| {
            matches!(
                s.split(|c: char| !c.is_ascii_alphabetic())
                    .next()
                    .unwrap_or_default()
                    .to_ascii_uppercase()
                    .as_str(),
                "BEGIN" | "START" | "END" | "COMMIT" | "ROLLBACK" | "ABORT" | "PREPARE"
            )
        })
    {
        return Err(PlanningError::SafetyGate {
            version: file.version,
            rule: "empty legacy migration or unsafe transaction control",
        });
    }
    Ok(sql)
}

fn lex_sources(file: &MigrationFile) -> Result<Vec<&str>, PlanningError> {
    // The parser accepts semicolons only between statements. The shared lexer
    // hides semicolons in strings, quoted identifiers and comments. Split only
    // at token boundaries; never rewrite SQL through the deparser.
    crate::statements::split(&file.sql, |_, body| body).map_err(|_| {
        PlanningError::StatementBoundaryMismatch {
            version: file.version,
        }
    })
}
