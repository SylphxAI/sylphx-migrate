//! Versioned SQL migration boundary, separate from data backfills.

#![forbid(unsafe_code)]

mod admission;
pub use admission::{
    AdmissionDiagnostic, AdmissionOptions, AdmissionReport, ApprovalDirectiveSpec,
    FunctionGrantEvidence, ReservedSchemaRule, StatementApproval, inspect_admission,
};
mod baseline;
mod data_migrate;
mod snapshot;
pub use baseline::{BaselineEntryView, BaselineFinding, LegacyLintBaseline};
pub use snapshot::{IncompleteIndexState, LedgerEntry, LedgerSnapshot};
pub use statements::{SqlStatementSpan, split_sql_statement_spans};
pub mod cdc;
mod checksum;
mod concurrent_index;
mod declarative;
mod dialect;
pub mod directory;
mod error;
mod execution;
mod filename;
mod json;
mod ledger;
mod legacy;
mod legacy_sha256;
mod live_error;
mod mcp;
mod memory;
mod online_ddl;
mod pg_wire;
mod phase;
mod planning_error;
mod policy;
mod preflight;
pub use preflight::PreflightReport;
mod legacy_drizzle_prisma;
mod legacy_importers;
mod mcp_server;
mod reconcile;
mod release_safety;
mod runner;
mod runner_self_heal;
mod runtime_roles;
mod shadow_proof;
mod sql_lint;
mod squawk_lint;
mod statements;

use std::num::NonZeroU64;

/// Stable lint error for SQL that cannot be read as UTF-8 or safely tokenized.
pub const SQL_LEX_ERROR: &str = admission::LEX;

pub use cdc::{CdcConfig, CdcEndpoint, CdcStats, CdcStep, PgLogicalFollower, TruncateScope};
pub use checksum::{ContentHash, ContentHasher};
pub use declarative::{
    ColumnDef, ColumnType, ConstraintDef, ConstraintKindDef, DiffOp, DiffPhase, EnumDef, IndexDef,
    IndexKeyDef, PlannedDiffOp, PolicyDef, QualifiedName, SchemaDiffPlan, SchemaModel, SequenceDef,
    TableDef, ViewDef, diff_schema, parse_schema_dir, parse_schema_sql,
    parse_schema_sql_with_options,
};
pub use dialect::{
    DatabaseDialect, DialectKind, LockClassification, LockRisk, MysqlDialect, PostgresDialect,
    RenderedStatement, ShadowDriver, ShadowDriverError, ShadowQueryResult, ShadowSession,
    SqliteDialect, dialect_for,
};
pub use error::MigrateError;
pub use execution::{
    ExecutionMode, ExecutionPolicy, ExecutionUnit, declared_concurrent_index_statement_timeout_ms,
    plan_execution_units, plan_release_execution,
};
pub use filename::ReleasePhase as MigrationPhase;
pub use filename::{MigrationFile, ReleasePhase};
pub use json::JsonValue;
pub use legacy::{
    AtlasRevisionInfo, LegacyDigestMismatch, LegacyDigestVerifier, LegacyTable,
    LegacyTakeoverReport,
};
pub use live_error::{DatabaseError, LiveMigrateError};
pub use mcp::{McpToolDefinition, mcp_tools, mcp_tools_json, render_mcp_tools_json};
pub use memory::{MemoryMigrator, WriterToken};
pub use online_ddl::{
    OnlineDdlConfig, OnlineDdlError, OnlineDdlExecutor, OnlineDdlOp, OnlineDdlPlan,
    OnlineDdlReport, OnlineDdlStage, OnlineDdlStep, compile_diff_online_plans,
    compile_online_ddl_plan,
};
pub use pg_wire::LiveTransport;
pub use phase::{
    ContractStatementEvidence, MigrationPhaseReport, ReleasePhasePolicy, classify_migration_phase,
    classify_release_phase, has_contract_phase_header, inspect_migration_phase, reviewed_phase,
};
pub use planning_error::PlanningError;
pub use policy::{SafetyPolicy, SafetyViolation, StatementOp, evaluate_safety_gates};
pub use reconcile::{
    HistoryOrigin, MigrationPlan, RecordedRevision, plan_migrations, plan_migrations_with_phases,
};
pub use release_safety::ReleaseSafety;
pub use runner::{LiveExecutionReport, LiveMigrator};
pub use runtime_roles::{ExecutionRoles, RuntimeRoles};
pub use shadow_proof::{
    DatadShadowDriver, DatadSubprocessDriver, MigrationProofReceipt, ProveTarget,
    ShadowProbeResult, ShadowProofError, ShadowProveRequest, ShadowUnitProof, WireShadowDriver,
    prove_migration_on_datad, prove_migration_on_datad_binary, prove_migration_on_shadow,
    prove_migration_on_wire, split_sql_statements,
};
pub use sql_lint::{
    FileSafetyReport, SqlLintOptions, classify_sql_statements, lint_migration_file,
    lint_migration_plan, lint_migration_sql,
};

#[cfg(test)]
mod tests;

/// An ordered schema change from the caller's migration set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Migration<'a> {
    /// Immutable migration version.
    pub version: NonZeroU64,
    /// SQL recorded at this version.
    pub sql: &'a str,
}

/// The recorded result of a successful migration attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Schema change and history were committed together.
    Applied,
    /// This version is already recorded with the same content.
    Unchanged,
}

/// Applies SQL and writes the migration history under a single-writer guard.
pub trait Migrator {
    /// Failure, including an existing version with different content.
    type Error;

    /// Applies the version once; unreadable or inconsistent history must fail closed.
    fn apply(&mut self, migration: Migration<'_>) -> Result<Outcome, Self::Error>;
}

pub use legacy_importers::{
    DrizzleRevisionRow, ImportPreviewReport, ImportedMigration, PrismaRevisionRow,
    export_canonical_dir, load_drizzle_dir, load_prisma_dir, verify_drizzle_revisions,
    verify_prisma_revisions,
};
pub use mcp_server::{handle_jsonrpc_message, serve_mcp_stdio};
pub use squawk_lint::{
    AuditOptions, LintFinding, LintReport, LintSeverity, PgLockMode, audit_migration_dir,
    audit_migration_sql,
};
