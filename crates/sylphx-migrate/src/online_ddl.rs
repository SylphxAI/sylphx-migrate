//! Resumable zero-downtime Online DDL state machine:
//! `ExpandShadow -> DualWrite -> ChunkedBackfill -> Validate -> AtomicSwap -> ContractCleanup`.

use std::{fmt, net::SocketAddr, time::Duration};

mod backfill;
mod transaction;
use backfill::{abort_job, execute_backfill_batches};
use transaction::run_transaction;

use sylphx_pgwire::TxStatus::{Idle, InTransaction};

use crate::{
    LiveMigrateError, LiveTransport,
    declarative::{
        ColumnType, ConstraintKindDef, DiffOp, QualifiedName, SchemaDiffPlan, SchemaModel, TableDef,
    },
    dialect::{DatabaseDialect, PostgresDialect, render_constraint_kind},
    json::{JsonValue, insert, sha256_hex},
    ledger::{SCHEMA, Writer},
    pg_wire::Connection,
    runner::install_timeouts,
};

const JOBS_TABLE: &str = "_sylphx_migrate.online_ddl_jobs";

/// Durable execution stage in `_sylphx_migrate.online_ddl_jobs`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum OnlineDdlStage {
    /// Stage 1: Add shadow column or `NOT VALID` constraint under a brief lock bounded by `lock_timeout_ms`, committing separately from backfill.
    ExpandShadow,
    /// Stage 2: Install dual-write triggers to keep old and shadow columns synchronized.
    DualWrite,
    /// Stage 3: Backfill historical rows in bounded primary-key batches with throttling.
    ChunkedBackfill,
    /// Stage 4: Validate backfill completeness and/or `VALIDATE CONSTRAINT`.
    Validate,
    /// Stage 5: Acquire brief bounded `ACCESS EXCLUSIVE` lock, swap columns, drop triggers.
    AtomicSwap,
    /// Stage 6: Drop trigger functions and retired column/constraint.
    ContractCleanup,
    /// Terminal stage: online DDL finished cleanly.
    Completed,
    /// Terminal stage: cleanly aborted before `AtomicSwap`.
    Aborted,
}

impl OnlineDdlStage {
    /// Canonical database storage tag for this stage.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExpandShadow => "expand_shadow",
            Self::DualWrite => "dual_write",
            Self::ChunkedBackfill => "chunked_backfill",
            Self::Validate => "validate",
            Self::AtomicSwap => "atomic_swap",
            Self::ContractCleanup => "contract_cleanup",
            Self::Completed => "completed",
            Self::Aborted => "aborted",
        }
    }

    /// Parses a persisted stage name from `_sylphx_migrate.online_ddl_jobs`.
    pub fn parse(raw: &str) -> Result<Self, OnlineDdlError> {
        match raw {
            "expand_shadow" => Ok(Self::ExpandShadow),
            "dual_write" => Ok(Self::DualWrite),
            "chunked_backfill" => Ok(Self::ChunkedBackfill),
            "validate" => Ok(Self::Validate),
            "atomic_swap" => Ok(Self::AtomicSwap),
            "contract_cleanup" => Ok(Self::ContractCleanup),
            "completed" => Ok(Self::Completed),
            "aborted" => Ok(Self::Aborted),
            _ => Err(OnlineDdlError::CorruptJobState {
                detail: format!("unknown stage {raw:?}"),
            }),
        }
    }

    /// Returns true if an abort is still safe (strictly before `AtomicSwap`).
    #[must_use]
    pub const fn is_abortable(self) -> bool {
        matches!(
            self,
            Self::ExpandShadow | Self::DualWrite | Self::ChunkedBackfill | Self::Validate
        )
    }
}

impl fmt::Display for OnlineDdlStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Breaking schema operation compiled into a zero-downtime [`OnlineDdlPlan`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OnlineDdlOp {
    /// Change a column's type via shadow column + dual-write + chunked backfill + atomic swap.
    AlterColumnType {
        /// Target column name.
        column: String,
        /// Previous type.
        from_type: ColumnType,
        /// Desired new type.
        to_type: ColumnType,
        /// Optional SQL expression referencing the column (`CAST(col AS ...)` by default).
        using_expr: Option<String>,
        /// Whether the target column is `NOT NULL`.
        not_null: bool,
    },
    /// Rename a column without breaking old/new application versions concurrently.
    RenameColumn {
        /// Existing column name.
        old_name: String,
        /// Desired new column name.
        new_name: String,
        /// Column type.
        column_type: ColumnType,
        /// Whether the column is `NOT NULL`.
        not_null: bool,
    },
    /// Enforce `NOT NULL` with optional backfill expression for existing `NULL` rows.
    SetNotNull {
        /// Target column name.
        column: String,
        /// Column type.
        column_type: ColumnType,
        /// Optional SQL expression used to backfill existing `NULL` values (e.g. `'unknown'`, `0`).
        backfill_expr: Option<String>,
    },
    /// Stage and validate a `CHECK` or `FOREIGN KEY` constraint online (`NOT VALID` -> `VALIDATE`).
    AddConstraint {
        /// Constraint name.
        constraint_name: String,
        /// Constraint body SQL after `CONSTRAINT <name>` (e.g. `CHECK (amount >= 0)`).
        definition_sql: String,
    },
}

impl OnlineDdlOp {
    /// Stable operation kind tag stored in `_sylphx_migrate.online_ddl_jobs`.
    #[must_use]
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::AlterColumnType { .. } => "alter_column_type",
            Self::RenameColumn { .. } => "rename_column",
            Self::SetNotNull { .. } => "set_not_null",
            Self::AddConstraint { .. } => "add_constraint",
        }
    }
}

/// Tuning and bounded timeout controls for online DDL execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OnlineDdlConfig {
    /// Number of rows backfilled per batch transaction.
    pub batch_size: usize,
    /// Inter-batch sleep throttle in milliseconds (`0` disables sleeping).
    pub throttle_ms: u64,
    /// Bounded PostgreSQL `lock_timeout` in milliseconds.
    pub lock_timeout_ms: u64,
    /// Bounded PostgreSQL `statement_timeout` in milliseconds.
    pub statement_timeout_ms: u64,
    /// Whether `ContractCleanup` drops the retired column/constraint automatically.
    pub drop_retired_on_contract: bool,
}

impl Default for OnlineDdlConfig {
    fn default() -> Self {
        Self {
            batch_size: 1_000,
            throttle_ms: 10,
            lock_timeout_ms: 2_000,
            statement_timeout_ms: 30_000,
            drop_retired_on_contract: true,
        }
    }
}

/// One compiled stage inside an [`OnlineDdlPlan`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OnlineDdlStep {
    /// State machine stage.
    pub stage: OnlineDdlStage,
    /// Human-readable description of this stage.
    pub description: String,
    /// Whether this stage commits inside a single transaction.
    pub transactional: bool,
    /// SQL statements executed in this stage.
    pub sql: Vec<String>,
    /// Bounded lock timeout in milliseconds.
    pub lock_timeout_ms: u64,
    /// Bounded statement timeout in milliseconds.
    pub statement_timeout_ms: u64,
}

impl OnlineDdlStep {
    /// Converts this stage into a canonical JSON object.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        insert(&mut obj, "stage", self.stage.as_str());
        insert(&mut obj, "description", self.description.as_str());
        insert(&mut obj, "transactional", self.transactional);
        insert(&mut obj, "sql", self.sql.clone());
        insert(&mut obj, "lock_timeout_ms", self.lock_timeout_ms);
        insert(&mut obj, "statement_timeout_ms", self.statement_timeout_ms);
        JsonValue::Object(obj)
    }
}

/// Compiled, durable, resumable plan for a single zero-downtime breaking schema migration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OnlineDdlPlan {
    /// Deterministic identifier (`sm_<hex12>`).
    pub job_id: String,
    /// Target qualified table name.
    pub table: QualifiedName,
    /// Primary key column name (if single-column PK), otherwise `None` (uses `ctid`).
    pub primary_key_column: Option<String>,
    /// Whether the single primary key column uses integer comparison in keyset cursors.
    pub pk_is_integer: bool,
    /// Compiled breaking operation.
    pub operation: OnlineDdlOp,
    /// Batch, throttle, and timeout configuration.
    pub config: OnlineDdlConfig,
    /// Shadow/target column name (for `AlterColumnType` / `RenameColumn`).
    pub shadow_column: Option<String>,
    /// Retired column or temporary constraint name cleaned up during `ContractCleanup`.
    pub retired_artifact: Option<String>,
    /// Trigger names created during `DualWrite` (`[insert_trigger, update_trigger]`).
    pub trigger_names: Vec<String>,
    /// Trigger function names created during `DualWrite`.
    pub function_names: Vec<String>,
    /// Deterministic SHA-256 digest of the compiled plan.
    pub plan_digest: String,
    /// Ordered 6-stage state machine steps.
    pub steps: Vec<OnlineDdlStep>,
}

impl OnlineDdlPlan {
    /// Read-only preflight against a supplied schema snapshot. No connection or ledger writes.
    pub fn validate_schema(&self, schema: &SchemaModel) -> Result<(), OnlineDdlError> {
        let table = schema.tables.get(&self.table).ok_or_else(|| {
            OnlineDdlError::InvalidOperation(format!("missing table {}", self.table))
        })?;
        let expected = compile_online_ddl_plan(table, self.operation.clone(), self.config)?;
        if self != &expected {
            return Err(OnlineDdlError::InvalidOperation(
                "plan differs from schema compilation".into(),
            ));
        }
        Ok(())
    }

    fn validate_guards(&self) -> Result<(), OnlineDdlError> {
        validate_config(self.config)?;
        for step in &self.steps {
            if step.lock_timeout_ms != self.config.lock_timeout_ms
                || step.statement_timeout_ms != self.config.statement_timeout_ms
            {
                return Err(OnlineDdlError::InvalidConfig(
                    "stage timeouts differ from plan",
                ));
            }
        }
        Ok(())
    }

    /// Renders all 6 stages into an annotated plain-SQL execution script.
    #[must_use]
    pub fn to_sql_script(&self) -> String {
        let mut lines = vec![format!(
            "-- sylphx-migrate online-ddl job={} table={} op={} batch_size={} throttle_ms={}",
            self.job_id,
            self.table,
            self.operation.kind_str(),
            self.config.batch_size,
            self.config.throttle_ms
        )];
        for step in &self.steps {
            lines.push(format!(
                "-- [stage={}] (lock_timeout={}ms, statement_timeout={}ms) {}",
                step.stage, step.lock_timeout_ms, step.statement_timeout_ms, step.description
            ));
            if step.sql.is_empty() {
                continue;
            }
            lines.push("BEGIN;".into());
            lines.push(format!(
                "SET LOCAL lock_timeout = '{}ms';",
                step.lock_timeout_ms
            ));
            lines.push(format!(
                "SET LOCAL statement_timeout = '{}ms';",
                step.statement_timeout_ms
            ));
            if let Some(lock) = stage_lock(&self.table, step) {
                lines.push(format!("{lock};"));
            }
            for stmt in &step.sql {
                lines.push(format!("{stmt};"));
            }
            lines.push("COMMIT;".into());
        }
        lines.join("\n")
    }

    /// Serializes this compiled plan into canonical JSON.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        insert(&mut obj, "job_id", self.job_id.as_str());
        insert(&mut obj, "table", self.table.to_string());
        insert(&mut obj, "operation_kind", self.operation.kind_str());
        insert(&mut obj, "plan_digest", self.plan_digest.as_str());
        insert(&mut obj, "batch_size", self.config.batch_size);
        insert(&mut obj, "throttle_ms", self.config.throttle_ms);
        insert(&mut obj, "lock_timeout_ms", self.config.lock_timeout_ms);
        insert(
            &mut obj,
            "statement_timeout_ms",
            self.config.statement_timeout_ms,
        );
        insert(
            &mut obj,
            "steps",
            self.steps
                .iter()
                .map(OnlineDdlStep::to_json_value)
                .collect::<Vec<_>>(),
        );
        JsonValue::Object(obj)
    }
}

/// Errors emitted while compiling or executing an [`OnlineDdlPlan`].
#[derive(Debug)]
pub enum OnlineDdlError {
    /// Invalid configuration (e.g. zero batch size or zero timeout).
    InvalidConfig(&'static str),
    /// Requested column or constraint does not exist or cannot be compiled safely.
    InvalidOperation(String),
    /// Persisted job state in `_sylphx_migrate.online_ddl_jobs` is corrupt or drifted.
    CorruptJobState {
        /// Diagnostic detail.
        detail: String,
    },
    /// Job cannot be aborted because cutover (`AtomicSwap`) has already started or completed.
    AbortPastCutover {
        /// Current persisted stage.
        stage: OnlineDdlStage,
    },
    /// Underlying live wire or database error.
    Live(LiveMigrateError),
}

impl fmt::Display for OnlineDdlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid online DDL config: {msg}"),
            Self::InvalidOperation(msg) => write!(f, "invalid online DDL operation: {msg}"),
            Self::CorruptJobState { detail } => write!(f, "corrupt online DDL job state: {detail}"),
            Self::AbortPastCutover { stage } => {
                write!(
                    f,
                    "cannot abort online DDL job at stage {stage}; cutover already occurred"
                )
            }
            Self::Live(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for OnlineDdlError {}

impl From<LiveMigrateError> for OnlineDdlError {
    fn from(value: LiveMigrateError) -> Self {
        Self::Live(value)
    }
}

/// Summary report returned after executing or resuming an [`OnlineDdlPlan`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OnlineDdlReport {
    /// Job identifier in `_sylphx_migrate.online_ddl_jobs`.
    pub job_id: String,
    /// Stage recorded prior to this execution (`None` for a fresh job).
    pub resumed_from_stage: Option<OnlineDdlStage>,
    /// Stage reached after this execution.
    pub final_stage: OnlineDdlStage,
    /// Cumulative rows backfilled across initial + resumed executions.
    pub rows_backfilled: u64,
    /// Number of backfill batches executed during this call.
    pub batches_executed: usize,
    /// Whether the job ended in `Aborted`.
    pub aborted: bool,
}

fn validate_config(config: OnlineDdlConfig) -> Result<(), OnlineDdlError> {
    if config.batch_size == 0 || config.batch_size > 100_000 {
        return Err(OnlineDdlError::InvalidConfig(
            "batch_size must be in 1..=100000",
        ));
    }
    if config.throttle_ms > 60_000 {
        return Err(OnlineDdlError::InvalidConfig(
            "throttle_ms must be in 0..=60000",
        ));
    }
    if config.lock_timeout_ms == 0 || config.lock_timeout_ms > 5_000 {
        return Err(OnlineDdlError::InvalidConfig(
            "lock_timeout_ms must be in 1..=5000",
        ));
    }
    if config.statement_timeout_ms <= config.lock_timeout_ms
        || config.statement_timeout_ms > i32::MAX as u64
    {
        return Err(OnlineDdlError::InvalidConfig(
            "statement_timeout_ms must exceed lock_timeout_ms and fit int32",
        ));
    }
    Ok(())
}

/// Compiles one breaking schema operation into a durable 6-stage [`OnlineDdlPlan`].
pub fn compile_online_ddl_plan(
    table: &TableDef,
    operation: OnlineDdlOp,
    config: OnlineDdlConfig,
) -> Result<OnlineDdlPlan, OnlineDdlError> {
    validate_config(config)?;
    let source = match &operation {
        OnlineDdlOp::AlterColumnType {
            column, from_type, ..
        } => Some((column, from_type)),
        OnlineDdlOp::RenameColumn {
            old_name,
            column_type,
            ..
        } => Some((old_name, column_type)),
        OnlineDdlOp::SetNotNull {
            column,
            column_type,
            ..
        } => Some((column, column_type)),
        OnlineDdlOp::AddConstraint {
            constraint_name, ..
        } => {
            if table.constraints.contains_key(constraint_name) {
                return Err(OnlineDdlError::InvalidOperation(format!(
                    "constraint {constraint_name} already exists"
                )));
            }
            None
        }
    };
    if let Some((name, ty)) = source
        && table
            .column(name)
            .is_none_or(|c| c.ty.canonical != ty.canonical)
    {
        return Err(OnlineDdlError::InvalidOperation(format!(
            "missing or changed source column {name} on {}",
            table.name
        )));
    }
    let pg = PostgresDialect;
    let qtable = pg.qualify(&table.name);
    let pk_cols = table.primary_key_columns();
    let (primary_key_column, pk_is_integer) = if pk_cols.len() == 1 {
        let pk = pk_cols[0].clone();
        let is_int = table.column(&pk).is_some_and(|c| {
            matches!(
                c.ty.canonical.as_str(),
                "integer" | "bigint" | "smallint" | "serial" | "bigserial" | "smallserial"
            )
        });
        (Some(pk), is_int)
    } else {
        (None, false)
    };

    let seed = format!(
        "{}:{}:{}",
        table.name,
        operation.kind_str(),
        match &operation {
            OnlineDdlOp::AlterColumnType {
                column, to_type, ..
            } => format!("{column}->{}", to_type.canonical_sql()),
            OnlineDdlOp::RenameColumn {
                old_name, new_name, ..
            } => format!("{old_name}->{new_name}"),
            OnlineDdlOp::SetNotNull { column, .. } => format!("nn:{column}"),
            OnlineDdlOp::AddConstraint {
                constraint_name, ..
            } => format!("ck:{constraint_name}"),
        }
    );
    let hash = sha256_hex(seed.as_bytes());
    let short = &hash[..12];
    let job_id = format!("sm_{short}");
    let fn_ins = format!("_sm_dw_{short}_ins");
    let fn_upd = format!("_sm_dw_{short}_upd");
    let trg_ins = format!("_sm_trg_{short}_ins");
    let trg_upd = format!("_sm_trg_{short}_upd");

    let mut steps = Vec::new();
    let mut push_step = |stage, description, sql| {
        steps.push(OnlineDdlStep {
            stage,
            description,
            transactional: stage != OnlineDdlStage::ChunkedBackfill,
            sql,
            lock_timeout_ms: config.lock_timeout_ms,
            statement_timeout_ms: config.statement_timeout_ms,
        });
    };
    let mut shadow_column = None;
    let retired_artifact;
    let mut trigger_names = Vec::new();
    let mut function_names = Vec::new();

    match &operation {
        OnlineDdlOp::AlterColumnType {
            column,
            from_type: _,
            to_type,
            using_expr,
            not_null,
        } => {
            let shadow = format!("_sm_shadow_{column}");
            let retired = format!("_sm_retired_{column}");
            let target_sql_type = pg.map_type(to_type);
            let qcol = pg.quote_ident(column);
            let qshadow = pg.quote_ident(&shadow);
            let qretired = pg.quote_ident(&retired);
            let expr_table = using_expr
                .clone()
                .unwrap_or_else(|| format!("CAST({qcol} AS {target_sql_type})"));
            let expr_new = using_expr
                .as_ref()
                .map(|e| rewrite_col_prefix(e, column, "NEW"))
                .unwrap_or_else(|| format!("CAST(NEW.{qcol} AS {target_sql_type})"));

            shadow_column = Some(shadow.clone());
            retired_artifact = Some(retired.clone());
            trigger_names = vec![trg_ins.clone(), trg_upd.clone()];
            function_names = vec![fn_ins.clone(), fn_upd.clone()];

            push_step(
                OnlineDdlStage::ExpandShadow,
                format!("add nullable shadow column {shadow} ({target_sql_type})"),
                vec![format!(
                    "ALTER TABLE {qtable} ADD COLUMN IF NOT EXISTS {qshadow} {target_sql_type}"
                )],
            );
            push_step(
                OnlineDdlStage::DualWrite,
                format!("install BEFORE INSERT/UPDATE dual-write triggers {column} -> {shadow}"),
                vec![
                    format!(
                        "CREATE OR REPLACE FUNCTION {fn_ins}() RETURNS trigger LANGUAGE plpgsql AS $$\nBEGIN\n  IF NEW.{qshadow} IS NULL AND NEW.{qcol} IS NOT NULL THEN\n    NEW.{qshadow} := {expr_new};\n  END IF;\n  RETURN NEW;\nEND\n$$"
                    ),
                    format!(
                        "CREATE OR REPLACE FUNCTION {fn_upd}() RETURNS trigger LANGUAGE plpgsql AS $$\nBEGIN\n  IF NEW.{qshadow} IS NOT DISTINCT FROM OLD.{qshadow} AND NEW.{qcol} IS DISTINCT FROM OLD.{qcol} THEN\n    NEW.{qshadow} := {expr_new};\n  ELSIF NEW.{qshadow} IS NULL AND NEW.{qcol} IS NOT NULL THEN\n    NEW.{qshadow} := {expr_new};\n  END IF;\n  RETURN NEW;\nEND\n$$"
                    ),
                    format!("DROP TRIGGER IF EXISTS {trg_ins} ON {qtable}"),
                    format!(
                        "CREATE TRIGGER {trg_ins} BEFORE INSERT ON {qtable} FOR EACH ROW EXECUTE FUNCTION {fn_ins}()"
                    ),
                    format!("DROP TRIGGER IF EXISTS {trg_upd} ON {qtable}"),
                    format!(
                        "CREATE TRIGGER {trg_upd} BEFORE UPDATE ON {qtable} FOR EACH ROW EXECUTE FUNCTION {fn_upd}()"
                    ),
                ],
            );
            push_step(
                OnlineDdlStage::ChunkedBackfill,
                format!(
                    "backfill {shadow} = {expr_table} in batches of {} (throttle {}ms)",
                    config.batch_size, config.throttle_ms
                ),
                vec![format!(
                    "UPDATE {qtable} SET {qshadow} = {expr_table} WHERE ({qshadow} IS DISTINCT FROM {expr_table})"
                )],
            );
            let nn_ck = format!("_sm_nn_{short}");
            let mut validate_sql = Vec::new();
            if *not_null {
                validate_sql.push(format!(
                    "ALTER TABLE {qtable} ADD CONSTRAINT {nn_ck} CHECK ({qshadow} IS NOT NULL) NOT VALID"
                ));
                validate_sql.push(format!("ALTER TABLE {qtable} VALIDATE CONSTRAINT {nn_ck}"));
            }
            validate_sql.push(format!(
                "SELECT count(*) FROM {qtable} WHERE ({qshadow} IS DISTINCT FROM {expr_table})"
            ));
            push_step(
                OnlineDdlStage::Validate,
                format!("verify zero backfill drift on {shadow}"),
                validate_sql,
            );

            let mut swap_sql = vec![
                format!(
                    "UPDATE {qtable} SET {qshadow} = {expr_table} WHERE ({qshadow} IS DISTINCT FROM {expr_table})"
                ),
                format!("DROP TRIGGER IF EXISTS {trg_ins} ON {qtable}"),
                format!("DROP TRIGGER IF EXISTS {trg_upd} ON {qtable}"),
            ];
            if *not_null {
                swap_sql.push(format!(
                    "ALTER TABLE {qtable} ALTER COLUMN {qshadow} SET NOT NULL"
                ));
            }
            swap_sql.push(format!(
                "ALTER TABLE {qtable} RENAME COLUMN {qcol} TO {qretired}"
            ));
            swap_sql.push(format!(
                "ALTER TABLE {qtable} RENAME COLUMN {qshadow} TO {qcol}"
            ));
            if *not_null {
                swap_sql.push(format!(
                    "ALTER TABLE {qtable} ALTER COLUMN {qretired} DROP NOT NULL"
                ));
                swap_sql.push(format!(
                    "ALTER TABLE {qtable} DROP CONSTRAINT IF EXISTS {nn_ck}"
                ));
            }
            push_step(
                OnlineDdlStage::AtomicSwap,
                format!("atomic cutover swapping {column} <-> {shadow}"),
                swap_sql,
            );

            let mut cleanup_sql = vec![
                format!("DROP FUNCTION IF EXISTS {fn_ins}()"),
                format!("DROP FUNCTION IF EXISTS {fn_upd}()"),
            ];
            if config.drop_retired_on_contract {
                cleanup_sql.push(format!(
                    "ALTER TABLE {qtable} DROP COLUMN IF EXISTS {qretired}"
                ));
            }
            push_step(
                OnlineDdlStage::ContractCleanup,
                format!("drop trigger functions and retired column {retired}"),
                cleanup_sql,
            );
        }
        OnlineDdlOp::RenameColumn {
            old_name,
            new_name,
            column_type,
            not_null,
        } => {
            let target_sql_type = pg.map_type(column_type);
            let qold = pg.quote_ident(old_name);
            let qnew = pg.quote_ident(new_name);
            let nn_ck = format!("_sm_nn_{short}");

            shadow_column = Some(new_name.clone());
            retired_artifact = Some(old_name.clone());
            trigger_names = vec![trg_ins.clone(), trg_upd.clone()];
            function_names = vec![fn_ins.clone(), fn_upd.clone()];

            push_step(
                OnlineDdlStage::ExpandShadow,
                format!("add new column {new_name} ({target_sql_type})"),
                vec![format!(
                    "ALTER TABLE {qtable} ADD COLUMN IF NOT EXISTS {qnew} {target_sql_type}"
                )],
            );
            push_step(
                OnlineDdlStage::DualWrite,
                format!("install bidirectional dual-write triggers {old_name} <-> {new_name}"),
                vec![
                    format!(
                        "CREATE OR REPLACE FUNCTION {fn_ins}() RETURNS trigger LANGUAGE plpgsql AS $$\nBEGIN\n  IF NEW.{qnew} IS NULL AND NEW.{qold} IS NOT NULL THEN\n    NEW.{qnew} := NEW.{qold};\n  ELSIF NEW.{qold} IS NULL AND NEW.{qnew} IS NOT NULL THEN\n    NEW.{qold} := NEW.{qnew};\n  END IF;\n  RETURN NEW;\nEND\n$$"
                    ),
                    format!(
                        "CREATE OR REPLACE FUNCTION {fn_upd}() RETURNS trigger LANGUAGE plpgsql AS $$\nBEGIN\n  IF NEW.{qnew} IS NOT DISTINCT FROM OLD.{qnew} AND NEW.{qold} IS DISTINCT FROM OLD.{qold} THEN\n    NEW.{qnew} := NEW.{qold};\n  ELSIF NEW.{qold} IS NOT DISTINCT FROM OLD.{qold} AND NEW.{qnew} IS DISTINCT FROM OLD.{qnew} THEN\n    NEW.{qold} := NEW.{qnew};\n  END IF;\n  RETURN NEW;\nEND\n$$"
                    ),
                    format!("DROP TRIGGER IF EXISTS {trg_ins} ON {qtable}"),
                    format!(
                        "CREATE TRIGGER {trg_ins} BEFORE INSERT ON {qtable} FOR EACH ROW EXECUTE FUNCTION {fn_ins}()"
                    ),
                    format!("DROP TRIGGER IF EXISTS {trg_upd} ON {qtable}"),
                    format!(
                        "CREATE TRIGGER {trg_upd} BEFORE UPDATE ON {qtable} FOR EACH ROW EXECUTE FUNCTION {fn_upd}()"
                    ),
                ],
            );
            push_step(
                OnlineDdlStage::ChunkedBackfill,
                format!(
                    "backfill {new_name} = {old_name} in batches of {} (throttle {}ms)",
                    config.batch_size, config.throttle_ms
                ),
                vec![format!(
                    "UPDATE {qtable} SET {qnew} = {qold} WHERE ({qnew} IS DISTINCT FROM {qold})"
                )],
            );
            let mut validate_sql = Vec::new();
            if *not_null {
                validate_sql.push(format!(
                    "ALTER TABLE {qtable} ADD CONSTRAINT {nn_ck} CHECK ({qnew} IS NOT NULL) NOT VALID"
                ));
                validate_sql.push(format!("ALTER TABLE {qtable} VALIDATE CONSTRAINT {nn_ck}"));
            }
            validate_sql.push(format!(
                "SELECT count(*) FROM {qtable} WHERE ({qnew} IS DISTINCT FROM {qold})"
            ));
            push_step(
                OnlineDdlStage::Validate,
                format!("verify {new_name} == {old_name} across all rows"),
                validate_sql,
            );

            let mut swap_sql = vec![
                format!(
                    "UPDATE {qtable} SET {qnew} = {qold} WHERE ({qnew} IS DISTINCT FROM {qold})"
                ),
                format!("DROP TRIGGER IF EXISTS {trg_ins} ON {qtable}"),
                format!("DROP TRIGGER IF EXISTS {trg_upd} ON {qtable}"),
            ];
            if *not_null {
                swap_sql.push(format!(
                    "ALTER TABLE {qtable} ALTER COLUMN {qnew} SET NOT NULL"
                ));
                swap_sql.push(format!(
                    "ALTER TABLE {qtable} DROP CONSTRAINT IF EXISTS {nn_ck}"
                ));
            }
            push_step(
                OnlineDdlStage::AtomicSwap,
                format!("cutover to {new_name} and remove dual-write triggers"),
                swap_sql,
            );

            let mut cleanup_sql = vec![
                format!("DROP FUNCTION IF EXISTS {fn_ins}()"),
                format!("DROP FUNCTION IF EXISTS {fn_upd}()"),
            ];
            if config.drop_retired_on_contract {
                cleanup_sql.push(format!("ALTER TABLE {qtable} DROP COLUMN IF EXISTS {qold}"));
            }
            push_step(
                OnlineDdlStage::ContractCleanup,
                format!("drop trigger functions and retired column {old_name}"),
                cleanup_sql,
            );
        }
        OnlineDdlOp::SetNotNull {
            column,
            column_type: _,
            backfill_expr,
        } => {
            let qcol = pg.quote_ident(column);
            let nn_ck = format!("_sm_nn_{short}");
            retired_artifact = Some(nn_ck.clone());

            let fill_sql = backfill_expr.as_deref().unwrap_or("NULL");
            let mut expand_sql = Vec::new();
            let mut dw_sql = Vec::new();
            let mut backfill_sql = Vec::new();
            if let Some(fill) = backfill_expr {
                trigger_names = vec![trg_ins.clone(), trg_upd.clone()];
                function_names = vec![fn_ins.clone(), fn_upd.clone()];
                dw_sql.push(format!(
                    "CREATE OR REPLACE FUNCTION {fn_ins}() RETURNS trigger LANGUAGE plpgsql AS $$\nBEGIN\n  IF NEW.{qcol} IS NULL THEN\n    NEW.{qcol} := {fill};\n  END IF;\n  RETURN NEW;\nEND\n$$"
                ));
                dw_sql.push(format!(
                    "CREATE OR REPLACE FUNCTION {fn_upd}() RETURNS trigger LANGUAGE plpgsql AS $$\nBEGIN\n  IF NEW.{qcol} IS NULL THEN\n    NEW.{qcol} := {fill};\n  END IF;\n  RETURN NEW;\nEND\n$$"
                ));
                dw_sql.push(format!("DROP TRIGGER IF EXISTS {trg_ins} ON {qtable}"));
                dw_sql.push(format!("CREATE TRIGGER {trg_ins} BEFORE INSERT ON {qtable} FOR EACH ROW EXECUTE FUNCTION {fn_ins}()"));
                dw_sql.push(format!("DROP TRIGGER IF EXISTS {trg_upd} ON {qtable}"));
                dw_sql.push(format!("CREATE TRIGGER {trg_upd} BEFORE UPDATE ON {qtable} FOR EACH ROW EXECUTE FUNCTION {fn_upd}()"));
                backfill_sql.push(format!(
                    "UPDATE {qtable} SET {qcol} = {fill_sql} WHERE {qcol} IS NULL"
                ));
            }
            expand_sql.push(format!(
                "ALTER TABLE {qtable} ADD CONSTRAINT {nn_ck} CHECK ({qcol} IS NOT NULL) NOT VALID"
            ));

            push_step(
                OnlineDdlStage::ExpandShadow,
                format!("add NOT VALID check constraint {nn_ck}"),
                expand_sql,
            );
            push_step(
                OnlineDdlStage::DualWrite,
                if dw_sql.is_empty() {
                    format!("NOT VALID check {nn_ck} already rejects NULL writes")
                } else {
                    format!("install default-fill trigger for NULL writes on {column}")
                },
                dw_sql,
            );
            push_step(
                OnlineDdlStage::ChunkedBackfill,
                if backfill_sql.is_empty() {
                    format!("no NULL backfill expression configured for {column}")
                } else {
                    format!(
                        "backfill NULL rows in {column} in batches of {}",
                        config.batch_size
                    )
                },
                backfill_sql,
            );
            push_step(
                OnlineDdlStage::Validate,
                format!("validate constraint {nn_ck} online (SHARE UPDATE EXCLUSIVE)"),
                vec![
                    format!("ALTER TABLE {qtable} VALIDATE CONSTRAINT {nn_ck}"),
                    format!("SELECT count(*) FROM {qtable} WHERE {qcol} IS NULL"),
                ],
            );
            let mut swap_sql = Vec::new();
            if backfill_expr.is_some() {
                swap_sql.push(format!("DROP TRIGGER IF EXISTS {trg_ins} ON {qtable}"));
                swap_sql.push(format!("DROP TRIGGER IF EXISTS {trg_upd} ON {qtable}"));
            }
            swap_sql.push(format!(
                "ALTER TABLE {qtable} ALTER COLUMN {qcol} SET NOT NULL"
            ));
            push_step(
                OnlineDdlStage::AtomicSwap,
                format!("set {column} NOT NULL metadata"),
                swap_sql,
            );
            let mut cleanup_sql = Vec::new();
            if backfill_expr.is_some() {
                cleanup_sql.push(format!("DROP FUNCTION IF EXISTS {fn_ins}()"));
                cleanup_sql.push(format!("DROP FUNCTION IF EXISTS {fn_upd}()"));
            }
            cleanup_sql.push(format!(
                "ALTER TABLE {qtable} DROP CONSTRAINT IF EXISTS {nn_ck}"
            ));
            push_step(
                OnlineDdlStage::ContractCleanup,
                format!("drop temporary NOT NULL check constraint {nn_ck}"),
                cleanup_sql,
            );
        }
        OnlineDdlOp::AddConstraint {
            constraint_name,
            definition_sql,
        } => {
            let qck = pg.quote_ident(constraint_name);
            retired_artifact = Some(constraint_name.clone());
            push_step(
                OnlineDdlStage::ExpandShadow,
                format!("add constraint {constraint_name} NOT VALID"),
                vec![format!(
                    "ALTER TABLE {qtable} ADD CONSTRAINT {qck} {definition_sql} NOT VALID"
                )],
            );
            push_step(
                OnlineDdlStage::DualWrite,
                format!("NOT VALID constraint {constraint_name} enforces new writes"),
                Vec::new(),
            );
            push_step(
                OnlineDdlStage::ChunkedBackfill,
                "no row backfill required for staged constraint".to_owned(),
                Vec::new(),
            );
            push_step(
                OnlineDdlStage::Validate,
                format!("online VALIDATE CONSTRAINT {constraint_name}"),
                vec![format!("ALTER TABLE {qtable} VALIDATE CONSTRAINT {qck}")],
            );
            push_step(
                OnlineDdlStage::AtomicSwap,
                format!("constraint {constraint_name} active and validated"),
                Vec::new(),
            );
            push_step(
                OnlineDdlStage::ContractCleanup,
                "online constraint staging complete".to_owned(),
                Vec::new(),
            );
        }
    }

    let mut plan = OnlineDdlPlan {
        job_id,
        table: table.name.clone(),
        primary_key_column,
        pk_is_integer,
        operation,
        config,
        shadow_column,
        retired_artifact,
        trigger_names,
        function_names,
        plan_digest: String::new(),
        steps,
    };
    plan.plan_digest = sha256_hex(plan.to_json_value().to_canonical_string().as_bytes());
    Ok(plan)
}

/// Extracts and compiles all breaking operations in a [`SchemaDiffPlan`] into [`OnlineDdlPlan`]s.
pub fn compile_diff_online_plans(
    current: &SchemaModel,
    desired: &SchemaModel,
    diff: &SchemaDiffPlan,
    config: OnlineDdlConfig,
) -> Result<Vec<OnlineDdlPlan>, OnlineDdlError> {
    let current_table = |table: &QualifiedName| {
        current.tables.get(table).ok_or_else(|| {
            OnlineDdlError::InvalidOperation(format!("table {table} not found in current schema"))
        })
    };
    validate_config(config)?;
    let mut plans = Vec::new();
    let mut not_null_covered: std::collections::BTreeSet<(&QualifiedName, &str)> =
        std::collections::BTreeSet::new();
    for planned in &diff.ops {
        let (tbl, operation) = match &planned.op {
            DiffOp::AlterColumnType {
                table,
                column,
                from_type,
                to_type,
            } => {
                let tbl = current_table(table)?;
                let not_null = desired
                    .tables
                    .get(table)
                    .and_then(|t| t.column(column))
                    .is_some_and(|c| !c.nullable);
                if not_null {
                    not_null_covered.insert((table, column.as_str()));
                }
                (
                    tbl,
                    OnlineDdlOp::AlterColumnType {
                        column: column.clone(),
                        from_type: from_type.clone(),
                        to_type: to_type.clone(),
                        using_expr: None,
                        not_null,
                    },
                )
            }
            DiffOp::RenameColumn {
                table,
                old_name,
                new_name,
            } => {
                let tbl = current_table(table)?;
                let col = tbl.column(old_name).ok_or_else(|| {
                    OnlineDdlError::InvalidOperation(format!(
                        "column {old_name} not found on {table}"
                    ))
                })?;
                let not_null = desired
                    .tables
                    .get(table)
                    .and_then(|t| t.column(new_name))
                    .map_or(!col.nullable, |c| !c.nullable);
                if not_null {
                    not_null_covered.insert((table, new_name.as_str()));
                }
                (
                    tbl,
                    OnlineDdlOp::RenameColumn {
                        old_name: old_name.clone(),
                        new_name: new_name.clone(),
                        column_type: col.ty.clone(),
                        not_null,
                    },
                )
            }
            DiffOp::AlterColumnNullability {
                table,
                column,
                not_null: true,
            } => {
                if not_null_covered.contains(&(table, column.as_str())) {
                    continue;
                }
                let tbl = current_table(table)?;
                let col = tbl.column(column).ok_or_else(|| {
                    OnlineDdlError::InvalidOperation(format!(
                        "column {column} not found on {table}"
                    ))
                })?;
                let backfill_expr = desired
                    .tables
                    .get(table)
                    .and_then(|t| t.column(column))
                    .and_then(|c| c.default_sql.clone());
                (
                    tbl,
                    OnlineDdlOp::SetNotNull {
                        column: column.clone(),
                        column_type: col.ty.clone(),
                        backfill_expr,
                    },
                )
            }
            DiffOp::AddConstraint {
                table,
                constraint,
                not_valid: true,
            } => {
                let tbl = current_table(table)?;
                if !matches!(
                    constraint.kind,
                    ConstraintKindDef::Check { .. } | ConstraintKindDef::ForeignKey { .. }
                ) {
                    continue;
                }
                (
                    tbl,
                    OnlineDdlOp::AddConstraint {
                        constraint_name: constraint.name.clone(),
                        definition_sql: render_constraint_kind(&constraint.kind, &PostgresDialect),
                    },
                )
            }
            _ => continue,
        };
        plans.push(compile_online_ddl_plan(tbl, operation, config)?);
    }
    Ok(plans)
}

fn rewrite_col_prefix(expr: &str, column: &str, prefix: &str) -> String {
    let Ok(tokens) = sylphx_sql::lexer::tokenize(expr) else {
        return expr.to_owned();
    };
    let mut out = String::with_capacity(expr.len() + 8);
    let mut pos = 0usize;
    for tok in tokens {
        if let sylphx_sql::token::TokenKind::Ident { value, .. } = &tok.kind
            && value == column
        {
            out.push_str(&expr[pos..tok.span.start]);
            out.push_str(prefix);
            out.push('.');
            out.push_str(&expr[tok.span.start..tok.span.end]);
            pos = tok.span.end;
        }
    }
    out.push_str(&expr[pos..]);
    out
}

/// Live executor running, crash-resuming, or aborting an [`OnlineDdlPlan`] over PostgreSQL Wire v3.
pub struct OnlineDdlExecutor<'a> {
    addr: SocketAddr,
    role: &'a str,
    database: &'a str,
    transport: LiveTransport<'a>,
    io_timeout: Duration,
}

impl<'a> OnlineDdlExecutor<'a> {
    /// Configures an online DDL executor targeting a PostgreSQL / `datad` wire endpoint.
    #[must_use]
    pub const fn new(
        addr: SocketAddr,
        role: &'a str,
        database: &'a str,
        transport: LiveTransport<'a>,
        io_timeout: Duration,
    ) -> Self {
        Self {
            addr,
            role,
            database,
            transport,
            io_timeout,
        }
    }

    /// Executes a compiled [`OnlineDdlPlan`] end-to-end, or resumes idempotently from its last checkpoint.
    pub fn execute_or_resume(
        &self,
        plan: &OnlineDdlPlan,
    ) -> Result<OnlineDdlReport, OnlineDdlError> {
        self.execute_with_limit(plan, None)
    }

    /// Executes or resumes up to (and including) `stop_after_stage`, enabling deterministic crash-resume testing.
    pub fn execute_until_stage(
        &self,
        plan: &OnlineDdlPlan,
        stop_after_stage: OnlineDdlStage,
    ) -> Result<OnlineDdlReport, OnlineDdlError> {
        self.execute_with_limit(plan, Some(stop_after_stage))
    }

    /// Aborts an active online DDL job cleanly if cutover (`AtomicSwap`) has not occurred yet.
    pub fn abort_before_cutover(
        &self,
        plan: &OnlineDdlPlan,
    ) -> Result<OnlineDdlReport, OnlineDdlError> {
        plan.validate_guards()?;
        let mut writer = self.acquire_writer(plan.config)?;
        let result = abort_job(&mut writer.connection, plan);
        finish_online_writer(writer, result)
    }

    // A single ledger Writer owns the session lease for the entire invocation,
    // including commits, retry backoff and throttle sleeps. Never reconnect in
    // place: only a new invocation may reacquire and read the durable checkpoint.
    fn acquire_writer(&self, config: OnlineDdlConfig) -> Result<Writer<'a>, OnlineDdlError> {
        let mut conn = Connection::connect(
            self.addr,
            self.role,
            self.database,
            &self.transport,
            self.io_timeout,
        )?;
        conn.command("SET search_path = public", Idle, "SET")?;
        install_timeouts(
            &mut conn,
            config.lock_timeout_ms,
            config.statement_timeout_ms,
        )?;
        Ok(Writer::acquire(conn)?)
    }

    fn execute_with_limit(
        &self,
        plan: &OnlineDdlPlan,
        stop_after: Option<OnlineDdlStage>,
    ) -> Result<OnlineDdlReport, OnlineDdlError> {
        plan.validate_guards()?;
        let mut writer = self.acquire_writer(plan.config)?;
        let result = run_state_machine(&mut writer.connection, plan, stop_after);
        finish_online_writer(writer, result)
    }
}

fn finish_online_writer(
    writer: Writer<'_>,
    result: Result<OnlineDdlReport, OnlineDdlError>,
) -> Result<OnlineDdlReport, OnlineDdlError> {
    match result {
        Ok(report) => Ok(writer.finish(Ok(report))?),
        Err(OnlineDdlError::Live(live)) => writer.finish(Err(live)).map_err(OnlineDdlError::Live),
        Err(other) => {
            writer.finish(Ok(()))?;
            Err(other)
        }
    }
}

struct JobRow {
    stage: OnlineDdlStage,
    cursor: Option<String>,
    rows_backfilled: u64,
    aborted: bool,
}

fn ensure_jobs_table(conn: &mut Connection<'_>) -> Result<(), LiveMigrateError> {
    conn.command(
        &format!("CREATE SCHEMA IF NOT EXISTS {SCHEMA}"),
        Idle,
        "CREATE SCHEMA",
    )?;
    conn.command(
        &format!(
            "CREATE TABLE IF NOT EXISTS {JOBS_TABLE} (
                job_id TEXT PRIMARY KEY,
                table_name TEXT NOT NULL,
                operation_kind TEXT NOT NULL,
                stage TEXT NOT NULL,
                cursor TEXT,
                rows_backfilled BIGINT NOT NULL DEFAULT 0,
                batch_size INTEGER NOT NULL,
                throttle_ms INTEGER NOT NULL,
                plan_digest TEXT NOT NULL,
                aborted BOOLEAN NOT NULL DEFAULT false,
                error_message TEXT
            )"
        ),
        Idle,
        "CREATE TABLE",
    )
}

fn read_job(
    conn: &mut Connection<'_>,
    plan: &OnlineDdlPlan,
) -> Result<Option<JobRow>, OnlineDdlError> {
    let res = conn.query(
        &format!(
            "SELECT stage, cursor, rows_backfilled, plan_digest, aborted FROM {JOBS_TABLE} WHERE job_id = '{}'",
            sql_escape(&plan.job_id)
        ),
        Idle,
    )?;
    let Some(row) = res.rows.first() else {
        return Ok(None);
    };
    let [Some(stage), cursor, Some(rows), Some(digest), Some(aborted)] = row.as_slice() else {
        return Err(OnlineDdlError::CorruptJobState {
            detail: "missing required fields in online_ddl_jobs row".into(),
        });
    };
    let stage = OnlineDdlStage::parse(std::str::from_utf8(stage).map_err(|_| {
        OnlineDdlError::CorruptJobState {
            detail: "non-UTF-8 stage".into(),
        }
    })?)?;
    let digest = std::str::from_utf8(digest).map_err(|_| OnlineDdlError::CorruptJobState {
        detail: "non-UTF-8 plan_digest".into(),
    })?;
    if digest != plan.plan_digest {
        return Err(OnlineDdlError::CorruptJobState {
            detail: format!("plan digest mismatch for job {}", plan.job_id),
        });
    }
    let rows_backfilled = std::str::from_utf8(rows)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| OnlineDdlError::CorruptJobState {
            detail: "invalid rows_backfilled integer".into(),
        })?;
    let cursor = cursor
        .as_ref()
        .map(|b| {
            String::from_utf8(b.clone()).map_err(|_| OnlineDdlError::CorruptJobState {
                detail: "non-UTF-8 cursor".into(),
            })
        })
        .transpose()?;
    Ok(Some(JobRow {
        stage,
        cursor,
        rows_backfilled,
        aborted: aborted == b"t",
    }))
}

fn run_state_machine(
    conn: &mut Connection<'_>,
    plan: &OnlineDdlPlan,
    stop_after: Option<OnlineDdlStage>,
) -> Result<OnlineDdlReport, OnlineDdlError> {
    ensure_jobs_table(conn)?;
    let existing = read_job(conn, plan)?;
    let resumed_from_stage = existing.as_ref().map(|j| j.stage);
    if let Some(job) = &existing {
        if job.aborted || job.stage == OnlineDdlStage::Aborted {
            return Err(OnlineDdlError::CorruptJobState {
                detail: format!("job {} was already aborted", plan.job_id),
            });
        }
    } else {
        conn.command(
            &format!(
                "INSERT INTO {JOBS_TABLE} (job_id, table_name, operation_kind, stage, batch_size, throttle_ms, plan_digest) \
                 VALUES ('{}', '{}', '{}', '{}', {}, {}, '{}')",
                sql_escape(&plan.job_id),
                sql_escape(&plan.table.to_string()),
                sql_escape(plan.operation.kind_str()),
                OnlineDdlStage::ExpandShadow.as_str(),
                plan.config.batch_size,
                plan.config.throttle_ms,
                sql_escape(&plan.plan_digest),
            ),
            Idle,
            "INSERT 0 1",
        )?;
    }

    let mut stage = resumed_from_stage.unwrap_or(OnlineDdlStage::ExpandShadow);
    let mut rows_backfilled = existing.as_ref().map_or(0, |j| j.rows_backfilled);
    let mut cursor = existing.and_then(|job| job.cursor);
    let mut batches_executed = 0usize;

    loop {
        let next = match stage {
            OnlineDdlStage::ExpandShadow => OnlineDdlStage::DualWrite,
            OnlineDdlStage::DualWrite => OnlineDdlStage::ChunkedBackfill,
            OnlineDdlStage::ChunkedBackfill => OnlineDdlStage::Validate,
            OnlineDdlStage::Validate => OnlineDdlStage::AtomicSwap,
            OnlineDdlStage::AtomicSwap => OnlineDdlStage::ContractCleanup,
            OnlineDdlStage::ContractCleanup => OnlineDdlStage::Completed,
            OnlineDdlStage::Completed | OnlineDdlStage::Aborted => break,
        };
        let pause = stop_after == Some(stage);
        if stage == OnlineDdlStage::ChunkedBackfill {
            let (batches, completed) =
                execute_backfill_batches(conn, plan, &mut cursor, &mut rows_backfilled, pause)?;
            batches_executed = batches;
            if !completed {
                break;
            }
        } else {
            let step = plan
                .steps
                .iter()
                .find(|step| step.stage == stage)
                .ok_or_else(|| OnlineDdlError::CorruptJobState {
                    detail: format!("missing plan step for {stage}"),
                })?;
            run_tx_step(conn, plan, step, next)?;
        }
        stage = next;
        if pause {
            break;
        }
    }

    Ok(OnlineDdlReport {
        job_id: plan.job_id.clone(),
        resumed_from_stage,
        final_stage: stage,
        rows_backfilled,
        batches_executed,
        aborted: false,
    })
}

// Take the strongest required relation lock before any DDL. Never queue a
// reader-blocking upgrade behind an existing transaction. Keep validation online.
fn stage_lock(table: &QualifiedName, step: &OnlineDdlStep) -> Option<String> {
    if step.sql.is_empty() || step.stage == OnlineDdlStage::ChunkedBackfill {
        return None;
    }
    let mode = if step.stage == OnlineDdlStage::Validate {
        "SHARE UPDATE EXCLUSIVE"
    } else {
        "ACCESS EXCLUSIVE"
    };
    Some(format!(
        "LOCK TABLE {} IN {mode} MODE NOWAIT",
        PostgresDialect.qualify(table)
    ))
}

fn run_tx_step(
    conn: &mut Connection<'_>,
    plan: &OnlineDdlPlan,
    step: &OnlineDdlStep,
    next_stage: OnlineDdlStage,
) -> Result<(), OnlineDdlError> {
    run_transaction(conn, |conn| {
        if let Some(sql) = stage_lock(&plan.table, step) {
            conn.command(&sql, InTransaction, "LOCK TABLE")?;
        }
        for sql in &step.sql {
            let res = conn.query(sql, InTransaction)?;
            if step.stage == OnlineDdlStage::Validate
                && sql.trim_start().starts_with("SELECT count(*)")
            {
                let count = res
                    .rows
                    .first()
                    .and_then(|r| r.first())
                    .and_then(|cell| cell.as_ref())
                    .and_then(|bytes| std::str::from_utf8(bytes).ok())
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(u64::MAX);
                if count != 0 {
                    return Err(OnlineDdlError::CorruptJobState {
                        detail: format!("validation found {count} unbackfilled rows"),
                    });
                }
            }
        }
        persist_stage(conn, plan, next_stage, InTransaction)
    })
}

fn persist_stage(
    conn: &mut Connection<'_>,
    plan: &OnlineDdlPlan,
    next_stage: OnlineDdlStage,
    status: sylphx_pgwire::TxStatus,
) -> Result<(), OnlineDdlError> {
    conn.command(
        &format!(
            "UPDATE {JOBS_TABLE} SET stage = '{}' WHERE job_id = '{}'",
            next_stage.as_str(),
            sql_escape(&plan.job_id)
        ),
        status,
        "UPDATE 1",
    )?;
    Ok(())
}

fn sql_escape(s: &str) -> String {
    s.replace('\'', "''")
}
