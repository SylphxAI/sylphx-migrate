use std::{collections::BTreeSet, net::SocketAddr, num::NonZeroU64, time::Duration};

use sylphx_pgwire::TxStatus::{Idle, InTransaction};

use crate::runner_self_heal::{
    cleanup_aborted_concurrent_index, heal_aborted_concurrent_index_intent,
};
use crate::{
    ContentHasher, ExecutionMode, ExecutionPolicy, ExecutionUnit, HistoryOrigin,
    LiveMigrateError as Error, LiveTransport, MigrationFile, MigrationPlan, ReleasePhase,
    ReleaseSafety, RuntimeRoles,
    admission::{FileAdmission, INDEX, SELF_GRANT},
    checksum::verify_checksum,
    concurrent_index::{ConcurrentIndex, might_create},
    execution::{plan_execution_with_versions, validate_policy},
    filename::VersionMode,
    ledger::{
        Writer, read_existing_history, read_existing_history_with_versions, read_history_if_exists,
        read_history_if_exists_with_versions, unreadable_history,
    },
    pg_wire::Connection,
    plan_release_execution,
    runtime_roles::{ExecutionRoles, verify_strict_migrator_session},
};

/// A dedicated live release executor for PostgreSQL Wire v3.
///
/// Connect directly to the database or through a session-preserving proxy. Use
/// trusted SQL with a role that owns the reserved metadata schema and tables.
/// The first run needs database CREATE unless the schema is preprovisioned.
/// Keep metadata private to the migrator role and don't alter its tables,
/// constraints, or visibility. Contract releases require a separate
/// operational decision that no live application still depends on the old schema.
///
/// A persistent singleton claim in the reserved `_sylphx_migrate` schema spans
/// every commit, including concurrent DDL. On PostgreSQL a replacement session can reclaim it
/// only under the advisory lock with a proven dead backend and no active
/// index build. Unattributed claims remain fenced. For manual
/// recovery, fence the previous writer, verify its backend is gone, and
/// reconcile schema and history against the attempted release before an
/// operator alters a claim or incomplete record. Never clear either blindly.
///
/// Both `lock_timeout` and `statement_timeout` must install successfully.
/// The independent socket I/O timeout should exceed the statement timeout,
/// including time for the completion reply.
pub struct LiveMigrator<'a> {
    addr: SocketAddr,
    role: &'a str,
    database: &'a str,
    transport: LiveTransport<'a>,
    io_timeout: Duration,
    runtime_roles: RuntimeRoles,
    explicit_runtime_acl: bool,
    strict_migrator_role: bool,
    execution_roles: ExecutionRoles,
    pub(crate) versions: VersionMode,
}

/// The verified outcome of a complete live release.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveExecutionReport {
    /// Versions that already matched completed history, in ascending order.
    pub already_applied: Vec<NonZeroU64>,
    /// Versions newly committed by this call, in ascending order.
    pub applied: Vec<NonZeroU64>,
    /// AST-derived phase of the pending release, if any.
    pub release_phase: Option<ReleasePhase>,
    /// Transactional units and standalone statements successfully executed.
    pub units_executed: usize,
}

impl<'a> LiveMigrator<'a> {
    /// Configures one target. A new dedicated session is opened for every release.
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
            runtime_roles: RuntimeRoles::EMPTY,
            explicit_runtime_acl: false,
            strict_migrator_role: false,
            execution_roles: ExecutionRoles::EMPTY,
            versions: VersionMode::Strict,
        }
    }

    /// Accept positive 1–7 digit versions for SQLx takeover, plan and apply.
    /// Pending SQL still undergoes the usual admission checks.
    #[must_use]
    pub fn with_legacy_sequential_versions(mut self) -> Self {
        self.versions = VersionMode::LegacySqlx;
        self
    }

    /// Configures opt-in grants for apply and read-only grantee checks for plan.
    /// These checks require stock PostgreSQL privilege catalogs and functions.
    #[must_use]
    pub fn with_runtime_roles(mut self, roles: RuntimeRoles) -> Self {
        self.runtime_roles = roles;
        self
    }

    /// Preserves explicit SQL `GRANT`/`REVOKE` least-privilege ACLs instead of
    /// granting blanket DML/EXECUTE across `public`. Requires non-empty runtime roles
    /// and restricts SQL `GRANT` targets to those authorized logins.
    #[must_use]
    pub const fn with_explicit_runtime_acl(mut self, enabled: bool) -> Self {
        self.explicit_runtime_acl = enabled;
        self
    }

    /// Enforces least-privilege migrator session checks before reading or mutating
    /// database state (`NOT rolsuper`, `NOT rolbypassrls`, `NOT rolcreaterole`,
    /// `NOT rolcreatedb`, no database or non-`public` schema `CREATE` outside owned `_sylphx_migrate`).
    #[must_use]
    pub const fn with_strict_migrator_role(mut self, enabled: bool) -> Self {
        self.strict_migrator_role = enabled;
        self
    }

    /// Configures per-version execution role overrides (`SET LOCAL ROLE`).
    #[must_use]
    pub fn with_execution_roles(mut self, roles: ExecutionRoles) -> Self {
        self.execution_roles = roles;
        self
    }

    /// Reconciles and validates all pending SQL under the writer claim, then applies it.
    /// The hasher must produce SHA-256 of the exact source bytes. Transactional
    /// files commit SQL and receipt atomically; a standalone statement is fenced
    /// by durable incomplete intent until its completion has been observed.
    pub fn execute_release_checked(
        &self,
        files: &[MigrationFile],
        hasher: &dyn ContentHasher,
        policy: &ExecutionPolicy,
        safety: &ReleaseSafety,
    ) -> Result<LiveExecutionReport, Error> {
        self.execute_guarded(files, hasher, policy, safety, None)
    }

    /// Re-read all ledger fields under the writer claim before any history
    /// initialization, recovery or file execution. The caller must separately
    /// bind the exact release files and policy to its review.
    pub fn execute_release_with_expected_ledger(
        &self,
        files: &[MigrationFile],
        hasher: &dyn ContentHasher,
        policy: &ExecutionPolicy,
        safety: &ReleaseSafety,
        expected: &crate::LedgerSnapshot,
    ) -> Result<LiveExecutionReport, Error> {
        self.execute_guarded(files, hasher, policy, safety, Some(expected))
    }

    fn execute_guarded(
        &self,
        files: &[MigrationFile],
        hasher: &dyn ContentHasher,
        policy: &ExecutionPolicy,
        safety: &ReleaseSafety,
        expected: Option<&crate::LedgerSnapshot>,
    ) -> Result<LiveExecutionReport, Error> {
        self.validate_release(policy)?;
        let mut conn = self.connect_release(policy)?;
        crate::ledger::history_exists(&mut conn, Idle)?;
        // Refuse invalid or unsupported catalog checks before initializing a writer.
        self.runtime_roles
            .assert_ledger_read_only(&mut conn, Idle)?;
        // Capability refusal must not bootstrap the ledger or execute earlier
        // files in a release. This is advisory; repeat admission and capability
        // checks under the claim before applying anything.
        if might_create(files) {
            verify_files(files, hasher)?;
            let history = read_history_if_exists_with_versions(&mut conn, Idle, self.versions)?;
            if history.iter().all(|row| row.completed) {
                let (_, admitted) =
                    safety.prepare_with_mode(files, &history, policy, true, self.versions)?;
                check_index_catalog(&mut conn, &admitted)?;
            }
            // A dirty snapshot may belong to an active writer. Let the
            // authoritative claim acquisition refuse contention first.
        }
        let mut writer = Writer::acquire_with_roles(conn, &self.runtime_roles)?;
        let result = (|| {
            if let Some(expected) = expected
                && &crate::snapshot::read(&mut writer.connection, self.versions)? != expected
            {
                return Err(Error::LedgerPreconditionFailed);
            }
            self.execute(&mut writer, files, hasher, policy, safety)
        })();
        writer.finish(result)
    }

    /// Reconciles files against live history without creating metadata,
    /// taking a writer claim or executing migration SQL. A missing reserved
    /// schema means no history unless data-migrate adoption is required. An empty reserved schema the migrator owns
    /// returns [`Error::NotBootstrapped`] with the full pending plan; any other
    /// unreadable ledger is an error. The result is advisory: writers can
    /// commit after the read.
    pub fn plan_release(
        &self,
        files: &[MigrationFile],
        hasher: &dyn ContentHasher,
        policy: &ExecutionPolicy,
        safety: &ReleaseSafety,
    ) -> Result<MigrationPlan, Error> {
        self.validate_release(policy)?;
        let mut conn = self.connect_release(policy)?;
        let ledger = read_existing_history_with_versions(&mut conn, self.versions)?;
        let history = ledger.as_deref().unwrap_or_default();
        self.runtime_roles
            .assert_ledger_read_only(&mut conn, Idle)?;
        self.runtime_roles
            .verify_takeover_source(&mut conn, Idle, sha256_lineage(history))?;
        verify_files(files, hasher)?;
        let (plan, admitted) =
            safety.prepare_with_mode(files, history, policy, false, self.versions)?;
        self.verify_plan(&mut conn, &plan, &admitted, policy)?;
        match ledger {
            Some(_) => Ok(plan),
            None => Err(Error::NotBootstrapped(Box::new(plan))),
        }
    }

    /// Reconciles the sole dirty concurrent CREATE intent against exact live
    /// catalog state, without replaying SQL or executing any other migrations.
    /// Pass the original migration files and the same runtime role settings.
    /// If a previous writer left its claim, this refuses without stealing it;
    /// fence that writer and confirm its backend is gone before claim recovery.
    pub fn reconcile_concurrent_index(
        &self,
        files: &[MigrationFile],
        hasher: &dyn ContentHasher,
        policy: &ExecutionPolicy,
        safety: &ReleaseSafety,
    ) -> Result<NonZeroU64, Error> {
        self.validate_release(policy)?;
        verify_files(files, hasher)?;
        let mut conn = self.connect_release(policy)?;
        self.runtime_roles
            .assert_ledger_read_only(&mut conn, Idle)?;
        ConcurrentIndex::require_catalog(&mut conn)?;
        if read_existing_history(&mut conn)?
            .ok_or_else(unreadable_history)?
            .iter()
            .all(|row| row.completed)
        {
            return Err(Error::ConcurrentIndex(
                "no incomplete concurrent CREATE revision",
            ));
        }
        let mut writer = Writer::acquire_with_roles(conn, &self.runtime_roles)?;
        let result = reconcile_index(
            &mut writer,
            files,
            policy,
            safety,
            &self.runtime_roles,
            self.explicit_runtime_acl,
            &self.execution_roles,
        );
        writer.finish(result)
    }

    fn validate_release(&self, policy: &ExecutionPolicy) -> Result<(), Error> {
        validate_policy(policy)?;
        if self.explicit_runtime_acl && self.runtime_roles.is_empty() {
            return Err(Error::RuntimeRoles(
                "explicit runtime ACL mode requires at least one --runtime-role",
            ));
        }
        Ok(())
    }

    fn connect_release(&self, policy: &ExecutionPolicy) -> Result<Connection<'a>, Error> {
        let mut conn = self.connect()?;
        if self.strict_migrator_role {
            verify_strict_migrator_session(&mut conn, Idle)?;
        }
        // Match admission's resolution of public and unqualified relations.
        conn.command("SET search_path = public", Idle, "SET")?;
        install_timeouts(
            &mut conn,
            policy.max_lock_timeout_ms,
            policy.max_statement_timeout_ms,
        )?;
        self.runtime_roles.verify(&mut conn, Idle)?;
        Ok(conn)
    }

    pub(crate) fn connect(&self) -> Result<Connection<'a>, Error> {
        Connection::connect(
            self.addr,
            self.role,
            self.database,
            &self.transport,
            self.io_timeout,
        )
    }
}

mod apply;

fn check_index_catalog(conn: &mut Connection<'_>, admitted: &[FileAdmission]) -> Result<(), Error> {
    if admitted.iter().any(|file| file.concurrent_index.is_some()) {
        ConcurrentIndex::require_catalog(conn)?;
    }
    Ok(())
}

fn reconcile_index(
    writer: &mut Writer<'_>,
    files: &[MigrationFile],
    policy: &ExecutionPolicy,
    safety: &ReleaseSafety,
    roles: &RuntimeRoles,
    explicit_runtime_acl: bool,
    execution_roles: &ExecutionRoles,
) -> Result<NonZeroU64, Error> {
    let mut history = read_history_if_exists(&mut writer.connection, Idle)?;
    let mut dirty = history
        .iter()
        .enumerate()
        .filter(|(_, revision)| !revision.completed);
    let Some((position, revision)) = dirty.next() else {
        return Err(Error::ConcurrentIndex(
            "no incomplete concurrent CREATE revision",
        ));
    };
    if revision.origin != HistoryOrigin::Native || dirty.next().is_some() {
        return Err(Error::ConcurrentIndex(
            "expected one incomplete native revision",
        ));
    }
    let revision = history.remove(position);
    let (plan, admitted) = safety.prepare(files, &history, policy)?;
    let units = plan_release_execution(&plan, policy)?;
    let (Some(file), Some(unit), Some(index)) = (
        plan.pending
            .first()
            .filter(|file| file.version == revision.version),
        units.first().filter(|unit| {
            unit.version == revision.version && unit.mode == ExecutionMode::NonTransactional
        }),
        admitted
            .first()
            .and_then(|file| file.concurrent_index.as_ref()),
    ) else {
        return Err(Error::ConcurrentIndex(
            "incomplete revision is not the first pending standalone CREATE",
        ));
    };
    verify_checksum(file.version, revision.checksum, file.checksum)
        .map_err(crate::PlanningError::from)?;
    let exec_role = execution_roles.role_for(file.version);
    if exec_role.is_some() {
        execution_roles.verify_pending(&mut writer.connection, Idle, std::slice::from_ref(file))?;
    }
    let imported = sha256_lineage(&history);
    roles.verify_takeover_source(&mut writer.connection, Idle, imported)?;
    install_timeouts(
        &mut writer.connection,
        unit.lock_timeout_ms,
        unit.statement_timeout_ms,
    )?;
    writer.connection.command("BEGIN", InTransaction, "BEGIN")?;
    let table_oid = writer.index_intent(file)?;
    finish_index_transaction(
        writer,
        file,
        index,
        table_oid,
        roles,
        explicit_runtime_acl,
        imported,
        exec_role,
    )
    .map_err(|e| e.with_version(file.version))?;
    Ok(file.version)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_index_transaction(
    writer: &mut Writer<'_>,
    file: &MigrationFile,
    index: &ConcurrentIndex,
    table_oid: u32,
    roles: &RuntimeRoles,
    explicit_runtime_acl: bool,
    imported: bool,
    exec_role: Option<&str>,
) -> Result<(), Error> {
    index.verify_valid(&mut writer.connection, table_oid, exec_role)?;
    roles.sync_with_mode(&mut writer.connection, imported, explicit_runtime_acl)?;
    writer.complete_revision(file, InTransaction)?;
    writer.connection.command("COMMIT", Idle, "COMMIT")
}

fn sha256_lineage(history: &[crate::RecordedRevision]) -> bool {
    history
        .iter()
        .any(|revision| revision.origin == HistoryOrigin::Sha256Takeover)
}

fn verify_files(files: &[MigrationFile], hasher: &dyn ContentHasher) -> Result<(), Error> {
    for file in files {
        verify_checksum(
            file.version,
            file.checksum,
            hasher.hash(file.sql.as_bytes()),
        )
        .map_err(crate::PlanningError::from)?;
    }
    Ok(())
}

fn reject_shadow(
    conn: &mut Connection<'_>,
    file: &MigrationFile,
    name: &str,
    state: sylphx_pgwire::TxStatus,
) -> Result<(), Error> {
    // Never log a source identifier. Connection startup requires standard
    // strings, so escaping apostrophes is sufficient for this lookup literal.
    let name = name.replace('\'', "''");
    let result = conn.query(
        &format!(
            "SELECT c.relname FROM pg_catalog.pg_class AS c \
         JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace \
         WHERE n.nspname = 'pg_catalog' AND c.relname = '{name}'"
        ),
        state,
    )?;
    if result.tag != "SELECT 0" || !result.rows.is_empty() {
        return Err(crate::PlanningError::SafetyGate {
            version: file.version,
            rule: INDEX,
        }
        .into());
    }
    Ok(())
}

pub(crate) fn install_timeouts(
    conn: &mut Connection<'_>,
    lock_ms: u64,
    statement_ms: u64,
) -> Result<(), Error> {
    conn.command(
        &format!("SET statement_timeout = '{statement_ms}ms'"),
        Idle,
        "SET",
    )?;
    conn.command(&format!("SET lock_timeout = '{lock_ms}ms'"), Idle, "SET")
}
