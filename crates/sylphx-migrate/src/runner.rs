use std::{net::SocketAddr, num::NonZeroU64, time::Duration};

use sylphx_pgwire::TxStatus::{Idle, InTransaction};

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
/// every commit, including concurrent DDL. Neither a process exit nor a server
/// restart expires it. Drop attempts release on a synchronized session; when
/// the outcome is unknown, it intentionally leaves the claim in place. For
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
        self.validate_release(policy)?;
        let mut conn = self.connect_release(policy)?;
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
        let result = self.execute(&mut writer, files, hasher, policy, safety);
        writer.finish(result)
    }

    /// Reconciles files against live history without creating metadata,
    /// taking a writer claim or executing migration SQL. A missing reserved
    /// schema means no history. An empty reserved schema the migrator owns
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

impl LiveMigrator<'_> {
    fn verify_plan<'p>(
        &self,
        conn: &mut Connection<'_>,
        plan: &'p MigrationPlan,
        admitted: &[FileAdmission],
        policy: &ExecutionPolicy,
    ) -> Result<Vec<ExecutionUnit<'p>>, Error> {
        self.execution_roles
            .verify_pending(conn, Idle, &plan.pending)?;
        let units = plan_execution_with_versions(plan, policy, self.versions)?;
        self.check_grantees(conn, plan, admitted)?;
        check_index_catalog(conn, admitted)?;
        Ok(units)
    }

    fn execute(
        &self,
        writer: &mut Writer<'_>,
        files: &[MigrationFile],
        hasher: &dyn ContentHasher,
        policy: &ExecutionPolicy,
        safety: &ReleaseSafety,
    ) -> Result<LiveExecutionReport, Error> {
        let roles = &self.runtime_roles;
        let versions = self.versions;
        let mut history = if roles.is_empty() {
            writer.read_history_with_versions(Idle, versions)?
        } else {
            // If defaults grant unsafe writes on a freshly created history table,
            // do not publish that table or run any migration SQL.
            writer.connection.command("BEGIN", InTransaction, "BEGIN")?;
            let history = writer.read_history_with_versions(InTransaction, versions)?;
            roles.verify_transaction(&mut writer.connection, sha256_lineage(&history))?;
            writer.connection.command("COMMIT", Idle, "COMMIT")?;
            history
        };
        let imported = sha256_lineage(&history);
        verify_files(files, hasher)?;
        // Self-heal an orphaned `completed = false` concurrent-index intent left by a
        // prior failed lock_timeout/pre-build abort ONLY when the index is proven
        // absent, no active index build is running, and no invalid shell remains.
        heal_aborted_absent_index_intent(writer, files, &mut history, policy, safety, versions)?;
        let (plan, admitted) = safety.prepare_with_mode(files, &history, policy, true, versions)?;
        let units = self.verify_plan(&mut writer.connection, &plan, &admitted, policy)?;
        if plan.pending.is_empty() && !roles.is_empty() {
            writer.connection.command("BEGIN", InTransaction, "BEGIN")?;
            roles.sync_with_mode(&mut writer.connection, imported, self.explicit_runtime_acl)?;
            writer.connection.command("COMMIT", Idle, "COMMIT")?;
        }
        // Admission guarantees a schema operation and one execution unit per file.
        if !units
            .iter()
            .map(|u| u.version)
            .eq(plan.pending.iter().map(|f| f.version))
        {
            return Err(Error::Protocol(
                "expected exactly one execution unit per pending file",
            ));
        }
        for ((file, unit), admitted) in plan.pending.iter().zip(&units).zip(admitted) {
            install_timeouts(
                &mut writer.connection,
                unit.lock_timeout_ms,
                unit.statement_timeout_ms,
            )?;
            self.execute_file(writer, file, unit, imported, &admitted)?;
        }
        let units_executed = units.len();
        Ok(LiveExecutionReport {
            already_applied: plan.already_applied,
            applied: plan.pending.iter().map(|f| f.version).collect(),
            release_phase: plan.release_phase,
            units_executed,
        })
    }

    fn check_grantees(
        &self,
        conn: &mut Connection<'_>,
        plan: &MigrationPlan,
        admitted: &[FileAdmission],
    ) -> Result<(), Error> {
        if admitted.iter().all(|file| file.grant_roles.is_empty()) {
            return Ok(());
        }
        let result = conn.query("SELECT current_user, session_user", Idle)?;
        let [row] = result.rows.as_slice() else {
            return Err(Error::Protocol("expected two live migration role names"));
        };
        let [Some(current), Some(session)] = row.as_slice() else {
            return Err(Error::Protocol("expected two live migration role names"));
        };
        if result.tag != "SELECT 1" || current.is_empty() || session.is_empty() {
            return Err(Error::Protocol("expected two live migration role names"));
        }
        for (file, admission) in plan.pending.iter().zip(admitted) {
            if admission.grant_roles.iter().any(|name| {
                name.as_bytes() == current || name.as_bytes() == session || name == self.role
            }) {
                return Err(crate::PlanningError::SafetyGate {
                    version: file.version,
                    rule: SELF_GRANT,
                }
                .into());
            }
            if self.explicit_runtime_acl
                && admission
                    .grant_roles
                    .iter()
                    .any(|name| !self.runtime_roles.contains(name))
            {
                return Err(Error::RuntimeRoles(
                    "runtime GRANT target must be declared via --runtime-role in explicit ACL mode",
                ));
            }
        }
        Ok(())
    }

    fn execute_file(
        &self,
        writer: &mut Writer<'_>,
        file: &MigrationFile,
        unit: &ExecutionUnit<'_>,
        imported: bool,
        admitted: &FileAdmission,
    ) -> Result<(), Error> {
        let roles = &self.runtime_roles;
        let explicit_runtime_acl = self.explicit_runtime_acl;
        let exec_role = self.execution_roles.role_for(file.version);
        let approvals = &admitted.approvals;
        match unit.mode {
            ExecutionMode::Transactional => {
                writer.connection.command("BEGIN", InTransaction, "BEGIN")?;
                if let Some(exec_role) = exec_role {
                    writer.connection.command(
                        &format!(r#"SET LOCAL ROLE "{exec_role}""#),
                        InTransaction,
                        "SET",
                    )?;
                }
                // These indices omit the same leading timeout metadata as the unit.
                let checks = &admitted.catalog_checks;
                for (index, sql) in unit.statements.iter().enumerate() {
                    if let Some(name) = checks.get(&index) {
                        reject_shadow(&mut writer.connection, file, name, InTransaction)?;
                    }
                    writer.connection.query(sql, InTransaction)?;
                }
                if exec_role.is_some() {
                    writer
                        .connection
                        .command("RESET ROLE", InTransaction, "RESET")?;
                }
                roles.sync_with_mode(&mut writer.connection, imported, explicit_runtime_acl)?;
                writer.insert_native_revision(file, true, InTransaction, approvals, roles)?;
                writer.connection.command("COMMIT", Idle, "COMMIT")
                // On any error, Writer::finish rolls back a still-open transaction
                // before it attempts to release the singleton claim.
            }
            ExecutionMode::NonTransactional => {
                if let Some(index) = &admitted.concurrent_index {
                    let [sql] = unit.statements.as_slice() else {
                        return Err(Error::Protocol("expected one standalone statement"));
                    };
                    writer.connection.command("BEGIN", InTransaction, "BEGIN")?;
                    let table_oid = index.target_before_create(&mut writer.connection)?;
                    index.probe_table_lock(&mut writer.connection, exec_role)?;
                    writer.insert_index_intent(file, table_oid, roles)?;
                    writer.connection.command("COMMIT", Idle, "COMMIT")?;
                    // Phase-1 table lock was verified under `lock_timeout_ms` above.
                    // Clear `lock_timeout` during the non-blocking `CREATE INDEX CONCURRENTLY`
                    // (and any invalid-shell `DROP INDEX CONCURRENTLY` cleanup) so PostgreSQL
                    // Phase-3 `WaitForLockers` (`VirtualXactLock`) is bounded by
                    // `statement_timeout` instead of aborting after a multi-minute scan behind
                    // unrelated concurrent database transactions.
                    writer
                        .connection
                        .command("SET lock_timeout = '0ms'", Idle, "SET")?;
                    if let Some(exec_role) = exec_role {
                        writer.connection.command(
                            &format!(r#"SET ROLE "{exec_role}""#),
                            Idle,
                            "SET",
                        )?;
                    }
                    let create_result = writer.connection.command(sql, Idle, "CREATE INDEX");
                    if exec_role.is_some() && writer.connection.status() == Some(Idle) {
                        writer.connection.command("RESET ROLE", Idle, "RESET")?;
                    }
                    if let Err(create_err) = create_result {
                        if writer.connection.status() == Some(Idle) {
                            let cleanup = cleanup_aborted_concurrent_index(
                                writer, file, index, table_oid, exec_role,
                            );
                            if writer.connection.status() == Some(Idle) {
                                let _ = writer.connection.command(
                                    &format!("SET lock_timeout = '{}ms'", unit.lock_timeout_ms),
                                    Idle,
                                    "SET",
                                );
                            }
                            return Err(create_err.with_index_cleanup(cleanup));
                        }
                        return Err(create_err);
                    }
                    writer.connection.command(
                        &format!("SET lock_timeout = '{}ms'", unit.lock_timeout_ms),
                        Idle,
                        "SET",
                    )?;
                    writer.connection.command("BEGIN", InTransaction, "BEGIN")?;
                    return finish_index_transaction(
                        writer,
                        file,
                        index,
                        table_oid,
                        roles,
                        explicit_runtime_acl,
                        imported,
                    );
                }
                if approvals.is_empty() {
                    writer.insert_revision(file, HistoryOrigin::Native, false, Idle)?;
                } else {
                    writer.connection.command("BEGIN", InTransaction, "BEGIN")?;
                    writer.insert_native_revision(file, false, InTransaction, approvals, roles)?;
                    writer.connection.command("COMMIT", Idle, "COMMIT")?;
                }
                if admitted.concurrent_index_drops {
                    // Concurrent index drops take ShareUpdateExclusiveLock and wait for
                    // concurrent transactions (`WaitForLockers`), bounded by
                    // `statement_timeout` rather than aborting under `lock_timeout`.
                    writer
                        .connection
                        .command("SET lock_timeout = '0ms'", Idle, "SET")?;
                }
                if let Some(exec_role) = exec_role {
                    writer.connection.command(
                        &format!(r#"SET ROLE "{exec_role}""#),
                        Idle,
                        "SET",
                    )?;
                }
                let query_result = unit
                    .statements
                    .iter()
                    .try_for_each(|sql| writer.connection.query(sql, Idle).map(|_| ()));
                if exec_role.is_some() && writer.connection.status() == Some(Idle) {
                    writer.connection.command("RESET ROLE", Idle, "RESET")?;
                }
                if admitted.concurrent_index_drops && writer.connection.status() == Some(Idle) {
                    let restore = writer.connection.command(
                        &format!("SET lock_timeout = '{}ms'", unit.lock_timeout_ms),
                        Idle,
                        "SET",
                    );
                    if query_result.is_ok() {
                        restore?;
                    }
                }
                query_result?;
                if roles.is_empty() {
                    writer.complete_revision(file, Idle)
                } else {
                    writer.connection.command("BEGIN", InTransaction, "BEGIN")?;
                    roles.sync_with_mode(&mut writer.connection, imported, explicit_runtime_acl)?;
                    writer.complete_revision(file, InTransaction)?;
                    writer.connection.command("COMMIT", Idle, "COMMIT")
                }
            }
        }
    }
}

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
    )?;
    Ok(file.version)
}

fn finish_index_transaction(
    writer: &mut Writer<'_>,
    file: &MigrationFile,
    index: &ConcurrentIndex,
    table_oid: u32,
    roles: &RuntimeRoles,
    explicit_runtime_acl: bool,
    imported: bool,
) -> Result<(), Error> {
    index.verify_valid(&mut writer.connection, table_oid)?;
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

fn cleanup_aborted_concurrent_index(
    writer: &mut Writer<'_>,
    file: &MigrationFile,
    index: &ConcurrentIndex,
    table_oid: u32,
    exec_role: Option<&str>,
) -> Result<(), Error> {
    use crate::concurrent_index::AbortedIndexState;
    match index.probe_aborted_state(&mut writer.connection, table_oid)? {
        AbortedIndexState::Absent => writer.delete_aborted_index_intent(file, table_oid),
        AbortedIndexState::InvalidOnTarget => {
            index.drop_invalid_concurrently(&mut writer.connection, exec_role)?;
            if index.probe_aborted_state(&mut writer.connection, table_oid)?
                == AbortedIndexState::Absent
            {
                writer.delete_aborted_index_intent(file, table_oid)?;
            }
            Ok(())
        }
        AbortedIndexState::PresentOrActive => Ok(()),
    }
}

fn heal_aborted_absent_index_intent(
    writer: &mut Writer<'_>,
    files: &[MigrationFile],
    history: &mut Vec<crate::RecordedRevision>,
    policy: &ExecutionPolicy,
    safety: &ReleaseSafety,
    versions: VersionMode,
) -> Result<(), Error> {
    use crate::concurrent_index::AbortedIndexState;
    let mut dirty = history
        .iter()
        .enumerate()
        .filter(|(_, revision)| !revision.completed);
    let Some((pos, revision)) = dirty.next() else {
        return Ok(());
    };
    if revision.origin != HistoryOrigin::Native || dirty.next().is_some() {
        return Ok(());
    }
    let candidate_ver = revision.version;
    let candidate_sha = revision.checksum;
    let mut probe_history = history.clone();
    probe_history.remove(pos);
    let Ok((plan, admitted)) =
        safety.prepare_with_mode(files, &probe_history, policy, true, versions)
    else {
        return Ok(());
    };
    let Ok(units) = plan_execution_with_versions(&plan, policy, versions) else {
        return Ok(());
    };
    let (Some(file), Some(_unit), Some(index)) = (
        plan.pending
            .first()
            .filter(|f| f.version == candidate_ver && f.checksum == candidate_sha),
        units
            .first()
            .filter(|u| u.version == candidate_ver && u.mode == ExecutionMode::NonTransactional),
        admitted.first().and_then(|a| a.concurrent_index.as_ref()),
    ) else {
        return Ok(());
    };
    let Some(table_oid) = writer.index_intent_idle(file)? else {
        return Ok(());
    };
    if index.probe_aborted_state(&mut writer.connection, table_oid)? == AbortedIndexState::Absent
        && index.target_has_no_invalid_indexes(&mut writer.connection, table_oid)?
    {
        writer.delete_aborted_index_intent(file, table_oid)?;
        history.remove(pos);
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
