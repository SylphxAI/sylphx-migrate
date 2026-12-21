use super::*;

impl LiveMigrator<'_> {
    pub(super) fn verify_plan<'p>(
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

    pub(super) fn execute(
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
