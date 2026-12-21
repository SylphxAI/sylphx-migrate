use sylphx_pgwire::TxStatus::{self, Idle, InTransaction};

use crate::{
    ExecutionMode, ExecutionPolicy, HistoryOrigin, LiveMigrateError as Error, MigrationFile,
    ReleaseSafety, RuntimeRoles,
    concurrent_index::{AbortedIndexState, ConcurrentIndex},
    execution::plan_execution_with_versions,
    filename::VersionMode,
    ledger::Writer,
    runner::{finish_index_transaction, install_timeouts},
    runtime_roles::ExecutionRoles,
};

pub(crate) fn cleanup_aborted_concurrent_index(
    writer: &mut Writer<'_>,
    file: &MigrationFile,
    index: &ConcurrentIndex,
    table_oid: u32,
    exec_role: Option<&str>,
) -> Result<(), Error> {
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

#[allow(clippy::too_many_arguments)]
pub(crate) fn heal_aborted_concurrent_index_intent(
    writer: &mut Writer<'_>,
    files: &[MigrationFile],
    history: &mut Vec<crate::RecordedRevision>,
    policy: &ExecutionPolicy,
    safety: &ReleaseSafety,
    versions: VersionMode,
    roles: &RuntimeRoles,
    explicit_runtime_acl: bool,
    execution_roles: &ExecutionRoles,
    imported: bool,
) -> Result<(), Error> {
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
    let (Some(file), Some(unit), Some(index)) = (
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
    // Never touch an index or intent while a builder is still active.
    if index.has_active_build(&mut writer.connection, table_oid)? {
        return Ok(());
    }
    let exec_role = execution_roles.role_for(file.version);
    match index.probe_aborted_state(&mut writer.connection, table_oid)? {
        AbortedIndexState::Absent => {
            if index.target_has_no_invalid_indexes(&mut writer.connection, table_oid)? {
                writer
                    .delete_aborted_index_intent(file, table_oid)
                    .map_err(|e| e.with_version(file.version))?;
                history.remove(pos);
            }
        }
        AbortedIndexState::InvalidOnTarget => {
            if exec_role.is_some() {
                execution_roles.verify_pending(
                    &mut writer.connection,
                    Idle,
                    std::slice::from_ref(file),
                )?;
            }
            install_timeouts(
                &mut writer.connection,
                unit.lock_timeout_ms,
                unit.statement_timeout_ms,
            )?;
            writer
                .connection
                .command("SET lock_timeout = '0ms'", Idle, "SET")?;
            let drop_res = index.drop_invalid_concurrently(&mut writer.connection, exec_role);
            if writer.connection.status() == Some(Idle) {
                let _ = writer.connection.command(
                    &format!("SET lock_timeout = '{}ms'", unit.lock_timeout_ms),
                    Idle,
                    "SET",
                );
            }
            drop_res.map_err(|e| e.with_version(file.version))?;
            if index.probe_aborted_state(&mut writer.connection, table_oid)?
                == AbortedIndexState::Absent
                && index.target_has_no_invalid_indexes(&mut writer.connection, table_oid)?
            {
                writer
                    .delete_aborted_index_intent(file, table_oid)
                    .map_err(|e| e.with_version(file.version))?;
                history.remove(pos);
            }
        }
        AbortedIndexState::PresentOrActive => {
            // Zero active builders exist (checked above). If the existing index
            // is proven valid, ready, live, and matches the exact expected
            // definition on `table_oid`, complete the revision atomically.
            if exec_role.is_some() {
                execution_roles.verify_pending(
                    &mut writer.connection,
                    Idle,
                    std::slice::from_ref(file),
                )?;
            }
            install_timeouts(
                &mut writer.connection,
                unit.lock_timeout_ms,
                unit.statement_timeout_ms,
            )?;
            writer.connection.command("BEGIN", InTransaction, "BEGIN")?;
            let finish_res = finish_index_transaction(
                writer,
                file,
                index,
                table_oid,
                roles,
                explicit_runtime_acl,
                imported,
                exec_role,
            );
            match finish_res {
                Ok(()) => {
                    history[pos].completed = true;
                }
                Err(err) => {
                    if matches!(
                        writer.connection.status(),
                        Some(InTransaction | TxStatus::Failed)
                    ) {
                        writer.connection.command("ROLLBACK", Idle, "ROLLBACK")?;
                    }
                    return Err(err.with_version(file.version));
                }
            }
        }
    }
    Ok(())
}
