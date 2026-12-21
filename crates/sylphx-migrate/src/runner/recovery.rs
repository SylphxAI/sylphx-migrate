use super::*;

pub(super) fn cleanup_aborted_concurrent_index(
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

pub(super) fn heal_aborted_absent_index_intent(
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
