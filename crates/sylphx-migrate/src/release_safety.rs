use crate::filename::VersionMode;
use crate::{
    ExecutionPolicy, MigrationFile, MigrationPlan, PlanningError, RecordedRevision, ReleasePhase,
    SqlLintOptions,
    admission::{FileAdmission, inspect},
    execution::plan_execution_with_versions,
    phase::{classify_file_with_versions, classify_release_with_versions},
    plan_release_execution,
    reconcile::{ApplyOrder, reconcile_base, reconcile_pending_with_versions, require_after},
};

const EXPAND_BEFORE_CONTRACT: &str =
    "pending expand migrations must be applied before executing the contract phase";

/// Pending release admission checks, shared by lint, plan and apply.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ReleaseSafety {
    /// Authorizes the contract phase after cutover, not individual destructive statements.
    pub allow_contract: bool,
    /// Optional selective phase execution filter (`Expand` or `Contract`) for
    /// staged Expand -> Drain -> Contract rollouts.
    pub phase_filter: Option<ReleasePhase>,
    /// Additional tenant column names. The live release search path is fixed to public.
    pub lint_options: SqlLintOptions,
}

impl ReleaseSafety {
    /// Applies admission to every pending file. Already-recorded SQL is never re-linted.
    pub fn check(
        &self,
        plan: &MigrationPlan,
        policy: &ExecutionPolicy,
    ) -> Result<(), PlanningError> {
        self.admit(plan, policy, VersionMode::Strict)?;
        plan_release_execution(plan, policy).map(|_| ())
    }

    /// Reconciles verified file identities against history and admits the resulting pending release.
    /// Does not check the underlying database or execute SQL.
    pub fn plan(
        &self,
        files: &[MigrationFile],
        history: &[RecordedRevision],
        policy: &ExecutionPolicy,
    ) -> Result<MigrationPlan, PlanningError> {
        self.plan_counted(files, history, policy, VersionMode::Strict)
            .map(|(plan, _)| plan)
    }

    /// Like [Self::plan], also admitting positive 1–7 digit SQLx versions.
    /// Only these short IDs are exempt from expand/contract classification.
    pub fn plan_with_legacy_sequential_versions(
        &self,
        files: &[MigrationFile],
        history: &[RecordedRevision],
        policy: &ExecutionPolicy,
    ) -> Result<MigrationPlan, PlanningError> {
        self.plan_counted(files, history, policy, VersionMode::LegacySqlx)
            .map(|(plan, _)| plan)
    }

    // Keep the actual execution count for lint without running the planner twice.
    pub(crate) fn plan_counted(
        &self,
        files: &[MigrationFile],
        history: &[RecordedRevision],
        policy: &ExecutionPolicy,
        versions: VersionMode,
    ) -> Result<(MigrationPlan, usize), PlanningError> {
        let (plan, _) = self.prepare_with_mode(files, history, policy, false, versions)?;
        let units = plan_execution_with_versions(&plan, policy, versions)?.len();
        Ok((plan, units))
    }

    pub(crate) fn prepare(
        &self,
        files: &[MigrationFile],
        history: &[RecordedRevision],
        policy: &ExecutionPolicy,
    ) -> Result<(MigrationPlan, Vec<FileAdmission>), PlanningError> {
        self.prepare_with_mode(files, history, policy, false, VersionMode::Strict)
    }

    pub(crate) fn prepare_with_mode(
        &self,
        files: &[MigrationFile],
        history: &[RecordedRevision],
        policy: &ExecutionPolicy,
        require_expand_applied_for_contract: bool,
        versions: VersionMode,
    ) -> Result<(MigrationPlan, Vec<FileAdmission>), PlanningError> {
        let mut plan = match self.phase_filter {
            None => reconcile_pending_with_versions(files, history, versions)?,
            Some(selected) => {
                let base = reconcile_base(files, history, versions)?;
                let mut pending = Vec::new();
                for file in base.unapplied {
                    if file.legacy_autocommit().is_none() {
                        versions.check_pending(file.version)?;
                    }
                    let file_phase = classify_file_with_versions(file, &policy.phases, versions)?;
                    let out_of_order_deferred_contract = base.order == ApplyOrder::Linear
                        && base.max_applied.is_some_and(|m| file.version <= m)
                        && file_phase == Some(ReleasePhase::Contract);
                    if base.order == ApplyOrder::Linear && !out_of_order_deferred_contract {
                        require_after(file.version, base.max_applied)?;
                    }
                    match selected {
                        ReleasePhase::Expand => {
                            if file_phase != Some(ReleasePhase::Contract) {
                                pending.push(file.clone());
                            }
                        }
                        ReleasePhase::Contract => {
                            if file_phase == Some(ReleasePhase::Contract) {
                                pending.push(file.clone());
                            } else if require_expand_applied_for_contract
                                && (file_phase == Some(ReleasePhase::Expand)
                                    || file.legacy_autocommit().is_some())
                            {
                                return Err(PlanningError::SafetyGate {
                                    version: file.version,
                                    rule: EXPAND_BEFORE_CONTRACT,
                                });
                            }
                        }
                    }
                }
                MigrationPlan {
                    already_applied: base.already_applied,
                    pending,
                    release_phase: None,
                }
            }
        };
        let admitted = self.admit(&plan, policy, versions)?;
        plan.release_phase = classify_release_with_versions(&plan, &policy.phases, versions)?;
        Ok((plan, admitted))
    }

    fn admit(
        &self,
        plan: &MigrationPlan,
        policy: &ExecutionPolicy,
        versions: VersionMode,
    ) -> Result<Vec<FileAdmission>, PlanningError> {
        let contract_authorized =
            self.allow_contract || self.phase_filter == Some(ReleasePhase::Contract);
        plan.pending
            .iter()
            .map(|file| {
                let admitted = if file.legacy_autocommit().is_some() {
                    FileAdmission::default()
                } else {
                    inspect(versions, file, &self.lint_options)?
                };
                let phase = classify_file_with_versions(file, &policy.phases, versions)?;
                if phase == Some(ReleasePhase::Contract) && !contract_authorized {
                    return Err(PlanningError::ContractNotAllowed {
                        version: file.version,
                    });
                }
                Ok(admitted)
            })
            .collect()
    }
}

#[cfg(test)]
mod sequential_tests {
    #[test]
    fn execution_waits_for_reviewed_expand_before_contract() {
        let mut file = crate::MigrationFile::parse(
            "202703010001_seed.sql",
            "CREATE TABLE demo (id bigint);",
            &crate::directory::NativeSha256,
        )
        .unwrap();
        file.pin_legacy_sql(file.checksum, false).unwrap();
        let safety = ReleaseSafety {
            phase_filter: Some(ReleasePhase::Contract),
            ..Default::default()
        };
        assert!(matches!(
            safety.prepare_with_mode(
                &[file],
                &[],
                &ExecutionPolicy::default(),
                true,
                VersionMode::Strict
            ),
            Err(PlanningError::SafetyGate {
                rule: EXPAND_BEFORE_CONTRACT,
                ..
            })
        ));
    }
    use super::*;
    use crate::{
        ContentHash, HistoryOrigin, MigrateError,
        tests::{TestHasher, revision},
    };

    fn migration(prefix: &str, sql: &str) -> MigrationFile {
        MigrationFile::parse_with_legacy_sequential_versions(
            &format!("{prefix}_init.sql"),
            sql,
            &TestHasher,
        )
        .unwrap()
    }

    #[test]
    fn sequential_dml_runs_once_and_forward_dml_is_still_refused() {
        let file = migration("0051", "INSERT INTO seed VALUES (1);");
        let mut history = [revision(&file, HistoryOrigin::SqlxTakeover)];
        assert!(matches!(
            classify_file_with_versions(
                &file,
                &crate::ReleasePhasePolicy::default(),
                VersionMode::LegacySqlx
            ),
            Ok(None)
        ));
        let files = [file];
        let policy = ExecutionPolicy::default();
        for phase_filter in [None, Some(ReleasePhase::Expand)] {
            let safety = ReleaseSafety {
                phase_filter,
                ..ReleaseSafety::default()
            };
            assert!(safety.plan(&files, &history, &policy).is_err());
            let plan = safety
                .plan_with_legacy_sequential_versions(&files, &history, &policy)
                .unwrap();
            assert_eq!(plan.already_applied, [files[0].version]);
            assert!(plan.pending.is_empty());
            let fresh = safety
                .plan_with_legacy_sequential_versions(&files, &[], &policy)
                .unwrap();
            assert_eq!(fresh.pending, files);
            assert_eq!(fresh.release_phase, None);
            let forward = migration("202612140001", "INSERT INTO seed VALUES (2);");
            assert!(
                safety
                    .plan_with_legacy_sequential_versions(
                        &[files[0].clone(), forward],
                        &history,
                        &policy
                    )
                    .is_err()
            );
        }
        history[0].checksum = ContentHash::from_bytes([2; 32]);
        assert!(matches!(
            ReleaseSafety::default()
                .plan_with_legacy_sequential_versions(&files, &history, &policy),
            Err(PlanningError::Migration(
                MigrateError::ChecksumMismatch { .. }
            ))
        ));
    }

    #[test]
    fn sequential_seeds_cannot_run_arbitrary_dml_or_bypass_admission() {
        for sql in [
            "INSERT INTO seed SELECT 1;",
            "INSERT INTO seed VALUES (nextval('seq'));",
            "INSERT INTO seed VALUES (1) RETURNING id;",
            "INSERT INTO _sqlx_migrations VALUES (1);",
            "INSERT INTO seed VALUES (1); COMMIT;",
        ] {
            let result = ReleaseSafety::default().plan_with_legacy_sequential_versions(
                &[migration("0051", sql)],
                &[],
                &ExecutionPolicy::default(),
            );
            assert!(result.is_err(), "{sql}");
        }
    }

    #[test]
    fn sequential_pending_is_numeric_and_eight_digit_takeover_only_stays_blocked() {
        let sql = "CREATE TABLE demo (id BIGINT PRIMARY KEY);";
        let policy = ExecutionPolicy::default();
        let files = [
            migration("0010", sql),
            migration("2", "CREATE TABLE earlier (id BIGINT PRIMARY KEY);"),
        ];
        for phase_filter in [None, Some(ReleasePhase::Expand)] {
            let safety = ReleaseSafety {
                phase_filter,
                ..ReleaseSafety::default()
            };
            let plan = safety
                .plan_with_legacy_sequential_versions(&files, &[], &policy)
                .unwrap();
            assert_eq!(plan.pending, [files[1].clone(), files[0].clone()]);
            assert!(matches!(
                safety.plan_with_legacy_sequential_versions(
                    &[migration("20260101", sql)],
                    &[],
                    &policy
                ),
                Err(PlanningError::Migration(
                    MigrateError::LegacyOnlyPending { .. }
                ))
            ));
            assert!(matches!(
                safety.plan_with_legacy_sequential_versions(
                    &[migration("0001", sql), migration("1", sql)],
                    &[],
                    &policy
                ),
                Err(PlanningError::Migration(
                    MigrateError::DuplicateVersion { .. }
                ))
            ));
        }
    }
}
