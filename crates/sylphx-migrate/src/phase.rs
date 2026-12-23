//! Compatibility phase classification over the canonical PostgreSQL AST.

use std::{collections::BTreeSet, num::NonZeroU64};

use sylphx_sql::{
    Statement,
    ast::Setting,
    ast_ddl::{AlterAction, ConstraintKind, Ddl, Function, GrantTarget, Object, ObjectKind},
    ast_expr::{Expr, Literal},
};

use crate::admission::table_key;
use crate::filename::VersionMode;
use crate::sql_lint::{parse_migration_sql, setting_name};
use crate::{MigrateError, MigrationFile, MigrationPhase, MigrationPlan, PlanningError};

/// Controls AST-based migration phase enforcement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReleasePhasePolicy {
    /// Refuse mixed-phase files. If false, any contract operation makes the
    /// file contract; a header may never relabel it expand. Mixed releases are
    /// refused in either mode.
    pub strict_file_phases: bool,
}

impl Default for ReleasePhasePolicy {
    fn default() -> Self {
        Self {
            strict_file_phases: true,
        }
    }
}

/// Classifies one file by its SQL, not its filename phase.
///
/// | Phase | Parsed operations |
/// | --- | --- |
/// | Expand | Create table, database, schema, sequence, index (including unique and concurrent), role, view or function without replacement; grant; add a column with no inline identity, check, key or reference constraint that is nullable or has a non-NULL default; add a CHECK or FK constraint with NOT VALID; drop NOT NULL. |
/// | Expand | Create policy or enable/force RLS on an identically named table unconditionally created earlier in the same file. |
/// | Expand | Create a non-replacing, non-constraint trigger on a qualified table unconditionally created earlier in this file. |
/// | Expand | Revoke only on qualified relations or signature-matched routines unconditionally created earlier in this file. |
/// | Contract | All DROP forms (including concurrent index drops), TRUNCATE, type/name/schema changes, default changes, set NOT NULL, other column additions, other add/drop constraint, validate constraint, alter role or sequence, other revocations, rules, other triggers, replacing views/functions, and other RLS/policy changes. |
/// | Neither | `SET [LOCAL] lock_timeout` and `SET [LOCAL] statement_timeout`. A timeout-only file has no phase. |
/// | Neither | `COMMENT ON` is phase-neutral and records no phase. |
///
/// Every ALTER TABLE action is classified separately. Other statements (including
/// explicit transaction control, other session settings, and row changes) are
/// rejected by this schema gate. Syntax not in the canonical AST fails at
/// parse time. This is a syntactic compatibility
/// gate, not a claim that default expressions, uniqueness, lock behavior, or
/// catalog dependencies are safe for a particular database.
///
/// An optional, exact `-- migrate:phase expand` or `-- migrate:phase contract`
/// line in the initial block of line comments and blank lines asserts the AST
/// phase. The header ends at the first other line (including a block comment).
/// Malformed or duplicate directives in that block are refused. Comments
/// elsewhere and strings cannot declare a phase.
pub fn classify_migration_phase(
    file: &MigrationFile,
    policy: &ReleasePhasePolicy,
) -> Result<Option<MigrationPhase>, PlanningError> {
    let statements = parse_file_with_versions(file, VersionMode::Strict)?;
    inspect_phase(file, &statements, policy)
}

pub(crate) fn classify_file_with_versions(
    file: &MigrationFile,
    policy: &ReleasePhasePolicy,
    versions: VersionMode,
) -> Result<Option<MigrationPhase>, PlanningError> {
    if file.legacy_autocommit().is_some() {
        return Ok(reviewed_phase(&file.sql));
    }
    let statements = parse_file_with_versions(file, versions)?;
    inspect_phase_with_versions(file, &statements, policy, versions)
}

/// Opted-in sequential files predate release phases, including on fresh installs.
pub(crate) fn inspect_phase_with_versions(
    file: &MigrationFile,
    statements: &[Statement],
    policy: &ReleasePhasePolicy,
    versions: VersionMode,
) -> Result<Option<MigrationPhase>, PlanningError> {
    if versions.sequential(file.version) {
        return Ok(None);
    }
    inspect_phase(file, statements, policy)
}

/// Classifies all pending files in plan order and rejects a mixed release.
/// The legacy filename phase and already-applied revisions do not participate.
pub fn classify_release_phase(
    plan: &MigrationPlan,
    policy: &ReleasePhasePolicy,
) -> Result<Option<MigrationPhase>, PlanningError> {
    classify_release_with_versions(plan, policy, VersionMode::Strict)
}

pub(crate) fn classify_release_with_versions(
    plan: &MigrationPlan,
    policy: &ReleasePhasePolicy,
    versions: VersionMode,
) -> Result<Option<MigrationPhase>, PlanningError> {
    let mut phases = PendingPhases::default();
    for file in &plan.pending {
        phases.record(
            file.version,
            classify_file_with_versions(file, policy, versions)?,
        );
    }
    phases.finish()
}

pub(crate) fn parse_file_with_versions(
    file: &MigrationFile,
    versions: VersionMode,
) -> Result<Vec<Statement>, PlanningError> {
    file.validate_with_versions(versions)?;
    let statements = parse_migration_sql(&file.sql)?;
    if statements.is_empty() {
        return Err(MigrateError::EmptySql {
            version: file.version,
        }
        .into());
    }
    Ok(statements)
}

fn inspect_phase(
    file: &MigrationFile,
    statements: &[Statement],
    policy: &ReleasePhasePolicy,
) -> Result<Option<MigrationPhase>, PlanningError> {
    use MigrationPhase::{Contract, Expand};
    let declared = phase_header(file)?;
    let (expand, first) =
        scan_phases(statements).map_err(|statement| PlanningError::UnsupportedPhaseStatement {
            version: file.version,
            statement,
        })?;
    let contract = first.is_some();
    if expand && contract && policy.strict_file_phases {
        return Err(PlanningError::MixedPhasesInFile {
            version: file.version,
        });
    }
    let phase = if contract {
        Some(Contract)
    } else {
        expand.then_some(Expand)
    };
    if let (Some(declared), Some(actual)) = (declared, phase)
        && declared != actual
    {
        return Err(PlanningError::PhaseMismatch {
            version: file.version,
            declared,
            actual,
        });
    }
    Ok(phase)
}

#[path = "phase_report.rs"]
mod report;
pub use report::*;

/// Scheduling evidence for checksum-reviewed history only. Recognizes an exact
/// `-- sylphx:contract` line (case insensitive, anywhere, even in a body) or
/// the initial `-- migrate:phase contract` header, or a historical `-- contract:`
/// provenance line. `None` means unmarked, not
/// safe to expand. Does not verify a pin, classify SQL or authorize execution.
#[must_use]
pub fn reviewed_phase(sql: &str) -> Option<MigrationPhase> {
    (has_contract_phase_header(sql)
        || sql.lines().any(|line| {
            let line = line.trim();
            line.eq_ignore_ascii_case("-- sylphx:contract") || line.starts_with("-- contract:")
        }))
    .then_some(MigrationPhase::Contract)
}

// Track every action, including expand actions within a contract ALTER TABLE.
struct FirstContract {
    index: usize,
    kind: &'static str,
}
fn scan_phases(statements: &[Statement]) -> Result<(bool, Option<FirstContract>), usize> {
    use MigrationPhase::{Contract, Expand};
    let mut expand = false;
    let mut first = None;
    let mut created = BTreeSet::new();
    // Never use the RLS table_key alias for ACLs or triggers: unqualified names may
    // resolve in pg_catalog or a temporary schema before public. DROP,
    // RENAME and SET SCHEMA already make Contract sticky for the whole file.
    let mut tables = BTreeSet::new();
    let mut relations = BTreeSet::new();
    let mut sequences = BTreeSet::new();
    let mut functions = Vec::new();
    for (index, statement) in statements.iter().enumerate() {
        let mut record = |phase| match phase {
            Expand => expand = true,
            Contract => {
                first.get_or_insert_with(|| FirstContract {
                    index,
                    kind: report::kind(statement),
                });
            }
        };
        match statement {
            Statement::Ddl(ddl) => match ddl.as_ref() {
                Ddl::AlterTable(table) => {
                    let fresh = created.contains(table_key(&table.name));
                    for action in &table.actions {
                        match alter_phase(action, fresh) {
                            Expand => expand = true,
                            Contract => {
                                first.get_or_insert_with(|| FirstContract {
                                    index,
                                    kind: report::action_kind(action),
                                });
                            }
                        }
                    }
                }
                Ddl::Table(table) => {
                    if !table.if_not_exists {
                        created.insert(table_key(&table.name));
                        if matches!(table.persistence, None | Some("UNLOGGED")) {
                            tables.insert(&table.name);
                            relations.insert(&table.name);
                        }
                    }
                    record(Expand);
                }
                Ddl::Schema(..) | Ddl::Index(_) => record(Expand),
                Ddl::CreateSequence(seq) => {
                    if !seq.if_not_exists && !seq.temporary {
                        sequences.insert(&seq.name);
                        relations.insert(&seq.name);
                    }
                    record(Expand)
                }
                Ddl::View(false, name, .., temporary) => {
                    if !temporary {
                        relations.insert(name);
                    }
                    record(Expand)
                }
                Ddl::CreateDatabase(_)
                | Ddl::CreatePublication(..)
                | Ddl::CreateTablespace(_)
                | Ddl::CreateForeignDataWrapper { .. }
                | Ddl::ImportForeignSchema { .. }
                | Ddl::CreateForeignServer { .. }
                | Ddl::CreateForeignTable(_)
                | Ddl::CreateDomain(..)
                | Ddl::CreateCollation(..)
                | Ddl::CreateShellType(_)
                | Ddl::CreateFunctionCast(..)
                | Ddl::CreateBinaryCast(..)
                | Ddl::CreateInoutCast(..)
                | Ddl::CreateOperator(_)
                | Ddl::DefineBaseType(..)
                | Ddl::CreateComposite(..)
                | Ddl::CreateEnum(..)
                | Ddl::CreateRange(_) => record(Expand),
                Ddl::Function(function) if !function.replace => {
                    functions.push(function.as_ref());
                    record(Expand);
                }
                Ddl::Role(role) if !role.alter => record(Expand),
                Ddl::Grant(grant) if !grant.revoke => record(Expand),
                Ddl::Grant(grant) => {
                    let fresh = match &grant.target {
                        Some(GrantTarget::Objects(kind, objects)) if !objects.is_empty() => {
                            objects.iter().all(|object| {
                                eligible_name(&object.name)
                                    && match kind {
                                        ObjectKind::Table => relations.contains(&object.name),
                                        ObjectKind::Sequence => sequences.contains(&object.name),
                                        ObjectKind::Function | ObjectKind::Procedure => {
                                            functions.iter().any(|f| {
                                                f.is_procedure == (*kind == ObjectKind::Procedure)
                                                    && matches_function(f, object)
                                            })
                                        }
                                        _ => false,
                                    }
                            })
                        }
                        _ => false,
                    };
                    record(if fresh { Expand } else { Contract });
                }
                Ddl::AlterDefaultPrivileges(dp) if !dp.revoke => record(Expand),
                Ddl::Trigger(trigger)
                    if !trigger.replace
                        && !trigger.constraint
                        && eligible_name(&trigger.table)
                        && tables.contains(&trigger.table) =>
                {
                    record(Expand)
                }
                Ddl::Policy(policy) if created.contains(table_key(&policy.table)) => record(Expand),
                Ddl::DropCast(..)
                | Ddl::AlterOperator(_)
                | Ddl::AlterAggregate(_)
                | Ddl::DropOperator(_)
                | Ddl::Drop(_)
                | Ddl::DropOwned(..)
                | Ddl::DropDatabase(_)
                | Ddl::DropPublication(..)
                | Ddl::AlterPublication(..)
                | Ddl::DropCollation(..)
                | Ddl::DropTablespace(..)
                | Ddl::AlterSchema(..)
                | Ddl::AlterDatabase(..)
                | Ddl::AlterTablespace(..)
                | Ddl::AlterIndex(..)
                | Ddl::RenameIndex(..)
                | Ddl::IndexStatistics(..)
                | Ddl::AttachIndexPartition(..)
                | Ddl::ReassignOwned(..)
                | Ddl::AlterSequence(_)
                | Ddl::AlterComposite(..)
                | Ddl::AlterDomain(..)
                | Ddl::AddEnumValue(..)
                | Ddl::RenameEnumValue(..)
                | Ddl::RenameType(..)
                | Ddl::AlterTypeOwner(..)
                | Ddl::AlterTypeSet(..)
                | Ddl::AlterTypeSchema(..)
                | Ddl::AlterViewOwner {
                    materialized: false,
                    ..
                }
                | Ddl::AlterViewOptions { .. }
                | Ddl::AlterViewColumnDefault { .. }
                | Ddl::AlterViewRenameColumn { .. }
                | Ddl::AlterLargeObjectOwner { .. }
                | Ddl::Truncate(..)
                | Ddl::View(true, ..)
                | Ddl::Function(_)
                | Ddl::AlterFunction(..)
                | Ddl::AlterProcedure(..)
                | Ddl::AlterRoutine(..)
                | Ddl::Role(_)
                | Ddl::AlterDefaultPrivileges(_)
                | Ddl::Policy(_)
                | Ddl::AlterPolicy(_)
                | Ddl::Rule(..)
                | Ddl::Trigger(_)
                | Ddl::RenameTrigger { .. }
                | Ddl::CreateUserMapping { .. }
                | Ddl::AlterUserMapping { .. }
                | Ddl::DropUserMapping { .. }
                | Ddl::AlterForeignDataWrapper { .. }
                | Ddl::AlterForeignServer { .. }
                | Ddl::CreateTransform { .. }
                | Ddl::CreateSubscription(..)
                | Ddl::AlterSubscription(..)
                | Ddl::DropSubscription { .. }
                | Ddl::AlterForeignDataWrapperConnection { .. }
                | Ddl::CreateAccessMethod(..)
                | Ddl::CreateEventTrigger(..)
                | Ddl::AlterIndexColumnSet(..)
                | Ddl::AlterEventTrigger(..)
                | Ddl::DropEventTrigger(..) => record(Contract),
                Ddl::Comment(_) => {}
                Ddl::SecurityLabel(_)
                | Ddl::CreateOperatorClass(_)
                | Ddl::CreateOperatorFamily { .. }
                | Ddl::AlterOperatorMeta { .. }
                | Ddl::AlterOperatorClass { .. }
                | Ddl::AlterOperatorFamily { .. }
                | Ddl::CreateLanguage { .. }
                | Ddl::AlterGeneric { .. }
                | Ddl::DropOperatorClass(..)
                | Ddl::DropOperatorFamily(..)
                | Ddl::CreateAggregate(_)
                | Ddl::CreateStatistics(_)
                | Ddl::AlterStatisticsTarget { .. }
                | Ddl::CreateConversion { .. }
                | Ddl::CreateTextSearch { .. }
                | Ddl::AlterTextSearchDictionary { .. }
                | Ddl::AlterTextSearchConfiguration { .. }
                | Ddl::MaterializedView(..)
                | Ddl::AlterViewOwner {
                    materialized: true, ..
                }
                | Ddl::RefreshMaterializedView(..)
                | Ddl::Cluster(..)
                | Ddl::Repack(..)
                | Ddl::AlterIndexTablespace(..)
                | Ddl::AlterAllInTablespace { .. }
                | Ddl::ReindexSpec(..)
                | Ddl::Reindex(..)
                | Ddl::ReindexTable(..)
                | Ddl::ReindexSchema(..)
                | Ddl::RenameRule { .. } => {
                    return Err(index + 1);
                }
            },
            Statement::Setting(Setting::Set(_, name, _)) if setting_name(name).is_some() => {}
            _ => {
                return Err(index + 1);
            }
        }
    }
    Ok((expand, first))
}

// The scanner folds unquoted identifiers and decodes quoted identifiers.
// Compare components, never joined strings. Avoid locale and truncation ambiguity.
fn eligible_name(name: &[String]) -> bool {
    matches!(name, [schema, _] if !schema.starts_with("pg_")
        && !matches!(schema.as_str(), "information_schema" | "$user"))
        && name
            .iter()
            .all(|part| part.is_ascii() && (1..=63).contains(&part.len()))
}

fn matches_function(function: &Function, object: &Object) -> bool {
    // An omitted signature is not an explicit zero-argument signature.
    let Some(signature) = &object.signature else {
        return false;
    };
    // Mirror the parser: OUT-only arguments are not part of function identity.
    function.name == object.name
        && function
            .args
            .iter()
            .filter(|arg| arg.mode != Some("OUT"))
            .map(|arg| &arg.ty)
            .eq(signature)
}

fn alter_phase(action: &AlterAction, new_table: bool) -> MigrationPhase {
    use MigrationPhase::{Contract, Expand};
    match action {
        AlterAction::AddColumn(_, column) => {
            let mut not_null = false;
            let mut default = false;
            for constraint in &column.constraints {
                match &constraint.kind {
                    ConstraintKind::Null(required) => not_null |= required,
                    ConstraintKind::NullNoInherit | ConstraintKind::TableNotNull(..) => {
                        not_null = true;
                    }
                    ConstraintKind::Default(expr) => {
                        default |= !matches!(expr, Expr::Literal(Literal::Null));
                    }
                    ConstraintKind::Primary(_)
                    | ConstraintKind::Unique(_)
                    | ConstraintKind::Exclude(..)
                    | ConstraintKind::Check(..)
                    | ConstraintKind::Foreign(..)
                    | ConstraintKind::Identity(_)
                    | ConstraintKind::GeneratedStored(_)
                    | ConstraintKind::GeneratedVirtual(_) => return Contract,
                }
            }
            if !not_null || default {
                Expand
            } else {
                Contract
            }
        }
        AlterAction::AddConstraint {
            constraint,
            not_valid: true,
        } if matches!(
            constraint.kind,
            ConstraintKind::Check(..) | ConstraintKind::Foreign(..)
        ) =>
        {
            Expand
        }
        AlterAction::Null(_, false) => Expand,
        AlterAction::RowSecurity("ENABLE" | "FORCE") if new_table => Expand,
        AlterAction::DropColumn(..)
        | AlterAction::DropConstraint(..)
        | AlterAction::Type(..)
        | AlterAction::RenameConstraint(..)
        | AlterAction::RenameColumn(..)
        | AlterAction::Rename(..)
        | AlterAction::Schema(..)
        | AlterAction::Null(_, true)
        | AlterAction::Default(..)
        | AlterAction::Owner(_)
        | AlterAction::Inherit(..)
        | AlterAction::AttachPartition(..)
        | AlterAction::DetachPartition(..)
        | AlterAction::AddIdentity(..)
        | AlterAction::SetIdentity(..)
        | AlterAction::AddConstraintUsingIndex { .. }
        | AlterAction::DropIdentity(..)
        | AlterAction::DropExpression(..)
        | AlterAction::SetExpression(..)
        | AlterAction::SetStorage(..)
        | AlterAction::SetCompression(..)
        | AlterAction::SetStatistics(..)
        | AlterAction::ColumnOptions(..)
        | AlterAction::ResetColumnOptions(..)
        | AlterAction::GenericOptions(..)
        | AlterAction::ColumnGenericOptions(..)
        | AlterAction::SetTablespace(_)
        | AlterAction::SetAccessMethod(_)
        | AlterAction::ClusterIndex(_)
        | AlterAction::ReplicaIdentity(_)
        | AlterAction::SetLogged(_)
        | AlterAction::StorageOptions { .. }
        | AlterAction::AddConstraint { .. }
        | AlterAction::ValidateConstraint(_)
        | AlterAction::AlterConstraint { .. }
        | AlterAction::Trigger(..)
        | AlterAction::Rule(..)
        | AlterAction::OfType(_)
        | AlterAction::NotOf
        | AlterAction::SetWithoutOids
        | AlterAction::RowSecurity(_) => Contract,
    }
}

fn phase_header(file: &MigrationFile) -> Result<Option<MigrationPhase>, PlanningError> {
    let invalid = || PlanningError::InvalidPhaseHeader {
        version: file.version,
    };
    let mut declared = None;
    for line in file.sql.split(['\r', '\n']) {
        let line = line.trim_ascii_start();
        if line.is_empty() {
            continue;
        }
        let Some(comment) = line.strip_prefix("--") else {
            break;
        };
        let mut words = comment.split_ascii_whitespace();
        if words.next() != Some("migrate:phase") {
            continue;
        }
        let phase = match words.next() {
            Some("expand") => MigrationPhase::Expand,
            Some("contract") => MigrationPhase::Contract,
            _ => return Err(invalid()),
        };
        if declared.replace(phase).is_some() || words.next().is_some() {
            return Err(invalid());
        }
    }
    Ok(declared)
}

#[derive(Default)]
pub(crate) struct PendingPhases {
    expand: Vec<NonZeroU64>,
    contract: Vec<NonZeroU64>,
}

impl PendingPhases {
    pub(crate) fn record(&mut self, version: NonZeroU64, phase: Option<MigrationPhase>) {
        match phase {
            Some(MigrationPhase::Expand) => self.expand.push(version),
            Some(MigrationPhase::Contract) => self.contract.push(version),
            None => {}
        }
    }

    pub(crate) fn finish(self) -> Result<Option<MigrationPhase>, PlanningError> {
        match (self.expand.is_empty(), self.contract.is_empty()) {
            (false, false) => Err(PlanningError::MixedReleasePhases {
                expand_versions: self.expand,
                contract_versions: self.contract,
            }),
            (false, true) => Ok(Some(MigrationPhase::Expand)),
            (true, false) => Ok(Some(MigrationPhase::Contract)),
            (true, true) => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use MigrationPhase::{Contract, Expand};

    fn phase(sql: &str) -> Result<Option<MigrationPhase>, PlanningError> {
        let file = MigrationFile::parse_with_checksum(
            "20270127000310_acl.sql",
            sql,
            crate::ContentHash::from_bytes([0; 32]),
        )
        .unwrap();
        classify_migration_phase(&file, &ReleasePhasePolicy::default())
    }

    #[test]
    fn renaming_a_trigger_requires_contract() {
        let rename = "ALTER TRIGGER audit ON app.t RENAME TO audit_v2";
        assert_eq!(phase(rename), Ok(Some(Contract)));
        assert!(matches!(
            phase(&format!(
                "CREATE TABLE app.t (i int); CREATE TRIGGER audit AFTER INSERT ON app.t FOR EACH ROW EXECUTE FUNCTION app.log_row(); {rename}"
            )),
            Err(PlanningError::MixedPhasesInFile { .. })
        ));
    }

    #[test]
    fn trigger_requires_an_earlier_unconditional_table_creation() {
        let trigger = "CREATE TRIGGER audit AFTER INSERT ON app.t FOR EACH ROW EXECUTE FUNCTION app.log_row()";
        let create = "CREATE TABLE app.t (i int)";
        assert_eq!(phase(&format!("{create}; {trigger}")), Ok(Some(Expand)));
        assert_eq!(phase(trigger), Ok(Some(Contract)));
        for sql in [
            format!("{trigger}; {create}"),
            format!("CREATE TABLE IF NOT EXISTS app.t (i int); {trigger}"),
            format!("CREATE TABLE other.t (i int); {trigger}"),
            format!("CREATE VIEW app.t AS SELECT 1; {trigger}"),
            format!(
                "{create}; {}",
                trigger.replace("CREATE", "CREATE OR REPLACE")
            ),
            format!("{create}; {}", trigger.replace("app.t", "t")),
        ] {
            assert!(
                matches!(phase(&sql), Err(PlanningError::MixedPhasesInFile { .. })),
                "{sql}"
            );
        }
    }

    #[test]
    fn revoking_on_new_tables_is_expand() {
        assert_eq!(
            phase(
                "CREATE TABLE app.t (i int); CREATE TABLE public.u (i int);
            REVOKE ALL ON app.t, public.u FROM PUBLIC; GRANT SELECT ON app.t TO reader;"
            ),
            Ok(Some(Expand))
        );
    }

    #[test]
    fn revoking_on_new_function_signatures_is_expand() {
        assert_eq!(phase("CREATE FUNCTION app.f(x text DEFAULT NULL) RETURNS text LANGUAGE sql AS 'SELECT $1';
            CREATE FUNCTION app.f() RETURNS int LANGUAGE sql AS 'SELECT 1';
            REVOKE ALL ON FUNCTION app.f(text), app.f() FROM PUBLIC;
            GRANT EXECUTE ON FUNCTION app.f(text) TO reader;"), Ok(Some(Expand)));
    }

    #[test]
    fn existing_or_replaced_targets_remain_contract() {
        for sql in [
            "REVOKE ALL ON t FROM PUBLIC",
            "REVOKE ALL ON FUNCTION f(int) FROM PUBLIC",
            "CREATE OR REPLACE FUNCTION f(int) RETURNS int LANGUAGE sql AS 'SELECT $1';
             REVOKE ALL ON FUNCTION f(int) FROM PUBLIC",
        ] {
            assert_eq!(phase(sql), Ok(Some(Contract)), "{sql}");
        }
    }

    #[test]
    fn uncertain_revocations_conflict_with_expand_work() {
        for sql in [
            "CREATE TABLE IF NOT EXISTS t (i int); REVOKE ALL ON t FROM PUBLIC",
            "CREATE TABLE t (i int); REVOKE ALL ON t, old_table FROM PUBLIC",
            "CREATE TABLE app.t (i int); REVOKE ALL ON other.t FROM PUBLIC",
            "REVOKE ALL ON t FROM PUBLIC; CREATE TABLE t (i int)",
            "CREATE FUNCTION f() RETURNS int LANGUAGE sql AS 'SELECT 1'; REVOKE ALL ON FUNCTION f FROM PUBLIC",
        ] {
            assert!(
                matches!(phase(sql), Err(PlanningError::MixedPhasesInFile { .. })),
                "{sql}"
            );
        }
        for targets in [
            "app.f(text)",
            "other.f(int)",
            "app.f(int), app.f(text)",
            "app.f(int[])",
        ] {
            let sql = format!(
                "CREATE FUNCTION app.f(int) RETURNS int LANGUAGE sql AS 'SELECT $1';
                REVOKE ALL ON FUNCTION {targets} FROM PUBLIC"
            );
            assert!(
                matches!(phase(&sql), Err(PlanningError::MixedPhasesInFile { .. })),
                "{sql}"
            );
        }
    }

    #[test]
    fn revoke_requires_proven_identity() {
        for sql in [
            "CREATE TABLE public.pg_class (i int);\n-- data-migrate:approve MIG002 DB-42: restrict access\nREVOKE SELECT ON TABLE pg_class FROM PUBLIC;",
            "CREATE TABLE t(i int); REVOKE ALL ON t FROM PUBLIC",
            "CREATE TABLE t(i int); REVOKE ALL ON public.t FROM PUBLIC",
            r#"CREATE TABLE app."Foo"(i int); REVOKE ALL ON app.foo FROM PUBLIC"#,
            "CREATE TABLE IF NOT EXISTS app.t(i int); REVOKE ALL ON app.t FROM PUBLIC",
            "CREATE TABLE pg_catalog.t(i int); REVOKE ALL ON pg_catalog.t FROM PUBLIC",
            "CREATE TABLE app.t(i int); ALTER TABLE app.t SET SCHEMA other; REVOKE ALL ON app.t FROM PUBLIC",
            "CREATE TABLE app.t(i int); ALTER TABLE app.t RENAME TO u; REVOKE ALL ON app.t FROM PUBLIC",
            "CREATE TABLE app.t(i int); DROP TABLE app.t; REVOKE ALL ON app.t FROM PUBLIC",
            "CREATE TABLE app.t(i int); REVOKE ALL ON SEQUENCE app.t FROM PUBLIC",
            "CREATE FUNCTION f(int) RETURNS int LANGUAGE sql AS 'SELECT $1'; REVOKE EXECUTE ON FUNCTION f(int) FROM PUBLIC",
            "CREATE OR REPLACE FUNCTION app.f(int) RETURNS int LANGUAGE sql AS 'SELECT $1'; REVOKE EXECUTE ON FUNCTION app.f(int) FROM PUBLIC",
            "CREATE FUNCTION app.f(int) RETURNS int LANGUAGE sql AS 'SELECT $1'; REVOKE EXECUTE ON FUNCTION app.f(text) FROM PUBLIC",
            "CREATE FUNCTION app.f(int) RETURNS int LANGUAGE sql AS 'SELECT $1'; REVOKE EXECUTE ON PROCEDURE app.f(int) FROM PUBLIC",
        ] {
            let file = MigrationFile::parse_with_checksum(
                "20270127000310_acl.sql",
                sql,
                crate::ContentHash::from_bytes([0; 32]),
            )
            .unwrap();
            assert_eq!(
                classify_migration_phase(
                    &file,
                    &ReleasePhasePolicy {
                        strict_file_phases: false
                    }
                ),
                Ok(Some(Contract)),
                "{sql}"
            );
        }
    }

    #[test]
    fn qualified_compatible_targets_expand() {
        for sql in [
            r#"CREATE TABLE APP."Foo"(i int); REVOKE ALL ON app."Foo" FROM PUBLIC"#,
            "CREATE VIEW app.v AS SELECT 1; REVOKE ALL ON TABLE app.v FROM PUBLIC",
            "CREATE SEQUENCE app.s; REVOKE ALL ON SEQUENCE app.s FROM PUBLIC; REVOKE ALL ON TABLE app.s FROM PUBLIC",
            "CREATE PROCEDURE app.p(int) LANGUAGE sql AS 'SELECT 1'; REVOKE EXECUTE ON PROCEDURE app.p(int) FROM PUBLIC",
        ] {
            assert_eq!(phase(sql), Ok(Some(Expand)), "{sql}");
        }
    }
}
