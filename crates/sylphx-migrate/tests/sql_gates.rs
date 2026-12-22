//! Integration tests at the SQL text and migration-plan boundaries.

use sylphx_migrate::{
    ContentHash, FileSafetyReport, HistoryOrigin, MigrateError, MigrationFile, RecordedRevision,
    ReleasePhase, SafetyPolicy, SafetyViolation, SqlLintOptions, StatementOp,
    classify_sql_statements, lint_migration_file, lint_migration_plan, lint_migration_sql,
    plan_migrations,
};

const LOCK_TIMEOUT_SQL: &str = "SET lock_timeout = '3s';";

fn expand(sql: &str) -> Vec<SafetyViolation> {
    lint_migration_sql(
        ReleasePhase::Expand,
        sql,
        &SafetyPolicy::strict_default(),
        &SqlLintOptions::default(),
    )
    .unwrap()
}

#[test]
fn clean_expand_uses_the_same_table_for_implicit_and_explicit_schema() {
    let sql = "SET lock_timeout = '3s';
        CREATE TABLE EVENTS (org_id bigint NOT NULL, id bigint, PRIMARY KEY (org_id, id));
        ALTER TABLE public.events ENABLE ROW LEVEL SECURITY;
        CREATE UNIQUE INDEX CONCURRENTLY events_org_idx ON events (org_id, id);";
    assert_eq!(
        classify_sql_statements(sql, &SqlLintOptions::default()).unwrap(),
        [
            StatementOp::SetLockTimeout { millis: 3_000 },
            StatementOp::CreateTable {
                name: "public.events".into(),
                has_tenant_key: true,
            },
            StatementOp::EnableRowLevelSecurity {
                table: "public.events".into(),
            },
            StatementOp::CreateIndex { concurrent: true },
        ],
    );
    assert!(expand(sql).is_empty());
}

#[test]
fn cluster_preferences_are_ddl_and_require_a_lock_timeout() {
    for sql in [
        "ALTER TABLE accounts CLUSTER ON account_idx",
        "ALTER TABLE accounts SET WITHOUT CLUSTER",
    ] {
        assert_eq!(
            classify_sql_statements(sql, &SqlLintOptions::default()).unwrap(),
            [StatementOp::OtherDdl],
        );
        assert_eq!(expand(sql), [SafetyViolation::MissingLockTimeout]);
    }
}

#[test]
fn ddl_requires_a_preceding_lock_timeout_not_a_statement_timeout() {
    assert_eq!(
        expand(
            "-- SET lock_timeout = '3s';
 SET statement_timeout TO '500ms';
            CREATE TABLE labels (id bigint); SET lock_timeout = '3s';"
        ),
        [SafetyViolation::MissingLockTimeout],
    );
}

#[test]
fn supports_explicit_literal_units_and_reset() {
    let sql = "SET LOCAL LOCK_TIMEOUT = '3s';
        SET statement_timeout TO '  500 ms  ';
        SET SESSION lock_timeout = '5000';
        SET lock_timeout = 5000;
        SET statement_timeout TO '1min';
        SET statement_timeout TO '1000us';
        SET lock_timeout = '0ms';
        RESET lock_timeout;
        RESET statement_timeout;
        RESET ALL;";
    assert_eq!(
        classify_sql_statements(sql, &SqlLintOptions::default()).unwrap(),
        [
            StatementOp::SetLockTimeout { millis: 3_000 },
            StatementOp::SetStatementTimeout { millis: 500 },
            StatementOp::SetLockTimeout { millis: 5_000 },
            StatementOp::SetLockTimeout { millis: 5_000 },
            StatementOp::SetStatementTimeout { millis: 60_000 },
            StatementOp::SetStatementTimeout { millis: 1 },
            StatementOp::SetLockTimeout { millis: 0 },
            StatementOp::SetLockTimeout { millis: 0 },
            StatementOp::SetStatementTimeout { millis: 0 },
            StatementOp::SetLockTimeout { millis: 0 },
            StatementOp::SetStatementTimeout { millis: 0 },
        ],
    );
}

#[test]
fn expand_rejects_excessive_disabled_and_reset_lock_timeouts() {
    for (setting, configured_ms) in [
        ("SET lock_timeout = '0'", 0),
        ("SET lock_timeout = '10s'", 10_000),
        ("RESET lock_timeout", 0),
        ("RESET ALL", 0),
    ] {
        assert_eq!(
            expand(&format!(
                "{LOCK_TIMEOUT_SQL} {setting}; CREATE TABLE labels (id int);"
            )),
            [SafetyViolation::LockTimeoutTooHigh {
                configured_ms,
                max_ms: 5_000
            }],
            "{setting}",
        );
    }
}

#[test]
fn invalid_timeout_values_fail_closed_without_echoing_the_value() {
    for value in [
        "'not-a-duration'",
        "'-1ms'",
        "-1",
        "'3seconds'",
        "'3MS'",
        "'3m s'",
        "'3ms junk'",
        "'0500'",
        "'500us'",
        "'1.5s'",
        "'2147483648'",
        "'18446744073709551615d'",
        "DEFAULT",
        "'3s', '4s'",
        "1 + 2",
    ] {
        let error = classify_sql_statements(
            &format!("{LOCK_TIMEOUT_SQL} SET statement_timeout = {value};"),
            &SqlLintOptions::default(),
        )
        .unwrap_err();
        assert!(
            matches!(error, MigrateError::InvalidSqlSetting { ref setting, .. }
            if setting == "statement_timeout"),
            "{value}: {error}"
        );
        assert!(!error.to_string().contains("not-a-duration"));
    }
}

#[test]
fn expand_rejects_nonconcurrent_indexes() {
    assert_eq!(
        expand(&format!(
            "{LOCK_TIMEOUT_SQL} CREATE INDEX items_name ON items (name);"
        )),
        [SafetyViolation::NonConcurrentIndexInExpand],
    );
}

#[test]
fn summary_flagged_drops_and_column_type_changes_are_contract_only() {
    for (ddl, count) in [
        ("DROP TABLE a, archive.b", 2),
        ("TRUNCATE a, archive.b RESTART IDENTITY", 2),
        ("ALTER TABLE a DROP COLUMN c", 1),
        ("ALTER TABLE a ALTER COLUMN c TYPE bigint", 1),
        ("ALTER TABLE a DROP CONSTRAINT old_check", 1),
        ("DROP INDEX CONCURRENTLY archive.a_idx", 1),
        ("DROP SCHEMA old CASCADE", 1),
    ] {
        let sql = format!("{LOCK_TIMEOUT_SQL} {ddl};");
        let violations = expand(&sql);
        assert_eq!(violations.len(), count, "{ddl}: {violations:?}");
        assert!(
            violations
                .iter()
                .all(|v| matches!(v, SafetyViolation::DestructiveDdlInExpand { .. }))
        );
        assert!(
            lint_migration_sql(
                ReleasePhase::Contract,
                &sql,
                &SafetyPolicy::strict_default(),
                &SqlLintOptions::default(),
            )
            .unwrap()
            .is_empty(),
            "{ddl}"
        );
    }
}

#[test]
fn destructive_table_targets_and_mixed_alter_actions_keep_source_order() {
    let sql = "ALTER TABLE ONLY main.items ADD COLUMN label text, ENABLE ROW LEVEL SECURITY,
        DROP COLUMN IF EXISTS obsolete, ALTER COLUMN id SET DATA TYPE bigint;
        DROP TABLE old_first, main.old_second;
        TRUNCATE main.third, fourth;";
    assert_eq!(
        classify_sql_statements(sql, &SqlLintOptions::default()).unwrap(),
        [
            StatementOp::OtherDdl,
            StatementOp::EnableRowLevelSecurity {
                table: "main.items".into()
            },
            StatementOp::DropColumn {
                table: "main.items".into(),
                column: "obsolete".into()
            },
            StatementOp::AlterColumnType {
                table: "main.items".into(),
                column: "id".into()
            },
            StatementOp::DropTable {
                name: "public.old_first".into()
            },
            StatementOp::DropTable {
                name: "main.old_second".into()
            },
            StatementOp::DropTable {
                name: "main.third".into()
            },
            StatementOp::DropTable {
                name: "public.fourth".into()
            },
        ],
    );
}

#[test]
fn tenant_columns_need_rls_but_constraint_names_do_not() {
    let sql = format!(
        "{LOCK_TIMEOUT_SQL} CREATE TABLE events (org_id int); CREATE TABLE logs (tenant_id int);
        CREATE TABLE archives (project_id int);
        CREATE TABLE statuses (id int, CONSTRAINT tenant_id CHECK (id > 0));
        ALTER TABLE elsewhere.events ENABLE ROW LEVEL SECURITY;
        ALTER TABLE logs FORCE ROW LEVEL SECURITY;"
    );
    assert_eq!(
        expand(&sql),
        [
            SafetyViolation::TenantTableMissingRls {
                table: "public.archives".into()
            },
            SafetyViolation::TenantTableMissingRls {
                table: "public.events".into()
            },
            SafetyViolation::TenantTableMissingRls {
                table: "public.logs".into()
            },
        ]
    );
    assert!(
        expand(&format!(
            "{LOCK_TIMEOUT_SQL} CREATE TABLE statuses (id int);"
        ))
        .is_empty()
    );
}

#[test]
fn caller_can_replace_tenant_keys_and_default_schema() {
    let options = SqlLintOptions::new(vec!["ACCOUNT_KEY".into()], "Archive");
    let sql = format!(
        "{LOCK_TIMEOUT_SQL} CREATE TABLE events (\"Account_Key\" bigint);
        ALTER TABLE archive.events ENABLE ROW LEVEL SECURITY;
        CREATE TABLE lookup (org_id bigint);"
    );
    assert!(
        lint_migration_sql(
            ReleasePhase::Expand,
            &sql,
            &SafetyPolicy::default(),
            &options
        )
        .unwrap()
        .is_empty()
    );
    let sql = format!("{LOCK_TIMEOUT_SQL} CREATE TABLE events (account_key bigint);");
    assert_eq!(
        lint_migration_sql(
            ReleasePhase::Expand,
            &sql,
            &SafetyPolicy::default(),
            &options
        )
        .unwrap(),
        [SafetyViolation::TenantTableMissingRls {
            table: "archive.events".into()
        }],
    );
}

#[test]
fn quoted_relation_names_do_not_alias_different_tables() {
    let sql = format!(
        r#"{LOCK_TIMEOUT_SQL}
        CREATE TABLE "Events" (org_id int);
        CREATE TABLE "a.b".c (org_id int);
        ALTER TABLE public.events ENABLE ROW LEVEL SECURITY;
        ALTER TABLE a."b.c" ENABLE ROW LEVEL SECURITY;"#
    );
    assert_eq!(
        expand(&sql),
        [
            SafetyViolation::TenantTableMissingRls {
                table: r#""a.b".c"#.into()
            },
            SafetyViolation::TenantTableMissingRls {
                table: "public.Events".into()
            },
        ]
    );
}

#[test]
fn broken_and_unsupported_sql_abort_classification() {
    for sql in [
        "CREATE TABLE events (",
        "SET lock_timeout = '3s'; CREATE TABLE events (id int); /* unterminated",
    ] {
        assert!(
            matches!(
                lint_migration_sql(
                    ReleasePhase::Expand,
                    sql,
                    &SafetyPolicy::default(),
                    &SqlLintOptions::default(),
                ),
                Err(MigrateError::SqlParse { .. })
            ),
            "{sql}"
        );
    }
}

#[test]
fn table_creation_from_queries_still_fails_closed_in_migration_lint() {
    for sql in [
        "CREATE TABLE snapshot AS SELECT 1;",
        "SELECT 1 INTO snapshot;",
    ] {
        assert_eq!(
            lint_migration_sql(
                ReleasePhase::Expand,
                sql,
                &SafetyPolicy::default(),
                &SqlLintOptions::default(),
            ),
            Err(MigrateError::UnclassifiedSql { statement: 1 }),
            "{sql}"
        );
    }
}

// The planner consumes trusted digests, not a hasher. Use independent fixture
// digests per file; this test targets reconciliation and linting, not hashing.
fn file(name: &str, sql: &str, digest: u8) -> MigrationFile {
    MigrationFile::parse_with_checksum(name, sql, ContentHash::from_bytes([digest; 32])).unwrap()
}

#[test]
fn atlas_takeover_lints_all_and_only_pending_files_in_order() {
    let old = file("202611250001_legacy.sql", "DROP TABLE obsolete;", 1);
    let old_unsupported = file(
        "202611250002_snapshot.sql",
        "CREATE TABLE snapshot AS SELECT 1;",
        2,
    );
    let history = [&old, &old_unsupported].map(|file| RecordedRevision {
        version: file.version,
        checksum: file.checksum,
        origin: HistoryOrigin::AtlasTakeover,
        completed: true,
    });
    let clean = file(
        "202611250003_events.sql",
        "SET lock_timeout = '3s'; CREATE TABLE events (id int);",
        3,
    );
    let gated = file(
        "202611250004_project.sql",
        "CREATE TABLE logs (project_id int);",
        4,
    );
    let plan = plan_migrations(
        &[
            gated.clone(),
            old.clone(),
            clean.clone(),
            old_unsupported.clone(),
        ],
        &history,
    )
    .unwrap();
    let policy = SafetyPolicy::default();
    let options = SqlLintOptions::default();
    assert_eq!(plan.already_applied, [old.version, old_unsupported.version]);
    assert_eq!(
        lint_migration_plan(&plan, &policy, &options).unwrap(),
        [
            FileSafetyReport {
                version: clean.version,
                slug: "events".into(),
                phase: ReleasePhase::Expand,
                violations: vec![],
            },
            FileSafetyReport {
                version: gated.version,
                slug: "project".into(),
                phase: ReleasePhase::Expand,
                violations: vec![
                    SafetyViolation::MissingLockTimeout,
                    SafetyViolation::TenantTableMissingRls {
                        table: "public.logs".into()
                    }
                ],
            },
        ]
    );
    let broken = file("202611250005_broken.sql", "CREATE TABLE logs (", 5);
    let plan = plan_migrations(&[broken, old, gated, clean, old_unsupported], &history).unwrap();
    assert!(matches!(
        lint_migration_plan(&plan, &policy, &options),
        Err(MigrateError::SqlParse { .. })
    ));
}

#[test]
fn file_gate_uses_the_validated_contract_phase() {
    let mut file = file(
        "202611250001_contract_cleanup.sql",
        "SET lock_timeout = 1000; DROP TABLE obsolete;",
        1,
    );
    let policy = SafetyPolicy::default();
    let options = SqlLintOptions::default();
    assert!(
        lint_migration_file(&file, &policy, &options)
            .unwrap()
            .is_empty()
    );
    file.phase = ReleasePhase::Expand;
    assert_eq!(
        lint_migration_file(&file, &policy, &options),
        Err(MigrateError::InvalidFileIdentity {
            version: file.version
        })
    );
}

#[test]
fn resetting_statement_timeout_preserves_lock_timeout() {
    let sql = format!("{LOCK_TIMEOUT_SQL} RESET statement_timeout; CREATE TABLE labels (id int);");
    assert!(expand(&sql).is_empty());
}
