//! Acceptance checks for pending-release phase and execution planning.

use sylphx_migrate::{
    ContentHash, ExecutionMode, ExecutionPolicy, ExecutionUnit, HistoryOrigin, MigrateError,
    MigrationFile, MigrationPhase, PlanningError, RecordedRevision, ReleasePhasePolicy,
    classify_migration_phase, classify_release_phase, plan_execution_units, plan_migrations,
    plan_migrations_with_phases, plan_release_execution,
};

fn file(sequence: u8, slug: &str, sql: &str) -> MigrationFile {
    MigrationFile::parse_with_checksum(
        &format!("20261125{sequence:04}_{slug}.sql"),
        sql,
        ContentHash::from_bytes([sequence; 32]),
    )
    .unwrap()
}

#[test]
fn release_phase_comes_from_ast_not_filenames() {
    let policy = ReleasePhasePolicy::default();
    let expand = [
        file(1, "contract_odd_name", "CREATE TABLE accounts (id int);"),
        file(
            2,
            "view",
            "CREATE VIEW account_view AS SELECT id FROM accounts;",
        ),
    ];
    let contract = [
        file(1, "plain_name", "SET lock_timeout = '1s'; DROP TABLE old;"),
        file(2, "contract_cleanup", "DROP INDEX old_idx;"),
    ];
    for (files, expected) in [
        (expand, MigrationPhase::Expand),
        (contract, MigrationPhase::Contract),
    ] {
        assert_eq!(
            plan_migrations(&files, &[]),
            Err(MigrateError::MixedReleasePhases)
        );
        let plan = plan_migrations_with_phases(&files, &[], &policy).unwrap();
        assert_eq!(plan.release_phase, Some(expected));
        assert_eq!(classify_release_phase(&plan, &policy), Ok(Some(expected)));
    }
}

#[test]
fn foreign_table_creation_is_expand_and_drop_is_contract() {
    let create = file(
        1,
        "foreign_table",
        "CREATE FOREIGN TABLE inbound(id int) SERVER remote;",
    );
    let drop = file(2, "drop_foreign_table", "DROP FOREIGN TABLE inbound;");
    let policy = ReleasePhasePolicy::default();
    assert_eq!(
        classify_migration_phase(&create, &policy),
        Ok(Some(MigrationPhase::Expand))
    );
    assert_eq!(
        classify_migration_phase(&drop, &policy),
        Ok(Some(MigrationPhase::Contract))
    );
}

#[test]
fn operator_classes_remain_outside_release_phase_admission() {
    for sql in [
        "CREATE OPERATOR CLASS app_hash FOR TYPE int USING hash AS FUNCTION 2 app_hash_fn(int, bigint);",
        "DROP OPERATOR CLASS app_hash USING hash;",
    ] {
        let migration = file(1, "operator_class", sql);
        assert_eq!(
            classify_migration_phase(&migration, &ReleasePhasePolicy::default()),
            Err(PlanningError::UnsupportedPhaseStatement {
                version: migration.version,
                statement: 1,
            })
        );
    }
}

#[test]
fn mixed_release_reports_every_conflicting_version_in_order() {
    let add_table = file(1, "table", "CREATE TABLE accounts (id int);");
    let drop_table = file(2, "old_table", "DROP TABLE old;");
    let neutral = file(3, "timeout", "SET lock_timeout = 100;");
    let add_index = file(4, "index", "CREATE INDEX idx ON accounts (id);");
    let drop_col = file(5, "old_col", "ALTER TABLE accounts DROP COLUMN old;");
    let expected = PlanningError::MixedReleasePhases {
        expand_versions: vec![add_table.version, add_index.version],
        contract_versions: vec![drop_table.version, drop_col.version],
    };
    let files = [drop_col, add_table, add_index, drop_table, neutral];
    assert_eq!(
        plan_migrations_with_phases(&files, &[], &ReleasePhasePolicy::default()),
        Err(expected.clone())
    );
    // The legacy planner sees all-expand filenames; execution independently refuses the AST mix.
    let legacy = plan_migrations(&files, &[]).unwrap();
    assert_eq!(
        plan_release_execution(&legacy, &ExecutionPolicy::default()),
        Err(expected)
    );
}

#[test]
fn mixed_file_includes_actions_within_one_alter_statement() {
    for sql in [
        "CREATE TABLE accounts (id int); DROP TABLE old;",
        "ALTER TABLE accounts ADD COLUMN note text, DROP COLUMN old;",
    ] {
        let file = file(1, "changes", sql);
        assert_eq!(
            classify_migration_phase(&file, &ReleasePhasePolicy::default()),
            Err(PlanningError::MixedPhasesInFile {
                version: file.version
            })
        );
        assert_eq!(
            classify_migration_phase(
                &file,
                &ReleasePhasePolicy {
                    strict_file_phases: false
                }
            ),
            Ok(Some(MigrationPhase::Contract))
        );
    }
}

#[test]
fn header_asserts_but_cannot_override_ast() {
    let policy = ReleasePhasePolicy::default();
    for (sql, declared, actual) in [
        (
            "-- migrate:phase expand\rDROP TABLE accounts;",
            MigrationPhase::Expand,
            MigrationPhase::Contract,
        ),
        (
            "-- migrate:phase contract\nCREATE TABLE accounts (id int);",
            MigrationPhase::Contract,
            MigrationPhase::Expand,
        ),
    ] {
        let file = file(1, "changes", sql);
        assert_eq!(
            classify_migration_phase(&file, &policy),
            Err(PlanningError::PhaseMismatch {
                version: file.version,
                declared,
                actual,
            })
        );
    }
    let mixed = file(
        1,
        "changes",
        "-- migrate:phase expand\nCREATE TABLE a (id int); DROP TABLE b;",
    );
    assert!(matches!(
        classify_migration_phase(
            &mixed,
            &ReleasePhasePolicy {
                strict_file_phases: false
            }
        ),
        Err(PlanningError::PhaseMismatch {
            actual: MigrationPhase::Contract,
            ..
        })
    ));
    for sql in [
        "-- migrate:phase unknown\nDROP TABLE accounts;",
        "-- migrate:phase contract\n-- migrate:phase contract\nDROP TABLE accounts;",
        "-- migrate:phase contract extra\nDROP TABLE accounts;",
    ] {
        let file = file(1, "changes", sql);
        assert_eq!(
            classify_migration_phase(&file, &policy),
            Err(PlanningError::InvalidPhaseHeader {
                version: file.version
            })
        );
    }
    for sql in [
        "-- heading\r\n  -- migrate:phase contract\r\nDROP TABLE accounts;",
        "/*\n-- migrate:phase expand\n*/ DROP TABLE accounts;",
        "DROP TABLE accounts;\n-- migrate:phase expand",
    ] {
        assert_eq!(
            classify_migration_phase(&file(1, "changes", sql), &policy),
            Ok(Some(MigrationPhase::Contract))
        );
    }
}

#[test]
fn destructive_and_backward_incompatible_forms_are_contract() {
    for sql in [
        "DROP TABLE old;",
        "DROP SCHEMA old CASCADE;",
        "DROP VIEW old;",
        "DROP INDEX old;",
        "DROP INDEX CONCURRENTLY old;",
        "DROP TRIGGER old ON accounts;",
        "DROP FUNCTION old();",
        "DROP COLLATION archive.legacy CASCADE;",
        "TRUNCATE accounts;",
        "ALTER TABLE accounts DROP COLUMN old;",
        "ALTER TABLE accounts ALTER COLUMN id TYPE bigint;",
        "ALTER TABLE accounts ALTER COLUMN id SET NOT NULL;",
        "ALTER TABLE accounts RENAME COLUMN id TO key;",
        "ALTER TABLE accounts ADD COLUMN label text NOT NULL;",
        "ALTER TABLE accounts ADD COLUMN label text NOT NULL DEFAULT NULL;",
        "ALTER TABLE accounts ADD CONSTRAINT positive CHECK (id > 0);",
        "ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;",
        "CREATE OR REPLACE VIEW account_view AS SELECT id FROM accounts;",
        "ALTER TABLE accounts CLUSTER ON account_idx;",
        "ALTER TABLE accounts SET WITHOUT CLUSTER;",
    ] {
        assert_eq!(
            classify_migration_phase(&file(1, "changes", sql), &ReleasePhasePolicy::default()),
            Ok(Some(MigrationPhase::Contract)),
            "{sql}"
        );
    }
}

#[test]
fn additive_changes_are_expand() {
    for sql in [
        "CREATE SCHEMA app;",
        "CREATE COLLATION app.c_utf8 (provider = builtin, locale = 'C.UTF-8');",
        "CREATE INDEX idx ON accounts (id);",
        "CREATE INDEX CONCURRENTLY idx ON accounts (id);",
        "ALTER TABLE accounts ADD COLUMN label text;",
        "ALTER TABLE accounts ADD COLUMN label text NOT NULL DEFAULT 'new';",
        "CREATE TABLE accounts (id int); ALTER TABLE accounts ENABLE ROW LEVEL SECURITY; CREATE POLICY account_access ON accounts USING (id > 0);",
    ] {
        assert_eq!(
            classify_migration_phase(&file(1, "changes", sql), &ReleasePhasePolicy::default()),
            Ok(Some(MigrationPhase::Expand)),
            "{sql}"
        );
    }
    // A guarded create does not prove that an identically named table is new.
    let sql = "CREATE TABLE IF NOT EXISTS accounts (id int); ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;";
    assert!(matches!(
        classify_migration_phase(&file(1, "changes", sql), &ReleasePhasePolicy::default()),
        Err(PlanningError::MixedPhasesInFile { .. })
    ));
}

#[test]
fn historical_expand_and_contract_files_do_not_participate() {
    let old_expand = file(1, "table", "CREATE TABLE accounts (id int);");
    let old_contract = file(2, "contract_cleanup", "DROP TABLE old;");
    let old_unsupported = file(3, "legacy", "CREATE TABLE legacy AS SELECT 1;");
    let history = [&old_expand, &old_contract, &old_unsupported].map(|file| RecordedRevision {
        version: file.version,
        checksum: file.checksum,
        origin: HistoryOrigin::AtlasTakeover,
        completed: true,
    });
    for (sql, phase) in [
        (
            "CREATE VIEW account_view AS SELECT id FROM accounts;",
            MigrationPhase::Expand,
        ),
        ("DROP INDEX old_idx;", MigrationPhase::Contract),
    ] {
        let pending = file(4, "pending", sql);
        let files = [
            pending.clone(),
            old_contract.clone(),
            old_expand.clone(),
            old_unsupported.clone(),
        ];
        let plan =
            plan_migrations_with_phases(&files, &history, &ReleasePhasePolicy::default()).unwrap();
        assert_eq!(
            plan.already_applied,
            history.each_ref().map(|row| row.version)
        );
        assert_eq!(plan.release_phase, Some(phase));
        let units = plan_release_execution(&plan, &ExecutionPolicy::default()).unwrap();
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].version, pending.version);
    }
}

#[test]
fn each_concurrent_statement_runs_alone_with_exact_timeouts() {
    let a = r#"cReAtE INDEX /* embedded ; */ CONCURRENTLY "α; idx" ON accounts (id)"#;
    let b = "CREATE INDEX CONCURRENTLY second_idx ON accounts (id) WHERE tag = $q$; -- DROP TABLE old$q$";
    let file = file(
        1,
        "indices",
        &format!(
            ";; SET lock_timeout = 300; SET SESSION lock_timeout TO '2s'; SET statement_timeout = '30s'; -- ;\n{a}; /* ; */ {b}"
        ),
    );
    let units = plan_execution_units(&file, &ExecutionPolicy::default()).unwrap();
    assert_eq!(
        units,
        [a, b].map(|sql| ExecutionUnit {
            version: file.version,
            mode: ExecutionMode::NonTransactional,
            lock_timeout_ms: 2_000,
            statement_timeout_ms: 30_000,
            statements: vec![sql],
        })
    );
}

#[test]
fn mode_is_from_ast_not_comments_literals_or_identifiers() {
    let a = r#"CREATE TABLE accounts ("concurrently" text DEFAULT 'DROP TABLE old;')"#;
    let b = r#"CREATE INDEX "CONCURRENTLY" ON accounts ("concurrently")"#;
    let file = file(
        1,
        "table",
        &format!("-- CREATE INDEX CONCURRENTLY fake ON accounts (id);\n{a}; {b};"),
    );
    assert_eq!(
        plan_execution_units(&file, &ExecutionPolicy::default()),
        Ok(vec![ExecutionUnit {
            version: file.version,
            mode: ExecutionMode::Transactional,
            lock_timeout_ms: 5_000,
            statement_timeout_ms: 60_000,
            statements: vec![a, b],
        }])
    );
}

#[test]
fn concurrent_drops_are_non_transactional_contract_work() {
    for sql in [
        "DROP INDEX CONCURRENTLY IF EXISTS old_idx;",
        "DROP DATABASE old_db;",
    ] {
        let file = file(1, "cleanup", sql);
        assert_eq!(
            classify_migration_phase(&file, &ReleasePhasePolicy::default()),
            Ok(Some(MigrationPhase::Contract))
        );
        let units = plan_execution_units(&file, &ExecutionPolicy::default()).unwrap();
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].mode, ExecutionMode::NonTransactional);
        assert_eq!(units[0].statements, [sql.trim_end_matches(';')]);
    }

    let batched = file(
        2,
        "cleanup_batch",
        "DROP INDEX CONCURRENTLY IF EXISTS idx_a;\nDROP INDEX CONCURRENTLY IF EXISTS idx_b;",
    );
    assert_eq!(
        classify_migration_phase(&batched, &ReleasePhasePolicy::default()),
        Ok(Some(MigrationPhase::Contract))
    );
    let units = plan_execution_units(&batched, &ExecutionPolicy::default()).unwrap();
    assert_eq!(units.len(), 1);
    assert_eq!(units[0].mode, ExecutionMode::NonTransactional);
    assert_eq!(
        units[0].statements,
        [
            "DROP INDEX CONCURRENTLY IF EXISTS idx_a",
            "DROP INDEX CONCURRENTLY IF EXISTS idx_b",
        ]
    );
}

#[test]
fn database_creation_is_non_transactional_expand_work() {
    let sql = "CREATE DATABASE app OWNER owner TEMPLATE template1";
    let migration = file(1, "setup", &format!("{sql};"));
    assert_eq!(
        classify_migration_phase(&migration, &ReleasePhasePolicy::default()),
        Ok(Some(MigrationPhase::Expand))
    );
    let units = plan_execution_units(&migration, &ExecutionPolicy::default()).unwrap();
    assert_eq!(units.len(), 1);
    assert_eq!(units[0].mode, ExecutionMode::NonTransactional);
    assert_eq!(units[0].statements, [sql]);
}

#[test]
fn mixed_execution_modes_are_refused_in_either_order() {
    for sql in [
        "CREATE TABLE accounts (id int); CREATE INDEX CONCURRENTLY idx ON accounts (id);",
        "CREATE INDEX CONCURRENTLY idx ON accounts (id); ALTER TABLE accounts ADD COLUMN note text;",
        "DROP INDEX old_idx; DROP INDEX CONCURRENTLY other_idx;",
        "BEGIN; CREATE INDEX CONCURRENTLY idx ON accounts (id); COMMIT;",
        "CREATE INDEX CONCURRENTLY idx ON accounts (id); SET search_path TO public;",
    ] {
        let file = file(1, "changes", sql);
        assert_eq!(
            plan_execution_units(&file, &ExecutionPolicy::default()),
            Err(PlanningError::MixedExecutionModes {
                version: file.version
            }),
            "{sql}"
        );
    }
}

#[test]
fn unsupported_statements_fail_closed() {
    let invalid = "ALTER TABLE accounts ADD CONSTRAINT c UNIQUE (id) NOT VALID;";
    assert!(matches!(
        plan_execution_units(&file(1, "unknown", invalid), &ExecutionPolicy::default()),
        Err(PlanningError::Migration(MigrateError::SqlParse { .. }))
    ));
    for sql in [
        "BEGIN; CREATE TABLE a (id int); COMMIT;",
        "RESET ALL;",
        "DELETE FROM accounts;",
        "REINDEX INDEX CONCURRENTLY idx;",
        "REINDEX TABLE CONCURRENTLY accounts;",
        "REINDEX SCHEMA CONCURRENTLY public;",
        "VACUUM accounts;",
        "ANALYZE accounts;",
    ] {
        assert!(
            matches!(
                plan_execution_units(&file(1, "unknown", sql), &ExecutionPolicy::default()),
                Err(PlanningError::UnsupportedPhaseStatement { statement: 1, .. })
            ),
            "{sql}"
        );
    }
    assert!(matches!(
        plan_execution_units(
            &file(1, "empty", "; -- just a comment"),
            &ExecutionPolicy::default()
        ),
        Err(PlanningError::Migration(MigrateError::EmptySql { .. }))
    ));
}

#[test]
fn every_timeout_assignment_must_be_bounded_and_in_the_prefix() {
    for (sql, setting, millis, max_ms) in [
        (
            "SET lock_timeout = 0; SET lock_timeout = '1s';",
            "lock_timeout",
            0,
            5_000,
        ),
        ("SET lock_timeout = 5001;", "lock_timeout", 5_001, 5_000),
        (
            "SET statement_timeout = '61s';",
            "statement_timeout",
            61_000,
            60_000,
        ),
    ] {
        let file = file(1, "timeouts", sql);
        assert_eq!(
            plan_execution_units(&file, &ExecutionPolicy::default()),
            Err(PlanningError::TimeoutOutOfRange {
                version: Some(file.version),
                setting,
                millis,
                max_ms
            })
        );
    }
    for sql in [
        "CREATE INDEX CONCURRENTLY idx ON accounts (id); SET lock_timeout = 100;",
        "CREATE TABLE accounts (id int); SET LOCAL statement_timeout = 100;",
    ] {
        let file = file(1, "timeouts", sql);
        assert_eq!(
            plan_execution_units(&file, &ExecutionPolicy::default()),
            Err(PlanningError::InvalidTimeoutPlacement {
                version: file.version,
                statement: 2
            })
        );
    }
    let file = file(1, "timeouts", "SET statement_timeout = DEFAULT;");
    assert!(matches!(
        plan_execution_units(&file, &ExecutionPolicy::default()),
        Err(PlanningError::Migration(
            MigrateError::InvalidSqlSetting { .. }
        ))
    ));
    let policy = ExecutionPolicy {
        max_statement_timeout_ms: i32::MAX as u64 + 1,
        ..ExecutionPolicy::default()
    };
    assert!(matches!(
        plan_execution_units(&file, &policy),
        Err(PlanningError::TimeoutOutOfRange { version: None, .. })
    ));
}

#[test]
fn release_preserves_file_boundaries_and_does_not_inherit_timeouts() {
    let one = file(
        1,
        "table",
        "SET lock_timeout = 75; CREATE TABLE accounts (id int);",
    );
    let two = file(
        2,
        "index",
        "CREATE INDEX CONCURRENTLY idx ON accounts (id);",
    );
    let neutral = file(3, "timeouts", "SET statement_timeout = '1s';");
    let plan = plan_migrations_with_phases(
        &[neutral.clone(), two.clone(), one.clone()],
        &[],
        &ReleasePhasePolicy::default(),
    )
    .unwrap();
    let policy = ExecutionPolicy {
        max_lock_timeout_ms: 800,
        max_statement_timeout_ms: 3_000,
        ..ExecutionPolicy::default()
    };
    let units = plan_release_execution(&plan, &policy).unwrap();
    assert_eq!(
        units
            .iter()
            .map(|u| (u.version, u.mode, u.lock_timeout_ms, u.statement_timeout_ms))
            .collect::<Vec<_>>(),
        [
            (one.version, ExecutionMode::Transactional, 75, 3_000),
            (two.version, ExecutionMode::NonTransactional, 800, 3_000),
        ]
    );
    let neutral_plan = plan_migrations_with_phases(&[neutral], &[], &policy.phases).unwrap();
    assert_eq!(neutral_plan.release_phase, None);
    assert!(
        plan_release_execution(&neutral_plan, &policy)
            .unwrap()
            .is_empty()
    );
}
