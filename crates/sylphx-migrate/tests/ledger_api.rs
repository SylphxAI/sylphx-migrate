//! Public API checks, including the live fixture created by the PostgreSQL matrix.
#![forbid(unsafe_code)]
use sha2::{Digest, Sha256};
use std::time::Duration;
use sylphx_migrate::{
    ContentHash, ContentHasher, ExecutionPolicy, HistoryOrigin, LegacyLintBaseline,
    LiveMigrateError, LiveMigrator, LiveTransport, MigrationFile, ReleaseSafety,
};

struct Hasher;
impl ContentHasher for Hasher {
    fn hash(&self, bytes: &[u8]) -> ContentHash {
        ContentHash::from_bytes(Sha256::digest(bytes).into())
    }
}
const NAME: &str = "20261220000001_create_items.sql";
fn migration() -> MigrationFile {
    MigrationFile::parse(
        NAME,
        "CREATE TABLE legacy_items (id bigint PRIMARY KEY);\n",
        &Hasher,
    )
    .unwrap()
}

#[test]
fn baseline_requires_complete_exact_matches() {
    let mut file = migration();
    let entry = serde_json::json!({"file":NAME,"sha256":file.checksum.to_hex(),"findings":[],"atlas_baseline":true});
    let parse = || LegacyLintBaseline::parse_bytes(format!("[{entry}]").as_bytes()).unwrap();
    assert!(LegacyLintBaseline::parse_bytes(format!("[{entry},{entry}]").as_bytes()).is_err());
    assert!(parse().verify([("wrong.sql", &mut file)]).is_err());
    file.sql.push(' ');
    assert!(parse().verify([(NAME, &mut file)]).is_err());
    file.sql.pop();
    parse().verify([(NAME, &mut file)]).unwrap();
}

#[test]
#[ignore = "requires the CI legacy_test database fixture"]
fn guarded_execution_checks_optional_evidence_and_releases_writer() {
    let password = std::env::var("PGPASSWORD").unwrap();
    let migrator = LiveMigrator::new(
        "127.0.0.1:5432".parse().unwrap(),
        "postgres",
        "legacy_test",
        LiveTransport::LoopbackScram(&password),
        Duration::from_secs(30),
    );
    let snapshot = migrator.ledger_snapshot().unwrap();
    assert!(snapshot.initialized);
    assert_eq!(snapshot.entries.len(), 1);
    let receipt = &snapshot.entries[0];
    assert_eq!(receipt.revision.origin, HistoryOrigin::Native);
    assert!(receipt.revision.completed);
    assert_eq!(receipt.revision.checksum, migration().checksum);
    let mut stale = snapshot.clone();
    stale.entries[0].statement_approvals = Some("different evidence".into());
    let execute = |expected| {
        migrator.execute_release_with_expected_ledger(
            &[migration()],
            &Hasher,
            &ExecutionPolicy::default(),
            &ReleaseSafety::default(),
            expected,
        )
    };
    assert!(matches!(
        execute(&stale),
        Err(LiveMigrateError::LedgerPreconditionFailed)
    ));
    assert_eq!(execute(&snapshot).unwrap().units_executed, 0);
    assert_eq!(migrator.ledger_snapshot().unwrap(), snapshot);
}

#[test]
#[ignore = "requires the CI index_test database fixture and psql"]
fn inspect_incomplete_index_preserves_intent() {
    use sylphx_migrate::IncompleteIndexState::{Absent, InvalidOnTarget, PresentOrActive};
    let password = std::env::var("PGPASSWORD").unwrap();
    let migrator = LiveMigrator::new(
        "127.0.0.1:5432".parse().unwrap(),
        "postgres",
        "index_test",
        LiveTransport::LoopbackScram(&password),
        Duration::from_secs(30),
    );
    let sql = |statement: &str| {
        std::process::Command::new("psql")
            .args([
                "-X",
                "-v",
                "ON_ERROR_STOP=1",
                "-d",
                "index_test",
                "-c",
                statement,
            ])
            .output()
            .unwrap()
    };
    let create = "CREATE UNIQUE INDEX CONCURRENTLY probe_idx ON public.probe (id);";
    let file = MigrationFile::parse("20261220000002_probe.sql", create, &Hasher).unwrap();
    assert!(
        sql(&format!(
            "CREATE TABLE probe (id bigint); INSERT INTO probe VALUES (1), (1);
        INSERT INTO _sylphx_migrate.schema_migrations
        (version, checksum, origin, completed, concurrent_index_table_oid)
        VALUES (20261220000002, '{}', 'native', false, 'probe'::regclass::oid)",
            file.checksum.to_hex()
        ))
        .status
        .success()
    );
    let before = migrator.ledger_snapshot().unwrap();
    let check = |expected| {
        assert_eq!(
            migrator
                .inspect_incomplete_index(&file, &ExecutionPolicy::default())
                .unwrap(),
            expected
        );
        assert_eq!(migrator.ledger_snapshot().unwrap(), before);
    };
    check(Absent);
    // Duplicate keys leave an invalid index shell after the concurrent build fails.
    assert!(!sql(create).status.success());
    check(InvalidOnTarget);
    assert!(sql("DROP INDEX probe_idx; TRUNCATE probe").status.success());
    assert!(sql(create).status.success());
    check(PresentOrActive);
}
