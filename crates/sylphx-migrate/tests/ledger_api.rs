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
