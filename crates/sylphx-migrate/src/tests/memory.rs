//! Tests of writer capability and atomic schema/history transitions.

use crate::{
    ContentHash, HistoryOrigin, MemoryMigrator, MigrateError, Migration, MigrationFile, Migrator,
    Outcome,
};

use super::{TestHasher, file, revision};

#[test]
fn bootstrap_apply_is_idempotent_and_refuses_tamper() {
    let mut migrator = MemoryMigrator::new(&TestHasher);
    let version = 1.try_into().unwrap();
    let migration = Migration {
        version,
        sql: "CREATE TABLE items (id INT);",
    };
    assert_eq!(migrator.apply(migration), Ok(Outcome::Applied));
    assert_eq!(migrator.apply(migration), Ok(Outcome::Unchanged));
    let before = migrator.recorded_revisions();
    assert!(
        matches!(migrator.apply(Migration { sql: "CREATE TABLE items (id TEXT);", ..migration }), Err(MigrateError::ChecksumMismatch { version: mismatch, .. }) if mismatch == version)
    );
    assert_eq!(migrator.recorded_revisions(), before);
    assert_eq!(migrator.schema(), [migration.sql]);
}

#[test]
fn file_apply_refuses_tampered_public_fields_and_misbound_digest() {
    let mut migrator = MemoryMigrator::new(&TestHasher);
    let filename = "202611250001_items.sql";
    let valid = file(filename, "SELECT 1;");
    let forged = MigrationFile::parse_with_checksum(filename, "SELECT 2;", valid.checksum).unwrap();
    assert!(matches!(
        migrator.apply_file(&forged),
        Err(MigrateError::ChecksumMismatch { .. })
    ));
    assert_eq!(migrator.apply_file(&valid), Ok(Outcome::Applied));
    assert_eq!(migrator.apply_file(&valid), Ok(Outcome::Unchanged));
    let mut altered = valid.clone();
    altered.sql.push('\n');
    assert!(matches!(
        migrator.apply_file(&altered),
        Err(MigrateError::ChecksumMismatch { .. })
    ));
    assert_eq!(migrator.schema(), [valid.sql.as_str()]);
}

#[test]
fn writer_tokens_are_bound_to_exact_instance_and_acquisition() {
    let mut migrator = MemoryMigrator::new(&TestHasher);
    let next = file("202611250001_items.sql", "SELECT 1;");
    assert!(matches!(
        migrator.acquire_writer_lock(" "),
        Err(MigrateError::InvalidWriterOwner)
    ));
    let writer = migrator.acquire_writer_lock("writer a").unwrap();
    for owner in ["writer a", "writer b"] {
        assert!(matches!(
            migrator.acquire_writer_lock(owner),
            Err(MigrateError::WriterLockContention)
        ));
    }
    assert_eq!(
        migrator.apply_file(&next),
        Err(MigrateError::WriterLockContention)
    );
    assert_eq!(
        migrator.apply(Migration {
            version: next.version,
            sql: &next.sql
        }),
        Err(MigrateError::WriterLockContention)
    );
    assert_eq!(
        migrator.seed_legacy_history([]),
        Err(MigrateError::WriterLockContention)
    );

    let mut other = MemoryMigrator::new(&TestHasher);
    let wrong = other.acquire_writer_lock("writer a").unwrap();
    assert_eq!(
        migrator.release_writer_lock(wrong.clone()),
        Err(MigrateError::InvalidWriterToken)
    );
    assert_eq!(
        migrator.apply_plan_with_executor(&wrong, &[], |_, _| unreachable!()),
        Err(MigrateError::InvalidWriterToken)
    );
    migrator.release_writer_lock(writer.clone()).unwrap();
    assert_eq!(
        migrator.apply_plan_with_executor(&writer, &[], |_, _| unreachable!()),
        Err(MigrateError::InvalidWriterToken)
    );
    let successor = migrator.acquire_writer_lock("writer a").unwrap();
    assert_eq!(
        migrator.release_writer_lock(writer),
        Err(MigrateError::InvalidWriterToken)
    );
    migrator.release_writer_lock(successor).unwrap();
    assert_eq!(migrator.apply_file(&next), Ok(Outcome::Applied));
}

#[test]
fn callback_error_rolls_back_schema_and_history_for_the_entire_batch() {
    let mut migrator = MemoryMigrator::new(&TestHasher);
    let baseline = file("202611250001_base.sql", "CREATE TABLE base (id INT);");
    let a = file("202611250002_add_a.sql", "CREATE TABLE a (id INT);");
    let b = file("202611250003_add_b.sql", "CREATE TABLE b (id INT);");
    migrator.apply_file(&baseline).unwrap();
    let before = migrator.recorded_revisions();
    let token = migrator.acquire_writer_lock("batch").unwrap();
    let files = [b.clone(), baseline.clone(), a.clone()];
    let failed = MigrateError::ExecutionFailed { version: b.version };
    let mut order = Vec::new();
    assert_eq!(
        migrator.apply_plan_with_executor(&token, &files, |file, schema| {
            order.push(file.version);
            schema.push(file.sql.clone());
            if file.version == b.version {
                return Err(failed.clone());
            }
            Ok(())
        }),
        Err(failed)
    );
    assert_eq!(order, [a.version, b.version]);
    assert_eq!(migrator.schema(), [baseline.sql.as_str()]);
    assert_eq!(migrator.recorded_revisions(), before);
    assert!(matches!(
        migrator.acquire_writer_lock("other"),
        Err(MigrateError::WriterLockContention)
    ));
    assert_eq!(
        migrator
            .apply_plan_with_executor(&token, &files, |file, schema| {
                schema.push(file.sql.clone());
                Ok(())
            })
            .unwrap(),
        [Outcome::Applied, Outcome::Applied]
    );
    assert_eq!(
        migrator.schema(),
        [baseline.sql.as_str(), a.sql.as_str(), b.sql.as_str()]
    );
    assert_eq!(
        migrator.recorded_revisions(),
        [
            revision(&baseline, HistoryOrigin::Native),
            revision(&a, HistoryOrigin::Native),
            revision(&b, HistoryOrigin::Native)
        ]
    );
    assert!(
        migrator
            .apply_plan_with_executor(&token, &files, |_, _| unreachable!())
            .unwrap()
            .is_empty()
    );
    migrator.release_writer_lock(token).unwrap();
}

#[test]
fn verified_takeover_preserves_both_legacy_rows_without_replaying_them() {
    let mut migrator = MemoryMigrator::new(&TestHasher);
    let atlas = file("202611250001_atlas.sql", "SELECT 1;");
    let sqlx = file("202611250002_sqlx.sql", "SELECT 2;");
    let next = file("202611250003_next.sql", "SELECT 3;");
    let atlas_row = revision(&atlas, HistoryOrigin::AtlasTakeover);
    let sqlx_row = revision(&sqlx, HistoryOrigin::SqlxTakeover);
    migrator
        .seed_legacy_history([sqlx_row.clone(), atlas_row.clone()])
        .unwrap();
    assert_eq!(
        migrator.apply_file(&next),
        Err(MigrateError::LegacyReconciliationRequired)
    );
    assert_eq!(migrator.apply_file(&atlas), Ok(Outcome::Unchanged));
    let writer = migrator.acquire_writer_lock("takeover").unwrap();
    assert_eq!(
        migrator.apply_plan_with_executor(
            &writer,
            &[sqlx.clone(), next.clone()],
            |_, _| unreachable!()
        ),
        Err(MigrateError::MissingAppliedFile {
            version: atlas.version
        })
    );
    let mut forged = atlas.clone();
    forged.checksum = ContentHash::from_bytes([0; 32]);
    assert!(matches!(
        migrator.apply_plan_with_executor(
            &writer,
            &[sqlx.clone(), forged, next.clone()],
            |_, _| unreachable!()
        ),
        Err(MigrateError::ChecksumMismatch { .. })
    ));
    let mut forged = atlas.clone();
    forged.sql = "SELECT 9;".into();
    assert!(matches!(
        migrator.apply_plan_with_executor(
            &writer,
            &[sqlx.clone(), forged, next.clone()],
            |_, _| unreachable!()
        ),
        Err(MigrateError::ChecksumMismatch { .. })
    ));
    assert!(migrator.schema().is_empty());
    assert_eq!(
        migrator.recorded_revisions(),
        [atlas_row.clone(), sqlx_row.clone()]
    );
    assert_eq!(
        migrator
            .apply_plan_with_executor(&writer, &[next.clone(), sqlx, atlas], |file, schema| {
                assert_eq!(file, &next);
                schema.push(file.sql.clone());
                Ok(())
            })
            .unwrap(),
        [Outcome::Applied]
    );
    assert_eq!(migrator.schema(), [next.sql.as_str()]);
    assert_eq!(
        migrator.recorded_revisions(),
        [atlas_row, sqlx_row, revision(&next, HistoryOrigin::Native)]
    );
}

#[test]
fn seed_validates_duplicates_and_origin_atomically_and_preserves_dirty_state() {
    let mut migrator = MemoryMigrator::new(&TestHasher);
    let first = file("202611250001_first.sql", "SELECT 1;");
    let next = file("202611250002_next.sql", "SELECT 2;");
    let mut dirty = revision(&first, HistoryOrigin::SqlxTakeover);
    dirty.completed = false;
    assert_eq!(
        migrator.seed_legacy_history([dirty.clone(), revision(&next, HistoryOrigin::Native)]),
        Err(MigrateError::InvalidLegacyOrigin {
            version: next.version
        })
    );
    assert_eq!(
        migrator.seed_legacy_history([dirty.clone(), dirty.clone()]),
        Err(MigrateError::DuplicateRecordedVersion {
            version: first.version
        })
    );
    assert!(migrator.recorded_revisions().is_empty());
    migrator.seed_legacy_history([dirty.clone()]).unwrap();
    assert_eq!(
        migrator.apply_file(&next),
        Err(MigrateError::DirtyHistory {
            version: first.version
        })
    );
    let writer = migrator.acquire_writer_lock("blocked").unwrap();
    assert_eq!(
        migrator.apply_plan_with_executor(&writer, &[first.clone(), next], |_, _| unreachable!()),
        Err(MigrateError::DirtyHistory {
            version: first.version
        })
    );
    assert_eq!(migrator.recorded_revisions(), [dirty]);
    assert!(migrator.schema().is_empty());
}

#[test]
fn single_file_path_refuses_backfill_and_seed_after_native_history() {
    let mut migrator = MemoryMigrator::new(&TestHasher);
    let older = file("202611250001_old.sql", "SELECT 1;");
    let newer = file("202611250002_new.sql", "SELECT 2;");
    migrator.apply_file(&newer).unwrap();
    assert_eq!(
        migrator.apply_file(&older),
        Err(MigrateError::OutOfOrderMigration {
            version: older.version,
            max_applied: newer.version
        })
    );
    assert_eq!(
        migrator.seed_legacy_history([revision(&older, HistoryOrigin::AtlasTakeover)]),
        Err(MigrateError::LegacySeedAfterNativeHistory)
    );
    assert_eq!(
        migrator.recorded_revisions(),
        [revision(&newer, HistoryOrigin::Native)]
    );
    assert_eq!(migrator.schema(), [newer.sql.as_str()]);
}
