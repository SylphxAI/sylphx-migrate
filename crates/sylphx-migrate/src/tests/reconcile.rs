//! Planning and legacy history reconciliation tests.

use crate::{HistoryOrigin, MigrateError, ReleasePhase, plan_migrations};

use super::{file, revision};

#[test]
fn greenfield_is_sorted_and_recorded_rerun_is_empty() {
    let first = file("202611250001_first.sql", "SELECT 1;");
    let second = file("202611250002_second.sql", "SELECT 2;");
    let files = [second, first];
    let [second, first] = &files;
    let plan = plan_migrations(&files, &[]).unwrap();
    assert!(plan.already_applied.is_empty());
    assert_eq!(plan.pending, [first.clone(), second.clone()]);
    assert_eq!(plan.release_phase, Some(ReleasePhase::Expand));
    let rows = [
        revision(second, HistoryOrigin::Native),
        revision(first, HistoryOrigin::Native),
    ];
    let plan = plan_migrations(&files, &rows).unwrap();
    assert_eq!(plan.already_applied, [first.version, second.version]);
    assert!(plan.pending.is_empty());
    assert_eq!(plan.release_phase, None);
    assert_eq!(plan_migrations(&[], &[]).unwrap().release_phase, None);
}

#[test]
fn detects_exact_byte_drift_from_every_origin() {
    let original = file("202611250001_original.sql", "SELECT 1;\n");
    let changed = file("202611250001_original.sql", "SELECT 1;\r\n");
    for origin in [
        HistoryOrigin::Native,
        HistoryOrigin::AtlasTakeover,
        HistoryOrigin::SqlxTakeover,
    ] {
        assert_eq!(
            plan_migrations(
                std::slice::from_ref(&changed),
                &[revision(&original, origin)]
            ),
            Err(MigrateError::ChecksumMismatch {
                version: original.version,
                expected: original.checksum,
                actual: changed.checksum,
            })
        );
    }
}

#[test]
fn rejects_duplicate_versions_in_files_or_history_even_if_equivalent() {
    let a = file("202611250001_a.sql", "SELECT 1;");
    let b = file("202611250001_b.sql", "SELECT 1;");
    let version = a.version;
    let native = revision(&a, HistoryOrigin::Native);
    let legacy = revision(&a, HistoryOrigin::AtlasTakeover);
    assert_eq!(
        plan_migrations(&[a.clone(), b], &[]),
        Err(MigrateError::DuplicateVersion { version })
    );
    assert_eq!(
        plan_migrations(&[a], &[native, legacy]),
        Err(MigrateError::DuplicateRecordedVersion { version })
    );
}

#[test]
fn rejects_mixed_pending_phases_and_inconsistent_descriptor() {
    let expand = file("202611250001_expand.sql", "SELECT 1;");
    let mut contract = file("202611250002_contract_cleanup.sql", "SELECT 2;");
    assert_eq!(
        plan_migrations(&[contract.clone(), expand.clone()], &[]),
        Err(MigrateError::MixedReleasePhases)
    );
    contract.phase = ReleasePhase::Expand;
    let version = contract.version;
    assert_eq!(
        plan_migrations(&[expand, contract], &[]),
        Err(MigrateError::InvalidFileIdentity { version })
    );
}

#[test]
fn atlas_takeover_keeps_lower_ids_pending_in_numeric_order_after_native_writes() {
    let low = file("20261005230001_low.sql", "SELECT 1;");
    let middle = file("20261005230002_middle.sql", "SELECT 2;");
    let head = file("20270109130349_head.sql", "SELECT 3;");
    let atlas = revision(&head, HistoryOrigin::AtlasTakeover);
    let native = revision(&middle, HistoryOrigin::Native);
    let files = [head.clone(), middle.clone(), low.clone()];
    let first = plan_migrations(&files, std::slice::from_ref(&atlas)).unwrap();
    assert_eq!(first.already_applied, [head.version]);
    assert_eq!(first.pending, [low.clone(), middle]);
    let next = plan_migrations(&files, &[atlas.clone(), native.clone()]).unwrap();
    assert_eq!(next.pending.as_slice(), std::slice::from_ref(&low));
    let complete = [atlas, native, revision(&low, HistoryOrigin::Native)];
    assert!(
        plan_migrations(&files, &complete)
            .unwrap()
            .pending
            .is_empty()
    );
    let sqlx = revision(&head, HistoryOrigin::SqlxTakeover);
    assert_eq!(
        plan_migrations(&files, &[sqlx]),
        Err(MigrateError::OutOfOrderMigration {
            version: low.version,
            max_applied: head.version,
        })
    );
}
