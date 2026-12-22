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
fn atlas_and_sqlx_rows_count_as_applied_and_only_pending_phase_matters() {
    let first = file("202611250001_atlas.sql", "SELECT 1;");
    let second = file("202611250002_sqlx.sql", "SELECT 2;");
    let third = file("202611250003_contract_cleanup.sql", "SELECT 3;");
    let rows = [
        revision(&second, HistoryOrigin::SqlxTakeover),
        revision(&first, HistoryOrigin::AtlasTakeover),
    ];
    let applied = [first.version, second.version];
    let plan = plan_migrations(&[third.clone(), second, first], &rows).unwrap();
    assert_eq!(plan.already_applied, applied);
    assert_eq!(plan.pending, [third]);
    assert_eq!(plan.release_phase, Some(ReleasePhase::Contract));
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
fn blocks_dirty_history_even_when_all_files_are_present() {
    let first = file("202611250001_dirty.sql", "SELECT 1;");
    let mut row = revision(&first, HistoryOrigin::AtlasTakeover);
    row.completed = false;
    assert_eq!(
        plan_migrations(std::slice::from_ref(&first), &[row]),
        Err(MigrateError::DirtyHistory {
            version: first.version
        })
    );
}

#[test]
fn missing_history_file_blocks_advancing() {
    let first = file("202611250001_missing.sql", "SELECT 1;");
    let second = file("202611250002_new.sql", "SELECT 2;");
    assert_eq!(
        plan_migrations(&[second], &[revision(&first, HistoryOrigin::SqlxTakeover)]),
        Err(MigrateError::MissingAppliedFile {
            version: first.version
        })
    );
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
fn rejects_out_of_order_insertion() {
    let early = file("202611250001_early.sql", "SELECT 1;");
    let applied = file("202611250002_applied.sql", "SELECT 2;");
    let row = revision(&applied, HistoryOrigin::Native);
    let expected = Err(MigrateError::OutOfOrderMigration {
        version: early.version,
        max_applied: applied.version,
    });
    assert_eq!(plan_migrations(&[applied, early], &[row]), expected);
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

#[test]
fn atlas_lower_pending_never_masks_missing_modified_or_reused_applied_ids() {
    let low = file("20261005230001_low.sql", "SELECT 1;");
    let head = file("20270109130349_head.sql", "SELECT 2;");
    let rows = [revision(&head, HistoryOrigin::AtlasTakeover)];
    let version = head.version;
    assert_eq!(
        plan_migrations(std::slice::from_ref(&low), &rows),
        Err(MigrateError::MissingAppliedFile { version })
    );
    for name in ["20270109130349_head.sql", "20270109130349_new.sql"] {
        let changed = file(name, "SELECT 3;");
        let actual = changed.checksum;
        assert_eq!(
            plan_migrations(&[low.clone(), changed], &rows),
            Err(MigrateError::ChecksumMismatch {
                version,
                expected: head.checksum,
                actual
            })
        );
    }
    let duplicate = file("20270109130349_new.sql", "SELECT 3;");
    assert_eq!(
        plan_migrations(&[low, head, duplicate], &rows),
        Err(MigrateError::DuplicateVersion { version })
    );
}
