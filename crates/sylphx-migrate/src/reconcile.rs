//! Reconciliation of versioned files against completed migration history.

use std::collections::{BTreeMap, btree_map::Entry};
use std::num::NonZeroU64;

use crate::checksum::verify_checksum;
use crate::filename::VersionMode;
use crate::{
    ContentHash, MigrateError, MigrationFile, PlanningError, ReleasePhase, ReleasePhasePolicy,
    classify_release_phase,
};

/// The provenance of a recorded schema revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum HistoryOrigin {
    /// Recorded by the native migration engine.
    Native,
    /// Imported from the legacy Atlas revision table.
    AtlasTakeover,
    /// Imported from the legacy SQLx migration table.
    SqlxTakeover,
    /// Imported from a verified native SHA-256 ledger.
    Sha256Takeover,
    /// Verified against the Drizzle journal and PostgreSQL ledger.
    DrizzleTakeover,
    /// Verified against finished Prisma migrations.
    PrismaTakeover,
}

/// An existing history record with a digest in the native checksum format.
///
/// Importers must establish the digest against independent evidence of what
/// ran. A legacy digest of a different format is not interchangeable, and
/// hashing the current file alone does not verify historical content.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordedRevision {
    /// Immutable version shared by the file and history.
    pub version: NonZeroU64,
    /// Verified digest of the SQL bytes that ran.
    pub checksum: ContentHash,
    /// Where the revision was first recorded.
    pub origin: HistoryOrigin,
    /// Whether the revision finished successfully. An incomplete row blocks execution.
    pub completed: bool,
}

/// A release plan produced by comparing the complete file set and history.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationPlan {
    /// All recorded versions, in ascending order.
    pub already_applied: Vec<NonZeroU64>,
    /// New migrations in ascending numeric order. Linear stores only admit versions above the recorded head.
    pub pending: Vec<MigrationFile>,
    /// Common pending phase, or none when no pending file determines a phase.
    /// The legacy planner uses filenames; the AST planner uses SQL.
    pub release_phase: Option<ReleasePhase>,
}

/// Plans a release without mutating history or executing SQL.
///
/// Pass all versioned files and all history, from one consistent snapshot. This
/// compares the supplied file digests; it does not recompute them. Obtain file
/// digests from the bytes being deployed, independently of recorded history.
/// Reconcile again under the writer lock before executing an advisory plan.
pub fn plan_migrations(
    files: &[MigrationFile],
    recorded: &[RecordedRevision],
) -> Result<MigrationPlan, MigrateError> {
    reconcile(files, recorded, true, VersionMode::Strict)
}

/// Reconciles the same file and history snapshot as [`plan_migrations`], then
/// enforces the AST-based phase gate on pending SQL instead of filename phases.
/// Already-applied files are verified against history but their SQL is not parsed.
pub fn plan_migrations_with_phases(
    files: &[MigrationFile],
    recorded: &[RecordedRevision],
    policy: &ReleasePhasePolicy,
) -> Result<MigrationPlan, PlanningError> {
    let mut plan = reconcile_pending(files, recorded)?;
    plan.release_phase = classify_release_phase(&plan, policy)?;
    Ok(plan)
}

#[derive(PartialEq, Eq)]
pub(crate) enum ApplyOrder {
    Linear,
    NonLinear,
}

pub(crate) struct ReconciledFiles<'a> {
    pub(crate) already_applied: Vec<NonZeroU64>,
    pub(crate) unapplied: Vec<&'a MigrationFile>,
    pub(crate) max_applied: Option<NonZeroU64>,
    pub(crate) order: ApplyOrder,
}

pub(crate) fn reconcile_base<'a>(
    files: &'a [MigrationFile],
    recorded: &[RecordedRevision],
    versions: VersionMode,
) -> Result<ReconciledFiles<'a>, MigrateError> {
    let mut by_version = BTreeMap::new();
    for file in files {
        if by_version.insert(file.version, file).is_some() {
            return Err(MigrateError::DuplicateVersion {
                version: file.version,
            });
        }
    }
    let mut applied = BTreeMap::new();
    for row in recorded {
        if applied.insert(row.version, row).is_some() {
            return Err(MigrateError::DuplicateRecordedVersion {
                version: row.version,
            });
        }
    }
    for row in applied.values() {
        require_completed(row)?;
    }
    for file in by_version.values() {
        file.validate_with_versions(versions)?;
    }
    for (&version, row) in &applied {
        let file = by_version
            .get(&version)
            .ok_or(MigrateError::MissingAppliedFile { version })?;
        verify_checksum(version, row.checksum, file.checksum)?;
    }
    // Verified Atlas, Prisma and SHA-256 stores track membership, not a watermark.
    // Keep that contract even after subsequent native writes.
    let order = if applied.values().any(|row| {
        matches!(
            row.origin,
            HistoryOrigin::PrismaTakeover
                | HistoryOrigin::AtlasTakeover
                | HistoryOrigin::Sha256Takeover
        )
    }) {
        ApplyOrder::NonLinear
    } else {
        ApplyOrder::Linear
    };
    let max_applied = applied.last_key_value().map(|(&version, _)| version);
    let already_applied = applied.keys().copied().collect();
    let unapplied = by_version
        .into_iter()
        .filter(|(version, _)| !applied.contains_key(version))
        .map(|(_, file)| file)
        .collect();
    Ok(ReconciledFiles {
        already_applied,
        unapplied,
        max_applied,
        order,
    })
}

pub(crate) fn reconcile_pending(
    files: &[MigrationFile],
    recorded: &[RecordedRevision],
) -> Result<MigrationPlan, MigrateError> {
    reconcile_pending_with_versions(files, recorded, VersionMode::Strict)
}

pub(crate) fn reconcile_pending_with_versions(
    files: &[MigrationFile],
    recorded: &[RecordedRevision],
    versions: VersionMode,
) -> Result<MigrationPlan, MigrateError> {
    reconcile(files, recorded, false, versions)
}

fn reconcile(
    files: &[MigrationFile],
    recorded: &[RecordedRevision],
    use_filename_phases: bool,
    versions: VersionMode,
) -> Result<MigrationPlan, MigrateError> {
    let base = reconcile_base(files, recorded, versions)?;
    let mut pending = Vec::new();
    let mut release_phase = None;
    for file in base.unapplied {
        let version = file.version;
        if base.order == ApplyOrder::Linear {
            require_after(version, base.max_applied)?;
        }
        if file.legacy_autocommit().is_none() {
            versions.check_pending(version)?;
        }
        if use_filename_phases {
            if release_phase.is_some_and(|phase| phase != file.phase) {
                return Err(MigrateError::MixedReleasePhases);
            }
            release_phase = Some(file.phase);
        }
        pending.push(file.clone());
    }
    Ok(MigrationPlan {
        already_applied: base.already_applied,
        pending,
        release_phase,
    })
}

pub(crate) fn require_completed(row: &RecordedRevision) -> Result<(), MigrateError> {
    if row.completed {
        Ok(())
    } else {
        Err(MigrateError::DirtyHistory {
            version: row.version,
        })
    }
}

pub(crate) fn require_after(
    version: NonZeroU64,
    max_applied: Option<NonZeroU64>,
) -> Result<(), MigrateError> {
    if let Some(max_applied) = max_applied
        && version <= max_applied
    {
        return Err(MigrateError::OutOfOrderMigration {
            version,
            max_applied,
        });
    }
    Ok(())
}

pub(crate) fn insert_record(
    records: &mut BTreeMap<NonZeroU64, RecordedRevision>,
    row: RecordedRevision,
) -> Result<(), MigrateError> {
    match records.entry(row.version) {
        Entry::Occupied(entry) => Err(MigrateError::DuplicateRecordedVersion {
            version: *entry.key(),
        }),
        Entry::Vacant(entry) => {
            entry.insert(row);
            Ok(())
        }
    }
}
