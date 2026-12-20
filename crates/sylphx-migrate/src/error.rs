//! Failures at the migration boundary.

use std::{error::Error, fmt, num::NonZeroU64};

use crate::ContentHash;

/// A migration request was invalid or could not be applied safely.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MigrateError {
    /// A digest was not exactly 64 lowercase hexadecimal digits.
    InvalidChecksumHex,
    /// A filename did not match the numbered SQL basename format.
    InvalidFilename {
        /// The rejected filename.
        filename: String,
    },
    /// A file's public version, slug or release phase does not match the naming rules.
    InvalidFileIdentity {
        /// The version on the invalid descriptor.
        version: NonZeroU64,
    },
    /// SQL contained no non-whitespace content.
    EmptySql {
        /// Version of the empty migration.
        version: NonZeroU64,
    },
    /// The canonical SQL parser rejected the script.
    SqlParse {
        /// Parser diagnostic, without the original SQL text.
        detail: String,
    },
    /// A valid SQL statement has no safe migration classification.
    UnclassifiedSql {
        /// One-based position in the parsed script.
        statement: usize,
    },
    /// A timeout could not be interpreted as a supported PostgreSQL duration.
    InvalidSqlSetting {
        /// Name of the rejected setting.
        setting: String,
        /// Explanation of the expected value, without echoing the input.
        detail: String,
    },
    /// Two files claim the same version.
    DuplicateVersion {
        /// The conflicting version.
        version: NonZeroU64,
    },
    /// Two history rows claim the same version.
    DuplicateRecordedVersion {
        /// The conflicting version.
        version: NonZeroU64,
    },
    /// A prior migration did not finish and needs recovery before retry.
    DirtyHistory {
        /// The incomplete version.
        version: NonZeroU64,
    },
    /// A recorded migration is absent from the file set.
    MissingAppliedFile {
        /// The recorded version whose file is missing.
        version: NonZeroU64,
    },
    /// The expected digest does not match the supplied or computed digest.
    ChecksumMismatch {
        /// The migration whose bytes or digests differ.
        version: NonZeroU64,
        /// Digest from recorded history or from the file descriptor being checked.
        expected: ContentHash,
        /// Digest from the file descriptor or freshly computed from its SQL.
        actual: ContentHash,
    },
    /// A new migration would be inserted before existing history.
    OutOfOrderMigration {
        /// The unrecorded version.
        version: NonZeroU64,
        /// The most recent applied version.
        max_applied: NonZeroU64,
    },
    /// Eight-digit versions are supported for historical receipts, not pending SQL.
    LegacyOnlyPending {
        /// The eight-digit version not yet recorded in history.
        version: NonZeroU64,
    },
    /// The release contains both expand and contract work.
    MixedReleasePhases,
    /// An exclusive writer is already active.
    WriterLockContention,
    /// A writer lock was requested without a nonblank owner.
    InvalidWriterOwner,
    /// The token does not identify the current writer on this migrator.
    InvalidWriterToken,
    /// Legacy seeding received a row marked as native history.
    InvalidLegacyOrigin {
        /// Version of the non-legacy row.
        version: NonZeroU64,
    },
    /// Legacy seed data cannot be inserted over native history.
    LegacySeedAfterNativeHistory,
    /// A new migration over imported history needs the complete file set.
    LegacyReconciliationRequired,
    /// The migration executor declined to commit the staged schema.
    ExecutionFailed {
        /// Version the executor was working on.
        version: NonZeroU64,
    },
}

impl fmt::Display for MigrateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidChecksumHex => f.write_str("expected 64 lowercase hexadecimal digits"),
            Self::InvalidFilename { filename } => {
                write!(f, "invalid migration filename {filename:?}")
            }
            Self::InvalidFileIdentity { version } => {
                write!(f, "invalid file identity for migration {version}")
            }
            Self::EmptySql { version } => write!(f, "migration {version} has empty SQL"),
            Self::SqlParse { detail } => write!(f, "cannot parse migration SQL: {detail}"),
            Self::UnclassifiedSql { statement } => {
                write!(f, "cannot classify migration SQL statement {statement}")
            }
            Self::InvalidSqlSetting { setting, detail } => {
                write!(f, "invalid migration setting {setting}: {detail}")
            }
            Self::DuplicateVersion { version } => {
                write!(f, "multiple files for migration {version}")
            }
            Self::DuplicateRecordedVersion { version } => {
                write!(f, "multiple history rows for migration {version}")
            }
            Self::DirtyHistory { version } => {
                write!(f, "history for migration {version} is incomplete")
            }
            Self::MissingAppliedFile { version } => {
                write!(f, "missing file for recorded migration {version}")
            }
            Self::ChecksumMismatch {
                version,
                expected,
                actual,
            } => write!(
                f,
                "checksum mismatch for migration {version}: expected {expected}, got {actual}"
            ),
            Self::OutOfOrderMigration {
                version,
                max_applied,
            } => write!(
                f,
                "new migration {version} is not after applied version {max_applied}"
            ),
            Self::LegacyOnlyPending { version } => {
                write!(
                    f,
                    "eight-digit migration {version} must already be recorded in history"
                )
            }
            Self::MixedReleasePhases => {
                f.write_str("pending migrations mix expand and contract phases")
            }
            Self::WriterLockContention => f.write_str("a migration writer is already active"),
            Self::InvalidWriterOwner => f.write_str("writer owner must not be blank"),
            Self::InvalidWriterToken => {
                f.write_str("token does not identify the active migration writer")
            }
            Self::InvalidLegacyOrigin { version } => {
                write!(f, "migration {version} is not a legacy revision")
            }
            Self::LegacySeedAfterNativeHistory => {
                f.write_str("cannot seed legacy revisions after native migrations")
            }
            Self::LegacyReconciliationRequired => {
                f.write_str("advancing imported history requires the complete migration file set")
            }
            Self::ExecutionFailed { version } => {
                write!(f, "execution failed for migration {version}")
            }
        }
    }
}

impl Error for MigrateError {}
