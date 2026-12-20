//! Errors specific to AST-based release and execution planning.

use std::{error::Error, fmt, num::NonZeroU64};

use crate::{MigrateError, MigrationPhase};

/// A migration could not be classified or planned for execution.
///
/// Kept separate from [`MigrateError`] so existing exhaustive matches on the
/// legacy API remain source compatible.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PlanningError {
    /// An existing file, history, SQL parser, or timeout literal check failed.
    Migration(MigrateError),
    /// A phase header was malformed or repeated.
    InvalidPhaseHeader {
        /// File containing the invalid directive.
        version: NonZeroU64,
    },
    /// The header disagrees with the SQL, regardless of the mixed-file policy.
    PhaseMismatch {
        /// File declaring the wrong phase.
        version: NonZeroU64,
        /// Phase asserted by the header.
        declared: MigrationPhase,
        /// Phase required by the SQL.
        actual: MigrationPhase,
    },
    /// One file contains both expand and contract work.
    MixedPhasesInFile {
        /// File that must be split across releases.
        version: NonZeroU64,
    },
    /// Pending files contain both phases.
    MixedReleasePhases {
        /// Versions of the pending expand files, in plan order.
        expand_versions: Vec<NonZeroU64>,
        /// Versions of the pending contract files, in plan order.
        contract_versions: Vec<NonZeroU64>,
    },
    /// The statement has no supported schema-phase classification.
    UnsupportedPhaseStatement {
        /// File containing the statement.
        version: NonZeroU64,
        /// One-based position among parsed statements.
        statement: usize,
    },
    /// One file combines work that must commit separately with transactional work.
    MixedExecutionModes {
        /// File that must be split.
        version: NonZeroU64,
    },
    /// A timeout setting appears after executable SQL.
    InvalidTimeoutPlacement {
        /// File containing the setting.
        version: NonZeroU64,
        /// One-based position among parsed statements.
        statement: usize,
    },
    /// A timeout default, cap, or SQL assignment is disabled or out of range.
    TimeoutOutOfRange {
        /// File containing the assignment, or none for an invalid policy.
        version: Option<NonZeroU64>,
        /// Name of the timeout setting.
        setting: &'static str,
        /// Invalid value in milliseconds.
        millis: u64,
        /// Inclusive maximum in milliseconds.
        max_ms: u64,
    },
    /// A contract release requires explicit operator authorization.
    ContractNotAllowed {
        /// First pending contract migration.
        version: NonZeroU64,
    },
    /// A pending migration failed a configured safety gate.
    SafetyGate {
        /// Pending migration that failed the gate.
        version: NonZeroU64,
        /// Static description of the safety rule.
        rule: &'static str,
    },
    /// The canonical lexer and parser disagreed about statement boundaries.
    StatementBoundaryMismatch {
        /// File that could not be safely split.
        version: NonZeroU64,
    },
}

impl From<MigrateError> for PlanningError {
    fn from(error: MigrateError) -> Self {
        Self::Migration(error)
    }
}

impl fmt::Display for PlanningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Migration(error) => error.fmt(f),
            Self::InvalidPhaseHeader { version } => {
                write!(
                    f,
                    "migration {version} has an invalid or repeated phase header"
                )
            }
            Self::PhaseMismatch {
                version,
                declared,
                actual,
            } => {
                write!(
                    f,
                    "migration {version} declares {declared:?} but its SQL requires {actual:?}"
                )
            }
            Self::MixedPhasesInFile { version } => {
                write!(
                    f,
                    "MIG110: migration {version} mixes expand and contract operations; split into expand and contract migrations"
                )
            }
            Self::MixedReleasePhases {
                expand_versions,
                contract_versions,
            } => {
                write!(
                    f,
                    "pending expand versions {expand_versions:?} conflict with contract versions {contract_versions:?}"
                )
            }
            Self::UnsupportedPhaseStatement { version, statement } => {
                write!(
                    f,
                    "migration {version} statement {statement} is not supported by schema-phase planning"
                )
            }
            Self::MixedExecutionModes { version } => {
                write!(
                    f,
                    "migration {version} mixes transactional and non-transactional work"
                )
            }
            Self::InvalidTimeoutPlacement { version, statement } => {
                write!(
                    f,
                    "migration {version} statement {statement}: use a leading timeout SET"
                )
            }
            Self::TimeoutOutOfRange {
                version,
                setting,
                millis,
                max_ms,
            } => {
                if let Some(version) = version {
                    write!(f, "migration {version}: ")?;
                }
                write!(f, "{setting} must be 1..={max_ms} ms, got {millis} ms")
            }
            Self::ContractNotAllowed { version } => write!(
                f,
                "MIG111: migration {version} is contract work; explicit authorization is required"
            ),
            Self::SafetyGate { version, rule } => write!(f, "migration {version}: {rule}"),
            Self::StatementBoundaryMismatch { version } => {
                write!(
                    f,
                    "cannot determine SQL statement boundaries for migration {version}"
                )
            }
        }
    }
}

impl Error for PlanningError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Migration(error) => Some(error),
            _ => None,
        }
    }
}
