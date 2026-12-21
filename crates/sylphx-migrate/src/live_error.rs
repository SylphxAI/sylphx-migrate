use std::{error::Error, fmt, io, num::NonZeroU64};

use sylphx_pgwire::{DiagnosticFields, WireError, scram::ScramError, tls::TlsError};

use crate::{HistoryOrigin, MigrationPlan, PlanningError};

/// Failure to safely connect, reconcile, or execute a live release.
#[derive(Debug)]
#[non_exhaustive]
pub enum LiveMigrateError {
    /// Invalid connection settings, such as a plaintext address outside loopback.
    Configuration(&'static str),
    /// Transport I/O failed. An outstanding statement may have committed.
    Io(io::Error),
    /// TLS negotiation or identity verification failed; no plaintext fallback occurred.
    Tls(TlsError),
    /// SCRAM negotiation, exchange, or server proof failed.
    Scram(ScramError),
    /// Wire framing or message decoding failed.
    Wire(WireError),
    /// The server did not follow the expected protocol or transaction boundary.
    Protocol(&'static str),
    /// PostgreSQL rejected startup or a statement.
    Database(DatabaseError),
    /// A committed writer claim already exists, or another writer won a serialization race.
    WriterLockContention,
    /// Invalid runtime role selection or an unsafe runtime ACL.
    RuntimeRoles(&'static str),
    /// Migration metadata was unreadable or did not match the native format.
    InvalidLedger(&'static str),
    /// A legacy ledger exists without a native ledger. No replay is safe.
    LegacyLedgerAdoptionRequired,
    /// The ledger changed between review and acquisition of the writer claim.
    LedgerPreconditionFailed,
    /// Read-only plan found the reserved schema empty and owned by the migrator.
    /// Carries the full pending plan; the first apply bootstraps history.
    /// Nothing was written.
    NotBootstrapped(Box<MigrationPlan>),
    /// Concurrent index execution or exact catalog proof was refused.
    ConcurrentIndex(&'static str),
    /// CREATE INDEX failed and cleanup of its committed intent was not confirmed.
    ConcurrentIndexCleanup {
        /// The original CREATE INDEX failure.
        create: Box<Self>,
        /// Failure inspecting or removing the index or clearing its intent.
        cleanup: Box<Self>,
    },
    /// A legacy source row or its provenance could not be verified.
    InvalidLegacyHistory {
        /// The source format being imported.
        origin: HistoryOrigin,
        /// The validated version, if the error can be attributed to one.
        version: Option<NonZeroU64>,
        /// Redacted, static reason; never includes database or file contents.
        reason: &'static str,
    },
    /// File, history, phase, or execution planning refused the release.
    Planning(PlanningError),
    /// The writer claim could not be safely released or its release could not be confirmed.
    /// Inspect the target and confirm the previous session is gone before manual recovery.
    WriterRelease {
        /// Original failure, if any, before cleanup was attempted.
        operation: Option<Box<LiveMigrateError>>,
        /// Reason cleanup failed or was deliberately not attempted.
        cleanup: Box<LiveMigrateError>,
    },
}

/// A server diagnostic. Only the SQLSTATE is included in log-friendly formatting.
pub struct DatabaseError {
    sqlstate: String,
    message: String,
}

impl DatabaseError {
    /// The five-character PostgreSQL SQLSTATE.
    #[must_use]
    pub fn sqlstate(&self) -> &str {
        &self.sqlstate
    }

    /// The primary server message with the configured credential removed.
    /// Server messages can include SQL literals or sensitive application data;
    /// do not write this value to logs or forward it to untrusted clients.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    pub(crate) fn decode(
        fields: &DiagnosticFields,
        password: Option<&str>,
        during_startup: bool,
    ) -> Result<Self, LiveMigrateError> {
        let sqlstate = fields
            .get(b'C')
            .filter(|code| {
                code.len() == 5
                    && code
                        .bytes()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            })
            .ok_or(LiveMigrateError::Protocol("invalid diagnostic SQLSTATE"))?;
        let message = fields
            .get(b'M')
            .ok_or(LiveMigrateError::Protocol("missing diagnostic message"))?;
        // Startup failures may come from an unauthenticated peer. Never keep its prose.
        let message = if during_startup {
            "server rejected PostgreSQL startup".into()
        } else if let Some(secret) = password.filter(|secret| !secret.is_empty()) {
            message.replace(secret, "[redacted]")
        } else {
            message.to_owned()
        };
        Ok(Self {
            sqlstate: sqlstate.into(),
            message,
        })
    }
}

impl fmt::Debug for DatabaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseError")
            .field("sqlstate", &self.sqlstate)
            .finish_non_exhaustive()
    }
}

impl LiveMigrateError {
    pub(crate) fn with_index_cleanup(self, result: Result<(), Self>) -> Self {
        match result {
            Ok(()) => self,
            Err(cleanup) => Self::ConcurrentIndexCleanup {
                create: Box::new(self),
                cleanup: Box::new(cleanup),
            },
        }
    }

    /// SQLSTATE from a server rejection, including the original rejection after cleanup fails.
    #[must_use]
    pub fn sqlstate(&self) -> Option<&str> {
        match self {
            Self::ConcurrentIndexCleanup { create, cleanup } => {
                create.sqlstate().or_else(|| cleanup.sqlstate())
            }
            Self::Database(error) => Some(error.sqlstate()),
            Self::WriterRelease { operation, cleanup } => operation
                .as_deref()
                .and_then(Self::sqlstate)
                .or_else(|| cleanup.sqlstate()),
            _ => None,
        }
    }
}

impl fmt::Display for LiveMigrateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration(reason) => write!(f, "invalid migration connection: {reason}"),
            Self::Io(error) => write!(f, "migration I/O failed: {error}"),
            Self::Tls(error) => write!(f, "TLS negotiation failed: {error}"),
            Self::Scram(error) => write!(f, "SCRAM authentication failed: {error}"),
            Self::Wire(error) => write!(f, "migration wire message failed: {error}"),
            Self::Protocol(reason) => write!(f, "unexpected migration wire exchange: {reason}"),
            Self::Database(error) => write!(
                f,
                "database rejected migration command ({})",
                error.sqlstate()
            ),
            Self::WriterLockContention => {
                f.write_str("migration writer claim already held or contended")
            }
            Self::RuntimeRoles(reason) => write!(f, "runtime role grants refused: {reason}"),
            Self::LegacyLedgerAdoptionRequired => f.write_str("found _data_migrate._data_schema_migrations without native history; refusing replay; run import-data-migrate first"),
            Self::LedgerPreconditionFailed => f.write_str("ledger changed since review; obtain and verify a new snapshot"),
            Self::InvalidLedger(reason) => write!(f, "invalid migration ledger: {reason}"),
            Self::NotBootstrapped(_) => {
                f.write_str("not bootstrapped: no history; the first apply will bootstrap it")
            }
            Self::ConcurrentIndexCleanup { create, cleanup } => {
                write!(f, "{create}; concurrent index cleanup failed: {cleanup}")
            }
            Self::ConcurrentIndex(reason) => write!(f, "concurrent index: {reason}"),
            Self::InvalidLegacyHistory {
                origin,
                version,
                reason,
            } => {
                write!(f, "invalid {origin:?} history")?;
                if let Some(version) = version {
                    write!(f, " at migration {version}")?;
                }
                write!(f, ": {reason}")
            }
            Self::Planning(_) => f.write_str("live release refused by migration planner"),
            Self::WriterRelease { operation, cleanup } => {
                if let Some(error) = operation {
                    write!(f, "{error}; ")?;
                }
                write!(f, "migration writer release not confirmed: {cleanup}")
            }
        }
    }
}

impl Error for LiveMigrateError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ConcurrentIndexCleanup { create, .. } => Some(create.as_ref()),
            Self::Io(error) => Some(error),
            Self::Tls(error) => Some(error),
            Self::Scram(error) => Some(error),
            Self::Wire(error) => Some(error),
            // Planner errors are accessible by matching Planning, but not via generic
            // error-reporting chains that may automatically print SQL parser diagnostics.
            Self::WriterRelease { operation, cleanup } => {
                Some(operation.as_deref().unwrap_or(cleanup))
            }
            _ => None,
        }
    }
}

impl From<io::Error> for LiveMigrateError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<WireError> for LiveMigrateError {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

impl From<TlsError> for LiveMigrateError {
    fn from(error: TlsError) -> Self {
        Self::Tls(error)
    }
}

impl From<ScramError> for LiveMigrateError {
    fn from(error: ScramError) -> Self {
        Self::Scram(error)
    }
}

impl From<PlanningError> for LiveMigrateError {
    fn from(error: PlanningError) -> Self {
        Self::Planning(error)
    }
}
