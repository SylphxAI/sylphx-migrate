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
    /// A pending migration references a PostgreSQL role that does not exist in `pg_roles`.
    MissingRole {
        /// The pending migration version referencing the missing role.
        version: NonZeroU64,
        /// The missing PostgreSQL role name.
        role: String,
    },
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

/// A server diagnostic with SQLSTATE, optional migration version, and a log-safe
/// sanitized catalog message (passwords and SQL literals redacted).
pub struct DatabaseError {
    sqlstate: String,
    pub(crate) evidence_ri: bool,
    message: String,
    sanitized_message: String,
    version: Option<NonZeroU64>,
}

impl DatabaseError {
    /// The five-character PostgreSQL SQLSTATE.
    #[must_use]
    pub fn sqlstate(&self) -> &str {
        &self.sqlstate
    }

    /// The migration version being executed when the server rejected the command, if known.
    #[must_use]
    pub fn version(&self) -> Option<NonZeroU64> {
        self.version
    }

    /// The primary server message with the configured credential removed.
    /// Server messages can include SQL literals or sensitive application data;
    /// do not write this value to logs or forward it to untrusted clients.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The log-safe sanitized server diagnostic with credentials and SQL/row
    /// literals redacted while preserving actionable catalog error prose.
    #[must_use]
    pub fn sanitized_message(&self) -> &str {
        &self.sanitized_message
    }

    pub(crate) fn repair_failed(
        mut self,
        stage: &str,
        failure: LiveMigrateError,
    ) -> LiveMigrateError {
        self.sanitized_message
            .push_str(&format!("; evidence repair ({stage}): {failure}"));
        LiveMigrateError::Database(self)
    }

    pub(crate) fn with_version(mut self, version: NonZeroU64) -> Self {
        if self.version.is_none() {
            self.version = Some(version);
        }
        self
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
        let raw_message = fields
            .get(b'M')
            .ok_or(LiveMigrateError::Protocol("missing diagnostic message"))?;
        // Startup failures may come from an unauthenticated peer. Never keep its prose.
        let message = if during_startup {
            "server rejected PostgreSQL startup".into()
        } else if let Some(secret) = password.filter(|secret| !secret.is_empty()) {
            raw_message.replace(secret, "[redacted]")
        } else {
            raw_message.to_owned()
        };
        let sanitized_message = if during_startup {
            "server rejected PostgreSQL startup".into()
        } else {
            sanitize_pg_message(sqlstate, &message)
        };
        Ok(Self {
            sqlstate: sqlstate.into(),
            // Only keep the classification, never the server context or SQL.
            evidence_ri: fields.get(b'W').is_some_and(|context| {
                context.contains("FROM ONLY \"_sylphx_migrate\".\"sha256_takeover_evidence\"")
                    && context.contains("FOR KEY SHARE")
            }),
            message,
            sanitized_message,
            version: None,
        })
    }
}

fn sanitize_pg_message(sqlstate: &str, message: &str) -> String {
    const MAX_LEN: usize = 240;

    // Normalize control characters / newlines first so logs remain single-line.
    let mut normalized = String::with_capacity(message.len());
    let mut prev_space = false;
    for ch in message.chars() {
        let ch = if ch.is_control() || ch.is_whitespace() {
            ' '
        } else {
            ch
        };
        if ch == ' ' {
            if !prev_space && !normalized.is_empty() {
                normalized.push(' ');
            }
            prev_space = true;
        } else {
            normalized.push(ch);
            prev_space = false;
        }
    }
    let normalized = normalized.trim_end();

    // Redact single-quoted SQL literals ('...'), dollar-quoted literals ($tag$...$tag$),
    // and key-value row payloads like `Key (col)=(val)`.
    let mut out = String::with_capacity(normalized.len());
    let bytes = normalized.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            out.push_str("'[redacted]'");
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    i += 1;
                    if i < bytes.len() && bytes[i] == b'\'' {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'$'
            && let Some((tag_end, close_end)) = match_dollar_quote(normalized, i)
        {
            let _ = tag_end;
            out.push_str("$[redacted]$");
            i = close_end;
            continue;
        }
        if bytes[i..].starts_with(b"=(") {
            out.push_str("=([redacted])");
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                match bytes[i] {
                    b'(' => depth += 1,
                    b')' => depth -= 1,
                    _ => {}
                }
                i += 1;
            }
            continue;
        }
        // Redact `password=<token>`, `secret=<token>`, `token=<token>` fragments.
        if let Some(prefix_len) = match_secret_kv(normalized, i) {
            out.push_str(&normalized[i..i + prefix_len]);
            out.push_str("[redacted]");
            i += prefix_len;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && bytes[i] != b','
                && bytes[i] != b';'
            {
                i += 1;
            }
            continue;
        }
        let ch = normalized[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    // Class 22 (Data Exception) often appends a double-quoted user literal after `: `
    // (e.g. `invalid input syntax for type integer: "secret123"`). Redact the value
    // while keeping the type/exception diagnosis intact.
    if sqlstate.starts_with("22")
        && let Some(colon_idx) = out.find(": \"")
    {
        out.truncate(colon_idx + 2);
        out.push_str("[redacted]");
    }

    if out.chars().count() > MAX_LEN {
        let truncated: String = out.chars().take(MAX_LEN).collect();
        format!("{truncated}...")
    } else {
        out
    }
}

fn match_dollar_quote(text: &str, start: usize) -> Option<(usize, usize)> {
    let rest = &text[start + 1..];
    let rel_end = rest.find('$')?;
    let tag_body = &rest[..rel_end];
    if !tag_body
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    let tag_end = start + 1 + rel_end + 1;
    let delim = &text[start..tag_end];
    let after = &text[tag_end..];
    let close_rel = after.find(delim)?;
    Some((tag_end, tag_end + close_rel + delim.len()))
}

fn match_secret_kv(text: &str, start: usize) -> Option<usize> {
    if start > 0 && text.as_bytes()[start - 1].is_ascii_alphanumeric() {
        return None;
    }
    let rest = &text[start..];
    for key in ["password=", "secret=", "token="] {
        if rest
            .get(..key.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(key))
        {
            return Some(key.len());
        }
    }
    None
}

impl fmt::Debug for DatabaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseError")
            .field("sqlstate", &self.sqlstate)
            .field("version", &self.version)
            .field("sanitized_message", &self.sanitized_message)
            .finish_non_exhaustive()
    }
}

impl LiveMigrateError {
    pub(crate) fn with_version(self, version: NonZeroU64) -> Self {
        match self {
            Self::Database(db) => Self::Database(db.with_version(version)),
            Self::ConcurrentIndexCleanup { create, cleanup } => Self::ConcurrentIndexCleanup {
                create: Box::new(create.with_version(version)),
                cleanup: Box::new(cleanup.with_version(version)),
            },
            Self::WriterRelease { operation, cleanup } => Self::WriterRelease {
                operation: operation.map(|op| Box::new(op.with_version(version))),
                cleanup,
            },
            other => other,
        }
    }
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
            Self::Database(error) => {
                write!(
                    f,
                    "database rejected migration command ({})",
                    error.sqlstate()
                )?;
                if let Some(version) = error.version() {
                    write!(f, " at migration {version}")?;
                }
                write!(f, ": {}", error.sanitized_message())
            }
            Self::WriterLockContention => {
                f.write_str("migration writer claim already held or contended")
            }
            Self::RuntimeRoles(reason) => write!(f, "runtime role grants refused: {reason}"),
            Self::LegacyLedgerAdoptionRequired => f.write_str("found _data_migrate._data_schema_migrations without native history; refusing replay; run import-data-migrate first"),
            Self::LedgerPreconditionFailed => f.write_str("ledger changed since review; obtain and verify a new snapshot"),
            Self::MissingRole { version, role } => write!(
                f,
                "migration {version} references role \"{role}\" which does not exist in pg_roles"
            ),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn diag(sqlstate: &str, message: &str) -> DiagnosticFields {
        DiagnosticFields(vec![
            (b'C', sqlstate.to_owned()),
            (b'M', message.to_owned()),
        ])
    }

    #[test]
    fn multibyte_diagnostics_do_not_split_utf8() {
        assert_eq!(
            super::sanitize_pg_message("42704", "表不存在：表名"),
            "表不存在：表名"
        );
    }

    #[test]
    fn preserves_catalog_errors_and_redacts_passwords_and_literals() {
        let err = DatabaseError::decode(
            &diag("42704", r#"role "events_auditor" does not exist"#),
            Some("supersecret"),
            false,
        )
        .unwrap()
        .with_version(NonZeroU64::new(202612200001).unwrap());
        assert_eq!(
            err.sanitized_message(),
            r#"role "events_auditor" does not exist"#
        );
        let rendered = LiveMigrateError::Database(err).to_string();
        assert_eq!(
            rendered,
            r#"database rejected migration command (42704) at migration 202612200001: role "events_auditor" does not exist"#
        );

        let ro = DatabaseError::decode(
            &diag("25006", "cannot execute INSERT in a read-only transaction"),
            None,
            false,
        )
        .unwrap();
        assert_eq!(
            ro.sanitized_message(),
            "cannot execute INSERT in a read-only transaction"
        );

        let literal = DatabaseError::decode(
            &diag(
                "42601",
                "syntax error at or near 'my''secret_val' with $$dollar_secret$$ and password=topsecret",
            ),
            Some("my_pw"),
            false,
        )
        .unwrap();
        let msg = literal.sanitized_message();
        assert!(!msg.contains("secret_val"), "{msg}");
        assert!(!msg.contains("dollar_secret"), "{msg}");
        assert!(!msg.contains("topsecret"), "{msg}");
        assert!(msg.contains("'[redacted]'"), "{msg}");
        assert!(msg.contains("$[redacted]$"), "{msg}");
        assert!(msg.contains("password=[redacted]"), "{msg}");

        let data_ex = DatabaseError::decode(
            &diag(
                "22P02",
                r#"invalid input syntax for type uuid: "user-pii-123""#,
            ),
            None,
            false,
        )
        .unwrap();
        assert_eq!(
            data_ex.sanitized_message(),
            "invalid input syntax for type uuid: [redacted]"
        );

        let startup = DatabaseError::decode(
            &diag(
                "28P01",
                "password authentication failed for user \"admin\" with raw-leak",
            ),
            Some("raw-leak"),
            true,
        )
        .unwrap();
        assert_eq!(
            startup.sanitized_message(),
            "server rejected PostgreSQL startup"
        );
        assert!(!format!("{startup:?}").contains("raw-leak"));
    }
}
