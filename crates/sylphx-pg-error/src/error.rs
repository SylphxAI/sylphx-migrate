//! SQLSTATE codes, severities, and SQL errors.

mod sqlstate;

use crate::error_detail::PgErrorDetail;
use std::fmt;

/// A five-character SQLSTATE, including custom codes outside the built-in registry.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SqlState([u8; 5]);

impl SqlState {
    /// Accepts only ASCII digits and uppercase ASCII letters.
    pub const fn new(code: [u8; 5]) -> Option<Self> {
        let mut i = 0;
        while i < code.len() {
            if !(code[i].is_ascii_digit() || code[i].is_ascii_uppercase()) {
                return None;
            }
            i += 1;
        }
        Some(Self(code))
    }

    /// Parses a five-character code without trimming or changing case.
    pub fn parse(code: &str) -> Option<Self> {
        Self::new(code.as_bytes().try_into().ok()?)
    }

    /// Returns the five-character ASCII code.
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).expect("SQLSTATE is ASCII")
    }
}

impl fmt::Display for SqlState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Nonlocalized PostgreSQL diagnostic severity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Severity {
    /// Debugging diagnostics.
    Debug,
    /// Server log message.
    Log,
    /// Informational message.
    Info,
    /// Notice about an operation.
    Notice,
    /// Warning about an operation.
    Warning,
    /// Statement or transaction error.
    Error,
    /// Error terminating the session.
    Fatal,
    /// Error requiring server recovery.
    Panic,
}

impl Severity {
    /// Returns the nonlocalized protocol label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Log => "LOG",
            Self::Info => "INFO",
            Self::Notice => "NOTICE",
            Self::Warning => "WARNING",
            Self::Error => "ERROR",
            Self::Fatal => "FATAL",
            Self::Panic => "PANIC",
        }
    }
}

/// An error or notice with a SQLSTATE and optional structured diagnostics.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PgError {
    /// Nonlocalized severity.
    pub severity: Severity,
    /// Machine-readable SQLSTATE.
    pub code: SqlState,
    /// Primary human-readable message.
    pub message: String,
    diagnostics: Option<Box<PgErrorDetail>>,
    recoverable_internal: bool,
}

impl PgError {
    /// Constructs a diagnostic without optional fields.
    pub fn new(severity: Severity, code: SqlState, message: impl Into<String>) -> Self {
        Self {
            severity,
            code,
            message: message.into(),
            diagnostics: None,
            recoverable_internal: false,
        }
    }

    /// Constructs a diagnostic with ERROR severity.
    pub fn error(code: SqlState, message: impl Into<String>) -> Self {
        Self::new(Severity::Error, code, message)
    }

    /// Marks an internal-code SQL error as confined to the failing statement.
    /// Call only for a valid engine state, never after a storage or invariant failure.
    pub fn recoverable_internal(mut self) -> Self {
        self.recoverable_internal = true;
        self
    }

    /// Whether a procedural savepoint can recover this internal-code error.
    pub fn is_recoverable_internal(&self) -> bool {
        self.recoverable_internal
    }

    /// Replaces the optional diagnostic fields.
    pub fn with_diagnostics(mut self, diagnostics: PgErrorDetail) -> Self {
        self.diagnostics = Some(Box::new(diagnostics));
        self
    }

    /// Returns the optional diagnostic fields, if supplied.
    pub fn diagnostics(&self) -> Option<&PgErrorDetail> {
        self.diagnostics.as_deref()
    }

    /// Adds a secondary explanation.
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.diagnostics.get_or_insert_with(Box::default).detail = Some(detail.into());
        self
    }

    /// Adds a suggestion for resolving the problem.
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.diagnostics.get_or_insert_with(Box::default).hint = Some(hint.into());
        self
    }

    #[allow(dead_code)]
    pub(crate) fn invalid_input_syntax(ty: &str, input: &str) -> Self {
        Self::error(
            SqlState::INVALID_TEXT_REPRESENTATION,
            format!("invalid input syntax for type {ty}: \"{input}\""),
        )
    }
}

impl fmt::Display for PgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} [{}]: {}",
            self.severity.as_str(),
            self.code,
            self.message
        )
    }
}

impl std::error::Error for PgError {}

/// Result of a SQL engine operation.
pub type Result<T> = std::result::Result<T, PgError>;
