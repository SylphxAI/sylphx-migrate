//! PostgreSQL SQLSTATE codes, diagnostic severities, and structured errors.

#![forbid(unsafe_code)]

mod error;
mod error_detail;

pub use error::{PgError, Result, Severity, SqlState};
pub use error_detail::PgErrorDetail;

/// PostgreSQL type object identifier (OID).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Oid(pub u32);

impl Oid {
    /// PostgreSQL bool OID (16).
    pub const BOOL: Self = Self(16);
    /// PostgreSQL text OID (25).
    pub const TEXT: Self = Self(25);
    /// PostgreSQL unknown OID (705).
    pub const UNKNOWN: Self = Self(705);
}

/// Lightweight typed SQL literal value attached during AST parsing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Datum {
    /// SQL NULL.
    Null,
    /// SQL boolean value.
    Bool(bool),
    /// SQL text value.
    Text(String),
}

impl Datum {
    /// Returns the PostgreSQL OID for this literal datum.
    #[must_use]
    pub const fn type_oid(&self) -> Oid {
        match self {
            Self::Null => Oid::UNKNOWN,
            Self::Bool(_) => Oid::BOOL,
            Self::Text(_) => Oid::TEXT,
        }
    }
}
