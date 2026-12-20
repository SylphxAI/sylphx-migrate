//! UTF-8 byte ranges and SQL diagnostic coordinates.

use std::num::NonZeroU32;
use sylphx_pg_error::{PgError, PgErrorDetail, SqlState};

/// Half-open byte range in a SQL source string.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Span {
    /// First byte in the range.
    pub start: usize,
    /// First byte after the range.
    pub end: usize,
}

impl Span {
    /// Constructs a half-open byte range.
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }
}

/// One-based source coordinates, counting Unicode scalar values rather than bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Location {
    /// Character position in the full statement string.
    pub position: usize,
    /// Source line, treating CRLF as one break.
    pub line: usize,
    /// Character column (not a rendered terminal width).
    pub column: usize,
}

/// Converts a byte offset into source coordinates. Out-of-range offsets are clamped,
/// and offsets inside a multibyte character point to the start of that character.
pub fn location(sql: &str, offset: usize) -> Location {
    let prefix = &sql[..sql.floor_char_boundary(offset.min(sql.len()))];
    let (mut line, mut column, mut cr) = (1, 1, false);
    for ch in prefix.chars() {
        match ch {
            '\r' => {
                line += 1;
                column = 1;
            }
            '\n' if cr => {}
            '\n' => {
                line += 1;
                column = 1;
            }
            _ => column += 1,
        }
        cr = ch == '\r';
    }
    Location {
        position: prefix.chars().count() + 1,
        line,
        column,
    }
}

/// Returns the protocol character position, saturating at the protocol field limit.
pub fn byte_offset_to_pg_position(sql: &str, offset: usize) -> u32 {
    u32::try_from(location(sql, offset).position).unwrap_or(u32::MAX)
}

pub(crate) fn syntax_error(sql: &str, offset: usize, message: impl Into<String>) -> PgError {
    error_at(sql, offset, SqlState::SYNTAX_ERROR, message)
}

pub(crate) fn error_at(
    sql: &str,
    offset: usize,
    code: SqlState,
    message: impl Into<String>,
) -> PgError {
    let loc = location(sql, offset);
    PgError::error(code, message).with_diagnostics(PgErrorDetail {
        position: NonZeroU32::new(u32::try_from(loc.position).unwrap_or(u32::MAX)),
        detail: Some(format!("Line {}, column {}", loc.line, loc.column)),
        ..PgErrorDetail::default()
    })
}
