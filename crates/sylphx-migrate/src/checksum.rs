//! Validated checksum values and the content hashing port.

use std::{fmt, num::NonZeroU64};

use crate::MigrateError;

/// A 32-byte content digest, encoded as 64 lowercase hexadecimal digits in text.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ContentHash([u8; 32]);

/// Hashes exact, unmodified content bytes using a trusted SHA-256 implementation.
///
/// Use the same digest algorithm for both migration files and recorded history.
/// This crate does not implement cryptography.
pub trait ContentHasher {
    /// Computes the digest of the supplied bytes.
    fn hash(&self, bytes: &[u8]) -> ContentHash;
}

impl ContentHash {
    /// Wraps the 32 bytes produced by the underlying hash implementation.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Decodes exactly 64 lowercase ASCII hexadecimal digits.
    pub fn parse_hex(s: &str) -> Result<Self, MigrateError> {
        let digits: &[u8; 64] = s
            .as_bytes()
            .try_into()
            .map_err(|_| MigrateError::InvalidChecksumHex)?;
        let mut digest = [0; 32];
        for (slot, &[hi, lo]) in digest.iter_mut().zip(digits.as_chunks::<2>().0) {
            *slot = (hex_digit(hi)? << 4) | hex_digit(lo)?;
        }
        Ok(Self(digest))
    }

    /// Returns the lowercase hexadecimal representation.
    #[must_use]
    pub fn to_hex(self) -> String {
        self.to_string()
    }

    /// Borrows the 32 digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

fn hex_digit(byte: u8) -> Result<u8, MigrateError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(MigrateError::InvalidChecksumHex),
    }
}

pub(crate) fn verify_checksum(
    version: NonZeroU64,
    expected: ContentHash,
    actual: ContentHash,
) -> Result<(), MigrateError> {
    if expected == actual {
        Ok(())
    } else {
        Err(MigrateError::ChecksumMismatch {
            version,
            expected,
            actual,
        })
    }
}
