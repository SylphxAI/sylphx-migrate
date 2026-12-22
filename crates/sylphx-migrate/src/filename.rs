//! Numbered SQL filenames and release phases.

use std::num::NonZeroU64;

use crate::{ContentHash, ContentHasher, MigrateError};

/// Short SQLx IDs occupy a disjoint range below the smallest eight-digit ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum VersionMode {
    Strict,
    LegacySqlx,
}

impl VersionMode {
    pub(crate) fn sequential(self, version: NonZeroU64) -> bool {
        self == Self::LegacySqlx && version.get() < 10_000_000
    }

    pub(crate) fn valid(self, version: NonZeroU64) -> bool {
        self.sequential(version) || valid_version(version)
    }

    pub(crate) fn parse(self, prefix: &str) -> Option<NonZeroU64> {
        if !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        match prefix.len() {
            1..=7 if self == Self::LegacySqlx => {}
            8 | 12 | 14 if !prefix.starts_with('0') => {}
            _ => return None,
        }
        prefix.parse().ok().filter(|v| self.valid(*v))
    }

    pub(crate) fn check_pending(self, version: NonZeroU64) -> Result<(), MigrateError> {
        if version.get() < 100_000_000 && !self.sequential(version) {
            return Err(MigrateError::LegacyOnlyPending { version });
        }
        Ok(())
    }
}

/// The compatibility phase of a schema change.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ReleasePhase {
    /// Additive changes while old and new application versions coexist.
    Expand,
    /// Cleanup only after applications no longer depend on the old schema.
    Contract,
}

/// A versioned SQL file and checksum of its exact contents.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationFile {
    /// The numeric value of the original version prefix.
    pub version: NonZeroU64,
    /// The lowercase ASCII identifier following the version separator.
    pub slug: String,
    /// Contract for identifiers with a `contract_` prefix or `_contract` suffix; expand otherwise.
    pub phase: ReleasePhase,
    /// The original SQL text, including whitespace.
    pub sql: String,
    /// The SHA-256 digest of the original SQL bytes.
    pub checksum: ContentHash,
    legacy: Option<(NonZeroU64, String, ContentHash, bool)>,
}

impl MigrationFile {
    /// Trust a reviewed historical file instead of SQL admission; contract markers still require drain.
    /// Call only after matching the manifest basename. Recheck mutable SQL on use.
    pub fn pin_legacy_sql(
        &mut self,
        digest: ContentHash,
        autocommit: bool,
    ) -> Result<(), MigrateError> {
        crate::checksum::verify_checksum(self.version, digest, self.checksum)?;
        crate::checksum::verify_checksum(
            self.version,
            digest,
            ContentHash::from_bytes({
                use sha2::Digest;
                <[u8; 32]>::from(sha2::Sha256::digest(self.sql.as_bytes()))
            }),
        )?;
        self.legacy = Some((self.version, self.slug.clone(), digest, autocommit));
        Ok(())
    }

    pub(crate) fn legacy_autocommit(&self) -> Option<bool> {
        let (version, slug, digest, autocommit) = self.legacy.as_ref()?;
        (*version == self.version
            && slug == &self.slug
            && *digest == self.checksum
            && digest.as_bytes()
                == &{
                    use sha2::Digest;
                    <[u8; 32]>::from(sha2::Sha256::digest(self.sql.as_bytes()))
                })
            .then_some(*autocommit)
    }

    /// Parses a numbered SQL basename and hashes the unmodified SQL bytes.
    ///
    /// Eight- and fourteen-digit prefixes are opaque numeric IDs. Twelve-digit
    /// prefixes use a Gregorian date and a four-digit sequence starting at 0001. Only a basename
    /// is accepted; no filesystem lookup or path normalization is done.
    pub fn parse(
        filename: &str,
        sql: impl Into<String>,
        hasher: &dyn ContentHasher,
    ) -> Result<Self, MigrateError> {
        Self::parse_checked(filename, sql.into(), VersionMode::Strict, |sql| {
            hasher.hash(sql.as_bytes())
        })
    }

    /// Parses only a version prefix, for example a CLI migration ceiling.
    #[must_use]
    pub fn parse_version_prefix(prefix: &str, allow_sequential: bool) -> Option<NonZeroU64> {
        let versions = if allow_sequential {
            VersionMode::LegacySqlx
        } else {
            VersionMode::Strict
        };
        versions.parse(prefix)
    }

    /// Also accepts positive 1–7 digit SQLx IDs. Padding does not affect identity.
    pub fn parse_with_legacy_sequential_versions(
        filename: &str,
        sql: impl Into<String>,
        hasher: &dyn ContentHasher,
    ) -> Result<Self, MigrateError> {
        Self::parse_checked(filename, sql.into(), VersionMode::LegacySqlx, |sql| {
            hasher.hash(sql.as_bytes())
        })
    }

    /// Parses the identity using a trusted digest already computed over these exact SQL bytes.
    ///
    /// Do not use a checksum taken from a history record as the file digest;
    /// that would defeat drift detection. Prefer parsing with a hasher.
    pub fn parse_with_checksum(
        filename: &str,
        sql: impl Into<String>,
        checksum: ContentHash,
    ) -> Result<Self, MigrateError> {
        Self::parse_checked(filename, sql.into(), VersionMode::Strict, |_| checksum)
    }

    fn parse_checked(
        filename: &str,
        sql: String,
        versions: VersionMode,
        checksum: impl FnOnce(&str) -> ContentHash,
    ) -> Result<Self, MigrateError> {
        let invalid = || MigrateError::InvalidFilename {
            filename: filename.to_owned(),
        };
        let (prefix, slug) = filename
            .strip_suffix(".sql")
            .and_then(|stem| stem.split_once('_'))
            .ok_or_else(invalid)?;
        let version = versions.parse(prefix).ok_or_else(invalid)?;
        if !valid_slug(slug) {
            return Err(invalid());
        }
        validate_sql(version, &sql)?;
        let checksum = checksum(&sql);
        Ok(Self {
            version,
            slug: slug.to_owned(),
            phase: release_phase(slug),
            sql,
            checksum,
            legacy: None,
        })
    }

    pub(crate) fn validate(&self) -> Result<(), MigrateError> {
        self.validate_with_versions(VersionMode::Strict)
    }

    pub(crate) fn validate_with_versions(&self, versions: VersionMode) -> Result<(), MigrateError> {
        if !versions.valid(self.version)
            || !valid_slug(&self.slug)
            || self.phase != release_phase(&self.slug)
        {
            return Err(MigrateError::InvalidFileIdentity {
                version: self.version,
            });
        }
        validate_sql(self.version, &self.sql)
    }
}

pub(crate) fn validate_sql(version: NonZeroU64, sql: &str) -> Result<(), MigrateError> {
    if sql.trim().is_empty() {
        return Err(MigrateError::EmptySql { version });
    }
    Ok(())
}

fn valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn release_phase(slug: &str) -> ReleasePhase {
    if slug.starts_with("contract_") || slug.ends_with("_contract") {
        ReleasePhase::Contract
    } else {
        ReleasePhase::Expand
    }
}

pub(crate) fn valid_version(version: NonZeroU64) -> bool {
    let value = version.get();
    let date = match value {
        10_000_000..=99_999_999 | 10_000_000_000_000..=99_999_999_999_999 => return true,
        100_000_000_000..=999_999_999_999 if !value.is_multiple_of(10_000) => value / 10_000,
        _ => return false,
    };
    let year = date / 10_000;
    let month = date / 100 % 100;
    let day = date % 100;
    let days = match month {
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => 0,
    };
    (2000..=9999).contains(&year) && (1..=days).contains(&day)
}

#[cfg(test)]
mod sequential_tests {
    use super::*;

    #[test]
    fn padding_is_not_identity_and_never_extends_to_timestamp_widths() {
        let digest = ContentHash::from_bytes([7; 32]);
        for raw in ["1", "0001", "0051", "0000051", "9999999"] {
            let name = format!("{raw}_init.sql");
            assert!(MigrationFile::parse_with_checksum(&name, "SELECT 1", digest).is_err());
            let file = MigrationFile::parse_checked(
                &name,
                "SELECT 1".into(),
                VersionMode::LegacySqlx,
                |_| digest,
            )
            .unwrap();
            assert_eq!(file.version.get(), raw.parse::<u64>().unwrap());
            assert!(file.validate().is_err());
            assert!(file.validate_with_versions(VersionMode::LegacySqlx).is_ok());
        }
        for raw in [
            "",
            "0",
            "0000",
            "+1",
            "-1",
            "１",
            "1_x",
            "00000001",
            "123456789",
            "202302290001",
            "202402290000",
            "00000000000051",
        ] {
            assert!(
                MigrationFile::parse_version_prefix(raw, true).is_none(),
                "{raw}"
            );
        }
        for raw in ["10000000", "202402290001", "20240229124559"] {
            assert!(MigrationFile::parse_version_prefix(raw, false).is_some());
            assert_eq!(
                VersionMode::Strict.parse(raw),
                VersionMode::LegacySqlx.parse(raw)
            );
        }
    }
}
