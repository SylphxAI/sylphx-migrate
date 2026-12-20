//! Import completed legacy revisions without replaying their SQL.

use std::{collections::BTreeMap, num::NonZeroU64};

use sylphx_pgwire::TxStatus::{Idle, InTransaction};

use crate::{
    ContentHasher, ExecutionPolicy, HistoryOrigin, LiveMigrateError as Error, LiveMigrator,
    MigrateError, MigrationFile, PlanningError,
    checksum::verify_checksum,
    execution::validate_policy,
    filename::VersionMode,
    ledger::{SCHEMA, Writer},
    pg_wire::{Connection, Row},
    reconcile::{insert_record, require_completed},
    runner::install_timeouts,
};

/// A qualified legacy history table, validated before any database connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LegacyTable<'a> {
    schema: &'a str,
    table: &'a str,
}

impl<'a> LegacyTable<'a> {
    /// The default PostgreSQL Atlas schema and revision table.
    pub const ATLAS_DEFAULT: Self = Self {
        schema: "atlas_schema_revisions",
        table: "atlas_schema_revisions",
    };

    /// The default PostgreSQL SQLx migration table.
    pub const SQLX_DEFAULT: Self = Self {
        schema: "public",
        table: "_sqlx_migrations",
    };

    /// Accepts only ASCII identifiers of 1–63 bytes: a letter or underscore
    /// followed by letters, digits, or underscores. Names are quoted verbatim
    /// (case-sensitive); the reserved native metadata schema is not a source.
    pub fn new(schema: &'a str, table: &'a str) -> Result<Self, Error> {
        if schema == SCHEMA || !identifier(schema) || !identifier(table) {
            return Err(Error::Configuration("invalid legacy table identifier"));
        }
        Ok(Self { schema, table })
    }

    pub(crate) fn names(self) -> (&'a str, &'a str) {
        (self.schema, self.table)
    }

    pub(crate) fn catalog(self) -> String {
        let (schema, name) = self.names();
        format!(
            "FROM pg_catalog.pg_class AS c JOIN pg_catalog.pg_namespace AS n ON c.relnamespace = n.oid \
                 WHERE n.nspname = '{schema}' AND c.relname = '{name}'"
        )
    }

    pub(crate) fn qualified(self) -> String {
        format!(r#""{}"."{}""#, self.schema, self.table)
    }
}

fn identifier(name: &str) -> bool {
    name.len() <= 63 && identifier_bytes(name.as_bytes())
}

pub(crate) fn identifier_bytes(name: &[u8]) -> bool {
    matches!(name.first(), Some(b'a'..=b'z' | b'A'..=b'Z' | b'_'))
        && name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Independent evidence did not establish that the deployed SQL was executed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LegacyDigestMismatch;

/// Parsed Atlas revision row passed to [`LegacyDigestVerifier::verify_atlas_revisions`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AtlasRevisionInfo<'a> {
    /// Revision numeric version.
    pub version: NonZeroU64,
    /// Legacy base64 digest recorded by Atlas (empty string for an Atlas baseline row).
    pub digest: &'a str,
    /// True only for genuine Atlas `--baseline` anchors (`type = 1, applied = 0, total = 0`).
    pub is_baseline: bool,
    /// Execution timestamp in microseconds since Unix epoch, when `executed_at` is present.
    pub executed_at_us: Option<i64>,
}

/// Trusted evidence port for proving what the legacy migrator executed.
pub trait LegacyDigestVerifier {
    /// Verifies that `legacy_digest` recorded for `origin` and `version` attests
    /// to the exact `file.sql` bytes. Use e.g. a verified archive of the legacy
    /// release and its digest manifest, or reproduce the exact legacy algorithm
    /// and compare to the database digest. SQLx digests arrive as 96 lowercase
    /// SHA-384 hex digits; Atlas hashes arrive as recorded (the standard Atlas
    /// digest includes filenames and preceding directory entries). Hashing
    /// only the deployed file in the native format does not prove what ran.
    /// Missing evidence must return an error. The native SHA-256 descriptor
    /// is verified separately by the migrator.
    fn verify_legacy_digest(
        &self,
        origin: HistoryOrigin,
        version: NonZeroU64,
        legacy_digest: &str,
        file: &MigrationFile,
    ) -> Result<(), LegacyDigestMismatch>;

    /// Verifies a full set of Atlas revisions (supporting optional `--baseline`
    /// anchors and non-linear `executed_at` prefix ordering when available).
    fn verify_atlas_revisions(
        &self,
        revisions: &[AtlasRevisionInfo<'_>],
        files: &BTreeMap<NonZeroU64, &MigrationFile>,
    ) -> Result<(), (Option<NonZeroU64>, &'static str)> {
        for rev in revisions {
            let mismatch = (
                Some(rev.version),
                "legacy digest evidence did not match SQL",
            );
            if rev.is_baseline {
                return Err(mismatch);
            }
            let file = files.get(&rev.version).ok_or(mismatch)?;
            self.verify_legacy_digest(HistoryOrigin::AtlasTakeover, rev.version, rev.digest, file)
                .map_err(|_| mismatch)?;
        }
        Ok(())
    }
}

impl<F> LegacyDigestVerifier for F
where
    F: Fn(HistoryOrigin, NonZeroU64, &str, &MigrationFile) -> Result<(), LegacyDigestMismatch>,
{
    fn verify_legacy_digest(
        &self,
        origin: HistoryOrigin,
        version: NonZeroU64,
        legacy_digest: &str,
        file: &MigrationFile,
    ) -> Result<(), LegacyDigestMismatch> {
        self(origin, version, legacy_digest, file)
    }
}

/// Counts from a committed legacy takeover. No user SQL was executed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LegacyTakeoverReport {
    /// Newly imported completed revisions.
    pub imported: usize,
    /// Previously imported revisions with identical checksum and provenance.
    pub already_present: usize,
}

#[derive(Clone, Copy)]
enum Source {
    Atlas,
    Sqlx,
}

impl<'a> LiveMigrator<'a> {
    /// Takes over completed Atlas revisions under the native writer claim.
    /// Use [`LegacyTable::ATLAS_DEFAULT`] for standard installations. Versions
    /// must use the native `YYYYMMDDNNNN` namespace. Supply the deployed files,
    /// a trusted SHA-256 hasher, and independent legacy digest evidence.
    ///
    /// Stop and fence the legacy migrator and any other legacy table writers
    /// (including DDL) before calling: they do not honor the native claim.
    /// Use a trusted ordinary history table; row-level security is refused so
    /// a role cannot silently import only a subset of the history. The source
    /// is read-only; keep it intact until the operator verifies the cutover.
    pub fn takeover_atlas(
        &self,
        table: LegacyTable<'_>,
        files: &[MigrationFile],
        hasher: &dyn ContentHasher,
        verifier: &dyn LegacyDigestVerifier,
    ) -> Result<LegacyTakeoverReport, Error> {
        self.takeover_atlas_with_policy(table, files, hasher, verifier, &ExecutionPolicy::default())
    }

    /// Like [Self::takeover_atlas], with explicit session timeout ceilings.
    pub fn takeover_atlas_with_policy(
        &self,
        table: LegacyTable<'_>,
        files: &[MigrationFile],
        hasher: &dyn ContentHasher,
        verifier: &dyn LegacyDigestVerifier,
        policy: &ExecutionPolicy,
    ) -> Result<LegacyTakeoverReport, Error> {
        self.takeover(Source::Atlas, table, files, hasher, verifier, policy)
    }

    /// Takes over successful SQLx revisions under the same native writer claim.
    /// Use [`LegacyTable::SQLX_DEFAULT`] for standard installations. Checksums
    /// can be stock PostgreSQL `BYTEA` or SHA-384 hex text. The version,
    /// evidence, and legacy writer fencing requirements of
    /// [`Self::takeover_atlas`] apply here too.
    pub fn takeover_sqlx(
        &self,
        table: LegacyTable<'_>,
        files: &[MigrationFile],
        hasher: &dyn ContentHasher,
        verifier: &dyn LegacyDigestVerifier,
    ) -> Result<LegacyTakeoverReport, Error> {
        self.takeover_sqlx_with_policy(table, files, hasher, verifier, &ExecutionPolicy::default())
    }

    /// Like [Self::takeover_sqlx], with explicit session timeout ceilings.
    pub fn takeover_sqlx_with_policy(
        &self,
        table: LegacyTable<'_>,
        files: &[MigrationFile],
        hasher: &dyn ContentHasher,
        verifier: &dyn LegacyDigestVerifier,
        policy: &ExecutionPolicy,
    ) -> Result<LegacyTakeoverReport, Error> {
        self.takeover(Source::Sqlx, table, files, hasher, verifier, policy)
    }

    fn takeover(
        &self,
        source: Source,
        table: LegacyTable<'_>,
        files: &[MigrationFile],
        hasher: &dyn ContentHasher,
        verifier: &dyn LegacyDigestVerifier,
        policy: &ExecutionPolicy,
    ) -> Result<LegacyTakeoverReport, Error> {
        validate_policy(policy)?;
        let mut writer = Writer::acquire(self.connect_takeover(policy)?)?;
        let versions = match source {
            Source::Atlas => VersionMode::Strict,
            Source::Sqlx => self.versions,
        };
        let result = import(
            &mut writer,
            source,
            table,
            files,
            hasher,
            verifier,
            versions,
        );
        writer.finish(result)
    }

    pub(crate) fn connect_takeover(
        &self,
        policy: &ExecutionPolicy,
    ) -> Result<Connection<'a>, Error> {
        let mut conn = self.connect()?;
        install_timeouts(
            &mut conn,
            policy.max_lock_timeout_ms,
            policy.max_statement_timeout_ms,
        )?;
        Ok(conn)
    }
}

pub(crate) fn takeover_files(
    files: &[MigrationFile],
    versions: VersionMode,
) -> Result<BTreeMap<NonZeroU64, &MigrationFile>, PlanningError> {
    let mut by_version = BTreeMap::new();
    for file in files {
        file.validate_with_versions(versions)?;
        if by_version.insert(file.version, file).is_some() {
            return Err(MigrateError::DuplicateVersion {
                version: file.version,
            }
            .into());
        }
    }
    Ok(by_version)
}

fn import(
    writer: &mut Writer<'_>,
    source: Source,
    table: LegacyTable<'_>,
    files: &[MigrationFile],
    hasher: &dyn ContentHasher,
    verifier: &dyn LegacyDigestVerifier,
    versions: VersionMode,
) -> Result<LegacyTakeoverReport, Error> {
    let conn = &mut writer.connection;
    if matches!(source, Source::Sqlx) {
        match conn.command("SET bytea_output = 'hex'", Idle, "SET") {
            Ok(()) => {}
            // Servers without this PostgreSQL setting can expose digests as hex text.
            Err(error) if error.sqlstate() == Some("42704") && conn.status() == Some(Idle) => {}
            Err(error) => return Err(error),
        }
    }
    conn.command("BEGIN", InTransaction, "BEGIN")?;
    let qualified = table.qualified();
    let catalog = conn.query(
        &format!("SELECT c.relrowsecurity {}", table.catalog()),
        InTransaction,
    )?;
    if scalar(&catalog.rows) != Some(b"f") {
        return Err(source.invalid(None, "legacy table is missing or has unsafe visibility"));
    }
    let mut has_executed_at = false;
    let mut has_error_stmt = false;
    let query = match source {
        Source::Atlas => {
            has_executed_at = has_atlas_column(conn, table.schema, table.table, "executed_at")?;
            has_error_stmt = has_atlas_column(conn, table.schema, table.table, "error_stmt")?;
            let mut columns = String::from("version, hash, applied, total, type, error");
            if has_executed_at {
                columns.push_str(", (EXTRACT(EPOCH FROM executed_at) * 1000000)::bigint");
            }
            if has_error_stmt {
                columns.push_str(", error_stmt");
            }
            format!(
                "SELECT {columns} FROM {qualified} WHERE version IS NULL OR version <> '.atlas_cloud_identifiers'"
            )
        }
        Source::Sqlx => format!("SELECT version, checksum, success FROM {qualified}"),
    };
    let rows = conn.query(&query, InTransaction)?.rows;
    let mut history = BTreeMap::new();
    for row in writer.read_history_with_versions(InTransaction, versions)? {
        require_completed(&row).map_err(PlanningError::from)?;
        insert_record(&mut history, row).map_err(PlanningError::from)?;
    }
    let by_version = takeover_files(files, versions)?;
    let mut report = LegacyTakeoverReport {
        imported: 0,
        already_present: 0,
    };
    let mut verified = BTreeMap::new();
    let mut atlas_infos = Vec::new();
    let origin = source.origin();
    let mut needs_insert = |file: &MigrationFile| -> Result<bool, Error> {
        let version = file.version;
        verify_checksum(version, file.checksum, hasher.hash(file.sql.as_bytes()))
            .map_err(PlanningError::from)?;
        let existing = history.get(&version);
        if let Some(row) = existing {
            verify_checksum(version, row.checksum, file.checksum).map_err(PlanningError::from)?;
            if row.origin != origin {
                return Err(
                    source.invalid(Some(version), "native ledger has conflicting provenance")
                );
            }
            report.already_present += 1;
        }
        Ok(existing.is_none())
    };
    for row in &rows {
        let (version, evidence) = source.decode(row, has_executed_at, has_error_stmt, versions)?;
        if verified.contains_key(&version) {
            return Err(
                PlanningError::from(MigrateError::DuplicateRecordedVersion { version }).into(),
            );
        }
        let &file = by_version
            .get(&version)
            .ok_or(MigrateError::MissingAppliedFile { version })
            .map_err(PlanningError::from)?;
        match evidence {
            Evidence::Atlas(info) => atlas_infos.push(info),
            Evidence::Sqlx(digest) => verifier
                .verify_legacy_digest(origin, version, &digest, file)
                .map_err(|_| {
                    source.invalid(Some(version), "legacy digest evidence did not match SQL")
                })?,
        }
        verified.insert(version, (file, needs_insert(file)?));
    }
    if matches!(source, Source::Atlas) {
        verifier
            .verify_atlas_revisions(&atlas_infos, &by_version)
            .map_err(|(version, reason)| source.invalid(version, reason))?;
        if let Some(anchor) = atlas_infos.iter().rfind(|info| info.is_baseline) {
            for (&version, &file) in by_version.range(..=anchor.version) {
                if let std::collections::btree_map::Entry::Vacant(slot) = verified.entry(version) {
                    slot.insert((file, needs_insert(file)?));
                }
            }
        }
    }
    // Every source/native row and every digest was checked before the first insert.
    for (file, insert) in verified.into_values() {
        if insert {
            writer.insert_revision(file, origin, true, InTransaction)?;
            report.imported += 1;
        }
    }
    writer.connection.command("COMMIT", Idle, "COMMIT")?;
    Ok(report)
}

enum Evidence<'a> {
    Atlas(AtlasRevisionInfo<'a>),
    Sqlx(String),
}

impl Source {
    fn origin(self) -> HistoryOrigin {
        match self {
            Self::Atlas => HistoryOrigin::AtlasTakeover,
            Self::Sqlx => HistoryOrigin::SqlxTakeover,
        }
    }

    fn invalid(self, version: Option<NonZeroU64>, reason: &'static str) -> Error {
        Error::InvalidLegacyHistory {
            origin: self.origin(),
            version,
            reason,
        }
    }

    fn decode(
        self,
        row: &Row,
        has_executed_at: bool,
        has_error_stmt: bool,
        versions: VersionMode,
    ) -> Result<(NonZeroU64, Evidence<'_>), Error> {
        let version = row
            .first()
            .and_then(Option::as_deref)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .and_then(|prefix| versions.parse(prefix))
            .ok_or_else(|| self.invalid(None, "invalid legacy migration version"))?;
        let invalid = |reason| self.invalid(Some(version), reason);
        let evidence = match (self, row.as_slice()) {
            (
                Self::Atlas,
                [
                    _,
                    hash,
                    Some(applied),
                    Some(total),
                    Some(kind),
                    error,
                    rest @ ..,
                ],
            ) if rest.len() == usize::from(has_executed_at) + usize::from(has_error_stmt) => {
                if is_non_blank(error.as_deref())
                    || (has_error_stmt
                        && is_non_blank(rest[usize::from(has_executed_at)].as_deref()))
                    || !matches!((decimal(applied), decimal(total)), (Some(a), Some(t)) if a == t)
                {
                    return Err(invalid("Atlas revision is incomplete or failed"));
                }
                let executed_at_us = has_executed_at
                    .then(|| {
                        rest[0]
                            .as_deref()
                            .and_then(|raw| std::str::from_utf8(raw).ok()?.parse().ok())
                            .ok_or_else(|| invalid("invalid legacy revision fields"))
                    })
                    .transpose()?;
                let (digest, is_baseline) = if kind == b"1"
                    && applied == b"0"
                    && total == b"0"
                    && !is_non_blank(hash.as_deref())
                {
                    ("", true)
                } else {
                    if kind != b"2" {
                        return Err(invalid("Atlas revision is not a normal execution"));
                    }
                    let hash = hash
                        .as_deref()
                        .and_then(|bytes| std::str::from_utf8(bytes).ok())
                        .filter(|h| !h.trim().is_empty())
                        .ok_or_else(|| invalid("invalid Atlas hash"))?;
                    (hash, false)
                };
                Evidence::Atlas(AtlasRevisionInfo {
                    version,
                    digest,
                    is_baseline,
                    executed_at_us,
                })
            }
            (Self::Sqlx, [_, Some(checksum), Some(success)]) => {
                if success != b"t" {
                    return Err(invalid("SQLx revision did not succeed"));
                }
                let hex = checksum.strip_prefix(b"\\x").unwrap_or(checksum);
                if hex.len() != 96 || !hex.iter().all(u8::is_ascii_hexdigit) {
                    return Err(invalid("invalid SQLx SHA-384 checksum"));
                }
                Evidence::Sqlx(
                    hex.iter()
                        .map(|b| char::from(b.to_ascii_lowercase()))
                        .collect(),
                )
            }
            _ => return Err(invalid("invalid legacy revision fields")),
        };
        Ok((version, evidence))
    }
}

fn has_atlas_column(
    conn: &mut Connection<'_>,
    schema: &str,
    table: &str,
    column: &str,
) -> Result<bool, Error> {
    let col = conn.query(
        &format!(
            "SELECT EXISTS ( \
                SELECT 1 FROM pg_catalog.pg_attribute a \
                JOIN pg_catalog.pg_class c ON c.oid = a.attrelid \
                JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
                WHERE n.nspname = '{schema}' AND c.relname = '{table}' \
                  AND a.attname = '{column}' AND a.attnum > 0 AND NOT a.attisdropped \
            )"
        ),
        InTransaction,
    )?;
    Ok(scalar(&col.rows) == Some(b"t"))
}

pub(crate) fn scalar(rows: &[Row]) -> Option<&[u8]> {
    let [row] = rows else { return None };
    let [value] = row.as_slice() else { return None };
    value.as_deref()
}

fn is_non_blank(bytes: Option<&[u8]>) -> bool {
    bytes.is_some_and(|raw| !raw.trim_ascii().is_empty())
}

fn decimal(bytes: &[u8]) -> Option<u64> {
    if bytes.iter().all(u8::is_ascii_digit) {
        std::str::from_utf8(bytes).ok()?.parse().ok()
    } else {
        None
    }
}

#[cfg(test)]
mod sequential_tests {
    use super::*;

    #[test]
    fn sqlx_requires_opt_in_and_successful_digest_evidence() {
        let mut row = vec![
            Some(b"51".to_vec()),
            Some(vec![b'a'; 96]),
            Some(b"t".to_vec()),
        ];
        assert!(
            Source::Sqlx
                .decode(&row, false, false, VersionMode::Strict)
                .is_err()
        );
        let decoded = Source::Sqlx
            .decode(&row, false, false, VersionMode::LegacySqlx)
            .unwrap();
        assert_eq!(decoded.0.get(), 51);
        row[2] = Some(b"f".to_vec());
        assert!(
            Source::Sqlx
                .decode(&row, false, false, VersionMode::LegacySqlx)
                .is_err()
        );
        row[2] = Some(b"t".to_vec());
        row[1] = Some(vec![b'a'; 64]);
        assert!(
            Source::Sqlx
                .decode(&row, false, false, VersionMode::LegacySqlx)
                .is_err()
        );
    }
}
