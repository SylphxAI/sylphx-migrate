//! Zero-friction migration importers for Drizzle Kit and Prisma Migrate.
//!
//! Reads existing Drizzle (meta/_journal.json + *.sql) and Prisma
//! (migrations/<14-digit>_<slug>/migration.sql) directories, computes exact
//! SHA-256 checksums matching their native ledger tables, and validates
//! live revision rows fail-closed before takeover.

use crate::{ContentHash, MigrationFile};
use std::{collections::BTreeSet, fs, io::Write, num::NonZeroU64, path::Path};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// One parsed migration ready for zero-downtime takeover from Drizzle or Prisma.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ImportedMigration {
    /// Source tool (drizzle or prisma).
    pub source: &'static str,
    /// Original source timestamp (Unix milliseconds for Drizzle).
    pub version: u64,
    /// Strict UTC YYYYMMDDHHMMSS identity for native takeover and export.
    pub canonical_version: NonZeroU64,
    /// Human-readable slug.
    pub slug: String,
    /// Relative SQL file path inside the source directory.
    pub relative_path: String,
    /// Lowercase 64-hex SHA-256 digest of the exact SQL bytes.
    pub sha256_hex: String,
    /// Original SQL text.
    #[serde(skip_serializing)]
    pub sql: String,
}

/// Summary report of an offline Drizzle or Prisma takeover inspection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ImportPreviewReport {
    /// Source tool name.
    pub source: &'static str,
    /// Total discovered migrations in execution order.
    pub count: usize,
    /// Ordered migrations with exact SHA-256 digests.
    pub migrations: Vec<ImportedMigration>,
}

/// Live database row from Prisma's _prisma_migrations ledger.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrismaRevisionRow {
    /// Folder name (<YYYYMMDDHHMMSS>_<slug>).
    pub migration_name: String,
    /// Lowercase 64-hex SHA-256 digest recorded by Prisma.
    pub checksum: String,
    /// True only when finished_at IS NOT NULL.
    pub finished: bool,
    /// True when rolled_back_at IS NOT NULL.
    pub rolled_back: bool,
}

/// Live database row from Drizzle's drizzle.__drizzle_migrations ledger.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DrizzleRevisionRow {
    /// SHA-256 hex digest stored in the hash column.
    pub hash: String,
    /// Millisecond timestamp stored in created_at.
    pub created_at: i64,
}

#[derive(Deserialize)]
struct DrizzleJournal {
    entries: Vec<DrizzleJournalEntry>,
}

#[derive(Deserialize)]
struct DrizzleJournalEntry {
    idx: u64,
    when: u64,
    tag: String,
}

/// Loads and checksums a Drizzle Kit migration directory containing meta/_journal.json.
pub fn load_drizzle_dir(dir: &Path) -> Result<ImportPreviewReport, String> {
    let journal_path = dir.join("meta").join("_journal.json");
    let raw = fs::read_to_string(&journal_path).map_err(|e| {
        format!(
            "cannot read Drizzle journal {}: {e}",
            journal_path.display()
        )
    })?;
    let journal: DrizzleJournal = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid Drizzle journal {}: {e}", journal_path.display()))?;

    let mut migrations = Vec::with_capacity(journal.entries.len());
    for entry in journal.entries {
        if entry.idx != migrations.len() as u64 || entry.tag.contains(std::path::is_separator) {
            return Err(format!("invalid Drizzle journal entry {}", entry.idx));
        }
        let canonical_version = utc_version(entry.when)?;
        if migrations
            .last()
            .is_some_and(|prev: &ImportedMigration| prev.canonical_version >= canonical_version)
        {
            return Err("Drizzle timestamps must increase by UTC second".into());
        }
        let rel = format!("{}.sql", entry.tag);
        let sql_path = dir.join(&rel);
        let sql = fs::read_to_string(&sql_path)
            .map_err(|e| format!("cannot read Drizzle migration {}: {e}", sql_path.display()))?;
        let slug = sanitize_slug(&entry.tag);
        migrations.push(ImportedMigration {
            source: "drizzle",
            version: entry.when,
            canonical_version,
            slug,
            relative_path: rel,
            sha256_hex: sha256_hex(sql.as_bytes()),
            sql,
        });
    }
    Ok(ImportPreviewReport {
        source: "drizzle",
        count: migrations.len(),
        migrations,
    })
}

/// Verifies live Drizzle ledger rows against the loaded directory fail-closed.
pub fn verify_drizzle_revisions(
    expected: &[ImportedMigration],
    live: &[DrizzleRevisionRow],
) -> Result<usize, String> {
    if live.len() > expected.len() {
        return Err(format!(
            "database has {} Drizzle revisions, exceeding {} local files",
            live.len(),
            expected.len()
        ));
    }
    for (idx, row) in live.iter().enumerate() {
        let file = &expected[idx];
        if file.version == 0 || u64::try_from(row.created_at) != Ok(file.version) {
            return Err(format!("Drizzle timestamp mismatch at index {idx}"));
        }
        if !row.hash.eq_ignore_ascii_case(&file.sha256_hex) {
            return Err(format!(
                "Drizzle checksum mismatch at index {idx} ({}): db={} local={}",
                file.relative_path, row.hash, file.sha256_hex
            ));
        }
    }
    Ok(live.len())
}

/// Loads and checksums a Prisma Migrate directory (migrations/<YYYYMMDDHHMMSS>_<slug>/migration.sql).
pub fn load_prisma_dir(dir: &Path) -> Result<ImportPreviewReport, String> {
    let mut entries = Vec::new();
    for item in fs::read_dir(dir)
        .map_err(|e| format!("cannot read Prisma directory {}: {e}", dir.display()))?
    {
        let item = item.map_err(|e| format!("cannot inspect Prisma entry: {e}"))?;
        if !item.file_type().map_err(|e| e.to_string())?.is_dir() {
            continue;
        }
        let name = item
            .file_name()
            .into_string()
            .map_err(|_| "non-UTF-8 Prisma migration folder".to_owned())?;
        let Some((ts_str, slug_raw)) = name.split_once('_') else {
            continue;
        };
        if ts_str.len() != 14 || !ts_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let canonical_version = prisma_version(ts_str)?;
        let sql_path = item.path().join("migration.sql");
        if !sql_path.is_file() {
            return Err(format!("Prisma folder {name} is missing migration.sql"));
        }
        let sql = fs::read_to_string(&sql_path)
            .map_err(|e| format!("cannot read {}: {e}", sql_path.display()))?;
        entries.push(ImportedMigration {
            source: "prisma",
            version: canonical_version.get(),
            canonical_version,
            slug: sanitize_slug(slug_raw),
            relative_path: format!("{name}/migration.sql"),
            sha256_hex: sha256_hex(sql.as_bytes()),
            sql,
        });
    }
    entries.sort_by_key(|m| m.version);
    if entries.windows(2).any(|w| w[0].version == w[1].version) {
        return Err("duplicate Prisma version".into());
    }
    Ok(ImportPreviewReport {
        source: "prisma",
        count: entries.len(),
        migrations: entries,
    })
}

/// Verifies live Prisma _prisma_migrations rows fail-closed (ignores historical rollbacks).
pub fn verify_prisma_revisions(
    expected: &[ImportedMigration],
    live: &[PrismaRevisionRow],
) -> Result<usize, String> {
    applied_prisma(expected, live).map(|versions| versions.len())
}

pub(crate) fn applied_prisma(
    expected: &[ImportedMigration],
    live: &[PrismaRevisionRow],
) -> Result<BTreeSet<NonZeroU64>, String> {
    let mut matched = BTreeSet::new();
    for row in live {
        if !row.rolled_back && !row.finished {
            return Err(format!(
                "Prisma migration {} is unfinished; resolve before takeover",
                row.migration_name
            ));
        }
        let needle = format!("{}/migration.sql", row.migration_name);
        let Some(local) = expected.iter().find(|m| m.relative_path == needle) else {
            return Err(format!(
                "Prisma migration {} exists in database but is missing locally",
                row.migration_name
            ));
        };
        if row.rolled_back {
            continue;
        }
        if !matched.insert(local.canonical_version) {
            return Err(format!(
                "duplicate finished Prisma migration {}",
                row.migration_name
            ));
        }
        if !row.checksum.eq_ignore_ascii_case(&local.sha256_hex) {
            return Err(format!(
                "Prisma checksum mismatch for {}: db={} local={}",
                row.migration_name, row.checksum, local.sha256_hex
            ));
        }
    }
    Ok(matched)
}

// Howard Hinnant's civil_from_days, specialized to nonnegative Unix time.
fn utc_version(ms: u64) -> Result<NonZeroU64, String> {
    if !(1..253_402_300_800_000).contains(&ms) {
        return Err("Drizzle when must be positive and before year 10000".into());
    }
    let seconds = ms / 1000;
    let days = seconds / 86400 + 719468;
    let era = days / 146097;
    let doe = days % 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let march_month = (5 * doy + 2) / 153;
    let day = doy - (153 * march_month + 2) / 5 + 1;
    let month = (march_month + 2) % 12 + 1;
    let year = era * 400 + yoe + u64::from(month <= 2);
    let time = seconds / 3600 % 24 * 10000 + seconds / 60 % 60 * 100 + seconds % 60;
    NonZeroU64::new((year * 10000 + month * 100 + day) * 1000000 + time)
        .ok_or_else(|| "invalid UTC timestamp".into())
}

fn prisma_version(ts: &str) -> Result<NonZeroU64, String> {
    MigrationFile::parse_version_prefix(ts, false)
        .filter(|_| ts.len() == 14)
        .ok_or_else(|| format!("invalid Prisma timestamp {ts}"))
}

pub(crate) fn canonical_files(
    migrations: &[ImportedMigration],
    source: &str,
) -> Result<Vec<MigrationFile>, String> {
    let mut files = Vec::new();
    for m in migrations {
        let version = match source {
            "drizzle" => utc_version(m.version)?,
            "prisma" => {
                let (prefix, _) = m
                    .relative_path
                    .split_once('_')
                    .ok_or("invalid Prisma migration path")?;
                let version = prisma_version(prefix)?;
                if version.get() != m.version {
                    return Err("Prisma folder version mismatch".into());
                }
                version
            }
            _ => return Err("unsupported migration source".into()),
        };
        if m.source != source
            || version != m.canonical_version
            || files
                .last()
                .is_some_and(|prev: &MigrationFile| prev.version >= version)
        {
            return Err("invalid or unordered canonical migration identity".into());
        }
        let digest = Sha256::digest(m.sql.as_bytes());
        if format!("{digest:x}") != m.sha256_hex {
            return Err(format!("checksum mismatch for {}", m.relative_path));
        }
        let slug = if m.slug.is_empty() {
            "migration"
        } else {
            &m.slug
        };
        files.push(
            MigrationFile::parse_with_checksum(
                &format!("{version}_{slug}.sql"),
                &m.sql,
                ContentHash::from_bytes(digest.into()),
            )
            .map_err(|e| e.to_string())?,
        );
    }
    Ok(files)
}

/// Write the entire preview (including pending SQL) without overwriting existing files.
pub fn export_canonical_dir(report: &ImportPreviewReport, out: &Path) -> Result<(), String> {
    let files = canonical_files(&report.migrations, report.source)?;
    fs::create_dir_all(out).map_err(|e| e.to_string())?;
    // A stale or unrelated file would become executable input to apply.
    let names = files
        .iter()
        .map(|file| format!("{}_{}.sql", file.version, file.slug))
        .collect::<BTreeSet<_>>();
    for entry in fs::read_dir(out).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        if !entry
            .file_name()
            .to_str()
            .is_some_and(|name| names.contains(name))
        {
            return Err(format!(
                "unexpected export entry {}",
                entry.path().display()
            ));
        }
    }
    for file in files {
        let path = out.join(format!("{}_{}.sql", file.version, file.slug));
        match fs::File::create_new(&path) {
            Ok(mut dest) => dest
                .write_all(file.sql.as_bytes())
                .map_err(|e| format!("cannot write {}: {e}", path.display()))?,
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    && fs::symlink_metadata(&path).is_ok_and(|m| m.is_file())
                    && fs::read(&path).is_ok_and(|data| data == file.sql.as_bytes()) => {}
            Err(e) => return Err(format!("cannot export {}: {e}", path.display())),
        }
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn sanitize_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    out.trim_matches('_').to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_and_verifies_drizzle_directory_fail_closed() {
        let tmp = std::env::temp_dir().join(format!("sylphx_drizzle_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("meta")).unwrap();
        fs::write(tmp.join("meta/_journal.json"), r#"{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1734000000000,"tag":"0000_init","breakpoints":true}]}"#).unwrap();
        let sql = "CREATE TABLE IF NOT EXISTS items (id bigint PRIMARY KEY);";
        fs::write(tmp.join("0000_init.sql"), sql).unwrap();

        let report = load_drizzle_dir(&tmp).unwrap();
        assert_eq!(report.count, 1);
        let row = DrizzleRevisionRow {
            hash: report.migrations[0].sha256_hex.to_uppercase(),
            created_at: 1734000000000,
        };
        let verify =
            |rows: &[DrizzleRevisionRow]| verify_drizzle_revisions(&report.migrations, rows);
        assert_eq!(verify(std::slice::from_ref(&row)), Ok(1));
        assert!(verify(&[row.clone(), row.clone()]).is_err());
        assert!(
            verify(&[DrizzleRevisionRow {
                hash: "bad".into(),
                ..row.clone()
            }])
            .is_err()
        );
        assert!(
            verify(&[DrizzleRevisionRow {
                created_at: row.created_at + 1,
                ..row
            }])
            .is_err()
        );
        fs::write(tmp.join("0001_next.sql"), sql).unwrap();
        for when in [0, 1734000000999, 1733999999000, 1734000001000] {
            let entries = serde_json::json!([{"idx":0,"when":1734000000000_u64,"tag":"0000_init"},{"idx":1,"when":when,"tag":"0001_next"}]);
            fs::write(
                tmp.join("meta/_journal.json"),
                serde_json::json!({"entries":entries}).to_string(),
            )
            .unwrap();
            let result = load_drizzle_dir(&tmp);
            if when == 1734000001000 {
                let gap = DrizzleRevisionRow {
                    created_at: when,
                    hash: report.migrations[0].sha256_hex.clone(),
                };
                assert!(verify_drizzle_revisions(&result.unwrap().migrations, &[gap]).is_err());
            } else {
                assert!(result.is_err());
            }
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn imports_and_verifies_prisma_directory_rejects_unfinished() {
        let tmp = std::env::temp_dir().join(format!("sylphx_prisma_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let mdir = tmp.join("20261220120000_create_users");
        fs::create_dir_all(&mdir).unwrap();
        fs::write(
            mdir.join("migration.sql"),
            "CREATE TABLE IF NOT EXISTS users (id bigint PRIMARY KEY);",
        )
        .unwrap();

        let report = load_prisma_dir(&tmp).unwrap();
        assert_eq!(report.count, 1);
        assert_eq!(report.migrations[0].version, 20261220120000);
        let done = PrismaRevisionRow {
            migration_name: "20261220120000_create_users".into(),
            checksum: report.migrations[0].sha256_hex.clone(),
            finished: true,
            rolled_back: false,
        };
        let rolled = PrismaRevisionRow {
            finished: false,
            rolled_back: true,
            checksum: "old".into(),
            ..done.clone()
        };
        let verify = |rows: &[PrismaRevisionRow]| verify_prisma_revisions(&report.migrations, rows);
        assert_eq!(verify(std::slice::from_ref(&rolled)), Ok(0));
        assert_eq!(verify(&[rolled, done.clone()]), Ok(1));
        assert!(verify(&[done.clone(), done.clone()]).is_err());
        let mut unfinished = done.clone();
        unfinished.finished = false;
        let mut unknown = done.clone();
        unknown.migration_name = "missing".into();
        let mut wrong = done;
        wrong.checksum = "bad".into();
        for invalid in [unfinished, unknown, wrong] {
            assert!(verify(&[invalid]).is_err());
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn utc_seconds_cover_epoch_leap_centuries_and_bounds() {
        for (ms, expected) in [
            (1, 19700101000000),
            (86399999, 19700101235959),
            (86400000, 19700102000000),
            (951782400000, 20000229000000),
            (1709164800000, 20240229000000),
            (4107542400000, 21000301000000),
            (253402300799999, 99991231235959),
        ] {
            assert_eq!(utc_version(ms).unwrap().get(), expected);
        }
        assert!(utc_version(0).is_err());
        assert!(utc_version(u64::MAX).is_err());
    }

    #[test]
    fn export_preserves_bytes_and_never_clobbers() {
        let tmp = std::env::temp_dir().join(format!("sylphx_export_{}", std::process::id()));
        let dir = tmp.join("20240101010203_Hello-world");
        fs::create_dir_all(&dir).unwrap();
        let bytes = b"SELECT 1;\r\n";
        fs::write(dir.join("migration.sql"), bytes).unwrap();
        let report = load_prisma_dir(&tmp).unwrap();
        let out = tmp.join("out");
        let path = out.join("20240101010203_hello_world.sql");
        for _ in 0..2 {
            export_canonical_dir(&report, &out).unwrap();
            assert_eq!(fs::read(&path).unwrap(), bytes);
        }
        fs::write(&path, "changed").unwrap();
        assert!(export_canonical_dir(&report, &out).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"changed");
        fs::remove_dir_all(tmp).unwrap();
    }
}
