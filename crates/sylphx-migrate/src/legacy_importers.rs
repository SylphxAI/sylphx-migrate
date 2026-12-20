//! Zero-friction migration importers for Drizzle Kit and Prisma Migrate.
//!
//! Reads existing Drizzle (meta/_journal.json + *.sql) and Prisma
//! (migrations/<14-digit>_<slug>/migration.sql) directories, computes exact
//! SHA-256 checksums matching their native ledger tables, and validates
//! live revision rows fail-closed before takeover.

use std::{fs, path::Path};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// One parsed migration ready for zero-downtime takeover from Drizzle or Prisma.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ImportedMigration {
    /// Source tool (drizzle or prisma).
    pub source: &'static str,
    /// Canonical numeric version derived from timestamp or journal order.
    pub version: u64,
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
    /// True only when finished_at IS NOT NULL and rolled_back_at IS NULL.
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
        let rel = format!("{}.sql", entry.tag);
        let sql_path = dir.join(&rel);
        let sql = fs::read_to_string(&sql_path)
            .map_err(|e| format!("cannot read Drizzle migration {}: {e}", sql_path.display()))?;
        let version = if entry.when > 0 {
            entry.when
        } else {
            entry.idx + 1
        };
        let slug = sanitize_slug(&entry.tag);
        migrations.push(ImportedMigration {
            source: "drizzle",
            version,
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
        let version = ts_str
            .parse::<u64>()
            .map_err(|e| format!("invalid Prisma version {ts_str}: {e}"))?;
        let sql_path = item.path().join("migration.sql");
        if !sql_path.is_file() {
            return Err(format!("Prisma folder {name} is missing migration.sql"));
        }
        let sql = fs::read_to_string(&sql_path)
            .map_err(|e| format!("cannot read {}: {e}", sql_path.display()))?;
        entries.push(ImportedMigration {
            source: "prisma",
            version,
            slug: sanitize_slug(slug_raw),
            relative_path: format!("{name}/migration.sql"),
            sha256_hex: sha256_hex(sql.as_bytes()),
            sql,
        });
    }
    entries.sort_by_key(|m| m.version);
    Ok(ImportPreviewReport {
        source: "prisma",
        count: entries.len(),
        migrations: entries,
    })
}

/// Verifies live Prisma _prisma_migrations rows fail-closed (rejects unfinished or rolled-back rows).
pub fn verify_prisma_revisions(
    expected: &[ImportedMigration],
    live: &[PrismaRevisionRow],
) -> Result<usize, String> {
    let mut matched = 0usize;
    for row in live {
        if row.rolled_back || !row.finished {
            return Err(format!(
                "Prisma migration {} is unfinished or rolled back; resolve before takeover",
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
        if !row.checksum.eq_ignore_ascii_case(&local.sha256_hex) {
            return Err(format!(
                "Prisma checksum mismatch for {}: db={} local={}",
                row.migration_name, row.checksum, local.sha256_hex
            ));
        }
        matched += 1;
    }
    Ok(matched)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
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
        let hash = report.migrations[0].sha256_hex.clone();
        assert_eq!(
            verify_drizzle_revisions(
                &report.migrations,
                &[DrizzleRevisionRow {
                    hash,
                    created_at: 1734000000000
                }]
            )
            .unwrap(),
            1
        );
        assert!(
            verify_drizzle_revisions(
                &report.migrations,
                &[DrizzleRevisionRow {
                    hash: "deadbeef".into(),
                    created_at: 1
                }]
            )
            .is_err()
        );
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
        let checksum = report.migrations[0].sha256_hex.clone();
        assert_eq!(
            verify_prisma_revisions(
                &report.migrations,
                &[PrismaRevisionRow {
                    migration_name: "20261220120000_create_users".into(),
                    checksum: checksum.clone(),
                    finished: true,
                    rolled_back: false
                }]
            )
            .unwrap(),
            1
        );
        assert!(
            verify_prisma_revisions(
                &report.migrations,
                &[PrismaRevisionRow {
                    migration_name: "20261220120000_create_users".into(),
                    checksum,
                    finished: false,
                    rolled_back: false
                }]
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(&tmp);
    }
}
