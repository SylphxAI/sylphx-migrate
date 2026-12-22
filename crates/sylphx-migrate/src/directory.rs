//! File-backed migration releases shared by offline and live clients.
use std::{collections::BTreeMap, fmt::Write, fs, num::NonZeroU64, path::Path};

use crate::{
    AtlasRevisionInfo, ContentHash, ContentHasher, ExecutionPolicy, HistoryOrigin,
    LegacyDigestMismatch, LegacyDigestVerifier, MigrateError, MigrationFile, MigrationPlan,
    PlanningError, ReleasePhase, ReleaseSafety,
};
use sha2::{Digest, Sha256, Sha384};

/// SHA-256 over exact migration bytes.
pub struct NativeSha256;

impl ContentHasher for NativeSha256 {
    fn hash(&self, bytes: &[u8]) -> ContentHash {
        ContentHash::from_bytes(Sha256::digest(bytes).into())
    }
}

/// Legacy digest evidence needed for takeover.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Digests {
    /// No legacy evidence.
    Native,
    /// Atlas cumulative digest.
    Atlas,
    /// SQLx SHA-384 digest.
    Sqlx,
}

/// Validated migration directory and optional takeover evidence.
pub struct Files {
    /// Selected files in filename order.
    migrations: Vec<MigrationFile>,
    digests: Digests,
    legacy: BTreeMap<NonZeroU64, String>,
    filenames: BTreeMap<NonZeroU64, String>,
}

impl Files {
    /// Immutable selection bound to the verified digest evidence.
    pub fn migrations(&self) -> &[MigrationFile] {
        &self.migrations
    }

    fn verify_baseline(&mut self, path: &Path) -> Result<(), String> {
        crate::LegacyLintBaseline::from_file(path)?.verify(
            self.migrations
                .iter_mut()
                .map(|file| (self.filenames[&file.version].as_str(), file)),
        )
    }

    fn read(dir: &Path, digests: Digests, allow_sequential: bool) -> Result<Self, String> {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .map_err(|_| "cannot read migration directory")?
            .collect::<Result<_, _>>()
            .map_err(|_| "cannot enumerate migration directory")?;
        entries.sort_by_key(fs::DirEntry::file_name);
        let mut migrations = Vec::new();
        let mut legacy = BTreeMap::new();
        let mut filenames = BTreeMap::new();
        let mut atlas_buf = Vec::new();
        for entry in entries {
            // Atlas's sidecar is not evidence: independently recompute hashes
            // rather than trusting a mutable manifest in the checkout.
            let name = entry.file_name();
            let kind = entry
                .file_type()
                .map_err(|_| "cannot inspect migration directory entry")?;
            if name == "atlas.sum" && kind.is_file() {
                continue;
            }
            let name = name.to_str().ok_or("migration filenames must be UTF-8")?;
            if !kind.is_file() {
                return Err(
                    "migration directory entries must be regular files (not symlinks)".into(),
                );
            }
            let bytes = fs::read(entry.path()).map_err(|_| "cannot read migration file")?;
            let sql = String::from_utf8(bytes).map_err(|_| crate::SQL_LEX_ERROR)?;
            let file = if allow_sequential {
                MigrationFile::parse_with_legacy_sequential_versions(name, sql, &NativeSha256)
            } else {
                MigrationFile::parse(name, sql, &NativeSha256)
            }.map_err(|error| match error {
                crate::MigrateError::InvalidFilename { .. } if allow_sequential =>
                    "invalid migration filename; expected a positive 1-7 digit SQLx ID or an 8-, 12-, or 14-digit version followed by _slug.sql".to_owned(),
                other => file_error(other),
            })?;
            // Lexical neighbors need not be numeric neighbors (0001, 0002, 1).
            if filenames.insert(file.version, name.to_owned()).is_some() {
                return Err(format!("multiple files for migration {}", file.version));
            }
            if digests == Digests::Atlas {
                if file.sql.contains("atlas:sum") {
                    return Err(format!(
                        "migration {}: Atlas checksum directives are not supported for takeover",
                        file.version
                    ));
                }
                // Stock Atlas feeds each filename followed by its exact SQL
                // bytes into one cumulative hash in directory filename order.
                atlas_buf.extend_from_slice(name.as_bytes());
                atlas_buf.extend_from_slice(file.sql.as_bytes());
                let _ = legacy.insert(file.version, base64(&Sha256::digest(&atlas_buf).into()));
            } else if digests == Digests::Sqlx {
                let mut hex = String::with_capacity(96);
                for byte in Sha384::digest(file.sql.as_bytes()) {
                    write!(&mut hex, "{byte:02x}").expect("writing to String is infallible");
                }
                let _ = legacy.insert(file.version, hex);
            }
            migrations.push(file);
        }
        if migrations.is_empty() {
            return Err("migration directory has no SQL files".into());
        }
        Ok(Self {
            digests,
            migrations,
            legacy,
            filenames,
        })
    }

    fn filter_ceiling(
        &mut self,
        before: Option<NonZeroU64>,
        through: Option<NonZeroU64>,
    ) -> Result<(), String> {
        if before.is_none() && through.is_none() {
            return Ok(());
        }
        self.migrations.retain(|file| {
            before.is_none_or(|b| file.version < b) && through.is_none_or(|t| file.version <= t)
        });
        if self.migrations.is_empty() {
            return Err("no migration files remain within --before/--through ceiling".into());
        }
        Ok(())
    }
}

impl LegacyDigestVerifier for Files {
    fn verify_legacy_digest(
        &self,
        origin: HistoryOrigin,
        version: NonZeroU64,
        digest: &str,
        file: &MigrationFile,
    ) -> Result<(), LegacyDigestMismatch> {
        if matches!(
            (self.digests, origin),
            (Digests::Sqlx, HistoryOrigin::SqlxTakeover)
                | (Digests::Atlas, HistoryOrigin::AtlasTakeover)
        ) && self.migrations.contains(file)
            && file.version == version
            && self
                .legacy
                .get(&version)
                .is_some_and(|expected| expected == digest)
        {
            Ok(())
        } else {
            Err(LegacyDigestMismatch)
        }
    }

    fn verify_atlas_revisions(
        &self,
        revisions: &[AtlasRevisionInfo<'_>],
        files: &BTreeMap<NonZeroU64, &MigrationFile>,
    ) -> Result<(), (Option<NonZeroU64>, &'static str)> {
        if self.digests != Digests::Atlas
            || files
                .iter()
                .any(|(version, file)| *version != file.version || !self.migrations.contains(file))
        {
            return Err((None, "legacy digest evidence did not match SQL"));
        }
        let mut applied: Vec<(&MigrationFile, &str, &AtlasRevisionInfo<'_>)> =
            Vec::with_capacity(revisions.len());
        for rev in revisions {
            let (file, name) = files
                .get(&rev.version)
                .copied()
                .zip(self.filenames.get(&rev.version).map(String::as_str))
                .ok_or((
                    Some(rev.version),
                    "legacy digest evidence did not match SQL",
                ))?;
            applied.push((file, name, rev));
        }
        applied.sort_by(|a, b| a.1.cmp(b.1));

        let mut baseline = None;
        for (idx, (_, _, rev)) in applied.iter().enumerate() {
            if rev.is_baseline {
                if idx != 0
                    || applied.iter().any(|(_, _, other)| {
                        matches!(
                            (other.executed_at_us, rev.executed_at_us),
                            (Some(o), Some(b)) if o < b
                        )
                    })
                {
                    return Err((
                        Some(rev.version),
                        "Atlas baseline must be the earliest recorded revision",
                    ));
                }
                baseline = Some((applied[idx].0, applied[idx].1));
            }
        }

        let mut prefix = Vec::new();
        if let Some((anchor, anchor_name)) = baseline {
            if files.values().any(|m| {
                let name = self.filenames[&m.version].as_str();
                (name <= anchor_name) != (m.version <= anchor.version)
            }) {
                return Err((
                    Some(anchor.version),
                    "Atlas baseline order differs from migration version order",
                ));
            }
            let mut covered: Vec<(&MigrationFile, &str)> = files
                .iter()
                .filter(|(v, _)| **v <= anchor.version)
                .map(|(v, f)| (*f, self.filenames[v].as_str()))
                .collect();
            covered.sort_by(|a, b| a.1.cmp(b.1));
            for (file, name) in covered {
                prefix.extend_from_slice(name.as_bytes());
                prefix.extend_from_slice(file.sql.as_bytes());
            }
        }

        let start = usize::from(baseline.is_some());
        let applied = &applied[start..];
        let linear = applied.windows(2).all(|pair| {
            match (pair[0].2.executed_at_us, pair[1].2.executed_at_us) {
                (Some(a), Some(b)) => a <= b,
                (None, None) => true,
                _ => false,
            }
        });

        let seed = prefix.clone();
        for (idx, (file, name, rev)) in applied.iter().enumerate() {
            if !linear {
                prefix = seed.clone();
                for (prior_file, prior_name, prior_rev) in &applied[..idx] {
                    if matches!(
                        (prior_rev.executed_at_us, rev.executed_at_us),
                        (Some(a), Some(b)) if a <= b
                    ) {
                        prefix.extend_from_slice(prior_name.as_bytes());
                        prefix.extend_from_slice(prior_file.sql.as_bytes());
                    }
                }
            }
            prefix.extend_from_slice(name.as_bytes());
            prefix.extend_from_slice(file.sql.as_bytes());
            let expected = base64(&Sha256::digest(&prefix).into());
            if expected != rev.digest {
                return Err((
                    Some(file.version),
                    "legacy digest evidence did not match SQL",
                ));
            }
        }
        Ok(())
    }
}

fn base64(bytes: &[u8; 32]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(44);
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk[1]; // SHA-256 ends with a two-byte chunk.
        let c = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(ALPHABET[usize::from(a >> 2)]));
        output.push(char::from(ALPHABET[usize::from((a & 3) << 4 | b >> 4)]));
        output.push(char::from(ALPHABET[usize::from((b & 15) << 2 | c >> 6)]));
        output.push(if chunk.len() == 3 {
            char::from(ALPHABET[usize::from(c & 63)])
        } else {
            '='
        });
    }
    output
}

/// SQL-safe planning diagnostic.
pub fn planning_error(error: PlanningError) -> String {
    match error {
        PlanningError::Migration(error) => file_error(error),
        _ => error.to_string(),
    }
}

/// SQL-safe migration diagnostic.
pub fn file_error(error: MigrateError) -> String {
    match error {
        MigrateError::InvalidFilename { .. } => {
            "invalid migration filename; expected an 8-, 12-, or 14-digit version followed by _slug.sql".into()
        }
        MigrateError::EmptySql { .. } => format!("MIG002: {error}"),
        MigrateError::SqlParse { .. } => "cannot parse migration SQL".into(),
        MigrateError::InvalidSqlSetting { .. } => "invalid migration timeout setting".into(),
        MigrateError::ChecksumMismatch { version, .. } => {
            format!("checksum mismatch for migration {version}")
        }
        _ => error.to_string(),
    }
}

/// Stable phase name for release reports.
pub fn phase(phase: Option<ReleasePhase>) -> &'static str {
    match phase {
        Some(ReleasePhase::Expand) => "expand",
        Some(ReleasePhase::Contract) => "contract",
        None => "none",
    }
}

/// Resolve phase selection and authorization for command and tool inputs.
pub fn release_safety(phase: Option<&str>, allow_contract: bool) -> Result<ReleaseSafety, String> {
    let phase_filter = match phase {
        None => None,
        Some("expand") => {
            if allow_contract {
                return Err("--phase expand cannot be combined with --allow-contract".into());
            }
            Some(ReleasePhase::Expand)
        }
        Some("contract") => Some(ReleasePhase::Contract),
        Some(other) => {
            return Err(format!(
                "unsupported --phase '{other}'; expected expand or contract"
            ));
        }
    };
    Ok(ReleaseSafety {
        allow_contract: allow_contract || phase_filter == Some(ReleasePhase::Contract),
        phase_filter,
        ..ReleaseSafety::default()
    })
}

/// Parse an inclusive or exclusive version ceiling.
pub fn parse_version(raw: &str, flag: &str, allow_sequential: bool) -> Result<NonZeroU64, String> {
    MigrationFile::parse_version_prefix(raw, allow_sequential).ok_or_else(|| {
        if allow_sequential {
            format!("{flag} requires a positive 1–7 digit SQLx ID or an 8-, 12-, or 14-digit migration version")
        } else {
            format!("{flag} requires an 8-, 12-, or 14-digit migration version")
        }
    })
}

/// Directory inputs shared by offline admission and live migration commands.
pub struct Selection<'a> {
    /// Directory of versioned migrations.
    pub dir: &'a Path,
    /// Reviewed pins, checked against the entire directory before filtering.
    pub baseline: Option<&'a Path>,
    /// Exclusive version ceiling.
    pub before: Option<NonZeroU64>,
    /// Inclusive version ceiling.
    pub through: Option<NonZeroU64>,
    /// Accept legacy SQLx versions.
    pub allow_sequential: bool,
}

impl<'a> Selection<'a> {
    /// Select all files with strict versions, without historical pins.
    pub fn new(dir: &'a Path) -> Self {
        Self {
            dir,
            baseline: None,
            before: None,
            through: None,
            allow_sequential: false,
        }
    }

    /// Check identities and pin evidence before applying any ceiling.
    pub fn load(&self, digests: Digests) -> Result<Files, String> {
        let mut files = Files::read(self.dir, digests, self.allow_sequential)?;
        if let Some(path) = self.baseline {
            files.verify_baseline(path)?;
        }
        files.filter_ceiling(self.before, self.through)?;
        Ok(files)
    }

    /// Admit a complete offline release against empty history without executing SQL.
    pub fn lint(
        &self,
        safety: &ReleaseSafety,
        policy: &ExecutionPolicy,
    ) -> Result<LintReport, String> {
        use crate::filename::VersionMode;
        let files = self.load(Digests::Native)?;
        let versions = if self.allow_sequential {
            VersionMode::LegacySqlx
        } else {
            VersionMode::Strict
        };
        let (plan, units) = safety
            .plan_counted(&files.migrations, &[], policy, versions)
            .map_err(planning_error)?;
        Ok(LintReport { plan, units })
    }
}

/// Offline release admitted by the execution planner.
pub struct LintReport {
    /// Admitted migrations, after phase selection.
    pub plan: MigrationPlan,
    /// Actual number of planned execution boundaries.
    pub units: usize,
}

/// Shared JSON result for CLI stdout and MCP structured content. Never serialize SQL.
pub fn lint_json(result: &Result<LintReport, String>) -> serde_json::Value {
    match result {
        Ok(LintReport { plan, units }) => serde_json::json!({"action":"lint","clean":true,
            "migrations":plan.pending.len(),"units":units,
            "release_phase":phase(plan.release_phase),
            "versions":plan.pending.iter().map(|file|file.version.to_string()).collect::<Vec<_>>() }),
        Err(error) => serde_json::json!({"action":"lint","clean":false,"error":error}),
    }
}
