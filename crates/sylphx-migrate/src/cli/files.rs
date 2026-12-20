use std::{collections::BTreeMap, fmt::Write, fs, num::NonZeroU64, path::Path};

use sha2::{Digest, Sha256, Sha384};
use sylphx_migrate::{
    AtlasRevisionInfo, ContentHash, ContentHasher, HistoryOrigin, LegacyDigestMismatch,
    LegacyDigestVerifier, MigrationFile, SchemaModel, parse_schema_dir, parse_schema_sql,
};

use super::{args::Action, file_error};

pub(super) struct NativeSha256;

impl ContentHasher for NativeSha256 {
    fn hash(&self, bytes: &[u8]) -> ContentHash {
        ContentHash::from_bytes(Sha256::digest(bytes).into())
    }
}

pub(super) struct Files {
    pub(super) migrations: Vec<MigrationFile>,
    legacy: BTreeMap<NonZeroU64, String>,
    filenames: BTreeMap<NonZeroU64, String>,
}

impl Files {
    pub(super) fn verify_baseline(&mut self, path: &Path) -> Result<(), String> {
        let mut pins = super::baseline::read(path)?;
        for file in &mut self.migrations {
            let name = &self.filenames[&file.version];
            if let Some(pin) = pins.remove(name) {
                pin.verify(name, file)?;
            }
        }
        if !pins.is_empty() {
            return Err("legacy lint baseline refers to a missing migration file".into());
        }
        Ok(())
    }

    pub(super) fn read(dir: &Path, action: Action, allow_sequential: bool) -> Result<Self, String> {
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
            let sql = String::from_utf8(bytes).map_err(|_| sylphx_migrate::SQL_LEX_ERROR)?;
            let file = if allow_sequential {
                MigrationFile::parse_with_legacy_sequential_versions(name, sql, &NativeSha256)
            } else {
                MigrationFile::parse(name, sql, &NativeSha256)
            }.map_err(|error| match error {
                sylphx_migrate::MigrateError::InvalidFilename { .. } if allow_sequential =>
                    "invalid migration filename; expected a positive 1-7 digit SQLx ID or an 8-, 12-, or 14-digit version followed by _slug.sql".to_owned(),
                other => file_error(other),
            })?;
            // Lexical neighbors need not be numeric neighbors (0001, 0002, 1).
            if filenames.insert(file.version, name.to_owned()).is_some() {
                return Err(format!("multiple files for migration {}", file.version));
            }
            if action == Action::ImportAtlas {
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
            } else if action == Action::ImportSqlx {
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
            migrations,
            legacy,
            filenames,
        })
    }

    pub(super) fn filter_ceiling(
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
        if origin != HistoryOrigin::Native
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

pub(super) fn read_schema_spec(spec: &str) -> Result<SchemaModel, String> {
    if spec == "empty" {
        return Ok(SchemaModel::default());
    }
    let path = Path::new(spec);
    if path.is_dir() {
        parse_schema_dir(path).map_err(file_error)
    } else {
        parse_schema_sql(&read_schema_file(spec)?).map_err(file_error)
    }
}

pub(super) fn read_schema_sql_text(spec: &str) -> Result<String, String> {
    if spec == "empty" {
        return Ok(String::new());
    }
    let path = Path::new(spec);
    if path.is_dir() {
        let mut entries: Vec<_> = fs::read_dir(path)
            .map_err(|_| format!("cannot read schema directory: {spec}"))?
            .collect::<Result<_, _>>()
            .map_err(|_| format!("cannot enumerate schema directory: {spec}"))?;
        entries.sort_by_key(fs::DirEntry::file_name);
        let mut combined = String::new();
        let mut count = 0usize;
        for entry in entries {
            let kind = entry
                .file_type()
                .map_err(|_| "cannot inspect schema directory entry")?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                return Err("schema filenames must be UTF-8".into());
            };
            if !name_str.ends_with(".sql") {
                continue;
            }
            if !kind.is_file() {
                return Err("schema directory entries must be regular files (not symlinks)".into());
            }
            let bytes = fs::read(entry.path()).map_err(|_| "cannot read schema file")?;
            let sql =
                String::from_utf8(bytes).map_err(|_| sylphx_migrate::SQL_LEX_ERROR.to_owned())?;
            if !combined.is_empty() {
                combined.push('\n');
            }
            combined.push_str(&sql);
            count += 1;
        }
        if count == 0 {
            return Err(format!("schema directory has no SQL files: {spec}"));
        }
        Ok(combined)
    } else {
        read_schema_file(spec)
    }
}

fn read_schema_file(spec: &str) -> Result<String, String> {
    let bytes = fs::read(spec).map_err(|_| format!("cannot read schema file: {spec}"))?;
    String::from_utf8(bytes).map_err(|_| sylphx_migrate::SQL_LEX_ERROR.to_owned())
}
