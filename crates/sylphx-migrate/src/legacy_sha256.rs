//! Take over a native SHA-256 history with no replay and no version watermark.

use std::{collections::BTreeMap, num::NonZeroU64};

use sha2::{Digest, Sha256};
use sylphx_pgwire::TxStatus::{Idle, InTransaction};

use crate::{
    ContentHash, ExecutionPolicy, HistoryOrigin, LegacyTable, LegacyTakeoverReport,
    LiveMigrateError as Error, LiveMigrator, MigrateError, MigrationFile, PlanningError,
    RecordedRevision,
    checksum::verify_checksum,
    execution::validate_policy,
    filename::VersionMode,
    ledger::{HISTORY, Writer, read_history_if_exists_with_versions},
    legacy::{identifier_bytes, scalar, takeover_files},
    pg_wire::{Connection, EngineFlavor, Row},
    reconcile::insert_record,
};

pub(crate) const EVIDENCE: &str = "_sylphx_migrate.sha256_takeover_evidence";
const ORIGIN: HistoryOrigin = HistoryOrigin::Sha256Takeover;

macro_rules! divergence {
    ($version:expr, $detail:literal) => {
        invalid(
            $version,
            concat!(
                "native history is not empty; takeover already performed or target is in use; ",
                $detail
            ),
        )
    };
}

impl LiveMigrator<'_> {
    /// Imports a native SHA-256 ledger without executing any migration file.
    ///
    /// Fence the legacy writer before calling and keep it fenced after cutover.
    /// The initial import requires an empty native history, the exact legacy
    /// file set, and a SHARE lock on the ordinary source table. Later imports
    /// verify both ledgers without claiming the writer or changing any data.
    /// New files are allowed only after takeover; apply owns their admission.
    pub fn takeover_sha256(
        &self,
        table: LegacyTable<'_>,
        files: &[MigrationFile],
        policy: &ExecutionPolicy,
    ) -> Result<LegacyTakeoverReport, Error> {
        validate_policy(policy)?;
        let by_version = takeover_files(files, self.versions)?;
        if by_version.is_empty() {
            return Err(invalid(None, "takeover requires a non-empty baseline"));
        }
        let mut conn = self.connect_takeover(policy)?;
        if !read_history_if_exists_with_versions(&mut conn, Idle, self.versions)?.is_empty() {
            conn.command("BEGIN READ ONLY", InTransaction, "BEGIN")?;
            let history =
                read_history_if_exists_with_versions(&mut conn, InTransaction, self.versions)?;
            let (oid, _, rows) = read_source(&mut conn, table, "ACCESS SHARE")?;
            let report = verify_takeover(history, rows, &by_version, self.versions)?;
            verify_source_identity(&mut conn, table, oid, report.already_present)?;
            conn.command("COMMIT", Idle, "COMMIT")?;
            return Ok(report);
        }

        let mut writer = Writer::acquire(conn)?;
        let result = import(&mut writer, table, by_version, self.versions);
        writer.finish(result)
    }
}

fn import(
    writer: &mut Writer<'_>,
    table: LegacyTable<'_>,
    mut files: BTreeMap<NonZeroU64, &MigrationFile>,
    versions: VersionMode,
) -> Result<LegacyTakeoverReport, Error> {
    writer.connection.command("BEGIN", InTransaction, "BEGIN")?;
    if !writer
        .read_history_with_versions(InTransaction, versions)?
        .is_empty()
    {
        return Err(divergence!(
            None,
            "history changed during takeover; rerun import"
        ));
    }
    let (oid, qualified, rows) = read_source(&mut writer.connection, table, "SHARE")?;
    let mut verified: Vec<&MigrationFile> = Vec::with_capacity(rows.len());
    for row in rows {
        let (version, name, checksum) = decode(&row, versions)?;
        let Some(file) = files.remove(&version) else {
            // read_source orders by id, so duplicates are adjacent.
            let error = if verified.last().is_some_and(|f| f.version == version) {
                MigrateError::DuplicateRecordedVersion { version }
            } else {
                MigrateError::MissingAppliedFile { version }
            };
            return Err(PlanningError::from(error).into());
        };
        verify_filename(file, name)?;
        let actual = digest(file);
        verify_checksum(version, checksum, actual).map_err(PlanningError::from)?;
        verify_checksum(version, file.checksum, actual).map_err(PlanningError::from)?;
        verified.push(file);
    }
    if let Some((&version, _)) = files.first_key_value() {
        return Err(invalid(Some(version), "file has no legacy receipt"));
    }

    for file in &verified {
        writer.insert_revision(file, ORIGIN, true, InTransaction)?;
    }
    let conn = &mut writer.connection;
    let (schema, name) = table.names();
    conn.command(
        &format!("CREATE TABLE {EVIDENCE} (version BIGINT PRIMARY KEY REFERENCES {HISTORY} (version), source TEXT NOT NULL, destructive_overrides TEXT[] NOT NULL, source_schema TEXT NOT NULL, source_table TEXT NOT NULL, source_oid OID NOT NULL)"),
        InTransaction,
        "CREATE TABLE",
    )?;
    // Copy typed evidence inside the same transaction, without interpolating
    // any source data or normalizing array contents.
    conn.command(
        &format!(
            "INSERT INTO {EVIDENCE} SELECT id, source, destructive_overrides, '{schema}', '{name}', {oid}::pg_catalog.oid FROM ONLY {qualified}"
        ),
        InTransaction,
        &format!("INSERT 0 {}", verified.len()),
    )?;
    for (tag, action, target) in [
        ("REVOKE", "ALL", "FROM PUBLIC"),
        ("REVOKE", "ALL", "FROM CURRENT_USER"),
        ("GRANT", "SELECT", "TO CURRENT_USER"),
    ] {
        conn.command(
            &format!("{tag} {action} ON TABLE {EVIDENCE} {target}"),
            InTransaction,
            tag,
        )?;
    }
    verify_acl(conn, TableAcl::Evidence)?;
    conn.command("COMMIT", Idle, "COMMIT")?;
    Ok(LegacyTakeoverReport {
        imported: verified.len(),
        already_present: 0,
    })
}

fn verify_takeover(
    history: Vec<RecordedRevision>,
    rows: Vec<Row>,
    files: &BTreeMap<NonZeroU64, &MigrationFile>,
    versions: VersionMode,
) -> Result<LegacyTakeoverReport, Error> {
    let mut history_by_version = BTreeMap::new();
    for revision in history {
        insert_record(&mut history_by_version, revision).map_err(PlanningError::from)?;
    }
    let already_present = rows.len();
    let mut previous = None;
    for row in rows {
        let (version, name, checksum) = decode(&row, versions)?;
        if previous.replace(version) == Some(version) {
            return Err(divergence!(Some(version), "duplicate legacy receipt"));
        }
        let Some(recorded) = history_by_version.remove(&version) else {
            return Err(divergence!(
                Some(version),
                "legacy ledger gained rows after takeover"
            ));
        };
        if recorded.origin != ORIGIN || !recorded.completed {
            return Err(divergence!(
                Some(version),
                "legacy row has no completed SHA-256 takeover receipt"
            ));
        }
        if recorded.checksum != checksum {
            return Err(divergence!(
                Some(version),
                "checksum mismatch between legacy and native takeover receipts"
            ));
        }
        let file = verify_recorded_file(files, &recorded)?;
        verify_filename(file, name)?;
    }
    for recorded in history_by_version.values() {
        if recorded.origin == ORIGIN {
            return Err(divergence!(
                Some(recorded.version),
                "native takeover receipt is missing from the legacy ledger"
            ));
        }
        verify_recorded_file(files, recorded)?;
    }
    if already_present == 0 {
        return Err(divergence!(None, "legacy ledger has no takeover receipts"));
    }
    Ok(LegacyTakeoverReport {
        imported: 0,
        already_present,
    })
}

fn verify_recorded_file<'a>(
    files: &BTreeMap<NonZeroU64, &'a MigrationFile>,
    recorded: &RecordedRevision,
) -> Result<&'a MigrationFile, Error> {
    let version = recorded.version;
    let file = files
        .get(&version)
        .ok_or_else(|| divergence!(Some(version), "missing file for recorded migration"))?;
    let actual = digest(file);
    if recorded.checksum != actual || file.checksum != actual {
        return Err(divergence!(
            Some(version),
            "checksum mismatch with recorded SQL file"
        ));
    }
    Ok(file)
}

fn verify_filename(file: &MigrationFile, name: &[u8]) -> Result<(), Error> {
    if name != format!("{}_{}.sql", file.version, file.slug).as_bytes() {
        return Err(invalid(
            Some(file.version),
            "recorded filename does not match",
        ));
    }
    Ok(())
}

fn digest(file: &MigrationFile) -> ContentHash {
    ContentHash::from_bytes(Sha256::digest(file.sql.as_bytes()).into())
}

fn read_source(
    conn: &mut Connection<'_>,
    table: LegacyTable<'_>,
    lock: &'static str,
) -> Result<(u32, String, Vec<Row>), Error> {
    conn.command("SET LOCAL search_path = pg_catalog", InTransaction, "SET")?;
    // Pin the checked relation identity before reading any legacy rows. The
    // initial write holds SHARE across evidence copying; a read-only repeat
    // uses only ACCESS SHARE and relies on the same caller-owned legacy fence.
    let oid = ordinary_table(conn, table)?;
    let qualified = table.qualified();
    conn.command(
        &format!("LOCK TABLE ONLY {qualified} IN {lock} MODE"),
        InTransaction,
        "LOCK TABLE",
    )?;
    if ordinary_table(conn, table)? != oid {
        return Err(invalid(None, "legacy table identity changed"));
    }
    verify_columns_and_acl(conn, oid)?;
    let result = conn.query(
        &format!("SELECT id, file, sha256, source, started_at IS NOT NULL, finished_at IS NOT NULL, destructive_overrides IS NOT NULL FROM ONLY {qualified} ORDER BY id"),
        InTransaction,
    )?;
    if result.tag != format!("SELECT {}", result.rows.len()) {
        return Err(invalid(None, "legacy history query did not complete"));
    }
    Ok((oid, qualified, result.rows))
}

fn verify_source_identity(
    conn: &mut Connection<'_>,
    table: LegacyTable<'_>,
    oid: u32,
    expected_rows: usize,
) -> Result<(), Error> {
    let (schema, name) = table.names();
    let result = conn.query(
        &format!("SELECT count(*) = {expected_rows} AND bool_and(source_schema = '{schema}' AND source_table = '{name}' AND source_oid = {oid}::pg_catalog.oid) FROM {EVIDENCE}"),
        InTransaction,
    )?;
    if result.tag != "SELECT 1" || scalar(&result.rows) != Some(b"t") {
        return Err(divergence!(
            None,
            "legacy table does not match recorded takeover source identity"
        ));
    }
    Ok(())
}

fn ordinary_table(conn: &mut Connection<'_>, table: LegacyTable<'_>) -> Result<u32, Error> {
    let result = conn.query(
        &format!(
            "SELECT c.oid {} AND c.relkind = 'r' AND NOT c.relrowsecurity",
            table.catalog()
        ),
        InTransaction,
    )?;
    scalar(&result.rows)
        .filter(|_| result.tag == "SELECT 1")
        .and_then(|oid| std::str::from_utf8(oid).ok()?.parse().ok())
        .ok_or_else(|| {
            invalid(
                None,
                "legacy table is missing, not ordinary, or has unsafe visibility",
            )
        })
}

fn verify_columns_and_acl(conn: &mut Connection<'_>, oid: u32) -> Result<(), Error> {
    verify_acl(conn, TableAcl::Source(oid))?;
    let columns = conn.query(
        &format!("SELECT attname, atttypid, atttypmod FROM pg_catalog.pg_attribute WHERE attrelid = {oid} AND attnum > 0 AND NOT attisdropped"),
        InTransaction,
    )?;
    // Built-in PostgreSQL type OIDs: int8, text, timestamptz and text[].
    let expected: [(&[u8], &[u8]); 7] = [
        (b"id", b"20"),
        (b"file", b"25"),
        (b"sha256", b"25"),
        (b"source", b"25"),
        (b"started_at", b"1184"),
        (b"finished_at", b"1184"),
        (b"destructive_overrides", b"1009"),
    ];
    if columns.tag != "SELECT 7"
        || columns.rows.len() != expected.len()
        || expected.into_iter().any(|(name, ty)| {
            !columns
                .rows
                .iter()
                .any(|r| matches!(r.as_slice(), [Some(n), Some(t), Some(m)] if n == name && t == ty && m == b"-1"))
        })
    {
        return Err(invalid(
            None,
            "legacy table does not match the required column names and types",
        ));
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum TableAcl {
    Source(u32),
    Evidence,
}

fn verify_acl(conn: &mut Connection<'_>, table: TableAcl) -> Result<(), Error> {
    let (oid, reason) = match table {
        TableAcl::Source(oid) => (
            oid.to_string(),
            "legacy table has unsafe visibility (PUBLIC privileges)",
        ),
        TableAcl::Evidence => (
            format!("'{EVIDENCE}'::pg_catalog.regclass"),
            "cannot make takeover evidence private and read-only",
        ),
    };
    let flavor = conn.detect_flavor(InTransaction)?;
    let check = match (flavor, table) {
        (EngineFlavor::StockPostgres, TableAcl::Source(_)) => {
            "NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(c.relacl) AS a WHERE a.grantee = 0) \
             AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute AS att CROSS JOIN LATERAL pg_catalog.aclexplode(att.attacl) AS a \
                             WHERE att.attrelid = c.oid AND NOT att.attisdropped AND a.grantee = 0)"
        }
        (EngineFlavor::StockPostgres, TableAcl::Evidence) => {
            "NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(c.relacl) AS a WHERE a.privilege_type <> 'SELECT' OR a.grantee = 0)"
        }
        (EngineFlavor::NativeDatad, _) => {
            let columns = match table {
                TableAcl::Source(_) => {
                    " AND NOT pg_catalog.has_any_column_privilege('public', c.oid, 'SELECT,INSERT,UPDATE,REFERENCES')"
                }
                TableAcl::Evidence => "",
            };
            &format!(
                "NOT pg_catalog.has_table_privilege('public', c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'){columns}, c.relacl::text"
            )
        }
    };
    let acl = conn.query(
        &format!("SELECT {check} FROM pg_catalog.pg_class AS c WHERE c.oid = {oid}"),
        InTransaction,
    )?;
    let valid = match flavor {
        EngineFlavor::StockPostgres => scalar(&acl.rows) == Some(b"t"),
        EngineFlavor::NativeDatad => matches!(acl.rows.as_slice(), [row]
            if acl.tag == "SELECT 1" && matches!(row.as_slice(), [Some(flag), raw]
                if flag == b"t" && table.accepts(raw.as_deref()))),
    };
    if !valid {
        return Err(invalid(None, reason));
    }
    Ok(())
}

impl TableAcl {
    fn accepts(self, raw: Option<&[u8]>) -> bool {
        let Some(raw) = raw else {
            return matches!(self, Self::Source(_));
        };
        let Ok(text) = std::str::from_utf8(raw) else {
            return false;
        };
        let Some(inner) = text
            .trim()
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
        else {
            return false;
        };
        if inner.is_empty() {
            return matches!(self, Self::Source(_));
        }

        // Unescape one array element at a time; role names can themselves be quoted.
        let mut item = String::new();
        let mut quoted = false;
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' if quoted => match chars.next() {
                    Some(escaped) => item.push(escaped),
                    None => return false,
                },
                '"' => quoted = !quoted,
                ',' if !quoted => {
                    if !self.accepts_item(&item) {
                        return false;
                    }
                    item.clear();
                }
                _ => item.push(ch),
            }
        }
        !quoted && self.accepts_item(&item)
    }

    fn accepts_item(self, item: &str) -> bool {
        let mut quoted = false;
        let mut chars = item.char_indices();
        let mut start = None;
        while let Some((idx, ch)) = chars.next() {
            match ch {
                '\\' if quoted => {
                    chars.next();
                }
                '"' => quoted = !quoted,
                '=' if !quoted && start.is_none() => {
                    // An empty grantee denotes PUBLIC.
                    if idx == 0 {
                        return false;
                    }
                    start = Some(idx + 1);
                }
                '/' if !quoted && let Some(start) = start => {
                    return matches!(self, Self::Source(_))
                        || (idx > start
                            && item[start..idx].bytes().all(|b| matches!(b, b'r' | b'*')));
                }
                _ => {}
            }
        }
        false
    }
}

fn decode(row: &Row, versions: VersionMode) -> Result<(NonZeroU64, &[u8], ContentHash), Error> {
    let [
        Some(id),
        Some(name),
        Some(sha256),
        Some(source),
        Some(started),
        Some(finished),
        Some(overrides),
    ] = row.as_slice()
    else {
        return Err(invalid(None, "invalid or null legacy receipt fields"));
    };
    let version = std::str::from_utf8(id)
        .ok()
        .and_then(|v| v.parse::<NonZeroU64>().ok())
        .filter(|v| versions.valid(*v))
        .ok_or_else(|| invalid(None, "invalid legacy migration version"))?;
    if finished != b"t" {
        return Err(invalid(Some(version), "legacy receipt is incomplete"));
    }
    if started != b"t"
        || overrides != b"t"
        || !identifier_bytes(source)
        || source.iter().any(u8::is_ascii_uppercase)
    {
        return Err(invalid(Some(version), "invalid legacy receipt metadata"));
    }
    let checksum = std::str::from_utf8(sha256)
        .ok()
        .and_then(|text| ContentHash::parse_hex(text).ok())
        .ok_or_else(|| invalid(Some(version), "invalid legacy SHA-256"))?;
    Ok((version, name, checksum))
}

fn invalid(version: Option<NonZeroU64>, reason: &'static str) -> Error {
    Error::InvalidLegacyHistory {
        origin: ORIGIN,
        version,
        reason,
    }
}
