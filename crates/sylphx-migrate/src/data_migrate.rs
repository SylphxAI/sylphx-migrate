//! Atomic adoption of the predecessor's ledger. Never run source migration SQL.
use crate::{
    ExecutionPolicy, HistoryOrigin, LedgerEntry, LegacyTable, LegacyTakeoverReport,
    LiveMigrateError as Error, LiveMigrator, MigrationFile, PlanningError,
    filename::VersionMode,
    ledger::{self, HISTORY, Writer},
    legacy::scalar,
    legacy_sha256::digest,
    pg_wire::Connection,
    snapshot::read_entries,
};
use sylphx_pgwire::TxStatus::{self, Idle, InTransaction};

pub(crate) fn refuse_legacy(conn: &mut Connection<'_>, state: TxStatus) -> Result<(), Error> {
    let result = conn.query(
        &format!(
            "SELECT c.oid {}",
            LegacyTable::DATA_MIGRATE_DEFAULT.catalog()
        ),
        state,
    )?;
    if result.tag == "SELECT 0" && result.rows.is_empty() {
        Ok(())
    } else {
        Err(Error::LegacyLedgerAdoptionRequired)
    }
}

impl LiveMigrator<'_> {
    /// Adopt completed data-migrate receipts without replay. Fence old writers
    /// before cutover and keep them fenced. The source is SHARE locked, never
    /// modified. Use [`LegacyTable::DATA_MIGRATE_DEFAULT`] unless relocated.
    /// Repeating an exact import is safe; partial or divergent history is refused.
    pub fn takeover_data_migrate(
        &self,
        table: LegacyTable<'_>,
        files: &[MigrationFile],
        policy: &ExecutionPolicy,
    ) -> Result<LegacyTakeoverReport, Error> {
        crate::execution::validate_policy(policy)?;
        let mut writer = Writer::acquire(self.connect_takeover(policy)?)?;
        let result = import(&mut writer.connection, table, files, self.versions);
        writer.finish(result)
    }
}

fn import(
    conn: &mut Connection<'_>,
    table: LegacyTable<'_>,
    files: &[MigrationFile],
    versions: VersionMode,
) -> Result<LegacyTakeoverReport, Error> {
    conn.command("BEGIN", InTransaction, "BEGIN")?;
    conn.command("SET LOCAL search_path = pg_catalog", InTransaction, "SET")?;
    if table != LegacyTable::DATA_MIGRATE_DEFAULT {
        refuse_legacy(conn, InTransaction)?;
    }
    let source = table.qualified();
    conn.command(
        &format!("LOCK TABLE ONLY {source} IN SHARE MODE"),
        InTransaction,
        "LOCK TABLE",
    )?;
    let catalog = conn.query(
        &format!(
            "SELECT c.oid {} AND c.relkind='r' AND NOT c.relrowsecurity
                  AND NOT c.relhassubclass AND NOT c.relispartition",
            table.catalog()
        ),
        InTransaction,
    )?;
    if catalog.tag != "SELECT 1" || scalar(&catalog.rows).is_none() {
        return Err(ledger::unreadable_history());
    }
    let entries = read_entries(conn, &source, versions)?;
    verify(conn, &entries, files, versions)?;
    let count = entries.len();
    let report = if ledger::native_exists(conn, InTransaction)? {
        if read_entries(conn, HISTORY, versions)? != entries {
            return Err(Error::InvalidLedger(
                "existing native ledger differs from legacy history",
            ));
        }
        LegacyTakeoverReport {
            imported: 0,
            already_present: count,
        }
    } else {
        conn.command(
            &format!("CREATE TABLE {HISTORY} (
                version BIGINT PRIMARY KEY, checksum TEXT NOT NULL, origin TEXT NOT NULL,
                completed BOOLEAN NOT NULL, statement_approvals TEXT, concurrent_index_table_oid BIGINT)"),
            InTransaction, "CREATE TABLE",
        )?;
        // Copy the locked source in one command. Missing optional columns
        // project to SQL NULL without interpolating any user-provided evidence.
        let approvals = if entries.iter().any(|e| e.statement_approvals.is_some()) {
            "statement_approvals"
        } else {
            "NULL"
        };
        let oid = if entries
            .iter()
            .any(|e| e.concurrent_index_table_oid.is_some())
        {
            "concurrent_index_table_oid::bigint"
        } else {
            "NULL"
        };
        conn.command(
            &format!("INSERT INTO {HISTORY} (version, checksum, origin, completed,
                      statement_approvals, concurrent_index_table_oid)
                      SELECT version, checksum, origin, completed, {approvals}, {oid} FROM ONLY {source}"),
            InTransaction, &format!("INSERT 0 {count}"),
        )?;
        if read_entries(conn, HISTORY, versions)? != entries {
            return Err(Error::InvalidLedger(
                "imported receipts differ from legacy history",
            ));
        }
        LegacyTakeoverReport {
            imported: count,
            already_present: 0,
        }
    };
    conn.command("COMMIT", Idle, "COMMIT")?;
    Ok(report)
}

fn verify(
    conn: &mut Connection<'_>,
    entries: &[LedgerEntry],
    files: &[MigrationFile],
    versions: VersionMode,
) -> Result<(), Error> {
    if entries.is_empty() {
        return Err(Error::InvalidLedger(
            "expected non-empty data-migrate history",
        ));
    }
    let history = entries
        .iter()
        .map(|entry| entry.revision.clone())
        .collect::<Vec<_>>();
    crate::reconcile::reconcile_pending_with_versions(files, &history, versions)
        .map_err(PlanningError::from)?;
    let by_version = crate::legacy::takeover_files(files, versions)?;
    for entry in entries {
        let row = &entry.revision;
        let file = by_version[&row.version];
        crate::checksum::verify_checksum(row.version, row.checksum, digest(file))
            .map_err(PlanningError::from)?;
        if row.origin == HistoryOrigin::Sha256Takeover {
            return Err(Error::InvalidLedger(
                "SHA-256 takeover requires separate source identity evidence",
            ));
        }
        if entry.statement_approvals.is_some() || entry.concurrent_index_table_oid.is_some() {
            let admitted = crate::admission::inspect(versions, file, &Default::default())?;
            let expected = ledger::approval_text(&admitted.approvals);
            if let Some(oid) = entry.concurrent_index_table_oid {
                let index = admitted
                    .concurrent_index
                    .ok_or(Error::InvalidLedger("unexpected index intent evidence"))?;
                index.verify_valid(conn, oid, None)?;
            }
            if row.origin != HistoryOrigin::Native
                || entry
                    .statement_approvals
                    .as_ref()
                    .is_some_and(|s| s.is_empty() || *s != expected)
            {
                return Err(Error::InvalidLedger(
                    "legacy statement or index evidence conflicts with source SQL",
                ));
            }
        }
    }
    Ok(())
}
