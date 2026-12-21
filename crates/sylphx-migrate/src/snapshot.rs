//! Complete receipts without changing the existing planning record type.
use crate::{
    ExecutionPolicy, HistoryOrigin, LiveMigrateError as Error, LiveMigrator, MigrationFile,
    RecordedRevision,
    concurrent_index::decode_oid,
    filename::VersionMode,
    ledger::{self, HISTORY},
    legacy_sha256::digest,
    pg_wire::{Connection, Row},
};
use sylphx_pgwire::TxStatus::{Idle, InTransaction};

pub use crate::concurrent_index::AbortedIndexState as IncompleteIndexState;

/// A single read-only view of the native ledger, including incomplete intents.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerSnapshot {
    /// Distinguishes a missing table from a present, empty one.
    pub initialized: bool,
    /// All receipts in ascending numeric version order.
    pub entries: Vec<LedgerEntry>,
}

/// A planning record together with the optional evidence stored alongside it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerEntry {
    /// Version, checksum, provenance and completion status.
    pub revision: RecordedRevision,
    /// Exact newline-delimited approval evidence, if recorded.
    pub statement_approvals: Option<String>,
    /// Target relation identity captured before concurrent index creation.
    pub concurrent_index_table_oid: Option<u32>,
}

impl LiveMigrator<'_> {
    /// Read history without bootstrapping, locking out writers or healing intents.
    /// An unadopted data-migrate ledger is never reported as an empty database.
    pub fn ledger_snapshot(&self) -> Result<LedgerSnapshot, Error> {
        read(&mut self.connect()?, self.versions)
    }

    /// Probe an incomplete concurrent CREATE intent against the current catalog.
    /// Requires the original SQL. Advisory only: never repairs or deletes anything.
    pub fn inspect_incomplete_index(
        &self,
        file: &MigrationFile,
        policy: &ExecutionPolicy,
    ) -> Result<IncompleteIndexState, Error> {
        crate::execution::validate_policy(policy)?;
        let mut conn = self.connect_takeover(policy)?;
        let snapshot = read(&mut conn, self.versions)?;
        let oid = snapshot
            .entries
            .iter()
            .find(|entry| {
                let row = &entry.revision;
                !row.completed
                    && row.origin == HistoryOrigin::Native
                    && row.version == file.version
                    && row.checksum == file.checksum
                    && row.checksum == digest(file)
            })
            .and_then(|entry| entry.concurrent_index_table_oid)
            .ok_or(Error::ConcurrentIndex(
                "no matching incomplete index intent",
            ))?;
        let index = crate::admission::inspect(self.versions, file, &Default::default())?
            .concurrent_index
            .ok_or(Error::ConcurrentIndex(
                "expected a concurrent CREATE INDEX file",
            ))?;
        index.probe_aborted_state(&mut conn, oid)
    }
}

pub(crate) fn read(
    conn: &mut Connection<'_>,
    versions: VersionMode,
) -> Result<LedgerSnapshot, Error> {
    conn.command(
        "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
        InTransaction,
        "BEGIN",
    )?;
    let initialized = ledger::history_exists(conn, InTransaction)?;
    let entries = if initialized {
        read_entries(conn, HISTORY, versions)?
    } else {
        Vec::new()
    };
    conn.command("COMMIT", Idle, "COMMIT")?;
    Ok(LedgerSnapshot {
        initialized,
        entries,
    })
}

// Only use internally qualified names or LegacyTable::qualified(). Inspect the
// catalog rather than assuming optional columns exist or swallowing SQL errors.
pub(crate) fn read_entries(
    conn: &mut Connection<'_>,
    table: &str,
    versions: VersionMode,
) -> Result<Vec<LedgerEntry>, Error> {
    let columns = conn.query(
        &format!("SELECT attname, atttypid FROM pg_catalog.pg_attribute
                  WHERE attrelid = '{table}'::pg_catalog.regclass AND attnum > 0 AND NOT attisdropped"),
        InTransaction,
    )?;
    if columns.tag != format!("SELECT {}", columns.rows.len()) {
        return Err(ledger::unreadable_history());
    }
    let mut approvals = "NULL";
    let mut oid = "NULL";
    for col in &columns.rows {
        let [Some(name), Some(ty)] = col.as_slice() else {
            return Err(ledger::unreadable_history());
        };
        match (name.as_slice(), ty.as_slice()) {
            (b"version", b"20") | (b"checksum" | b"origin", b"25") | (b"completed", b"16") => {}
            (b"statement_approvals", b"25") => approvals = "statement_approvals",
            (b"concurrent_index_table_oid", b"20" | b"26") => oid = "concurrent_index_table_oid",
            _ => return Err(Error::InvalidLedger("unsupported ledger column or type")),
        }
    }
    let rows = conn.query(
        &format!(
            "SELECT version, checksum, origin, completed, {approvals}, {oid}
                  FROM {table} ORDER BY version"
        ),
        InTransaction,
    )?;
    if rows.tag != format!("SELECT {}", rows.rows.len()) {
        return Err(ledger::unreadable_history());
    }
    let entries = rows
        .rows
        .into_iter()
        .map(|row| decode(row, versions))
        .collect::<Result<Vec<_>, _>>()?;
    if entries
        .windows(2)
        .any(|w| w[0].revision.version >= w[1].revision.version)
    {
        return Err(Error::InvalidLedger(
            "duplicate or unordered migration version",
        ));
    }
    Ok(entries)
}

fn decode(mut row: Row, versions: VersionMode) -> Result<LedgerEntry, Error> {
    let concurrent_index_table_oid = row
        .pop()
        .ok_or_else(ledger::unreadable_history)?
        .as_deref()
        .map(decode_oid)
        .transpose()?;
    let statement_approvals = row
        .pop()
        .ok_or_else(ledger::unreadable_history)?
        .map(String::from_utf8)
        .transpose()
        .map_err(|_| Error::InvalidLedger("invalid approval text"))?;
    Ok(LedgerEntry {
        revision: ledger::decode_revision(row, versions)?,
        statement_approvals,
        concurrent_index_table_oid,
    })
}
