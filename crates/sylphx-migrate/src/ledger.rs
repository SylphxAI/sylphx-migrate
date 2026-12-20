use std::{num::NonZeroU64, thread, time::Duration};

use sylphx_pgwire::TxStatus::{self, Idle, InTransaction};

use crate::{
    ContentHash, HistoryOrigin, LiveMigrateError as Error, MigrationFile, RecordedRevision,
    RuntimeRoles,
    admission::StatementApproval,
    filename::VersionMode,
    pg_wire::{Connection, Row, random_id},
};

// Explicit qualification keeps role search_path defaults and temporary objects
// from splitting lock ownership or hiding history. These names are reserved.
pub(crate) const SCHEMA: &str = "_sylphx_migrate";
const LOCK: &str = "_sylphx_migrate.writer_claim";
pub(crate) const HISTORY: &str = "_sylphx_migrate.schema_migrations";

// Both servers enforce the primary key atomically. The token scopes deletion
// to our own confirmed claim. No lease expiry can steal a slow writer's lock.
pub(crate) struct Writer<'a> {
    pub(crate) connection: Connection<'a>,
    token: Option<String>,
}

impl<'a> Writer<'a> {
    pub(crate) fn acquire(conn: Connection<'a>) -> Result<Self, Error> {
        Self::acquire_with_roles(conn, &RuntimeRoles::default())
    }

    pub(crate) fn acquire_with_roles(
        mut conn: Connection<'a>,
        roles: &RuntimeRoles,
    ) -> Result<Self, Error> {
        const RETRIES: usize = 4;
        let token = random_id()?;
        let insert = format!("INSERT INTO {LOCK} (slot, owner) VALUES (1, '{token}')");
        for attempt in 0..=RETRIES {
            let mut claim = conn.command(&insert, Idle, "INSERT 0 1");
            let bootstrap = claim.as_ref().is_err_and(|e| {
                matches!(e.sqlstate(), Some("42P01" | "3F000")) && conn.status() == Some(Idle)
            });
            if bootstrap {
                claim = bootstrap_claim(&mut conn, &insert, roles);
            }
            match claim {
                Ok(()) => {
                    return Ok(Self {
                        connection: conn,
                        token: Some(token),
                    });
                }
                Err(e)
                    if conn.status() == Some(Idle)
                        && (e.sqlstate() == Some("40001")
                            || bootstrap && matches!(e.sqlstate(), Some("42P06" | "42P07"))) =>
                {
                    if attempt == RETRIES {
                        return Err(Error::WriterLockContention);
                    }
                    // An aborted, synchronized attempt cannot have committed a claim.
                    let jitter = u64::from(token.as_bytes()[attempt] % 8);
                    thread::sleep(Duration::from_millis((1 << attempt) + jitter));
                }
                Err(e) if matches!(e.sqlstate(), Some("23505" | "55P03")) => {
                    return Err(Error::WriterLockContention);
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    pub(crate) fn read_history_with_versions(
        &mut self,
        state: TxStatus,
        versions: VersionMode,
    ) -> Result<Vec<RecordedRevision>, Error> {
        if !history_exists(&mut self.connection, state)? {
            self.connection.command(
                &format!("CREATE TABLE {HISTORY} (version BIGINT PRIMARY KEY, checksum TEXT NOT NULL, origin TEXT NOT NULL, completed BOOLEAN NOT NULL)"),
                state,
                "CREATE TABLE",
            )?;
        }
        select_history(&mut self.connection, state, versions)
    }

    pub(crate) fn insert_revision(
        &mut self,
        file: &MigrationFile,
        origin: HistoryOrigin,
        completed: bool,
        state: TxStatus,
    ) -> Result<(), Error> {
        let origin = match origin {
            HistoryOrigin::Native => "native",
            HistoryOrigin::AtlasTakeover => "atlas_takeover",
            HistoryOrigin::SqlxTakeover => "sqlx_takeover",
            HistoryOrigin::Sha256Takeover => "sha256_takeover",
        };
        self.connection.command(
            &format!(
                "INSERT INTO {HISTORY} (version, checksum, origin, completed) VALUES ({}, '{}', '{origin}', {completed})",
                file.version, file.checksum,
            ),
            state,
            "INSERT 0 1",
        )
    }

    pub(crate) fn insert_native_revision(
        &mut self,
        file: &MigrationFile,
        completed: bool,
        state: TxStatus,
        approvals: &[StatementApproval],
        roles: &RuntimeRoles,
    ) -> Result<(), Error> {
        if approvals.is_empty() {
            return self.insert_revision(file, HistoryOrigin::Native, completed, state);
        }
        // Upgrade an existing ledger only when evidence is required, inside
        // the same transaction as the receipt. Older rows stay unchanged.
        self.connection.command(
            &format!("ALTER TABLE {HISTORY} ADD COLUMN IF NOT EXISTS statement_approvals TEXT"),
            state,
            "ALTER TABLE",
        )?;
        roles.assert_ledger_read_only(&mut self.connection, state)?;
        // One physical line per statement; ticket syntax excludes newlines,
        // and reasons come from a single line comment. The connection enforces
        // standard_conforming_strings; double apostrophes in the SQL literal.
        let evidence = approvals
            .iter()
            .map(|entry| {
                format!(
                    "{} {} {}: {}",
                    entry.statement,
                    entry.code,
                    entry.ticket,
                    entry.reason.replace('\'', "''")
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        self.connection.command(
            &format!("INSERT INTO {HISTORY} (version, checksum, origin, completed, statement_approvals) VALUES ({}, '{}', 'native', {completed}, '{evidence}')", file.version, file.checksum),
            state,
            "INSERT 0 1",
        )
    }

    pub(crate) fn insert_index_intent(
        &mut self,
        file: &MigrationFile,
        table_oid: u32,
        roles: &RuntimeRoles,
    ) -> Result<(), Error> {
        // The source digest binds schema/table/name/definition; the OID binds
        // the exact table incarnation. Keep that evidence atomic with intent.
        self.connection.command(
            &format!(
                "ALTER TABLE {HISTORY} ADD COLUMN IF NOT EXISTS concurrent_index_table_oid BIGINT"
            ),
            InTransaction,
            "ALTER TABLE",
        )?;
        roles.assert_ledger_read_only(&mut self.connection, InTransaction)?;
        self.connection.command(
            &format!("INSERT INTO {HISTORY} (version, checksum, origin, completed, concurrent_index_table_oid) VALUES ({}, '{}', 'native', false, {table_oid})", file.version, file.checksum),
            InTransaction,
            "INSERT 0 1",
        )
    }

    pub(crate) fn index_intent(&mut self, file: &MigrationFile) -> Result<u32, Error> {
        let unreadable =
            || Error::ConcurrentIndex("no exact concurrent CREATE intent; ledger unchanged");
        let result = self.connection.query(
            &format!("SELECT concurrent_index_table_oid FROM {HISTORY} WHERE version = {} AND checksum = '{}' AND origin = 'native' AND completed = false", file.version, file.checksum),
            InTransaction,
        ).map_err(|e| if e.sqlstate() == Some("42703") { unreadable() } else { e })?;
        match result.rows.as_slice() {
            [row] if result.tag == "SELECT 1" => match row.as_slice() {
                [Some(oid)] => crate::concurrent_index::decode_oid(oid),
                _ => Err(unreadable()),
            },
            _ => Err(unreadable()),
        }
    }

    pub(crate) fn index_intent_idle(&mut self, file: &MigrationFile) -> Result<Option<u32>, Error> {
        let result = match self.connection.query(
            &format!("SELECT concurrent_index_table_oid FROM {HISTORY} WHERE version = {} AND checksum = '{}' AND origin = 'native' AND completed = false", file.version, file.checksum),
            Idle,
        ) {
            Ok(result) => result,
            Err(e) if e.sqlstate() == Some("42703") => return Ok(None),
            Err(e) => return Err(e),
        };
        match result.rows.as_slice() {
            [row] if result.tag == "SELECT 1" => match row.as_slice() {
                [Some(oid)] => Ok(crate::concurrent_index::decode_oid(oid).ok()),
                _ => Ok(None),
            },
            _ => Ok(None),
        }
    }

    pub(crate) fn delete_aborted_index_intent(
        &mut self,
        file: &MigrationFile,
        table_oid: u32,
    ) -> Result<(), Error> {
        self.connection.command(
            &format!(
                "DELETE FROM {HISTORY} WHERE version = {} AND checksum = '{}' AND origin = 'native' AND completed = false AND concurrent_index_table_oid = {table_oid}",
                file.version, file.checksum,
            ),
            Idle,
            "DELETE 1",
        )
    }

    pub(crate) fn complete_revision(
        &mut self,
        file: &MigrationFile,
        state: TxStatus,
    ) -> Result<(), Error> {
        self.connection.command(
            &format!(
                "UPDATE {HISTORY} SET completed = true WHERE version = {} AND checksum = '{}' AND origin = 'native' AND completed = false",
                file.version, file.checksum,
            ),
            state,
            "UPDATE 1",
        )
    }

    pub(crate) fn finish<T>(mut self, result: Result<T, Error>) -> Result<T, Error> {
        match self.release() {
            Ok(()) => result,
            Err(cleanup) => Err(Error::WriterRelease {
                operation: result.err().map(Box::new),
                cleanup: Box::new(cleanup),
            }),
        }
    }

    fn release(&mut self) -> Result<(), Error> {
        let Some(token) = self.token.take() else {
            return Ok(());
        };
        let conn = &mut self.connection;
        match conn.status() {
            Some(Idle) => {}
            Some(TxStatus::InTransaction | TxStatus::Failed) => {
                conn.command("ROLLBACK", Idle, "ROLLBACK")?
            }
            // A timeout/disconnect may leave SQL executing server-side. Never
            // clear the claim from a different session or race that statement.
            None => {
                return Err(Error::Protocol(
                    "cannot release a writer on an unsynchronized session",
                ));
            }
        }
        conn.command(
            &format!("DELETE FROM {LOCK} WHERE slot = 1 AND owner = '{token}'"),
            Idle,
            "DELETE 1",
        )
    }
}

impl Drop for Writer<'_> {
    fn drop(&mut self) {
        // Normal returns report cleanup failure. Unwinding is best effort;
        // an unconfirmed claim is deliberately left for explicit recovery.
        let _ = self.release();
    }
}

fn bootstrap_claim(
    conn: &mut Connection<'_>,
    insert: &str,
    roles: &RuntimeRoles,
) -> Result<(), Error> {
    // Only publish bootstrap DDL if this same transaction wins the claim. A
    // losing writer must not change the catalog under the current owner.
    conn.command("BEGIN", InTransaction, "BEGIN")?;
    let result = (|| {
        // PostgreSQL checks database CREATE even for IF NOT EXISTS. A role
        // provisioning the table in an existing schema need not have that grant.
        if !schema_exists(conn, InTransaction)? {
            conn.command(
                &format!("CREATE SCHEMA IF NOT EXISTS {SCHEMA}"),
                InTransaction,
                "CREATE SCHEMA",
            )?;
        }
        conn.command(
            &format!(
                "CREATE TABLE IF NOT EXISTS {LOCK} (slot INTEGER PRIMARY KEY, owner TEXT NOT NULL)"
            ),
            InTransaction,
            "CREATE TABLE",
        )?;
        roles.assert_ledger_read_only(conn, InTransaction)?;
        conn.command(insert, InTransaction, "INSERT 0 1")?;
        conn.command("COMMIT", Idle, "COMMIT")
    })();
    if result.is_err() && matches!(conn.status(), Some(InTransaction | TxStatus::Failed)) {
        conn.command("ROLLBACK", Idle, "ROLLBACK")?;
    }
    result
}

// A missing reserved schema is a fresh database. `None` is an empty,
// preprovisioned schema the migrator owns and can create in: apply would
// bootstrap it. Any other schema without readable history, including one with
// only a writer claim table, may indicate interrupted bootstrap or damage.
pub(crate) fn read_existing_history(
    conn: &mut Connection<'_>,
) -> Result<Option<Vec<RecordedRevision>>, Error> {
    read_existing_history_with_versions(conn, VersionMode::Strict)
}

pub(crate) fn read_existing_history_with_versions(
    conn: &mut Connection<'_>,
    versions: VersionMode,
) -> Result<Option<Vec<RecordedRevision>>, Error> {
    if !schema_exists(conn, Idle)? {
        return Ok(Some(Vec::new()));
    }
    if history_exists(conn, Idle)? {
        return select_history(conn, Idle, versions).map(Some);
    }
    let empty = conn.query(
        &format!("SELECT pg_catalog.pg_has_role(current_user, n.nspowner, 'USAGE') AND pg_catalog.has_schema_privilege(n.oid, 'USAGE') AND pg_catalog.has_schema_privilege(n.oid, 'CREATE') AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class AS c WHERE c.relnamespace = n.oid) FROM pg_catalog.pg_namespace AS n WHERE n.nspname = '{SCHEMA}'"),
        Idle,
    )?;
    match empty.rows.as_slice() {
        [row]
            if empty.tag == "SELECT 1"
                && matches!(row.as_slice(), [Some(flag)] if flag == b"t") =>
        {
            Ok(None)
        }
        _ => Err(unreadable_history()),
    }
}

// First takeover may bootstrap a missing table, but only after it acquires
// the writer claim. Probing for a repeat takeover must never create it.
pub(crate) fn read_history_if_exists(
    conn: &mut Connection<'_>,
    state: TxStatus,
) -> Result<Vec<RecordedRevision>, Error> {
    read_history_if_exists_with_versions(conn, state, VersionMode::Strict)
}

pub(crate) fn read_history_if_exists_with_versions(
    conn: &mut Connection<'_>,
    state: TxStatus,
    versions: VersionMode,
) -> Result<Vec<RecordedRevision>, Error> {
    if !history_exists(conn, state)? {
        return Ok(Vec::new());
    }
    select_history(conn, state, versions)
}

fn schema_exists(conn: &mut Connection<'_>, state: TxStatus) -> Result<bool, Error> {
    let schemas = conn.query(
        &format!("SELECT nspname FROM pg_catalog.pg_namespace WHERE nspname = '{SCHEMA}'"),
        state,
    )?;
    match schemas.rows.as_slice() {
        [] if schemas.tag == "SELECT 0" => Ok(false),
        [row]
            if schemas.tag == "SELECT 1"
                && matches!(row.as_slice(), [Some(name)] if name == SCHEMA.as_bytes()) =>
        {
            Ok(true)
        }
        _ => Err(Error::InvalidLedger(
            "cannot establish metadata schema visibility",
        )),
    }
}

fn history_exists(conn: &mut Connection<'_>, state: TxStatus) -> Result<bool, Error> {
    let catalog = conn.query(
        &format!("SELECT c.relrowsecurity FROM pg_catalog.pg_class AS c JOIN pg_catalog.pg_namespace AS n ON c.relnamespace = n.oid WHERE n.nspname = '{SCHEMA}' AND c.relname = 'schema_migrations'"),
        state,
    )?;
    match catalog.rows.as_slice() {
        [] if catalog.tag == "SELECT 0" => Ok(false),
        [row]
            if catalog.tag == "SELECT 1"
                && matches!(row.as_slice(), [Some(flag)] if flag == b"f") =>
        {
            Ok(true)
        }
        _ => Err(unreadable_history()),
    }
}

pub(crate) fn unreadable_history() -> Error {
    Error::InvalidLedger("history table is missing or has unsafe visibility")
}

fn select_history(
    conn: &mut Connection<'_>,
    state: TxStatus,
    versions: VersionMode,
) -> Result<Vec<RecordedRevision>, Error> {
    let result = conn.query(
        &format!("SELECT version, checksum, origin, completed FROM {HISTORY}"),
        state,
    )?;
    if result.tag != format!("SELECT {}", result.rows.len()) {
        return Err(Error::InvalidLedger("history query did not complete"));
    }
    result
        .rows
        .into_iter()
        .map(|row| decode_revision(row, versions))
        .collect()
}

fn decode_revision(row: Row, versions: VersionMode) -> Result<RecordedRevision, Error> {
    let [Some(version), Some(checksum), Some(origin), Some(completed)] = row.as_slice() else {
        return Err(Error::InvalidLedger(
            "expected four non-null history fields",
        ));
    };
    let version = std::str::from_utf8(version)
        .ok()
        .filter(|s| !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<NonZeroU64>().ok())
        .filter(|v| versions.valid(*v))
        .ok_or(Error::InvalidLedger("invalid migration version"))?;
    let checksum = std::str::from_utf8(checksum)
        .ok()
        .and_then(|text| ContentHash::parse_hex(text).ok())
        .ok_or(Error::InvalidLedger("invalid checksum"))?;
    let origin = match origin.as_slice() {
        b"native" => HistoryOrigin::Native,
        b"atlas_takeover" => HistoryOrigin::AtlasTakeover,
        b"sqlx_takeover" => HistoryOrigin::SqlxTakeover,
        b"sha256_takeover" => HistoryOrigin::Sha256Takeover,
        _ => return Err(Error::InvalidLedger("unknown history origin")),
    };
    if versions.sequential(version)
        && !matches!(
            origin,
            HistoryOrigin::Native | HistoryOrigin::SqlxTakeover | HistoryOrigin::Sha256Takeover
        )
    {
        return Err(Error::InvalidLedger("invalid sequential migration origin"));
    }
    let completed = match completed.as_slice() {
        b"t" => true,
        b"f" => false,
        _ => return Err(Error::InvalidLedger("invalid completion flag")),
    };
    Ok(RecordedRevision {
        version,
        checksum,
        origin,
        completed,
    })
}

#[cfg(test)]
mod sequential_tests {
    use super::*;

    #[test]
    fn sequential_ledger_reads_are_scoped_to_native_and_sqlx() {
        let row = |origin: &[u8]| {
            vec![
                Some(b"51".to_vec()),
                Some(vec![b'1'; 64]),
                Some(origin.to_vec()),
                Some(b"t".to_vec()),
            ]
        };
        for origin in [b"native".as_slice(), b"sqlx_takeover", b"sha256_takeover"] {
            assert!(decode_revision(row(origin), VersionMode::Strict).is_err());
            assert_eq!(
                decode_revision(row(origin), VersionMode::LegacySqlx)
                    .unwrap()
                    .version
                    .get(),
                51
            );
        }
        assert!(decode_revision(row(b"atlas_takeover"), VersionMode::LegacySqlx).is_err());
    }
}
