use std::{num::NonZeroU64, thread, time::Duration};

use sylphx_pgwire::TxStatus::{self, Idle, InTransaction};

use crate::{
    ContentHash, HistoryOrigin, LiveMigrateError as Error, MigrationFile, RecordedRevision,
    RuntimeRoles,
    admission::StatementApproval,
    filename::VersionMode,
    legacy_sha256::EVIDENCE,
    pg_wire::{Connection, EngineFlavor, Row, random_id},
};

// Explicit qualification keeps role search_path defaults and temporary objects
// from splitting lock ownership or hiding history. These names are reserved.
pub(crate) const SCHEMA: &str = "_sylphx_migrate";
const LOCK: &str = "_sylphx_migrate.writer_claim";
pub(crate) const HISTORY: &str = "_sylphx_migrate.schema_migrations";

// Session-scoped PostgreSQL advisory lock key ("DATA_MIGR" in ASCII).
// PostgreSQL releases this lock automatically if the migrator process crashes
// or disconnects, allowing a subsequent deploy to atomically reclaim any stale
// `writer_claim` row whose recorded backend is absent from `pg_stat_activity`.
const ADVISORY_LOCK_KEY: i64 = 0x4441_5441_4D49_4752;

// Both servers enforce the primary key atomically. The token scopes deletion
// to our own confirmed claim. On stock PostgreSQL, a session-scoped advisory
// lock plus `(backend_pid, backend_start)` provenance allows crash-safe
// reclamation when the prior backend is proven gone and no index build runs.
pub(crate) struct Writer<'a> {
    pub(crate) connection: Connection<'a>,
    token: Option<String>,
    advisory_lock: bool,
}

pub(crate) fn approval_text(approvals: &[StatementApproval]) -> String {
    approvals
        .iter()
        .map(|a| format!("{} {} {}: {}", a.statement, a.code, a.ticket, a.reason))
        .collect::<Vec<_>>()
        .join("\n")
}

impl<'a> Writer<'a> {
    pub(crate) fn acquire(conn: Connection<'a>) -> Result<Self, Error> {
        Self::acquire_with_roles(conn, &RuntimeRoles::default())
    }

    pub(crate) fn acquire_with_roles(
        mut conn: Connection<'a>,
        roles: &RuntimeRoles,
    ) -> Result<Self, Error> {
        if conn.detect_flavor(Idle)? == EngineFlavor::StockPostgres {
            return acquire_stock_postgres(conn, roles);
        }
        const RETRIES: usize = 4;
        let token = random_id()?;
        let insert = format!("INSERT INTO {LOCK} (slot, owner) VALUES (1, '{token}')");
        for attempt in 0..=RETRIES {
            let mut claim = conn.command(&insert, Idle, "INSERT 0 1");
            let bootstrap = claim.as_ref().is_err_and(|e| {
                matches!(e.sqlstate(), Some("42P01" | "3F000")) && conn.status() == Some(Idle)
            });
            if bootstrap {
                claim = bootstrap_claim(&mut conn, &insert, roles, false);
            }
            match claim {
                Ok(()) => {
                    return Ok(Self {
                        connection: conn,
                        token: Some(token),
                        advisory_lock: false,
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
            HistoryOrigin::DrizzleTakeover => "drizzle_takeover",
            HistoryOrigin::PrismaTakeover => "prisma_takeover",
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
        let evidence = approval_text(approvals).replace('\'', "''");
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
        let sql = format!(
            "DELETE FROM {HISTORY} WHERE version = {} AND checksum = '{}' AND origin = 'native' AND completed = false AND concurrent_index_table_oid = {table_oid}",
            file.version, file.checksum,
        );
        match self.connection.command(&sql, Idle, "DELETE 1") {
            Ok(()) => Ok(()),
            // Existing databases taken over by older releases may still have a
            // redundant FK from SELECT-only `_sylphx_migrate.sha256_takeover_evidence`
            // to `{HISTORY}`, which makes PostgreSQL's RI delete trigger fail
            // with 42501 for non-superuser migrators. If current_user owns the
            // evidence table, drop ONLY that redundant FK (preserving its
            // read-only ACL) and retry the exact DELETE.
            Err(Error::Database(err))
                if err.sqlstate() == "42501"
                    && err.evidence_ri
                    && self.connection.status() == Some(Idle) =>
            {
                let mut stage = "engine";
                match repair_evidence_fk(&mut self.connection, &sql, file.version, &mut stage) {
                    Ok(true) => Ok(()),
                    Ok(false) => Err(Error::Database(err)),
                    Err(failure) => Err(err.repair_failed(stage, failure)),
                }
            }
            Err(err) => Err(err),
        }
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
            if self.advisory_lock && self.connection.status() == Some(Idle) {
                self.advisory_lock = false;
                let _ = unlock_advisory(&mut self.connection);
            }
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
                self.advisory_lock = false;
                return Err(Error::Protocol(
                    "cannot release a writer on an unsynchronized session",
                ));
            }
        }
        let delete_res = conn.command(
            &format!("DELETE FROM {LOCK} WHERE slot = 1 AND owner = '{token}'"),
            Idle,
            "DELETE 1",
        );
        if self.advisory_lock && conn.status() == Some(Idle) {
            self.advisory_lock = false;
            let unlock_res = unlock_advisory(conn);
            delete_res?;
            return unlock_res;
        }
        delete_res
    }
}

impl Drop for Writer<'_> {
    fn drop(&mut self) {
        // Normal returns report cleanup failure. Unwinding is best effort;
        // an unconfirmed claim is deliberately left for explicit recovery.
        let _ = self.release();
    }
}

fn acquire_stock_postgres<'a>(
    mut conn: Connection<'a>,
    roles: &RuntimeRoles,
) -> Result<Writer<'a>, Error> {
    let lock_res = conn.query(
        &format!("SELECT pg_catalog.pg_try_advisory_lock({ADVISORY_LOCK_KEY}::pg_catalog.int8)"),
        Idle,
    )?;
    match lock_res.rows.as_slice() {
        [row]
            if lock_res.tag == "SELECT 1"
                && matches!(row.as_slice(), [Some(flag)] if flag == b"t") => {}
        [row]
            if lock_res.tag == "SELECT 1"
                && matches!(row.as_slice(), [Some(flag)] if flag == b"f") =>
        {
            return Err(Error::WriterLockContention);
        }
        _ => return Err(Error::Protocol("cannot acquire migration advisory lock")),
    }

    let claim_result = acquire_stock_postgres_claim(&mut conn, roles);
    match claim_result {
        Ok(token) => Ok(Writer {
            connection: conn,
            token: Some(token),
            advisory_lock: true,
        }),
        Err(err) => {
            if conn.status() == Some(Idle) {
                let _ = unlock_advisory(&mut conn);
            }
            Err(err)
        }
    }
}

fn acquire_stock_postgres_claim(
    conn: &mut Connection<'_>,
    roles: &RuntimeRoles,
) -> Result<String, Error> {
    let token = random_id()?;
    let insert = format!(
        "INSERT INTO {LOCK} (slot, owner, backend_pid, backend_start, acquired_at) \
         SELECT 1, '{token}', pg_catalog.pg_backend_pid(), a.backend_start, pg_catalog.clock_timestamp() \
           FROM pg_catalog.pg_stat_activity AS a \
          WHERE a.pid = pg_catalog.pg_backend_pid()"
    );
    let mut claim = conn.command(&insert, Idle, "INSERT 0 1");
    if claim.as_ref().is_err_and(|e| {
        matches!(e.sqlstate(), Some("42P01" | "3F000")) && conn.status() == Some(Idle)
    }) {
        claim = bootstrap_claim(conn, &insert, roles, true);
    } else if claim
        .as_ref()
        .is_err_and(|e| e.sqlstate() == Some("42703") && conn.status() == Some(Idle))
    {
        upgrade_writer_claim_columns(conn, roles)?;
        claim = conn.command(&insert, Idle, "INSERT 0 1");
    }

    match claim {
        Ok(()) => Ok(token),
        Err(e) if e.sqlstate() == Some("23505") && conn.status() == Some(Idle) => {
            // We hold the session-scoped advisory lock; atomically reclaim the
            // singleton row ONLY if its recorded `(backend_pid, backend_start)`
            // is present, no matching live backend exists in `pg_stat_activity`
            // (failing closed if another role's `backend_start` is masked NULL),
            // and no concurrent index build is active in this database.
            let reclaim = conn.query(
                &format!(
                    "UPDATE {LOCK} AS w \
                        SET owner = '{token}', \
                            backend_pid = pg_catalog.pg_backend_pid(), \
                            backend_start = me.backend_start, \
                            acquired_at = pg_catalog.clock_timestamp() \
                       FROM ( \
                           SELECT backend_start \
                             FROM pg_catalog.pg_stat_activity \
                            WHERE pid = pg_catalog.pg_backend_pid() \
                       ) AS me \
                      WHERE w.slot = 1 \
                        AND w.backend_pid IS NOT NULL \
                        AND w.backend_start IS NOT NULL \
                        AND NOT EXISTS ( \
                            SELECT 1 \
                              FROM pg_catalog.pg_stat_activity AS a \
                             WHERE a.pid = w.backend_pid \
                               AND (a.backend_start IS NULL OR a.backend_start = w.backend_start) \
                        ) \
                        AND NOT EXISTS ( \
                            SELECT 1 \
                              FROM pg_catalog.pg_stat_progress_create_index AS p \
                             WHERE p.datname = pg_catalog.current_database() \
                        )"
                ),
                Idle,
            )?;
            if reclaim.tag == "UPDATE 1" {
                Ok(token)
            } else if reclaim.tag == "UPDATE 0" {
                Err(Error::WriterLockContention)
            } else {
                Err(Error::Protocol("unexpected writer claim reclaim response"))
            }
        }
        Err(e) if matches!(e.sqlstate(), Some("23505" | "55P03")) => {
            Err(Error::WriterLockContention)
        }
        Err(e) => Err(e),
    }
}

fn upgrade_writer_claim_columns(
    conn: &mut Connection<'_>,
    roles: &RuntimeRoles,
) -> Result<(), Error> {
    conn.command("BEGIN", InTransaction, "BEGIN")?;
    let res = (|| {
        conn.command(
            &format!(
                "ALTER TABLE {LOCK} \
                 ADD COLUMN IF NOT EXISTS backend_pid INTEGER, \
                 ADD COLUMN IF NOT EXISTS backend_start TIMESTAMPTZ, \
                 ADD COLUMN IF NOT EXISTS acquired_at TIMESTAMPTZ"
            ),
            InTransaction,
            "ALTER TABLE",
        )?;
        roles.assert_ledger_read_only(conn, InTransaction)?;
        conn.command("COMMIT", Idle, "COMMIT")
    })();
    if res.is_err() && matches!(conn.status(), Some(InTransaction | TxStatus::Failed)) {
        conn.command("ROLLBACK", Idle, "ROLLBACK")?;
    }
    res
}

fn unlock_advisory(conn: &mut Connection<'_>) -> Result<(), Error> {
    let res = conn.query(
        &format!("SELECT pg_catalog.pg_advisory_unlock({ADVISORY_LOCK_KEY}::pg_catalog.int8)"),
        Idle,
    )?;
    if res.tag == "SELECT 1"
        && matches!(res.rows.as_slice(), [row] if matches!(row.as_slice(), [Some(flag)] if flag == b"t"))
    {
        Ok(())
    } else {
        Err(Error::Protocol("cannot release migration advisory lock"))
    }
}

// Keep the DDL and the guarded DELETE atomic. Never infer ownership from
// membership, or drop a custom constraint just because it references history.
fn repair_evidence_fk(
    conn: &mut Connection<'_>,
    delete: &str,
    version: NonZeroU64,
    stage: &mut &'static str,
) -> Result<bool, Error> {
    if conn.detect_flavor(Idle)? != EngineFlavor::StockPostgres {
        return Ok(false);
    }
    *stage = "lock";
    conn.command(
        "BEGIN ISOLATION LEVEL READ COMMITTED",
        InTransaction,
        "BEGIN",
    )?;
    conn.command("SET LOCAL lock_timeout = '1s'", InTransaction, "SET")?;
    conn.command(
        &format!("LOCK TABLE ONLY {HISTORY} IN ACCESS EXCLUSIVE MODE"),
        InTransaction,
        "LOCK TABLE",
    )?;
    // SELECT-only evidence permits ACCESS SHARE, not ACCESS EXCLUSIVE.
    // Pin its identity against concurrent rename/replacement until ALTER.
    conn.command(
        &format!("LOCK TABLE ONLY {EVIDENCE} IN ACCESS SHARE MODE"),
        InTransaction,
        "LOCK TABLE",
    )?;
    *stage = "eligibility";
    let found = conn.query(&format!(
        "SELECT 1 FROM pg_catalog.pg_constraint con
         JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
         WHERE con.conrelid = '{EVIDENCE}'::pg_catalog.regclass
           AND con.confrelid = '{HISTORY}'::pg_catalog.regclass
           AND con.conname = 'sha256_takeover_evidence_version_fkey'
           AND con.contype = 'f' AND con.convalidated AND NOT con.condeferrable
           AND con.confupdtype = 'a' AND con.confdeltype = 'a' AND con.confmatchtype = 's'
           AND con.conkey = ARRAY[(SELECT attnum FROM pg_catalog.pg_attribute WHERE attrelid=con.conrelid AND attname='version')]
           AND con.confkey = ARRAY[(SELECT attnum FROM pg_catalog.pg_attribute WHERE attrelid=con.confrelid AND attname='version')]
           AND c.relowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)
           AND c.relkind='r' AND NOT c.relrowsecurity AND NOT c.relhassubclass
           AND pg_catalog.has_table_privilege(c.oid, 'SELECT')
           AND NOT pg_catalog.has_table_privilege(c.oid, 'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
           AND CASE WHEN pg_catalog.current_setting('server_version_num')::integer >= 170000
                    THEN NOT pg_catalog.has_table_privilege(c.oid, 'MAINTAIN') ELSE true END
           AND NOT pg_catalog.has_any_column_privilege(c.oid, 'INSERT,UPDATE,REFERENCES')
           AND pg_catalog.has_table_privilege(con.confrelid, 'DELETE')"
    ), InTransaction)?;
    if found.rows.len() != 1 {
        conn.command("ROLLBACK", Idle, "ROLLBACK")?;
        return Ok(false);
    }
    *stage = "drop legacy constraint";
    conn.command(
        &format!(
            "ALTER TABLE ONLY {EVIDENCE} DROP CONSTRAINT sha256_takeover_evidence_version_fkey"
        ),
        InTransaction,
        "ALTER TABLE",
    )?;
    // ALTER now holds ACCESS EXCLUSIVE. Check after the upgrade, with a fresh
    // snapshot, so no concurrent evidence writer can slip past this check.
    *stage = "dependent evidence";
    if !conn
        .query(
            &format!("SELECT 1 FROM ONLY {EVIDENCE} WHERE version={version}"),
            InTransaction,
        )?
        .rows
        .is_empty()
    {
        conn.command("ROLLBACK", Idle, "ROLLBACK")?;
        return Ok(false);
    }
    *stage = "guarded delete";
    let result = conn.query(delete, InTransaction)?;
    if result.tag != "DELETE 1" || !result.rows.is_empty() {
        conn.command("ROLLBACK", Idle, "ROLLBACK")?;
        return Err(Error::Protocol("expected one aborted index intent"));
    }
    // A user trigger on history can run in our own transaction, even though
    // other sessions cannot write evidence while the ALTER lock is held.
    *stage = "verify cleanup";
    conn.command(
        "SET CONSTRAINTS ALL IMMEDIATE",
        InTransaction,
        "SET CONSTRAINTS",
    )?;
    if !conn.query(&format!("SELECT 1 FROM ONLY {EVIDENCE} WHERE version={version} UNION ALL SELECT 1 FROM ONLY {HISTORY} WHERE version={version}"), InTransaction)?.rows.is_empty() {
        conn.command("ROLLBACK", Idle, "ROLLBACK")?;
        return Ok(false);
    }
    *stage = "commit";
    conn.command("COMMIT", Idle, "COMMIT")?;
    Ok(true)
}

fn bootstrap_claim(
    conn: &mut Connection<'_>,
    insert: &str,
    roles: &RuntimeRoles,
    with_backend_columns: bool,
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
        let table_ddl = if with_backend_columns {
            format!(
                "CREATE TABLE IF NOT EXISTS {LOCK} (slot INTEGER PRIMARY KEY, owner TEXT NOT NULL, backend_pid INTEGER, backend_start TIMESTAMPTZ, acquired_at TIMESTAMPTZ)"
            )
        } else {
            format!(
                "CREATE TABLE IF NOT EXISTS {LOCK} (slot INTEGER PRIMARY KEY, owner TEXT NOT NULL)"
            )
        };
        conn.command(&table_ddl, InTransaction, "CREATE TABLE")?;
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
    if history_exists(conn, Idle)? {
        return select_history(conn, Idle, versions).map(Some);
    }
    if !schema_exists(conn, Idle)? {
        return Ok(Some(Vec::new()));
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

pub(crate) fn history_exists(conn: &mut Connection<'_>, state: TxStatus) -> Result<bool, Error> {
    let exists = native_exists(conn, state)?;
    if !exists {
        crate::data_migrate::refuse_legacy(conn, state)?;
    }
    Ok(exists)
}

pub(crate) fn native_exists(conn: &mut Connection<'_>, state: TxStatus) -> Result<bool, Error> {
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

pub(crate) fn decode_revision(row: Row, versions: VersionMode) -> Result<RecordedRevision, Error> {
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
        b"drizzle_takeover" => HistoryOrigin::DrizzleTakeover,
        b"prisma_takeover" => HistoryOrigin::PrismaTakeover,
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
mod tests;
