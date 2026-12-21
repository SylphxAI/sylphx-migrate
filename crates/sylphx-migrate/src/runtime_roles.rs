//! Additive ACL reconciliation and scoped execution roles for PostgreSQL logins.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

use sylphx_pgwire::TxStatus::{self, InTransaction};

use crate::{
    LegacyTable, LiveMigrateError as Error, MigrationFile, filename::VersionMode, ledger::SCHEMA,
    legacy_sha256::EVIDENCE, pg_wire::Connection,
};

const STRICT_MIGRATOR_MSG: &str = "migrator connection must use a dedicated non-superuser login without database or non-public CREATE privileges";
const READ_ONLY_MIGRATOR_MSG: &str = "migrator connection is read-only (default_transaction_read_only = on or server is in recovery)";

fn validate_role_name(name: &str) -> Result<(), Error> {
    if !(2..=63).contains(&name.len())
        || !name.as_bytes()[0].is_ascii_lowercase()
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        || name.starts_with("pg_")
        || name.ends_with("_migrator")
        || name.ends_with("_desk_ro")
        || matches!(
            name,
            "postgres" | "streaming_replica" | "app" | "replicator" | "public"
        )
    {
        return Err(Error::RuntimeRoles(
            "invalid or reserved runtime role name; use 2–63 lowercase PostgreSQL identifier characters",
        ));
    }
    Ok(())
}

/// Validated version-to-role overrides (`SET LOCAL ROLE`) for legacy migrations
/// whose objects must be created/altered as a specific allowlisted application role.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ExecutionRoles(BTreeMap<NonZeroU64, String>);

impl ExecutionRoles {
    pub(crate) const EMPTY: Self = Self(BTreeMap::new());
    /// Parses `<version> <role>` entries (ignoring blank lines and `#` comments).
    /// Every declared role must satisfy runtime login naming rules and appear in
    /// `allowed_roles`.
    pub fn parse_manifest(
        manifest: &str,
        allowed_roles: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Result<Self, Error> {
        let mut allowed = BTreeSet::new();
        for role in allowed_roles {
            let name = role.as_ref();
            validate_role_name(name)?;
            allowed.insert(name.to_owned());
        }
        let mut entries = BTreeMap::new();
        for raw_line in manifest.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_ascii_whitespace();
            let (Some(ver_str), Some(role), None) = (parts.next(), parts.next(), parts.next())
            else {
                return Err(Error::RuntimeRoles(
                    "execution-role manifest lines must contain '<version> <role>'",
                ));
            };
            let version = VersionMode::Strict
                .parse(ver_str)
                .ok_or(Error::RuntimeRoles(
                    "execution-role manifest contains an invalid migration version",
                ))?;
            validate_role_name(role)?;
            if !allowed.contains(role) {
                return Err(Error::RuntimeRoles(
                    "execution-role manifest declares a role outside the allowlist",
                ));
            }
            if entries.insert(version, role.to_owned()).is_some() {
                return Err(Error::RuntimeRoles(
                    "execution-role manifest declares duplicate migration versions",
                ));
            }
        }
        Ok(Self(entries))
    }

    pub(crate) fn role_for(&self, version: NonZeroU64) -> Option<&str> {
        self.0.get(&version).map(String::as_str)
    }

    pub(crate) fn verify_pending(
        &self,
        conn: &mut Connection<'_>,
        state: TxStatus,
        pending: &[MigrationFile],
    ) -> Result<(), Error> {
        let mut needed: Vec<_> = pending
            .iter()
            .filter_map(|file| self.role_for(file.version))
            .collect();
        needed.sort_unstable();
        needed.dedup();
        verify_roles(
            conn,
            state,
            &needed,
            "pg_catalog.pg_has_role(current_user, r.oid, 'MEMBER')",
            "declared execution role must exist, be assumable by migrator, and lack elevated privileges",
        )
    }
}

pub(crate) fn verify_strict_migrator_session(
    conn: &mut Connection<'_>,
    state: TxStatus,
) -> Result<(), Error> {
    let result = conn.query(
        &format!(
            "SELECT NOT pg_catalog.pg_is_in_recovery()
                AND pg_catalog.current_setting('default_transaction_read_only') <> 'on',
                current_user = session_user
                AND NOT r.rolsuper AND NOT r.rolbypassrls
                AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolreplication
                AND NOT pg_catalog.has_database_privilege(pg_catalog.current_database(), 'CREATE')
                AND NOT EXISTS (
                    SELECT 1 FROM pg_catalog.pg_namespace n
                    WHERE n.nspname <> 'public'
                      AND CASE WHEN n.nspname = '{SCHEMA}' THEN n.nspowner <> r.oid
                               ELSE pg_catalog.has_schema_privilege(r.oid, n.oid, 'CREATE') END
                )
             FROM pg_catalog.pg_roles r WHERE r.rolname = current_user"
        ),
        state,
    )?;
    if result.tag == "SELECT 1"
        && let [row] = result.rows.as_slice()
    {
        match row.as_slice() {
            [Some(writable), Some(strict_ok)] if writable == b"t" && strict_ok == b"t" => Ok(()),
            [Some(writable), _] if writable != b"t" => {
                Err(Error::RuntimeRoles(READ_ONLY_MIGRATOR_MSG))
            }
            _ => Err(Error::RuntimeRoles(STRICT_MIGRATOR_MSG)),
        }
    } else {
        Err(Error::RuntimeRoles(STRICT_MIGRATOR_MSG))
    }
}

// The simple-query transport has no bind parameters. These values have
// already been restricted to an ASCII identifier grammar with no escapes.
fn literals(names: &[impl AsRef<str>]) -> String {
    names
        .iter()
        .map(|name| format!("'{}'", name.as_ref()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn verify_roles(
    conn: &mut Connection<'_>,
    state: TxStatus,
    names: &[impl AsRef<str>],
    requirement: &'static str,
    error: &'static str,
) -> Result<(), Error> {
    if names.is_empty() {
        return Ok(());
    }
    let candidates = literals(names);
    let result = conn.query(
        &format!(
            "SELECT r.rolname FROM pg_catalog.pg_roles r
                WHERE r.rolname IN ({candidates})
                  AND r.rolname <> current_user AND r.rolname <> session_user
                  AND {requirement}
                  AND NOT EXISTS (
                    SELECT 1 FROM pg_catalog.pg_roles elevated
                    WHERE (elevated.rolsuper OR elevated.rolbypassrls OR elevated.rolcreaterole
                           OR elevated.rolcreatedb OR elevated.rolreplication)
                      AND pg_catalog.pg_has_role(r.oid, elevated.oid, 'MEMBER')
                  )"
        ),
        state,
    )?;
    if result.tag != format!("SELECT {}", names.len())
        || result.rows.len() != names.len()
        || names.iter().any(|name| {
            let bytes = name.as_ref().as_bytes();
            !result
                .rows
                .iter()
                .any(|row| matches!(row.as_slice(), [Some(actual)] if actual == bytes))
        })
    {
        return Err(Error::RuntimeRoles(error));
    }
    Ok(())
}

/// Validated, sorted PostgreSQL login names for opt-in runtime grants.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RuntimeRoles(Vec<String>);

impl RuntimeRoles {
    pub(crate) const EMPTY: Self = Self(Vec::new());

    /// Checks the role count, name grammar, reservations, and uniqueness.
    /// Does not connect to the database or establish that the roles are safe grantees.
    pub fn new(roles: impl IntoIterator<Item = impl AsRef<str>>) -> Result<Self, Error> {
        let mut names = Vec::new();
        for role in roles {
            let name = role.as_ref();
            if names.len() == 16 {
                return Err(Error::RuntimeRoles(
                    "at most 16 runtime roles are supported",
                ));
            }
            validate_role_name(name)?;
            names.push(name.to_owned());
        }
        names.sort_unstable();
        if names.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Error::RuntimeRoles("runtime role names must be distinct"));
        }
        Ok(Self(names))
    }

    /// Returns the sorted, validated runtime role names.
    #[must_use]
    pub fn as_slice(&self) -> &[String] {
        &self.0
    }

    pub(crate) fn contains(&self, role: &str) -> bool {
        self.0.binary_search_by(|r| r.as_str().cmp(role)).is_ok()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn verify(&self, conn: &mut Connection<'_>, state: TxStatus) -> Result<(), Error> {
        verify_roles(conn, state, &self.0,
            "r.rolcanlogin
                  AND NOT pg_catalog.pg_has_role(r.oid, current_user, 'MEMBER')
                  AND NOT pg_catalog.has_database_privilege(r.oid, pg_catalog.current_database(), 'CREATE')
                  AND NOT pg_catalog.has_schema_privilege(r.oid, 'public', 'CREATE')",
            "runtime role must exist, allow login and lack elevated privileges, migrator membership or CREATE access",
        )
    }

    pub(crate) fn assert_ledger_read_only(
        &self,
        conn: &mut Connection<'_>,
        state: TxStatus,
    ) -> Result<(), Error> {
        if self.is_empty() {
            return Ok(());
        }
        let candidates = literals(&self.0);
        // Check the entire reserved namespace, including the writer claim and
        // optional takeover evidence. OID-based checks work even if a role
        // lacks schema USAGE, and absent tables need no special casing.
        let result = conn.query(
            &format!("SELECT EXISTS (
                SELECT 1 FROM pg_catalog.pg_roles r
                CROSS JOIN pg_catalog.pg_namespace n
                WHERE r.rolname IN ({candidates}) AND n.nspname = '{SCHEMA}'
                  AND (pg_catalog.pg_has_role(r.oid, n.nspowner, 'MEMBER')
                    OR pg_catalog.has_schema_privilege(r.oid, n.oid, 'CREATE')
                    OR EXISTS (
                      SELECT 1 FROM pg_catalog.pg_class c
                      WHERE c.relnamespace = n.oid AND c.relkind IN ('r', 'p')
                        AND (pg_catalog.pg_has_role(r.oid, c.relowner, 'MEMBER')
                          OR pg_catalog.has_table_privilege(r.oid, c.oid, 'INSERT, UPDATE, DELETE, TRUNCATE')
                          OR pg_catalog.has_any_column_privilege(r.oid, c.oid, 'INSERT, UPDATE'))
                    ))
            )"),
            state,
        )?;
        match result.rows.as_slice() {
            [row] if result.tag == "SELECT 1" => match row.as_slice() {
                [Some(value)] if value == b"f" => Ok(()),
                [Some(value)] if value == b"t" => Err(Error::RuntimeRoles(
                    "runtime role has write privileges on the migration ledger",
                )),
                _ => Err(Error::RuntimeRoles(
                    "cannot establish migration ledger privileges",
                )),
            },
            _ => Err(Error::RuntimeRoles(
                "cannot establish migration ledger privileges",
            )),
        }
    }

    pub(crate) fn verify_takeover_source(
        &self,
        conn: &mut Connection<'_>,
        state: TxStatus,
        imported: bool,
    ) -> Result<Option<u32>, Error> {
        if self.is_empty() || !imported {
            return Ok(None);
        }
        // Every imported receipt carries the same explicit source identity.
        // A missing, renamed, replaced or ambiguous source refuses reconciliation.
        let result = conn.query(
            &format!(
                "SELECT DISTINCT e.source_schema, e.source_table, e.source_oid, c.oid
                FROM {EVIDENCE} e
                LEFT JOIN pg_catalog.pg_namespace n ON n.nspname::text = e.source_schema
                LEFT JOIN pg_catalog.pg_class c ON c.oid = e.source_oid
                    AND c.relnamespace = n.oid AND c.relname::text = e.source_table
                    AND c.relkind = 'r'"
            ),
            state,
        )?;
        let invalid =
            || Error::InvalidLedger("cannot establish recorded SHA-256 takeover source identity");
        let [row] = result.rows.as_slice() else {
            return Err(invalid());
        };
        let [
            Some(schema),
            Some(table),
            Some(recorded_oid),
            Some(actual_oid),
        ] = row.as_slice()
        else {
            return Err(invalid());
        };
        if result.tag != "SELECT 1" || recorded_oid != actual_oid {
            return Err(invalid());
        }
        let schema = std::str::from_utf8(schema).map_err(|_| invalid())?;
        let table = std::str::from_utf8(table).map_err(|_| invalid())?;
        LegacyTable::new(schema, table).map_err(|_| invalid())?;
        let oid = std::str::from_utf8(actual_oid)
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|oid| *oid != 0)
            .ok_or(Error::InvalidLedger("invalid recorded takeover OID"))?;
        Ok(Some(oid))
    }

    pub(crate) fn verify_transaction(
        &self,
        conn: &mut Connection<'_>,
        imported: bool,
    ) -> Result<Option<u32>, Error> {
        self.verify(conn, InTransaction)?;
        self.assert_ledger_read_only(conn, InTransaction)?;
        self.verify_takeover_source(conn, InTransaction, imported)
    }

    pub(crate) fn sync_with_mode(
        &self,
        conn: &mut Connection<'_>,
        imported: bool,
        explicit_runtime_acl: bool,
    ) -> Result<(), Error> {
        if self.is_empty() {
            return Ok(());
        }
        // Restrict overload deparsing to the catalog search path so types in
        // other schemas are qualified. All subsequent receipt SQL is qualified.
        conn.command("SET LOCAL search_path = pg_catalog", InTransaction, "SET")?;
        let source_oid = self.verify_transaction(conn, imported)?.unwrap_or(0);
        if explicit_runtime_acl {
            return self.assert_ledger_read_only(conn, InTransaction);
        }
        let grants = conn.query(
            &format!(
                "SELECT CASE WHEN c.relkind = 'S' THEN 'GRANT USAGE, SELECT ON SEQUENCE public.'
                         ELSE 'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.' END
                      || pg_catalog.quote_ident(c.relname)
               FROM pg_catalog.pg_class c
               JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
               JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
              WHERE n.nspname = 'public' AND r.rolname = current_user
                AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
                AND c.relname NOT IN ('_sqlx_migrations', 'atlas_schema_revisions')
                AND c.oid <> {source_oid}::pg_catalog.oid
             UNION ALL
             SELECT CASE WHEN p.prokind = 'p' THEN 'GRANT EXECUTE ON PROCEDURE public.'
                         ELSE 'GRANT EXECUTE ON FUNCTION public.' END
                      || pg_catalog.quote_ident(p.proname) || '('
                      || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')'
               FROM pg_catalog.pg_proc p
               JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
               JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
              WHERE n.nspname = 'public' AND r.rolname = current_user
                AND NOT p.prosecdef AND p.prokind IN ('f', 'p')
              ORDER BY 1"
            ),
            InTransaction,
        )?;
        if grants.tag != format!("SELECT {}", grants.rows.len()) {
            return Err(Error::RuntimeRoles("cannot establish grant targets"));
        }
        let grantees = self
            .0
            .iter()
            .map(|name| format!("\"{name}\""))
            .collect::<Vec<_>>()
            .join(", ");
        for row in &grants.rows {
            let [Some(grant)] = row.as_slice() else {
                return Err(Error::RuntimeRoles("invalid catalog grant target"));
            };
            let grant = std::str::from_utf8(grant)
                .map_err(|_| Error::RuntimeRoles("invalid catalog grant target"))?;
            conn.command(&format!("{grant} TO {grantees}"), InTransaction, "GRANT")?;
        }
        self.assert_ledger_read_only(conn, InTransaction)
    }
}
