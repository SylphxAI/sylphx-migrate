//! Exact catalog proof for the supported standalone CREATE INDEX subset.
use std::num::NonZeroU64;

use sylphx_pgwire::TxStatus::{Idle, InTransaction};
use sylphx_sql::{
    Statement,
    ast_ddl::{CreateIndex, Ddl},
    ast_expr::Expr,
    lexer::tokenize,
    parse_sql,
    token::TokenKind,
};

use crate::{
    DatabaseDialect, LiveMigrateError as Error, MigrationFile, PlanningError, PostgresDialect,
    pg_wire::{Connection, EngineFlavor},
};

pub(crate) const MAX_QUALIFIED_LOCK_TIMEOUT_MS: u64 = 3_000;
pub(crate) const MAX_QUALIFIED_STATEMENT_TIMEOUT_MS: u64 = 900_000;
pub(crate) const CONCURRENT_DECL_RULE: &str = "MIG107: concurrent-index-v1 declaration must match a single unguarded B-tree CREATE INDEX CONCURRENTLY with valid timeout bounds";

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConcurrentIndexDeclaration {
    pub(crate) schema: String,
    pub(crate) table: String,
    pub(crate) index: String,
    pub(crate) columns: Vec<String>,
    pub(crate) where_null: Option<String>,
    pub(crate) lock_timeout_ms: u64,
    pub(crate) statement_timeout_ms: u64,
}

pub(crate) struct ConcurrentIndex {
    schema: String,
    table: String,
    explicit_schema: bool,
    name: String,
    unique: bool,
    keys: Vec<String>,
    predicate: Option<(String, bool)>,
}

fn identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn ident(name: &str) -> String {
    // Only validated ASCII identifier characters reach this formatter.
    format!(r#""{name}""#)
}

fn column(expr: &Expr) -> Option<&str> {
    if let Expr::Name(names) = expr
        && let [name] = names.as_slice()
        && identifier(name)
    {
        Some(name)
    } else {
        None
    }
}

// Detection for the read-only preflight. Completed SQL is never subject to
// re-admission; this only decides whether to look up the pending release.
pub(crate) fn might_create(files: &[MigrationFile]) -> bool {
    files.iter().any(|file| {
        file.sql
            .as_bytes()
            .windows(b"concurrently".len())
            .any(|word| word.eq_ignore_ascii_case(b"concurrently"))
            && parse_sql(&file.sql).is_ok_and(|statements| {
                statements.iter().any(|s| {
                    matches!(s, Statement::Ddl(ddl)
                    if matches!(ddl.as_ref(), Ddl::Index(index) if index.concurrently))
                })
            })
    })
}

impl ConcurrentIndex {
    pub(crate) fn from_ast(index: &CreateIndex) -> Option<Self> {
        let (schema, table, explicit_schema) = match index.table.as_slice() {
            [table] => ("public", table.as_str(), false),
            [schema, table] => (schema.as_str(), table.as_str(), true),
            _ => return None,
        };
        let name = index.name.as_deref()?;
        if index.if_not_exists
            || index.only
            || index.method.as_deref().is_some_and(|m| m != "btree")
            || !index.include.is_empty()
            || index.keys.is_empty()
            || ![schema, table, name].into_iter().all(identifier)
            || schema.starts_with("pg_")
            || schema == "information_schema"
        {
            return None;
        }
        let keys = index
            .keys
            .iter()
            .map(|key| {
                if key.descending.is_some() || key.nulls_first.is_some() {
                    return None;
                }
                Some(column(&key.expr)?.to_owned())
            })
            .collect::<Option<Vec<_>>>()?;
        let predicate = match &index.filter {
            None => None,
            Some(Expr::Is(expr, not_null, "NULL")) => Some((column(expr)?.to_owned(), *not_null)),
            _ => return None,
        };
        Some(Self {
            schema: schema.into(),
            table: table.into(),
            explicit_schema,
            name: name.into(),
            unique: index.unique,
            keys,
            predicate,
        })
    }

    pub(crate) fn is_null_predicate(&self) -> bool {
        matches!(self.predicate, Some((_, false)))
    }

    pub(crate) fn matches_declaration(&self, decl: &ConcurrentIndexDeclaration) -> bool {
        if self.unique
            || self.schema != decl.schema
            || self.table != decl.table
            || self.name != decl.index
            || self.keys != decl.columns
        {
            return false;
        }
        match (&decl.where_null, &self.predicate) {
            (None, None) => true,
            (Some(expected), Some((actual, false))) => expected == actual,
            _ => false,
        }
    }

    fn expected_definition(&self, flavor: EngineFlavor) -> String {
        // pg_get_indexdef omits CONCURRENTLY and qualifies the table. Stock
        // PostgreSQL uses forced quoting; native datad quotes only as needed.
        let quote = |name: &str| match flavor {
            EngineFlavor::StockPostgres => ident(name),
            EngineFlavor::NativeDatad => PostgresDialect.quote_ident(name),
        };
        let unique = if self.unique { "UNIQUE " } else { "" };
        let keys = self
            .keys
            .iter()
            .map(|k| quote(k))
            .collect::<Vec<_>>()
            .join(", ");
        let predicate = match &self.predicate {
            None => String::new(),
            Some((col, true)) => format!(" WHERE ({} IS NOT NULL)", quote(col)),
            Some((col, false)) => format!(" WHERE ({} IS NULL)", quote(col)),
        };
        format!(
            "CREATE {unique}INDEX {} ON {}.{} USING {} ({keys}){predicate}",
            quote(&self.name),
            quote(&self.schema),
            quote(&self.table),
            quote("btree"),
        )
    }

    pub(crate) fn require_catalog(conn: &mut Connection<'_>) -> Result<(), Error> {
        match conn.detect_flavor(Idle)? {
            EngineFlavor::NativeDatad => {
                let result = conn.query(
                    "SELECT pg_catalog.pg_get_indexdef(0::pg_catalog.oid) IS NULL,
                            EXISTS (
                                SELECT 1
                                  FROM pg_catalog.pg_index i
                                  JOIN pg_catalog.pg_class t ON t.oid = i.indrelid
                                 WHERE t.oid = pg_catalog.to_regclass('pg_catalog.pg_class')
                                   AND t.reltablespace = 0
                                   AND i.indisvalid
                                   AND i.indisready
                                   AND i.indislive
                            )",
                    Idle,
                );
                match result {
                    Ok(result)
                        if result.tag == "SELECT 1"
                            && matches!(result.rows.as_slice(), [row]
                        if matches!(row.as_slice(), [Some(null_null), Some(has_idx)]
                            if null_null == b"t" && has_idx == b"t")) =>
                    {
                        Ok(())
                    }
                    Err(error) if error.sqlstate().is_none() => Err(error),
                    _ => Err(Error::ConcurrentIndex(
                        "required PostgreSQL index catalog is unavailable",
                    )),
                }
            }
            EngineFlavor::StockPostgres => {
                // Read a known catalog index rather than LIMIT 0: PostgreSQL must
                // actually evaluate the required function and enforce EXECUTE access.
                let result = conn.query(
                    "SELECT i.indisvalid, i.indisready, i.indislive,
                            pg_catalog.pg_get_indexdef(c.oid)
                       FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid
                      WHERE c.oid = pg_catalog.to_regclass('pg_catalog.pg_class_oid_index')
                        AND c.reltablespace = 0",
                    Idle,
                );
                match result {
                    Ok(result)
                        if result.tag == "SELECT 1"
                            && matches!(result.rows.as_slice(), [row]
                        if matches!(row.as_slice(), [Some(valid), Some(ready), Some(live), Some(def)]
                            if valid == b"t" && ready == b"t" && live == b"t" && !def.is_empty())) =>
                    {
                        let settings = conn.query("SHOW default_tablespace", Idle)?;
                        if settings.tag == "SHOW"
                            && matches!(settings.rows.as_slice(), [row]
                            if matches!(row.as_slice(), [Some(value)] if value.is_empty()))
                        {
                            Ok(())
                        } else {
                            Err(Error::ConcurrentIndex(
                                "require the default database tablespace",
                            ))
                        }
                    }
                    Err(error) if error.sqlstate().is_none() => Err(error),
                    _ => Err(Error::ConcurrentIndex(
                        "required PostgreSQL index catalog is unavailable",
                    )),
                }
            }
        }
    }

    fn qualified_table(&self) -> String {
        format!("{}.{}", ident(&self.schema), ident(&self.table))
    }

    pub(crate) fn qualified_name(&self) -> String {
        format!("{}.{}", ident(&self.schema), ident(&self.name))
    }

    /// Returns true if the target table still has the recorded OID and has no
    /// invalid indexes left behind (proving an orphaned intent never built one).
    pub(crate) fn target_has_no_invalid_indexes(
        &self,
        conn: &mut Connection<'_>,
        table_oid: u32,
    ) -> Result<bool, Error> {
        let result = conn.query(
            &format!(
                "SELECT EXISTS (
                    SELECT 1 FROM pg_catalog.pg_class t
                    JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
                    WHERE t.oid = {table_oid} AND n.nspname = '{}' AND t.relname = '{}'
                      AND t.relkind = 'r' AND t.relpersistence = 'p'
                 ),
                 EXISTS (
                    SELECT 1 FROM pg_catalog.pg_index i
                    WHERE i.indrelid = {table_oid} AND NOT i.indisvalid
                 )",
                self.schema, self.table
            ),
            Idle,
        )?;
        Ok(matches!(
            result.rows.as_slice(),
            [row] if result.tag == "SELECT 1" && matches!(row.as_slice(), [Some(exists), Some(has_invalid)] if exists == b"t" && has_invalid == b"f")
        ))
    }

    /// Safely drops a proven-invalid shell index concurrently without blocking writes.
    pub(crate) fn drop_invalid_concurrently(
        &self,
        conn: &mut Connection<'_>,
        exec_role: Option<&str>,
    ) -> Result<(), Error> {
        if let Some(exec_role) = exec_role {
            conn.command(&format!(r#"SET ROLE "{exec_role}""#), Idle, "SET")?;
        }
        let drop_res = conn.command(
            &format!(
                "DROP INDEX CONCURRENTLY IF EXISTS {}",
                self.qualified_name()
            ),
            Idle,
            "DROP INDEX",
        );
        if exec_role.is_some() && conn.status() == Some(Idle) {
            let _ = conn.command("RESET ROLE", Idle, "RESET");
        }
        drop_res
    }

    /// Bounded Phase-1 lock preflight (`SHARE UPDATE EXCLUSIVE`, compatible with
    /// reads and writes) executed inside the pre-intent transaction under
    /// `lock_timeout`. Fails fast with `55P03` when competing DDL holds an
    /// incompatible table lock before writing any intent row or starting a scan.
    pub(crate) fn probe_table_lock(
        &self,
        conn: &mut Connection<'_>,
        exec_role: Option<&str>,
    ) -> Result<(), Error> {
        if let Some(exec_role) = exec_role {
            conn.command(
                &format!(r#"SET LOCAL ROLE "{exec_role}""#),
                InTransaction,
                "SET",
            )?;
        }
        let res = conn.command(
            &format!(
                "LOCK TABLE {} IN SHARE UPDATE EXCLUSIVE MODE",
                self.qualified_table()
            ),
            InTransaction,
            "LOCK TABLE",
        );
        if exec_role.is_some() && conn.status() == Some(InTransaction) {
            conn.command("RESET ROLE", InTransaction, "RESET")?;
        }
        res
    }

    // Requires an ordinary persistent table in the chosen schema. For an
    // unqualified source name, prove the server's resolution (including its
    // implicit pg_catalog lookup) agrees with the release's public search path.
    pub(crate) fn target_before_create(&self, conn: &mut Connection<'_>) -> Result<u32, Error> {
        let target = if self.explicit_schema {
            self.qualified_table()
        } else {
            ident(&self.table)
        };
        let result = conn.query(
            &format!(
                "SELECT t.oid FROM pg_catalog.pg_class t
               JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
              WHERE n.nspname = '{}' AND t.relname = '{}' AND t.relkind = 'r'
                AND t.relpersistence = 'p' AND t.oid = pg_catalog.to_regclass('{target}')
                AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class existing
                                 WHERE existing.relnamespace = n.oid AND existing.relname = '{}')",
                self.schema, self.table, self.name
            ),
            InTransaction,
        )?;
        let [row] = result.rows.as_slice() else {
            return Err(Error::ConcurrentIndex(
                "target is missing, unsupported, shadowed, or the index name is occupied",
            ));
        };
        let [Some(oid)] = row.as_slice() else {
            return Err(Error::ConcurrentIndex("target identity is unreadable"));
        };
        if result.tag != "SELECT 1" {
            return Err(Error::ConcurrentIndex("target identity is unreadable"));
        }
        decode_oid(oid)
    }

    pub(crate) fn verify_valid(
        &self,
        conn: &mut Connection<'_>,
        table_oid: u32,
        exec_role: Option<&str>,
    ) -> Result<(), Error> {
        // Hold a table lock compatible with reads/writes, but not competing
        // concurrent index work or relation replacement, through ledger COMMIT.
        // As for the rest of the migrator, no outside schema writer may bypass
        // the writer claim during apply or reconciliation.
        if let Some(exec_role) = exec_role {
            conn.command(
                &format!(r#"SET LOCAL ROLE "{exec_role}""#),
                InTransaction,
                "SET",
            )?;
        }
        let lock_res = conn.command(
            &format!(
                "LOCK TABLE ONLY {} IN SHARE UPDATE EXCLUSIVE MODE",
                self.qualified_table()
            ),
            InTransaction,
            "LOCK TABLE",
        );
        if exec_role.is_some() && conn.status() == Some(InTransaction) {
            conn.command("RESET ROLE", InTransaction, "RESET")?;
        }
        lock_res?;
        let flavor = conn.detect_flavor(InTransaction)?;
        if flavor == EngineFlavor::StockPostgres {
            conn.command("SET LOCAL quote_all_identifiers = on", InTransaction, "SET")?;
        }
        let expected_def = self.expected_definition(flavor);
        let result = conn.query(
            &format!(
                "SELECT i.indisvalid, i.indisready, i.indislive, pg_catalog.pg_get_indexdef(c.oid)
               FROM pg_catalog.pg_index i
               JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid
               JOIN pg_catalog.pg_class t ON t.oid = i.indrelid
               JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
              WHERE t.oid = {table_oid} AND n.nspname = '{}' AND t.relname = '{}'
                AND c.relnamespace = n.oid AND c.relname = '{}' AND c.relkind = 'i'
                AND c.reltablespace = 0 AND t.relkind = 'r' AND t.relpersistence = 'p'",
                self.schema, self.table, self.name
            ),
            InTransaction,
        )?;
        match result.rows.as_slice() {
            [row] if result.tag == "SELECT 1" => match row.as_slice() {
                [Some(valid), Some(ready), Some(live), Some(def)]
                    if def == expected_def.as_bytes() =>
                {
                    if valid == b"t" && ready == b"t" && live == b"t" {
                        Ok(())
                    } else {
                        Err(Error::ConcurrentIndex(
                            "index is not valid, ready and live; intent retained",
                        ))
                    }
                }
                _ => Err(Error::ConcurrentIndex(
                    "index definition does not match; intent retained",
                )),
            },
            _ => Err(Error::ConcurrentIndex(
                "index identity not confirmed; intent retained",
            )),
        }
    }
}

mod observation;
pub use observation::AbortedIndexState;
pub(crate) use observation::decode_oid;
mod declaration;

#[test]
fn catalog_definition_preserves_engine_specific_quoting() {
    let statements = parse_sql(
        r#"CREATE UNIQUE INDEX CONCURRENTLY "ByKey" ON public.items (id, "select") WHERE id IS NOT NULL"#,
    ).unwrap();
    let [Statement::Ddl(ddl)] = statements.as_slice() else {
        panic!("expected DDL")
    };
    let Ddl::Index(index) = ddl.as_ref() else {
        panic!("expected index")
    };
    let index = ConcurrentIndex::from_ast(index).unwrap();
    assert_eq!(
        index.expected_definition(EngineFlavor::StockPostgres),
        r#"CREATE UNIQUE INDEX "ByKey" ON "public"."items" USING "btree" ("id", "select") WHERE ("id" IS NOT NULL)"#
    );
    assert_eq!(
        index.expected_definition(EngineFlavor::NativeDatad),
        r#"CREATE UNIQUE INDEX "ByKey" ON public.items USING btree (id, "select") WHERE (id IS NOT NULL)"#
    );
}
