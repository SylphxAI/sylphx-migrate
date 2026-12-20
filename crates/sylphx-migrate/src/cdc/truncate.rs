//! Explicit table, sequence, and trigger scope guards for CDC `TRUNCATE`.

use std::collections::BTreeSet;

use sylphx_pgwire::{TruncateOptions, TxStatus};

use super::{CachedRelation, TableName, quote_ident, quote_literal, relation_fqname};
use crate::{LiveMigrateError as Error, pg_wire::Connection};

/// Explicit authorization policy for full-table `TRUNCATE` operations during
/// initial snapshot bootstrap and incremental `pgoutput` replay.
///
/// Fail-closed by default: neither snapshot reset nor incremental `TRUNCATE`
/// will wipe a table, reset owned sequences, or fire target `TRUNCATE` triggers
/// unless explicitly authorized here.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TruncateScope {
    /// Tables exclusively owned by this follower that may be reset during an
    /// unfiltered snapshot and (when `allow_stream_truncate` is enabled)
    /// truncated by incremental `pgoutput` `Truncate` messages.
    pub exclusive_tables: Vec<TableName>,
    /// Tables known to carry row filters or tenant-scoped subsets. Always
    /// insert-only during snapshot and always rejected if named in an
    /// incremental `Truncate`, even if also listed in `exclusive_tables`.
    pub filtered_tables: Vec<TableName>,
    /// Explicitly authorize replaying incremental `pgoutput` `Truncate` events
    /// for tables in `exclusive_tables`.
    pub allow_stream_truncate: bool,
    /// Explicitly authorize `RESTART IDENTITY` (resetting owned sequences) on
    /// incremental `pgoutput` `Truncate` events.
    pub allow_restart_identity: bool,
    /// Explicitly authorize executing `TRUNCATE` on target tables that have
    /// enabled `BEFORE`/`AFTER TRUNCATE` triggers on `datad`.
    pub allow_truncate_triggers: bool,
    /// Explicitly authorize replaying `pgoutput` `Truncate` events that carry
    /// the upstream `CASCADE` option (target SQL still uses `RESTRICT` so
    /// target-only dependents are never truncated).
    pub allow_cascade: bool,
}

impl TruncateScope {
    /// Returns `true` if `table` is marked row-filtered either in configuration
    /// or in persisted publication metadata.
    #[must_use]
    pub fn is_filtered(
        &self,
        table: &TableName,
        discovered_filtered: &BTreeSet<TableName>,
    ) -> bool {
        discovered_filtered.contains(table) || self.filtered_tables.contains(table)
    }

    /// Returns `true` if `table` is explicitly declared exclusive to this follower.
    #[must_use]
    pub fn is_exclusive(&self, table: &TableName) -> bool {
        self.exclusive_tables.contains(table)
    }

    /// Selects the subset of `snapshot_tables` eligible for pre-copy `TRUNCATE`.
    /// Row-filtered tables and non-exclusive/shared tables are always preserved
    /// (insert-only).
    #[must_use]
    pub fn snapshot_reset_tables(
        &self,
        snapshot_tables: &[TableName],
        discovered_filtered: &BTreeSet<TableName>,
    ) -> Vec<TableName> {
        snapshot_tables
            .iter()
            .filter(|table| {
                !self.is_filtered(table, discovered_filtered) && self.is_exclusive(table)
            })
            .cloned()
            .collect()
    }

    /// Validates an incremental `pgoutput` `Truncate` message atomically across
    /// all named relations and options. Rejects the entire operation if any
    /// table is row-filtered, non-exclusive, or requests an unapproved event
    /// option (`RESTART IDENTITY` / `CASCADE`).
    pub(super) fn validate_stream_truncate(
        &self,
        rels: &[&CachedRelation],
        options: TruncateOptions,
        discovered_filtered: &BTreeSet<TableName>,
    ) -> Result<Vec<TableName>, Error> {
        if rels.is_empty() {
            return Err(Error::Protocol("pgoutput Truncate had zero relations"));
        }
        if !self.allow_stream_truncate {
            return Err(Error::Protocol(
                "incremental CDC TRUNCATE is not authorized",
            ));
        }
        if options.restart_identity() && !self.allow_restart_identity {
            return Err(Error::Protocol(
                "incremental CDC TRUNCATE RESTART IDENTITY is not authorized",
            ));
        }
        if options.cascade() && !self.allow_cascade {
            return Err(Error::Protocol(
                "incremental CDC TRUNCATE CASCADE is not authorized",
            ));
        }
        let mut tables = Vec::with_capacity(rels.len());
        for rel in rels {
            let key = relation_table_name(rel);
            if self.is_filtered(&key, discovered_filtered) {
                return Err(Error::Protocol(
                    "incremental CDC TRUNCATE rejected for row-filtered table",
                ));
            }
            if !self.is_exclusive(&key) {
                return Err(Error::Protocol(
                    "incremental CDC TRUNCATE rejected for non-exclusive table",
                ));
            }
            tables.push(key);
        }
        Ok(tables)
    }
}

pub(super) fn relation_table_name(rel: &CachedRelation) -> TableName {
    let ns = if rel.namespace.is_empty() {
        "pg_catalog"
    } else {
        rel.namespace.as_str()
    };
    (ns.to_owned(), rel.name.clone())
}

pub(super) fn build_truncate_sql(
    rels: &[&CachedRelation],
    options: TruncateOptions,
) -> Result<String, Error> {
    if rels.is_empty() {
        return Err(Error::Protocol("pgoutput Truncate had zero relations"));
    }
    let names: Vec<String> = rels
        .iter()
        .map(|r| format!("ONLY {}", relation_fqname(r)))
        .collect();
    let mut sql = format!("TRUNCATE TABLE {}", names.join(", "));
    if options.restart_identity() {
        sql.push_str(" RESTART IDENTITY");
    }
    // pgoutput enumerates published tables; never expand to target-only dependents.
    sql.push_str(" RESTRICT");
    Ok(sql)
}

pub(super) fn build_snapshot_truncate_sql(tables: &[TableName]) -> String {
    let list = tables
        .iter()
        .map(|(s, t)| format!("ONLY {}.{}", quote_ident(s), quote_ident(t)))
        .collect::<Vec<_>>()
        .join(", ");
    format!("TRUNCATE TABLE {list} RESTRICT")
}

/// Checks target `datad` catalog for enabled `TRUNCATE` triggers on `tables`.
/// Rejects before executing `TRUNCATE` when `allow_triggers` is `false` so side
/// tables, sequences, and watermarks remain untouched.
pub(super) fn verify_target_truncate_triggers(
    dst: &mut Connection<'_>,
    tables: &[TableName],
    allow_triggers: bool,
    expected_tx: TxStatus,
) -> Result<(), Error> {
    if tables.is_empty() || allow_triggers {
        return Ok(());
    }
    let predicates = tables
        .iter()
        .map(|(schema, table)| {
            format!(
                "(n.nspname = {} AND c.relname = {})",
                quote_literal(schema),
                quote_literal(table),
            )
        })
        .collect::<Vec<_>>()
        .join(" OR ");
    let sql = format!(
        "SELECT t.tgtype          FROM pg_catalog.pg_trigger t          JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace          WHERE NOT t.tgisinternal AND t.tgenabled <> 'D' AND ({predicates})"
    );
    let res = dst.query(&sql, expected_tx)?;
    for row in &res.rows {
        let tgtype = row
            .first()
            .and_then(|c| c.as_deref())
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|s| s.parse::<i16>().ok())
            .ok_or(Error::Protocol("invalid target pg_trigger.tgtype metadata"))?;
        // Bit 5 (32) marks BEFORE/AFTER TRUNCATE triggers in PostgreSQL / datad.
        if (tgtype & (1 << 5)) != 0 {
            return Err(Error::Protocol(
                "CDC TRUNCATE rejected: target table has enabled TRUNCATE trigger",
            ));
        }
    }
    Ok(())
}
