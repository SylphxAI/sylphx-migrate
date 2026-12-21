//! Consistent initial snapshot planning, FK ordering, and streaming COPY.

use std::collections::{BTreeSet, HashMap};

use sylphx_pgwire::{Lsn, TxStatus};

use super::{
    CdcConfig, CdcEndpoint, TableName,
    baseline::compute_scope_fingerprint,
    quote_ident, quote_literal, text_field,
    truncate::{build_snapshot_truncate_sql, verify_target_truncate_triggers},
    watermark::commit_snapshot_watermark,
};
use crate::{
    LiveMigrateError as Error,
    pg_wire::{Connection, Row},
};

#[allow(clippy::too_many_arguments)]
pub(super) fn perform_consistent_snapshot(
    source: &CdcEndpoint<'_>,
    dst: &mut Connection<'_>,
    snapshot_name: &str,
    config: &CdcConfig,
    source_identity: &str,
    existing_filtered: &BTreeSet<TableName>,
    consistent_point: Lsn,
) -> Result<(u64, BTreeSet<TableName>, BTreeSet<TableName>), Error> {
    let mut src_sql = Connection::connect(
        source.addr,
        source.role,
        source.database,
        &source.transport,
        source.io_timeout,
    )?;
    src_sql.command(
        "BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY",
        TxStatus::InTransaction,
        "BEGIN",
    )?;
    let set_snap_sql = format!("SET TRANSACTION SNAPSHOT {}", quote_literal(snapshot_name));
    src_sql.command(&set_snap_sql, TxStatus::InTransaction, "SET")?;

    // Explicit tables never bypass publication filters.
    let pub_sql = build_publication_tables_query(&config.publication_name, config.skip_rls);
    let metadata = src_sql.query(&pub_sql, TxStatus::InTransaction)?;
    let plans = snapshot_plans(config, &metadata.rows)?;
    let scope_fingerprint = compute_scope_fingerprint(config, source.role, &metadata.rows)?;
    let baseline_tables: BTreeSet<TableName> = plans.keys().cloned().collect();
    let mut all_filtered = existing_filtered.clone();
    for (table, plan) in &plans {
        if plan.filtered {
            all_filtered.insert(table.clone());
        }
    }
    for row in &metadata.rows {
        if row.get(3).and_then(Option::as_deref).is_some() {
            all_filtered.insert((
                text_field(row, 0)?.to_owned(),
                text_field(row, 1)?.to_owned(),
            ));
        }
    }
    let mut snapshot_tables: Vec<_> = plans.keys().cloned().collect();
    snapshot_tables.sort();
    if snapshot_tables.len() > 1 {
        let fk_res = src_sql.query(build_fk_edges_query(), TxStatus::InTransaction)?;
        let mut fk_edges = Vec::with_capacity(fk_res.rows.len());
        for row in fk_res.rows {
            if let (Some(cs), Some(ct), Some(ps), Some(pt)) = (
                row.first()
                    .and_then(|c| c.as_deref())
                    .and_then(|b| std::str::from_utf8(b).ok()),
                row.get(1)
                    .and_then(|c| c.as_deref())
                    .and_then(|b| std::str::from_utf8(b).ok()),
                row.get(2)
                    .and_then(|c| c.as_deref())
                    .and_then(|b| std::str::from_utf8(b).ok()),
                row.get(3)
                    .and_then(|c| c.as_deref())
                    .and_then(|b| std::str::from_utf8(b).ok()),
            ) {
                fk_edges.push((
                    (cs.to_owned(), ct.to_owned()),
                    (ps.to_owned(), pt.to_owned()),
                ));
            }
        }
        snapshot_tables = order_tables_by_fk_dependencies(&snapshot_tables, &fk_edges);
    }

    dst.command("BEGIN", TxStatus::InTransaction, "BEGIN")?;
    let mut total_rows = 0u64;
    let res: Result<(), Error> = (|| {
        // Only unfiltered tables explicitly declared exclusive may be reset.
        // Filtered and shared/non-exclusive tables remain insert-only so
        // unrelated rows, sequences, and side tables are preserved.
        let reset = config
            .truncate_scope
            .snapshot_reset_tables(&snapshot_tables, &all_filtered);
        if !reset.is_empty() {
            verify_target_truncate_triggers(
                dst,
                &reset,
                config.truncate_scope.allow_truncate_triggers,
                TxStatus::InTransaction,
            )?;
            dst.query(
                &build_snapshot_truncate_sql(&reset),
                TxStatus::InTransaction,
            )?;
        }
        for table in &snapshot_tables {
            let plan = &plans[table];
            dst.copy_in_begin(&plan.input)?;
            let out_tag =
                src_sql.copy_out_stream(&plan.output, |chunk| dst.send_copy_data(chunk))?;
            let in_tag = dst.copy_in_finish(TxStatus::InTransaction)?;
            if in_tag != out_tag {
                return Err(Error::Protocol("snapshot COPY row count mismatch"));
            }
            total_rows += in_tag
                .strip_prefix("COPY ")
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or(Error::Protocol("invalid snapshot COPY count"))?;
        }
        commit_snapshot_watermark(
            dst,
            config,
            consistent_point,
            source_identity,
            &scope_fingerprint,
            &baseline_tables,
            &all_filtered,
            TxStatus::InTransaction,
        )?;
        Ok(())
    })();

    let _ = src_sql.command("COMMIT", TxStatus::Idle, "COMMIT");
    match res {
        Ok(()) => {
            dst.command("COMMIT", TxStatus::Idle, "COMMIT")?;
            Ok((total_rows, all_filtered, baseline_tables))
        }
        Err(err) => {
            if dst.status().is_some() {
                let _ = dst.command("ROLLBACK", TxStatus::Idle, "ROLLBACK");
            }
            Err(err)
        }
    }
}

pub(super) struct SnapshotPlan {
    pub(super) output: String,
    pub(super) input: String,
    pub(super) filtered: bool,
}

pub(super) fn snapshot_plans(
    config: &CdcConfig,
    rows: &[Row],
) -> Result<HashMap<TableName, SnapshotPlan>, Error> {
    let mut plans = HashMap::new();
    for row in rows {
        let name = (
            text_field(row, 0)?.to_owned(),
            text_field(row, 1)?.to_owned(),
        );
        if !config.snapshot_publication && !config.snapshot_tables.contains(&name) {
            continue;
        }
        if name.0 == "public" && name.1 == config.watermark_table {
            return Err(Error::Protocol("cannot snapshot CDC watermark table"));
        }
        // ONLY excludes inherited rows; a partition root needs routing semantics
        // that this snapshot path cannot guarantee on the destination.
        if text_field(row, 4)? != "r" {
            return Err(Error::Protocol("unsupported snapshot relation kind"));
        }
        let names: Vec<String> = serde_json::from_str(text_field(row, 2)?)
            .map_err(|_| Error::Protocol("invalid publication column list"))?;
        if names.is_empty() || names.iter().any(String::is_empty) {
            return Err(Error::Protocol("empty publication column list"));
        }
        let columns = names
            .iter()
            .map(|n| quote_ident(n))
            .collect::<Vec<_>>()
            .join(", ");
        let fq = format!("{}.{}", quote_ident(&name.0), quote_ident(&name.1));
        let predicate = if row[3].is_some() {
            format!(" WHERE ({})", text_field(row, 3)?)
        } else {
            String::new()
        };
        let plan = SnapshotPlan {
            output: format!("COPY (SELECT {columns} FROM ONLY {fq}{predicate}) TO STDOUT"),
            input: format!("COPY {fq} ({columns}) FROM STDIN"),
            filtered: !predicate.is_empty(),
        };
        if plans.insert(name, plan).is_some() {
            return Err(Error::Protocol("ambiguous publication table"));
        }
    }
    if plans.is_empty()
        || config
            .snapshot_tables
            .iter()
            .any(|t| !plans.contains_key(t))
    {
        return Err(Error::Protocol(
            "snapshot table missing from eligible publication tables",
        ));
    }
    Ok(plans)
}

pub(super) fn build_publication_tables_query(publication: &str, skip_rls: bool) -> String {
    let rls_clause = if skip_rls {
        " AND NOT c.relrowsecurity"
    } else {
        ""
    };
    format!(
        "SELECT pt.schemaname, pt.tablename, pg_catalog.array_to_json(pt.attnames), pt.rowfilter, c.relkind, \
         pg_catalog.json_build_object(\
           'role', current_user, \
           'bypass_rls', COALESCE((SELECT r.rolbypassrls FROM pg_catalog.pg_roles r WHERE r.rolname = current_user), false), \
           'rls', COALESCE((SELECT t.rowsecurity FROM pg_catalog.pg_tables t WHERE t.schemaname = pt.schemaname AND t.tablename = pt.tablename), false), \
           'force_rls', c.relforcerowsecurity, \
           'policies', COALESCE((SELECT pg_catalog.json_agg(pg_catalog.json_build_array(\
             p.policyname, p.permissive, p.roles, p.cmd, p.qual, p.with_check\
           ) ORDER BY p.policyname) FROM pg_catalog.pg_policies p WHERE p.schemaname = pt.schemaname AND p.tablename = pt.tablename), '[]'::json)\
         )::text \
         FROM pg_catalog.pg_publication_tables pt \
         JOIN pg_catalog.pg_namespace n ON n.nspname = pt.schemaname \
         JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = pt.tablename \
         WHERE pt.pubname = {}{rls_clause} \
         ORDER BY pt.schemaname, pt.tablename",
        quote_literal(publication),
    )
}

pub(super) fn build_fk_edges_query() -> &'static str {
    "SELECT cn.nspname, cc.relname, pn.nspname, pc.relname \
     FROM pg_catalog.pg_constraint con \
     JOIN pg_catalog.pg_class cc ON cc.oid = con.conrelid \
     JOIN pg_catalog.pg_namespace cn ON cn.oid = cc.relnamespace \
     JOIN pg_catalog.pg_class pc ON pc.oid = con.confrelid \
     JOIN pg_catalog.pg_namespace pn ON pn.oid = pc.relnamespace \
     WHERE con.contype = 'f' AND con.conrelid <> con.confrelid \
     ORDER BY cn.nspname, cc.relname, pn.nspname, pc.relname"
}

pub(super) fn order_tables_by_fk_dependencies(
    tables: &[TableName],
    fk_edges: &[(TableName, TableName)],
) -> Vec<TableName> {
    use std::collections::{BTreeMap, BTreeSet};

    let known: BTreeSet<&TableName> = tables.iter().collect();
    let mut in_degree: BTreeMap<TableName, usize> =
        tables.iter().cloned().map(|t| (t, 0usize)).collect();
    let mut children_of: BTreeMap<TableName, BTreeSet<TableName>> = BTreeMap::new();

    for (child, parent) in fk_edges {
        if child == parent || !known.contains(child) || !known.contains(parent) {
            continue;
        }
        if children_of
            .entry(parent.clone())
            .or_default()
            .insert(child.clone())
            && let Some(deg) = in_degree.get_mut(child)
        {
            *deg += 1;
        }
    }

    let mut ready: BTreeSet<TableName> = in_degree
        .iter()
        .filter(|&(_, &deg)| deg == 0)
        .map(|(k, _)| k.clone())
        .collect();
    let mut ordered = Vec::with_capacity(tables.len());
    while let Some(node) = ready.pop_first() {
        if let Some(kids) = children_of.get(&node) {
            for kid in kids {
                if let Some(deg) = in_degree.get_mut(kid) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(kid.clone());
                    }
                }
            }
        }
        ordered.push(node);
    }

    if ordered.len() < tables.len() {
        let emitted: BTreeSet<(String, String)> = ordered.iter().cloned().collect();
        for t in in_degree.into_keys() {
            if !emitted.contains(&t) {
                ordered.push(t);
            }
        }
    }
    ordered
}
