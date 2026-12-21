//! Fail-closed CDC baseline-mode and publication/RLS scope verification.

use std::collections::BTreeSet;

use serde::Serialize;
use sha2::{Digest, Sha256};
use sylphx_pgwire::{Lsn, TxStatus};

use super::{
    CdcConfig, CdcEndpoint, TableName,
    snapshot::{build_publication_tables_query, snapshot_plans},
    text_field,
    watermark::{BaselineMode, WatermarkState},
};
use crate::{
    LiveMigrateError as Error,
    pg_wire::{Connection, Row},
};

#[derive(Serialize)]
struct ScopeTableEntry<'a> {
    schema: &'a str,
    table: &'a str,
    columns_json: &'a str,
    rowfilter: Option<&'a str>,
    relkind: &'a str,
    policy_meta: Option<&'a str>,
}

#[derive(Serialize)]
struct CanonicalSnapshotScope<'a> {
    v: u8,
    publication: &'a str,
    snapshot_publication: bool,
    snapshot_tables: Vec<&'a TableName>,
    skip_rls: bool,
    source_role: &'a str,
    tables: Vec<ScopeTableEntry<'a>>,
}

/// Computes a deterministic SHA-256 hex digest of the effective snapshot baseline scope,
/// covering config options, connecting role, included publication tables, column lists,
/// row filters, relation kinds, and optional RLS/role-policy metadata.
pub(super) fn compute_scope_fingerprint(
    config: &CdcConfig,
    source_role: &str,
    metadata_rows: &[Row],
) -> Result<String, Error> {
    let mut selected = Vec::new();
    for row in metadata_rows {
        let schema = text_field(row, 0)?;
        let table = text_field(row, 1)?;
        let included = config.snapshot_publication
            || config
                .snapshot_tables
                .iter()
                .any(|(s, t)| s == schema && t == table);
        if !included {
            continue;
        }
        let columns_json = text_field(row, 2)?;
        let rowfilter =
            match row.get(3).and_then(Option::as_deref) {
                Some(bytes) => Some(std::str::from_utf8(bytes).map_err(|_| {
                    Error::Protocol("invalid rowfilter UTF-8 in publication metadata")
                })?),
                None => None,
            };
        let relkind = text_field(row, 4)?;
        let policy_meta = match row.get(5).and_then(Option::as_deref) {
            Some(bytes) => Some(
                std::str::from_utf8(bytes)
                    .map_err(|_| Error::Protocol("invalid policy metadata UTF-8"))?,
            ),
            None => None,
        };
        selected.push(ScopeTableEntry {
            schema,
            table,
            columns_json,
            rowfilter,
            relkind,
            policy_meta,
        });
    }
    selected.sort_by(|a, b| (a.schema, a.table).cmp(&(b.schema, b.table)));

    let mut cfg_tables: Vec<&TableName> = config.snapshot_tables.iter().collect();
    cfg_tables.sort();
    cfg_tables.dedup();

    let canonical = CanonicalSnapshotScope {
        v: 1,
        publication: &config.publication_name,
        snapshot_publication: config.snapshot_publication,
        snapshot_tables: cfg_tables,
        skip_rls: config.skip_rls,
        source_role,
        tables: selected,
    };
    let encoded = serde_json::to_vec(&canonical)
        .map_err(|_| Error::Protocol("failed to encode CDC scope fingerprint"))?;
    let digest = Sha256::digest(&encoded);
    Ok(hex_lower(&digest))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Queries live upstream publication & RLS/policy metadata to verify snapshot-mode resume
/// without mutating target data or opening replication.
pub(super) fn query_live_snapshot_scope(
    source: &CdcEndpoint<'_>,
    config: &CdcConfig,
) -> Result<(String, BTreeSet<TableName>), Error> {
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
    let pub_sql = build_publication_tables_query(&config.publication_name, config.skip_rls);
    let res = (|| -> Result<(String, BTreeSet<TableName>), Error> {
        let metadata = src_sql.query(&pub_sql, TxStatus::InTransaction)?;
        let plans = snapshot_plans(config, &metadata.rows)?;
        let fp = compute_scope_fingerprint(config, source.role, &metadata.rows)?;
        let tables: BTreeSet<TableName> = plans.into_keys().collect();
        Ok((fp, tables))
    })();
    let _ = src_sql.command("COMMIT", TxStatus::Idle, "COMMIT");
    res
}

/// Enforces pre-stream admission before slot creation, snapshot, or `START_REPLICATION`.
pub(super) fn verify_pre_stream_baseline(
    source: &CdcEndpoint<'_>,
    config: &CdcConfig,
    wm: &WatermarkState,
) -> Result<(), Error> {
    let wants_snapshot = config.snapshot_publication || !config.snapshot_tables.is_empty();
    if wm.confirmed_lsn == Lsn::ZERO {
        if wants_snapshot && !config.create_slot_if_missing {
            return Err(Error::Protocol(
                "cannot start snapshot CDC from 0/0 with create_slot_if_missing disabled; \
                 create a fresh slot with exported snapshot",
            ));
        }
        return Ok(());
    }

    if !wants_snapshot {
        return Ok(());
    }

    if wm.baseline_mode != BaselineMode::Snapshot {
        return Err(Error::Protocol(
            "existing CDC watermark has incremental or unverified baseline and cannot switch to \
             snapshot mode; rebootstrap on a dedicated slot",
        ));
    }
    let Some(stored_fp) = wm.scope_fingerprint.as_deref() else {
        return Err(Error::Protocol(
            "existing snapshot CDC watermark is missing verified scope fingerprint; \
             rebootstrap on a dedicated slot",
        ));
    };
    let Some(stored_tables) = wm.baseline_tables.as_ref() else {
        return Err(Error::Protocol(
            "existing snapshot CDC watermark is missing verified baseline table set; \
             rebootstrap on a dedicated slot",
        ));
    };
    let (live_fp, live_tables) = query_live_snapshot_scope(source, config)?;
    if live_fp != stored_fp || &live_tables != stored_tables {
        return Err(Error::Protocol(
            "CDC snapshot scope, publication tables, row filter, or RLS/role policy changed \
             since baseline; rebootstrap on a dedicated slot",
        ));
    }
    Ok(())
}
