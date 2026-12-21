//! Durable CDC watermark persistence, source-identity binding, and baseline state.

use std::collections::BTreeSet;

use sylphx_pgwire::{Lsn, TxStatus};

use super::{
    CdcConfig, CdcEndpoint, TableName, check_apply_tag, is_safe_slot_ident, quote_ident,
    quote_literal, text_field,
};
use crate::{LiveMigrateError as Error, pg_wire::Connection};

/// Durable baseline provenance stored alongside a CDC slot watermark.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum BaselineMode {
    /// Pre-stream zero-LSN row or legacy row without verified baseline metadata.
    #[default]
    None,
    /// Slot bootstrapped for incremental WAL streaming only (no initial snapshot).
    Incremental,
    /// Slot bootstrapped with an atomic consistent snapshot committed at `consistent_point`.
    Snapshot,
}

impl BaselineMode {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Incremental => "incremental",
            Self::Snapshot => "snapshot",
        }
    }

    pub(super) fn parse(raw: Option<&str>) -> Result<Self, Error> {
        match raw {
            None | Some("none") => Ok(Self::None),
            Some("incremental") => Ok(Self::Incremental),
            Some("snapshot") => Ok(Self::Snapshot),
            Some(_) => Err(Error::Protocol("unknown baseline_mode in CDC watermark")),
        }
    }
}

/// Read-only view of the durable watermark row for a slot before opening replication.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct WatermarkState {
    pub(super) exists: bool,
    pub(super) confirmed_lsn: Lsn,
    pub(super) applied_txns: u64,
    pub(super) filtered_tables: BTreeSet<TableName>,
    pub(super) baseline_mode: BaselineMode,
    pub(super) scope_fingerprint: Option<String>,
    pub(super) baseline_tables: Option<BTreeSet<TableName>>,
}

pub(super) fn read_verified_watermark(
    target: &CdcEndpoint<'_>,
    watermark_table: &str,
    slot_name: &str,
    expected_source_identity: &str,
) -> Result<Option<(Lsn, u64)>, Error> {
    if !is_safe_slot_ident(watermark_table) || !is_safe_slot_ident(slot_name) {
        return Err(Error::Configuration(
            "CDC watermark_table and slot_name must be non-empty ASCII [a-z0-9_]",
        ));
    }
    let mut dst = Connection::connect(
        target.addr,
        target.role,
        target.database,
        &target.transport,
        target.io_timeout,
    )?;
    let sql = format!(
        "SELECT confirmed_lsn, applied_txns, source_identity FROM public.{} WHERE slot_name = {}",
        quote_ident(watermark_table),
        quote_literal(slot_name),
    );
    let res = dst.query(&sql, TxStatus::Idle)?;
    let Some(row) = res.rows.first() else {
        return Ok(None);
    };
    let lsn_i64 = parse_i64_col(row.first())?;
    let txns_i64 = parse_i64_col(row.get(1))?;
    let identity = text_field(row, 2)?;
    if identity != expected_source_identity {
        return Err(Error::Protocol(
            "target watermark source identity mismatch during durable progress check",
        ));
    }
    Ok(Some((
        Lsn::new(lsn_i64.cast_unsigned()),
        u64::try_from(txns_i64).unwrap_or(0),
    )))
}

pub(super) fn ensure_watermark_table(dst: &mut Connection<'_>, table: &str) -> Result<(), Error> {
    let tbl = quote_ident(table);
    let sql = format!(
        "CREATE TABLE IF NOT EXISTS public.{tbl} ( \
         slot_name TEXT PRIMARY KEY, \
         confirmed_lsn BIGINT NOT NULL, \
         applied_txns BIGINT NOT NULL)"
    );
    dst.query(&sql, TxStatus::Idle)?;
    for col in [
        "source_identity",
        "filtered_tables",
        "baseline_mode",
        "scope_fingerprint",
        "baseline_tables",
    ] {
        dst.query(
            &format!("ALTER TABLE public.{tbl} ADD COLUMN IF NOT EXISTS {col} TEXT"),
            TxStatus::Idle,
        )?;
    }
    Ok(())
}

/// Inspects the target watermark row without mutating any row.
///
/// Never inserts a pre-stream `0/0` row before replication or snapshot admission succeeds,
/// and never silently adopts a legacy/unverified nonzero watermark or mismatched source.
pub(super) fn inspect_watermark_state(
    dst: &mut Connection<'_>,
    config: &CdcConfig,
    expected_identity: &str,
) -> Result<WatermarkState, Error> {
    let table = quote_ident(&config.watermark_table);
    let slot = quote_literal(&config.slot_name);
    let sql = format!(
        "SELECT confirmed_lsn, applied_txns, source_identity, filtered_tables, \
         baseline_mode, scope_fingerprint, baseline_tables \
         FROM public.{table} WHERE slot_name = {slot}"
    );
    let result = dst.query(&sql, TxStatus::Idle)?;
    let Some(row) = result.rows.first() else {
        return Ok(WatermarkState::default());
    };
    let lsn_i64 = parse_i64_col(row.first())?;
    let txns_i64 = parse_i64_col(row.get(1))?;
    let confirmed_lsn = Lsn::new(lsn_i64.cast_unsigned());
    let applied_txns = u64::try_from(txns_i64)
        .map_err(|_| Error::Protocol("negative applied_txns in CDC watermark"))?;
    let source_identity = optional_text(row.get(2), "invalid source_identity UTF-8 in watermark")?;
    let baseline_mode = BaselineMode::parse(optional_text(
        row.get(4),
        "invalid baseline_mode UTF-8 in watermark",
    )?)?;
    let scope_fingerprint =
        optional_text(row.get(5), "invalid scope_fingerprint UTF-8 in watermark")?
            .map(str::to_owned);

    if confirmed_lsn == Lsn::ZERO && (applied_txns > 0 || baseline_mode == BaselineMode::Snapshot) {
        return Err(Error::Protocol(
            "corrupt zero-LSN CDC watermark row; verify and rebootstrap on a dedicated slot",
        ));
    }
    match source_identity {
        Some(id) if id != expected_identity => {
            return Err(Error::Protocol(
                "missing or changed CDC source identity; verify and rebootstrap",
            ));
        }
        None if confirmed_lsn != Lsn::ZERO => {
            return Err(Error::Protocol(
                "missing or changed CDC source identity; verify and rebootstrap",
            ));
        }
        _ => {}
    }

    let filtered_tables = parse_table_set(row.get(3), "filtered_tables")?.unwrap_or_default();
    let baseline_tables = parse_table_set(row.get(6), "baseline_tables")?;

    Ok(WatermarkState {
        exists: true,
        confirmed_lsn,
        applied_txns,
        filtered_tables,
        baseline_mode,
        scope_fingerprint,
        baseline_tables,
    })
}

pub(super) fn read_watermark(
    dst: &mut Connection<'_>,
    table: &str,
    slot: &str,
) -> Result<(Lsn, u64), Error> {
    let sql = format!(
        "SELECT confirmed_lsn, applied_txns FROM public.{} WHERE slot_name = {}",
        quote_ident(table),
        quote_literal(slot),
    );
    let res = dst.query(&sql, TxStatus::Idle)?;
    let Some(row) = res.rows.first() else {
        return Ok((Lsn::ZERO, 0));
    };
    let lsn_i64 = parse_i64_col(row.first())?;
    let txns_i64 = parse_i64_col(row.get(1))?;
    Ok((
        Lsn::new(lsn_i64.cast_unsigned()),
        u64::try_from(txns_i64).unwrap_or(0),
    ))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn upsert_watermark(
    dst: &mut Connection<'_>,
    table: &str,
    slot: &str,
    lsn: Lsn,
    applied_txns: u64,
    source_identity: &str,
    mode: BaselineMode,
    expected: TxStatus,
) -> Result<(), Error> {
    let lsn_i64 = lsn.get().cast_signed();
    let txns_i64 = i64::try_from(applied_txns).unwrap_or(i64::MAX);
    let tbl = quote_ident(table);
    let slot_lit = quote_literal(slot);
    let id_lit = quote_literal(source_identity);
    let mode_lit = quote_literal(mode.as_str());
    let sql = format!(
        "INSERT INTO public.{tbl} (slot_name, confirmed_lsn, applied_txns, source_identity, baseline_mode) \
         VALUES ({slot_lit}, {lsn_i64}, {txns_i64}, {id_lit}, {mode_lit}) \
         ON CONFLICT (slot_name) DO UPDATE \
         SET confirmed_lsn = EXCLUDED.confirmed_lsn, \
             applied_txns = EXCLUDED.applied_txns, \
             source_identity = COALESCE(public.{tbl}.source_identity, EXCLUDED.source_identity), \
             baseline_mode = CASE \
                 WHEN public.{tbl}.baseline_mode IS NULL OR public.{tbl}.baseline_mode = 'none' \
                 THEN EXCLUDED.baseline_mode \
                 ELSE public.{tbl}.baseline_mode \
             END"
    );
    check_apply_tag(&sql, &dst.query(&sql, expected)?.tag)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn commit_snapshot_watermark(
    dst: &mut Connection<'_>,
    config: &CdcConfig,
    consistent_point: Lsn,
    source_identity: &str,
    scope_fingerprint: &str,
    baseline_tables: &BTreeSet<TableName>,
    filtered_tables: &BTreeSet<TableName>,
    expected: TxStatus,
) -> Result<(), Error> {
    let lsn_i64 = consistent_point.get().cast_signed();
    let tbl = quote_ident(&config.watermark_table);
    let slot_lit = quote_literal(&config.slot_name);
    let id_lit = quote_literal(source_identity);
    let fp_lit = quote_literal(scope_fingerprint);
    let filtered_vec: Vec<&TableName> = filtered_tables.iter().collect();
    let filtered_json = serde_json::to_string(&filtered_vec)
        .map_err(|_| Error::Protocol("failed to encode filtered_tables metadata"))?;
    let baseline_vec: Vec<&TableName> = baseline_tables.iter().collect();
    let baseline_json = serde_json::to_string(&baseline_vec)
        .map_err(|_| Error::Protocol("failed to encode baseline_tables metadata"))?;
    let sql = format!(
        "INSERT INTO public.{tbl} \
         (slot_name, confirmed_lsn, applied_txns, source_identity, filtered_tables, baseline_mode, scope_fingerprint, baseline_tables) \
         VALUES ({slot_lit}, {lsn_i64}, 0, {id_lit}, {filtered}, 'snapshot', {fp_lit}, {baseline}) \
         ON CONFLICT (slot_name) DO UPDATE \
         SET confirmed_lsn = EXCLUDED.confirmed_lsn, \
             applied_txns = EXCLUDED.applied_txns, \
             source_identity = EXCLUDED.source_identity, \
             filtered_tables = EXCLUDED.filtered_tables, \
             baseline_mode = 'snapshot', \
             scope_fingerprint = EXCLUDED.scope_fingerprint, \
             baseline_tables = EXCLUDED.baseline_tables",
        filtered = quote_literal(&filtered_json),
        baseline = quote_literal(&baseline_json),
    );
    check_apply_tag(&sql, &dst.query(&sql, expected)?.tag)
}

fn optional_text<'a>(
    col: Option<&'a Option<Vec<u8>>>,
    err_msg: &'static str,
) -> Result<Option<&'a str>, Error> {
    match col.and_then(|opt| opt.as_deref()) {
        Some(raw) => std::str::from_utf8(raw)
            .map(Some)
            .map_err(|_| Error::Protocol(err_msg)),
        None => Ok(None),
    }
}

fn parse_table_set(
    col: Option<&Option<Vec<u8>>>,
    label: &str,
) -> Result<Option<BTreeSet<TableName>>, Error> {
    let Some(raw) = col.and_then(|opt| opt.as_deref()) else {
        return Ok(None);
    };
    let json = std::str::from_utf8(raw).map_err(|_| {
        if label == "filtered_tables" {
            Error::Protocol("invalid filtered_tables UTF-8 in watermark")
        } else {
            Error::Protocol("invalid baseline_tables UTF-8 in watermark")
        }
    })?;
    let persisted: Vec<TableName> = serde_json::from_str(json).map_err(|_| {
        if label == "filtered_tables" {
            Error::Protocol("invalid filtered_tables JSON in watermark")
        } else {
            Error::Protocol("invalid baseline_tables JSON in watermark")
        }
    })?;
    Ok(Some(persisted.into_iter().collect()))
}

fn parse_i64_col(col: Option<&Option<Vec<u8>>>) -> Result<i64, Error> {
    let raw = col
        .and_then(|opt| opt.as_deref())
        .ok_or(Error::Protocol("missing watermark integer column"))?;
    let s = std::str::from_utf8(raw).map_err(|_| Error::Protocol("invalid watermark UTF-8"))?;
    s.parse::<i64>()
        .map_err(|_| Error::Protocol("invalid watermark integer"))
}
