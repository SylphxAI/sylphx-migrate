//! Durable CDC watermark persistence and source-identity binding.

use std::collections::BTreeSet;

use sylphx_pgwire::{Lsn, TxStatus};

use super::{
    CdcConfig, CdcEndpoint, TableName, check_apply_tag, is_safe_slot_ident, quote_ident,
    quote_literal, text_field,
};
use crate::{LiveMigrateError as Error, pg_wire::Connection};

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

// Never silently adopt a legacy, unverified nonzero watermark.
pub(super) fn bind_source(
    dst: &mut Connection<'_>,
    config: &CdcConfig,
    identity: &str,
    confirmed: Lsn,
) -> Result<BTreeSet<TableName>, Error> {
    let table = quote_ident(&config.watermark_table);
    let slot = quote_literal(&config.slot_name);
    dst.query(
        &format!("ALTER TABLE public.{table} ADD COLUMN IF NOT EXISTS source_identity TEXT"),
        TxStatus::Idle,
    )?;
    dst.query(
        &format!("ALTER TABLE public.{table} ADD COLUMN IF NOT EXISTS filtered_tables TEXT"),
        TxStatus::Idle,
    )?;
    let identity = quote_literal(identity);
    if confirmed == Lsn::ZERO {
        let insert = format!(
            "INSERT INTO public.{table} (slot_name, confirmed_lsn, applied_txns, source_identity)              VALUES ({slot}, 0, 0, {identity}) ON CONFLICT (slot_name) DO NOTHING"
        );
        dst.query(&insert, TxStatus::Idle)?;
    }
    let verify = format!(
        "SELECT slot_name, filtered_tables FROM public.{table} WHERE slot_name = {slot} AND source_identity = {identity}"
    );
    let result = dst.query(&verify, TxStatus::Idle)?;
    let [row] = result.rows.as_slice() else {
        return Err(Error::Protocol(
            "missing or changed CDC source identity; verify and rebootstrap",
        ));
    };
    let mut filtered = BTreeSet::new();
    if let Some(raw) = row.get(1).and_then(|c| c.as_deref()) {
        let json = std::str::from_utf8(raw)
            .map_err(|_| Error::Protocol("invalid filtered_tables UTF-8 in watermark"))?;
        let persisted: Vec<TableName> = serde_json::from_str(json)
            .map_err(|_| Error::Protocol("invalid filtered_tables JSON in watermark"))?;
        filtered.extend(persisted);
    }
    Ok(filtered)
}

pub(super) fn ensure_watermark_table(dst: &mut Connection<'_>, table: &str) -> Result<(), Error> {
    let sql = format!(
        "CREATE TABLE IF NOT EXISTS public.{} (         slot_name TEXT PRIMARY KEY,          confirmed_lsn BIGINT NOT NULL,          applied_txns BIGINT NOT NULL)",
        quote_ident(table),
    );
    dst.query(&sql, TxStatus::Idle)?;
    Ok(())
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

pub(super) fn upsert_watermark(
    dst: &mut Connection<'_>,
    table: &str,
    slot: &str,
    lsn: Lsn,
    applied_txns: u64,
    expected: TxStatus,
) -> Result<(), Error> {
    let lsn_i64 = lsn.get().cast_signed();
    let txns_i64 = i64::try_from(applied_txns).unwrap_or(i64::MAX);
    let sql = format!(
        "INSERT INTO public.{tbl} (slot_name, confirmed_lsn, applied_txns)          VALUES ({slot}, {lsn_i64}, {txns_i64})          ON CONFLICT (slot_name) DO UPDATE          SET confirmed_lsn = EXCLUDED.confirmed_lsn, applied_txns = EXCLUDED.applied_txns",
        tbl = quote_ident(table),
        slot = quote_literal(slot),
    );
    check_apply_tag(&sql, &dst.query(&sql, expected)?.tag)
}

fn parse_i64_col(col: Option<&Option<Vec<u8>>>) -> Result<i64, Error> {
    let raw = col
        .and_then(|opt| opt.as_deref())
        .ok_or(Error::Protocol("missing watermark integer column"))?;
    let s = std::str::from_utf8(raw).map_err(|_| Error::Protocol("invalid watermark UTF-8"))?;
    s.parse::<i64>()
        .map_err(|_| Error::Protocol("invalid watermark integer"))
}
