//! SQL formatting, system validation, and DML builders for `pgoutput` CDC.

use sylphx_pgwire::{Lsn, OldTupleKind, RelationColumn, ReplicaIdentity, TupleColumn, TupleData};

use super::CachedRelation;
use crate::{LiveMigrateError as Error, pg_wire::Row};

pub(super) type TableName = (String, String);

pub(super) fn text_field(row: &Row, index: usize) -> Result<&str, Error> {
    let raw = row
        .get(index)
        .and_then(|c| c.as_deref())
        .ok_or(Error::Protocol("missing text column"))?;
    std::str::from_utf8(raw).map_err(|_| Error::Protocol("invalid UTF-8 column"))
}

pub(super) fn validate_system(
    rows: &[Row],
    confirmed: Lsn,
    database: &str,
) -> Result<String, Error> {
    let [row] = rows else {
        return Err(Error::Protocol("IDENTIFY_SYSTEM returned unexpected rows"));
    };
    let system = text_field(row, 0)?;
    if system.parse::<std::num::NonZeroU64>().is_err() {
        return Err(Error::Protocol("invalid systemid"));
    }
    let timeline = text_field(row, 1)?
        .parse::<std::num::NonZeroU32>()
        .map_err(|_| Error::Protocol("invalid timeline"))?;
    let position = text_field(row, 2)?
        .parse::<Lsn>()
        .map_err(|_| Error::Protocol("invalid xlogpos"))?;
    if position == Lsn::ZERO || position < confirmed || text_field(row, 3)? != database {
        return Err(Error::Protocol(
            "wrong database or upstream WAL behind CDC watermark",
        ));
    }
    Ok(format!("{system}:{timeline}:{database}"))
}

pub(super) fn check_apply_tag(sql: &str, tag: &str) -> Result<(), Error> {
    match (sql.split_ascii_whitespace().next(), tag) {
        (Some("UPDATE"), "UPDATE 1")
        | (Some("DELETE"), "DELETE 1")
        | (Some("INSERT"), "INSERT 0 1")
        | (Some("TRUNCATE"), "TRUNCATE TABLE") => Ok(()),
        _ => Err(Error::Protocol(
            "unexpected CDC completion or affected row count",
        )),
    }
}

pub(super) fn is_safe_slot_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

pub(super) fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

pub(super) fn quote_literal(val: &str) -> String {
    format!("'{}'", val.replace('\'', "''"))
}

pub(super) fn relation_fqname(rel: &CachedRelation) -> String {
    let ns = if rel.namespace.is_empty() {
        "pg_catalog"
    } else {
        rel.namespace.as_str()
    };
    format!("{}.{}", quote_ident(ns), quote_ident(&rel.name))
}

fn format_tuple_value(col: &TupleColumn<&[u8]>) -> Result<Option<String>, Error> {
    match col {
        TupleColumn::Null => Ok(Some("NULL".to_owned())),
        TupleColumn::UnchangedToast => Ok(None),
        TupleColumn::Text(bytes) => {
            let text = std::str::from_utf8(bytes)
                .map_err(|_| Error::Protocol("non-UTF-8 text column in pgoutput tuple"))?;
            Ok(Some(quote_literal(text)))
        }
        TupleColumn::Binary(_) => Err(Error::Protocol(
            "binary pgoutput tuples require proto text mode",
        )),
    }
}

pub(super) fn build_insert_sql(
    rel: &CachedRelation,
    tuple: &TupleData<&[u8]>,
) -> Result<String, Error> {
    if rel.columns.len() != tuple.columns.len() {
        return Err(Error::Protocol(
            "pgoutput Insert tuple column count mismatch",
        ));
    }
    let mut cols = Vec::with_capacity(rel.columns.len());
    let mut vals = Vec::with_capacity(rel.columns.len());
    for (meta, val) in rel.columns.iter().zip(&tuple.columns) {
        if let Some(rendered) = format_tuple_value(val)? {
            cols.push(quote_ident(&meta.name));
            vals.push(rendered);
        }
    }
    Ok(format!(
        "INSERT INTO {} ({}) OVERRIDING SYSTEM VALUE VALUES ({})",
        relation_fqname(rel),
        cols.join(", "),
        vals.join(", "),
    ))
}

fn build_where_predicates(
    rel: &CachedRelation,
    kind: OldTupleKind,
    tuple: &TupleData<&[u8]>,
) -> Result<String, Error> {
    if rel.columns.len() != tuple.columns.len() {
        return Err(Error::Protocol(
            "pgoutput predicate tuple column count mismatch",
        ));
    }
    let mut preds = Vec::new();
    for (meta, val) in rel.columns.iter().zip(&tuple.columns) {
        if kind == OldTupleKind::Key && !meta.is_key() {
            continue;
        }
        let col_ident = quote_ident(&meta.name);
        match val {
            TupleColumn::Null => preds.push(format!("{col_ident} IS NULL")),
            TupleColumn::UnchangedToast => {}
            TupleColumn::Text(bytes) => {
                let text = std::str::from_utf8(bytes)
                    .map_err(|_| Error::Protocol("non-UTF-8 predicate column in pgoutput"))?;
                preds.push(format!("{col_ident} = {}", quote_literal(text)));
            }
            TupleColumn::Binary(_) => {
                return Err(Error::Protocol(
                    "binary pgoutput tuples require proto text mode",
                ));
            }
        }
    }
    if preds.is_empty() {
        return Err(Error::Protocol(
            "cannot build UPDATE/DELETE WHERE predicate without replica identity columns",
        ));
    }
    Ok(preds.join(" AND "))
}

/// Keyless tables with `REPLICA IDENTITY FULL` can hold duplicate identical rows;
/// target a single physical tuple via `ctid` so one logical event mutates one copy
/// and missing rows still produce 0 affected rows (fail-closed).
fn is_keyless_full(rel: &CachedRelation, kind: OldTupleKind) -> bool {
    // Stock pgoutput flags every column as a key under FULL, even on a keyless table.
    kind == OldTupleKind::Full
        && (rel.columns.iter().all(RelationColumn::is_key)
            || !rel.columns.iter().any(RelationColumn::is_key))
}

pub(super) fn build_update_sql(
    rel: &CachedRelation,
    old_tuple: Option<&(OldTupleKind, TupleData<&[u8]>)>,
    new_tuple: &TupleData<&[u8]>,
) -> Result<String, Error> {
    if rel.columns.len() != new_tuple.columns.len() {
        return Err(Error::Protocol(
            "pgoutput Update tuple column count mismatch",
        ));
    }
    let mut sets = Vec::with_capacity(rel.columns.len());
    for (meta, val) in rel.columns.iter().zip(&new_tuple.columns) {
        if let Some(rendered) = format_tuple_value(val)? {
            sets.push(format!("{} = {rendered}", quote_ident(&meta.name)));
        }
    }
    if sets.is_empty() {
        return Err(Error::Protocol(
            "pgoutput Update contained no writable columns",
        ));
    }
    let (kind, where_clause) = match old_tuple {
        Some((kind, old)) => (*kind, build_where_predicates(rel, *kind, old)?),
        None => {
            let kind = match rel.replica_identity {
                ReplicaIdentity::Full => OldTupleKind::Full,
                ReplicaIdentity::Default | ReplicaIdentity::Index | ReplicaIdentity::Nothing => {
                    OldTupleKind::Key
                }
            };
            (kind, build_where_predicates(rel, kind, new_tuple)?)
        }
    };
    let fq = relation_fqname(rel);
    if is_keyless_full(rel, kind) {
        Ok(format!(
            "UPDATE {fq} SET {} WHERE ctid = (SELECT ctid FROM {fq} WHERE {where_clause} LIMIT 1)",
            sets.join(", "),
        ))
    } else {
        Ok(format!(
            "UPDATE {fq} SET {} WHERE {where_clause}",
            sets.join(", "),
        ))
    }
}

pub(super) fn build_delete_sql(
    rel: &CachedRelation,
    kind: OldTupleKind,
    old_tuple: &TupleData<&[u8]>,
) -> Result<String, Error> {
    let where_clause = build_where_predicates(rel, kind, old_tuple)?;
    let fq = relation_fqname(rel);
    if is_keyless_full(rel, kind) {
        Ok(format!(
            "DELETE FROM {fq} WHERE ctid = (SELECT ctid FROM {fq} WHERE {where_clause} LIMIT 1)",
        ))
    } else {
        Ok(format!("DELETE FROM {fq} WHERE {where_clause}"))
    }
}
