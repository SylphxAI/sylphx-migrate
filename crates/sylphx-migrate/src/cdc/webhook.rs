//! Versioned transaction envelopes for HTTP and newline-delimited streams.
use super::*;
use crate::json::write_escaped_str;
use std::{fmt::Write as _, path::PathBuf, sync::Arc};
use sylphx_pgwire::{OldTupleKind, ReplicaIdentity, TupleColumn, TupleData};

/// Deliver one `application/json` POST per commit using the caller's HTTP client.
/// `post` receives a stream-local idempotency key and the body. Namespace the
/// key by stream when sharing a receiver. Do not follow redirects; return the
/// HTTP status only after reading the response. The receiver must durably store
/// the transaction before returning 2xx. Transport errors and all other statuses
/// stop the stream without advancing its checkpoint; reconnect to retry.
pub fn webhook_sink(
    checkpoint: impl Into<PathBuf>,
    mut post: impl FnMut(&str, &str) -> Result<u16, Error>,
) -> impl ChangeSink {
    CheckpointSink::new(checkpoint, move |tx| {
        let key = tx.end_lsn.to_string();
        let body = tx.to_json()?;
        match post(&key, &body)? {
            200..=299 => Ok(()),
            _ => Err(Error::Protocol("CDC webhook rejected transaction")),
        }
    })
}

impl Transaction {
    /// Compact pgoutput JSON v1, with no trailing newline. Relation references
    /// index the transaction-local `relations` array in first-use order. Values
    /// follow descriptor order: strings for PostgreSQL text, null for SQL NULL,
    /// tagged objects for unchanged TOAST and binary. Timestamps are decimal
    /// strings to preserve microseconds even in JavaScript.
    ///
    /// # Errors
    /// Returns a wire error for non-UTF-8 text instead of replacing bytes.
    pub fn to_json(&self) -> Result<String, Error> {
        let mut out = format!(
            r#"{{"version":1,"xid":{},"commit_lsn":"{}","end_lsn":"{}","commit_time_us":"{}","changes":["#,
            self.xid, self.commit_lsn, self.end_lsn, self.commit_time_us
        );
        // A Relation refresh can change a table's shape within this batch.
        // Intern the immutable descriptor, not the table name or OID.
        let mut indices = HashMap::new();
        let mut relations = Vec::new();
        let mut index = |rel: &Arc<CachedRelation>| {
            *indices.entry(Arc::as_ptr(rel)).or_insert_with(|| {
                relations.push(Arc::clone(rel));
                relations.len() - 1
            })
        };
        for (i, change) in self.changes.iter().enumerate() {
            comma(&mut out, i);
            match change {
                Change::Insert(rel, new) => {
                    write!(out, r#"{{"op":"insert","relation":{},"new":"#, index(rel)).unwrap();
                    tuple(&mut out, new)?;
                }
                Change::Update(rel, old, new) => {
                    write!(out, r#"{{"op":"update","relation":{}"#, index(rel)).unwrap();
                    if let Some((kind, row)) = old {
                        previous(&mut out, *kind, row)?;
                    }
                    out.push_str(",\"new\":");
                    tuple(&mut out, new)?;
                }
                Change::Delete(rel, kind, old) => {
                    write!(out, r#"{{"op":"delete","relation":{}"#, index(rel)).unwrap();
                    previous(&mut out, *kind, old)?;
                }
                Change::Truncate(opts, tables) => {
                    write!(
                        out,
                        r#"{{"op":"truncate","cascade":{},"restart_identity":{},"relations":["#,
                        opts.cascade(),
                        opts.restart_identity()
                    )
                    .unwrap();
                    for (j, rel) in tables.iter().enumerate() {
                        comma(&mut out, j);
                        write!(out, "{}", index(rel)).unwrap();
                    }
                    out.push(']');
                }
            }
            out.push('}');
        }
        out.push_str("],\"relations\":[");
        for (i, rel) in relations.iter().enumerate() {
            comma(&mut out, i);
            descriptor(&mut out, rel);
        }
        out.push_str("]}");
        Ok(out)
    }
}

fn descriptor(out: &mut String, rel: &CachedRelation) {
    out.push_str("{\"namespace\":");
    write_escaped_str(out, &rel.namespace);
    out.push_str(",\"name\":");
    write_escaped_str(out, &rel.name);
    let identity = match rel.replica_identity {
        ReplicaIdentity::Default => "default",
        ReplicaIdentity::Nothing => "nothing",
        ReplicaIdentity::Full => "full",
        ReplicaIdentity::Index => "index",
    };
    write!(out, r#","replica_identity":"{identity}","columns":["#).unwrap();
    for (i, col) in rel.columns.iter().enumerate() {
        comma(out, i);
        out.push_str("{\"name\":");
        write_escaped_str(out, &col.name);
        write!(
            out,
            r#","key":{},"type_oid":{},"type_modifier":{}}}"#,
            col.is_key(),
            col.type_oid,
            col.type_modifier
        )
        .unwrap();
    }
    out.push_str("]}");
}

fn previous(out: &mut String, kind: OldTupleKind, row: &TupleData) -> Result<(), Error> {
    out.push_str(match kind {
        OldTupleKind::Key => ",\"key\":",
        OldTupleKind::Full => ",\"old\":",
    });
    tuple(out, row)
}

fn tuple(out: &mut String, row: &TupleData) -> Result<(), Error> {
    out.push('[');
    for (i, value) in row.columns.iter().enumerate() {
        comma(out, i);
        match value {
            TupleColumn::Null => out.push_str("null"),
            TupleColumn::UnchangedToast => out.push_str(r#"{"unchanged_toast":true}"#),
            TupleColumn::Text(bytes) => write_escaped_str(
                out,
                std::str::from_utf8(bytes).map_err(|_| sylphx_pgwire::WireError::InvalidUtf8)?,
            ),
            TupleColumn::Binary(bytes) => {
                out.push_str(r#"{"binary_hex":""#);
                for byte in bytes {
                    write!(out, "{byte:02x}").unwrap();
                }
                out.push_str("\"}");
            }
        }
    }
    out.push(']');
    Ok(())
}

fn comma(out: &mut String, index: usize) {
    if index != 0 {
        out.push(',');
    }
}
