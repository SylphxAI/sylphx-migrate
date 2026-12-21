use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Conservative catalog observation for a concurrent index intent.
pub enum AbortedIndexState {
    /// No relation found under the expected index name.
    Absent,
    /// Invalid index on the exact recorded target.
    InvalidOnTarget,
    /// Relation present, build active, or absence otherwise not proven.
    PresentOrActive,
}

pub(crate) fn decode_oid(bytes: &[u8]) -> Result<u32, Error> {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|oid| *oid != 0)
        .ok_or(Error::ConcurrentIndex("target OID is unreadable"))
}

impl ConcurrentIndex {
    /// Inspects catalog & progress state after a `CREATE INDEX CONCURRENTLY`
    /// failure to prove whether the index was never created, left as an invalid
    /// shell on this exact target table, or is valid/actively building.
    pub(crate) fn probe_aborted_state(
        &self,
        conn: &mut Connection<'_>,
        table_oid: u32,
    ) -> Result<AbortedIndexState, Error> {
        let flavor = conn.detect_flavor(Idle)?;
        if flavor == EngineFlavor::StockPostgres {
            let active = conn.query(
                &format!(
                    "SELECT count(*) FROM pg_catalog.pg_stat_progress_create_index WHERE relid = {table_oid}"
                ),
                Idle,
            )?;
            if let [row] = active.rows.as_slice()
                && let [Some(cnt)] = row.as_slice()
                && cnt != b"0"
            {
                return Ok(AbortedIndexState::PresentOrActive);
            }
        }
        let result = conn.query(
            &format!(
                "SELECT c.relkind, i.indrelid, i.indisvalid
                   FROM pg_catalog.pg_class c
                   JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                   LEFT JOIN pg_catalog.pg_index i ON i.indexrelid = c.oid
                  WHERE n.nspname = '{}' AND c.relname = '{}'",
                self.schema, self.name
            ),
            Idle,
        )?;
        match result.rows.as_slice() {
            [] if result.tag == "SELECT 0" => Ok(AbortedIndexState::Absent),
            [row] if result.tag == "SELECT 1" => match row.as_slice() {
                [Some(kind), Some(relid), Some(valid)]
                    if kind == b"i"
                        && decode_oid(relid).ok() == Some(table_oid)
                        && valid == b"f" =>
                {
                    Ok(AbortedIndexState::InvalidOnTarget)
                }
                _ => Ok(AbortedIndexState::PresentOrActive),
            },
            _ => Ok(AbortedIndexState::PresentOrActive),
        }
    }
}
