use std::{thread, time::Duration};

use sylphx_pgwire::TxStatus::{Failed, Idle, InTransaction};

use super::{Connection, OnlineDdlError};

/// Retry only a known failed transaction, never a lost session or an
/// ambiguous COMMIT. The caller publishes progress only after this returns.
pub(super) fn run_transaction<T>(
    conn: &mut Connection<'_>,
    mut body: impl FnMut(&mut Connection<'_>) -> Result<T, OnlineDdlError>,
) -> Result<T, OnlineDdlError> {
    let mut backoff_ms = [25, 50, 100, 200].into_iter();
    loop {
        conn.command("BEGIN", InTransaction, "BEGIN")?;
        match body(conn) {
            Ok(value) => {
                conn.command("COMMIT", Idle, "COMMIT")?;
                return Ok(value);
            }
            Err(OnlineDdlError::Live(err))
                if err.sqlstate() == Some("55P03") && conn.status() == Some(Failed) =>
            {
                let Some(delay) = backoff_ms.next() else {
                    return Err(err.into());
                };
                conn.command("ROLLBACK", Idle, "ROLLBACK")?;
                thread::sleep(Duration::from_millis(delay));
            }
            // Writer::finish rolls back any remaining open transaction.
            Err(err) => return Err(err),
        }
    }
}
