//! Public configuration, telemetry, step, and relation types for CDC replication.

use std::{net::SocketAddr, time::Duration};

use sylphx_pgwire::{Lsn, RelationColumn, ReplicaIdentity};

use super::{TruncateScope, is_safe_slot_ident};
use crate::{LiveMigrateError as Error, LiveTransport};

/// Connection target for either the upstream PostgreSQL primary or the downstream replica.
pub struct CdcEndpoint<'a> {
    /// TCP socket address.
    pub addr: SocketAddr,
    /// Login role (must have `REPLICATION` privilege on the upstream PostgreSQL server).
    pub role: &'a str,
    /// Target database name.
    pub database: &'a str,
    /// Wire transport and authentication policy.
    pub transport: LiveTransport<'a>,
    /// Per-read/write socket timeout (also controls poll cadence during idle streaming).
    pub io_timeout: Duration,
}

/// Configuration for [`PgLogicalFollower`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CdcConfig {
    /// Logical replication slot name on upstream PostgreSQL (`[a-z0-9_]+`).
    pub slot_name: String,
    /// Publication name on upstream PostgreSQL (`CREATE PUBLICATION ...`).
    pub publication_name: String,
    /// Create the logical replication slot if it does not yet exist.
    pub create_slot_if_missing: bool,
    /// Optional published `(schema, table)` pairs to snapshot consistently via `SET TRANSACTION SNAPSHOT`
    /// and streaming `COPY` when creating a fresh replication slot.
    /// Explicit tables must belong to the publication. Row-filtered tables are
    /// insert-only during bootstrap; use an empty replica for the published rows.
    pub snapshot_tables: Vec<(String, String)>,
    /// Automatically discover and snapshot all tables in `publication_name` via
    /// `pg_catalog.pg_publication_tables` inside the exported slot snapshot.
    pub snapshot_publication: bool,
    /// When `snapshot_publication` is enabled, skip tables with row-level security enabled
    /// (`pg_class.relrowsecurity`) so non-superuser shadow roles never fail on RLS policies.
    pub skip_rls: bool,
    /// Explicit table, sequence, and trigger authorization for snapshot resets
    /// and incremental `pgoutput` `Truncate` replay. Fail-closed by default.
    pub truncate_scope: TruncateScope,
    /// Durable watermark table name inside `public` schema on the target (default: `_data_cdc_watermarks`).
    /// Existing watermarks must be bound to the same system, timeline and database.
    pub watermark_table: String,
    /// Periodic `StandbyStatusUpdate` heartbeat interval.
    pub status_interval: Duration,
    /// Maximum retained SQL bytes per transaction. On overflow, stop reading
    /// without acknowledging; reconnect with a larger budget to replay.
    pub max_pending_sql_bytes: usize,
}

impl CdcConfig {
    /// Creates a standard configuration for `slot_name` and `publication_name`.
    #[must_use]
    pub fn new(slot_name: impl Into<String>, publication_name: impl Into<String>) -> Self {
        Self {
            slot_name: slot_name.into(),
            publication_name: publication_name.into(),
            create_slot_if_missing: true,
            snapshot_tables: Vec::new(),
            snapshot_publication: false,
            skip_rls: false,
            truncate_scope: TruncateScope::default(),
            watermark_table: "_data_cdc_watermarks".to_owned(),
            status_interval: Duration::from_secs(5),
            max_pending_sql_bytes: 64 * 1024 * 1024,
        }
    }

    pub(super) fn validate(&self) -> Result<(), Error> {
        if !is_safe_slot_ident(&self.slot_name) {
            return Err(Error::Configuration(
                "CDC slot_name must be non-empty ASCII [a-z0-9_]",
            ));
        }
        if self.publication_name.is_empty() || self.publication_name.contains('\0') {
            return Err(Error::Configuration("CDC publication_name must be valid"));
        }
        if !is_safe_slot_ident(&self.watermark_table) {
            return Err(Error::Configuration(
                "CDC watermark_table must be non-empty ASCII [a-z0-9_]",
            ));
        }
        Ok(())
    }
}

/// Point-in-time replication telemetry for [`PgLogicalFollower`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CdcStats {
    /// Total upstream transactions atomically applied to the target.
    pub applied_txns: u64,
    /// Total `INSERT` operations applied.
    pub applied_inserts: u64,
    /// Total `UPDATE` operations applied.
    pub applied_updates: u64,
    /// Total `DELETE` operations applied.
    pub applied_deletes: u64,
    /// Total `TRUNCATE` statements applied.
    pub applied_truncates: u64,
    /// Total rows loaded during consistent initial snapshot `COPY`.
    pub snapshot_rows: u64,
    /// Highest upstream LSN durably committed to the target and acknowledged to PostgreSQL.
    pub confirmed_flush_lsn: Lsn,
    /// Last durable position successfully sent on this connection, not the
    /// upstream WAL head or an uncommitted transaction's final LSN.
    pub last_feedback_lsn: Option<Lsn>,
    /// Highest upstream WAL end LSN observed from `XLogData` or `PrimaryKeepalive`.
    pub upstream_wal_end_lsn: Lsn,
}

impl CdcStats {
    /// Returns byte lag between upstream WAL end and confirmed applied LSN.
    #[must_use]
    pub const fn lag_bytes(&self) -> u64 {
        self.upstream_wal_end_lsn
            .get()
            .saturating_sub(self.confirmed_flush_lsn.get())
    }

    /// Renders Prometheus text exposition metrics for observability scraping.
    #[must_use]
    pub fn prometheus_metrics(&self, slot: &str) -> String {
        let escaped = slot.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            concat!(
                "# TYPE sylphx_migrate_cdc_applied_txns_total counter\n",
                "sylphx_migrate_cdc_applied_txns_total{{slot=\"{s}\"}} {txns}\n",
                "# TYPE sylphx_migrate_cdc_applied_rows_total counter\n",
                "sylphx_migrate_cdc_applied_rows_total{{slot=\"{s}\",op=\"insert\"}} {ins}\n",
                "sylphx_migrate_cdc_applied_rows_total{{slot=\"{s}\",op=\"update\"}} {upd}\n",
                "sylphx_migrate_cdc_applied_rows_total{{slot=\"{s}\",op=\"delete\"}} {del}\n",
                "sylphx_migrate_cdc_applied_rows_total{{slot=\"{s}\",op=\"truncate\"}} {trn}\n",
                "# TYPE sylphx_migrate_cdc_snapshot_rows_total counter\n",
                "sylphx_migrate_cdc_snapshot_rows_total{{slot=\"{s}\"}} {snap}\n",
                "# TYPE sylphx_migrate_cdc_confirmed_lsn gauge\n",
                "sylphx_migrate_cdc_confirmed_lsn{{slot=\"{s}\"}} {conf}\n",
                "# TYPE sylphx_migrate_cdc_upstream_lsn gauge\n",
                "sylphx_migrate_cdc_upstream_lsn{{slot=\"{s}\"}} {up}\n",
                "# TYPE sylphx_migrate_cdc_lag_bytes gauge\n",
                "sylphx_migrate_cdc_lag_bytes{{slot=\"{s}\"}} {lag}\n",
            ),
            s = escaped,
            txns = self.applied_txns,
            ins = self.applied_inserts,
            upd = self.applied_updates,
            del = self.applied_deletes,
            trn = self.applied_truncates,
            snap = self.snapshot_rows,
            conf = self.confirmed_flush_lsn.get(),
            up = self.upstream_wal_end_lsn.get(),
            lag = self.lag_bytes(),
        )
    }
}

/// Outcome of a single [`PgLogicalFollower::step`] poll.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CdcStep {
    /// One upstream transaction committed atomically to the target.
    AppliedTxn {
        /// Confirmed end LSN of the committed transaction.
        end_lsn: Lsn,
        /// Number of DML/TRUNCATE statements applied in the transaction.
        statements: usize,
    },
    /// Upstream transaction already covered by the durable watermark was skipped idempotently.
    SkippedDuplicateTxn {
        /// End LSN of the already-applied transaction.
        end_lsn: Lsn,
    },
    /// Processed a non-commit replication message (`Begin`, `Relation`, `Insert`, `Update`, etc.).
    BufferedChange,
    /// Received an upstream `PrimaryKeepalive` (and replied if requested).
    Keepalive {
        /// Current upstream WAL end LSN.
        wal_end: Lsn,
    },
    /// Socket read timed out with no new WAL data (heartbeat sent if due).
    IdleTimeout,
    /// Upstream cleanly terminated the `CopyBoth` replication stream.
    StreamEnded,
}

#[derive(Clone, Debug)]
/// Relation descriptor in effect when a row was decoded.
pub struct CachedRelation {
    /// Source schema.
    pub namespace: String,
    /// Source table.
    pub name: String,
    /// Replica identity mode.
    pub replica_identity: ReplicaIdentity,
    /// Columns in tuple order.
    pub columns: Vec<RelationColumn>,
}
