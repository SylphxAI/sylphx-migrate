//! Live PostgreSQL-to-`datad` logical replication (`pgoutput` CDC) follower.
//!
//! Enables zero-downtime read-replica / shadow-write cutover from a PostgreSQL
//! primary (`wal_level = logical`) into a live `datad` server:
//!
//! 1. Connects over PostgreSQL v3 streaming replication (`replication=database`)
//!    with TLS 1.3 + SCRAM-SHA-256-PLUS (or explicit loopback trust/SCRAM).
//! 2. Creates a logical replication slot (`pgoutput`) with an exported snapshot
//!    when bootstrapping a new replica, streaming initial table contents via
//!    `COPY ... TO STDOUT` -> `datad` `COPY ... FROM STDIN` inside a single
//!    atomic `datad` transaction alongside the durable LSN watermark.
//! 3. Continuously consumes `XLogData` (`pgoutput` v1 `Begin`/`Relation`/
//!    `Insert`/`Update`/`Delete`/`Truncate`/`Commit`) and `PrimaryKeepalive`
//!    frames, applying each upstream transaction atomically to `datad`,
//!    persisting the confirmed `end_lsn` watermark in the same transaction
//!    (exactly-once resume across disconnects/restarts), and replying with
//!    `StandbyStatusUpdate` so PostgreSQL advances `confirmed_flush_lsn`.

mod snapshot;
mod stream;
mod truncate;
mod watermark;
use watermark::{bind_source, ensure_watermark_table, read_watermark, upsert_watermark};
mod webhook;
pub use stream::{Change, ChangeSink, ChangeStream, CheckpointSink, Transaction};
pub use truncate::TruncateScope;
pub use webhook::webhook_sink;

use std::{
    collections::{BTreeSet, HashMap},
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant, SystemTime},
};

use snapshot::perform_consistent_snapshot;
#[cfg(test)]
use snapshot::{build_publication_tables_query, order_tables_by_fk_dependencies, snapshot_plans};
use sylphx_pgwire::{
    LogicalMessage, Lsn, OldTupleKind, RelationColumn, ReplicaIdentity, StandbyMessage,
    TupleColumn, TupleData, TxStatus, WalStreamMessage, pg_epoch_micros,
};
#[cfg(test)]
use truncate::build_snapshot_truncate_sql;
use truncate::{build_truncate_sql, verify_target_truncate_triggers};

use crate::{
    LiveMigrateError as Error, LiveTransport,
    pg_wire::{Connection, CopyBothFrame, Row},
};

/// Connection target for either the upstream PostgreSQL primary or downstream `datad` replica.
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
    /// Durable watermark table name inside `public` schema on `datad` (default: `_data_cdc_watermarks`).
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

    fn validate(&self) -> Result<(), Error> {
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
    /// Total upstream transactions atomically applied to `datad`.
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
    /// Highest upstream LSN durably committed to `datad` and acknowledged to PostgreSQL.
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
                "# TYPE datad_cdc_applied_txns_total counter\n",
                "datad_cdc_applied_txns_total{{slot=\"{s}\"}} {txns}\n",
                "# TYPE datad_cdc_applied_rows_total counter\n",
                "datad_cdc_applied_rows_total{{slot=\"{s}\",op=\"insert\"}} {ins}\n",
                "datad_cdc_applied_rows_total{{slot=\"{s}\",op=\"update\"}} {upd}\n",
                "datad_cdc_applied_rows_total{{slot=\"{s}\",op=\"delete\"}} {del}\n",
                "datad_cdc_applied_rows_total{{slot=\"{s}\",op=\"truncate\"}} {trn}\n",
                "# TYPE datad_cdc_snapshot_rows_total counter\n",
                "datad_cdc_snapshot_rows_total{{slot=\"{s}\"}} {snap}\n",
                "# TYPE datad_cdc_confirmed_lsn gauge\n",
                "datad_cdc_confirmed_lsn{{slot=\"{s}\"}} {conf}\n",
                "# TYPE datad_cdc_upstream_lsn gauge\n",
                "datad_cdc_upstream_lsn{{slot=\"{s}\"}} {up}\n",
                "# TYPE datad_cdc_lag_bytes gauge\n",
                "datad_cdc_lag_bytes{{slot=\"{s}\"}} {lag}\n",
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
    /// One upstream transaction committed atomically to `datad`.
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PendingBoundary {
    commit_lsn: Lsn,
    commit_time_us: i64,
}

#[derive(Debug, Eq, PartialEq)]
enum PendingStmt {
    Dml(String),
    Truncate { tables: Vec<TableName>, sql: String },
}

#[derive(Default)]
struct PendingTxn {
    boundary: Option<PendingBoundary>,
    sql_bytes: usize,
    statements: Vec<PendingStmt>,
    inserts: u64,
    updates: u64,
    deletes: u64,
    truncates: u64,
}

impl PendingTxn {
    fn push(&mut self, sql: String, limit: usize) -> Result<(), Error> {
        self.push_stmt(PendingStmt::Dml(sql), limit)
    }

    fn push_truncate(
        &mut self,
        tables: Vec<TableName>,
        sql: String,
        limit: usize,
    ) -> Result<(), Error> {
        self.push_stmt(PendingStmt::Truncate { tables, sql }, limit)
    }

    fn push_stmt(&mut self, stmt: PendingStmt, limit: usize) -> Result<(), Error> {
        if self.boundary.is_none() {
            return Err(Error::Protocol("pgoutput change outside transaction"));
        }
        let len = match &stmt {
            PendingStmt::Dml(sql) | PendingStmt::Truncate { sql, .. } => sql.len(),
        };
        if len > limit.saturating_sub(self.sql_bytes) {
            return Err(Error::Protocol(
                "CDC transaction exceeds pending SQL budget",
            ));
        }
        self.sql_bytes += len;
        self.statements.push(stmt);
        Ok(())
    }
}

/// Live PostgreSQL logical replication (`pgoutput` v1) consumer writing into `datad`.
pub struct PgLogicalFollower<'a> {
    repl: Connection<'a>,
    target: Connection<'a>,
    config: CdcConfig,
    source_identity: String,
    filtered_tables: BTreeSet<TableName>,
    relations: HashMap<u32, CachedRelation>,
    pending: PendingTxn,
    stats: CdcStats,
    failed: bool,
    last_status_sent: Instant,
    frame: Vec<u8>,
}

impl<'a> PgLogicalFollower<'a> {
    /// Connects to upstream PostgreSQL and downstream `datad`, ensures the durable
    /// watermark table and logical replication slot exist (running a consistent
    /// streaming `COPY` initial snapshot when creating a fresh slot), and starts
    /// `START_REPLICATION SLOT ... LOGICAL ... (proto_version '1', ...)`.
    pub fn connect(
        source: &CdcEndpoint<'a>,
        target: &CdcEndpoint<'a>,
        config: CdcConfig,
    ) -> Result<Self, Error> {
        config.validate()?;

        let mut dst = Connection::connect(
            target.addr,
            target.role,
            target.database,
            &target.transport,
            target.io_timeout,
        )?;
        ensure_watermark_table(&mut dst, &config.watermark_table)?;
        let (mut confirmed_lsn, applied_txns) =
            read_watermark(&mut dst, &config.watermark_table, &config.slot_name)?;

        let mut repl = Connection::connect_replication(
            source.addr,
            source.role,
            source.database,
            &source.transport,
            source.io_timeout,
        )?;
        let sys = repl.query("IDENTIFY_SYSTEM", TxStatus::Idle)?;
        let identity = validate_system(&sys.rows, confirmed_lsn, source.database)?;
        let mut filtered_tables = bind_source(&mut dst, &config, &identity, confirmed_lsn)?;
        filtered_tables.extend(config.truncate_scope.filtered_tables.iter().cloned());

        let mut snapshot_rows = 0u64;
        if config.create_slot_if_missing && confirmed_lsn == Lsn::ZERO {
            let create_sql = format!(
                "CREATE_REPLICATION_SLOT {} LOGICAL pgoutput EXPORT_SNAPSHOT",
                quote_ident(&config.slot_name),
            );
            // Never automatically DROP_REPLICATION_SLOT based on an empty target
            // watermark: another consumer may own the slot or the target may have
            // been restored without its watermark row.
            let slot_res = match repl.query(&create_sql, TxStatus::Idle) {
                Ok(res) => Some(res),
                Err(Error::Database(db)) if db.sqlstate() == "42710" => None,
                Err(err) => return Err(err),
            };
            if slot_res.is_none()
                && confirmed_lsn == Lsn::ZERO
                && (config.snapshot_publication || !config.snapshot_tables.is_empty())
            {
                return Err(Error::Protocol(
                    "replication slot already exists while target watermark is 0/0; automatic DROP_REPLICATION_SLOT is disabled",
                ));
            }
            if let Some(res) = slot_res {
                let row = res
                    .rows
                    .first()
                    .ok_or(Error::Protocol("CREATE_REPLICATION_SLOT returned no row"))?;
                let consistent_point = row
                    .get(1)
                    .and_then(|c| c.as_deref())
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .ok_or(Error::Protocol("missing consistent_point LSN"))?
                    .parse::<Lsn>()
                    .map_err(|_| Error::Protocol("invalid consistent_point LSN"))?;
                let snapshot_name = row
                    .get(2)
                    .and_then(|c| c.as_deref())
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .map(str::to_owned);

                if !config.snapshot_tables.is_empty() || config.snapshot_publication {
                    let snap = snapshot_name.ok_or(Error::Protocol(
                        "CREATE_REPLICATION_SLOT did not export a snapshot",
                    ))?;
                    let (rows, discovered_filtered) = perform_consistent_snapshot(
                        source,
                        &mut dst,
                        &snap,
                        &config,
                        &filtered_tables,
                        consistent_point,
                    )?;
                    snapshot_rows = rows;
                    filtered_tables = discovered_filtered;
                    confirmed_lsn = consistent_point;
                } else if confirmed_lsn == Lsn::ZERO {
                    upsert_watermark(
                        &mut dst,
                        &config.watermark_table,
                        &config.slot_name,
                        consistent_point,
                        applied_txns,
                        TxStatus::Idle,
                    )?;
                    confirmed_lsn = consistent_point;
                }
            }
        }

        start_stream(&mut repl, &config, confirmed_lsn)?;

        let stats = CdcStats {
            applied_txns,
            snapshot_rows,
            confirmed_flush_lsn: confirmed_lsn,
            upstream_wal_end_lsn: confirmed_lsn,
            ..CdcStats::default()
        };

        Ok(Self {
            repl,
            target: dst,
            config,
            source_identity: identity,
            filtered_tables,
            relations: HashMap::new(),
            pending: PendingTxn::default(),
            stats,
            failed: false,
            last_status_sent: Instant::now(),
            frame: Vec::new(),
        })
    }

    /// Returns current replication telemetry.
    #[must_use]
    pub const fn stats(&self) -> CdcStats {
        self.stats
    }

    /// Returns the verified upstream source identity (`system:timeline:database`).
    #[must_use]
    pub fn source_identity(&self) -> &str {
        &self.source_identity
    }

    /// Sends a `StandbyStatusUpdate` acknowledging the latest durable LSN and
    /// surfaces transport failures instead of discarding them.
    pub fn acknowledge_flush(&mut self) -> Result<(), Error> {
        self.send_status_update(false)
    }

    /// Reads the durable target watermark on a fresh connection and verifies
    /// that its `source_identity` matches `expected_source_identity`.
    pub fn read_verified_watermark(
        target: &CdcEndpoint<'_>,
        watermark_table: &str,
        slot_name: &str,
        expected_source_identity: &str,
    ) -> Result<Option<(Lsn, u64)>, Error> {
        watermark::read_verified_watermark(
            target,
            watermark_table,
            slot_name,
            expected_source_identity,
        )
    }

    /// Forward durable commit notifications until the upstream ends or the
    /// subscriber disconnects. A full bounded channel stalls the next WAL read;
    /// a zero-capacity channel requires a receiver for every commit. Size the
    /// consumer timeout below the upstream WAL sender timeout.
    ///
    /// Feedback covers durable target writes, not notification delivery. On
    /// reconnect subscribers must refresh from the target's durable state.
    pub fn forward_commits(
        &mut self,
        subscriber: &std::sync::mpsc::SyncSender<CdcStep>,
    ) -> Result<(), Error> {
        loop {
            match self.step()? {
                event @ CdcStep::AppliedTxn { .. } => {
                    if subscriber.send(event).is_err() {
                        return Ok(());
                    }
                }
                CdcStep::StreamEnded => return Ok(()),
                _ => {}
            }
        }
    }

    /// Processes the next streaming replication frame (or socket read timeout).
    pub fn step(&mut self) -> Result<CdcStep, Error> {
        // A consumed, failed frame cannot be retried on this stream. No subsequent
        // commit may acknowledge past it; resume from the durable watermark.
        if self.failed {
            return Err(Error::Protocol("CDC stream failed; reconnect required"));
        }
        let mut frame = std::mem::take(&mut self.frame);
        let result = self.step_inner(&mut frame);
        self.frame = frame;
        self.failed = result.is_err();
        result
    }

    fn step_inner(&mut self, frame: &mut Vec<u8>) -> Result<CdcStep, Error> {
        match self.repl.recv_copy_both_frame(frame)? {
            CopyBothFrame::Timeout => {
                if self.last_status_sent.elapsed() >= self.config.status_interval {
                    self.send_status_update(false)?;
                }
                Ok(CdcStep::IdleTimeout)
            }
            CopyBothFrame::Done => {
                if self.pending.boundary.is_some() {
                    self.pending = PendingTxn::default();
                    return Err(Error::Protocol(
                        "incomplete pgoutput transaction before stream end",
                    ));
                }
                Ok(CdcStep::StreamEnded)
            }
            CopyBothFrame::Data => {
                let frame = WalStreamMessage::decode_borrowed(&frame[sylphx_pgwire::HEADER_LEN..])?;
                match frame {
                    WalStreamMessage::PrimaryKeepalive {
                        wal_end,
                        reply_requested,
                        ..
                    } => {
                        if wal_end > self.stats.upstream_wal_end_lsn {
                            self.stats.upstream_wal_end_lsn = wal_end;
                        }
                        if reply_requested
                            || self.last_status_sent.elapsed() >= self.config.status_interval
                        {
                            self.send_status_update(false)?;
                        }
                        Ok(CdcStep::Keepalive { wal_end })
                    }
                    WalStreamMessage::XLogData { wal_end, data, .. } => {
                        if wal_end > self.stats.upstream_wal_end_lsn {
                            self.stats.upstream_wal_end_lsn = wal_end;
                        }
                        self.handle_logical_message(data)
                    }
                }
            }
        }
    }

    /// Streams and applies upstream transactions until `confirmed_flush_lsn >= target_lsn`
    /// or `timeout` elapses.
    pub fn catch_up_to(&mut self, target_lsn: Lsn, timeout: Duration) -> Result<CdcStats, Error> {
        let deadline = Instant::now() + timeout;
        while self.stats.confirmed_flush_lsn < target_lsn {
            if Instant::now() >= deadline {
                return Err(Error::Protocol(
                    "timed out waiting for logical CDC catch-up LSN",
                ));
            }
            match self.step()? {
                CdcStep::StreamEnded => {
                    return Err(Error::Protocol(
                        "replication stream ended before reaching target LSN",
                    ));
                }
                CdcStep::IdleTimeout => {
                    // Request a keepalive so PostgreSQL flushes any pending WAL end LSN.
                    self.send_status_update(true)?;
                }
                CdcStep::AppliedTxn { .. }
                | CdcStep::SkippedDuplicateTxn { .. }
                | CdcStep::BufferedChange
                | CdcStep::Keepalive { .. } => {}
            }
        }
        Ok(self.stats)
    }

    /// Runs the continuous replication loop until `stop` becomes `true` or the stream ends.
    pub fn run_until(&mut self, stop: &AtomicBool) -> Result<CdcStats, Error> {
        while !stop.load(Ordering::Relaxed) {
            if matches!(self.step()?, CdcStep::StreamEnded) {
                break;
            }
        }
        self.graceful_shutdown();
        Ok(self.stats)
    }

    /// Sends a final `StandbyStatusUpdate` acknowledging the latest confirmed LSN
    /// and terminates the `CopyBoth` replication stream cleanly.
    pub fn graceful_shutdown(&mut self) {
        let _ = self.send_status_update(false);
        let _ = self.repl.send_copy_done();
    }

    fn handle_logical_message(&mut self, bytes: &[u8]) -> Result<CdcStep, Error> {
        let msg = LogicalMessage::decode_borrowed(bytes, false)?;
        match msg {
            LogicalMessage::Begin {
                final_lsn,
                commit_time_us,
                ..
            } => {
                if self.pending.boundary.is_some() {
                    return Err(Error::Protocol("nested pgoutput Begin"));
                }
                self.pending.boundary = Some(PendingBoundary {
                    commit_lsn: final_lsn,
                    commit_time_us,
                });
                Ok(CdcStep::BufferedChange)
            }
            LogicalMessage::Relation {
                relation_id,
                namespace,
                name,
                replica_identity,
                columns,
                ..
            } => {
                self.relations.insert(
                    relation_id,
                    CachedRelation {
                        namespace,
                        name,
                        replica_identity,
                        columns,
                    },
                );
                Ok(CdcStep::BufferedChange)
            }
            LogicalMessage::Insert {
                relation_id, tuple, ..
            } => {
                let rel = self.relations.get(&relation_id).ok_or(Error::Protocol(
                    "pgoutput Insert references unknown relation",
                ))?;
                let sql = build_insert_sql(rel, &tuple)?;
                self.pending.push(sql, self.config.max_pending_sql_bytes)?;
                self.pending.inserts += 1;
                Ok(CdcStep::BufferedChange)
            }
            LogicalMessage::Update {
                relation_id,
                old_tuple,
                new_tuple,
                ..
            } => {
                let rel = self.relations.get(&relation_id).ok_or(Error::Protocol(
                    "pgoutput Update references unknown relation",
                ))?;
                let sql = build_update_sql(rel, old_tuple.as_ref(), &new_tuple)?;
                self.pending.push(sql, self.config.max_pending_sql_bytes)?;
                self.pending.updates += 1;
                Ok(CdcStep::BufferedChange)
            }
            LogicalMessage::Delete {
                relation_id,
                kind,
                old_tuple,
                ..
            } => {
                let rel = self.relations.get(&relation_id).ok_or(Error::Protocol(
                    "pgoutput Delete references unknown relation",
                ))?;
                let sql = build_delete_sql(rel, kind, &old_tuple)?;
                self.pending.push(sql, self.config.max_pending_sql_bytes)?;
                self.pending.deletes += 1;
                Ok(CdcStep::BufferedChange)
            }
            LogicalMessage::Truncate {
                options,
                relation_ids,
                ..
            } => {
                let mut rels = Vec::with_capacity(relation_ids.len());
                for id in relation_ids {
                    let rel = self.relations.get(&id).ok_or(Error::Protocol(
                        "pgoutput Truncate references unknown relation",
                    ))?;
                    rels.push(rel);
                }
                let tables = self.config.truncate_scope.validate_stream_truncate(
                    &rels,
                    options,
                    &self.filtered_tables,
                )?;
                let sql = build_truncate_sql(&rels, options)?;
                self.pending
                    .push_truncate(tables, sql, self.config.max_pending_sql_bytes)?;
                self.pending.truncates += 1;
                Ok(CdcStep::BufferedChange)
            }
            LogicalMessage::Commit {
                flags,
                commit_lsn,
                end_lsn,
                commit_time_us,
            } => {
                let Some(begin) = self.pending.boundary else {
                    return Err(Error::Protocol("invalid pgoutput Commit boundary"));
                };
                if flags != 0
                    || commit_lsn != begin.commit_lsn
                    || commit_time_us != begin.commit_time_us
                    || end_lsn <= commit_lsn
                {
                    return Err(Error::Protocol("invalid pgoutput Commit boundary"));
                }
                let txn = std::mem::take(&mut self.pending);
                if end_lsn <= self.stats.confirmed_flush_lsn {
                    self.send_status_update(false)?;
                    return Ok(CdcStep::SkippedDuplicateTxn { end_lsn });
                }

                let next_txns = self.stats.applied_txns + 1;
                let stmt_count = txn.statements.len();
                self.apply_transaction(&txn.statements, end_lsn, next_txns)?;

                self.stats.applied_txns = next_txns;
                self.stats.applied_inserts += txn.inserts;
                self.stats.applied_updates += txn.updates;
                self.stats.applied_deletes += txn.deletes;
                self.stats.applied_truncates += txn.truncates;
                self.stats.confirmed_flush_lsn = end_lsn;
                if end_lsn > self.stats.upstream_wal_end_lsn {
                    self.stats.upstream_wal_end_lsn = end_lsn;
                }
                self.send_status_update(false)?;
                Ok(CdcStep::AppliedTxn {
                    end_lsn,
                    statements: stmt_count,
                })
            }
            LogicalMessage::Origin { .. }
            | LogicalMessage::Type { .. }
            | LogicalMessage::Message { .. } => Ok(CdcStep::BufferedChange),
            LogicalMessage::StreamStart { .. }
            | LogicalMessage::StreamStop
            | LogicalMessage::StreamCommit { .. }
            | LogicalMessage::StreamAbort { .. } => Err(Error::Protocol(
                "unexpected streaming message in pgoutput v1",
            )),
        }
    }

    fn apply_transaction(
        &mut self,
        stmts: &[PendingStmt],
        end_lsn: Lsn,
        applied_txns: u64,
    ) -> Result<(), Error> {
        self.target
            .command("BEGIN", TxStatus::InTransaction, "BEGIN")?;
        let apply_res: Result<(), Error> = (|| {
            for stmt in stmts {
                let sql = match stmt {
                    PendingStmt::Dml(sql) => sql.as_str(),
                    PendingStmt::Truncate { tables, sql } => {
                        verify_target_truncate_triggers(
                            &mut self.target,
                            tables,
                            self.config.truncate_scope.allow_truncate_triggers,
                            TxStatus::InTransaction,
                        )?;
                        sql.as_str()
                    }
                };
                let result = self.target.query(sql, TxStatus::InTransaction)?;
                check_apply_tag(sql, &result.tag)?;
            }
            upsert_watermark(
                &mut self.target,
                &self.config.watermark_table,
                &self.config.slot_name,
                end_lsn,
                applied_txns,
                TxStatus::InTransaction,
            )?;
            Ok(())
        })();
        match apply_res {
            Ok(()) => self.target.command("COMMIT", TxStatus::Idle, "COMMIT"),
            Err(err) => {
                if self.target.status().is_some() {
                    let _ = self.target.command("ROLLBACK", TxStatus::Idle, "ROLLBACK");
                }
                Err(err)
            }
        }
    }

    fn send_status_update(&mut self, reply_requested: bool) -> Result<(), Error> {
        let lsn = self.stats.confirmed_flush_lsn;
        feedback(&mut self.repl, lsn, reply_requested)?;
        self.stats.last_feedback_lsn = Some(lsn);
        self.last_status_sent = Instant::now();
        Ok(())
    }
}

fn start_stream(
    repl: &mut Connection,
    config: &CdcConfig,
    confirmed_lsn: Lsn,
) -> Result<(), Error> {
    let start_sql = format!(
        "START_REPLICATION SLOT {} LOGICAL {} (proto_version '1', publication_names {})",
        quote_ident(&config.slot_name),
        confirmed_lsn,
        quote_literal(&quote_ident(&config.publication_name)),
    );
    repl.start_copy_both(&start_sql)
}
fn feedback(repl: &mut Connection, lsn: Lsn, reply_requested: bool) -> Result<(), Error> {
    let msg = StandbyMessage::StatusUpdate {
        write_lsn: lsn,
        flush_lsn: lsn,
        apply_lsn: lsn,
        client_time_us: pg_epoch_micros(SystemTime::now()),
        reply_requested,
    };
    repl.send_copy_data(&msg.encode())
}

fn text_field(row: &Row, index: usize) -> Result<&str, Error> {
    row.get(index)
        .and_then(Option::as_deref)
        .and_then(|b| std::str::from_utf8(b).ok())
        .filter(|s| !s.is_empty())
        .ok_or(Error::Protocol("missing or invalid CDC metadata"))
}

fn validate_system(rows: &[Row], confirmed: Lsn, database: &str) -> Result<String, Error> {
    let [row] = rows else {
        return Err(Error::Protocol("expected one IDENTIFY_SYSTEM row"));
    };
    let system = text_field(row, 0)?
        .parse::<std::num::NonZeroU64>()
        .map_err(|_| Error::Protocol("invalid systemid"))?;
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

fn check_apply_tag(sql: &str, tag: &str) -> Result<(), Error> {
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

type TableName = (String, String);

fn is_safe_slot_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn quote_literal(val: &str) -> String {
    format!("'{}'", val.replace('\'', "''"))
}

fn relation_fqname(rel: &CachedRelation) -> String {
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

fn build_insert_sql(rel: &CachedRelation, tuple: &TupleData<&[u8]>) -> Result<String, Error> {
    if rel.columns.len() != tuple.columns.len() {
        return Err(Error::Protocol(
            "pgoutput Insert tuple column count mismatch",
        ));
    }
    let mut cols = Vec::with_capacity(rel.columns.len());
    let mut vals = Vec::with_capacity(tuple.columns.len());
    for (meta, val) in rel.columns.iter().zip(&tuple.columns) {
        cols.push(quote_ident(&meta.name));
        let rendered = format_tuple_value(val)?.ok_or(Error::Protocol(
            "unexpected unchanged TOAST marker in pgoutput Insert",
        ))?;
        vals.push(rendered);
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

fn build_update_sql(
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
    let where_clause = match old_tuple {
        Some((kind, old)) => build_where_predicates(rel, *kind, old)?,
        None => {
            let kind = match rel.replica_identity {
                ReplicaIdentity::Full => OldTupleKind::Full,
                ReplicaIdentity::Default | ReplicaIdentity::Index | ReplicaIdentity::Nothing => {
                    OldTupleKind::Key
                }
            };
            build_where_predicates(rel, kind, new_tuple)?
        }
    };
    Ok(format!(
        "UPDATE {} SET {} WHERE {where_clause}",
        relation_fqname(rel),
        sets.join(", "),
    ))
}

fn build_delete_sql(
    rel: &CachedRelation,
    kind: OldTupleKind,
    old_tuple: &TupleData<&[u8]>,
) -> Result<String, Error> {
    let where_clause = build_where_predicates(rel, kind, old_tuple)?;
    Ok(format!(
        "DELETE FROM {} WHERE {where_clause}",
        relation_fqname(rel),
    ))
}

#[cfg(test)]
mod tests;
