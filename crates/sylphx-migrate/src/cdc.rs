//! Live PostgreSQL logical replication (`pgoutput` CDC) follower.
//!
//! Enables zero-downtime read-replica / shadow-write cutover from a PostgreSQL
//! primary (`wal_level = logical`) into a target server:
//!
//! 1. Connects over PostgreSQL v3 streaming replication (`replication=database`)
//!    with TLS 1.3 + SCRAM-SHA-256-PLUS (or explicit loopback trust/SCRAM).
//! 2. Creates a logical replication slot (`pgoutput`) with an exported snapshot
//!    when bootstrapping a new replica, streaming initial table contents via
//!    `COPY ... TO STDOUT` -> the target `COPY ... FROM STDIN` inside a single
//!    atomic target transaction alongside the durable LSN watermark.
//! 3. Continuously consumes `XLogData` (`pgoutput` v1 `Begin`/`Relation`/
//!    `Insert`/`Update`/`Delete`/`Truncate`/`Commit`) and `PrimaryKeepalive`
//!    frames, applying each upstream transaction atomically to the target,
//!    persisting the confirmed `end_lsn` watermark in the same transaction
//!    (exactly-once resume across disconnects/restarts), and replying with
//!    `StandbyStatusUpdate` so PostgreSQL advances `confirmed_flush_lsn`.

mod baseline;
mod snapshot;
mod sql;
mod stream;
mod truncate;
mod types;
mod watermark;
mod webhook;

use baseline::verify_pre_stream_baseline;
use sql::{
    TableName, build_delete_sql, build_insert_sql, build_update_sql, check_apply_tag,
    is_safe_slot_ident, quote_ident, quote_literal, relation_fqname, text_field, validate_system,
};
pub use stream::{Change, ChangeSink, ChangeStream, CheckpointSink, Transaction};
pub use truncate::TruncateScope;
pub use types::{CachedRelation, CdcConfig, CdcEndpoint, CdcStats, CdcStep};
use watermark::{BaselineMode, ensure_watermark_table, inspect_watermark_state, upsert_watermark};
pub use webhook::webhook_sink;

use std::{
    collections::{BTreeSet, HashMap},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant, SystemTime},
};

use snapshot::perform_consistent_snapshot;
#[cfg(test)]
use snapshot::{build_publication_tables_query, order_tables_by_fk_dependencies, snapshot_plans};
use sylphx_pgwire::{
    LogicalMessage, Lsn, StandbyMessage, TxStatus, WalStreamMessage, pg_epoch_micros,
};
#[cfg(test)]
use truncate::build_snapshot_truncate_sql;
use truncate::{build_truncate_sql, verify_target_truncate_triggers};

use crate::{
    LiveMigrateError as Error,
    pg_wire::{Connection, CopyBothFrame},
};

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

/// Live PostgreSQL logical replication (`pgoutput` v1) consumer writing into the target.
pub struct PgLogicalFollower<'a> {
    repl: Connection<'a>,
    target: Connection<'a>,
    config: CdcConfig,
    source_identity: String,
    filtered_tables: BTreeSet<TableName>,
    baseline_mode: BaselineMode,
    baseline_tables: Option<BTreeSet<TableName>>,
    relations: HashMap<u32, CachedRelation>,
    pending: PendingTxn,
    stats: CdcStats,
    failed: bool,
    last_status_sent: Instant,
    frame: Vec<u8>,
}

impl<'a> PgLogicalFollower<'a> {
    /// Connects to upstream PostgreSQL and the downstream, ensures the durable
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
        let (pre_lsn, _) =
            watermark::read_watermark(&mut dst, &config.watermark_table, &config.slot_name)?;

        let mut repl = Connection::connect_replication(
            source.addr,
            source.role,
            source.database,
            &source.transport,
            source.io_timeout,
        )?;
        let sys = repl.query("IDENTIFY_SYSTEM", TxStatus::Idle)?;
        let identity = validate_system(&sys.rows, pre_lsn, source.database)?;
        let wm = inspect_watermark_state(&mut dst, &config, &identity)?;
        verify_pre_stream_baseline(source, &config, &wm)?;

        let mut confirmed_lsn = wm.confirmed_lsn;
        let applied_txns = wm.applied_txns;
        let mut baseline_mode = wm.baseline_mode;
        let mut baseline_tables = wm.baseline_tables;
        let mut filtered_tables = wm.filtered_tables;
        filtered_tables.extend(config.truncate_scope.filtered_tables.iter().cloned());

        let mut snapshot_rows = 0u64;
        let wants_snapshot = config.snapshot_publication || !config.snapshot_tables.is_empty();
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
            if slot_res.is_none() && confirmed_lsn == Lsn::ZERO && wants_snapshot {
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

                if wants_snapshot {
                    let snap = snapshot_name.ok_or(Error::Protocol(
                        "CREATE_REPLICATION_SLOT did not export a snapshot",
                    ))?;
                    let (rows, discovered_filtered, snap_tables) = perform_consistent_snapshot(
                        source,
                        &mut dst,
                        &snap,
                        &config,
                        &identity,
                        &filtered_tables,
                        consistent_point,
                    )?;
                    snapshot_rows = rows;
                    filtered_tables = discovered_filtered;
                    baseline_mode = BaselineMode::Snapshot;
                    baseline_tables = Some(snap_tables);
                    confirmed_lsn = consistent_point;
                } else if confirmed_lsn == Lsn::ZERO {
                    upsert_watermark(
                        &mut dst,
                        &config.watermark_table,
                        &config.slot_name,
                        consistent_point,
                        applied_txns,
                        &identity,
                        BaselineMode::Incremental,
                        TxStatus::Idle,
                    )?;
                    baseline_mode = BaselineMode::Incremental;
                    confirmed_lsn = consistent_point;
                }
            }
        }
        if baseline_mode == BaselineMode::None && !wants_snapshot {
            baseline_mode = BaselineMode::Incremental;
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
            baseline_mode,
            baseline_tables,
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
                if let Some(allowed) = &self.baseline_tables {
                    let ns = if namespace.is_empty() {
                        "pg_catalog".to_owned()
                    } else {
                        namespace.clone()
                    };
                    if !allowed.contains(&(ns, name.clone())) {
                        return Err(Error::Protocol(
                            "CDC stream received table outside verified snapshot baseline;                              rebootstrap on a dedicated slot",
                        ));
                    }
                }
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
                &self.source_identity,
                self.baseline_mode,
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

#[cfg(test)]
mod tests;
