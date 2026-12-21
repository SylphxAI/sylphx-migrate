//! Transactional pgoutput v1 delivery without a SQL replica.
use super::*;
use std::sync::Arc;
use sylphx_pgwire::TruncateOptions;
use sylphx_pgwire::{OldTupleKind, TupleData};

/// One row operation or atomic multi-table truncate. Descriptors are versioned:
/// a subsequent Relation message cannot reinterpret already buffered rows.
#[derive(Debug)]
pub enum Change {
    /// Relation and new row.
    Insert(Arc<CachedRelation>, TupleData),
    /// Relation, optional old key/full row, and new row (possibly unchanged TOAST).
    Update(
        Arc<CachedRelation>,
        Option<(OldTupleKind, TupleData)>,
        TupleData,
    ),
    /// Relation, identity type and old key/full row.
    Delete(Arc<CachedRelation>, OldTupleKind, TupleData),
    /// Options and all affected relations in wire order.
    Truncate(TruncateOptions, Vec<Arc<CachedRelation>>),
}

/// A complete committed transaction, never a partial WAL frame.
#[derive(Debug)]
pub struct Transaction {
    /// Source transaction ID (can wrap).
    pub xid: u32,
    /// Commit record position.
    pub commit_lsn: Lsn,
    /// Durable resume position and idempotency key within this stream.
    pub end_lsn: Lsn,
    /// Microseconds since PostgreSQL's 2000 epoch.
    pub commit_time_us: i64,
    /// Changes in source order.
    pub changes: Vec<Change>,
}

/// Bind each sink to one dedicated existing slot and publication. Never share
/// the slot or recreate it behind a checkpoint. No initial snapshot is taken.
pub trait ChangeSink {
    /// Load the durable end LSN (ZERO for first use), rejecting a changed
    /// source identity (system, timeline, database), slot or publication.
    fn resume(&mut self, source: &str, slot: &str, publication: &str) -> Result<Lsn, Error>;
    /// Deliver and durably checkpoint `end_lsn` before returning success. For
    /// webhooks use an idempotency key or a transactional outbox: a crash
    /// between remote acceptance and checkpointing can repeat delivery.
    fn commit(&mut self, transaction: Transaction) -> Result<(), Error>;
}

/// Blocking, backpressured change feed. Reconnect after errors; no later
/// transaction can be acknowledged over a failed delivery.
pub struct ChangeStream<'a> {
    repl: Connection<'a>,
    confirmed: Lsn,
    relations: HashMap<u32, Arc<CachedRelation>>,
    pending: Option<Transaction>,
    remaining: usize,
}

impl<'a> ChangeStream<'a> {
    /// Consume an existing pgoutput slot until CopyDone, cancellation, or error.
    /// `max_bytes` bounds pgoutput payload bytes per transaction. Keep socket
    /// and sink timeouts below the server's WAL sender timeout.
    pub fn run(
        source: &'a CdcEndpoint<'a>,
        slot: &str,
        publication: &str,
        max_bytes: usize,
        sink: &mut impl ChangeSink,
        stop: &AtomicBool,
    ) -> Result<Lsn, Error> {
        let config = CdcConfig::new(slot, publication);
        config.validate()?;
        let mut repl = Connection::connect_replication(
            source.addr,
            source.role,
            source.database,
            &source.transport,
            source.io_timeout,
        )?;
        let sys = repl.query("IDENTIFY_SYSTEM", TxStatus::Idle)?;
        let identity = validate_system(&sys.rows, Lsn::ZERO, source.database)?;
        let confirmed = sink.resume(&identity, slot, publication)?;
        validate_system(&sys.rows, confirmed, source.database)?;
        start_stream(&mut repl, &config, confirmed)?;
        let mut stream = Self {
            repl,
            confirmed,
            relations: HashMap::new(),
            pending: None,
            remaining: max_bytes,
        };
        let mut frame = Vec::new();
        let mut sent = Instant::now();
        while !stop.load(Ordering::Acquire) {
            let immediate = match stream.repl.recv_copy_both_frame(&mut frame)? {
                CopyBothFrame::Done => {
                    if stream.pending.is_some() {
                        return Err(Error::Protocol("incomplete CDC transaction"));
                    }
                    return Ok(stream.confirmed);
                }
                CopyBothFrame::Timeout => false,
                CopyBothFrame::Data => {
                    match WalStreamMessage::decode_borrowed(&frame[sylphx_pgwire::HEADER_LEN..])? {
                        WalStreamMessage::PrimaryKeepalive {
                            reply_requested, ..
                        } => reply_requested,
                        WalStreamMessage::XLogData { data, .. } => {
                            stream.consume(data, max_bytes, sink)?
                        }
                    }
                }
            };
            if immediate || sent.elapsed() >= config.status_interval {
                feedback(&mut stream.repl, stream.confirmed, false)?;
                sent = Instant::now();
            }
        }
        stream.repl.send_copy_done()?;
        Ok(stream.confirmed)
    }

    fn consume(
        &mut self,
        data: &[u8],
        limit: usize,
        sink: &mut impl ChangeSink,
    ) -> Result<bool, Error> {
        self.remaining = self
            .remaining
            .checked_sub(data.len())
            .ok_or(Error::Protocol("CDC transaction exceeds byte limit"))?;
        let message = LogicalMessage::decode(data)?;
        if let LogicalMessage::Begin {
            final_lsn,
            xid,
            commit_time_us,
        } = message
        {
            if self.pending.is_some() {
                return Err(Error::Protocol("nested CDC Begin"));
            }
            self.pending = Some(Transaction {
                xid,
                commit_lsn: final_lsn,
                end_lsn: Lsn::ZERO,
                commit_time_us,
                changes: Vec::new(),
            });
            return Ok(false);
        }
        let tx = self
            .pending
            .as_mut()
            .ok_or(Error::Protocol("expected CDC Begin"))?;
        let relation = |id| {
            self.relations
                .get(&id)
                .cloned()
                .ok_or(Error::Protocol("unknown CDC relation"))
        };
        let row = |id, tuple: &TupleData| {
            let rel = relation(id)?;
            if tuple.columns.len() != rel.columns.len() {
                return Err(Error::Protocol("CDC tuple width mismatch"));
            }
            Ok(rel)
        };
        let change = match message {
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
                    Arc::new(CachedRelation {
                        namespace,
                        name,
                        replica_identity,
                        columns,
                    }),
                );
                return Ok(false);
            }
            LogicalMessage::Insert {
                relation_id, tuple, ..
            } => Change::Insert(row(relation_id, &tuple)?, tuple),
            LogicalMessage::Update {
                relation_id,
                old_tuple,
                new_tuple,
                ..
            } => {
                if let Some((_, old)) = &old_tuple {
                    row(relation_id, old)?;
                }
                Change::Update(row(relation_id, &new_tuple)?, old_tuple, new_tuple)
            }
            LogicalMessage::Delete {
                relation_id,
                kind,
                old_tuple,
                ..
            } => Change::Delete(row(relation_id, &old_tuple)?, kind, old_tuple),
            LogicalMessage::Truncate {
                relation_ids,
                options,
                ..
            } => Change::Truncate(
                options,
                relation_ids
                    .into_iter()
                    .map(relation)
                    .collect::<Result<_, _>>()?,
            ),
            LogicalMessage::Origin { .. } | LogicalMessage::Type { .. } => return Ok(false),
            LogicalMessage::Commit {
                flags: 0,
                commit_lsn,
                end_lsn,
                commit_time_us,
            } => {
                if commit_lsn != tx.commit_lsn
                    || end_lsn <= commit_lsn
                    || commit_time_us != tx.commit_time_us
                {
                    return Err(Error::Protocol("invalid CDC commit boundary"));
                }
                if end_lsn > self.confirmed {
                    tx.end_lsn = end_lsn;
                    sink.commit(self.pending.take().expect("checked above"))?;
                    self.confirmed = end_lsn;
                } else {
                    self.pending = None;
                }
                self.remaining = limit;
                return Ok(true);
            }
            _ => return Err(Error::Protocol("unsupported pgoutput v1 message")),
        };
        tx.changes.push(change);
        Ok(false)
    }
}

/// At-least-once synchronous delivery with a crash-safe local checkpoint.
/// Use a dedicated file in an existing private directory, one writer only.
/// The callback must wait for durable acceptance (e.g. a webhook response),
/// and tolerate retries keyed by stream identity and transaction end LSN.
/// Requires a filesystem supporting atomic rename and directory fsync.
pub struct CheckpointSink<F> {
    path: std::path::PathBuf,
    deliver: F,
    binding: Option<String>,
}

impl<F: FnMut(&Transaction) -> Result<(), Error>> CheckpointSink<F> {
    /// A missing file starts at the slot's current confirmed position.
    pub fn new(path: impl Into<std::path::PathBuf>, deliver: F) -> Self {
        Self {
            path: path.into(),
            deliver,
            binding: None,
        }
    }
}

impl<F: FnMut(&Transaction) -> Result<(), Error>> ChangeSink for CheckpointSink<F> {
    fn resume(&mut self, source: &str, slot: &str, publication: &str) -> Result<Lsn, Error> {
        self.binding = None;
        let prefix = format!("pgoutput-v1 {source:?} {slot:?} {publication:?} ");
        let lsn = match std::fs::read_to_string(&self.path) {
            Ok(text) => text
                .strip_prefix(&prefix)
                .and_then(|s| s.strip_suffix('\n'))
                .and_then(|s| s.parse::<Lsn>().ok())
                .filter(|lsn| *lsn != Lsn::ZERO && text == format!("{prefix}{lsn}\n"))
                .ok_or(Error::Protocol("invalid or mismatched CDC checkpoint"))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Lsn::ZERO,
            Err(e) => return Err(e.into()),
        };
        self.binding = Some(prefix);
        Ok(lsn)
    }

    fn commit(&mut self, transaction: Transaction) -> Result<(), Error> {
        use std::{fs::File, io::Write};
        let prefix = self
            .binding
            .as_ref()
            .ok_or(Error::Protocol("CDC checkpoint not loaded"))?;
        let mut tmp = self.path.clone().into_os_string();
        tmp.push(".pending");
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        let dir = File::open(parent)?;
        (self.deliver)(&transaction)?;
        let mut file = File::create(&tmp)?;
        writeln!(file, "{prefix}{}", transaction.end_lsn)?;
        file.sync_all()?;
        std::fs::rename(tmp, &self.path)?;
        dir.sync_all()?;
        Ok(())
    }
}
