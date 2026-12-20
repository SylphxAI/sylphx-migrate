//! PostgreSQL streaming replication wire framing and `pgoutput` logical decoding codec.
//!
//! Covers:
//! - [`Lsn`]: 64-bit PostgreSQL WAL Log Sequence Number (`HI/LO` hex format).
//! - [`WalStreamMessage`]: Server-to-client `CopyData` payloads inside `CopyBoth`
//!   streaming replication (`XLogData` `'w'` and `PrimaryKeepalive` `'k'`).
//! - [`StandbyMessage`]: Client-to-server `CopyData` payloads inside `CopyBoth`
//!   streaming replication (`StandbyStatusUpdate` `'r'` and `HotStandbyFeedback` `'h'`).
//! - [`LogicalMessage`]: `pgoutput` logical replication protocol (versions 1 and 2,
//!   including streaming in-progress transactions and optional v4 abort metadata).

use crate::frame::{Reader, WireError};
use std::{
    fmt,
    str::FromStr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Seconds between the Unix epoch (`1970-01-01T00:00:00Z`) and the PostgreSQL
/// epoch (`2000-01-01T00:00:00Z`).
pub const PG_EPOCH_UNIX_SECS: i64 = 946_684_800;

/// Converts a [`SystemTime`] into microseconds since the PostgreSQL epoch
/// (`2000-01-01T00:00:00Z`).
#[must_use]
pub fn pg_epoch_micros(time: SystemTime) -> i64 {
    let pg_epoch = UNIX_EPOCH + Duration::from_secs(PG_EPOCH_UNIX_SECS as u64);
    match time.duration_since(pg_epoch) {
        Ok(d) => i64::try_from(d.as_micros()).unwrap_or(i64::MAX),
        Err(err) => {
            let micros = i64::try_from(err.duration().as_micros()).unwrap_or(i64::MAX);
            micros.saturating_neg()
        }
    }
}

/// PostgreSQL 64-bit WAL Log Sequence Number (`X/Y`).
#[derive(Clone, Copy, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Lsn(pub u64);

impl Lsn {
    /// Invalid / unset LSN (`0/0`).
    pub const ZERO: Self = Self(0);

    /// Constructs an [`Lsn`] from a raw 64-bit WAL byte offset.
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw 64-bit WAL byte offset.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for Lsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:X}/{:X}", self.0 >> 32, self.0 & 0xffff_ffff)
    }
}

impl fmt::Debug for Lsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Lsn({self})")
    }
}

impl FromStr for Lsn {
    type Err = WireError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (hi_s, lo_s) = s.trim().split_once('/').ok_or(WireError::InvalidField)?;
        if hi_s.is_empty() || hi_s.len() > 8 || lo_s.is_empty() || lo_s.len() > 8 {
            return Err(WireError::InvalidField);
        }
        let hi = u32::from_str_radix(hi_s, 16).map_err(|_| WireError::InvalidField)?;
        let lo = u32::from_str_radix(lo_s, 16).map_err(|_| WireError::InvalidField)?;
        Ok(Self((u64::from(hi) << 32) | u64::from(lo)))
    }
}

/// Server-to-client streaming replication payload carried inside a `CopyData` (`'d'`)
/// frame after `CopyBothResponse` (`'W'`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WalStreamMessage<B = Vec<u8>> {
    /// WAL data segment (`'w'`), carrying a `pgoutput` logical message in logical mode.
    XLogData {
        /// Starting WAL position of this data payload.
        wal_start: Lsn,
        /// Current end of WAL on the upstream server.
        wal_end: Lsn,
        /// Server clock at send time (microseconds since 2000-01-01 UTC).
        server_time_us: i64,
        /// Raw WAL or logical decoding payload bytes.
        data: B,
    },
    /// Primary keepalive heartbeat (`'k'`).
    PrimaryKeepalive {
        /// Current end of WAL on the upstream server.
        wal_end: Lsn,
        /// Server clock at send time (microseconds since 2000-01-01 UTC).
        server_time_us: i64,
        /// True when the upstream requests an immediate [`StandbyMessage::StatusUpdate`].
        reply_requested: bool,
    },
}

impl WalStreamMessage {
    /// Decodes a `CopyData` payload sent by a PostgreSQL WAL sender.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        Self::parse(bytes)
    }

    /// Decode without copying the XLogData payload out of the CopyData frame.
    pub fn decode_borrowed(bytes: &[u8]) -> Result<WalStreamMessage<&[u8]>, WireError> {
        WalStreamMessage::parse(bytes)
    }
}

impl<B> WalStreamMessage<B> {
    fn parse<'a>(bytes: &'a [u8]) -> Result<Self, WireError>
    where
        B: From<&'a [u8]>,
    {
        let mut r = Reader(bytes);
        let tag = r.u8()?;
        let msg = match tag {
            b'w' => {
                let wal_start = Lsn(read_u64(&mut r)?);
                let wal_end = Lsn(read_u64(&mut r)?);
                let server_time_us = read_i64(&mut r)?;
                let data = B::from(r.rest());
                Self::XLogData {
                    wal_start,
                    wal_end,
                    server_time_us,
                    data,
                }
            }
            b'k' => {
                let wal_end = Lsn(read_u64(&mut r)?);
                let server_time_us = read_i64(&mut r)?;
                let reply_requested = read_bool(&mut r)?;
                r.end()?;
                Self::PrimaryKeepalive {
                    wal_end,
                    server_time_us,
                    reply_requested,
                }
            }
            _ => return Err(WireError::UnexpectedTag(tag)),
        };
        Ok(msg)
    }
}

impl WalStreamMessage {
    /// Encodes this message into a `CopyData` payload byte vector.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::XLogData {
                wal_start,
                wal_end,
                server_time_us,
                data,
            } => {
                let mut out = Vec::with_capacity(25 + data.len());
                out.push(b'w');
                out.extend_from_slice(&wal_start.0.to_be_bytes());
                out.extend_from_slice(&wal_end.0.to_be_bytes());
                out.extend_from_slice(&server_time_us.to_be_bytes());
                out.extend_from_slice(data);
                out
            }
            Self::PrimaryKeepalive {
                wal_end,
                server_time_us,
                reply_requested,
            } => {
                let mut out = Vec::with_capacity(18);
                out.push(b'k');
                out.extend_from_slice(&wal_end.0.to_be_bytes());
                out.extend_from_slice(&server_time_us.to_be_bytes());
                out.push(u8::from(*reply_requested));
                out
            }
        }
    }
}

/// Client-to-server streaming replication feedback carried inside a frontend
/// `CopyData` (`'d'`) frame during `CopyBoth` streaming replication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StandbyMessage {
    /// Standby status update (`'r'`, 34 bytes) acknowledging WAL receipt, flush, and apply.
    StatusUpdate {
        /// Last WAL byte + 1 received and written to disk (or memory buffer).
        write_lsn: Lsn,
        /// Last WAL byte + 1 durably flushed to disk.
        flush_lsn: Lsn,
        /// Last WAL byte + 1 atomically applied to the replica database.
        apply_lsn: Lsn,
        /// Client clock at send time (microseconds since 2000-01-01 UTC).
        client_time_us: i64,
        /// True when the standby requests an immediate keepalive reply from the server.
        reply_requested: bool,
    },
    /// Hot standby feedback (`'h'`, 25 bytes) advertising active reader xmin horizons.
    HotStandbyFeedback {
        /// Client clock at send time (microseconds since 2000-01-01 UTC).
        client_time_us: i64,
        /// Oldest global transaction ID still needed by the standby.
        xmin: u32,
        /// Epoch of `xmin`.
        xmin_epoch: u32,
        /// Oldest catalog transaction ID still needed by logical decoding.
        catalog_xmin: u32,
        /// Epoch of `catalog_xmin`.
        catalog_xmin_epoch: u32,
    },
}

impl StandbyMessage {
    /// Encodes this standby message into a `CopyData` payload byte vector.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match *self {
            Self::StatusUpdate {
                write_lsn,
                flush_lsn,
                apply_lsn,
                client_time_us,
                reply_requested,
            } => {
                let mut out = Vec::with_capacity(34);
                out.push(b'r');
                out.extend_from_slice(&write_lsn.0.to_be_bytes());
                out.extend_from_slice(&flush_lsn.0.to_be_bytes());
                out.extend_from_slice(&apply_lsn.0.to_be_bytes());
                out.extend_from_slice(&client_time_us.to_be_bytes());
                out.push(u8::from(reply_requested));
                out
            }
            Self::HotStandbyFeedback {
                client_time_us,
                xmin,
                xmin_epoch,
                catalog_xmin,
                catalog_xmin_epoch,
            } => {
                let mut out = Vec::with_capacity(25);
                out.push(b'h');
                out.extend_from_slice(&client_time_us.to_be_bytes());
                out.extend_from_slice(&xmin.to_be_bytes());
                out.extend_from_slice(&xmin_epoch.to_be_bytes());
                out.extend_from_slice(&catalog_xmin.to_be_bytes());
                out.extend_from_slice(&catalog_xmin_epoch.to_be_bytes());
                out
            }
        }
    }

    /// Decodes a `CopyData` payload sent by a standby/logical replication client.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader(bytes);
        let tag = r.u8()?;
        let msg = match tag {
            b'r' => Self::StatusUpdate {
                write_lsn: Lsn(read_u64(&mut r)?),
                flush_lsn: Lsn(read_u64(&mut r)?),
                apply_lsn: Lsn(read_u64(&mut r)?),
                client_time_us: read_i64(&mut r)?,
                reply_requested: read_bool(&mut r)?,
            },
            b'h' => Self::HotStandbyFeedback {
                client_time_us: read_i64(&mut r)?,
                xmin: r.u32()?,
                xmin_epoch: r.u32()?,
                catalog_xmin: r.u32()?,
                catalog_xmin_epoch: r.u32()?,
            },
            _ => return Err(WireError::UnexpectedTag(tag)),
        };
        r.end()?;
        Ok(msg)
    }
}

/// Replica identity setting reported in a `pgoutput` `Relation` (`'R'`) message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplicaIdentity {
    /// Primary key (`'d'`).
    Default,
    /// No replica identity (`'n'`).
    Nothing,
    /// All columns logged for `UPDATE`/`DELETE` (`'f'`).
    Full,
    /// Specific unique index (`'i'`).
    Index,
}

impl ReplicaIdentity {
    fn decode(byte: u8) -> Result<Self, WireError> {
        match byte {
            b'd' => Ok(Self::Default),
            b'n' => Ok(Self::Nothing),
            b'f' => Ok(Self::Full),
            b'i' => Ok(Self::Index),
            _ => Err(WireError::InvalidField),
        }
    }

    const fn encode(self) -> u8 {
        match self {
            Self::Default => b'd',
            Self::Nothing => b'n',
            Self::Full => b'f',
            Self::Index => b'i',
        }
    }
}

/// Column descriptor inside a `pgoutput` `Relation` (`'R'`) message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelationColumn {
    /// Column flags bitmask (`0x01` = part of replica identity key).
    pub flags: u8,
    /// Column name.
    pub name: String,
    /// PostgreSQL data type OID.
    pub type_oid: u32,
    /// PostgreSQL `atttypmod` type modifier (`-1` when unspecified).
    pub type_modifier: i32,
}

impl RelationColumn {
    /// Returns `true` if this column belongs to the relation's replica identity key.
    #[must_use]
    pub const fn is_key(&self) -> bool {
        (self.flags & 1) != 0
    }
}

/// Single column value inside a `pgoutput` [`TupleData`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TupleColumn<B = Vec<u8>> {
    /// SQL `NULL` (`'n'`).
    Null,
    /// Unchanged TOASTed column omitted by PostgreSQL in `UPDATE` (`'u'`).
    UnchangedToast,
    /// Text-formatted column payload (`'t'`).
    Text(B),
    /// Binary-formatted column payload (`'b'`, `pgoutput` with `binary 'true'`).
    Binary(B),
}

impl TupleColumn {
    /// Returns the text payload as UTF-8 `&str` if this column is [`Self::Text`].
    pub fn as_text_str(&self) -> Result<Option<&str>, WireError> {
        match self {
            Self::Text(bytes) => std::str::from_utf8(bytes)
                .map(Some)
                .map_err(|_| WireError::InvalidUtf8),
            Self::Null | Self::UnchangedToast | Self::Binary(_) => Ok(None),
        }
    }
}

/// Row tuple carried by `pgoutput` `Insert`, `Update`, and `Delete` messages.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TupleData<B = Vec<u8>> {
    /// Column values in relation column order.
    pub columns: Vec<TupleColumn<B>>,
}

impl<B> TupleData<B> {
    fn decode<'a>(r: &mut Reader<'a>) -> Result<Self, WireError>
    where
        B: From<&'a [u8]>,
    {
        let count = usize::from(r.u16()?);
        if count > r.0.len() {
            return Err(WireError::InvalidLength);
        }
        let mut columns = Vec::with_capacity(count);
        for _ in 0..count {
            let kind = r.u8()?;
            let col = match kind {
                b'n' => TupleColumn::Null,
                b'u' => TupleColumn::UnchangedToast,
                b't' => TupleColumn::Text(read_non_neg_bytes(r)?),
                b'b' => TupleColumn::Binary(read_non_neg_bytes(r)?),
                _ => return Err(WireError::InvalidField),
            };
            columns.push(col);
        }
        Ok(Self { columns })
    }
}

impl TupleData {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        let count = u16::try_from(self.columns.len()).map_err(|_| WireError::InvalidLength)?;
        out.extend_from_slice(&count.to_be_bytes());
        for col in &self.columns {
            match col {
                TupleColumn::Null => out.push(b'n'),
                TupleColumn::UnchangedToast => out.push(b'u'),
                TupleColumn::Text(bytes) => {
                    let len = i32::try_from(bytes.len()).map_err(|_| WireError::InvalidLength)?;
                    out.push(b't');
                    out.extend_from_slice(&len.to_be_bytes());
                    out.extend_from_slice(bytes);
                }
                TupleColumn::Binary(bytes) => {
                    let len = i32::try_from(bytes.len()).map_err(|_| WireError::InvalidLength)?;
                    out.push(b'b');
                    out.extend_from_slice(&len.to_be_bytes());
                    out.extend_from_slice(bytes);
                }
            }
        }
        Ok(())
    }
}

/// Discriminator for the old tuple emitted by `pgoutput` `Update` and `Delete`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OldTupleKind {
    /// Only replica identity key columns are present (`'K'`).
    Key,
    /// Full old row tuple is present (`'O'`, `REPLICA IDENTITY FULL`).
    Full,
}

impl OldTupleKind {
    fn decode(tag: u8) -> Result<Self, WireError> {
        match tag {
            b'K' => Ok(Self::Key),
            b'O' => Ok(Self::Full),
            _ => Err(WireError::InvalidField),
        }
    }

    const fn encode(self) -> u8 {
        match self {
            Self::Key => b'K',
            Self::Full => b'O',
        }
    }
}

/// Options bitfield carried by `pgoutput` `Truncate` (`'T'`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TruncateOptions(pub u8);

impl TruncateOptions {
    /// Bit 0: `TRUNCATE ... CASCADE`.
    pub const CASCADE: u8 = 1;
    /// Bit 1: `TRUNCATE ... RESTART IDENTITY`.
    pub const RESTART_IDENTITY: u8 = 2;

    /// Returns `true` if `CASCADE` was specified.
    #[must_use]
    pub const fn cascade(self) -> bool {
        (self.0 & Self::CASCADE) != 0
    }

    /// Returns `true` if `RESTART IDENTITY` was specified.
    #[must_use]
    pub const fn restart_identity(self) -> bool {
        (self.0 & Self::RESTART_IDENTITY) != 0
    }
}

/// Logical replication message decoded from `pgoutput` (`proto_version` 1 or 2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LogicalMessage<B = Vec<u8>> {
    /// Start of a non-streamed committed transaction (`'B'`).
    Begin {
        /// Final LSN of the transaction.
        final_lsn: Lsn,
        /// Commit timestamp in microseconds since 2000-01-01 UTC.
        commit_time_us: i64,
        /// Transaction ID (XID).
        xid: u32,
    },
    /// Commit of a non-streamed transaction (`'C'`).
    Commit {
        /// Unused commit flags (currently `0`).
        flags: u8,
        /// LSN of the commit record.
        commit_lsn: Lsn,
        /// End LSN of the transaction.
        end_lsn: Lsn,
        /// Commit timestamp in microseconds since 2000-01-01 UTC.
        commit_time_us: i64,
    },
    /// Replication origin metadata (`'O'`).
    Origin {
        /// Commit LSN on the origin server.
        commit_lsn: Lsn,
        /// Origin name.
        name: String,
    },
    /// Table schema descriptor (`'R'`).
    Relation {
        /// Subtransaction XID when emitted inside a v2 streaming block.
        xid: Option<u32>,
        /// Relation OID on the publisher.
        relation_id: u32,
        /// Schema name (empty string denotes `pg_catalog`).
        namespace: String,
        /// Relation name.
        name: String,
        /// Replica identity mode.
        replica_identity: ReplicaIdentity,
        /// Column descriptors in attribute order.
        columns: Vec<RelationColumn>,
    },
    /// Custom/enum/domain type metadata (`'Y'`).
    Type {
        /// Subtransaction XID when emitted inside a v2 streaming block.
        xid: Option<u32>,
        /// Type OID on the publisher.
        type_oid: u32,
        /// Schema name (empty string denotes `pg_catalog`).
        namespace: String,
        /// Type name.
        name: String,
    },
    /// Row insertion (`'I'`).
    Insert {
        /// Subtransaction XID when emitted inside a v2 streaming block.
        xid: Option<u32>,
        /// Target relation OID (matches an earlier [`Self::Relation`]).
        relation_id: u32,
        /// New row tuple.
        tuple: TupleData<B>,
    },
    /// Row update (`'U'`).
    Update {
        /// Subtransaction XID when emitted inside a v2 streaming block.
        xid: Option<u32>,
        /// Target relation OID.
        relation_id: u32,
        /// Optional old key or full tuple when replica identity changed or `FULL`.
        old_tuple: Option<(OldTupleKind, TupleData<B>)>,
        /// Replacement row tuple.
        new_tuple: TupleData<B>,
    },
    /// Row deletion (`'D'`).
    Delete {
        /// Subtransaction XID when emitted inside a v2 streaming block.
        xid: Option<u32>,
        /// Target relation OID.
        relation_id: u32,
        /// Whether `old_tuple` carries replica identity keys (`Key`) or all columns (`Full`).
        kind: OldTupleKind,
        /// Identifying old tuple.
        old_tuple: TupleData<B>,
    },
    /// Table truncation (`'T'`).
    Truncate {
        /// Subtransaction XID when emitted inside a v2 streaming block.
        xid: Option<u32>,
        /// Truncate flags (`CASCADE`, `RESTART IDENTITY`).
        options: TruncateOptions,
        /// Relation OIDs truncated by this statement.
        relation_ids: Vec<u32>,
    },
    /// Generic logical decoding message from `pg_logical_emit_message` (`'M'`).
    Message {
        /// Subtransaction XID when emitted inside a v2 streaming block.
        xid: Option<u32>,
        /// Flags (`bit 0` = transactional).
        flags: u8,
        /// LSN of the logical message.
        lsn: Lsn,
        /// User-supplied prefix string.
        prefix: String,
        /// Raw message payload.
        content: B,
    },
    /// Start of a v2 streamed in-progress transaction segment (`'S'`).
    StreamStart {
        /// Top-level transaction ID.
        xid: u32,
        /// True for the first segment of this transaction.
        first_segment: bool,
    },
    /// End of a v2 streamed in-progress transaction segment (`'E'`).
    StreamStop,
    /// Final commit of a v2 streamed transaction (`'c'`).
    StreamCommit {
        /// Top-level transaction ID.
        xid: u32,
        /// Unused commit flags (currently `0`).
        flags: u8,
        /// LSN of the commit record.
        commit_lsn: Lsn,
        /// End LSN of the transaction.
        end_lsn: Lsn,
        /// Commit timestamp in microseconds since 2000-01-01 UTC.
        commit_time_us: i64,
    },
    /// Abort of a v2 streamed transaction or subtransaction (`'A'`).
    StreamAbort {
        /// Top-level transaction ID.
        xid: u32,
        /// Aborted transaction or subtransaction ID.
        subxid: u32,
        /// Optional abort LSN (emitted in `pgoutput` `proto_version >= 4`).
        abort_lsn: Option<Lsn>,
        /// Optional abort timestamp in microseconds since 2000-01-01 UTC (`proto_version >= 4`).
        abort_time_us: Option<i64>,
    },
}

impl LogicalMessage {
    /// Decodes a `pgoutput` message in standard (`proto_version = 1` or non-streaming) mode.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        Self::decode_with_streaming(bytes, false)
    }

    /// Decodes a `pgoutput` message, setting `in_stream = true` between
    /// [`Self::StreamStart`] and [`Self::StreamStop`] in `proto_version >= 2`
    /// streaming mode (where change messages carry a leading `u32` subxid).
    pub fn decode_with_streaming(bytes: &[u8], in_stream: bool) -> Result<Self, WireError> {
        Self::parse(bytes, in_stream)
    }

    /// Borrow text, binary and message payloads directly from the WAL frame.
    /// Relation metadata remains owned so consumers can cache it across frames.
    pub fn decode_borrowed(
        bytes: &[u8],
        in_stream: bool,
    ) -> Result<LogicalMessage<&[u8]>, WireError> {
        LogicalMessage::parse(bytes, in_stream)
    }
}

impl<B> LogicalMessage<B> {
    fn parse<'a>(bytes: &'a [u8], in_stream: bool) -> Result<Self, WireError>
    where
        B: From<&'a [u8]>,
    {
        let mut r = Reader(bytes);
        let tag = r.u8()?;
        let msg = match tag {
            b'B' => Self::Begin {
                final_lsn: Lsn(read_u64(&mut r)?),
                commit_time_us: read_i64(&mut r)?,
                xid: r.u32()?,
            },
            b'C' => Self::Commit {
                flags: read_flags(&mut r, 0)?,
                commit_lsn: Lsn(read_u64(&mut r)?),
                end_lsn: Lsn(read_u64(&mut r)?),
                commit_time_us: read_i64(&mut r)?,
            },
            b'O' => Self::Origin {
                commit_lsn: Lsn(read_u64(&mut r)?),
                name: r.string()?.to_owned(),
            },
            b'R' => {
                let xid = if in_stream { Some(r.u32()?) } else { None };
                let relation_id = r.u32()?;
                let namespace = r.string()?.to_owned();
                let name = r.string()?.to_owned();
                let replica_identity = ReplicaIdentity::decode(r.u8()?)?;
                let col_count = usize::from(r.u16()?);
                if col_count > r.0.len() / 10 {
                    return Err(WireError::InvalidLength);
                }
                let mut columns = Vec::with_capacity(col_count);
                for _ in 0..col_count {
                    let flags = read_flags(&mut r, 1)?;
                    let col_name = r.string()?.to_owned();
                    let type_oid = r.u32()?;
                    let type_modifier = r.i32()?;
                    columns.push(RelationColumn {
                        flags,
                        name: col_name,
                        type_oid,
                        type_modifier,
                    });
                }
                Self::Relation {
                    xid,
                    relation_id,
                    namespace,
                    name,
                    replica_identity,
                    columns,
                }
            }
            b'Y' => {
                let xid = if in_stream { Some(r.u32()?) } else { None };
                let type_oid = r.u32()?;
                let namespace = r.string()?.to_owned();
                let name = r.string()?.to_owned();
                Self::Type {
                    xid,
                    type_oid,
                    namespace,
                    name,
                }
            }
            b'I' => {
                let xid = if in_stream { Some(r.u32()?) } else { None };
                let relation_id = r.u32()?;
                if r.u8()? != b'N' {
                    return Err(WireError::InvalidField);
                }
                let tuple = TupleData::decode(&mut r)?;
                Self::Insert {
                    xid,
                    relation_id,
                    tuple,
                }
            }
            b'U' => {
                let xid = if in_stream { Some(r.u32()?) } else { None };
                let relation_id = r.u32()?;
                let marker = r.u8()?;
                let old_tuple = match marker {
                    b'N' => None,
                    marker => {
                        let kind = OldTupleKind::decode(marker)?;
                        let old = TupleData::decode(&mut r)?;
                        if r.u8()? != b'N' {
                            return Err(WireError::InvalidField);
                        }
                        Some((kind, old))
                    }
                };
                let new_tuple = TupleData::decode(&mut r)?;
                Self::Update {
                    xid,
                    relation_id,
                    old_tuple,
                    new_tuple,
                }
            }
            b'D' => {
                let xid = if in_stream { Some(r.u32()?) } else { None };
                let relation_id = r.u32()?;
                let kind = OldTupleKind::decode(r.u8()?)?;
                let old_tuple = TupleData::decode(&mut r)?;
                Self::Delete {
                    xid,
                    relation_id,
                    kind,
                    old_tuple,
                }
            }
            b'T' => {
                let xid = if in_stream { Some(r.u32()?) } else { None };
                let n_rels = usize::try_from(r.u32()?).map_err(|_| WireError::InvalidLength)?;
                let options = TruncateOptions(read_flags(
                    &mut r,
                    TruncateOptions::CASCADE | TruncateOptions::RESTART_IDENTITY,
                )?);
                if n_rels > r.0.len() / 4 {
                    return Err(WireError::InvalidLength);
                }
                let mut relation_ids = Vec::with_capacity(n_rels);
                for _ in 0..n_rels {
                    relation_ids.push(r.u32()?);
                }
                Self::Truncate {
                    xid,
                    options,
                    relation_ids,
                }
            }
            b'M' => {
                let xid = if in_stream { Some(r.u32()?) } else { None };
                let flags = read_flags(&mut r, 1)?;
                let lsn = Lsn(read_u64(&mut r)?);
                let prefix = r.string()?.to_owned();
                let content = read_non_neg_bytes(&mut r)?;
                Self::Message {
                    xid,
                    flags,
                    lsn,
                    prefix,
                    content,
                }
            }
            b'S' => Self::StreamStart {
                xid: r.u32()?,
                first_segment: read_bool(&mut r)?,
            },
            b'E' => Self::StreamStop,
            b'c' => Self::StreamCommit {
                xid: r.u32()?,
                flags: read_flags(&mut r, 0)?,
                commit_lsn: Lsn(read_u64(&mut r)?),
                end_lsn: Lsn(read_u64(&mut r)?),
                commit_time_us: read_i64(&mut r)?,
            },
            b'A' => {
                let xid = r.u32()?;
                let subxid = r.u32()?;
                let (abort_lsn, abort_time_us) = if r.0.is_empty() {
                    (None, None)
                } else {
                    (Some(Lsn(read_u64(&mut r)?)), Some(read_i64(&mut r)?))
                };
                Self::StreamAbort {
                    xid,
                    subxid,
                    abort_lsn,
                    abort_time_us,
                }
            }
            _ => return Err(WireError::UnexpectedTag(tag)),
        };
        r.end()?;
        Ok(msg)
    }
}

impl LogicalMessage {
    /// Encodes this `pgoutput` message into wire bytes (suitable for [`WalStreamMessage::XLogData`]).
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::new();
        match self {
            Self::Begin {
                final_lsn,
                commit_time_us,
                xid,
            } => {
                out.push(b'B');
                out.extend_from_slice(&final_lsn.0.to_be_bytes());
                out.extend_from_slice(&commit_time_us.to_be_bytes());
                out.extend_from_slice(&xid.to_be_bytes());
            }
            Self::Commit {
                flags,
                commit_lsn,
                end_lsn,
                commit_time_us,
            } => {
                out.push(b'C');
                out.push(*flags);
                out.extend_from_slice(&commit_lsn.0.to_be_bytes());
                out.extend_from_slice(&end_lsn.0.to_be_bytes());
                out.extend_from_slice(&commit_time_us.to_be_bytes());
            }
            Self::Origin { commit_lsn, name } => {
                out.push(b'O');
                out.extend_from_slice(&commit_lsn.0.to_be_bytes());
                write_cstring(&mut out, name)?;
            }
            Self::Relation {
                xid,
                relation_id,
                namespace,
                name,
                replica_identity,
                columns,
            } => {
                out.push(b'R');
                if let Some(x) = xid {
                    out.extend_from_slice(&x.to_be_bytes());
                }
                out.extend_from_slice(&relation_id.to_be_bytes());
                write_cstring(&mut out, namespace)?;
                write_cstring(&mut out, name)?;
                out.push(replica_identity.encode());
                let count = u16::try_from(columns.len()).map_err(|_| WireError::InvalidLength)?;
                out.extend_from_slice(&count.to_be_bytes());
                for col in columns {
                    out.push(col.flags);
                    write_cstring(&mut out, &col.name)?;
                    out.extend_from_slice(&col.type_oid.to_be_bytes());
                    out.extend_from_slice(&col.type_modifier.to_be_bytes());
                }
            }
            Self::Type {
                xid,
                type_oid,
                namespace,
                name,
            } => {
                out.push(b'Y');
                if let Some(x) = xid {
                    out.extend_from_slice(&x.to_be_bytes());
                }
                out.extend_from_slice(&type_oid.to_be_bytes());
                write_cstring(&mut out, namespace)?;
                write_cstring(&mut out, name)?;
            }
            Self::Insert {
                xid,
                relation_id,
                tuple,
            } => {
                out.push(b'I');
                if let Some(x) = xid {
                    out.extend_from_slice(&x.to_be_bytes());
                }
                out.extend_from_slice(&relation_id.to_be_bytes());
                out.push(b'N');
                tuple.encode(&mut out)?;
            }
            Self::Update {
                xid,
                relation_id,
                old_tuple,
                new_tuple,
            } => {
                out.push(b'U');
                if let Some(x) = xid {
                    out.extend_from_slice(&x.to_be_bytes());
                }
                out.extend_from_slice(&relation_id.to_be_bytes());
                if let Some((kind, old)) = old_tuple {
                    out.push(kind.encode());
                    old.encode(&mut out)?;
                }
                out.push(b'N');
                new_tuple.encode(&mut out)?;
            }
            Self::Delete {
                xid,
                relation_id,
                kind,
                old_tuple,
            } => {
                out.push(b'D');
                if let Some(x) = xid {
                    out.extend_from_slice(&x.to_be_bytes());
                }
                out.extend_from_slice(&relation_id.to_be_bytes());
                out.push(kind.encode());
                old_tuple.encode(&mut out)?;
            }
            Self::Truncate {
                xid,
                options,
                relation_ids,
            } => {
                out.push(b'T');
                if let Some(x) = xid {
                    out.extend_from_slice(&x.to_be_bytes());
                }
                let n = u32::try_from(relation_ids.len()).map_err(|_| WireError::InvalidLength)?;
                out.extend_from_slice(&n.to_be_bytes());
                out.push(options.0);
                for oid in relation_ids {
                    out.extend_from_slice(&oid.to_be_bytes());
                }
            }
            Self::Message {
                xid,
                flags,
                lsn,
                prefix,
                content,
            } => {
                out.push(b'M');
                if let Some(x) = xid {
                    out.extend_from_slice(&x.to_be_bytes());
                }
                out.push(*flags);
                out.extend_from_slice(&lsn.0.to_be_bytes());
                write_cstring(&mut out, prefix)?;
                let len = i32::try_from(content.len()).map_err(|_| WireError::InvalidLength)?;
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(content);
            }
            Self::StreamStart { xid, first_segment } => {
                out.push(b'S');
                out.extend_from_slice(&xid.to_be_bytes());
                out.push(u8::from(*first_segment));
            }
            Self::StreamStop => out.push(b'E'),
            Self::StreamCommit {
                xid,
                flags,
                commit_lsn,
                end_lsn,
                commit_time_us,
            } => {
                out.push(b'c');
                out.extend_from_slice(&xid.to_be_bytes());
                out.push(*flags);
                out.extend_from_slice(&commit_lsn.0.to_be_bytes());
                out.extend_from_slice(&end_lsn.0.to_be_bytes());
                out.extend_from_slice(&commit_time_us.to_be_bytes());
            }
            Self::StreamAbort {
                xid,
                subxid,
                abort_lsn,
                abort_time_us,
            } => {
                out.push(b'A');
                out.extend_from_slice(&xid.to_be_bytes());
                out.extend_from_slice(&subxid.to_be_bytes());
                match (abort_lsn, abort_time_us) {
                    (Some(lsn), Some(ts)) => {
                        out.extend_from_slice(&lsn.0.to_be_bytes());
                        out.extend_from_slice(&ts.to_be_bytes());
                    }
                    (None, None) => {}
                    _ => return Err(WireError::InvalidField),
                }
            }
        }
        Ok(out)
    }
}

#[inline]
fn read_u64(r: &mut Reader<'_>) -> Result<u64, WireError> {
    Ok(u64::from_be_bytes(r.array()?))
}

#[inline]
fn read_i64(r: &mut Reader<'_>) -> Result<i64, WireError> {
    Ok(i64::from_be_bytes(r.array()?))
}

// Fail closed rather than acknowledge a change whose semantics we don't know.
#[inline]
fn read_flags(r: &mut Reader<'_>, allowed: u8) -> Result<u8, WireError> {
    let flags = r.u8()?;
    if flags & !allowed != 0 {
        return Err(WireError::InvalidField);
    }
    Ok(flags)
}

#[inline]
fn read_bool(r: &mut Reader<'_>) -> Result<bool, WireError> {
    match r.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(WireError::InvalidField),
    }
}

fn read_non_neg_bytes<'a, B: From<&'a [u8]>>(r: &mut Reader<'a>) -> Result<B, WireError> {
    r.value()?.map(B::from).ok_or(WireError::InvalidLength)
}

fn write_cstring(out: &mut Vec<u8>, s: &str) -> Result<(), WireError> {
    if s.as_bytes().contains(&0) {
        return Err(WireError::InvalidField);
    }
    out.extend_from_slice(s.as_bytes());
    out.push(0);
    Ok(())
}

#[cfg(test)]
mod tests;
