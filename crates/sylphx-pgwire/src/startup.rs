//! Untagged startup, encryption negotiation and cancellation packets.

use crate::{
    WireError,
    frame::{Reader, Writer, exact_len},
};

/// Maximum size of an untagged startup packet, including its length field.
pub const MAX_STARTUP_PACKET_LEN: u32 = 10_000;
pub(crate) const SSL_REQUEST: u32 = 80_877_103;
const GSSENC_REQUEST: u32 = 80_877_104;
const CANCEL_REQUEST: u32 = 80_877_102;

/// Supported PostgreSQL startup protocol versions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolVersion {
    /// Protocol 3.0 with a four-byte cancellation key.
    V30,
    /// Protocol 3.2 with a variable-length cancellation key.
    V32,
}

impl ProtocolVersion {
    /// Packed major and minor version word as sent in a startup message.
    pub const fn code(self) -> u32 {
        match self {
            Self::V30 => 0x0003_0000,
            Self::V32 => 0x0003_0002,
        }
    }
    /// Checks a cancellation key against the negotiated protocol version.
    pub const fn accepts_cancel_key(self, bytes: &[u8]) -> bool {
        match self {
            Self::V30 => bytes.len() == 4,
            Self::V32 => bytes.len() >= 4 && bytes.len() <= 256,
        }
    }
}

/// A startup version and ordered parameter pairs, including protocol options.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StartupMessage {
    /// Requested protocol version.
    pub version: ProtocolVersion,
    /// UTF-8 key/value pairs. Keys must be nonempty.
    pub params: Vec<(String, String)>,
}

/// A message sent before tagged frames or on a separate cancellation connection.
#[derive(Clone, Eq, PartialEq)]
pub enum StartupPacket {
    /// Startup message with connection parameters.
    Startup(StartupMessage),
    /// Request to negotiate TLS encryption (code 80877103).
    SslRequest,
    /// Request to negotiate GSSAPI encryption (code 80877104).
    GssEncRequest,
    /// Cancellation request (code 80877102). Its frame does not convey a protocol version.
    CancelRequest {
        /// Backend process identifier.
        process_id: u32,
        /// Opaque cancellation key, four bytes in v3.0 and 4–256 bytes in v3.2.
        secret_key: Vec<u8>,
    },
}

impl std::fmt::Debug for StartupPacket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Startup(m) => f
                .debug_tuple("Startup")
                .field(&m.version)
                .finish_non_exhaustive(),
            Self::SslRequest => f.write_str("SslRequest"),
            Self::GssEncRequest => f.write_str("GssEncRequest"),
            Self::CancelRequest { process_id, .. } => f
                .debug_struct("CancelRequest")
                .field("process_id", process_id)
                .finish_non_exhaustive(),
        }
    }
}

impl StartupPacket {
    /// Decodes exactly one packet with the default startup cap.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        Self::decode_with_limit(bytes, MAX_STARTUP_PACKET_LEN)
    }
    /// Decodes exactly one packet using the smaller of `limit` and the startup cap.
    /// Check a cancellation key's version against the target session separately.
    pub fn decode_with_limit(bytes: &[u8], limit: u32) -> Result<Self, WireError> {
        let (len, body) = bytes.split_first_chunk().ok_or(WireError::Incomplete)?;
        let len = u32::from_be_bytes(*len);
        if !(8..=i32::MAX as u32).contains(&len) {
            return Err(WireError::InvalidLength);
        }
        if len > limit.min(MAX_STARTUP_PACKET_LEN) {
            return Err(WireError::TooLarge);
        }
        exact_len(body.len(), len as usize - 4)?;
        let mut r = Reader(body);
        let packet = match r.u32()? {
            SSL_REQUEST => Self::SslRequest,
            GSSENC_REQUEST => Self::GssEncRequest,
            CANCEL_REQUEST => {
                let process_id = r.u32()?;
                let key = r.rest();
                if !ProtocolVersion::V32.accepts_cancel_key(key) {
                    return Err(WireError::InvalidLength);
                }
                Self::CancelRequest {
                    process_id,
                    secret_key: key.to_vec(),
                }
            }
            code @ (0x0003_0000 | 0x0003_0002) => {
                let version = if code == ProtocolVersion::V30.code() {
                    ProtocolVersion::V30
                } else {
                    ProtocolVersion::V32
                };
                let mut params = Vec::new();
                loop {
                    let key = r.string()?;
                    if key.is_empty() {
                        break;
                    }
                    params.push((key.to_owned(), r.string()?.to_owned()));
                }
                Self::Startup(StartupMessage { version, params })
            }
            other => return Err(WireError::UnsupportedStartupCode(other)),
        };
        r.end()?;
        Ok(packet)
    }
    /// Encodes a packet within [`MAX_STARTUP_PACKET_LEN`].
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut bytes = Vec::new();
        let mut w = Writer::new(&mut bytes, None, MAX_STARTUP_PACKET_LEN)?;
        match self {
            Self::SslRequest => w.u32(SSL_REQUEST)?,
            Self::GssEncRequest => w.u32(GSSENC_REQUEST)?,
            Self::CancelRequest {
                process_id,
                secret_key,
            } => {
                if !ProtocolVersion::V32.accepts_cancel_key(secret_key) {
                    return Err(WireError::InvalidLength);
                }
                w.u32(CANCEL_REQUEST)?;
                w.u32(*process_id)?;
                w.put(secret_key)?;
            }
            Self::Startup(message) => {
                w.u32(message.version.code())?;
                for (key, value) in &message.params {
                    if key.is_empty() {
                        return Err(WireError::InvalidField);
                    }
                    w.string(key)?;
                    w.string(value)?;
                }
                w.u8(0)?;
            }
        }
        w.finish();
        Ok(bytes)
    }
}
