//! PostgreSQL v3 startup, message framing, and SCRAM authentication.
//!
//! The codec handles complete frames and UTF-8 protocol strings. Transport,
//! character encoding negotiation and session policy belong to the caller.
//! The default `tls` feature provides PostgreSQL TLS 1.3 negotiation and
//! certificate channel binding for SCRAM-SHA-256-PLUS.

use std::io::{self, Read};

mod frame;

pub mod backend;
pub mod frontend;
pub mod pipeline;
pub mod replication;
pub mod scram;
pub mod startup;
#[cfg(feature = "tls")]
pub mod tls;

pub use backend::{
    BackendMessage, BackendMessageRef, BackendScratch, CopyFormat, DiagnosticFields,
    FieldDescription, TxStatus,
};
pub use frame::{FormatCode, WireError};
pub use frontend::{
    AuthPhase, DescribeTarget, FrontendMessage, FrontendMessageRef, FrontendScratch,
    SaslInitialResponse,
};
pub use replication::{
    LogicalMessage, Lsn, OldTupleKind, RelationColumn, ReplicaIdentity, StandbyMessage,
    TruncateOptions, TupleColumn, TupleData, WalStreamMessage, pg_epoch_micros,
};
pub use scram::{
    ChannelBindingPolicy, ScramClient, ScramClientKey, ScramClientWaitingServerFinal, ScramError,
    ScramServerChallenge, ScramVerifier, mock_scram_verifier,
};
pub use startup::{ProtocolVersion, StartupMessage, StartupPacket};

/// Bytes required for a tag followed by a big-endian message length.
pub const HEADER_LEN: usize = 5;

/// PostgreSQL's large-message limit (MaxAllocSize - 1).
/// Counts the four-byte length field, not the message tag.
pub const MAX_MESSAGE_LEN: u32 = 0x3fff_fffe;

/// A tagged frame's routing tag and validated message length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    tag: u8,
    message_len: u32,
}

/// The header is not yet available or advertises an invalid length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    /// More bytes are needed to read the header.
    Incomplete,
    /// The length is below the four-byte field it includes.
    InvalidLength,
    /// The declared length exceeds the caller's configured cap.
    TooLarge,
}

impl Header {
    /// Decodes a header from the start of the buffer without allocating or reading the body.
    /// Both the declared length and its cap exclude the tag and include the length field.
    /// Success does not mean the body is available or the tag is valid for the session.
    pub fn decode(bytes: &[u8], max_message_len: u32) -> Result<Self, DecodeError> {
        let [tag, a, b, c, d, ..] = bytes else {
            return Err(DecodeError::Incomplete);
        };
        let message_len = u32::from_be_bytes([*a, *b, *c, *d]);
        if !(4..=(i32::MAX as u32)).contains(&message_len) {
            return Err(DecodeError::InvalidLength);
        }
        if message_len > max_message_len {
            return Err(DecodeError::TooLarge);
        }
        Ok(Self {
            tag: *tag,
            message_len,
        })
    }

    /// Reads the body after this validated header and returns a complete frame.
    /// Buffer growth follows the bytes read, not the length advertised by the peer.
    pub fn read_frame(self, stream: impl Read) -> io::Result<Vec<u8>> {
        let mut frame = Vec::new();
        self.read_frame_into(stream, &mut frame)?;
        Ok(frame)
    }

    /// Replace the caller's scratch with this complete frame. Growth follows
    /// actual input, not untrusted advertised lengths.
    pub fn read_frame_into(self, mut stream: impl Read, frame: &mut Vec<u8>) -> io::Result<()> {
        frame.clear();
        let body_len = self.body_len() as usize;
        let [a, b, c, d] = self.message_len.to_be_bytes();
        let header = [self.tag, a, b, c, d];
        if body_len == 0 {
            frame.extend_from_slice(&header);
            return Ok(());
        }
        // Small frames avoid Take::read_to_end's extra EOF probe and growth
        // loop while keeping large untrusted frames bounded against upfront DoS.
        if body_len <= 4096 {
            frame.reserve(HEADER_LEN + body_len);
            frame.extend_from_slice(&header);
            frame.resize(HEADER_LEN + body_len, 0);
            return stream.read_exact(&mut frame[HEADER_LEN..]);
        }
        frame.extend_from_slice(&header);
        let mut body = stream.take(body_len as u64);
        body.read_to_end(frame)?;
        if body.limit() != 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(())
    }

    /// Reads the routing tag. The caller must validate it in session context.
    #[must_use]
    pub const fn tag(self) -> u8 {
        self.tag
    }

    /// Returns the number of payload bytes, excluding tag and length field.
    #[must_use]
    pub const fn body_len(self) -> u32 {
        self.message_len - 4
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_tag_and_big_endian_length_without_a_body() {
        let input = [b'Q', 0, 0, 1, 4];
        let header = Header::decode(&input, 260).unwrap();
        assert_eq!(header.tag(), b'Q');
        assert_eq!(header.body_len(), 256);
        assert_eq!(Header::decode(&input, 259), Err(DecodeError::TooLarge));
    }

    #[test]
    fn reads_only_the_validated_body_and_rejects_truncation() {
        let prefix = [b'd', 0, 0, 0, 6];
        let header = Header::decode(&prefix, 6).unwrap();
        let mut bytes = b"abc".as_slice();
        assert_eq!(
            header.read_frame(&mut bytes).unwrap(),
            [b'd', 0, 0, 0, 6, b'a', b'b']
        );
        assert_eq!(bytes, b"c");

        let max_header = [b'B', 0x3f, 0xff, 0xff, 0xfe];
        let header = Header::decode(&max_header, MAX_MESSAGE_LEN).unwrap();
        let no_body = |buf: &mut [u8]| {
            assert!(buf.len() <= 8192, "reserved a large buffer before reading");
            Ok(0)
        };
        struct Source<F>(F);
        impl<F: FnMut(&mut [u8]) -> io::Result<usize>> Read for Source<F> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0(buf)
            }
        }
        assert_eq!(
            header.read_frame(Source(no_body)).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(
            Header::decode(&[b'B', 0x3f, 0xff, 0xff, 0xff], MAX_MESSAGE_LEN),
            Err(DecodeError::TooLarge)
        );
    }

    #[test]
    fn distinguishes_empty_body_partial_header_and_invalid_length() {
        let input = [b'X', 0, 0, 0, 4];
        assert_eq!(Header::decode(&input, 4).map(Header::body_len), Ok(0));
        for len in 0..HEADER_LEN {
            assert_eq!(
                Header::decode(&input[..len], 4),
                Err(DecodeError::Incomplete)
            );
        }
        assert_eq!(
            Header::decode(&[b'Q', 0, 0, 0, 3], 4),
            Err(DecodeError::InvalidLength)
        );
        assert_eq!(
            Header::decode(&[b'Q', 128, 0, 0, 0], u32::MAX),
            Err(DecodeError::InvalidLength)
        );
    }
}
