//! Allocation-free extended-query dispatch over a contiguous UTF-8 receive buffer.
//! Keep one [`Pipeline`] per connection. Append replies to the connection's output
//! buffer in the callback; only [`Boundary::Flush`] and [`Boundary::Sync`] request
//! transport flushes. Apply output backpressure independently via [`Action::Pause`].

use crate::{
    DescribeTarget, FormatCode, Header, WireError, frame::Reader, frontend::validate_formats,
};

/// Validated network-order format codes, without expansion to a vector.
#[derive(Clone, Copy)]
pub struct Formats<'a>(&'a [[u8; 2]]);

impl<'a> Formats<'a> {
    fn read(r: &mut Reader<'a>) -> Result<Self, WireError> {
        let codes = r.words::<2>()?;
        for code in codes {
            FormatCode::decode(u16::from_be_bytes(*code))?;
        }
        Ok(Self(codes))
    }

    /// Raw list semantics: empty means all text; one entry applies to all.
    pub fn iter(self) -> impl ExactSizeIterator<Item = FormatCode> + 'a {
        self.0.iter().map(|code| {
            if code[1] == 0 {
                FormatCode::Text
            } else {
                FormatCode::Binary
            }
        })
    }
}

/// Validated Bind parameter region, including length prefixes.
#[derive(Clone, Copy)]
pub struct Parameters<'a> {
    bytes: &'a [u8],
    count: usize,
}

impl<'a> Parameters<'a> {
    fn read(r: &mut Reader<'a>) -> Result<Self, WireError> {
        let count = usize::from(r.u16()?);
        let start = r.0;
        for _ in 0..count {
            r.value()?;
        }
        Ok(Self {
            bytes: &start[..start.len() - r.0.len()],
            count,
        })
    }

    /// Borrow each field directly from the input; SQL NULL is distinct from empty.
    pub fn iter(self) -> impl ExactSizeIterator<Item = Option<&'a [u8]>> + 'a {
        let mut r = Reader(self.bytes);
        (0..self.count).map(move |_| r.value().expect("validated immutable Bind fields"))
    }
}

/// One validated command. Every field borrows only from the receive buffer.
#[derive(Clone, Copy)]
pub enum Command<'a> {
    /// Prepare a statement. Parameter type OIDs remain in network byte order.
    Parse {
        /// Prepared statement name, empty for the unnamed statement.
        statement: &'a str,
        /// UTF-8 SQL text.
        query: &'a str,
        /// Parameter OIDs; zero requests inference.
        param_types: &'a [[u8; 4]],
    },
    /// Bind a portal to a prepared statement.
    Bind {
        /// Portal name, empty for the unnamed portal.
        portal: &'a str,
        /// Prepared statement name, empty for the unnamed statement.
        statement: &'a str,
        /// Parameter encoding selection.
        param_formats: Formats<'a>,
        /// Nullable parameter values.
        params: Parameters<'a>,
        /// Requested result column encodings.
        result_formats: Formats<'a>,
    },
    /// Run a portal; zero means no row limit.
    Execute {
        /// Portal name, empty for the unnamed portal.
        portal: &'a str,
        /// Row limit or zero for unlimited.
        max_rows: u32,
    },
    /// Describe a statement or portal.
    Describe(DescribeTarget, &'a str),
    /// Close a statement or portal.
    Close(DescribeTarget, &'a str),
}

fn decode(tag: u8, mut r: Reader<'_>) -> Result<Command<'_>, WireError> {
    let command = match tag {
        b'P' => Command::Parse {
            statement: r.string()?,
            query: r.string()?,
            param_types: r.words()?,
        },
        b'B' => {
            let portal = r.string()?;
            let statement = r.string()?;
            let param_formats = Formats::read(&mut r)?;
            let params = Parameters::read(&mut r)?;
            validate_formats(param_formats.0.len(), params.count)?;
            Command::Bind {
                portal,
                statement,
                param_formats,
                params,
                result_formats: Formats::read(&mut r)?,
            }
        }
        b'E' => Command::Execute {
            portal: r.string()?,
            max_rows: r.u32()?,
        },
        b'D' | b'C' => {
            let target = DescribeTarget::decode(r.u8()?)?;
            let name = r.string()?;
            if tag == b'D' {
                Command::Describe(target, name)
            } else {
                Command::Close(target, name)
            }
        }
        _ => return Err(WireError::UnexpectedTag(tag)),
    };
    r.end()?;
    Ok(command)
}

/// Handler decision after consuming one command.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    /// Dispatch the next command immediately.
    Continue,
    /// Stop for backpressure or a session mode change (e.g. COPY).
    Pause,
    /// Handler queued ErrorResponse. Discard frames through Sync, even across reads.
    Failed,
}

/// Why dispatch stopped.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Boundary {
    /// Retain the remaining partial frame and read more; do not flush.
    NeedInput,
    /// Handler paused; resume at the next frame.
    Paused,
    /// Flush pending output without ending the extended cycle.
    Flush,
    /// Finish transaction processing, append ReadyForQuery and flush.
    Sync,
    /// Complete non-extended frame left unconsumed for the session dispatcher.
    Other(u8),
}

/// Extended-protocol error recovery state; no per-frame heap storage.
#[derive(Default)]
pub struct Pipeline {
    discard: bool,
}

impl Pipeline {
    /// Dispatch the complete prefix in order, advancing `input` after each command.
    /// `limit` caps each frame length independently (excluding tag). On a wire
    /// error the offending frame remains at the cursor; treat this as fatal.
    /// Terminate is always handed back, including during error recovery.
    pub fn dispatch<'a>(
        &mut self,
        input: &mut &'a [u8],
        limit: u32,
        mut handle: impl FnMut(Command<'a>) -> Action,
    ) -> Result<Boundary, WireError> {
        loop {
            if input.len() < 5 {
                return Ok(Boundary::NeedInput);
            }
            let size = Header::decode(input, limit)?.body_len() as usize + 5;
            let Some((frame, tail)) = input.split_at_checked(size) else {
                return Ok(Boundary::NeedInput);
            };
            let tag = frame[0];
            let body = Reader(&frame[5..]);
            match tag {
                b'S' => {
                    body.end()?;
                    self.discard = false;
                    *input = tail;
                    return Ok(Boundary::Sync);
                }
                b'X' => return Ok(Boundary::Other(tag)),
                _ if self.discard => *input = tail,
                b'H' => {
                    body.end()?;
                    *input = tail;
                    return Ok(Boundary::Flush);
                }
                b'P' | b'B' | b'E' | b'D' | b'C' => {
                    let command = decode(tag, body)?;
                    *input = tail;
                    match handle(command) {
                        Action::Continue => (),
                        Action::Pause => return Ok(Boundary::Paused),
                        Action::Failed => self.discard = true,
                    }
                }
                _ => return Ok(Boundary::Other(tag)),
            }
        }
    }
}
