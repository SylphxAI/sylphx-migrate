//! Tagged client-to-server messages.

use crate::{
    FormatCode, WireError,
    frame::{
        FrameLen, Reader, Writer, append_cstring, append_oids, append_raw, append_values, tagged,
        validate_mechanism, write_format,
    },
};

/// How to interpret a client message tagged `p`; the tag alone is ambiguous.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthPhase {
    /// No password or SASL response is expected.
    None,
    /// Expect a NUL-terminated password.
    Password,
    /// Expect the SASL mechanism and its optional initial response.
    SaslInitial,
    /// Expect the next SASL response payload.
    SaslResponse,
}

/// Kind of object addressed by `Describe` or `Close`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DescribeTarget {
    /// Prepared statement (`S`).
    Statement,
    /// Portal (`P`).
    Portal,
}

impl DescribeTarget {
    pub(crate) fn decode(code: u8) -> Result<Self, WireError> {
        match code {
            b'S' => Ok(Self::Statement),
            b'P' => Ok(Self::Portal),
            _ => Err(WireError::InvalidField),
        }
    }
}

/// SASL mechanism selection and optional first payload.
#[derive(Clone, Eq, PartialEq)]
pub struct SaslInitialResponse {
    /// Mechanism name as advertised by the server.
    pub mechanism: String,
    /// Initial payload; absent is distinct from a zero-length response.
    pub initial_response: Option<Vec<u8>>,
}

/// Client-to-server message after startup.
#[derive(Clone, Eq, PartialEq)]
pub enum FrontendMessage {
    /// Simple query string.
    Query(String),
    /// Prepare a statement.
    Parse {
        /// Statement name (empty for the unnamed statement).
        statement: String,
        /// SQL to prepare.
        query: String,
        /// Parameter type OIDs, where zero requests type inference.
        param_types: Vec<u32>,
    },
    /// Bind parameter values to create a portal.
    Bind {
        /// Destination portal (empty for the unnamed portal).
        portal: String,
        /// Source statement (empty for the unnamed statement).
        statement: String,
        /// Zero formats for text, one for all, or one per parameter.
        param_formats: Vec<FormatCode>,
        /// Parameter values; `None` represents SQL NULL.
        params: Vec<Option<Vec<u8>>>,
        /// Zero formats for text, one for all, or one per result column.
        result_formats: Vec<FormatCode>,
    },
    /// Request a statement or portal description.
    Describe {
        /// Kind of object to describe.
        target: DescribeTarget,
        /// Name of the object, or empty for the unnamed object.
        name: String,
    },
    /// Execute a portal.
    Execute {
        /// Portal to execute (empty for the unnamed portal).
        portal: String,
        /// Maximum rows to return; zero means unlimited.
        max_rows: u32,
    },
    /// Close a statement or portal.
    Close {
        /// Kind of object to close.
        target: DescribeTarget,
        /// Name of the object, or empty for the unnamed object.
        name: String,
    },
    /// End an extended-query cycle and resynchronize after errors.
    Sync,
    /// Flush pending server output.
    Flush,
    /// Send bytes in COPY mode.
    CopyData(Vec<u8>),
    /// End COPY input normally.
    CopyDone,
    /// Abort COPY input with a reason.
    CopyFail(String),
    /// Select a SASL mechanism and send its optional initial payload.
    SaslInitialResponse(SaslInitialResponse),
    /// Continue a SASL exchange with an opaque payload.
    SaslResponse(Vec<u8>),
    /// Send a NUL-terminated password string.
    PasswordMessage(String),
    /// Fast-path function call (`F`), used by libpq large object helpers.
    FunctionCall {
        /// Object ID of the function to invoke.
        function_oid: u32,
        /// Zero formats for text, one for all, or one per argument.
        arg_formats: Vec<FormatCode>,
        /// Argument values; `None` represents SQL NULL.
        args: Vec<Option<Vec<u8>>>,
        /// Format code requested for the function result.
        result_format: FormatCode,
    },
    /// Terminate the connection.
    Terminate,
}

// Frames can contain passwords, SASL proofs, SQL literals and parameter values.
impl std::fmt::Debug for FrontendMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrontendMessage")
            .field("tag", &char::from(self.tag()))
            .finish_non_exhaustive()
    }
}

impl FrontendMessage {
    /// Decodes exactly one frame. The cap includes the length field but not the tag.
    pub fn decode(bytes: &[u8], limit: u32, phase: AuthPhase) -> Result<Self, WireError> {
        Self::decode_with(bytes, limit, phase, |bytes| {
            std::str::from_utf8(bytes)
                .map(str::to_owned)
                .map_err(|_| WireError::InvalidUtf8)
        })
    }

    /// Decodes client-encoded protocol strings while leaving blobs, authentication,
    /// and binary COPY messages untouched. The callback returns database text.
    pub fn decode_with(
        bytes: &[u8],
        limit: u32,
        phase: AuthPhase,
        mut text: impl FnMut(&[u8]) -> Result<String, WireError>,
    ) -> Result<Self, WireError> {
        let (tag, mut r) = tagged(bytes, limit)?;
        let message = match tag {
            b'Q' => Self::Query(text(r.cstring()?)?),
            b'P' => Self::Parse {
                statement: text(r.cstring()?)?,
                query: text(r.cstring()?)?,
                param_types: r.u32_list()?,
            },
            b'B' => {
                let portal = text(r.cstring()?)?;
                let statement = text(r.cstring()?)?;
                let param_formats = r.format_list()?;
                let params = r.list(4, Reader::blob)?;
                validate_formats(param_formats.len(), params.len())?;
                let result_formats = r.format_list()?;
                Self::Bind {
                    portal,
                    statement,
                    param_formats,
                    params,
                    result_formats,
                }
            }
            b'D' | b'C' => {
                let target = DescribeTarget::decode(r.u8()?)?;
                let name = text(r.cstring()?)?;
                if tag == b'D' {
                    Self::Describe { target, name }
                } else {
                    Self::Close { target, name }
                }
            }
            b'E' => Self::Execute {
                portal: text(r.cstring()?)?,
                max_rows: u32::try_from(r.i32()?).map_err(|_| WireError::InvalidField)?,
            },
            b'S' => Self::Sync,
            b'H' => Self::Flush,
            b'd' => Self::CopyData(r.rest().to_vec()),
            b'c' => Self::CopyDone,
            b'f' => Self::CopyFail(text(r.cstring()?)?),
            b'p' => match phase {
                AuthPhase::Password => Self::PasswordMessage(r.string()?.to_owned()),
                AuthPhase::SaslInitial => {
                    let mechanism = r.string()?;
                    validate_mechanism(mechanism)?;
                    Self::SaslInitialResponse(SaslInitialResponse {
                        mechanism: mechanism.to_owned(),
                        initial_response: r.blob()?,
                    })
                }
                AuthPhase::SaslResponse => Self::SaslResponse(r.rest().to_vec()),
                AuthPhase::None => return Err(WireError::UnexpectedTag(tag)),
            },
            b'F' => {
                let function_oid = r.u32()?;
                let arg_formats = r.format_list()?;
                let args = r.list(4, Reader::blob)?;
                validate_formats(arg_formats.len(), args.len())?;
                let result_format = FormatCode::decode(r.u16()?)?;
                Self::FunctionCall {
                    function_oid,
                    arg_formats,
                    args,
                    result_format,
                }
            }
            b'X' => Self::Terminate,
            _ => return Err(WireError::UnexpectedTag(tag)),
        };
        r.end()?;
        Ok(message)
    }

    /// Encodes one frame. The cap includes the length field but not the tag.
    pub fn encode(&self, limit: u32) -> Result<Vec<u8>, WireError> {
        let mut bytes = Vec::new();
        self.append(&mut bytes, limit)?;
        Ok(bytes)
    }

    /// Append one encoded frame to reusable scratch. An invalid frame leaves
    /// previously encoded frames untouched. The limit applies to this frame.
    pub fn append(&self, bytes: &mut Vec<u8>, limit: u32) -> Result<(), WireError> {
        let mut len = FrameLen::new(limit)?;
        match self {
            Self::Query(s) | Self::CopyFail(s) | Self::PasswordMessage(s) => {
                append_cstring(bytes, self.tag(), limit, s)?;
            }
            Self::Parse {
                statement,
                query,
                param_types,
            } => {
                len.string(statement)?;
                len.string(query)?;
                let count = len.list(param_types.len(), 4)?;
                len.header(bytes, self.tag());
                bytes.extend_from_slice(statement.as_bytes());
                bytes.push(0);
                bytes.extend_from_slice(query.as_bytes());
                bytes.push(0);
                append_oids(bytes, count, param_types);
            }
            Self::Bind {
                portal,
                statement,
                param_formats,
                params,
                result_formats,
            } => {
                validate_formats(param_formats.len(), params.len())?;
                len.string(portal)?;
                len.string(statement)?;
                let pfmt_count = len.list(param_formats.len(), 2)?;
                let param_count = len.values(params)?;
                let rfmt_count = len.list(result_formats.len(), 2)?;
                len.header(bytes, self.tag());
                bytes.extend_from_slice(portal.as_bytes());
                bytes.push(0);
                bytes.extend_from_slice(statement.as_bytes());
                bytes.push(0);
                append_formats(bytes, pfmt_count, param_formats);
                append_values(bytes, param_count, params);
                append_formats(bytes, rfmt_count, result_formats);
            }
            Self::Describe { target, name } | Self::Close { target, name } => {
                len.add(1)?;
                len.string(name)?;
                let target_byte = match target {
                    DescribeTarget::Statement => b'S',
                    DescribeTarget::Portal => b'P',
                };
                len.header(bytes, self.tag());
                bytes.push(target_byte);
                bytes.extend_from_slice(name.as_bytes());
                bytes.push(0);
            }
            Self::Execute { portal, max_rows } => {
                len.string(portal)?;
                let max_rows = i32::try_from(*max_rows).map_err(|_| WireError::InvalidField)?;
                len.add(4)?;
                len.header(bytes, self.tag());
                bytes.extend_from_slice(portal.as_bytes());
                let [r0, r1, r2, r3] = max_rows.to_be_bytes();
                bytes.extend_from_slice(&[0, r0, r1, r2, r3]);
            }
            Self::CopyData(data) | Self::SaslResponse(data) => {
                append_raw(bytes, self.tag(), limit, data)?;
            }
            Self::Sync | Self::Flush | Self::CopyDone | Self::Terminate => {
                len.header(bytes, self.tag());
            }
            Self::SaslInitialResponse(initial) => {
                let mut w = Writer::new(bytes, Some(self.tag()), limit)?;
                validate_mechanism(&initial.mechanism)?;
                w.string(&initial.mechanism)?;
                w.blob(initial.initial_response.as_deref())?;
                w.finish();
            }
            Self::FunctionCall {
                function_oid,
                arg_formats,
                args,
                result_format,
            } => {
                let mut w = Writer::new(bytes, Some(self.tag()), limit)?;
                validate_formats(arg_formats.len(), args.len())?;
                w.u32(*function_oid)?;
                w.list(arg_formats, write_format)?;
                w.list(args, |w, value| w.blob(value.as_deref()))?;
                write_format(&mut w, result_format)?;
                w.finish();
            }
        }
        Ok(())
    }

    const fn tag(&self) -> u8 {
        match self {
            Self::Query(_) => b'Q',
            Self::Parse { .. } => b'P',
            Self::Bind { .. } => b'B',
            Self::Describe { .. } => b'D',
            Self::Execute { .. } => b'E',
            Self::Close { .. } => b'C',
            Self::Sync => b'S',
            Self::Flush => b'H',
            Self::CopyData(_) => b'd',
            Self::CopyDone => b'c',
            Self::CopyFail(_) => b'f',
            Self::FunctionCall { .. } => b'F',
            Self::Terminate => b'X',
            Self::SaslInitialResponse(_) | Self::SaslResponse(_) | Self::PasswordMessage(_) => b'p',
        }
    }
}

fn append_formats(bytes: &mut Vec<u8>, count: u16, formats: &[FormatCode]) {
    bytes.extend_from_slice(&count.to_be_bytes());
    for fmt in formats {
        bytes.extend_from_slice(&fmt.code().to_be_bytes());
    }
}

pub(crate) fn validate_formats(formats: usize, count: usize) -> Result<(), WireError> {
    if formats <= 1 || formats == count {
        Ok(())
    } else {
        Err(WireError::InvalidField)
    }
}

/// Cap retained per-connection scratch capacity after unusually wide Bind frames.
const MAX_RETAINED_FRONTEND_SCRATCH: usize = 4096;

/// Reusable per-connection scratch storage for zero-warm-allocation decoding of
/// UTF-8 client-to-server frames via [`FrontendMessageRef::decode_utf8`].
#[derive(Clone, Debug, Default)]
pub struct FrontendScratch {
    param_formats: Vec<FormatCode>,
    param_spans: Vec<Option<(usize, usize)>>,
    result_formats: Vec<FormatCode>,
}

impl FrontendScratch {
    /// Release unusually large scratch buffers while keeping warm steady-state capacity.
    pub fn trim(&mut self) {
        if self.param_formats.capacity() > MAX_RETAINED_FRONTEND_SCRATCH {
            self.param_formats = Vec::new();
        }
        if self.param_spans.capacity() > MAX_RETAINED_FRONTEND_SCRATCH {
            self.param_spans = Vec::new();
        }
        if self.result_formats.capacity() > MAX_RETAINED_FRONTEND_SCRATCH {
            self.result_formats = Vec::new();
        }
    }
}

/// Zero-copy borrowed view of a hot-path UTF-8 client-to-server message,
/// borrowing string and parameter byte slices straight from the incoming wire
/// frame buffer and storing variable-length lists in a reusable [`FrontendScratch`].
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum FrontendMessageRef<'a> {
    /// Simple query string.
    Query(&'a str),
    /// Bind parameter values to create a portal with zero warm heap allocations.
    Bind {
        /// Destination portal (empty for the unnamed portal).
        portal: &'a str,
        /// Source statement (empty for the unnamed statement).
        statement: &'a str,
        /// Zero formats for text, one for all, or one per parameter.
        param_formats: &'a [FormatCode],
        /// Raw incoming frame buffer backing `param_spans`.
        frame: &'a [u8],
        /// Byte offset ranges `(start, end)` inside `frame` (`None` = SQL NULL).
        param_spans: &'a [Option<(usize, usize)>],
        /// Zero formats for text, one for all, or one per result column.
        result_formats: &'a [FormatCode],
    },
    /// Execute a portal.
    Execute {
        /// Portal to execute (empty for the unnamed portal).
        portal: &'a str,
        /// Maximum rows to return; zero means unlimited.
        max_rows: u32,
    },
    /// End an extended-query cycle and resynchronize after errors.
    Sync,
    /// Flush pending server output.
    Flush,
    /// Terminate the connection.
    Terminate,
}

impl std::fmt::Debug for FrontendMessageRef<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let tag = match self {
            Self::Query(_) => 'Q',
            Self::Bind { .. } => 'B',
            Self::Execute { .. } => 'E',
            Self::Sync => 'S',
            Self::Flush => 'H',
            Self::Terminate => 'X',
        };
        f.debug_struct("FrontendMessageRef")
            .field("tag", &tag)
            .finish_non_exhaustive()
    }
}

impl<'a> FrontendMessageRef<'a> {
    /// Resolve one parameter's borrowed byte slice from `frame` and `span`.
    #[inline]
    pub fn param_bytes(frame: &'a [u8], span: Option<(usize, usize)>) -> Option<&'a [u8]> {
        span.map(|(start, end)| &frame[start..end])
    }

    /// Decode a UTF-8 hot-path frontend frame (`Q`, `B`, `E`, `S`, `H`, `X`)
    /// directly into `scratch` without allocating strings or parameter buffers.
    ///
    /// Returns `Ok(None)` for cold or stateful frames (`Parse`, `Describe`,
    /// `Close`, `COPY`, authentication) so callers can delegate them to
    /// [`FrontendMessage::decode_with`].
    pub fn decode_utf8(
        bytes: &'a [u8],
        limit: u32,
        scratch: &'a mut FrontendScratch,
    ) -> Result<Option<Self>, WireError> {
        let (tag, mut r) = tagged(bytes, limit)?;
        let message = match tag {
            b'Q' => Self::Query(r.string()?),
            b'B' => {
                let portal = r.string()?;
                let statement = r.string()?;
                r.format_list_into(&mut scratch.param_formats)?;

                r.value_spans(bytes.len(), &mut scratch.param_spans)?;
                validate_formats(scratch.param_formats.len(), scratch.param_spans.len())?;

                r.format_list_into(&mut scratch.result_formats)?;

                Self::Bind {
                    portal,
                    statement,
                    param_formats: &scratch.param_formats,
                    frame: bytes,
                    param_spans: &scratch.param_spans,
                    result_formats: &scratch.result_formats,
                }
            }
            b'E' => {
                let portal = r.string()?;
                let max_rows = u32::try_from(r.i32()?).map_err(|_| WireError::InvalidField)?;
                Self::Execute { portal, max_rows }
            }
            b'S' => Self::Sync,
            b'H' => Self::Flush,
            b'X' => Self::Terminate,
            _ => return Ok(None),
        };
        r.end()?;
        Ok(Some(message))
    }
}

#[cfg(test)]
mod scratch_tests {
    use super::*;

    #[test]
    fn warm_bind_execute_sync_decode_reuses_scratch_with_zero_reallocation() {
        let bind_frame = FrontendMessage::Bind {
            portal: String::new(),
            statement: "s1".into(),
            param_formats: vec![FormatCode::Text, FormatCode::Binary],
            params: vec![Some(b"42".to_vec()), None],
            result_formats: vec![FormatCode::Text],
        }
        .encode(1024)
        .unwrap();
        let exec_frame = FrontendMessage::Execute {
            portal: String::new(),
            max_rows: 0,
        }
        .encode(1024)
        .unwrap();
        let sync_frame = FrontendMessage::Sync.encode(1024).unwrap();

        let mut scratch = FrontendScratch::default();
        // Cold decode warms scratch capacities.
        assert!(matches!(
            FrontendMessageRef::decode_utf8(&bind_frame, 1024, &mut scratch).unwrap(),
            Some(FrontendMessageRef::Bind {
                portal: "",
                statement: "s1",
                ..
            })
        ));
        let pf_ptr = scratch.param_formats.as_ptr();
        let ps_ptr = scratch.param_spans.as_ptr();
        let rf_ptr = scratch.result_formats.as_ptr();

        // Warm decodes reuse exact backing allocations with zero reallocation.
        for _ in 0..128 {
            let decoded = FrontendMessageRef::decode_utf8(&bind_frame, 1024, &mut scratch)
                .unwrap()
                .unwrap();
            let FrontendMessageRef::Bind {
                portal,
                statement,
                param_formats,
                frame,
                param_spans,
                result_formats,
            } = decoded
            else {
                panic!("expected Bind");
            };
            assert_eq!(portal, "");
            assert_eq!(statement, "s1");
            assert_eq!(param_formats, &[FormatCode::Text, FormatCode::Binary]);
            assert_eq!(
                FrontendMessageRef::param_bytes(frame, param_spans[0]),
                Some(&b"42"[..])
            );
            assert_eq!(FrontendMessageRef::param_bytes(frame, param_spans[1]), None);
            assert_eq!(result_formats, &[FormatCode::Text]);
            assert_eq!(param_formats.as_ptr(), pf_ptr);
            assert_eq!(param_spans.as_ptr(), ps_ptr);
            assert_eq!(result_formats.as_ptr(), rf_ptr);

            assert_eq!(
                FrontendMessageRef::decode_utf8(&exec_frame, 1024, &mut scratch).unwrap(),
                Some(FrontendMessageRef::Execute {
                    portal: "",
                    max_rows: 0
                })
            );
            assert_eq!(
                FrontendMessageRef::decode_utf8(&sync_frame, 1024, &mut scratch).unwrap(),
                Some(FrontendMessageRef::Sync)
            );
        }
    }

    #[test]
    fn function_call_round_trip_and_cold_ref_fallback() {
        let msg = FrontendMessage::FunctionCall {
            function_oid: 964,
            arg_formats: vec![FormatCode::Binary],
            args: vec![Some(42u32.to_be_bytes().to_vec())],
            result_format: FormatCode::Binary,
        };
        let encoded = msg.encode(1024).unwrap();
        let mut scratch = FrontendScratch::default();
        assert_eq!(
            FrontendMessageRef::decode_utf8(&encoded, 1024, &mut scratch).unwrap(),
            None
        );
        assert_eq!(
            FrontendMessage::decode(&encoded, 1024, AuthPhase::None).unwrap(),
            msg
        );
    }

    #[test]
    fn frontend_append_preserves_prior_frames_on_error_and_matches_encode() {
        let mut out = Vec::with_capacity(256);
        let ptr = out.as_ptr();
        let sync = FrontendMessage::Sync;
        sync.append(&mut out, 1024).unwrap();
        let prior = out.clone();

        // Oversized Query and invalid NUL Bind must leave prior bytes intact.
        assert_eq!(
            FrontendMessage::Query("SELECT 1".into()).append(&mut out, 8),
            Err(WireError::TooLarge)
        );
        assert_eq!(out, prior);
        assert_eq!(
            FrontendMessage::Bind {
                portal: "bad\0portal".into(),
                statement: "s1".into(),
                param_formats: vec![],
                params: vec![],
                result_formats: vec![],
            }
            .append(&mut out, 1024),
            Err(WireError::InvalidField)
        );
        assert_eq!(out, prior);

        let parse = FrontendMessage::Parse {
            statement: "s1".into(),
            query: "SELECT $1".into(),
            param_types: vec![23, 25],
        };
        parse.append(&mut out, 1024).unwrap();
        assert_eq!(out.as_ptr(), ptr);
        assert_eq!(&out[prior.len()..], parse.encode(1024).unwrap());
    }
}
