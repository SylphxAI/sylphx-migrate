//! Tagged server-to-client messages.

use std::borrow::Cow;

use crate::{
    FormatCode, ProtocolVersion, WireError,
    frame::{
        FrameLen, Reader, Writer, append_cstring, append_oids, append_raw, append_values, tagged,
        validate_mechanism, write_format,
    },
};

/// Transaction state carried by `ReadyForQuery`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxStatus {
    /// Outside a transaction (`I`).
    Idle,
    /// Inside a transaction (`T`).
    InTransaction,
    /// Inside a failed transaction (`E`).
    Failed,
}

/// Overall format of a COPY stream (individual columns have their own formats).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CopyFormat {
    /// Text stream.
    Text,
    /// Binary stream.
    Binary,
}

/// One column in a `RowDescription`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FieldDescription {
    /// Column name or alias.
    pub name: String,
    /// Source table OID, or zero if not applicable.
    pub table_oid: u32,
    /// Source attribute number, or zero if not applicable.
    pub column_attribute: i16,
    /// Data type OID.
    pub type_oid: u32,
    /// Data type size, negative for a variable-width type.
    pub type_size: i16,
    /// Type modifier (`atttypmod`).
    pub type_modifier: i32,
    /// Column data format.
    pub format: FormatCode,
}

/// Ordered PostgreSQL diagnostic fields, including any unrecognized field codes.
///
/// Defined codes include `S` (localized severity), `V` (unlocalized severity),
/// `C` (SQLSTATE), `M` (message), `D` (detail), `H` (hint), `P` (position),
/// `p` (internal position), `q` (internal query), `W` (context), `s` (schema),
/// `t` (table), `c` (column), `d` (data type), `n` (constraint), `F` (source file),
/// `L` (source line), and `R` (source routine).
/// SQLSTATE values must be exactly five ASCII uppercase letters or digits.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiagnosticFields(pub Vec<(u8, String)>);

impl DiagnosticFields {
    /// Returns the first value with the requested field code, if present.
    pub fn get(&self, code: u8) -> Option<&str> {
        self.0
            .iter()
            .find(|(field, _)| *field == code)
            .map(|(_, value)| value.as_str())
    }
}

/// Server-to-client message after startup framing.
#[derive(Clone, Eq, PartialEq)]
pub enum BackendMessage {
    /// Authentication succeeded.
    AuthenticationOk,
    /// Request a cleartext password over the transport.
    AuthenticationCleartextPassword,
    /// Advertise a nonempty list of SASL mechanisms.
    AuthenticationSasl(Vec<String>),
    /// Continue the SASL exchange with mechanism-specific bytes.
    AuthenticationSaslContinue(Vec<u8>),
    /// End the SASL exchange with mechanism-specific bytes.
    AuthenticationSaslFinal(Vec<u8>),
    /// Report a runtime parameter's current value.
    ParameterStatus {
        /// Parameter name.
        name: String,
        /// Current value.
        value: String,
    },
    /// Identify a backend for cancellation.
    BackendKeyData {
        /// Backend process identifier.
        process_id: u32,
        /// Opaque key, checked against the negotiated protocol version.
        secret_key: Vec<u8>,
    },
    /// Describe the columns of a result in order.
    RowDescription(Vec<FieldDescription>),
    /// Result values; `None` represents SQL NULL, distinct from empty bytes.
    DataRow(Vec<Option<Vec<u8>>>),
    /// Report completion with a command tag such as `SELECT 1`.
    CommandComplete(String),
    /// No statement was present in the query string.
    EmptyQueryResponse,
    /// Report an error diagnostic.
    ErrorResponse(DiagnosticFields),
    /// Report a nonfatal diagnostic.
    NoticeResponse(DiagnosticFields),
    /// A `Parse` completed.
    ParseComplete,
    /// A `Bind` completed.
    BindComplete,
    /// A `Close` completed.
    CloseComplete,
    /// The described object does not return rows.
    NoData,
    /// Type OIDs of prepared statement parameters in order.
    ParameterDescription(Vec<u32>),
    /// The server is ready for the next query cycle.
    ReadyForQuery(TxStatus),
    /// An `Execute` reached its row limit and can be resumed.
    PortalSuspended,
    /// Begin copying data into the server.
    CopyInResponse {
        /// Stream-wide format.
        format: CopyFormat,
        /// Format code of each column.
        column_formats: Vec<FormatCode>,
    },
    /// Begin copying data out of the server.
    CopyOutResponse {
        /// Stream-wide format.
        format: CopyFormat,
        /// Format code of each column.
        column_formats: Vec<FormatCode>,
    },
    /// Begin bidirectional streaming COPY mode (used by PostgreSQL replication).
    CopyBothResponse {
        /// Stream-wide format.
        format: CopyFormat,
        /// Format code of each column.
        column_formats: Vec<FormatCode>,
    },
    /// Bytes sent by the server in COPY mode.
    CopyData(Vec<u8>),
    /// End of server COPY data.
    CopyDone,
    /// Deliver an asynchronous notification.
    NotificationResponse {
        /// Process identifier of the notifying backend.
        process_id: u32,
        /// Channel receiving the notification.
        channel: String,
        /// Notification payload, possibly empty.
        payload: String,
    },
    /// Result of a fast-path `FunctionCall` (`V`); `None` represents SQL NULL.
    FunctionCallResponse(Option<Vec<u8>>),
    /// Report a supported protocol version and unrecognized startup options.
    NegotiateProtocolVersion {
        /// Packed protocol version word, with major in the upper 16 bits.
        version: u32,
        /// Names of the unrecognized options.
        unrecognized_options: Vec<String>,
    },
}

// Don't dump cancellation keys, authentication exchanges, or SQL values into logs.
impl std::fmt::Debug for BackendMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackendMessage")
            .field("tag", &char::from(self.tag()))
            .finish_non_exhaustive()
    }
}

impl BackendMessage {
    /// Decodes exactly one frame. The cap includes the length field but not the tag.
    /// `version` is the negotiated version, used to validate `BackendKeyData`.
    pub fn decode(bytes: &[u8], limit: u32, version: ProtocolVersion) -> Result<Self, WireError> {
        let (tag, mut r) = tagged(bytes, limit)?;
        let message = match tag {
            b'R' => match r.u32()? {
                0 => Self::AuthenticationOk,
                3 => Self::AuthenticationCleartextPassword,
                10 => Self::AuthenticationSasl(read_mechanisms(&mut r)?),
                11 => Self::AuthenticationSaslContinue(r.rest().to_vec()),
                12 => Self::AuthenticationSaslFinal(r.rest().to_vec()),
                code => return Err(WireError::UnsupportedAuthentication(code)),
            },
            b'S' => Self::ParameterStatus {
                name: r.string()?.to_owned(),
                value: r.string()?.to_owned(),
            },
            b'K' => {
                let process_id = r.u32()?;
                let key = r.rest();
                if !version.accepts_cancel_key(key) {
                    return Err(WireError::InvalidLength);
                }
                Self::BackendKeyData {
                    process_id,
                    secret_key: key.to_vec(),
                }
            }
            b'T' => Self::RowDescription(r.list(19, read_field)?),
            b'D' => Self::DataRow(r.list(4, Reader::blob)?),
            b'C' => Self::CommandComplete(r.string()?.to_owned()),
            b'I' => Self::EmptyQueryResponse,
            b'E' => Self::ErrorResponse(read_diagnostics(&mut r)?),
            b'N' => Self::NoticeResponse(read_diagnostics(&mut r)?),
            b'1' => Self::ParseComplete,
            b'2' => Self::BindComplete,
            b'3' => Self::CloseComplete,
            b'n' => Self::NoData,
            b't' => Self::ParameterDescription(r.u32_list()?),
            b'Z' => Self::ReadyForQuery(read_status(&mut r)?),
            b's' => Self::PortalSuspended,
            b'G' | b'H' | b'W' => {
                let format = match r.u8()? {
                    0 => CopyFormat::Text,
                    1 => CopyFormat::Binary,
                    _ => return Err(WireError::InvalidField),
                };
                let column_formats = r.format_list()?;
                match tag {
                    b'G' => Self::CopyInResponse {
                        format,
                        column_formats,
                    },
                    b'H' => Self::CopyOutResponse {
                        format,
                        column_formats,
                    },
                    _ => Self::CopyBothResponse {
                        format,
                        column_formats,
                    },
                }
            }
            b'd' => Self::CopyData(r.rest().to_vec()),
            b'c' => Self::CopyDone,
            b'A' => Self::NotificationResponse {
                process_id: r.u32()?,
                channel: r.string()?.to_owned(),
                payload: r.string()?.to_owned(),
            },
            b'V' => Self::FunctionCallResponse(r.blob()?),
            b'v' => {
                let version = r.u32()?;
                let count = usize::try_from(r.i32()?).map_err(|_| WireError::InvalidLength)?;
                if count > r.0.len() {
                    return Err(WireError::InvalidLength);
                }
                let mut unrecognized_options = Vec::with_capacity(count);
                for _ in 0..count {
                    unrecognized_options.push(r.string()?.to_owned());
                }
                Self::NegotiateProtocolVersion {
                    version,
                    unrecognized_options,
                }
            }
            _ => return Err(WireError::UnexpectedTag(tag)),
        };
        r.end()?;
        Ok(message)
    }

    /// Encodes one frame, validating cancellation keys against the negotiated `version`.
    /// The cap includes the length field but not the tag.
    pub fn encode(&self, limit: u32, version: ProtocolVersion) -> Result<Vec<u8>, WireError> {
        let mut bytes = Vec::new();
        self.append(&mut bytes, limit, version)?;
        Ok(bytes)
    }

    /// Encode client-visible protocol strings in the negotiated encoding.
    /// Row values and COPY payloads are already encoded by the caller.
    pub fn encode_with(
        &self,
        limit: u32,
        version: ProtocolVersion,
        text: impl for<'a> FnMut(&'a str) -> Result<Cow<'a, [u8]>, WireError>,
    ) -> Result<Vec<u8>, WireError> {
        let mut bytes = Vec::new();
        self.append_with(&mut bytes, limit, version, text)?;
        Ok(bytes)
    }

    /// Append one UTF-8 encoded frame to reusable scratch. An invalid frame leaves
    /// previously encoded frames untouched. The limit applies to this frame.
    pub fn append(
        &self,
        bytes: &mut Vec<u8>,
        limit: u32,
        version: ProtocolVersion,
    ) -> Result<(), WireError> {
        if let Self::RowDescription(fields) = self {
            return append_row_description_utf8(bytes, limit, fields);
        }
        self.append_with(bytes, limit, version, |text| {
            Ok(Cow::Borrowed(text.as_bytes()))
        })
    }

    /// Append a `DataRow` (`D`) frame directly from borrowed column slices without
    /// allocating per-column `Vec<u8>` buffers. An invalid or oversized row leaves
    /// previously encoded frames in `bytes` untouched.
    pub fn append_data_row(
        bytes: &mut Vec<u8>,
        limit: u32,
        values: &[Option<&[u8]>],
    ) -> Result<(), WireError> {
        append_data_row_items(bytes, limit, values)
    }

    /// Append one encoded frame to reusable scratch. An invalid frame leaves
    /// previously encoded frames untouched. The limit applies to this frame.
    pub fn append_with(
        &self,
        bytes: &mut Vec<u8>,
        limit: u32,
        version: ProtocolVersion,
        mut text: impl for<'a> FnMut(&'a str) -> Result<Cow<'a, [u8]>, WireError>,
    ) -> Result<(), WireError> {
        // Fast paths with upfront exact validation and single reserve (zero Writer overhead).
        match self {
            Self::DataRow(values) => {
                return append_data_row_items(bytes, limit, values);
            }
            Self::CommandComplete(tag) => return append_cstring(bytes, self.tag(), limit, tag),
            Self::ReadyForQuery(status) => {
                let code = match status {
                    TxStatus::Idle => b'I',
                    TxStatus::InTransaction => b'T',
                    TxStatus::Failed => b'E',
                };
                return append_raw(bytes, self.tag(), limit, &[code]);
            }
            Self::CopyData(data) => return append_raw(bytes, self.tag(), limit, data),
            Self::ParameterDescription(oids) => {
                let mut len = FrameLen::new(limit)?;
                let count = len.list(oids.len(), 4)?;
                len.header(bytes, self.tag());
                append_oids(bytes, count, oids);
                return Ok(());
            }
            Self::EmptyQueryResponse
            | Self::ParseComplete
            | Self::BindComplete
            | Self::CloseComplete
            | Self::NoData
            | Self::PortalSuspended
            | Self::CopyDone => return append_raw(bytes, self.tag(), limit, &[]),
            Self::RowDescription(fields) if limit >= 4 => {
                let sizes = fields.iter().map(|field| field.name.len() + 19);
                reserve_text(bytes, limit, 7, sizes);
            }
            Self::ErrorResponse(fields) | Self::NoticeResponse(fields) if limit >= 4 => {
                let sizes = fields.0.iter().map(|(_, value)| value.len() + 2);
                reserve_text(bytes, limit, 6, sizes);
            }
            _ => {}
        }

        let mut w = Writer::new(bytes, Some(self.tag()), limit)?;
        match self {
            Self::AuthenticationOk => w.u32(0)?,
            Self::AuthenticationCleartextPassword => w.u32(3)?,
            Self::AuthenticationSasl(mechanisms) => {
                if mechanisms.is_empty() {
                    return Err(WireError::InvalidField);
                }
                w.u32(10)?;
                for mechanism in mechanisms {
                    validate_mechanism(mechanism)?;
                    w.string(mechanism)?;
                }
                w.u8(0)?;
            }
            Self::AuthenticationSaslContinue(data) => {
                w.u32(11)?;
                w.put(data)?;
            }
            Self::AuthenticationSaslFinal(data) => {
                w.u32(12)?;
                w.put(data)?;
            }
            Self::ParameterStatus { name, value } => {
                w.string(name)?;
                w.cstring(&text(value)?)?;
            }
            Self::BackendKeyData {
                process_id,
                secret_key,
            } => {
                if !version.accepts_cancel_key(secret_key) {
                    return Err(WireError::InvalidLength);
                }
                w.u32(*process_id)?;
                w.put(secret_key)?;
            }
            Self::RowDescription(fields) => w.list(fields, |w, field| {
                w.cstring(&text(&field.name)?)?;
                w.put(&field_metadata(field))
            })?,
            Self::ErrorResponse(fields) | Self::NoticeResponse(fields) => {
                for (code, value) in &fields.0 {
                    let encoded = text(value)?;
                    validate_diagnostic(*code, &encoded)?;
                    w.u8(*code)?;
                    w.cstring(&encoded)?;
                }
                w.u8(0)?;
            }
            Self::CopyInResponse {
                format,
                column_formats,
            }
            | Self::CopyOutResponse {
                format,
                column_formats,
            }
            | Self::CopyBothResponse {
                format,
                column_formats,
            } => {
                w.u8(match format {
                    CopyFormat::Text => 0,
                    CopyFormat::Binary => 1,
                })?;
                w.list(column_formats, write_format)?;
            }
            Self::NotificationResponse {
                process_id,
                channel,
                payload,
            } => {
                w.u32(*process_id)?;
                w.cstring(&text(channel)?)?;
                w.cstring(&text(payload)?)?;
            }
            Self::FunctionCallResponse(value) => w.blob(value.as_deref())?,
            Self::NegotiateProtocolVersion {
                version,
                unrecognized_options,
            } => {
                w.u32(*version)?;
                w.i32(
                    i32::try_from(unrecognized_options.len())
                        .map_err(|_| WireError::InvalidLength)?,
                )?;
                for option in unrecognized_options {
                    w.string(option)?;
                }
            }
            Self::DataRow(_)
            | Self::CommandComplete(_)
            | Self::ParameterDescription(_)
            | Self::ReadyForQuery(_)
            | Self::CopyData(_)
            | Self::EmptyQueryResponse
            | Self::ParseComplete
            | Self::BindComplete
            | Self::CloseComplete
            | Self::NoData
            | Self::PortalSuspended
            | Self::CopyDone => unreachable!("handled by upfront fast path"),
        }
        w.finish();
        Ok(())
    }

    const fn tag(&self) -> u8 {
        match self {
            Self::AuthenticationOk
            | Self::AuthenticationCleartextPassword
            | Self::AuthenticationSasl(_)
            | Self::AuthenticationSaslContinue(_)
            | Self::AuthenticationSaslFinal(_) => b'R',
            Self::ParameterStatus { .. } => b'S',
            Self::BackendKeyData { .. } => b'K',
            Self::RowDescription(_) => b'T',
            Self::DataRow(_) => b'D',
            Self::CommandComplete(_) => b'C',
            Self::EmptyQueryResponse => b'I',
            Self::ErrorResponse(_) => b'E',
            Self::NoticeResponse(_) => b'N',
            Self::ParseComplete => b'1',
            Self::BindComplete => b'2',
            Self::CloseComplete => b'3',
            Self::NoData => b'n',
            Self::ParameterDescription(_) => b't',
            Self::ReadyForQuery(_) => b'Z',
            Self::PortalSuspended => b's',
            Self::CopyInResponse { .. } => b'G',
            Self::CopyOutResponse { .. } => b'H',
            Self::CopyBothResponse { .. } => b'W',
            Self::CopyData(_) => b'd',
            Self::CopyDone => b'c',
            Self::NotificationResponse { .. } => b'A',
            Self::FunctionCallResponse(_) => b'V',
            Self::NegotiateProtocolVersion { .. } => b'v',
        }
    }
}

fn reserve_text(
    out: &mut Vec<u8>,
    limit: u32,
    base: usize,
    mut sizes: impl Iterator<Item = usize>,
) {
    let cap = limit.min(i32::MAX as u32) as usize + 1;
    let estimate = sizes.try_fold(base, |n, size| {
        n.checked_add(size).filter(|&len| len <= cap)
    });
    out.reserve(estimate.unwrap_or(cap));
}

fn read_status(r: &mut Reader<'_>) -> Result<TxStatus, WireError> {
    Ok(match r.u8()? {
        b'I' => TxStatus::Idle,
        b'T' => TxStatus::InTransaction,
        b'E' => TxStatus::Failed,
        _ => return Err(WireError::InvalidField),
    })
}

fn read_mechanisms(r: &mut Reader<'_>) -> Result<Vec<String>, WireError> {
    let mut mechanisms = Vec::new();
    loop {
        let mechanism = r.string()?;
        if mechanism.is_empty() {
            break;
        }
        validate_mechanism(mechanism)?;
        mechanisms.push(mechanism.to_owned());
    }
    if mechanisms.is_empty() {
        return Err(WireError::InvalidField);
    }
    Ok(mechanisms)
}

// Check the actual wire bytes, including after client encoding conversion.
// Unknown fields and unregistered (e.g. user-defined) SQLSTATEs are valid.
fn validate_diagnostic(code: u8, value: &[u8]) -> Result<(), WireError> {
    if code == 0 {
        return Err(WireError::InvalidField);
    }
    if code == b'C'
        && (value.len() != 5
            || value
                .iter()
                .any(|b| !matches!(b, b'A'..=b'Z' | b'0'..=b'9')))
    {
        return Err(WireError::InvalidField);
    }
    Ok(())
}

fn read_diagnostics(r: &mut Reader<'_>) -> Result<DiagnosticFields, WireError> {
    let mut fields = Vec::new();
    loop {
        let code = r.u8()?;
        if code == 0 {
            return Ok(DiagnosticFields(fields));
        }
        let value = r.string()?;
        validate_diagnostic(code, value.as_bytes())?;
        fields.push((code, value.to_owned()));
    }
}

fn append_row_description_utf8(
    bytes: &mut Vec<u8>,
    limit: u32,
    fields: &[FieldDescription],
) -> Result<(), WireError> {
    let mut len = FrameLen::new(limit)?;
    let count = len.list(fields.len(), 0)?;
    for field in fields {
        len.string(&field.name)?;
        len.add(18)?;
    }
    len.header(bytes, b'T');
    bytes.extend_from_slice(&count.to_be_bytes());
    for field in fields {
        bytes.extend_from_slice(field.name.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(&field_metadata(field));
    }
    Ok(())
}

fn append_data_row_items(
    bytes: &mut Vec<u8>,
    limit: u32,
    values: &[Option<impl AsRef<[u8]>>],
) -> Result<(), WireError> {
    let mut len = FrameLen::new(limit)?;
    let count = len.values(values)?;
    len.header(bytes, b'D');
    append_values(bytes, count, values);
    Ok(())
}

/// Cap retained per-connection scratch capacity after unusually wide `DataRow` frames.
const MAX_RETAINED_BACKEND_SCRATCH: usize = 4096;

/// Reusable per-connection scratch storage for zero-warm-allocation decoding of
/// server-to-client frames via [`BackendMessageRef::decode_ref`].
#[derive(Clone, Debug, Default)]
pub struct BackendScratch {
    col_spans: Vec<Option<(usize, usize)>>,
}

impl BackendScratch {
    /// Release unusually large scratch buffers while keeping warm steady-state capacity.
    pub fn trim(&mut self) {
        if self.col_spans.capacity() > MAX_RETAINED_BACKEND_SCRATCH {
            self.col_spans = Vec::new();
        }
    }
}

/// Zero-copy borrowed view of a hot-path server-to-client message, borrowing
/// payload slices straight from the incoming wire frame buffer and storing
/// `DataRow` column spans in a reusable [`BackendScratch`].
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum BackendMessageRef<'a> {
    /// Result values; resolve each span via [`Self::col_bytes`].
    DataRow {
        /// Raw incoming frame buffer backing `col_spans`.
        frame: &'a [u8],
        /// Byte offset ranges `(start, end)` inside `frame` (`None` = SQL NULL).
        col_spans: &'a [Option<(usize, usize)>],
    },
    /// Bytes sent by the server in COPY mode.
    CopyData(&'a [u8]),
    /// Report completion with a command tag such as `SELECT 1`.
    CommandComplete(&'a str),
    /// The server is ready for the next query cycle.
    ReadyForQuery(TxStatus),
    /// A `Parse` completed.
    ParseComplete,
    /// A `Bind` completed.
    BindComplete,
    /// A `Close` completed.
    CloseComplete,
    /// The described object does not return rows.
    NoData,
    /// An `Execute` reached its row limit and can be resumed.
    PortalSuspended,
    /// No statement was present in the query string.
    EmptyQueryResponse,
    /// End of server COPY data.
    CopyDone,
}

impl std::fmt::Debug for BackendMessageRef<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let tag = match self {
            Self::DataRow { .. } => 'D',
            Self::CopyData(_) => 'd',
            Self::CommandComplete(_) => 'C',
            Self::ReadyForQuery(_) => 'Z',
            Self::ParseComplete => '1',
            Self::BindComplete => '2',
            Self::CloseComplete => '3',
            Self::NoData => 'n',
            Self::PortalSuspended => 's',
            Self::EmptyQueryResponse => 'I',
            Self::CopyDone => 'c',
        };
        f.debug_struct("BackendMessageRef")
            .field("tag", &tag)
            .finish_non_exhaustive()
    }
}

impl<'a> BackendMessageRef<'a> {
    /// Resolve one column's borrowed byte slice from `frame` and `span`.
    #[inline]
    pub fn col_bytes(frame: &'a [u8], span: Option<(usize, usize)>) -> Option<&'a [u8]> {
        span.map(|(start, end)| &frame[start..end])
    }

    /// Decode a hot-path server-to-client frame (`D`, `d`, `C`, `Z`, `1`, `2`,
    /// `3`, `n`, `s`, `I`, `c`) directly into `scratch` without allocating strings
    /// or per-column buffers.
    ///
    /// Returns `Ok(None)` for cold or schema-level frames (`RowDescription`,
    /// authentication, diagnostics, parameters) so callers can delegate them to
    /// [`BackendMessage::decode`].
    pub fn decode_ref(
        bytes: &'a [u8],
        limit: u32,
        scratch: &'a mut BackendScratch,
    ) -> Result<Option<Self>, WireError> {
        let (tag, mut r) = tagged(bytes, limit)?;
        let message = match tag {
            b'D' => {
                r.value_spans(bytes.len(), &mut scratch.col_spans)?;
                Self::DataRow {
                    frame: bytes,
                    col_spans: &scratch.col_spans,
                }
            }
            b'd' => Self::CopyData(r.rest()),
            b'C' => Self::CommandComplete(r.string()?),
            b'Z' => Self::ReadyForQuery(read_status(&mut r)?),
            b'1' => Self::ParseComplete,
            b'2' => Self::BindComplete,
            b'3' => Self::CloseComplete,
            b'n' => Self::NoData,
            b's' => Self::PortalSuspended,
            b'I' => Self::EmptyQueryResponse,
            b'c' => Self::CopyDone,
            _ => return Ok(None),
        };
        r.end()?;
        Ok(Some(message))
    }
}

fn read_field(r: &mut Reader<'_>) -> Result<FieldDescription, WireError> {
    let name = r.string()?.to_owned();
    let f = r.array::<18>()?;
    Ok(FieldDescription {
        name,
        table_oid: u32::from_be_bytes([f[0], f[1], f[2], f[3]]),
        column_attribute: i16::from_be_bytes([f[4], f[5]]),
        type_oid: u32::from_be_bytes([f[6], f[7], f[8], f[9]]),
        type_size: i16::from_be_bytes([f[10], f[11]]),
        type_modifier: i32::from_be_bytes([f[12], f[13], f[14], f[15]]),
        format: FormatCode::decode(u16::from_be_bytes([f[16], f[17]]))?,
    })
}

fn field_metadata(field: &FieldDescription) -> [u8; 18] {
    let [t0, t1, t2, t3] = field.table_oid.to_be_bytes();
    let [a0, a1] = field.column_attribute.to_be_bytes();
    let [o0, o1, o2, o3] = field.type_oid.to_be_bytes();
    let [s0, s1] = field.type_size.to_be_bytes();
    let [m0, m1, m2, m3] = field.type_modifier.to_be_bytes();
    let [f0, f1] = field.format.code().to_be_bytes();
    [
        t0, t1, t2, t3, a0, a1, o0, o1, o2, o3, s0, s1, m0, m1, m2, m3, f0, f1,
    ]
}

#[cfg(test)]
mod append_tests {
    use super::*;

    #[test]
    fn reusable_output_keeps_complete_frames_when_encoding_fails() {
        let encode = |msg: BackendMessage, out: &mut Vec<_>, cap| {
            msg.append_with(out, cap, ProtocolVersion::V30, |s| {
                Ok(Cow::Borrowed(s.as_bytes()))
            })
        };
        let mut out = Vec::with_capacity(128);
        let ptr = out.as_ptr();
        encode(BackendMessage::BindComplete, &mut out, 4).unwrap();
        let prior = out.clone();
        assert_eq!(
            encode(
                BackendMessage::CommandComplete("too long".into()),
                &mut out,
                5
            ),
            Err(WireError::TooLarge)
        );
        assert_eq!(out, prior);
        let ready = BackendMessage::ReadyForQuery(TxStatus::Idle);
        encode(ready.clone(), &mut out, 5).unwrap();
        assert_eq!(out.as_ptr(), ptr);
        assert_eq!(
            BackendMessage::decode(&out[prior.len()..], 5, ProtocolVersion::V30),
            Ok(ready)
        );
    }

    #[test]
    fn append_data_row_matches_owned_encode_and_is_atomic_on_error() {
        let cols: [Option<&[u8]>; 4] = [Some(b"42"), None, Some(b""), Some(b"hello-world")];
        let owned = BackendMessage::DataRow(cols.iter().map(|c| c.map(|b| b.to_vec())).collect());
        let expected = owned.encode(1024, ProtocolVersion::V30).unwrap();

        let mut buf = Vec::with_capacity(128);
        let ptr = buf.as_ptr();
        BackendMessage::BindComplete
            .append(&mut buf, 1024, ProtocolVersion::V30)
            .unwrap();
        let prior = buf.clone();

        // Too-small limit leaves prior frame untouched.
        assert_eq!(
            BackendMessage::append_data_row(&mut buf, 10, &cols),
            Err(WireError::TooLarge)
        );
        assert_eq!(buf, prior);

        BackendMessage::append_data_row(&mut buf, 1024, &cols).unwrap();
        assert_eq!(buf.as_ptr(), ptr);
        assert_eq!(&buf[prior.len()..], expected.as_slice());

        // RowDescription UTF-8 fast path preserves prior bytes on NUL or TooLarge.
        let before_desc = buf.clone();
        let bad_desc = BackendMessage::RowDescription(vec![
            FieldDescription {
                name: "ok".into(),
                table_oid: 1,
                column_attribute: 1,
                type_oid: 25,
                type_size: -1,
                type_modifier: -1,
                format: FormatCode::Text,
            },
            FieldDescription {
                name: "bad\0name".into(),
                table_oid: 1,
                column_attribute: 2,
                type_oid: 25,
                type_size: -1,
                type_modifier: -1,
                format: FormatCode::Text,
            },
        ]);
        assert_eq!(
            bad_desc.append(&mut buf, 1024, ProtocolVersion::V30),
            Err(WireError::InvalidField)
        );
        assert_eq!(buf, before_desc);
        assert_eq!(
            bad_desc.append(&mut buf, 30, ProtocolVersion::V30),
            Err(WireError::InvalidField)
        );
        assert_eq!(buf, before_desc);
    }

    #[test]
    fn backend_message_ref_decodes_hot_frames_with_zero_warm_reallocation() {
        let mut scratch = BackendScratch::default();
        let row_cols: [Option<&[u8]>; 4] = [Some(b"100"), None, Some(b""), Some(b"tenant_42")];
        let mut row_frame = Vec::new();
        BackendMessage::append_data_row(&mut row_frame, 1024, &row_cols).unwrap();

        // Cold decode warms scratch capacity.
        let cold = BackendMessageRef::decode_ref(&row_frame, 1024, &mut scratch)
            .unwrap()
            .unwrap();
        assert!(matches!(cold, BackendMessageRef::DataRow { .. }));
        let spans_ptr = scratch.col_spans.as_ptr();

        // Warm decodes reuse backing allocation with zero reallocation.
        for _ in 0..64 {
            let decoded = BackendMessageRef::decode_ref(&row_frame, 1024, &mut scratch)
                .unwrap()
                .unwrap();
            let BackendMessageRef::DataRow { frame, col_spans } = decoded else {
                panic!("expected DataRow");
            };
            assert_eq!(col_spans.as_ptr(), spans_ptr);
            assert_eq!(col_spans.len(), row_cols.len());
            for (span, expected) in col_spans.iter().zip(row_cols.iter()) {
                assert_eq!(BackendMessageRef::col_bytes(frame, *span), *expected);
            }
        }

        // Verify all other hot-path tags + cold fallback.
        let hot_cases = [
            (
                BackendMessage::CopyData(b"a,b\n".to_vec()),
                BackendMessageRef::CopyData(b"a,b\n"),
            ),
            (
                BackendMessage::CommandComplete("SELECT 1".into()),
                BackendMessageRef::CommandComplete("SELECT 1"),
            ),
            (
                BackendMessage::ReadyForQuery(TxStatus::InTransaction),
                BackendMessageRef::ReadyForQuery(TxStatus::InTransaction),
            ),
            (
                BackendMessage::ParseComplete,
                BackendMessageRef::ParseComplete,
            ),
            (
                BackendMessage::BindComplete,
                BackendMessageRef::BindComplete,
            ),
            (
                BackendMessage::CloseComplete,
                BackendMessageRef::CloseComplete,
            ),
            (BackendMessage::NoData, BackendMessageRef::NoData),
            (
                BackendMessage::PortalSuspended,
                BackendMessageRef::PortalSuspended,
            ),
            (
                BackendMessage::EmptyQueryResponse,
                BackendMessageRef::EmptyQueryResponse,
            ),
            (BackendMessage::CopyDone, BackendMessageRef::CopyDone),
        ];
        for (owned, expected_ref) in hot_cases {
            let encoded = owned.encode(1024, ProtocolVersion::V30).unwrap();
            assert_eq!(
                BackendMessageRef::decode_ref(&encoded, 1024, &mut scratch).unwrap(),
                Some(expected_ref)
            );
        }

        // Cold frame returns Ok(None) for owned fallback.
        let cold_msg = BackendMessage::AuthenticationOk;
        let cold_frame = cold_msg.encode(1024, ProtocolVersion::V30).unwrap();
        assert_eq!(
            BackendMessageRef::decode_ref(&cold_frame, 1024, &mut scratch).unwrap(),
            None
        );

        // Trim releases oversized scratch after unusually wide rows.
        scratch.col_spans = Vec::with_capacity(MAX_RETAINED_BACKEND_SCRATCH + 16);
        scratch.trim();
        assert_eq!(scratch.col_spans.capacity(), 0);
    }

    #[test]
    #[ignore = "manual --release microbenchmark for zero-copy DataRow streaming APIs"]
    fn bench_sylphx_pgwire_zero_copy() {
        use crate::MAX_MESSAGE_LEN;
        use std::hint::black_box;
        use std::time::Instant;

        let cols: [Option<&[u8]>; 8] = [
            Some(b"1048576"),
            Some(b"tenant_org_0042"),
            Some(b"alice.smith@example.com"),
            None,
            Some(b"order_item_description_standard_sku_99182"),
            Some(b"199.95"),
            Some(b"2026-12-11T12:00:00Z"),
            Some(b"eu-central-1"),
        ];
        let mut row_frame = Vec::new();
        BackendMessage::append_data_row(&mut row_frame, MAX_MESSAGE_LEN, &cols).unwrap();

        let mut t_zc_enc = 0.0f64;
        let mut t_zc_dec = 0.0f64;
        let mut checksum = 0usize;
        let mut scratch = BackendScratch::default();
        let mut batch = Vec::with_capacity(8 * 1024 * 1024);
        // Touch batch buffer once to measure steady-state encoding rather than first-touch OS page faults.
        for _ in 0..50_000 {
            BackendMessage::append_data_row(&mut batch, MAX_MESSAGE_LEN, &cols).unwrap();
        }
        let _ = BackendMessageRef::decode_ref(&row_frame, MAX_MESSAGE_LEN, &mut scratch).unwrap();

        for _ in 0..3 {
            batch.clear();
            let t0 = Instant::now();
            for _ in 0..50_000 {
                BackendMessage::append_data_row(&mut batch, MAX_MESSAGE_LEN, &cols).unwrap();
            }
            t_zc_enc += t0.elapsed().as_secs_f64() * 1000.0;
            checksum = checksum.wrapping_add(batch.len());

            let t1 = Instant::now();
            for _ in 0..25_000 {
                if let Some(BackendMessageRef::DataRow { frame, col_spans }) =
                    BackendMessageRef::decode_ref(&row_frame, MAX_MESSAGE_LEN, &mut scratch)
                        .unwrap()
                {
                    for span in col_spans {
                        if let Some(b) = BackendMessageRef::col_bytes(frame, *span) {
                            checksum = checksum.wrapping_add(b.len());
                        }
                    }
                }
            }
            t_zc_dec += t1.elapsed().as_secs_f64() * 1000.0;
        }
        t_zc_enc /= 3.0;
        t_zc_dec /= 3.0;
        black_box(checksum);
        eprintln!(
            "BENCH_DATA_WIRE_ZC row_enc_50k={t_zc_enc:.3}ms row_dec_25k={t_zc_dec:.3}ms total={:.3}ms",
            t_zc_enc + t_zc_dec
        );
    }

    #[test]
    #[ignore = "manual --release microbenchmark for data-wire PG framing hot paths"]
    fn bench_sylphx_pgwire_codec() {
        use crate::{
            AuthPhase, FrontendMessage, FrontendMessageRef, FrontendScratch, MAX_MESSAGE_LEN,
        };
        use std::hint::black_box;
        use std::time::Instant;

        let sample_row = BackendMessage::DataRow(vec![
            Some(b"1048576".to_vec()),
            Some(b"tenant_org_0042".to_vec()),
            Some(b"alice.smith@example.com".to_vec()),
            None,
            Some(b"order_item_description_standard_sku_99182".to_vec()),
            Some(b"199.95".to_vec()),
            Some(b"2026-12-11T12:00:00Z".to_vec()),
            Some(b"eu-central-1".to_vec()),
        ]);
        let row_frame = sample_row
            .encode(MAX_MESSAGE_LEN, ProtocolVersion::V30)
            .unwrap();

        let row_desc = BackendMessage::RowDescription(
            (0..16u32)
                .map(|i| FieldDescription {
                    name: format!("column_identifier_name_{i:02}"),
                    table_oid: 16384 + i,
                    column_attribute: (i + 1) as i16,
                    type_oid: 25,
                    type_size: -1,
                    type_modifier: -1,
                    format: FormatCode::Text,
                })
                .collect(),
        );
        let desc_frame = row_desc
            .encode(MAX_MESSAGE_LEN, ProtocolVersion::V30)
            .unwrap();

        let bind_msg = FrontendMessage::Bind {
            portal: "portal_select_orders_v1".into(),
            statement: "stmt_select_orders_by_tenant_v1".into(),
            param_formats: vec![FormatCode::Text, FormatCode::Binary, FormatCode::Text],
            params: vec![
                Some(b"tenant_org_0042".to_vec()),
                Some(42i64.to_be_bytes().to_vec()),
                Some(b"completed_verified".to_vec()),
            ],
            result_formats: vec![FormatCode::Text],
        };
        let bind_frame = bind_msg.encode(MAX_MESSAGE_LEN).unwrap();
        let query_msg = FrontendMessage::Query(
            "SELECT id, tenant_id, email, payload, total_cents, created_at FROM orders WHERE tenant_id = $1 AND status = 'active' ORDER BY created_at DESC LIMIT 100".into(),
        );
        let query_frame = query_msg.encode(MAX_MESSAGE_LEN).unwrap();

        let mut t_row_enc = 0.0f64;
        let mut t_row_dec = 0.0f64;
        let mut t_fe_codec = 0.0f64;
        let mut t_desc_codec = 0.0f64;
        let mut checksum = 0usize;

        for _ in 0..3 {
            // 1. DataRow encode (25K owned encode + 25K append_with)
            let mut batch = Vec::with_capacity(4 * 1024 * 1024);
            let t0 = Instant::now();
            for _ in 0..25_000 {
                let encoded = sample_row
                    .encode(MAX_MESSAGE_LEN, ProtocolVersion::V30)
                    .unwrap();
                checksum = checksum.wrapping_add(encoded.len());
            }
            for _ in 0..25_000 {
                sample_row
                    .append_with(&mut batch, MAX_MESSAGE_LEN, ProtocolVersion::V30, |s| {
                        Ok(Cow::Borrowed(s.as_bytes()))
                    })
                    .unwrap();
            }
            t_row_enc += t0.elapsed().as_secs_f64() * 1000.0;
            checksum = checksum.wrapping_add(batch.len());

            // 2. DataRow decode (25K)
            let t1 = Instant::now();
            for _ in 0..25_000 {
                let msg = BackendMessage::decode(&row_frame, MAX_MESSAGE_LEN, ProtocolVersion::V30)
                    .unwrap();
                if let BackendMessage::DataRow(cols) = msg {
                    checksum = checksum.wrapping_add(cols.len());
                }
            }
            t_row_dec += t1.elapsed().as_secs_f64() * 1000.0;

            // 3. Frontend Bind + Query encode/decode/decode_utf8 (25K each)
            let mut scratch = FrontendScratch::default();
            let t2 = Instant::now();
            for _ in 0..25_000 {
                let b = bind_msg.encode(MAX_MESSAGE_LEN).unwrap();
                let q = query_msg.encode(MAX_MESSAGE_LEN).unwrap();
                let _ = FrontendMessage::decode(&b, MAX_MESSAGE_LEN, AuthPhase::None).unwrap();
                let _ = FrontendMessage::decode(&q, MAX_MESSAGE_LEN, AuthPhase::None).unwrap();
                if let Some(FrontendMessageRef::Bind { param_spans, .. }) =
                    FrontendMessageRef::decode_utf8(&bind_frame, MAX_MESSAGE_LEN, &mut scratch)
                        .unwrap()
                {
                    checksum = checksum.wrapping_add(param_spans.len());
                }
                if let Some(FrontendMessageRef::Query(sql)) =
                    FrontendMessageRef::decode_utf8(&query_frame, MAX_MESSAGE_LEN, &mut scratch)
                        .unwrap()
                {
                    checksum = checksum.wrapping_add(sql.len());
                }
            }
            t_fe_codec += t2.elapsed().as_secs_f64() * 1000.0;

            // 4. RowDescription 16-col encode + decode (10K)
            let t3 = Instant::now();
            for _ in 0..10_000 {
                let enc = row_desc
                    .encode(MAX_MESSAGE_LEN, ProtocolVersion::V30)
                    .unwrap();
                let dec =
                    BackendMessage::decode(&desc_frame, MAX_MESSAGE_LEN, ProtocolVersion::V30)
                        .unwrap();
                if let BackendMessage::RowDescription(fs) = dec {
                    checksum = checksum.wrapping_add(enc.len() + fs.len());
                }
            }
            t_desc_codec += t3.elapsed().as_secs_f64() * 1000.0;
        }

        t_row_enc /= 3.0;
        t_row_dec /= 3.0;
        t_fe_codec /= 3.0;
        t_desc_codec /= 3.0;
        let total = t_row_enc + t_row_dec + t_fe_codec + t_desc_codec;
        black_box(checksum);
        eprintln!(
            "BENCH_DATA_WIRE row_enc={t_row_enc:.3}ms row_dec={t_row_dec:.3}ms fe_codec={t_fe_codec:.3}ms desc_codec={t_desc_codec:.3}ms total={total:.3}ms"
        );
    }
}
