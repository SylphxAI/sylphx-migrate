use std::{
    borrow::Cow,
    fmt,
    fs::File,
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    time::Duration,
};

use sylphx_pgwire::{
    BackendMessage as B, ChannelBindingPolicy, DiagnosticFields, FrontendMessage as F, HEADER_LEN,
    Header, ProtocolVersion, SaslInitialResponse, ScramClient, StartupMessage, StartupPacket,
    TxStatus, WireError,
    tls::{TlsClientConfig, connect_pg_tls_with_config},
};

use crate::{DatabaseError, LiveMigrateError as Error};

const VERSION: ProtocolVersion = ProtocolVersion::V30;
const LIMIT: u32 = 16 * 1024 * 1024;

/// Transport and authentication policy for a dedicated migration connection.
pub enum LiveTransport<'a> {
    /// Explicitly permit unauthenticated trust startup on a literal loopback address.
    LoopbackTrust,
    /// Require SCRAM-SHA-256 (not trust or cleartext password auth) on loopback.
    /// Supply prepared password text per PostgreSQL's SCRAM rules.
    LoopbackScram(&'a str),
    /// Require certificate-verified TLS 1.3 and SCRAM authentication, preferring
    /// SCRAM-SHA-256-PLUS whenever advertised and falling back to SCRAM-SHA-256
    /// (`y,,` downgrade-detecting header) when the server only advertises
    /// SCRAM-SHA-256 (with no cleartext/MD5/trust downgrade).
    TlsScramPlus {
        /// Trust anchors and expected server identity.
        tls: &'a TlsClientConfig,
        /// Prepared PostgreSQL SCRAM password text.
        password: &'a str,
    },
}

impl<'a> LiveTransport<'a> {
    fn settings(&self) -> (Option<&'a TlsClientConfig>, Option<Cow<'a, str>>) {
        match *self {
            Self::LoopbackTrust => (None, None),
            Self::LoopbackScram(password) => (None, Some(Cow::Borrowed(password))),
            Self::TlsScramPlus { tls, password } => (Some(tls), Some(Cow::Borrowed(password))),
        }
    }
}

impl fmt::Debug for LiveTransport<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LoopbackTrust => "LoopbackTrust",
            Self::LoopbackScram(_) => "LoopbackScram { .. }",
            Self::TlsScramPlus { .. } => "TlsScramPlus { .. }",
        })
    }
}

trait Wire: Read + Write + Send {}
impl<T: Read + Write + Send> Wire for T {}

pub(crate) type Row = Vec<Option<Vec<u8>>>;

pub(crate) struct ResultSet {
    pub(crate) tag: String,
    pub(crate) rows: Vec<Row>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EngineFlavor {
    StockPostgres,
    NativeDatad,
}

pub(crate) struct Connection<'a> {
    wire: Box<dyn Wire>,
    password: Option<Cow<'a, str>>,
    /// None means a complete and synchronized command outcome cannot be proven.
    status: Option<TxStatus>,
}

pub(crate) enum CopyBothFrame {
    Data,
    Done,
    Timeout,
}

impl<'a> Connection<'a> {
    pub(crate) fn connect(
        addr: SocketAddr,
        role: &str,
        database: &str,
        transport: &LiveTransport<'a>,
        io_timeout: Duration,
    ) -> Result<Self, Error> {
        let (tls, password) = transport.settings();
        Self::connect_inner(addr, role, database, tls, password, io_timeout, false)
    }

    pub(crate) fn connect_replication(
        addr: SocketAddr,
        role: &str,
        database: &str,
        transport: &LiveTransport<'a>,
        io_timeout: Duration,
    ) -> Result<Self, Error> {
        let (tls, password) = transport.settings();
        Self::connect_inner(addr, role, database, tls, password, io_timeout, true)
    }

    pub(crate) fn connect_owned(
        addr: SocketAddr,
        role: &str,
        database: &str,
        password: Option<String>,
        io_timeout: Duration,
    ) -> Result<Connection<'static>, Error> {
        Connection::connect_inner(
            addr,
            role,
            database,
            None,
            password.map(Cow::Owned),
            io_timeout,
            false,
        )
    }

    fn connect_inner(
        addr: SocketAddr,
        role: &str,
        database: &str,
        tls: Option<&TlsClientConfig>,
        password: Option<Cow<'a, str>>,
        io_timeout: Duration,
        replication: bool,
    ) -> Result<Self, Error> {
        if tls.is_none() && !addr.ip().is_loopback() {
            return Err(Error::Configuration(
                "plaintext requires a loopback address",
            ));
        }
        if role.is_empty() || database.is_empty() || io_timeout.is_zero() {
            return Err(Error::Configuration(
                "role, database and positive I/O timeout required",
            ));
        }
        let mut params = vec![
            ("user".into(), role.into()),
            ("database".into(), database.into()),
            ("client_encoding".into(), "UTF8".into()),
        ];
        if replication {
            params.push(("replication".into(), "database".into()));
        }
        let packet = StartupPacket::Startup(StartupMessage {
            version: VERSION,
            params,
        })
        .encode()?;
        let socket = TcpStream::connect_timeout(&addr, io_timeout)?;
        socket.set_nodelay(true)?;
        socket.set_read_timeout(Some(io_timeout))?;
        socket.set_write_timeout(Some(io_timeout))?;
        let (wire, binding): (Box<dyn Wire>, _) = match tls {
            None => (Box::new(socket), None),
            Some(tls) => {
                let stream = connect_pg_tls_with_config(socket, tls)?;
                let binding = stream.channel_binding().to_vec();
                (Box::new(stream), Some(binding))
            }
        };
        let mut conn = Self {
            wire,
            password,
            status: None,
        };
        conn.write(&packet)?;
        conn.authenticate(role, binding, replication)?;
        Ok(conn)
    }

    fn authenticate(
        &mut self,
        role: &str,
        binding: Option<Vec<u8>>,
        replication: bool,
    ) -> Result<(), Error> {
        let initial = self.startup_message()?;
        if let Some(password) = self.password.clone() {
            let B::AuthenticationSasl(advertised) = initial else {
                return Err(Error::Protocol("server did not offer SCRAM"));
            };
            let policy = scram_policy(binding);
            let nonce = random_id()?;
            let (client, mechanism, first) =
                ScramClient::begin(role, password.as_bytes(), &nonce, &policy, &advertised)?;
            self.send(F::SaslInitialResponse(SaslInitialResponse {
                mechanism: mechanism.into(),
                initial_response: Some(first),
            }))?;
            let B::AuthenticationSaslContinue(challenge) = self.startup_message()? else {
                return Err(Error::Protocol("expected SCRAM server-first"));
            };
            let (client, proof) = client.continue_exchange(&challenge)?;
            self.send(F::SaslResponse(proof))?;
            let B::AuthenticationSaslFinal(signature) = self.startup_message()? else {
                return Err(Error::Protocol("expected SCRAM server proof"));
            };
            client.finish(&signature)?;
            if self.startup_message()? != B::AuthenticationOk {
                return Err(Error::Protocol("expected authentication success"));
            }
        } else if initial != B::AuthenticationOk {
            return Err(Error::Protocol("expected loopback trust authentication"));
        }

        let (mut standard, mut utf8) = (false, false);
        loop {
            match self.startup_message()? {
                B::ParameterStatus { name, value } if name == "standard_conforming_strings" => {
                    standard = value == "on";
                }
                B::ParameterStatus { name, value } if name == "client_encoding" => {
                    utf8 = value == "UTF8";
                }
                B::ParameterStatus { .. } | B::BackendKeyData { .. } => {}
                B::ReadyForQuery(TxStatus::Idle) if replication || (standard && utf8) => {
                    self.status = Some(TxStatus::Idle);
                    return Ok(());
                }
                _ => {
                    return Err(Error::Protocol(
                        "expected idle UTF-8 session with standard strings",
                    ));
                }
            }
        }
    }

    fn database_error(
        &self,
        diag: &DiagnosticFields,
        during_startup: bool,
    ) -> Result<DatabaseError, Error> {
        DatabaseError::decode(diag, self.password.as_deref(), during_startup)
    }

    fn startup_message(&mut self) -> Result<B, Error> {
        loop {
            match self.recv()? {
                B::ErrorResponse(fields) => {
                    return Err(Error::Database(self.database_error(&fields, true)?));
                }
                B::NoticeResponse(_) => {}
                message => return Ok(message),
            }
        }
    }

    pub(crate) fn status(&self) -> Option<TxStatus> {
        self.status
    }

    fn start_query(&mut self, sql: &str) -> Result<(), Error> {
        let packet = F::Query(sql.into()).encode(LIMIT)?;
        if self.status.take().is_none() {
            return Err(Error::Protocol("session is not synchronized"));
        }
        self.write(&packet)
    }

    // Nonfatal errors must wait for ReadyForQuery; fatal errors end the session.
    fn defer_error(
        &self,
        diag: &DiagnosticFields,
        pending: &mut Option<Error>,
    ) -> Result<(), Error> {
        let db = Error::Database(self.database_error(diag, false)?);
        if matches!(
            diag.get(b'V').or_else(|| diag.get(b'S')),
            Some("FATAL" | "PANIC")
        ) {
            return Err(db);
        }
        *pending = Some(db);
        Ok(())
    }

    // One statement, one CommandComplete. On a PostgreSQL ERROR, drain through
    // ReadyForQuery so the caller can roll back on this very same connection.
    pub(crate) fn query(&mut self, sql: &str, expected: TxStatus) -> Result<ResultSet, Error> {
        self.start_query(sql)?;
        let (mut tag, mut fields, mut error) = (None, None, None);
        let mut rows = Vec::new();
        loop {
            match self.recv()? {
                B::RowDescription(cols) if fields.is_none() && tag.is_none() && error.is_none() => {
                    if cols
                        .iter()
                        .any(|c| c.format != sylphx_pgwire::FormatCode::Text)
                    {
                        return Err(Error::Protocol("expected text result columns"));
                    }
                    fields = Some(cols.len());
                }
                B::DataRow(row)
                    if tag.is_none() && error.is_none() && fields == Some(row.len()) =>
                {
                    rows.push(row)
                }
                B::CommandComplete(command) if tag.is_none() && error.is_none() => {
                    tag = Some(command)
                }
                B::ErrorResponse(diag) if error.is_none() && tag.is_none() => {
                    self.defer_error(&diag, &mut error)?;
                }
                B::NoticeResponse(_) | B::NotificationResponse { .. } => {}
                B::ParameterStatus { name, value } => {
                    if (name == "standard_conforming_strings" && value != "on")
                        || (name == "client_encoding" && value != "UTF8")
                    {
                        return Err(Error::Protocol("server changed SQL lexical settings"));
                    }
                }
                B::ReadyForQuery(status) => {
                    if let Some(error) = error {
                        self.status = Some(status);
                        return Err(error);
                    }
                    if status != expected {
                        return Err(Error::Protocol(
                            "unexpected transaction state after statement",
                        ));
                    }
                    let tag = tag.ok_or(Error::Protocol("missing command completion"))?;
                    self.status = Some(status);
                    return Ok(ResultSet { tag, rows });
                }
                _ => return Err(Error::Protocol("unexpected simple-query response")),
            }
        }
    }

    pub(crate) fn command(&mut self, sql: &str, status: TxStatus, tag: &str) -> Result<(), Error> {
        let result = self.query(sql, status)?;
        if result.tag != tag || !result.rows.is_empty() {
            self.status = None;
            Err(Error::Protocol("unexpected command completion"))
        } else {
            Ok(())
        }
    }

    pub(crate) fn detect_flavor(&mut self, status: TxStatus) -> Result<EngineFlavor, Error> {
        let result = self.query(
            "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_am WHERE oid = 8000 AND amname = 'columnar') \
                    OR pg_catalog.to_regclass('pg_catalog.pg_class_oid_index') IS NULL",
            status,
        )?;
        let is_datad = result.tag == "SELECT 1"
            && matches!(
                result.rows.as_slice(),
                [row] if matches!(row.as_slice(), [Some(flag)] if flag == b"t")
            );
        Ok(if is_datad {
            EngineFlavor::NativeDatad
        } else {
            EngineFlavor::StockPostgres
        })
    }

    pub(crate) fn copy_out_stream(
        &mut self,
        sql: &str,
        mut on_chunk: impl FnMut(&[u8]) -> Result<(), Error>,
    ) -> Result<String, Error> {
        self.start_query(sql)?;
        let mut in_copy = false;
        let mut tag = None;
        let mut error = None;
        loop {
            match self.recv()? {
                B::CopyOutResponse { .. } if !in_copy && error.is_none() => {
                    in_copy = true;
                }
                B::CopyData(chunk) if in_copy && error.is_none() => {
                    on_chunk(&chunk)?;
                }
                B::CopyDone if in_copy => {
                    in_copy = false;
                }
                B::CommandComplete(cmd) if !in_copy && tag.is_none() && error.is_none() => {
                    tag = Some(cmd);
                }
                B::ErrorResponse(diag) if error.is_none() => {
                    self.defer_error(&diag, &mut error)?;
                }
                B::NoticeResponse(_) | B::NotificationResponse { .. } => {}
                B::ReadyForQuery(status) => {
                    self.status = Some(status);
                    if let Some(err) = error {
                        return Err(err);
                    }
                    return tag.ok_or(Error::Protocol("missing COPY OUT completion tag"));
                }
                _ => return Err(Error::Protocol("unexpected COPY OUT response")),
            }
        }
    }

    pub(crate) fn copy_in_begin(&mut self, sql: &str) -> Result<(), Error> {
        self.begin_copy(
            sql,
            |msg| matches!(msg, B::CopyInResponse { .. }),
            "COPY IN did not start",
            "unexpected COPY IN start response",
        )
    }

    pub(crate) fn copy_in_finish(&mut self, expected: TxStatus) -> Result<String, Error> {
        self.send(F::CopyDone)?;
        let mut tag = None;
        let mut error = None;
        loop {
            match self.recv()? {
                B::CommandComplete(cmd) if tag.is_none() && error.is_none() => {
                    tag = Some(cmd);
                }
                B::ErrorResponse(diag) if error.is_none() => {
                    self.defer_error(&diag, &mut error)?;
                }
                B::NoticeResponse(_) | B::NotificationResponse { .. } => {}
                B::ReadyForQuery(status) => {
                    self.status = Some(status);
                    if let Some(err) = error {
                        return Err(err);
                    }
                    if status != expected {
                        return Err(Error::Protocol(
                            "unexpected transaction state after COPY IN",
                        ));
                    }
                    return tag.ok_or(Error::Protocol("missing COPY IN completion tag"));
                }
                _ => return Err(Error::Protocol("unexpected COPY IN completion response")),
            }
        }
    }

    pub(crate) fn start_copy_both(&mut self, sql: &str) -> Result<(), Error> {
        self.begin_copy(
            sql,
            |msg| matches!(msg, B::CopyBothResponse { .. }),
            "replication CopyBoth did not start",
            "unexpected replication startup response",
        )
    }

    fn begin_copy(
        &mut self,
        sql: &str,
        expected: impl Fn(&B) -> bool,
        missing: &'static str,
        unexpected: &'static str,
    ) -> Result<(), Error> {
        self.start_query(sql)?;
        let mut error = None;
        loop {
            match self.recv()? {
                msg if error.is_none() && expected(&msg) => return Ok(()),
                B::ErrorResponse(diag) if error.is_none() => {
                    self.defer_error(&diag, &mut error)?;
                }
                B::NoticeResponse(_) | B::NotificationResponse { .. } => {}
                B::ReadyForQuery(status) => {
                    self.status = Some(status);
                    return Err(error.unwrap_or(Error::Protocol(missing)));
                }
                _ => return Err(Error::Protocol(unexpected)),
            }
        }
    }

    pub(crate) fn recv_copy_both_frame(
        &mut self,
        frame: &mut Vec<u8>,
    ) -> Result<CopyBothFrame, Error> {
        loop {
            let Some(prefix) = self.recv_prefix_or_timeout()? else {
                return Ok(CopyBothFrame::Timeout);
            };
            let header = Header::decode(&prefix, LIMIT).map_err(WireError::from)?;
            header.read_frame_into(&mut self.wire, frame)?;
            // CopyData is opaque; keep the validated body in the caller's scratch.
            if header.tag() == b'd' {
                return Ok(CopyBothFrame::Data);
            }
            match B::decode(frame, LIMIT, VERSION)? {
                B::CopyDone => {
                    // Drain trailing CommandComplete and ReadyForQuery.
                    loop {
                        match self.recv()? {
                            B::CommandComplete(_) | B::NoticeResponse(_) => {}
                            B::ReadyForQuery(status) => {
                                self.status = Some(status);
                                return Ok(CopyBothFrame::Done);
                            }
                            B::ErrorResponse(diag) => {
                                return Err(Error::Database(self.database_error(&diag, false)?));
                            }
                            _ => {
                                return Err(Error::Protocol(
                                    "unexpected frame after replication CopyDone",
                                ));
                            }
                        }
                    }
                }
                B::NoticeResponse(_) | B::ParameterStatus { .. } => {}
                B::ErrorResponse(diag) => {
                    return Err(Error::Database(self.database_error(&diag, false)?));
                }
                _ => return Err(Error::Protocol("unexpected frame inside CopyBoth stream")),
            }
        }
    }

    pub(crate) fn send_copy_data(&mut self, payload: &[u8]) -> Result<(), Error> {
        self.send(F::CopyData(payload.to_vec()))
    }

    pub(crate) fn send_copy_done(&mut self) -> Result<(), Error> {
        self.send(F::CopyDone)
    }

    fn send(&mut self, message: F) -> Result<(), Error> {
        self.write(&message.encode(LIMIT)?)
    }

    fn write(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.wire.write_all(bytes)?;
        self.wire.flush()?;
        Ok(())
    }

    fn recv_prefix_or_timeout(&mut self) -> Result<Option<[u8; HEADER_LEN]>, Error> {
        let mut prefix = [0; HEADER_LEN];
        loop {
            match self.wire.read(&mut prefix[..1]) {
                Ok(0) => {
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed while awaiting wire frame",
                    )));
                }
                Ok(1) => break,
                Ok(_) => unreachable!(),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(Error::Io(e)),
            }
        }
        self.wire.read_exact(&mut prefix[1..])?;
        Ok(Some(prefix))
    }

    fn recv_frame(&mut self, prefix: [u8; HEADER_LEN]) -> Result<B, Error> {
        let header = Header::decode(&prefix, LIMIT).map_err(WireError::from)?;
        let bytes = header.read_frame(&mut self.wire)?;
        Ok(B::decode(&bytes, LIMIT, VERSION)?)
    }

    fn recv(&mut self) -> Result<B, Error> {
        let mut prefix = [0; HEADER_LEN];
        self.wire.read_exact(&mut prefix)?;
        self.recv_frame(prefix)
    }
}

pub(crate) fn random_id() -> std::io::Result<String> {
    let mut bytes = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

fn scram_policy(binding: Option<Vec<u8>>) -> ChannelBindingPolicy {
    ChannelBindingPolicy::Optional {
        tls_server_end_point: binding,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_scram_policy_prefers_plus_and_falls_back_to_scram_sha_256_with_y_header() {
        const SCRAM_SHA_256: &str = "SCRAM-SHA-256";
        const SCRAM_SHA_256_PLUS: &str = "SCRAM-SHA-256-PLUS";
        let policy = scram_policy(Some(b"cert-end-point".to_vec()));

        // Prefer SCRAM-SHA-256-PLUS whenever advertised.
        let (_, mech_plus, first_plus) = ScramClient::begin(
            "migrator",
            b"secret",
            "nonce1",
            &policy,
            &[SCRAM_SHA_256.to_owned(), SCRAM_SHA_256_PLUS.to_owned()],
        )
        .expect("PLUS preferred");
        assert_eq!(mech_plus, SCRAM_SHA_256_PLUS);
        assert!(first_plus.starts_with(b"p=tls-server-end-point,,"));

        // Fall back to SCRAM-SHA-256 with RFC 5802 `y,,` downgrade-detecting header
        // when the TLS 1.3 endpoint only advertises SCRAM-SHA-256.
        let (_, mech_base, first_base) = ScramClient::begin(
            "migrator",
            b"secret",
            "nonce2",
            &policy,
            &[SCRAM_SHA_256.to_owned()],
        )
        .expect("SCRAM-SHA-256 fallback over verified TLS");
        assert_eq!(mech_base, SCRAM_SHA_256);
        assert!(first_base.starts_with(b"y,,"));

        // Refuse non-SCRAM / unknown mechanisms (no cleartext or MD5 downgrade).
        let err = ScramClient::begin(
            "migrator",
            b"secret",
            "nonce3",
            &policy,
            &["PLAIN".to_owned(), "MD5".to_owned()],
        )
        .err()
        .expect("non-SCRAM mechanism must be rejected");
        assert_eq!(err, sylphx_pgwire::ScramError::InvalidMechanism);
    }
}
