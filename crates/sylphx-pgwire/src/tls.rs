//! PostgreSQL SSLRequest and direct ALPN negotiation over blocking I/O with TLS 1.3 only.
//!
//! The returned stream carries the leaf-certificate digest used by the
//! `tls-server-end-point` channel binding. Pass those bytes to
//! [`crate::ChannelBindingPolicy::RequirePlus`] to require SCRAM-SHA-256-PLUS.
//! Set transport deadlines before calling the handshake helpers. On error,
//! close the connection; do not retry in plaintext.

mod binding;
mod client_cn;

use std::{
    fmt,
    fs::File,
    io::{self, BufRead, BufReader, Read, Write},
    ops::Deref,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use rustls::{
    ClientConfig, ClientConnection, ConnectionCommon, ProtocolVersion, RootCertStore, ServerConfig,
    ServerConnection, SignatureScheme, StreamOwned, client::ResolvesClientCert, sign::CertifiedKey,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};

use crate::startup::SSL_REQUEST;
use binding::tls_server_end_point;
use client_cn::extract_common_name;

#[allow(deprecated)]
fn tls_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

const SSL_REQUEST_PACKET: [u8; 8] = ((8u64 << 32) | SSL_REQUEST as u64).to_be_bytes();

/// Failure to configure or establish a channel-bound TLS connection.
#[derive(Debug)]
#[non_exhaustive]
pub enum TlsError {
    /// An I/O error while loading PEM, negotiating SSLRequest, or handshaking.
    Io(io::Error),
    /// Rustls rejected a configuration or could not initialize a session.
    Rustls(rustls::Error),
    /// The certificate chain contains no leaf certificate.
    MissingCertificate,
    /// The CA PEM contained no certificates.
    MissingTrustAnchor,
    /// The expected server identity was not a valid DNS name or IP address.
    InvalidServerName,
    /// No supported unencrypted private key was found in the PEM input.
    MissingPrivateKey,
    /// The leaf certificate's DER signature structure is invalid.
    InvalidCertificate,
    /// The leaf signature algorithm has no supported channel binding digest.
    UnsupportedSignatureAlgorithm,
    /// The peer did not start with an SSLRequest. Plaintext is forbidden.
    TlsRequired,
    /// The peer sent the SSLRequest code with an invalid packet length.
    InvalidSslRequest,
    /// The TLS client did not send the required SNI DNS name.
    RequiredSni,
    /// The server did not answer SSLRequest with an uppercase ASCII `S`.
    SslRequestRejected,
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "TLS I/O failed: {err}"),
            Self::Rustls(err) => write!(f, "TLS setup failed: {err}"),
            Self::MissingCertificate => f.write_str("missing TLS leaf certificate"),
            Self::MissingTrustAnchor => f.write_str("missing TLS trust anchor"),
            Self::InvalidServerName => f.write_str("invalid TLS server name"),
            Self::MissingPrivateKey => f.write_str("missing unencrypted TLS private key"),
            Self::InvalidCertificate => f.write_str("invalid X.509 leaf signature structure"),
            Self::UnsupportedSignatureAlgorithm => {
                f.write_str("unsupported X.509 signature algorithm for tls-server-end-point")
            }
            Self::TlsRequired => f.write_str("PostgreSQL SSLRequest is required"),
            Self::InvalidSslRequest => f.write_str("invalid PostgreSQL SSLRequest length"),
            Self::RequiredSni => f.write_str("required TLS server name missing or unmatched"),
            Self::SslRequestRejected => f.write_str("server rejected PostgreSQL SSLRequest"),
        }
    }
}

impl std::error::Error for TlsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Rustls(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for TlsError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<rustls::Error> for TlsError {
    fn from(err: rustls::Error) -> Self {
        Self::Rustls(err)
    }
}

/// A fixed TLS 1.3 server identity and its cached RFC 5929 leaf digest.
///
/// TLS is always required. By default client certificates are not requested;
/// [`Self::from_pem_bytes_with_client_ca`] opts in to optional client-certificate
/// verification against a trusted CA bundle while leaving PostgreSQL role
/// authorization to the caller.
#[derive(Clone)]
pub struct TlsServerConfig {
    config: Arc<ServerConfig>,
    direct: Arc<ServerConfig>,
    channel_binding: Arc<[u8]>,
}

impl TlsServerConfig {
    /// Loads a leaf-first PEM chain and an unencrypted PEM private key.
    pub fn from_pem_bytes(chain: &[u8], key: &[u8]) -> Result<Self, TlsError> {
        Self::from_pem_readers(chain, key)
    }

    /// Loads a leaf-first PEM chain, an unencrypted PEM private key, and a PEM
    /// CA bundle used to verify optional TLS 1.3 client certificates.
    ///
    /// Clients without a certificate may still complete the TLS handshake so
    /// password/SCRAM callers remain supported; any presented client
    /// certificate must validate against `client_ca`.
    pub fn from_pem_bytes_with_client_ca(
        mut chain: &[u8],
        mut key: &[u8],
        client_ca: &[u8],
    ) -> Result<Self, TlsError> {
        let chain = rustls_pemfile::certs(&mut chain).collect::<io::Result<Vec<_>>>()?;
        let key = rustls_pemfile::private_key(&mut key)?.ok_or(TlsError::MissingPrivateKey)?;
        let roots = read_root_store(client_ca)?;
        Self::build(chain, key, Some(roots))
    }

    /// Loads a leaf-first PEM chain and an unencrypted PEM private key from files.
    pub fn from_pem_files(
        chain: impl AsRef<Path>,
        key: impl AsRef<Path>,
    ) -> Result<Self, TlsError> {
        Self::from_pem_readers(
            BufReader::new(File::open(chain)?),
            BufReader::new(File::open(key)?),
        )
    }

    fn from_pem_readers(mut chain: impl BufRead, mut key: impl BufRead) -> Result<Self, TlsError> {
        let chain = rustls_pemfile::certs(&mut chain).collect::<io::Result<Vec<_>>>()?;
        let key = rustls_pemfile::private_key(&mut key)?.ok_or(TlsError::MissingPrivateKey)?;
        Self::from_der(chain, key)
    }

    /// Loads a leaf-first DER chain and matching DER private key (PKCS#1, PKCS#8 or SEC1).
    ///
    /// The leaf must use a supported certificate signature algorithm, even if
    /// the underlying TLS implementation could negotiate with other leaves.
    pub fn from_der(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, TlsError> {
        Self::build(chain, key, None)
    }

    fn build(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        client_roots: Option<RootCertStore>,
    ) -> Result<Self, TlsError> {
        let leaf = chain.first().ok_or(TlsError::MissingCertificate)?;
        let channel_binding = tls_server_end_point(leaf.as_ref())?.into();
        let provider = tls_crypto_provider();
        let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?;
        let mut config = match client_roots {
            Some(roots) => {
                let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                    Arc::new(roots),
                    provider,
                )
                .allow_unauthenticated()
                .build()
                .map_err(|_| TlsError::InvalidCertificate)?;
                builder
                    .with_client_cert_verifier(verifier)
                    .with_single_cert(chain, key)?
            }
            None => builder.with_no_client_auth().with_single_cert(chain, key)?,
        };
        // Use a full, freshly authenticated handshake for every upgrade.
        config.send_tls13_tickets = 0;
        let mut direct = config.clone();
        direct.alpn_protocols = vec![PG_ALPN.to_vec()];
        Ok(Self {
            direct: Arc::new(direct),
            config: Arc::new(config),
            channel_binding,
        })
    }
}

/// A completed PostgreSQL TLS stream with an immutable leaf-certificate binding.
///
/// `C` is the rustls connection role; it defaults to the server role.
/// The I/O traits read and write encrypted application data at the transport,
/// while the caller supplies and receives plaintext PostgreSQL frames.
pub struct BoundTlsStream<S: Read + Write, C = ServerConnection> {
    stream: StreamOwned<C, S>,
    channel_binding: Arc<[u8]>,
    client_identity_presented: bool,
    peer_client_common_name: Option<String>,
}

impl<S: Read + Write, C> BoundTlsStream<S, C> {
    /// Returns the exact DER leaf digest for `tls-server-end-point`.
    #[must_use]
    pub fn channel_binding(&self) -> &[u8] {
        &self.channel_binding
    }
}

impl<S: Read + Write, C: Deref<Target = ConnectionCommon<D>>, D> BoundTlsStream<S, C> {
    /// Returns the negotiated TLS protocol version.
    #[must_use]
    pub fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.stream.conn.protocol_version()
    }

    /// Returns the negotiated TLS key exchange group, if the handshake completed.
    #[must_use]
    pub fn negotiated_key_exchange_group(&self) -> Option<rustls::NamedGroup> {
        self.stream
            .conn
            .negotiated_key_exchange_group()
            .map(|group| group.name())
    }
}

impl<S: Read + Write> BoundTlsStream<S, ServerConnection> {
    /// DER of the authenticated client leaf, absent if no client certificate was presented.
    #[must_use]
    pub fn peer_client_leaf(&self) -> Option<&[u8]> {
        Some(self.stream.conn.peer_certificates()?.first()?.as_ref())
    }

    /// Returns the verified TLS client leaf certificate's single Subject
    /// Common Name (`CN`), if a valid client certificate was presented and
    /// carried exactly one valid role-shaped `CN`.
    #[must_use]
    pub fn peer_client_common_name(&self) -> Option<&str> {
        self.peer_client_common_name.as_deref()
    }

    /// Returns the TLS Server Name Indication (SNI) hostname sent by the client, if any.
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        self.stream.conn.server_name()
    }
}

impl<S: Read + Write> BoundTlsStream<S, ClientConnection> {
    /// Returns whether this completed handshake sent the configured client certificate.
    /// False if the server did not request it or no compatible identity was available.
    /// This does not prove the peer verified the certificate or chose a
    /// certificate-based PostgreSQL authentication rule.
    #[must_use]
    pub fn client_identity_presented(&self) -> bool {
        self.client_identity_presented
    }

    /// Returns the authenticated server leaf in its original DER encoding.
    #[must_use]
    pub fn peer_leaf_certificate(&self) -> Option<&CertificateDer<'static>> {
        self.stream.conn.peer_certificates()?.first()
    }
}

impl<S: Read + Write, C> Read for BoundTlsStream<S, C>
where
    StreamOwned<C, S>: Read,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buf)
    }
}

impl<S: Read + Write, C> Write for BoundTlsStream<S, C>
where
    StreamOwned<C, S>: Write,
{
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Accepts exactly one PostgreSQL SSLRequest and completes a TLS 1.3 handshake.
///
/// Reads only the fixed eight-byte prelude, without allocating from the packet
/// length or reading plaintext startup parameters. On a valid SSLRequest it
/// sends `S` before handshaking. Any other first packet is rejected; no plaintext
/// PostgreSQL data is sent. Read the subsequent StartupMessage inside TLS.
pub fn accept_pg_tls<S: Read + Write>(
    stream: S,
    config: &TlsServerConfig,
) -> Result<BoundTlsStream<S>, TlsError> {
    accept_pg_tls_impl(stream, config, None)
}

/// Like [`accept_pg_tls`], but rejects a missing or different TLS SNI DNS name
/// before sending the server handshake. DNS case is ignored; wildcards are not
/// expanded. This does not change certificate or PostgreSQL authentication.
pub fn accept_pg_tls_with_sni<S: Read + Write>(
    stream: S,
    config: &TlsServerConfig,
    required_name: &str,
) -> Result<BoundTlsStream<S>, TlsError> {
    accept_pg_tls_impl(stream, config, Some(required_name))
}

fn accept_pg_tls_impl<S: Read + Write>(
    mut stream: S,
    config: &TlsServerConfig,
    required_name: Option<&str>,
) -> Result<BoundTlsStream<S>, TlsError> {
    let mut request = [0; SSL_REQUEST_PACKET.len()];
    stream.read_exact(&mut request)?;
    if request[4..] != SSL_REQUEST_PACKET[4..] {
        return Err(TlsError::TlsRequired);
    }
    if request != SSL_REQUEST_PACKET {
        return Err(TlsError::InvalidSslRequest);
    }
    accept_pg_handshake(stream, config, required_name, PgNegotiation::SslRequest)
}

const PG_ALPN: &[u8] = b"postgresql";

/// PostgreSQL TLS negotiation mode.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PgNegotiation {
    /// The caller consumed and validated exactly one SSLRequest. Reply `S`.
    SslRequest,
    /// PG17+ ClientHello is still on the stream. Require PostgreSQL ALPN.
    Direct,
}

/// Completes TLS after protocol dispatch. Never retry a rejected stream as plaintext.
pub fn accept_pg_handshake<S: Read + Write>(
    mut stream: S,
    config: &TlsServerConfig,
    required_name: Option<&str>,
    negotiation: PgNegotiation,
) -> Result<BoundTlsStream<S>, TlsError> {
    let direct = negotiation == PgNegotiation::Direct;
    if !direct {
        stream.write_all(b"S")?;
        stream.flush()?;
    }
    let mut conn = if direct || required_name.is_some() {
        accept_client_hello(&mut stream, config, required_name, direct)?
    } else {
        ServerConnection::new(Arc::clone(&config.config))?
    };
    complete_handshake(&mut conn, &mut stream)?;
    let peer_client_common_name = conn
        .peer_certificates()
        .and_then(|chain| chain.first())
        .and_then(|leaf| extract_common_name(leaf.as_ref()));
    Ok(BoundTlsStream {
        stream: StreamOwned::new(conn, stream),
        channel_binding: Arc::clone(&config.channel_binding),
        client_identity_presented: false,
        peer_client_common_name,
    })
}

fn accept_client_hello(
    stream: &mut (impl Read + Write),
    config: &TlsServerConfig,
    required_name: Option<&str>,
    direct: bool,
) -> Result<ServerConnection, TlsError> {
    let mut acceptor = rustls::server::Acceptor::default();
    let accepted = loop {
        if acceptor.read_tls(stream)? == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        match acceptor.accept() {
            Ok(Some(accepted)) => break accepted,
            Ok(None) => (),
            Err((error, mut alert)) => {
                let _ = alert.write_all(stream);
                return Err(error.into());
            }
        }
    };
    let hello = accepted.client_hello();
    if let Some(required) = required_name
        && !hello
            .server_name()
            .is_some_and(|name| name.eq_ignore_ascii_case(required))
    {
        return Err(TlsError::RequiredSni);
    }
    // Rustls rejects non-overlapping lists but permits an absent ALPN extension.
    let server = if direct {
        if !hello
            .alpn()
            .is_some_and(|mut protocols| protocols.any(|p| p == PG_ALPN))
        {
            return Err(rustls::Error::NoApplicationProtocol.into());
        }
        &config.direct
    } else {
        &config.config
    };
    accepted
        .into_connection(Arc::clone(server))
        .map_err(|(error, mut alert)| {
            let _ = alert.write_all(stream);
            error.into()
        })
}

/// TLS 1.3 client trust anchors and the required upstream identity.
#[derive(Clone)]
pub struct TlsClientConfig {
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
}

impl TlsClientConfig {
    /// Skip SSLRequest and require PostgreSQL ALPN (PG17+). Never downgrade.
    #[must_use]
    pub fn with_direct_tls(mut self) -> Self {
        Arc::make_mut(&mut self.config).alpn_protocols = vec![PG_ALPN.to_vec()];
        self
    }

    /// Loads one or more PEM trust anchors and the expected DNS name or IP address.
    /// Rejects an empty bundle, invalid certificate, or invalid server name.
    pub fn from_ca_pem_bytes(ca_pem: &[u8], server_name: &str) -> Result<Self, TlsError> {
        Self::from_ca_pem_reader(ca_pem, server_name)
    }

    /// Loads PEM trust anchors from a file, with the same validation as the byte loader.
    pub fn from_ca_pem_file(path: impl AsRef<Path>, server_name: &str) -> Result<Self, TlsError> {
        Self::from_ca_pem_reader(BufReader::new(File::open(path)?), server_name)
    }

    /// Loads PEM trust anchors, the expected upstream name, and a client identity.
    /// The client chain is leaf-first and its unencrypted private key must match
    /// the leaf. The identity is sent only if requested during the TLS handshake.
    pub fn from_ca_pem_with_identity(
        ca_pem: &[u8],
        server_name: &str,
        mut cert_pem: &[u8],
        mut key_pem: &[u8],
    ) -> Result<Self, TlsError> {
        let (server_name, roots) = Self::read_ca_pem(ca_pem, server_name)?;
        let chain = rustls_pemfile::certs(&mut cert_pem).collect::<io::Result<Vec<_>>>()?;
        if chain.is_empty() {
            return Err(TlsError::MissingCertificate);
        }
        let key = rustls_pemfile::private_key(&mut key_pem)?.ok_or(TlsError::MissingPrivateKey)?;
        let provider = tls_crypto_provider();
        let identity = CertifiedKey::new(chain, provider.key_provider.load_private_key(key)?);
        identity.keys_match()?;
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(identity)));
        Ok(Self::with_config(server_name, config))
    }

    fn from_ca_pem_reader(ca: impl BufRead, server_name: &str) -> Result<Self, TlsError> {
        let (server_name, roots) = Self::read_ca_pem(ca, server_name)?;
        Self::new(server_name, roots)
    }

    fn read_ca_pem(
        ca: impl BufRead,
        server_name: &str,
    ) -> Result<(ServerName<'static>, RootCertStore), TlsError> {
        let server_name = ServerName::try_from(server_name.to_owned())
            .map_err(|_| TlsError::InvalidServerName)?;
        let roots = read_root_store(ca)?;
        Ok((server_name, roots))
    }

    fn new(server_name: ServerName<'static>, roots: RootCertStore) -> Result<Self, TlsError> {
        let config = ClientConfig::builder_with_provider(tls_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self::with_config(server_name, config))
    }

    fn with_config(server_name: ServerName<'static>, mut config: ClientConfig) -> Self {
        // Every socket authenticates the server and takes the binding from its leaf.
        config.resumption = rustls::client::Resumption::disabled();
        Self {
            config: Arc::new(config),
            server_name,
        }
    }
}

#[derive(Debug)]
struct HandshakeIdentity {
    resolver: Arc<dyn ResolvesClientCert>,
    selected: AtomicBool,
}

impl ResolvesClientCert for HandshakeIdentity {
    fn resolve(&self, issuers: &[&[u8]], schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        let identity = self.resolver.resolve(issuers, schemes)?;
        // Rustls won't send the chain if it can't choose a compatible signer.
        identity.key.choose_scheme(schemes)?;
        self.selected.store(true, Ordering::Relaxed);
        Some(identity)
    }

    fn has_certs(&self) -> bool {
        self.resolver.has_certs()
    }
}

/// Sends PostgreSQL SSLRequest, requires `S`, and completes TLS 1.3.
/// Verifies the certificate against `roots` and `name` before deriving the
/// binding from the authenticated peer leaf. Never retries without TLS.
pub fn connect_pg_tls<S: Read + Write>(
    stream: S,
    name: ServerName<'static>,
    roots: RootCertStore,
) -> Result<BoundTlsStream<S, ClientConnection>, TlsError> {
    connect_pg_tls_with_config(stream, &TlsClientConfig::new(name, roots)?)
}

/// Negotiates PostgreSQL TLS 1.3 with preloaded trust anchors and server identity.
/// Verifies the certificate before deriving channel binding. Never retries without TLS.
pub fn connect_pg_tls_with_config<S: Read + Write>(
    mut stream: S,
    config: &TlsClientConfig,
) -> Result<BoundTlsStream<S, ClientConnection>, TlsError> {
    let resolver = &config.config.client_auth_cert_resolver;
    let (client_config, identity) = if resolver.has_certs() {
        let mut per_socket = (*config.config).clone();
        let identity = Arc::new(HandshakeIdentity {
            resolver: Arc::clone(resolver),
            selected: AtomicBool::new(false),
        });
        per_socket.client_auth_cert_resolver = identity.clone();
        (Arc::new(per_socket), Some(identity))
    } else {
        (Arc::clone(&config.config), None)
    };
    let direct = !client_config.alpn_protocols.is_empty();
    let mut conn = ClientConnection::new(client_config, config.server_name.clone())?;
    if !direct {
        stream.write_all(&SSL_REQUEST_PACKET)?;
        stream.flush()?;
        let mut response = [0];
        stream.read_exact(&mut response)?;
        if response != *b"S" {
            return Err(TlsError::SslRequestRejected);
        }
    }
    complete_handshake(&mut conn, &mut stream)?;
    // A TLS server can silently ignore ALPN. Reject it before StartupMessage.
    if direct && conn.alpn_protocol() != Some(PG_ALPN) {
        return Err(rustls::Error::NoApplicationProtocol.into());
    }
    let leaf = conn
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or(TlsError::MissingCertificate)?;
    let channel_binding = tls_server_end_point(leaf.as_ref())?.into();
    // Successful completion flushes Certificate and CertificateVerify if selected.
    let client_identity_presented =
        identity.is_some_and(|identity| identity.selected.load(Ordering::Relaxed));
    Ok(BoundTlsStream {
        stream: StreamOwned::new(conn, stream),
        channel_binding,
        client_identity_presented,
        peer_client_common_name: None,
    })
}

fn read_root_store(mut ca: impl BufRead) -> Result<RootCertStore, TlsError> {
    let mut roots = RootCertStore::empty();
    for item in rustls_pemfile::read_all(&mut ca) {
        let rustls_pemfile::Item::X509Certificate(cert) = item? else {
            return Err(TlsError::InvalidCertificate);
        };
        roots.add(cert)?;
    }
    if roots.is_empty() {
        return Err(TlsError::MissingTrustAnchor);
    }
    Ok(roots)
}

fn complete_handshake<D>(
    conn: &mut ConnectionCommon<D>,
    stream: &mut (impl Read + Write),
) -> io::Result<()> {
    conn.complete_io(stream)?;
    // complete_io may stop after partial progress, including on a zero write.
    if conn.is_handshaking() || conn.wants_write() {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "incomplete TLS handshake",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
