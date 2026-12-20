use super::*;

#[test]
fn validates_the_client_identity_private_key() {
    let good = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let other = rcgen::KeyPair::generate().unwrap();
    let pem = good.cert.pem();
    let config = |key: &str| {
        TlsClientConfig::from_ca_pem_with_identity(
            pem.as_bytes(),
            "localhost",
            pem.as_bytes(),
            key.as_bytes(),
        )
    };
    assert!(config(&good.signing_key.serialize_pem()).is_ok());
    assert!(matches!(
        config(&other.serialize_pem()),
        Err(TlsError::Rustls(rustls::Error::InconsistentKeys(
            rustls::InconsistentKeys::KeyMismatch
        )))
    ));
    for invalid in [
        "",
        "not a PEM key",
        "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n",
        "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
    ] {
        assert!(config(invalid).is_err());
    }
}

#[test]
fn loads_pem_trust_anchors_and_validates_the_expected_name() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let pem = cert.cert.pem();
    for name in ["localhost", "127.0.0.1", "::1"] {
        assert!(TlsClientConfig::from_ca_pem_bytes(pem.as_bytes(), name).is_ok());
    }
    for name in ["", "https://localhost", "host name"] {
        assert!(matches!(
            TlsClientConfig::from_ca_pem_bytes(pem.as_bytes(), name),
            Err(TlsError::InvalidServerName)
        ));
    }
    for bad in [
        "",
        "not PEM",
        "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
    ] {
        assert!(TlsClientConfig::from_ca_pem_bytes(bad.as_bytes(), "localhost").is_err());
    }
    let bundle = format!("{pem}{}", cert.signing_key.serialize_pem());
    assert!(TlsClientConfig::from_ca_pem_bytes(bundle.as_bytes(), "localhost").is_err());
}

#[test]
fn optional_client_ca_verifies_valid_identity_allows_anonymous_and_rejects_untrusted() {
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
    use std::{
        net::{TcpListener, TcpStream},
        thread,
        time::Duration,
    };

    let make_ca = |name: &str| {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, name);
        CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
    };
    let issue = |ca: &CertifiedIssuer<'_, KeyPair>, cn: &str| {
        let mut params = CertificateParams::new(vec![cn.into()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, cn);
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, ca).unwrap();
        (cert.pem(), key.serialize_pem())
    };

    let server_ca = make_ca("Server CA");
    let client_ca = make_ca("Client CA");
    let rogue_ca = make_ca("Rogue CA");
    let (server_cert, server_key) = issue(&server_ca, "localhost");
    let (good_client_cert, good_client_key) = issue(&client_ca, "proxy_auth");
    let (rogue_client_cert, rogue_client_key) = issue(&rogue_ca, "proxy_auth");

    assert!(matches!(
        TlsServerConfig::from_pem_bytes_with_client_ca(
            server_cert.as_bytes(),
            server_key.as_bytes(),
            b""
        ),
        Err(TlsError::MissingTrustAnchor)
    ));
    assert!(
        TlsServerConfig::from_pem_bytes_with_client_ca(
            server_cert.as_bytes(),
            server_key.as_bytes(),
            format!("{}{}", client_ca.pem(), rogue_client_key).as_bytes()
        )
        .is_err()
    );

    let server_cfg = TlsServerConfig::from_pem_bytes_with_client_ca(
        server_cert.as_bytes(),
        server_key.as_bytes(),
        client_ca.pem().as_bytes(),
    )
    .unwrap();

    let handshake = |client_cfg: TlsClientConfig| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = server_cfg.clone();
        let server = thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            sock.set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut tls = accept_pg_tls(sock, &cfg)?;
            let mut byte = [0u8; 1];
            let _ = tls.read(&mut byte);
            Ok::<Option<String>, TlsError>(tls.peer_client_common_name().map(str::to_owned))
        });
        let sock = TcpStream::connect(addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let client_res = connect_pg_tls_with_config(sock, &client_cfg).map(|mut tls| {
            let _ = tls.write_all(b"x");
            let _ = tls.flush();
            tls.client_identity_presented()
        });
        let server_res = server.join().unwrap();
        (client_res, server_res)
    };

    let good_client = TlsClientConfig::from_ca_pem_with_identity(
        server_ca.pem().as_bytes(),
        "localhost",
        good_client_cert.as_bytes(),
        good_client_key.as_bytes(),
    )
    .unwrap();
    let (c_ok, s_ok) = handshake(good_client);
    assert!(c_ok.unwrap());
    assert_eq!(s_ok.unwrap().as_deref(), Some("proxy_auth"));

    let anon_client =
        TlsClientConfig::from_ca_pem_bytes(server_ca.pem().as_bytes(), "localhost").unwrap();
    let (c_anon, s_anon) = handshake(anon_client);
    assert!(!c_anon.unwrap());
    assert_eq!(s_anon.unwrap(), None);

    let rogue_client = TlsClientConfig::from_ca_pem_with_identity(
        server_ca.pem().as_bytes(),
        "localhost",
        rogue_client_cert.as_bytes(),
        rogue_client_key.as_bytes(),
    )
    .unwrap();
    let (_c_rogue, s_rogue) = handshake(rogue_client);
    assert!(s_rogue.is_err());
}
