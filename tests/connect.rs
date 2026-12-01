//! End-to-end interoperability and certificate rejection against an independent Rustls peer.
use frivane_quic::{ClientConfig, Profile, Trust};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

async fn exchange(server_name: &str, trusted: bool) -> Result<(), Box<dyn std::error::Error>> {
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert = CertificateDer::from(identity.cert.der().to_vec());
    let key = PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_no_client_auth()
    .with_single_cert(vec![cert], key.into())?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls)?,
    ));
    let server = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?,
        Arc::new(quinn::TokioRuntime),
    )?;
    let remote = server.local_addr()?;
    let task = tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await?;
        let (mut send, mut recv) = conn.accept_bi().await?;
        let request = recv.read_to_end(32).await?;
        assert_eq!(request, b"ping");
        send.write_all(b"pong").await?;
        send.finish()?;
        send.stopped().await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    });
    let mut roots = tempfile::NamedTempFile::new()?;
    let pem = if trusted {
        identity.cert.pem()
    } else {
        rcgen::generate_simple_self_signed(vec!["localhost".into()])?
            .cert
            .pem()
    };
    std::io::Write::write_all(&mut roots, pem.as_bytes())?;
    let config = ClientConfig::new(Profile::chrome(), Trust::CaFile(roots.path().to_owned()))?;
    let endpoint = config.endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        endpoint.connect(remote, server_name)?,
    )
    .await?;
    if trusted && server_name == "localhost" {
        let conn = result?;
        let negotiated = conn
            .handshake_data()
            .unwrap()
            .downcast::<frivane_quic::HandshakeData>()
            .unwrap();
        assert_eq!(negotiated.protocol.as_deref(), Some(b"h3".as_slice()));
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(b"ping").await?;
        send.finish()?;
        assert_eq!(recv.read_to_end(32).await?, b"pong");
        task.await?.map_err(|e| e.to_string())?;
        conn.close(0u32.into(), b"");
    } else {
        assert!(result.is_err(), "untrusted or misnamed peer was accepted");
        task.abort();
        let _ = task.await;
    }
    endpoint.close(0u32.into(), b"");
    Ok(())
}

#[tokio::test]
async fn verified_handshake_and_bidirectional_stream() {
    exchange("localhost", true).await.unwrap();
}

#[tokio::test]
async fn rejects_wrong_certificate_name() {
    exchange("wrong.invalid", true).await.unwrap();
}

#[tokio::test]
async fn rejects_untrusted_certificate() {
    exchange("localhost", false).await.unwrap();
}

#[test]
fn profiles_refuse_incomplete_unknown_or_incoherent_settings() {
    let text = include_str!("../profiles/chrome-157.toml");
    assert!(Profile::from_toml(text).is_ok());
    for modified in [
        text.replace("schema = 1", "schema = 2"),
        text.replace("schema = 1", "schema = 1\nunknown = true"),
        text.replace("alpn = [\"h3\"]", "alpn = [\"private\"]"),
        text.replace(
            "source_connection_id_length = 0",
            "source_connection_id_length = 8",
        ),
        text.replace("initial_max_data = 15728640", "initial_max_data = 0"),
        text.replace(
            "max_idle_timeout_ms = 30000",
            "max_idle_timeout_ms = 18446744073709551615",
        ),
        text.replace(
            "retain_min_ack_delay = false",
            "retain_min_ack_delay = true",
        ),
        text.replace(
            "alps_new_codepoint = true",
            "alps_new_codepoint = true\nunsupported = 1",
        ),
        text.replace(
            "signature_algorithms = [1027",
            "signature_algorithms = [65535",
        ),
        text.replace("apply = true\n", ""),
        "[".repeat(100),
        " ".repeat(16385),
    ] {
        assert!(Profile::from_toml(&modified).is_err());
    }
}
