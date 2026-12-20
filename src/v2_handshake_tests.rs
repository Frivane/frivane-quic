//! Independent in-memory TLS peer, including v2 traffic key updates.
use super::{client_parameters, ChromeQuicClientConfig, ClientConfig, Trust};
use crate::{Profile, Version};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::quic::{KeyChange, ServerConnection};
use std::sync::Arc;

fn peer() -> (ServerConnection, tempfile::NamedTempFile) {
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = CertificateDer::from(identity.cert.der().to_vec());
    let key = PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key.into())
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut roots = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut roots, identity.cert.pem().as_bytes()).unwrap();
    let parameters = hex::decode("11086b3343cf6b3343cf").unwrap();
    let conn = ServerConnection::new(Arc::new(tls), rustls::quic::Version::V2, parameters).unwrap();
    (conn, roots)
}

fn check_key(
    sender: &dyn quinn_proto::crypto::PacketKey,
    receiver: &dyn rustls::quic::PacketKey,
    first: u8,
    wire_first: u8,
) {
    let mut packet = vec![first, 1];
    packet.extend_from_slice(b"ping");
    packet.extend_from_slice(&[0; 16]);
    sender.encrypt(1, &mut packet, 2);
    assert_eq!(packet[0], wire_first);
    let (header, payload) = packet.split_at_mut(2);
    assert_eq!(
        receiver.decrypt_in_place(1, header, payload).unwrap(),
        b"ping"
    );
}

#[test]
fn rustls_v2_handshake_and_key_update() {
    let (mut server, roots) = peer();
    let config = Arc::new(
        ChromeQuicClientConfig::new(
            &Profile::chrome(),
            Trust::CaFile(roots.path().into()),
            Version::V2,
        )
        .unwrap(),
    );
    assert!(matches!(
        config
            .clone()
            .start_session(1, "localhost", &client_parameters()),
        Err(quinn_proto::ConnectError::UnsupportedVersion)
    ));
    let mut client = config
        .start_session(Version::V2.wire(), "localhost", &client_parameters())
        .unwrap();
    let mut hello = Vec::new();
    assert!(client.write_handshake(&mut hello).is_none());
    server.read_hs(&hello).unwrap();

    let mut initial = Vec::new();
    let Some(KeyChange::Handshake { keys }) = server.write_hs(&mut initial) else {
        panic!("missing server handshake keys");
    };
    client.read_handshake(&initial).unwrap();
    let hs = client.write_handshake(&mut Vec::new()).unwrap();
    check_key(&*hs.packet.local, &*keys.remote.packet, 0xe0, 0xf0);

    let mut flight = Vec::new();
    let Some(KeyChange::OneRtt { keys, mut next }) = server.write_hs(&mut flight) else {
        panic!("missing server application keys");
    };
    client.read_handshake(&flight).unwrap();
    assert!(client.transport_parameters().unwrap().is_some());
    let mut finished = Vec::new();
    let traffic = client.write_handshake(&mut finished).unwrap();
    server.read_hs(&finished).unwrap();
    assert!(!server.is_handshaking() && !client.is_handshaking());
    check_key(&*traffic.packet.local, &*keys.remote.packet, 0x40, 0x40);
    let updated = client.next_1rtt_keys().unwrap();
    check_key(
        &*updated.local,
        &*next.next_packet_keys().remote,
        0x44,
        0x44,
    );
}
