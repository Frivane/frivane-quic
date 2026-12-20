use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::config::ctx::Trust;
use crate::fingerprint::clienthello::{ext, parse};
use crate::fingerprint::ja4::{compute, Transport};
use crate::session::client_config::ChromeQuicClientConfig;
use quinn_proto::crypto::ClientConfig;
use quinn_proto::transport_parameters::TransportParameters;

/// Drive a fresh session and return its first-flight CRYPTO bytes.
fn client_hello_bytes(server_name: &str) -> Vec<u8> {
    let config = Arc::new(
        ChromeQuicClientConfig::new(&crate::Profile::chrome(), Trust::System, crate::Version::V1)
            .expect("build Chrome QUIC client config"),
    );
    // `TransportParameters::default()` is crate-private, so decode the block
    // an profiled Quinn endpoint writes, including its required
    // `initial_source_connection_id`.
    let params = client_parameters();
    let mut session = config
        .start_session(1, server_name, &params)
        .expect("start session");

    let mut buf = Vec::new();
    session.write_handshake(&mut buf);
    assert!(!buf.is_empty(), "session produced no ClientHello");
    buf
}

#[test]
fn emits_a_chrome_shaped_quic_client_hello() {
    let bytes = client_hello_bytes("example.invalid");
    let hello = parse(&bytes).expect("parse our own ClientHello");

    // TLS 1.3 only — QUIC forbids anything older (RFC 9001 §4.2).
    assert_eq!(hello.max_version(), 0x0304, "must offer TLS 1.3");
    assert!(
        !hello.supported_versions.contains(&0x0303),
        "must not offer TLS 1.2 on QUIC: {:04x?}",
        hello.supported_versions
    );

    // Independent Chrome QUIC capture, 2026-11-06. These are the wire values,
    // not a read-back of the profile.
    const CAPTURED_CIPHERS: [u16; 3] = [0x1301, 0x1302, 0x1303];
    const CAPTURED_GROUPS: [u16; 4] = [0x11ec, 0x001d, 0x0017, 0x0018];
    const CAPTURED_SIGALGS: [u16; 9] = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
    ];
    assert_eq!(
        hello.real_cipher_suites(),
        CAPTURED_CIPHERS,
        "cipher suites/order differ from the Chrome capture"
    );
    assert!(
        !hello.uses_grease(),
        "QUIC capture has no GREASE: ciphers={:04x?} exts={:04x?}",
        hello.cipher_suites,
        hello.extensions
    );
    assert_eq!(
        hello.supported_groups, CAPTURED_GROUPS,
        "supported groups differ from the Chrome capture"
    );
    assert_eq!(
        hello.signature_algorithms, CAPTURED_SIGALGS,
        "signature algorithms differ from the Chrome capture"
    );

    // HTTP/3 and the QUIC transport parameters extension.
    assert_eq!(hello.alpn, vec![b"h3".to_vec()], "ALPN must be h3");
    assert!(
        hello.has_extension(ext::QUIC_TRANSPORT_PARAMETERS),
        "quic_transport_parameters (57) missing: {:?}",
        hello.extensions
    );
    assert_eq!(hello.server_name.as_deref(), Some("example.invalid"));

    let ja4 = compute(&hello, Transport::Quic);
    println!("QUIC JA4  = {ja4}");
    println!("  ciphers  = {}", ja4.cipher_input);
    println!("  ext+sig  = {}", ja4.extension_input);

    // The `a` segment is fully determined by the profile, so pin it here; the
    // b/c hashes are compared against a live Chrome capture separately.
    assert!(ja4.a.starts_with("q13d"), "JA4_a = {}", ja4.a);
    assert!(ja4.a.ends_with("h3"), "JA4_a = {}", ja4.a);
}

/// Extension order must vary between connections (Chrome permutes), while the
/// order-independent parts of the fingerprint stay identical.
#[test]
fn extension_order_is_permuted_but_ja4_is_stable() {
    let mut orders = std::collections::HashSet::new();
    let mut ja4s = std::collections::HashSet::new();

    for _ in 0..12 {
        let hello = parse(&client_hello_bytes("example.invalid")).unwrap();
        orders.insert(hello.real_extensions());
        ja4s.insert(compute(&hello, Transport::Quic).to_string());
    }

    assert!(
        orders.len() > 1,
        "extension order never changed — the Chrome QUIC capture permutes extensions"
    );
    assert_eq!(
        ja4s.len(),
        1,
        "JA4 must be stable across permutations, got {ja4s:?}"
    );
}

/// A literal IP destination must not carry SNI (browsers omit it), which JA4
/// records as `i`.
#[test]
fn ip_destination_omits_sni() {
    let hello = parse(&client_hello_bytes(
        &std::net::Ipv4Addr::LOCALHOST.to_string(),
    ))
    .unwrap();
    assert_eq!(hello.server_name, None, "SNI must be omitted for an IP");
    assert!(compute(&hello, Transport::Quic).a.starts_with("q13i"));
}

/// Registry AWS-LC appends custom extensions after native extensions.
/// Pin the real limitation alongside the exact measured extension bodies.
#[test]
fn opaque_extensions_have_captured_bodies_but_trailing_placement() {
    let bytes = client_hello_bytes("example.invalid");
    let hello = parse(&bytes).unwrap();
    let expected = &crate::profile::chrome_stable().tls.opaque_extensions;
    for ext in expected {
        assert_eq!(extension_body(&bytes, ext.id), Some(ext.body.as_slice()));
    }
    let mut tail = hello.extensions[hello.extensions.len() - 2..].to_vec();
    tail.sort_unstable();
    assert_eq!(tail, [0x12e0, 0xca34]);
}

const VERSION_INFORMATION: u64 = 0x11;

/// Raw `quic_transport_parameters` bodies of three live Chrome 157 QUIC
/// Initials. Browser: Chrome for Testing 157.0.8103.38 mac-arm64, the
/// profile's `measured_chrome` (zip SHA-256 `3406b38b…333caf2f`, executable
/// SHA-256 `33364978…decbc7e6`). Each Initial came from a fresh profile pointed
/// with `--origin-to-force-quic-on` at an unanswered local UDP socket and was
/// decrypted by `capture_quic()` in `scripts/refresh-chrome-profile.py` on
/// the source capture host on 2026-11-15 (CHG-2026-11-15-QUIC-TP-FIXTURE). The Initial header
/// source CID was empty in all three. These are wire bytes, not a read-back of
/// the profile or of this crate. One parameter per line.
const CHROME_157_INITIAL_TRANSPORT_PARAMETERS: [&str; 3] = [
    concat!(
        "050480600000",                         // 0x05
        "030245c0",                             // 0x03
        "010480007530",                         // 0x01
        "0f00",                                 // 0x0f
        "200480010000",                         // 0x20
        "da5ad09aa6c39933097c2c0740cc199c30a2", // GREASE
        "070480600000",                         // 0x07
        "060480600000",                         // 0x06
        "110c00000001000000013aaa7a5a",         // 0x11
        "09024067",                             // 0x09
        "7128084f5249474e4f4950",               // 0x3128
        "040480f00000",                         // 0x04
        "08024064",                             // 0x08
    ),
    concat!(
        "030245c0",                       // 0x03
        "010480007530",                   // 0x01
        "7128084f5249474e4f4950",         // 0x3128
        "ce1720b960837cfc06c068ef378101", // GREASE
        "200480010000",                   // 0x20
        "040480f00000",                   // 0x04
        "070480600000",                   // 0x07
        "08024064",                       // 0x08
        "09024067",                       // 0x09
        "110c000000015aaaca0a00000001",   // 0x11
        "060480600000",                   // 0x06
        "0f00",                           // 0x0f
        "050480600000",                   // 0x05
    ),
    concat!(
        "040480f00000",                 // 0x04
        "7128084f5249474e4f4950",       // 0x3128
        "070480600000",                 // 0x07
        "0f00",                         // 0x0f
        "050480600000",                 // 0x05
        "030245c0",                     // 0x03
        "200480010000",                 // 0x20
        "d965efeccfe2639d01ad",         // GREASE
        "110c00000001000000012a1afa7a", // 0x11
        "09024067",                     // 0x09
        "010480007530",                 // 0x01
        "08024064",                     // 0x08
        "060480600000",                 // 0x06
    ),
];

/// The transport parameters BoringSSL sends are Chrome 157's, not Quinn's.
/// Every non-GREASE parameter of the live captures above is present with the
/// same bytes, including the empty `initial_source_connection_id`, and no
/// other one is. `version_information` (0x11) is compared by shape: chosen
/// version 1, then version 1 and one `0x?a?a?a?a` grease version in either
/// order. Chrome permutes the parameter order per connection, so this hello
/// must too.
///
/// Each capture also carries one GREASE parameter (`31 * N + 27`). Quinn's is
/// dropped by `TransportParameters::read`, so this seam cannot show it; the
/// rewrite unit test asserts that it is kept. On completed connections Chrome
/// also sends Google's `initial_rtt` (0x3127), a per-connection RTT estimate.
/// An unanswered Initial has none, and the profiled stack does not invent one
/// (a recorded open item).
#[test]
fn quic_transport_parameters_follow_chrome_157() {
    let captures: Vec<Vec<(u64, Vec<u8>)>> = CHROME_157_INITIAL_TRANSPORT_PARAMETERS
        .iter()
        .map(|text| transport_parameters(&hex::decode(text).expect("capture hex")))
        .collect();
    let chrome = non_grease(&captures[0]);
    let chrome_version = version_information(&chrome[&VERSION_INFORMATION]).0;
    let mut chrome_orders = BTreeSet::new();
    let mut chrome_version_orders = BTreeSet::new();
    for capture in &captures {
        assert_eq!(
            capture
                .iter()
                .filter(|(id, _)| is_grease_parameter(*id))
                .count(),
            1,
            "each Chrome capture carries one GREASE parameter"
        );
        let same = non_grease(capture);
        assert_eq!(
            same.keys().collect::<Vec<_>>(),
            chrome.keys().collect::<Vec<_>>()
        );
        for (id, value) in &same {
            if *id != VERSION_INFORMATION {
                assert_eq!(value, &chrome[id], "Chrome captures disagree on {id:#x}");
            }
        }
        let (shape, grease_first) = version_information(&same[&VERSION_INFORMATION]);
        assert_eq!(shape, chrome_version);
        chrome_version_orders.insert(grease_first);
        chrome_orders.insert(non_grease_order(capture));
    }
    assert_eq!(
        chrome_orders.len(),
        captures.len(),
        "the Chrome captures permute their parameters"
    );
    assert_eq!(chrome_version_orders.len(), 2);
    // Spelled out for review. The captured bytes remain the reference.
    assert_eq!(
        chrome.keys().copied().collect::<Vec<_>>(),
        [0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0f, 0x11, 0x20, 0x3128]
    );
    assert!(chrome[&0x0f].is_empty(), "Chrome's source CID is empty");

    let mut orders = BTreeSet::new();
    let mut version_orders = BTreeSet::new();
    for _ in 0..24 {
        let bytes = client_hello_bytes("example.invalid");
        let raw = extension_body(&bytes, ext::QUIC_TRANSPORT_PARAMETERS)
            .expect("quic_transport_parameters");
        let params = transport_parameters(raw);
        let ours = non_grease(&params);
        assert_eq!(
            ours.len(),
            params
                .iter()
                .filter(|(id, _)| !is_grease_parameter(*id))
                .count(),
            "duplicate transport parameter: {params:02x?}"
        );
        assert_eq!(
            ours.keys().collect::<Vec<_>>(),
            chrome.keys().collect::<Vec<_>>(),
            "transport parameter set differs from Chrome 157"
        );
        for (id, value) in &chrome {
            if *id != VERSION_INFORMATION {
                assert_eq!(&ours[id], value, "{id:#x} differs from Chrome 157");
            }
        }
        let (shape, grease_first) = version_information(&ours[&VERSION_INFORMATION]);
        assert_eq!(
            shape, chrome_version,
            "version_information differs from Chrome 157"
        );
        version_orders.insert(grease_first);
        orders.insert(non_grease_order(&params));
        TransportParameters::read(quinn_proto::Side::Server, &mut &*raw)
            .expect("a quinn server accepts this parameter block");
    }
    assert!(
        orders.len() > 1,
        "transport parameter order never changed; Chrome 157 permutes it"
    );
    assert_eq!(
        version_orders.len(),
        2,
        "both version_information orders occur, as in the Chrome captures"
    );
}

/// Before CHG-2026-11-15-QUIC-TP-FIXTURE this file built its hello from a
/// block with only `initial_max_data`. Chrome 157 always sends
/// `initial_source_connection_id`, empty like its Initial header source CID
/// (captures above), and RFC 9000 section 7.3 requires a client to send it.
/// The rewrite refuses a block without it, or with Quinn's default 8-byte CID,
/// before BoringSSL has a ClientHello to send.
#[test]
fn a_block_without_chrome_157_source_cid_is_refused_before_the_hello() {
    let config = Arc::new(
        ChromeQuicClientConfig::new(&crate::Profile::chrome(), Trust::System, crate::Version::V1)
            .expect("build Chrome QUIC client config"),
    );
    let missing: &[u8] = &[0x04, 0x02, 0x43, 0xe8];
    let quinn_default: &[u8] = &[0x04, 0x02, 0x43, 0xe8, 0x0f, 0x08, 1, 2, 3, 4, 5, 6, 7, 8];
    for encoded in [missing, quinn_default] {
        let params = TransportParameters::read(quinn_proto::Side::Server, &mut &encoded[..])
            .expect("decode transport parameters");
        assert!(
            config
                .clone()
                .start_session(1, "example.invalid", &params)
                .is_err(),
            "{encoded:02x?} reached BoringSSL"
        );
    }
}

fn is_grease_parameter(id: u64) -> bool {
    id % 31 == 27
}

fn non_grease(params: &[(u64, Vec<u8>)]) -> BTreeMap<u64, Vec<u8>> {
    params
        .iter()
        .filter(|(id, _)| !is_grease_parameter(*id))
        .cloned()
        .collect()
}

fn non_grease_order(params: &[(u64, Vec<u8>)]) -> Vec<u64> {
    params
        .iter()
        .map(|(id, _)| *id)
        .filter(|id| !is_grease_parameter(*id))
        .collect()
}

/// `version_information` without its random parts: the chosen version, the
/// other versions that are not GREASE, and how many GREASE versions follow.
/// The flag says whether a GREASE version is listed first.
#[derive(Debug, PartialEq, Eq)]
struct VersionShape {
    chosen: u32,
    available: Vec<u32>,
    grease: usize,
}

fn version_information(value: &[u8]) -> (VersionShape, bool) {
    assert!(
        !value.is_empty() && value.len().is_multiple_of(4),
        "version_information {value:02x?}"
    );
    let labels: Vec<u32> = value
        .chunks(4)
        .map(|chunk| u32::from_be_bytes(chunk.try_into().expect("version label")))
        .collect();
    let is_grease = |label: &u32| label & 0x0f0f_0f0f == 0x0a0a_0a0a;
    let shape = VersionShape {
        chosen: labels[0],
        available: labels[1..]
            .iter()
            .copied()
            .filter(|label| !is_grease(label))
            .collect(),
        grease: labels[1..].iter().filter(|label| is_grease(label)).count(),
    };
    (shape, labels.get(1).is_some_and(is_grease))
}

fn transport_parameters(data: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let mut offset = 0usize;
    let mut out = Vec::new();
    while offset < data.len() {
        let (id, next) = quic_varint(data, offset).unwrap();
        let (len, next) = quic_varint(data, next).unwrap();
        let end = next + len as usize;
        out.push((id, data[next..end].to_vec()));
        offset = end;
    }
    out
}

fn quic_varint(data: &[u8], offset: usize) -> Option<(u64, usize)> {
    let first = *data.get(offset)?;
    let len = 1usize << (first >> 6);
    let bytes = data.get(offset..offset + len)?;
    let mut raw = 0u64;
    for byte in bytes {
        raw = (raw << 8) | u64::from(*byte);
    }
    Some((raw & ((1u64 << (8 * len - 2)) - 1), offset + len))
}

fn extension_body(message: &[u8], kind: u16) -> Option<&[u8]> {
    if message.first().copied() != Some(1) || message.len() < 4 {
        return None;
    }
    let hs_len = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
    let body = message.get(4..4 + hs_len)?;
    let mut offset = 34usize;
    let session = usize::from(*body.get(offset)?);
    offset += 1 + session;
    let suites = u16::from_be_bytes(body.get(offset..offset + 2)?.try_into().ok()?) as usize;
    offset += 2 + suites;
    let compression = usize::from(*body.get(offset)?);
    offset += 1 + compression;
    let ext_len = u16::from_be_bytes(body.get(offset..offset + 2)?.try_into().ok()?) as usize;
    offset += 2;
    let ext_end = offset + ext_len;
    if ext_end > body.len() {
        return None;
    }
    while offset + 4 <= ext_end {
        let id = u16::from_be_bytes([body[offset], body[offset + 1]]);
        let len = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
        offset += 4;
        let data = body.get(offset..offset + len)?;
        offset += len;
        if id == kind {
            return Some(data);
        }
    }
    None
}

fn client_parameters() -> TransportParameters {
    let block = crate::session::chrome_transport::tests::quinn_client_block();
    TransportParameters::read(quinn_proto::Side::Server, &mut block.as_slice()).unwrap()
}

#[test]
fn parsed_profile_changes_the_actual_client_hello() {
    let text = include_str!("../profiles/chrome-157.toml").replace(
        "[\"TLS_AES_128_GCM_SHA256\", \"TLS_AES_256_GCM_SHA384\", \"TLS_CHACHA20_POLY1305_SHA256\"]",
        "[\"TLS_AES_256_GCM_SHA384\", \"TLS_AES_128_GCM_SHA256\", \"TLS_CHACHA20_POLY1305_SHA256\"]");
    let profile = crate::Profile::from_toml(&text).unwrap();
    let cfg =
        Arc::new(ChromeQuicClientConfig::new(&profile, Trust::System, crate::Version::V1).unwrap());
    let mut sess = cfg
        .start_session(1, "example.invalid", &client_parameters())
        .unwrap();
    // Both configuration and caller-owned profile can be dropped: SSL owns callback data.
    drop(profile);
    let mut bytes = Vec::new();
    sess.write_handshake(&mut bytes);
    assert_eq!(
        parse(&bytes).unwrap().real_cipher_suites(),
        [0x1302, 0x1301, 0x1303]
    );
}

/// Exercise the actual endpoint path, including zero source CID and QUIC v1 keys.
#[tokio::test]
async fn endpoint_udp_initial_decrypts_to_the_profiled_hello() {
    check_endpoint(crate::Version::V1).await;
}

#[tokio::test]
async fn v2_endpoint_uses_v2_initial_and_version_information() {
    check_endpoint(crate::Version::V2).await;
}

async fn check_endpoint(version: crate::Version) {
    use crate::fingerprint::initial_packet::{decode_client_initial, CryptoStream};
    use std::net::{Ipv4Addr, SocketAddr};
    let listener = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    listener
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    let config =
        crate::ClientConfig::with_version(crate::Profile::chrome(), Trust::System, version)
            .unwrap();
    let endpoint = config
        .endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .unwrap();
    let attempt = endpoint
        .connect(listener.local_addr().unwrap(), "example.invalid")
        .unwrap();
    let received = tokio::task::spawn_blocking(move || {
        let mut stream = CryptoStream::new();
        let mut datagram = [0u8; 2048];
        for _ in 0..16 {
            let (len, _) = listener.recv_from(&mut datagram).unwrap();
            let packet = decode_client_initial(&datagram[..len]).unwrap();
            assert_eq!(packet.version, version.wire());
            assert!(packet.scid.is_empty());
            assert_eq!(packet.dcid.len(), 8);
            assert_eq!(len, 1250);
            stream.push_packet(&packet);
            if let Some(bytes) = stream.complete_message() {
                return bytes.to_vec();
            }
        }
        panic!("incomplete ClientHello");
    })
    .await
    .unwrap();
    let hello = parse(&received).unwrap();
    assert_eq!(hello.real_cipher_suites(), [0x1301, 0x1302, 0x1303]);
    assert_eq!(hello.alpn, [b"h3".to_vec()]);
    let transport = extension_body(&received, ext::QUIC_TRANSPORT_PARAMETERS).unwrap();
    let parameters = transport_parameters(transport);
    assert_eq!(non_grease(&parameters)[&0x04], [0x80, 0xf0, 0, 0]);
    if version == crate::Version::V2 {
        assert_eq!(
            non_grease(&parameters)[&0x11],
            version.wire().to_be_bytes().repeat(2)
        );
    }
    endpoint.close(0u32.into(), b"");
    drop(attempt);
}

#[path = "no_aes_tests.rs"]
mod no_aes;

#[path = "v2_handshake_tests.rs"]
mod v2_handshake;
