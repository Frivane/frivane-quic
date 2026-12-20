# frivane-quic

A small Rust client configuration layer for [Quinn](https://github.com/quinn-rs/quinn), using the BoringSSL-compatible TLS API in [AWS-LC](https://github.com/aws/aws-lc). It emits a Chrome-like QUIC ClientHello from a versioned TOML recipe. It is an experimental snapshot, not a promise of indistinguishability from Chrome.

The crate has no private workspace dependencies, application protocol labels, discovery services, embedded destinations or server-specific ALPN. The bundled browser ALPN is `h3`.

## Use

```rust,no_run
use std::net::{Ipv4Addr, SocketAddr};
use frivane_quic::{ClientConfig, Profile, Trust};

# async fn connect(remote: SocketAddr, server_name: &str) -> Result<(), Box<dyn std::error::Error>> {
let config = ClientConfig::new(Profile::chrome(), Trust::System)?;
let endpoint = config.endpoint(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))?;
let connection = endpoint.connect(remote, server_name)?.await?;
// Use connection.open_bi(), connection.send_datagram(), etc.
connection.close(0u32.into(), b"");
endpoint.wait_idle().await;
# Ok(())
# }
```

Requires an active Tokio runtime. `Trust::CaFile` uses only a caller-supplied PEM CA bundle; `Trust::SystemAndCaFile` augments the default store. On Unix, `System` means AWS-LC's default certificate paths (including its supported environment overrides), not a native OS trust API; on macOS this does not import Keychain roots. Windows uses `rustls-native-certs`. `Trust::Verifier` delegates chain and name validation entirely to the supplied `PeerVerifier`; AWS-LC still verifies the handshake signature.

`ClientConfig::endpoint_config()` and `quinn_config()` expose a matched pair for custom sockets/runtimes. Always use both: installing the crypto half on a default endpoint gives it a nonempty source connection ID and the handshake is refused. Empty source IDs prevent migration and multiple simultaneous connections to the same peer address on one socket. `HandshakeData` exposes the negotiated ALPN and peer name through Quinn's `handshake_data()`.

```text
cargo run --example connect -- SERVER_NAME SERVER_ADDRESS
```

Supply the address with its port. The example completes a verified QUIC handshake; it does not issue an HTTP/3 request.

## Selecting a version

`ClientConfig::new` keeps QUIC v1. To request RFC 9369 explicitly, use
`ClientConfig::with_version(Profile::chrome(), Trust::System, Version::V2)`.
Each configuration accepts one version. A failed connection never triggers
automatic fallback. The experimental v2 path requires version information in
the recipe and from the peer. It advertises v2 alone. This is a protocol test
mode. The bundled Chrome measurement covers v1 only.

Use `config.endpoint(bind)` for both versions. Registry Quinn parses long
packet types in v1 order. For custom v2 runtimes, pass the socket through
`config.adapt_socket(socket)` exactly once before calling
`Endpoint::new_with_abstract_socket` or replacing a socket. Plain UDP rebinding
bypasses this adaptation. The adapter translates type bits for Quinn's parser
and authenticates the original wire headers. The RFC vectors, UDP Initial
tests and coalesced packet tests cover this boundary. The independent Rustls
loopback handshake covers v1. No general v2 interoperability claim is made.

## Profile data

`profiles/chrome-157.toml` contains the QUIC-only recipe, including TLS lists, opaque browser extension bodies, transport limits, initial MTU, initial RTT and destination CID length. `Profile::chrome()` loads this snapshot. `Profile::from_toml(text)` accepts complete, bounded schema-v1 data and refuses unknown fields, unsupported cipher/group/signature values, private ALPNs and transport settings this adapter cannot honor. A parsed profile is immutable, owns its callback backing storage, and does not leak allocations to obtain a static lifetime.

Parsing a profile validates configuration, not the truth of its browser provenance. Changing data does not make the resulting traffic a measured browser profile. The snapshot records Chrome for Testing **157.0.8103.38**, with TLS observations dated 2026-11-06 and QUIC transport fixtures dated 2026-11-15. It does not track the latest Chrome release.

## What matches, and what does not

Tests compare emitted handshake bytes with preserved Chrome observations, rather than deriving expected values from the recipe itself.

| Area | Behavior and limits |
|---|---|
| TLS | TLS 1.3 only; captured order of three AEAD suites, four groups (X25519MLKEM768 first), nine signature schemes; `h3` ALPN, Brotli certificate compression, ALPS new codepoint and ECH GREASE. OCSP/SCT and cipher/group/extension GREASE are disabled in the bundled QUIC recipe. |
| Opaque extensions | Browser-observed `0x12e0` and TrustAnchorIDs `0xca34` bodies are emitted. Registry AWS-LC appends them after its permuted native extensions; their registration order is drawn once per client configuration. Chrome permutes them among the native extensions per handshake. TrustAnchorIDs is a selection hint and never installs trust roots. |
| Transport parameters | Captured flow-control limits, 30 s idle timeout, empty source CID, 65536 datagram advertisement, `ORIGNOIP` connection options and greased version information; parameter order varies. Quinn-only parameters are removed from the TLS extension. The matching flow-control values are also installed on Quinn. Quinn's stored local datagram advertisement remains capped at 65535; this adapter changes the transmitted extension to 65536. Google's conditional RTT parameter is not synthesized. |
| Initial packets | Random eight-byte initial destination CID, empty source CID, 1250-byte initial/minimum MTU, 100 ms initial RTT. Packet numbers, CRYPTO splitting, PING/PADDING placement, retransmission/probe scheduling and congestion behavior remain Quinn's. They do not reproduce Chrome's complete first flight. |
| Protocols and lifetime | Client-only QUIC v1 and explicit experimental v2. No resumption/0-RTT, real ECH configuration, HTTP/3 framing, HTTP headers, QPACK or browser networking behavior. Native TLS extensions and ECH GREASE details follow pinned AWS-LC. A matching JA4 alone is not wire equivalence. Peer certificate export is not implemented; validation still runs. |

The local UDP test decrypts an actual emitted Initial, checks CID lengths/packet size and inspects the recovered ClientHello. A separate loopback Rustls server verifies handshake, bidirectional stream exchange, rejection of an untrusted CA and rejection of a wrong certificate name. RFC 9001 vectors and callback ownership/re-entry tests cover the cryptographic seam. No full current-browser or Internet interoperability qualification is claimed. Platform-specific trust stores and cross-platform behavior require separate validation.

## Build and check

A C++17 shim selects the hardware-AES negotiation preference for GREASE ECH even on software-only CPUs. It leaves instruction dispatch to AWS-LC. The shim uses a version-specific testing API in the pinned AWS-LC headers. AWS-LC compiles native code. Install a C/C++ toolchain, CMake and libclang for binding generation. Use a current stable Rust toolchain. All dependencies resolve from crates.io; no `[patch]`, Git or sibling path dependencies are needed.

```text
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
cargo test --doc --locked
cargo package --list --locked
cargo publish --dry-run --locked
```

## Licensing

MIT OR Apache-2.0 for this crate; see the original [MIT](LICENSE-MIT) and [Apache](LICENSE-APACHE) texts and [NOTICE](NOTICE). Dependency licenses, copyright statements and available patent notices are preserved from the exact source distributions in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) and `licenses/`. Those components retain their own terms.
