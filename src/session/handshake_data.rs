//! What quinn surfaces to the application once the handshake data is ready.

/// Negotiated ALPN protocol and the SNI we sent, mirroring the shape quinn's
/// rustls session exposes.
#[derive(Clone, Debug)]
pub struct HandshakeData {
    /// Negotiated ALPN, if the server selected a protocol.
    pub protocol: Option<Vec<u8>>,
    /// Verified peer name supplied at connection start.
    pub server_name: Option<String>,
}
