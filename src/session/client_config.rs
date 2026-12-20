//! Private Quinn crypto adapter.
use crate::config::ctx::{SslCtx, Trust};
use crate::session::tls_session::BoringSession;
use crate::{Error, Profile};
use quinn_proto::crypto::{ClientConfig, Session};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::ConnectError;
use std::sync::Arc;

pub(crate) struct ChromeQuicClientConfig {
    ctx: SslCtx,
    version: crate::Version,
    alpn: Vec<Vec<u8>>,
    verifier: Option<Arc<dyn crate::verify::PeerVerifier>>,
}
impl ChromeQuicClientConfig {
    pub fn new(profile: &Profile, trust: Trust, version: crate::Version) -> Result<Self, Error> {
        let alpn = profile.0.quic.alpn_wire();
        let refs: Vec<&[u8]> = alpn.iter().map(Vec::as_slice).collect();
        let ctx = SslCtx::new_chrome_for_profile(&refs, &trust, profile.0.clone())?;
        let verifier = match trust {
            Trust::Verifier(v) => Some(v),
            _ => None,
        };
        Ok(Self {
            ctx,
            version,
            alpn,
            verifier,
        })
    }
}
impl ClientConfig for ChromeQuicClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn Session>, ConnectError> {
        if version != self.version.wire() {
            return Err(ConnectError::UnsupportedVersion);
        }
        BoringSession::new_client(
            &self.ctx,
            server_name,
            &self.alpn,
            params,
            self.version,
            None,
            self.verifier.clone(),
        )
        .map(|s| Box::new(s) as Box<dyn Session>)
        .map_err(|_| ConnectError::InvalidServerName(server_name.to_string()))
    }
}
