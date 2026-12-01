//! Paired endpoint and transport configuration.
use crate::{Error, Profile, Trust};
use std::{
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::Duration,
};

/// A matched pair of Quinn configurations for a validated profile.
/// Use both configurations together; the endpoint uses an empty source connection ID.
#[derive(Clone)]
pub struct ClientConfig {
    endpoint: quinn::EndpointConfig,
    client: quinn::ClientConfig,
}
impl ClientConfig {
    /// Configure TLS, receive limits and endpoint parameters from profile data.
    /// Only QUIC v1 and browser HTTP/3 ALPN are supported.
    pub fn new(profile: Profile, trust: Trust) -> Result<Self, Error> {
        let crypto = crate::session::client_config::ChromeQuicClientConfig::new(&profile, trust)?;
        let recipe = &profile.0.quic.transport;
        let mut transport = quinn::TransportConfig::default();
        let var = |v: Option<u64>| {
            quinn::VarInt::from_u64(v.expect("validated recipe")).expect("validated range")
        };
        transport
            .initial_mtu(recipe.initial_mtu)
            .min_mtu(recipe.initial_mtu);
        transport.initial_rtt(Duration::from_millis(recipe.initial_rtt_ms));
        transport.receive_window(var(recipe.initial_max_data));
        transport.stream_receive_window(var(recipe.initial_max_stream_data));
        transport.max_concurrent_bidi_streams(var(recipe.initial_max_streams_bidi));
        transport.max_concurrent_uni_streams(var(recipe.initial_max_streams_uni));
        transport.max_idle_timeout(Some(
            Duration::from_millis(recipe.max_idle_timeout_ms.expect("validated recipe"))
                .try_into()
                .expect("validated timeout"),
        ));
        transport.datagram_receive_buffer_size(Some(
            recipe.max_datagram_frame_size.expect("validated recipe") as usize,
        ));
        let mut client = quinn::ClientConfig::new(Arc::new(crypto));
        client.transport_config(Arc::new(transport));
        client.version(1);
        let destination_cid_length = recipe.initial_destination_connection_id_length as usize;
        client.initial_dst_cid_provider(Arc::new(move || {
            use quinn_proto::ConnectionIdGenerator;
            quinn_proto::RandomConnectionIdGenerator::new(destination_cid_length).generate_cid()
        }));
        let mut endpoint = quinn::EndpointConfig::default();
        let source_cid_length = recipe
            .source_connection_id_length
            .expect("validated recipe") as usize;
        endpoint.cid_generator(move || {
            Box::new(quinn_proto::RandomConnectionIdGenerator::new(
                source_cid_length,
            ))
        });
        endpoint.supported_versions(vec![1]);
        endpoint.grease_quic_bit(false);
        Ok(Self { endpoint, client })
    }
    /// Create a client-only UDP endpoint using Tokio. Requires an active Tokio runtime.
    /// Empty connection IDs prevent sharing a local address with another connection
    /// to the same remote address, and disable connection migration.
    pub fn endpoint(&self, bind: SocketAddr) -> std::io::Result<quinn::Endpoint> {
        let socket = UdpSocket::bind(bind)?;
        let mut endpoint = quinn::Endpoint::new(
            self.endpoint.clone(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )?;
        endpoint.set_default_client_config(self.client.clone());
        Ok(endpoint)
    }
    /// Endpoint half, for applications that supply their own UDP socket/runtime.
    pub fn endpoint_config(&self) -> quinn::EndpointConfig {
        self.endpoint.clone()
    }
    /// Transport/crypto half. Install on an endpoint using `endpoint_config()`.
    pub fn quinn_config(&self) -> quinn::ClientConfig {
        self.client.clone()
    }
}
