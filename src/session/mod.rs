//! Handshake session: the quinn `Session`/`ClientConfig` implementations and
//! the state they share with the BoringSSL callbacks.
//!
//! [`state`] holds no BoringSSL types and is unit-tested on its own;
//! `state_cell` owns it for the callbacks and is tested without BoringSSL too.
//! The TLS backend is always enabled.

mod quic_v2;
pub mod state;
pub(crate) mod state_cell;

pub(crate) mod chrome_transport;
pub mod client_config;
pub mod handshake_data;
pub mod tls_session;
