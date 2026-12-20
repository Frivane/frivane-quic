//! Chrome-like QUIC ClientHello configuration for Quinn.
//!
//! The profile is TOML data. See the README for known wire differences.
#![warn(missing_docs)]

mod client;
mod config;
mod crypto;
mod error;
mod ffi;
#[cfg(test)]
#[allow(dead_code)] // Test-only protocol inspection helpers.
mod fingerprint;
mod level;
mod profile;
mod session;
mod v2;
mod verify;

pub use client::ClientConfig;
pub use crypto::version::Version;
pub use config::ctx::Trust;
pub use error::Error;
pub use profile::Profile;
pub use session::handshake_data::HandshakeData;
pub use verify::PeerVerifier;

#[cfg(test)]
mod first_flight_tests;
