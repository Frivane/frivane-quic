//! Chrome-like QUIC ClientHello configuration for Quinn.
//!
//! The profile is TOML data. See the README for known wire differences.
#![warn(missing_docs)]

mod crypto;
mod error;
#[cfg(test)]
mod fingerprint;
mod level;
mod session;
mod verify;
mod config;
mod ffi;
mod profile;
mod client;

pub use client::ClientConfig;
pub use config::ctx::Trust;
pub use error::Error;
pub use verify::PeerVerifier;
pub use profile::Profile;
