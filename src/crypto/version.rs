//! Version-bound cryptographic parameters. Unknown wire versions are refused.
/// QUIC v2 (RFC 9369).
pub const V2: u32 = 0x6b33_43cf;
/// RFC 9369 §3.3.3 Retry integrity key.
pub const RETRY_KEY_V2: [u8; 16] = [
    0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92,
];
/// RFC 9369 §3.3.3 Retry integrity nonce.
pub const RETRY_NONCE_V2: [u8; 12] = [
    0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
];

/// QUIC version fixed for the lifetime of a connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Version {
    /// QUIC v1 (RFC 9000).
    #[default]
    V1,
    /// QUIC v2 (RFC 9369).
    V2,
}
impl TryFrom<u32> for Version {
    type Error = quinn_proto::ConnectError;
    fn try_from(wire: u32) -> Result<Self, Self::Error> {
        match wire {
            1 => Ok(Self::V1),
            V2 => Ok(Self::V2),
            _ => Err(quinn_proto::ConnectError::UnsupportedVersion),
        }
    }
}
impl Version {
    /// Four-byte version field as a host-order integer.
    pub const fn wire(self) -> u32 {
        match self {
            Self::V1 => 1,
            Self::V2 => V2,
        }
    }

    pub(crate) fn labels(self) -> [&'static [u8]; 4] {
        match self {
            Self::V1 => [b"quic key", b"quic iv", b"quic hp", b"quic ku"],
            Self::V2 => [b"quicv2 key", b"quicv2 iv", b"quicv2 hp", b"quicv2 ku"],
        }
    }
    pub(crate) fn salt(self) -> &'static [u8; 20] {
        match self {
            Self::V1 => &super::initial::INITIAL_SALT_V1,
            Self::V2 => &[
                0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26,
                0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
            ],
        }
    }
}
