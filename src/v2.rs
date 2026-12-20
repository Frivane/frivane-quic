//! Stock Quinn 0.11 parses v1 packet types regardless of the version field.
//! Present those two bits in v1 order solely to the parser. AEAD and Retry
//! always see the exact RFC 9369 wire bytes. Short headers are unchanged.
use bytes::BytesMut;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use quinn_proto::crypto::{CryptoError, Keys, PacketKey};
use quinn_proto::{TransportError, TransportErrorCode};
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use crate::crypto::version::V2;
use crate::Version;

pub(crate) fn wire_type(first: u8) -> u8 {
    (first & !0x30) | (first.wrapping_add(0x10) & 0x30)
}

// Parse only the unprotected fields needed to locate coalesced packets.
fn packet_len(packet: &[u8], ty: u8) -> Option<usize> {
    let mut remaining = packet.get(5..)?;
    for _ in 0..2 {
        let (&len, rest) = remaining.split_first()?;
        remaining = rest.get(usize::from(len)..)?;
    }
    if ty == 0x10 {
        let (n, start) = crate::session::chrome_transport::take_varint(remaining, 0)?;
        remaining = &remaining[start..];
        let n = usize::try_from(n).ok()?;
        remaining = remaining.get(n..)?;
    }
    let (n, start) = crate::session::chrome_transport::take_varint(remaining, 0)?;
    remaining = &remaining[start..];
    let n = usize::try_from(n).ok()?;
    Some(packet.len() - remaining.get(n..)?.len())
}

fn normalize(mut datagram: &mut [u8]) -> Option<()> {
    while !datagram.is_empty() && datagram[0] & 0x80 != 0 {
        let version = u32::from_be_bytes(datagram.get(1..5)?.try_into().ok()?);
        if version == 0 {
            break; // Version Negotiation has no type bits.
        }
        if version != V2 {
            return None;
        }
        let ty = datagram[0] & 0x30;
        datagram[0] = (datagram[0] & !0x30) | (datagram[0].wrapping_sub(0x10) & 0x30);
        if ty == 0 {
            break; // Retry consumes the datagram.
        }
        let size = packet_len(datagram, ty)?;
        datagram = &mut datagram[size..];
    }
    Some(())
}

#[derive(Debug)]
pub(crate) struct Socket(pub Arc<dyn AsyncUdpSocket>);

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.0.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.0.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = std::task::ready!(self.0.poll_recv(cx, bufs, meta))?;
        for (buf, info) in bufs.iter_mut().zip(meta).take(count) {
            for packet in buf[..info.len].chunks_mut(info.stride.max(1)) {
                if normalize(packet).is_none() {
                    // Invalidate only this segment of a receive batch.
                    packet.fill(0);
                }
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.0.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.0.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.0.max_receive_segments()
    }
}

struct WireKey(Box<dyn PacketKey>);

impl PacketKey for WireKey {
    fn encrypt(&self, number: u64, buf: &mut [u8], header_len: usize) {
        if buf[0] & 0x80 != 0 {
            buf[0] = wire_type(buf[0]);
        }
        self.0.encrypt(number, buf, header_len);
    }

    fn decrypt(
        &self,
        number: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        if header[0] & 0x80 == 0 {
            return self.0.decrypt(number, header, payload);
        }
        let mut wire = header.to_vec();
        wire[0] = wire_type(wire[0]);
        self.0.decrypt(number, &wire, payload)
    }

    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }
    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }
    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}

pub(crate) fn adapt(mut keys: Keys, version: Version) -> Keys {
    if version == Version::V2 {
        keys.packet.local = Box::new(WireKey(keys.packet.local));
        keys.packet.remote = Box::new(WireKey(keys.packet.remote));
    }
    keys
}

pub(crate) fn validate_peer(raw: &[u8], version: Version) -> Result<(), TransportError> {
    let malformed = TransportErrorCode::TRANSPORT_PARAMETER_ERROR;
    let params = crate::session::chrome_transport::parse(raw).ok_or(malformed)?;
    let Some((_, info)) = params.iter().find(|(id, _)| *id == 0x11) else {
        return match version {
            Version::V1 => Ok(()),
            Version::V2 => Err(malformed.into()),
        };
    };
    if info.len() < 4 || info.len() % 4 != 0 || info.chunks_exact(4).any(|v| v == [0; 4]) {
        return Err(malformed.into());
    }
    if info[..4] != version.wire().to_be_bytes() {
        return Err(malformed.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::initial_keys_for_version;
    use quinn_proto::Side;

    #[test]
    fn coalesced_types_and_short_tail() {
        let mut bytes =
            hex::decode("d06b3343cf00000001ffe06b3343cf000001eef06b3343cf000001aa401234").unwrap();
        normalize(&mut bytes).unwrap();
        assert_eq!(
            hex::encode(bytes),
            "c06b3343cf00000001ffd06b3343cf000001eee06b3343cf000001aa401234"
        );
        let mut retry = hex::decode("cf6b3343cf0000aa").unwrap();
        normalize(&mut retry).unwrap();
        assert_eq!(retry[0], 0xff);
        assert_eq!(wire_type(retry[0]), 0xcf);
        let mut vn = [0xff, 0, 0, 0, 0];
        normalize(&mut vn).unwrap();
        assert_eq!(vn[0], 0xff);
        assert!(normalize(&mut [0xc0, 0, 0, 0, 1]).is_none());
        assert!(normalize(&mut [0xd0, 0x6b, 0x33, 0x43, 0xcf, 20]).is_none());
    }

    #[test]
    fn parser_translation_preserves_authenticated_bytes() {
        let cid = hex::decode("8394c8f03e515708").unwrap();
        let server = initial_keys_for_version(&cid, Side::Server, Version::V2);
        let client = adapt(
            initial_keys_for_version(&cid, Side::Client, Version::V2),
            Version::V2,
        );
        let mut packet = hex::decode("d06b3343cf0000001501").unwrap();
        packet.extend_from_slice(b"test");
        packet.extend_from_slice(&[0; 16]);
        server.packet.local.encrypt(1, &mut packet, 10);
        server.header.local.encrypt(9, &mut packet);
        normalize(&mut packet).unwrap();
        client.header.remote.decrypt(9, &mut packet);
        assert_eq!(packet[0], 0xc0);
        let mut body = BytesMut::from(&packet[10..]);
        client
            .packet
            .remote
            .decrypt(1, &packet[..10], &mut body)
            .unwrap();
        assert_eq!(&body[..], b"test");
        packet[0] ^= 0x10;
        let mut body = BytesMut::from(&packet[10..]);
        assert!(client
            .packet
            .remote
            .decrypt(1, &packet[..10], &mut body)
            .is_err());
    }

    #[test]
    fn peer_version_is_bound_to_the_connection() {
        assert!(validate_peer(&[], Version::V1).is_ok());
        assert!(validate_peer(&[], Version::V2).is_err());
        let valid = hex::decode("11086b3343cf6b3343cf").unwrap();
        assert!(validate_peer(&valid, Version::V2).is_ok());
        assert!(validate_peer(&valid, Version::V1).is_err());
        assert!(validate_peer(&valid.repeat(2), Version::V2).is_err());
        assert!(validate_peer(&valid[..7], Version::V2).is_err());
        let bad = hex::decode("11086b3343cf00000000").unwrap();
        assert!(validate_peer(&bad, Version::V2).is_err());
    }
}
