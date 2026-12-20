//! Decode a QUIC Initial packet far enough to recover the ClientHello.
//!
//! Initial packets are encrypted, but with keys derived from the destination
//! connection ID that is in the clear (RFC 9001 §5.2) — so anyone on the path,
//! including a censor, can read them. That is exactly why the QUIC ClientHello
//! is fingerprintable, and it is what lets us measure a real browser's hello
//! with nothing but a UDP socket: no packet capture, no root.

use crate::crypto::header::aes_hp_mask;
use crate::crypto::initial::server_initial;
use crate::crypto::keys::{AeadPacketKey, QuicHeaderKey};
use crate::crypto::suite::Suite;
use crate::Error;

use bytes::BytesMut;
use quinn_proto::crypto::{HeaderKey, PacketKey};

/// One CRYPTO frame's contribution to the handshake byte stream.
#[derive(Debug, Clone)]
pub struct CryptoFragment {
    pub offset: usize,
    pub data: Vec<u8>,
}

/// The parts of a long-header packet we need.
#[derive(Debug)]
pub struct InitialPacket {
    /// Only an AEAD-verified decoder in this module may construct the value.
    #[allow(dead_code)]
    authenticated: (),
    /// Initial salt input, retained to bind the server's AEAD proof to the
    /// client's original destination CID rather than only its source CID.
    pub(crate) initial_secret_dcid: Vec<u8>,
    pub version: u32,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    /// CRYPTO fragments carried by this packet, with their stream offsets.
    pub crypto_fragments: Vec<CryptoFragment>,
    /// The fragments laid out contiguously from offset 0 — valid only when this
    /// single packet carries the whole message (see [`CryptoStream`] otherwise).
    pub crypto: Vec<u8>,
}

/// Upper bound on a reassembled handshake message.
///
/// A TLS handshake message carries a 3-byte length, so 16 MiB is the protocol
/// ceiling; a ClientHello is a few kilobytes. This exists to bound what an
/// attacker-supplied CRYPTO offset can make us allocate.
const MAX_HANDSHAKE_BYTES: usize = 1 << 24;

/// Reassembles the CRYPTO byte stream across several Initial packets.
///
/// A Chrome ClientHello does not fit in one datagram — the post-quantum key
/// share alone is over a kilobyte — so the hello arrives split across two or
/// more Initial packets that may also be reordered or retransmitted.
#[derive(Default)]
pub struct CryptoStream {
    buf: Vec<u8>,
    filled: Vec<bool>,
}

impl CryptoStream {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, fragment: &CryptoFragment) {
        // `offset` is an attacker-controlled 62-bit varint off the wire. Resizing to
        // it unchecked let a single CRYPTO frame ask for gigabytes (or, at 2^62-1,
        // exabytes) and abort the process on allocation failure. A TLS handshake
        // message cannot exceed MAX_HANDSHAKE_BYTES, so anything beyond that is not a
        // hello we could ever parse — drop the fragment instead of allocating for it.
        let Some(end) = fragment.offset.checked_add(fragment.data.len()) else {
            return;
        };
        if end > MAX_HANDSHAKE_BYTES {
            return;
        }
        if self.buf.len() < end {
            self.buf.resize(end, 0);
            self.filled.resize(end, false);
        }
        self.buf[fragment.offset..end].copy_from_slice(&fragment.data);
        for f in &mut self.filled[fragment.offset..end] {
            *f = true;
        }
    }

    pub fn push_packet(&mut self, packet: &InitialPacket) {
        for fragment in &packet.crypto_fragments {
            self.push(fragment);
        }
    }

    /// The complete handshake message, if every byte of it has arrived.
    ///
    /// The message length comes from the 4-byte handshake header, so this
    /// returns `None` until both the header and the whole body are present.
    pub fn complete_message(&self) -> Option<&[u8]> {
        if self.filled.len() < 4 || !self.filled[..4].iter().all(|f| *f) {
            return None;
        }
        let body_len = u32::from_be_bytes([0, self.buf[1], self.buf[2], self.buf[3]]) as usize;
        let total = 4 + body_len;
        if self.filled.len() < total || !self.filled[..total].iter().all(|f| *f) {
            return None;
        }
        Some(&self.buf[..total])
    }
}

fn varint(buf: &[u8], pos: &mut usize) -> Result<u64, Error> {
    let first = *buf.get(*pos).ok_or(Error::Crypto("varint truncated"))?;
    let len = 1usize << (first >> 6);
    if *pos + len > buf.len() {
        return Err(Error::Crypto("varint truncated"));
    }
    let mut value = u64::from(first & 0x3f);
    for i in 1..len {
        value = (value << 8) | u64::from(buf[*pos + i]);
    }
    *pos += len;
    Ok(value)
}

/// Decrypt a client Initial packet from `datagram` and return its contents.
///
/// A datagram may coalesce several long-header packets. This returns only the
/// first Initial. [`decode_coalesced_client_initials`] returns each of them:
/// a Chrome-sized ClientHello often starts in the first and finishes in the next.
pub fn decode_client_initial(datagram: &[u8]) -> Result<InitialPacket, Error> {
    Ok(decode_client_initial_span(datagram)?.0)
}

/// Authenticate the selected server Initial before trusting its source CID
/// as the destination CID of subsequent client 1-RTT packets. The server's
/// packet header carries the client's source CID, while its Initial keys are
/// derived from the *original client destination CID*.
pub fn decode_server_initial(
    datagram: &[u8],
    original_client_dcid: &[u8],
    client_scid: &[u8],
) -> Result<InitialPacket, Error> {
    if datagram.len() < 7 || datagram.len() > 65_535 || datagram[0] & 0xf0 != 0xc0 {
        return Err(Error::Crypto("selected server Initial header refused"));
    }
    if original_client_dcid.is_empty() || original_client_dcid.len() > 20 || client_scid.len() > 20
    {
        return Err(Error::Crypto("selected Initial CID length refused"));
    }
    let mut pos = 1usize;
    let version = u32::from_be_bytes(
        datagram[pos..pos + 4]
            .try_into()
            .map_err(|_| Error::Crypto("server Initial version truncated"))?,
    );
    pos += 4;
    if version != 1 {
        return Err(Error::Crypto("selected server Initial version refused"));
    }
    let dcid_len = usize::from(
        *datagram
            .get(pos)
            .ok_or(Error::Crypto("server DCID missing"))?,
    );
    pos += 1;
    let dcid = datagram
        .get(pos..pos + dcid_len)
        .ok_or(Error::Crypto("server DCID truncated"))?;
    if dcid != client_scid {
        return Err(Error::Crypto(
            "server Initial is from another selected flow",
        ));
    }
    pos += dcid_len;
    let scid_len = usize::from(
        *datagram
            .get(pos)
            .ok_or(Error::Crypto("server SCID missing"))?,
    );
    pos += 1;
    if !(1..=20).contains(&scid_len) {
        return Err(Error::Crypto("server-issued CID length refused"));
    }
    let scid = datagram
        .get(pos..pos + scid_len)
        .ok_or(Error::Crypto("server SCID truncated"))?
        .to_vec();
    pos += scid_len;
    if varint(datagram, &mut pos)? != 0 {
        return Err(Error::Crypto("server Initial token refused"));
    }
    let length = usize::try_from(varint(datagram, &mut pos)?)
        .map_err(|_| Error::Crypto("server Initial length oversized"))?;
    let pn_offset = pos;
    let packet_end = pn_offset
        .checked_add(length)
        .filter(|end| *end <= datagram.len() && *end >= pn_offset + 4 + 16)
        .ok_or(Error::Crypto("server Initial packet truncated"))?;
    let keys = server_initial(original_client_dcid);
    let mut packet = datagram[..packet_end].to_vec();
    let hp = QuicHeaderKey::new(Suite::Aes128Gcm, &keys.hp);
    hp.decrypt(pn_offset, &mut packet);
    if packet[0] & 0x0c != 0 {
        return Err(Error::Crypto("server Initial reserved bits refused"));
    }
    let pn_len = usize::from((packet[0] & 0x03) + 1);
    let packet_number = packet[pn_offset..pn_offset + pn_len]
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    let header_len = pn_offset + pn_len;
    let mut payload = BytesMut::from(&packet[header_len..]);
    AeadPacketKey::new(Suite::Aes128Gcm, &keys.key, keys.iv)
        .decrypt(packet_number, &packet[..header_len], &mut payload)
        .map_err(|_| Error::Crypto("selected server Initial AEAD refused"))?;
    let crypto_fragments = collect_crypto_frames(&payload)?;
    let mut stream = CryptoStream::new();
    for fragment in &crypto_fragments {
        stream.push(fragment);
    }
    Ok(InitialPacket {
        authenticated: (),
        initial_secret_dcid: original_client_dcid.to_vec(),
        version,
        dcid: dcid.to_vec(),
        scid,
        crypto: stream.buf.clone(),
        crypto_fragments,
    })
}

/// Every client Initial coalesced in `datagram`, in order.
///
/// Stops at the first packet that is not an Initial or that does not decrypt.
/// Packets already decoded are kept: the rest of a hello is still evidence
/// when a following packet is a Handshake packet or fails to open.
pub fn decode_coalesced_client_initials(datagram: &[u8]) -> Result<Vec<InitialPacket>, Error> {
    let mut packets = Vec::new();
    let mut offset = 0usize;
    while offset + 7 <= datagram.len() && datagram[offset] & 0xf0 == 0xc0 {
        let Ok((packet, used)) = decode_client_initial_span(&datagram[offset..]) else {
            break;
        };
        if used == 0 || used > datagram.len() - offset {
            break;
        }
        packets.push(packet);
        offset += used;
    }
    if packets.is_empty() {
        return Err(Error::Crypto("not a long-header Initial packet"));
    }
    Ok(packets)
}

fn decode_client_initial_span(datagram: &[u8]) -> Result<(InitialPacket, usize), Error> {
    if datagram.len() < 7 {
        return Err(Error::Crypto("datagram too short"));
    }

    let mut pos = 1;
    let version = u32::from_be_bytes([
        datagram[pos],
        datagram[pos + 1],
        datagram[pos + 2],
        datagram[pos + 3],
    ]);
    pos += 4;

    let dcid_len = datagram[pos] as usize;
    pos += 1;
    let dcid = datagram
        .get(pos..pos + dcid_len)
        .ok_or(Error::Crypto("DCID truncated"))?
        .to_vec();
    pos += dcid_len;

    let scid_len = *datagram.get(pos).ok_or(Error::Crypto("SCID truncated"))? as usize;
    pos += 1;
    let scid = datagram
        .get(pos..pos + scid_len)
        .ok_or(Error::Crypto("SCID truncated"))?
        .to_vec();
    pos += scid_len;

    let token_len = varint(datagram, &mut pos)? as usize;
    pos += token_len;

    let length = varint(datagram, &mut pos)? as usize;
    let pn_offset = pos;
    let packet_end = pn_offset
        .checked_add(length)
        .filter(|e| *e <= datagram.len())
        .ok_or(Error::Crypto("length field past end of datagram"))?;

    // A real Initial carries a packet number (1-4 bytes) followed by at least a
    // 16-byte header-protection sample. Without this check a truncated `length`
    // (e.g. the 10-byte datagram `c0 00000001 00 00 00 01 00`) indexed past the
    // buffer both in header-protection removal and in the packet-number read below.
    // This decoder is fed hostile captures by design, and the workspace builds with
    // `panic = "abort"`, so an out-of-bounds index here is a process kill.
    if packet_end < pn_offset.saturating_add(4).saturating_add(16) {
        return Err(Error::Crypto(
            "Initial packet too short for header protection",
        ));
    }

    // Undo header protection with the client Initial keys derived from the DCID.
    let selected =
        crate::Version::try_from(version).map_err(|_| Error::Crypto("unknown version"))?;
    let initial_type = if selected == crate::Version::V1 {
        0xc0
    } else {
        0xd0
    };
    if datagram[0] & 0xf0 != initial_type {
        return Err(Error::Crypto("not an Initial"));
    }
    let km = crate::crypto::initial::derive_for_version(b"client in", &dcid, selected);
    let mut packet = datagram[..packet_end].to_vec();
    let header_key = QuicHeaderKey::new(Suite::Aes128Gcm, &km.hp);
    header_key.decrypt(pn_offset, &mut packet);

    let pn_len = ((packet[0] & 0x03) + 1) as usize;
    let mut packet_number = 0u64;
    for i in 0..pn_len {
        packet_number = (packet_number << 8) | u64::from(packet[pn_offset + i]);
    }

    let header_len = pn_offset + pn_len;
    let header = packet[..header_len].to_vec();
    let mut payload = BytesMut::from(&packet[header_len..]);

    let packet_key = AeadPacketKey::new(Suite::Aes128Gcm, &km.key, km.iv);
    packet_key
        .decrypt(packet_number, &header, &mut payload)
        .map_err(|_| Error::Crypto("Initial packet failed to decrypt"))?;

    let crypto_fragments = collect_crypto_frames(&payload)?;
    let mut stream = CryptoStream::new();
    for fragment in &crypto_fragments {
        stream.push(fragment);
    }

    Ok((
        InitialPacket {
            authenticated: (),
            initial_secret_dcid: dcid.clone(),
            version,
            dcid,
            scid,
            crypto: stream.buf.clone(),
            crypto_fragments,
        },
        packet_end,
    ))
}

/// Walk the frames in a decrypted Initial payload and collect CRYPTO fragments.
fn collect_crypto_frames(payload: &[u8]) -> Result<Vec<CryptoFragment>, Error> {
    let mut out: Vec<CryptoFragment> = Vec::new();
    let mut pos = 0usize;

    while pos < payload.len() {
        let frame_type = payload[pos];
        pos += 1;
        match frame_type {
            0x00 => {} // PADDING
            0x01 => {} // PING
            0x02 | 0x03 => {
                // ACK: largest, delay, range count, first range, then ranges
                let _largest = varint(payload, &mut pos)?;
                let _delay = varint(payload, &mut pos)?;
                let count = varint(payload, &mut pos)?;
                let _first = varint(payload, &mut pos)?;
                for _ in 0..count {
                    let _gap = varint(payload, &mut pos)?;
                    let _len = varint(payload, &mut pos)?;
                }
                if frame_type == 0x03 {
                    for _ in 0..3 {
                        let _ecn = varint(payload, &mut pos)?;
                    }
                }
            }
            0x06 => {
                // CRYPTO
                let offset = varint(payload, &mut pos)? as usize;
                let len = varint(payload, &mut pos)? as usize;
                let data = payload
                    .get(pos..pos + len)
                    .ok_or(Error::Crypto("CRYPTO frame truncated"))?;
                pos += len;
                out.push(CryptoFragment {
                    offset,
                    data: data.to_vec(),
                });
            }
            _ => {
                // Any other frame type in an Initial packet means we can no
                // longer reliably find frame boundaries; stop rather than
                // misparse.
                break;
            }
        }
    }

    if out.is_empty() {
        return Err(Error::Crypto("no CRYPTO frames in Initial packet"));
    }
    Ok(out)
}

/// Exposed for tests: the header-protection mask helper this module relies on.
pub fn hp_mask(hp_key: &[u8; 16], sample: &[u8; 16]) -> [u8; 5] {
    aes_hp_mask(hp_key, sample)
}
