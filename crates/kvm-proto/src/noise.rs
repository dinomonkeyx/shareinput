//! Thin `no_std` wrapper around `snow` implementing fixed-suite
//! `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` handshakes and stateless UDP framing.

use crate::wire::{
    FrameHeader, HandshakeFreshness, HandshakeInit, HandshakeResp, InnerFrame, MSG_HANDSHAKE_INIT,
    MSG_HANDSHAKE_RESP, MSG_TRANSPORT_DATA, NOISE_PATTERN, SessionCaps, TransportData,
};
use crate::ProtoError;
use blake2::{
    digest::{KeyInit, Mac, Update},
    Blake2sMac,
};
use snow::{Builder, HandshakeState, Keypair, StatelessTransportState};
use zerocopy::{FromBytes, IntoBytes};
use zeroize::Zeroize;

type Blake2sMac128 = Blake2sMac<blake2::digest::consts::U16>;

pub const X25519_KEY_LEN: usize = 32;
pub const PSK_LEN: usize = 32;
pub const MAC_TAG_LEN: usize = 16;

/// Noise_IKpsk2 message 1 body length: ephemeral (32) + enc_static (48) + enc_freshness (32) = 112.
const NOISE_MSG1_LEN: usize = 32 + 48 + 32;
/// Noise_IKpsk2 message 2 body length: ephemeral (32) + enc_caps (20) = 52.
const NOISE_MSG2_LEN: usize = 32 + 20;

const MAC1_LABEL: &[u8] = b"kvm-mac1-v1";
const MAC2_LABEL: &[u8] = b"kvm-mac2-v1";

/// Generates a fresh static X25519 keypair using `snow`'s default pure-Rust resolver.
pub fn generate_static_keypair() -> Result<Keypair, ProtoError> {
    let params = NOISE_PATTERN.parse().map_err(|_| ProtoError::Crypto)?;
    Builder::new(params)
        .generate_keypair()
        .map_err(|_| ProtoError::Crypto)
}

/// Computes a 16-byte BLAKE2s-128 keyed DoS-mitigation tag (`mac1`) bound to the responder's
/// static public key, allowing unauthenticated floods to be dropped silently without DH work.
pub fn compute_mac1(responder_pub: &[u8; 32], packet_prefix: &[u8]) -> [u8; MAC_TAG_LEN] {
    let mut mac = match Blake2sMac128::new_from_slice(responder_pub) {
        Ok(m) => m,
        Err(_) => return [0u8; MAC_TAG_LEN],
    };
    Update::update(&mut mac, MAC1_LABEL);
    Update::update(&mut mac, packet_prefix);
    let out = mac.finalize().into_bytes();
    let mut tag = [0u8; MAC_TAG_LEN];
    tag.copy_from_slice(&out);
    tag
}

/// Computes `mac2` using an optional active stateless cookie key.
pub fn compute_mac2(cookie: &[u8; 16], packet_prefix: &[u8]) -> [u8; MAC_TAG_LEN] {
    let mut mac = match Blake2sMac128::new_from_slice(cookie) {
        Ok(m) => m,
        Err(_) => return [0u8; MAC_TAG_LEN],
    };
    Update::update(&mut mac, MAC2_LABEL);
    Update::update(&mut mac, packet_prefix);
    let out = mac.finalize().into_bytes();
    let mut tag = [0u8; MAC_TAG_LEN];
    tag.copy_from_slice(&out);
    tag
}

/// Constant-time comparison for fixed 16-byte MAC tags.
#[inline]
pub fn verify_tag_ct(expected: &[u8; 16], actual: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 16 {
        diff |= expected[i] ^ actual[i];
        i += 1;
    }
    diff == 0
}

/// Builds a Noise `IKpsk2` initiator handshake state with pinned peer public key and PSK.
pub fn build_initiator(
    local_private: &[u8; X25519_KEY_LEN],
    remote_public: &[u8; X25519_KEY_LEN],
    psk: &[u8; PSK_LEN],
) -> Result<HandshakeState, ProtoError> {
    let params = NOISE_PATTERN.parse().map_err(|_| ProtoError::Crypto)?;
    Builder::new(params)
        .local_private_key(local_private)
        .map_err(|_| ProtoError::Crypto)?
        .remote_public_key(remote_public)
        .map_err(|_| ProtoError::Crypto)?
        .psk(2, psk)
        .map_err(|_| ProtoError::Crypto)?
        .build_initiator()
        .map_err(|_| ProtoError::Crypto)
}

/// Builds a Noise `IKpsk2` responder handshake state with local key and PSK.
pub fn build_responder(
    local_private: &[u8; X25519_KEY_LEN],
    psk: &[u8; PSK_LEN],
) -> Result<HandshakeState, ProtoError> {
    let params = NOISE_PATTERN.parse().map_err(|_| ProtoError::Crypto)?;
    Builder::new(params)
        .local_private_key(local_private)
        .map_err(|_| ProtoError::Crypto)?
        .psk(2, psk)
        .map_err(|_| ProtoError::Crypto)?
        .build_responder()
        .map_err(|_| ProtoError::Crypto)
}

/// Writes `HandshakeInit` (152 bytes) from a freshly built initiator `HandshakeState`.
pub fn write_handshake_init(
    state: &mut HandshakeState,
    sender_idx: u32,
    remote_public: &[u8; X25519_KEY_LEN],
    freshness: HandshakeFreshness,
    cookie: Option<&[u8; 16]>,
) -> Result<HandshakeInit, ProtoError> {
    let mut noise_buf = [0u8; NOISE_MSG1_LEN];
    let n = state
        .write_message(freshness.as_bytes(), &mut noise_buf)
        .map_err(|_| ProtoError::Crypto)?;
    if n != NOISE_MSG1_LEN {
        return Err(ProtoError::Crypto);
    }

    let mut pkt = HandshakeInit {
        header: FrameHeader::new(MSG_HANDSHAKE_INIT),
        sender_idx: sender_idx.into(),
        ephemeral: [0u8; 32],
        enc_static: [0u8; 48],
        enc_freshness: [0u8; 32],
        mac1: [0u8; 16],
        mac2: [0u8; 16],
    };
    pkt.ephemeral.copy_from_slice(&noise_buf[0..32]);
    pkt.enc_static.copy_from_slice(&noise_buf[32..80]);
    pkt.enc_freshness.copy_from_slice(&noise_buf[80..112]);
    noise_buf.zeroize();

    let bytes = pkt.as_bytes();
    let mac1 = compute_mac1(remote_public, &bytes[..120]);
    pkt.mac1 = mac1;
    if let Some(c) = cookie {
        let mac2 = compute_mac2(c, &pkt.as_bytes()[..136]);
        pkt.mac2 = mac2;
    }
    Ok(pkt)
}

/// Validates and reads `HandshakeInit`, returning `(sender_idx, freshness, remote_static_pub)`.
pub fn read_handshake_init(
    state: &mut HandshakeState,
    local_public: &[u8; X25519_KEY_LEN],
    packet: &[u8],
) -> Result<(u32, HandshakeFreshness, [u8; X25519_KEY_LEN]), ProtoError> {
    let init = HandshakeInit::ref_from_bytes(packet).map_err(|_| ProtoError::MalformedFrame)?;
    if !init.header.is_valid(MSG_HANDSHAKE_INIT) {
        return Err(ProtoError::MalformedFrame);
    }

    let expected_mac1 = compute_mac1(local_public, &packet[..120]);
    if !verify_tag_ct(&expected_mac1, &init.mac1) {
        return Err(ProtoError::InvalidMac);
    }

    let mut noise_buf = [0u8; NOISE_MSG1_LEN];
    noise_buf[0..32].copy_from_slice(&init.ephemeral);
    noise_buf[32..80].copy_from_slice(&init.enc_static);
    noise_buf[80..112].copy_from_slice(&init.enc_freshness);

    let mut payload = [0u8; core::mem::size_of::<HandshakeFreshness>()];
    let n = state
        .read_message(&noise_buf, &mut payload)
        .map_err(|_| ProtoError::Crypto)?;
    noise_buf.zeroize();
    if n != payload.len() {
        payload.zeroize();
        return Err(ProtoError::MalformedFrame);
    }

    let freshness =
        HandshakeFreshness::read_from_bytes(&payload).map_err(|_| ProtoError::MalformedFrame)?;
    payload.zeroize();
    let remote_slice = state.get_remote_static().ok_or(ProtoError::Crypto)?;
    if remote_slice.len() != X25519_KEY_LEN {
        return Err(ProtoError::Crypto);
    }
    let mut remote_pub = [0u8; X25519_KEY_LEN];
    remote_pub.copy_from_slice(remote_slice);
    Ok((init.sender_idx.get(), freshness, remote_pub))
}

/// Writes `HandshakeResp` (96 bytes) and transitions responder to `StatelessTransportState`.
pub fn write_handshake_resp(
    mut state: HandshakeState,
    sender_idx: u32,
    receiver_idx: u32,
    remote_public: &[u8; X25519_KEY_LEN],
    caps: SessionCaps,
) -> Result<(HandshakeResp, StatelessTransportState), ProtoError> {
    let mut noise_buf = [0u8; NOISE_MSG2_LEN];
    let n = state
        .write_message(caps.as_bytes(), &mut noise_buf)
        .map_err(|_| ProtoError::Crypto)?;
    if n != NOISE_MSG2_LEN {
        return Err(ProtoError::Crypto);
    }

    let mut pkt = HandshakeResp {
        header: FrameHeader::new(MSG_HANDSHAKE_RESP),
        sender_idx: sender_idx.into(),
        receiver_idx: receiver_idx.into(),
        ephemeral: [0u8; 32],
        enc_caps: [0u8; 20],
        mac1: [0u8; 16],
        mac2: [0u8; 16],
    };
    pkt.ephemeral.copy_from_slice(&noise_buf[0..32]);
    pkt.enc_caps.copy_from_slice(&noise_buf[32..52]);
    noise_buf.zeroize();
    let mac1 = compute_mac1(remote_public, &pkt.as_bytes()[..64]);
    pkt.mac1 = mac1;

    let transport = state
        .into_stateless_transport_mode()
        .map_err(|_| ProtoError::Crypto)?;
    Ok((pkt, transport))
}

/// Reads `HandshakeResp` (96 bytes) and transitions initiator to `StatelessTransportState`.
pub fn read_handshake_resp(
    mut state: HandshakeState,
    local_public: &[u8; X25519_KEY_LEN],
    packet: &[u8],
) -> Result<(u32, u32, SessionCaps, StatelessTransportState), ProtoError> {
    let resp = HandshakeResp::ref_from_bytes(packet).map_err(|_| ProtoError::MalformedFrame)?;
    if !resp.header.is_valid(MSG_HANDSHAKE_RESP) {
        return Err(ProtoError::MalformedFrame);
    }

    let expected_mac1 = compute_mac1(local_public, &packet[..64]);
    if !verify_tag_ct(&expected_mac1, &resp.mac1) {
        return Err(ProtoError::InvalidMac);
    }

    let mut noise_buf = [0u8; NOISE_MSG2_LEN];
    noise_buf[0..32].copy_from_slice(&resp.ephemeral);
    noise_buf[32..52].copy_from_slice(&resp.enc_caps);

    let mut payload = [0u8; core::mem::size_of::<SessionCaps>()];
    let n = state
        .read_message(&noise_buf, &mut payload)
        .map_err(|_| ProtoError::Crypto)?;
    noise_buf.zeroize();
    if n != payload.len() {
        payload.zeroize();
        return Err(ProtoError::MalformedFrame);
    }
    let caps = SessionCaps::read_from_bytes(&payload).map_err(|_| ProtoError::MalformedFrame)?;
    payload.zeroize();

    let transport = state
        .into_stateless_transport_mode()
        .map_err(|_| ProtoError::Crypto)?;
    Ok((resp.sender_idx.get(), resp.receiver_idx.get(), caps, transport))
}

/// Encrypts one 24-byte `InnerFrame` into a stack-allocated 56-byte `TransportData`.
#[inline]
pub fn seal_transport_frame(
    state: &StatelessTransportState,
    receiver_idx: u32,
    tx_nonce: u64,
    inner: &InnerFrame,
) -> Result<TransportData, ProtoError> {
    let mut out = TransportData {
        header: FrameHeader::new(MSG_TRANSPORT_DATA),
        receiver_idx: receiver_idx.into(),
        counter: tx_nonce.into(),
        ciphertext: [0u8; 40],
    };
    let written = state
        .write_message(tx_nonce, inner.as_bytes(), &mut out.ciphertext)
        .map_err(|_| ProtoError::Crypto)?;
    debug_assert_eq!(written, out.ciphertext.len());
    Ok(out)
}

/// Decrypts an incoming 56-byte UDP datagram into a stack-allocated `InnerFrame`.
/// Caller MUST validate replay window AFTER decryption succeeds.
#[inline]
pub fn open_transport_frame(
    state: &StatelessTransportState,
    packet: &[u8],
) -> Result<(u32, u64, InnerFrame), ProtoError> {
    let frame = TransportData::ref_from_bytes(packet).map_err(|_| ProtoError::MalformedFrame)?;
    if !frame.header.is_valid(MSG_TRANSPORT_DATA) {
        return Err(ProtoError::MalformedFrame);
    }
    let counter = frame.counter.get();
    let mut plain = [0u8; core::mem::size_of::<InnerFrame>()];
    let n = state
        .read_message(counter, &frame.ciphertext, &mut plain)
        .map_err(|_| ProtoError::Crypto)?;
    if n != plain.len() {
        return Err(ProtoError::MalformedFrame);
    }
    let inner = InnerFrame::read_from_bytes(&plain).map_err(|_| ProtoError::MalformedFrame)?;
    plain.zeroize();
    Ok((frame.receiver_idx.get(), counter, inner))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{CAP_CLIPBOARD, CAP_RELATIVE_MOUSE, FLAG_COALESCED, MouseRelPayload};
    use zerocopy::byteorder::little_endian::{I16, I32, U16};

    fn to_array<const N: usize>(slice: &[u8]) -> [u8; N] {
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        out
    }

    #[test]
    fn full_ikpsk2_handshake_and_transport_round_trip() {
        let kp_i = generate_static_keypair().expect("initiator kp");
        let kp_r = generate_static_keypair().expect("responder kp");
        let psk = [0x42u8; PSK_LEN];

        let i_priv: [u8; 32] = to_array(&kp_i.private);
        let i_pub: [u8; 32] = to_array(&kp_i.public);
        let r_priv: [u8; 32] = to_array(&kp_r.private);
        let r_pub: [u8; 32] = to_array(&kp_r.public);

        let mut init_state = build_initiator(&i_priv, &r_pub, &psk).expect("init state");
        let mut resp_state = build_responder(&r_priv, &psk).expect("resp state");

        let init_pkt = write_handshake_init(
            &mut init_state,
            101,
            &r_pub,
            HandshakeFreshness::new(7, 1),
            None,
        )
        .expect("init pkt");

        let (peer_idx, freshness, seen_i_pub) =
            read_handshake_init(&mut resp_state, &r_pub, init_pkt.as_bytes()).expect("read init");
        assert_eq!(peer_idx, 101);
        assert_eq!(freshness.boot_id.get(), 7);
        assert_eq!(seen_i_pub, i_pub);

        let (resp_pkt, resp_tx) = write_handshake_resp(
            resp_state,
            202,
            peer_idx,
            &seen_i_pub,
            SessionCaps::new(CAP_CLIPBOARD | CAP_RELATIVE_MOUSE, 1000),
        )
        .expect("resp pkt");

        let (resp_idx, echoed_i_idx, caps, init_tx) =
            read_handshake_resp(init_state, &i_pub, resp_pkt.as_bytes()).expect("read resp");
        assert_eq!(resp_idx, 202);
        assert_eq!(echoed_i_idx, 101);
        assert_eq!(caps.max_poll_hz.get(), 1000);

        let inner = InnerFrame::mouse_rel(
            0,
            12345,
            FLAG_COALESCED,
            MouseRelPayload {
                dx: I32::new(5),
                dy: I32::new(-8),
                wheel_x: I16::new(0),
                wheel_y: I16::new(120),
                sample_count: U16::new(2),
                _pad: [0; 2],
            },
        );
        let sealed = seal_transport_frame(&init_tx, resp_idx, 1, &inner).expect("seal");
        assert_eq!(sealed.as_bytes().len(), 56);

        let (rx_idx, ctr, opened) =
            open_transport_frame(&resp_tx, sealed.as_bytes()).expect("open");
        assert_eq!(rx_idx, 202);
        assert_eq!(ctr, 1);
        assert_eq!(opened, inner);

        // Tamper one byte and confirm decryption fails.
        let mut tampered = sealed;
        tampered.ciphertext[0] ^= 0xFF;
        assert!(open_transport_frame(&resp_tx, tampered.as_bytes()).is_err());
    }
}
