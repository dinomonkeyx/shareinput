//! Mutually-authenticated, end-to-end encrypted TCP transport using
//! `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` with the pinned peer static X25519 key & PSK.
//!
//! Wire framing:
//! * Every message on TCP `24812` starts with a 1-byte channel marker:
//!   - `TAG_SECURE_NOISE = 0x53 ('S')`: mutually-authenticated Noise transport session
//!   - `TAG_PAIRING      = 0x50 ('P')`: pairing-only channel (`PairInit` / `PairRequest` only)
//! * Plaintext `Clipboard`, `ClipboardText`, and `LayoutSync` frames are **hard-rejected**.
//! * Encrypted payloads are split into `<= 60 KiB` chunks (well under Noise's 65535 B cap)
//!   and plaintext buffers are zeroized immediately after sealing/decoding.

use crate::control::ControlMessage;
use crate::NetError;
use kvm_proto::noise::{PSK_LEN, X25519_KEY_LEN};
use kvm_proto::wire::NOISE_PATTERN;
use kvm_proto::{MAX_CLIPBOARD_BYTES, MAX_CONTROL_FRAME_BYTES};
use snow::{Builder, TransportState};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroize;

/// Channel marker: Noise_IKpsk2 encrypted session (paired peers only).
pub const TAG_SECURE_NOISE: u8 = b'S';
/// Channel marker: unauthenticated pairing-only channel (`PairInit` / `PairRequest`).
pub const TAG_PAIRING: u8 = b'P';

/// Maximum plaintext bytes per Noise TCP frame (Noise max is 65535 incl. 16 B tag).
const MAX_NOISE_CHUNK_PLAIN: usize = 60 * 1024;
/// Maximum allowed handshake message bytes.
const MAX_HANDSHAKE_LEN: usize = 256;
/// Maximum unencrypted pairing-only frame size (prevents 2 MiB unauth allocation DoS).
pub const MAX_PAIRING_FRAME_BYTES: usize = 16 * 1024;
/// Timeout for Noise TCP handshake completion.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Candidate pinned peer credentials supplied to the TCP server for authentication.
pub struct PinnedPeerAuth {
    pub peer_id: String,
    pub public_key: [u8; X25519_KEY_LEN],
    pub psk: [u8; PSK_LEN],
}

/// Authenticated, encrypted bidirectional TCP channel for `ControlMessage`.
pub struct SecureTcpChannel<S> {
    stream: S,
    transport: TransportState,
    remote_peer_id: String,
}

impl<S> SecureTcpChannel<S> {
    pub fn remote_peer_id(&self) -> &str {
        &self.remote_peer_id
    }
}

async fn write_u16_frame<W: AsyncWrite + Unpin>(w: &mut W, bytes: &[u8]) -> Result<(), NetError> {
    let len = u16::try_from(bytes.len()).map_err(|_| NetError::FrameTooLarge(bytes.len()))?;
    w.write_all(&len.to_le_bytes()).await?;
    w.write_all(bytes).await?;
    w.flush().await?;
    Ok(())
}

async fn read_u16_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    max_len: usize,
) -> Result<Vec<u8>, NetError> {
    let mut len_buf = [0u8; 2];
    match r.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Err(NetError::Closed),
        Err(err) => return Err(NetError::Io(err)),
    }
    let len = u16::from_le_bytes(len_buf) as usize;
    if len == 0 || len > max_len {
        return Err(NetError::FrameTooLarge(len));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Initiator side of a mutually-authenticated Noise_IKpsk2 TCP handshake.
pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    local_private: &[u8; X25519_KEY_LEN],
    remote_public: &[u8; X25519_KEY_LEN],
    remote_peer_id: String,
    psk: &[u8; PSK_LEN],
) -> Result<SecureTcpChannel<S>, NetError> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        // Send channel marker so server routes directly to Noise responder.
        stream.write_all(&[TAG_SECURE_NOISE]).await?;

        let params = NOISE_PATTERN
            .parse()
            .map_err(|_| NetError::Io(std::io::Error::other("bad noise pattern")))?;
        let mut hs = Builder::new(params)
            .local_private_key(local_private)
            .map_err(|_| NetError::Io(std::io::Error::other("bad local key")))?
            .remote_public_key(remote_public)
            .map_err(|_| NetError::Io(std::io::Error::other("bad remote key")))?
            .psk(2, psk)
            .map_err(|_| NetError::Io(std::io::Error::other("bad psk")))?
            .build_initiator()
            .map_err(|_| NetError::Io(std::io::Error::other("noise init failed")))?;

        let mut msg1 = [0u8; MAX_HANDSHAKE_LEN];
        let n1 = hs
            .write_message(&[], &mut msg1)
            .map_err(|_| NetError::Io(std::io::Error::other("noise write msg1 failed")))?;
        write_u16_frame(&mut stream, &msg1[..n1]).await?;
        msg1.zeroize();

        let msg2 = read_u16_frame(&mut stream, MAX_HANDSHAKE_LEN).await?;
        let mut discard = [0u8; 64];
        hs.read_message(&msg2, &mut discard).map_err(|_| {
            NetError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "noise tcp handshake rejected by peer",
            ))
        })?;
        discard.zeroize();

        let transport = hs
            .into_transport_mode()
            .map_err(|_| NetError::Io(std::io::Error::other("noise transport failed")))?;
        Ok(SecureTcpChannel {
            stream,
            transport,
            remote_peer_id,
        })
    })
    .await
    .map_err(|_| NetError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "noise tcp handshake timed out")))?
}

/// Responder side of a mutually-authenticated Noise_IKpsk2 TCP handshake (called AFTER
/// reading `TAG_SECURE_NOISE`). Matches the initiator cryptographically against `peers`.
pub async fn server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    local_private: &[u8; X25519_KEY_LEN],
    peers: &[PinnedPeerAuth],
) -> Result<SecureTcpChannel<S>, NetError> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let msg1 = read_u16_frame(&mut stream, MAX_HANDSHAKE_LEN).await?;
        let mut matched: Option<(String, snow::HandshakeState)> = None;

        for peer in peers {
            let Ok(params) = NOISE_PATTERN.parse() else {
                continue;
            };
            let Ok(mut hs) = Builder::new(params)
                .local_private_key(local_private)
                .and_then(|b| b.psk(2, &peer.psk))
                .and_then(|b| b.build_responder())
            else {
                continue;
            };
            let mut discard = [0u8; 64];
            if hs.read_message(&msg1, &mut discard).is_ok() {
                discard.zeroize();
                let key_ok = hs
                    .get_remote_static()
                    .is_some_and(|s| s.len() == X25519_KEY_LEN && constant_time_eq(s, &peer.public_key));
                if key_ok {
                    matched = Some((peer.peer_id.clone(), hs));
                    break;
                }
            }
            discard.zeroize();
        }

        let Some((remote_peer_id, mut hs)) = matched else {
            return Err(NetError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "unauthenticated TCP Noise client rejected",
            )));
        };

        let mut msg2 = [0u8; MAX_HANDSHAKE_LEN];
        let n2 = hs
            .write_message(&[], &mut msg2)
            .map_err(|_| NetError::Io(std::io::Error::other("noise write msg2 failed")))?;
        write_u16_frame(&mut stream, &msg2[..n2]).await?;
        msg2.zeroize();

        let transport = hs
            .into_transport_mode()
            .map_err(|_| NetError::Io(std::io::Error::other("noise transport failed")))?;
        Ok(SecureTcpChannel {
            stream,
            transport,
            remote_peer_id,
        })
    })
    .await
    .map_err(|_| NetError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "noise tcp handshake timed out")))?
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl<S: AsyncRead + AsyncWrite + Unpin> SecureTcpChannel<S> {
    /// Encrypts and writes one `ControlMessage` in `<= 60 KiB` Noise AEAD chunks,
    /// zeroizing plaintext immediately afterward.
    pub async fn send_msg(&mut self, msg: &ControlMessage) -> Result<(), NetError> {
        if let ControlMessage::ClipboardText { text, .. } = msg
            && text.len() > MAX_CLIPBOARD_BYTES
        {
            return Err(NetError::FrameTooLarge(text.len()));
        }
        let mut plain = serde_json::to_vec(msg)?;
        if plain.len() > MAX_CONTROL_FRAME_BYTES {
            plain.zeroize();
            return Err(NetError::FrameTooLarge(plain.len()));
        }

        // Write 4-byte total plaintext length header encrypted as first Noise chunk
        // (actually prepend 4-byte length directly inside the chunked stream).
        let total_len = plain.len() as u32;
        let mut stream_buf = Vec::with_capacity(4 + plain.len());
        stream_buf.extend_from_slice(&total_len.to_le_bytes());
        stream_buf.extend_from_slice(&plain);
        plain.zeroize();

        let mut ct_buf = vec![0u8; MAX_NOISE_CHUNK_PLAIN + 16];
        let mut send_res = Ok(());
        for chunk in stream_buf.chunks(MAX_NOISE_CHUNK_PLAIN) {
            match self.transport.write_message(chunk, &mut ct_buf) {
                Ok(n) => {
                    if let Err(e) = write_u16_frame(&mut self.stream, &ct_buf[..n]).await {
                        send_res = Err(e);
                        break;
                    }
                }
                Err(_) => {
                    send_res = Err(NetError::Io(std::io::Error::other("noise seal failed")));
                    break;
                }
            }
        }
        stream_buf.zeroize();
        ct_buf.zeroize();
        send_res
    }

    /// Reads and decrypts one `ControlMessage`, zeroizing intermediate plaintext on drop/error.
    pub async fn recv_msg(&mut self) -> Result<ControlMessage, NetError> {
        let mut plain_acc: Vec<u8> = Vec::new();
        let mut expected_total: Option<usize> = None;
        let mut pt_buf = vec![0u8; MAX_NOISE_CHUNK_PLAIN];

        let res = loop {
            let ct = match read_u16_frame(&mut self.stream, MAX_NOISE_CHUNK_PLAIN + 16).await {
                Ok(c) => c,
                Err(e) => break Err(e),
            };
            let n = match self.transport.read_message(&ct, &mut pt_buf) {
                Ok(n) => n,
                Err(_) => {
                    break Err(NetError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "noise tcp authentication failed",
                    )));
                }
            };
            plain_acc.extend_from_slice(&pt_buf[..n]);

            if expected_total.is_none() && plain_acc.len() >= 4 {
                let len = u32::from_le_bytes([
                    plain_acc[0],
                    plain_acc[1],
                    plain_acc[2],
                    plain_acc[3],
                ]) as usize;
                if len == 0 || len > MAX_CONTROL_FRAME_BYTES {
                    break Err(NetError::FrameTooLarge(len));
                }
                expected_total = Some(len);
            }
            if let Some(total) = expected_total
                && plain_acc.len() >= 4 + total
            {
                let parsed = serde_json::from_slice::<ControlMessage>(&plain_acc[4..4 + total])
                    .map_err(NetError::from);
                break parsed;
            }
            if plain_acc.len() > MAX_CONTROL_FRAME_BYTES + 4 {
                break Err(NetError::FrameTooLarge(plain_acc.len()));
            }
        };

        pt_buf.zeroize();
        plain_acc.zeroize();

        let msg = res?;
        if let ControlMessage::ClipboardText { ref text, .. } = msg
            && text.len() > MAX_CLIPBOARD_BYTES
        {
            return Err(NetError::FrameTooLarge(text.len()));
        }
        Ok(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kvm_proto::noise::generate_static_keypair;

    fn arr32(s: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(s);
        out
    }

    #[tokio::test]
    async fn secure_tcp_authenticates_encrypts_and_rejects_wrong_psk() {
        let Ok(kp_i) = generate_static_keypair() else {
            return assert!(false, "kp_i");
        };
        let Ok(kp_r) = generate_static_keypair() else {
            return assert!(false, "kp_r");
        };
        let (i_priv, i_pub) = (arr32(&kp_i.private), arr32(&kp_i.public));
        let (r_priv, r_pub) = (arr32(&kp_r.private), arr32(&kp_r.public));
        let psk = [0x5Au8; PSK_LEN];

        let (client_io, mut server_io) = tokio::io::duplex(256 * 1024);
        let peers = vec![PinnedPeerAuth {
            peer_id: "peer-a".to_owned(),
            public_key: i_pub,
            psk,
        }];

        let client_fut = client_handshake(client_io, &i_priv, &r_pub, "peer-b".to_owned(), &psk);
        let server_fut = async {
            let mut tag = [0u8; 1];
            let _ = server_io.read_exact(&mut tag).await;
            assert_eq!(tag[0], TAG_SECURE_NOISE);
            server_handshake(server_io, &r_priv, &peers).await
        };

        let (c_res, s_res) = tokio::join!(client_fut, server_fut);
        let (Ok(mut c), Ok(mut s)) = (c_res, s_res) else {
            return assert!(false, "secure handshake failed");
        };
        assert_eq!(s.remote_peer_id(), "peer-a");

        // Send a multi-chunk (> 60 KiB) clipboard payload encrypted end-to-end.
        let big = "S".repeat(MAX_NOISE_CHUNK_PLAIN + 1234);
        let msg = ControlMessage::ClipboardText {
            peer_id: "peer-a".to_owned(),
            text: big.clone(),
        };
        let (send_r, recv_r) = tokio::join!(c.send_msg(&msg), s.recv_msg());
        assert!(send_r.is_ok());
        match recv_r {
            Ok(ControlMessage::ClipboardText { text, .. }) => assert_eq!(text, big),
            _ => assert!(false, "unexpected decrypted message"),
        }

        // Wrong PSK: in Noise_IKpsk2, PSK is mixed in msg2, so the client MUST reject msg2
        // and the server MUST fail to decrypt any message from the unauthenticated peer.
        let (bad_c, mut bad_s) = tokio::io::duplex(4096);
        let wrong_psk = [0xFFu8; PSK_LEN];
        let bad_c_fut = client_handshake(bad_c, &i_priv, &r_pub, "peer-b".to_owned(), &wrong_psk);
        let bad_s_fut = async {
            let mut tag = [0u8; 1];
            let _ = bad_s.read_exact(&mut tag).await;
            server_handshake(bad_s, &r_priv, &peers).await
        };
        let (bad_cr, bad_sr) = tokio::join!(bad_c_fut, bad_s_fut);
        assert!(bad_cr.is_err(), "client must reject wrong PSK in msg2");
        if let Ok(mut srv) = bad_sr {
            assert!(srv.recv_msg().await.is_err(), "server must not accept any frame");
        }

        // Wrong static key: server MUST reject msg1 immediately.
        let Ok(kp_evil) = generate_static_keypair() else {
            return assert!(false, "kp_evil");
        };
        let e_priv = arr32(&kp_evil.private);
        let (ev_c, mut ev_s) = tokio::io::duplex(4096);
        let ev_c_fut = client_handshake(ev_c, &e_priv, &r_pub, "peer-b".to_owned(), &psk);
        let ev_s_fut = async {
            let mut tag = [0u8; 1];
            let _ = ev_s.read_exact(&mut tag).await;
            server_handshake(ev_s, &r_priv, &peers).await
        };
        let (_, ev_sr) = tokio::join!(ev_c_fut, ev_s_fut);
        assert!(ev_sr.is_err(), "server must reject unknown static key in msg1");
    }

    #[tokio::test]
    async fn secure_tcp_log_sync_round_trip() {
        let kp_i = generate_static_keypair().expect("kp_i");
        let kp_r = generate_static_keypair().expect("kp_r");
        let (i_priv, i_pub) = (arr32(&kp_i.private), arr32(&kp_i.public));
        let (r_priv, r_pub) = (arr32(&kp_r.private), arr32(&kp_r.public));
        let psk = [0x33u8; PSK_LEN];
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let peers = vec![PinnedPeerAuth {
            peer_id: "win-peer".to_owned(),
            public_key: i_pub,
            psk,
        }];
        let c_fut = client_handshake(client_io, &i_priv, &r_pub, "lin-peer".to_owned(), &psk);
        let s_fut = async {
            let mut tag = [0u8; 1];
            let _ = server_io.read_exact(&mut tag).await;
            server_handshake(server_io, &r_priv, &peers).await
        };
        let (Ok(mut c), Ok(mut s)) = tokio::join!(c_fut, s_fut) else {
            return assert!(false, "handshake failed");
        };
        let entries = vec![kvm_proto::ipc::LogEntry {
            seq: 7,
            timestamp_ms: 12345,
            level: "DEBUG".to_owned(),
            target: "kvm_os::windows".to_owned(),
            message: "WH_MOUSE_LL step=synthetic-warp-matched".to_owned(),
            location: Some("windows.rs:860".to_owned()),
        }];
        let msg = ControlMessage::LogSync {
            peer_id: "win-peer".to_owned(),
            sender_name: "DESKTOP-WIN".to_owned(),
            entries: entries.clone(),
        };
        let (sr, rr) = tokio::join!(c.send_msg(&msg), s.recv_msg());
        assert!(sr.is_ok());
        match rr {
            Ok(ControlMessage::LogSync { sender_name, entries: got, .. }) => {
                assert_eq!(sender_name, "DESKTOP-WIN");
                assert_eq!(got, entries);
            }
            other => panic!("expected LogSync, got {other:?}"),
        }
    }
}
