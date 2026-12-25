//! Low-priority Tokio length-prefixed framed TCP control channel.
//!
//! Carries CPace pairing messages, capped clipboard sync text, and health/permission
//! announcements strictly isolated from the UDP input hot path.

use crate::NetError;
use kvm_proto::{MAX_CLIPBOARD_BYTES, MAX_CONTROL_FRAME_BYTES};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ControlMessage {
    /// Initiator -> Responder: starts CPace pairing exchange using shared 6-digit PIN.
    PairInit {
        session_id: String,
        sender_name: String,
        input_port: u16,
        static_pub_hex: String,
        cpace_share_hex: String,
    },
    /// Initiator -> Responder: PIN-less connection request (host verifies safety code & clicks Accept).
    PairRequest {
        session_id: String,
        sender_name: String,
        input_port: u16,
        static_pub_hex: String,
        ephemeral_share_hex: String,
    },
    /// Responder -> Initiator: returns responder CPace share and static public key.
    PairResp {
        session_id: String,
        responder_name: String,
        input_port: u16,
        static_pub_hex: String,
        cpace_share_hex: String,
    },
    /// Mutual confirmation after user verifies the 6-digit SAS code.
    PairSasConfirm {
        session_id: String,
        approved: bool,
    },
    /// Rejected pairing (wrong state, disabled pairing mode, or invalid PIN).
    PairReject {
        session_id: String,
        reason: String,
    },
    /// UTF-8 clipboard text transfer (strictly capped at `MAX_CLIPBOARD_BYTES`).
    ClipboardText {
        peer_id: String,
        text: String,
    },
    /// Isolated 3-tier chunked clipboard protocol message (`Offer` / `Request` / `Chunk` / `Cancel`).
    Clipboard {
        peer_id: String,
        msg: kvm_proto::clipboard::ClipboardMsg,
    },
    /// Synchronizes monitor placement (auto-mirrored on receiver) and screen dimensions.
    LayoutSync {
        peer_id: String,
        layout_x: f32,
        layout_y: f32,
        screen_width: u32,
        screen_height: u32,
        #[serde(default)]
        revision: u64,
    },
    /// Opt-in batch of local diagnostic log entries synced over mutually-authenticated Noise TCP.
    LogSync {
        peer_id: String,
        sender_name: String,
        entries: Vec<kvm_proto::ipc::LogEntry>,
    },
    /// Lightweight control-plane ping for health inspection.
    Ping {
        seq: u64,
    },
    Pong {
        seq: u64,
    },
}

/// Maximum byte size allowed for an unauthenticated pairing frame (`PairInit` / `PairRequest`).
/// Prevents unauthenticated LAN clients from triggering multi-megabyte allocations.
pub const MAX_PAIRING_FRAME_BYTES: usize = 16 * 1024;

/// Reads a single unauthenticated pairing frame strictly capped at `MAX_PAIRING_FRAME_BYTES`.
pub async fn read_pairing_message<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<ControlMessage, NetError> {
    read_json_frame_capped(reader, MAX_PAIRING_FRAME_BYTES).await
}

/// Reads a single length-prefixed JSON `ControlMessage`, enforcing `MAX_CONTROL_FRAME_BYTES`
/// and `MAX_CLIPBOARD_BYTES`.
pub async fn read_control_message<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<ControlMessage, NetError> {
    let msg: ControlMessage = read_json_frame(reader).await?;
    if let ControlMessage::ClipboardText { ref text, .. } = msg
        && text.len() > MAX_CLIPBOARD_BYTES
    {
        return Err(NetError::FrameTooLarge(text.len()));
    }
    Ok(msg)
}

/// Writes a single length-prefixed JSON `ControlMessage`.
pub async fn write_control_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &ControlMessage,
) -> Result<(), NetError> {
    if let ControlMessage::ClipboardText { text, .. } = msg
        && text.len() > MAX_CLIPBOARD_BYTES
    {
        return Err(NetError::FrameTooLarge(text.len()));
    }
    write_json_frame(writer, msg).await
}

/// Helper to read any length-prefixed UTF-8 JSON payload (used by IPC server & client).
pub async fn read_json_frame<R: AsyncRead + Unpin, T: serde::de::DeserializeOwned>(
    reader: &mut R,
) -> Result<T, NetError> {
    read_json_frame_capped(reader, MAX_CONTROL_FRAME_BYTES).await
}

/// Reads a length-prefixed UTF-8 JSON payload enforcing a caller-specified byte cap.
pub async fn read_json_frame_capped<R: AsyncRead + Unpin, T: serde::de::DeserializeOwned>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<T, NetError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Err(NetError::Closed),
        Err(err) => return Err(NetError::Io(err)),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > max_bytes {
        return Err(NetError::FrameTooLarge(len));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

/// Helper to write any length-prefixed UTF-8 JSON payload (used by IPC server & client).
pub async fn write_json_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), NetError> {
    let payload = serde_json::to_vec(value)?;
    if payload.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(NetError::FrameTooLarge(payload.len()));
    }
    let len_bytes = (payload.len() as u32).to_le_bytes();
    writer.write_all(&len_bytes).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn control_message_round_trip() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let msg = ControlMessage::ClipboardText {
            peer_id: "peer-1".to_owned(),
            text: "hello lan-kvm".to_owned(),
        };
        write_control_message(&mut a, &msg).await.expect("write");
        let got = read_control_message(&mut b).await.expect("read");
        match got {
            ControlMessage::ClipboardText { peer_id, text } => {
                assert_eq!(peer_id, "peer-1");
                assert_eq!(text, "hello lan-kvm");
            }
            _ => panic!("unexpected variant"),
        }
    }

    #[test]
    fn config_serde_backward_compat_and_daemon_requests_round_trip() {
        use kvm_proto::ipc::{ConnectionConfig, DaemonRequest};
        let legacy_json = r#"{"autoconnect_enabled":true}"#;
        let parsed: ConnectionConfig = serde_json::from_str(legacy_json).expect("legacy config");
        assert!(!parsed.sync_logs_enabled, "missing sync_logs_enabled must default false");

        let cfg = ConnectionConfig::default();
        assert!(!cfg.sync_logs_enabled);
        let reqs = [
            DaemonRequest::SetPaused { paused: true },
            DaemonRequest::ToggleScreenLock,
            DaemonRequest::ReleaseAllNow,
            DaemonRequest::SetPairingMode { enabled: true },
            DaemonRequest::SwitchToPeer { peer_id: "p1".to_owned() },
            DaemonRequest::SaveLogFile { path: Some("test.log".to_owned()) },
            DaemonRequest::UpdateConfig { config: cfg },
        ];
        for req in reqs {
            let enc = serde_json::to_vec(&req).expect("ser req");
            let _dec: DaemonRequest = serde_json::from_slice(&enc).expect("de req");
        }
    }
}
