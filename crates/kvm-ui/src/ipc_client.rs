//! Unprivileged `interprocess::local_socket` client talking to `kvm-daemon`
//! over named pipes (Windows) or Unix domain sockets (Linux).

use interprocess::local_socket::{
    tokio::prelude::*, tokio::Stream, GenericNamespaced, ToNsName,
};
use kvm_proto::ipc::{DaemonRequest, DaemonResponse, IPC_SOCKET_NAME};
use kvm_proto::MAX_CONTROL_FRAME_BYTES;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

/// Spawns a lightweight background Tokio worker thread that relays IPC requests to `kvm-daemon`
/// and pushes responses back to the `egui` UI thread without blocking frame rendering.
pub fn spawn_ipc_bridge() -> (
    mpsc::UnboundedSender<DaemonRequest>,
    std::sync::mpsc::Receiver<Result<DaemonResponse, String>>,
) {
    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<DaemonRequest>();
    let (resp_tx, resp_rx) = std::sync::mpsc::channel::<Result<DaemonResponse, String>>();

    std::thread::Builder::new()
        .name("kvm-ui-ipc".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                let _ = resp_tx.send(Err("failed to start IPC client runtime".to_owned()));
                return;
            };

            rt.block_on(async move {
                let mut stream: Option<Stream> = None;

                while let Some(req) = req_rx.recv().await {
                    if stream.is_none() {
                        stream = connect_daemon().await.ok();
                    }

                    let Some(s) = stream.as_mut() else {
                        let _ = resp_tx.send(Err("kvm-daemon is not running or unreachable".to_owned()));
                        continue;
                    };

                    match send_request(s, &req).await {
                        Ok(resp) => {
                            let _ = resp_tx.send(Ok(resp));
                        }
                        Err(err) => {
                            // Drop stale socket so next request reconnects automatically.
                            stream = None;
                            let _ = resp_tx.send(Err(err));
                        }
                    }
                }
            });
        })
        .ok();

    (req_tx, resp_rx)
}

async fn connect_daemon() -> Result<Stream, String> {
    let name = IPC_SOCKET_NAME
        .to_ns_name::<GenericNamespaced>()
        .map_err(|e| e.to_string())?;
    Stream::connect(name).await.map_err(|e| e.to_string())
}

async fn send_request(stream: &mut Stream, req: &DaemonRequest) -> Result<DaemonResponse, String> {
    let payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    if payload.len() > MAX_CONTROL_FRAME_BYTES {
        return Err("IPC request exceeds maximum frame size".to_owned());
    }
    let len = (payload.len() as u32).to_le_bytes();
    stream.write_all(&len).await.map_err(|e| e.to_string())?;
    stream.write_all(&payload).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| e.to_string())?;
    let resp_len = u32::from_le_bytes(len_buf) as usize;
    if resp_len == 0 || resp_len > MAX_CONTROL_FRAME_BYTES {
        return Err(format!("invalid IPC response length: {resp_len}"));
    }
    let mut buf = vec![0u8; resp_len];
    stream.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
    serde_json::from_slice(&buf).map_err(|e| e.to_string())
}
