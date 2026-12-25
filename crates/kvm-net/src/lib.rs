pub mod clipboard;
pub mod coalescer;
pub mod control;
pub mod discovery;
pub mod hot_path;
pub mod latency;
pub mod qos;
pub mod secure_tcp;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Proto(#[from] kvm_proto::ProtoError),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("mDNS error: {0}")]
    Mdns(String),
    #[error("frame exceeds maximum allowed size ({0} bytes)")]
    FrameTooLarge(usize),
    #[error("connection closed")]
    Closed,
}
