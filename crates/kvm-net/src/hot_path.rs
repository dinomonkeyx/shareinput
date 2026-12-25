//! Dedicated non-async OS thread for zero-allocation UDP input transport.
//!
//! Uses `socket2` with bounded `rtrb` wait-free SPSC ring buffers and relative mouse delta
//! conflation so 1 kHz–8 kHz gaming mice remain smooth with minimal tail latency.

use crate::coalescer::AdaptiveCoalescer;
use crate::latency::LatencyHistogram;
use crate::qos;
use kvm_proto::noise::{open_transport_frame, seal_transport_frame};
use kvm_proto::replay::ReplayWindow;
use kvm_proto::wire::{
    FLAG_COALESCED, InnerFrame, KIND_MOUSE_REL, MSG_COOKIE_REPLY, MSG_HANDSHAKE_INIT,
    MSG_HANDSHAKE_RESP, MSG_TRANSPORT_DATA, MouseRelPayload,
};
use rtrb::{Consumer, Producer, RingBuffer};
use snow::StatelessTransportState;
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::mem::MaybeUninit;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tokio::sync::Notify;
use tracing::{debug, trace, warn};
use zerocopy::byteorder::little_endian::{I16, I32, U16};
use zerocopy::IntoBytes;

pub const RING_CAPACITY: usize = 1024;
/// Micro-sleep while an encrypted session is active and recently busy.
const ACTIVE_IDLE_SLEEP: Duration = Duration::from_micros(100);
/// Deeper sleep while a session exists but no input arrived recently (saves CPU/battery).
const SESSION_DEEP_IDLE_SLEEP: Duration = Duration::from_millis(1);
/// Sleep when no peer session is connected at all (near-zero idle CPU).
const NO_SESSION_IDLE_SLEEP: Duration = Duration::from_millis(4);
/// Number of empty polls to spin before yielding/sleeping briefly.
const SPIN_BUDGET_ITERS: u32 = 64;
/// Empty polls before stepping down from micro-sleep to 1 ms idle sleep.
const DEEP_IDLE_ITERS: u32 = 384;

/// Cache-line-aligned atomic mode state (`Local = 0`, `Remote = 1`, `Controlled = 2`).
#[repr(align(64))]
pub struct DaemonModeAtomic {
    inner: std::sync::atomic::AtomicU8,
}

impl Default for DaemonModeAtomic {
    fn default() -> Self {
        Self::new(0)
    }
}

impl DaemonModeAtomic {
    pub const fn new(val: u8) -> Self {
        Self {
            inner: std::sync::atomic::AtomicU8::new(val),
        }
    }

    #[inline]
    pub fn load(&self) -> u8 {
        self.inner.load(Ordering::Acquire)
    }

    #[inline]
    pub fn store(&self, val: u8) {
        self.inner.store(val, Ordering::Release);
    }
}

/// 64-byte aligned stack packet buffer for cache-friendly hot-path UDP receives.
#[repr(align(64))]
struct AlignedRecvBuf([MaybeUninit<u8>; 256]);

/// Lock-free hot-path telemetry counters & histograms sampled by the control plane.
pub struct HotPathStats {
    pub tx_packets: AtomicU64,
    pub rx_packets: AtomicU64,
    pub dropped_packets: AtomicU64,
    pub coalesced_events: AtomicU64,
    pub last_rtt_us: AtomicU32,
    pub last_jitter_us: AtomicU32,
    pub coalescer_us: AtomicU32,
    pub wireless_link: AtomicBool,
    pub ecn_fallback: AtomicBool,
    pub ecn_ce_recent: AtomicBool,
    pub histograms_enabled: AtomicBool,
    pub coalescing_enabled: AtomicBool,
    pub ecn_enabled: AtomicBool,
    pub last_input_tx_us: AtomicU64,
    pub clip_yield_events: AtomicU64,
    pub clip_dedup_dropped: AtomicU64,
    pub rtt_hist: LatencyHistogram,
    pub ring_to_send_hist: LatencyHistogram,
}

impl Default for HotPathStats {
    fn default() -> Self {
        Self {
            tx_packets: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
            dropped_packets: AtomicU64::new(0),
            coalesced_events: AtomicU64::new(0),
            last_rtt_us: AtomicU32::new(0),
            last_jitter_us: AtomicU32::new(0),
            coalescer_us: AtomicU32::new(0),
            wireless_link: AtomicBool::new(false),
            ecn_fallback: AtomicBool::new(false),
            ecn_ce_recent: AtomicBool::new(false),
            histograms_enabled: AtomicBool::new(true),
            coalescing_enabled: AtomicBool::new(true),
            ecn_enabled: AtomicBool::new(true),
            last_input_tx_us: AtomicU64::new(0),
            clip_yield_events: AtomicU64::new(0),
            clip_dedup_dropped: AtomicU64::new(0),
            rtt_hist: LatencyHistogram::default(),
            ring_to_send_hist: LatencyHistogram::default(),
        }
    }
}

impl HotPathStats {
    pub fn record_rtt(&self, rtt_us: u32) {
        if !self.histograms_enabled.load(Ordering::Relaxed) {
            self.last_rtt_us.store(rtt_us, Ordering::Relaxed);
            return;
        }
        self.rtt_hist.record(u64::from(rtt_us));
        let prev = self.last_rtt_us.swap(rtt_us, Ordering::Relaxed);
        if prev > 0 {
            let sample_diff = rtt_us.abs_diff(prev);
            let old_jitter = self.last_jitter_us.load(Ordering::Relaxed);
            // RFC 3550 smoothed jitter estimator: J += (|D| - J) / 16
            let new_jitter = old_jitter + (sample_diff.saturating_sub(old_jitter) / 16);
            self.last_jitter_us.store(new_jitter, Ordering::Relaxed);
        }
    }
}

/// Active encrypted session installed onto the hot-path UDP thread without locks.
pub struct ActiveHotSession {
    pub peer_addr: SocketAddr,
    pub remote_idx: u32,
    pub local_idx: u32,
    pub transport: StatelessTransportState,
}

/// Per-session state owned exclusively by the hot-path UDP thread (supports N simultaneous PCs).
struct SessionSlot {
    active: ActiveHotSession,
    replay: ReplayWindow,
    tx_nonce: u64,
}

/// Inbound decrypted frame tagged with its exact source session `local_idx` so the
/// daemon can attribute heartbeats, epochs, timeouts, and permissions strictly per peer.
#[derive(Clone, Copy, Debug)]
pub struct InboundFrame {
    pub from_local_idx: u32,
    pub frame: InnerFrame,
}

/// Commands delivered from the Tokio control plane to the hot-path UDP thread.
pub enum HotPathCommand {
    /// Installs or replaces a session for a peer (keeps all other connected peers live).
    InstallSession(ActiveHotSession),
    /// Removes a single peer session by socket address.
    RemoveSession {
        peer_addr: SocketAddr,
    },
    /// Removes a single peer session by its unique `local_idx`.
    RemoveSessionByIdx {
        local_idx: u32,
    },
    /// Selects which connected peer receives outbound input frames from the SPSC ring.
    SetActiveTarget {
        peer_addr: SocketAddr,
    },
    /// Sends a single frame strictly to one peer's session slot (no cross-peer bleed).
    SendTargetedFrame {
        peer_addr: SocketAddr,
        frame: InnerFrame,
    },
    /// Broadcasts a heartbeat frame to every connected peer session.
    BroadcastHeartbeat(InnerFrame),
    /// Dynamically toggles latency-affecting runtime knobs without restarting.
    SetRuntimeTuning {
        histograms_enabled: bool,
        coalescing_enabled: bool,
        ecn_enabled: bool,
    },
    /// Applies a new requested `OperatingMode` (`Standard`/`Kernel`) live on the worker thread.
    SetOperatingMode(kvm_proto::ipc::OperatingMode),
    /// Clears all sessions (used on pause/shutdown).
    ClearSession,
    SendRawHandshake {
        to: SocketAddr,
        bytes: Vec<u8>,
    },
}

/// Raw handshake/cookie packets routed from the UDP thread back to the Tokio control plane.
#[derive(Debug)]
pub struct RawControlPacket {
    pub from: SocketAddr,
    pub msg_type: u8,
    pub bytes: [u8; 256],
    pub len: usize,
}

/// Handle for waking the hot-path UDP thread immediately when new outbound frames arrive.
/// Uses an atomic flag so active streaming incurs zero `unpark` syscalls.
#[derive(Clone)]
pub struct HotPathWaker {
    thread: thread::Thread,
    parked: Arc<AtomicBool>,
}

impl HotPathWaker {
    #[inline]
    pub fn wake(&self) {
        std::sync::atomic::fence(Ordering::SeqCst);
        if self.parked.load(Ordering::Relaxed) {
            self.thread.unpark();
        }
    }
}

pub struct HotPathHandle {
    pub thread: JoinHandle<()>,
    pub bound_addr: SocketAddr,
    pub cmd_tx: Sender<HotPathCommand>,
    pub stats: Arc<HotPathStats>,
    pub running: Arc<AtomicBool>,
    pub parked: Arc<AtomicBool>,
}

impl HotPathHandle {
    /// Returns a lightweight cloneable waker for low-latency producer->UDP signaling.
    pub fn waker(&self) -> HotPathWaker {
        HotPathWaker {
            thread: self.thread.thread().clone(),
            parked: Arc::clone(&self.parked),
        }
    }
}

pub type InputRingPair = (Producer<InnerFrame>, Consumer<InnerFrame>);
pub type InboundRingPair = (Producer<InboundFrame>, Consumer<InboundFrame>);

pub fn create_input_rings() -> (InputRingPair, InboundRingPair) {
    (RingBuffer::new(RING_CAPACITY), RingBuffer::new(RING_CAPACITY))
}

/// Spawns the dedicated hot-path UDP worker thread.
/// `inbound_notify` is signaled immediately whenever an authenticated frame or handshake
/// packet arrives so the control/injection loop wakes with sub-100 µs latency (no polling).
pub fn spawn_udp_worker(
    bind_addr: SocketAddr,
    tx_rx: Consumer<InnerFrame>,
    inbound_tx: Producer<InboundFrame>,
    handshake_rx_tx: Sender<RawControlPacket>,
    inbound_notify: Arc<Notify>,
    running: Arc<AtomicBool>,
    stats: Arc<HotPathStats>,
) -> io::Result<HotPathHandle> {
    spawn_udp_worker_tuned(
        bind_addr,
        tx_rx,
        inbound_tx,
        handshake_rx_tx,
        inbound_notify,
        running,
        stats,
        None,
    )
}

/// Spawns the hot-path UDP worker with an optional OS tuning callback invoked directly on
/// the worker thread (applies `MMCSS`/`TimeCrit`/`1ms` on Windows, `SCHED_RR`/`nice`/`pin`
/// on Linux, `QOS_CLASS_USER_INTERACTIVE` on macOS) receiving the raw socket handle.
#[allow(clippy::too_many_arguments)]
pub fn spawn_udp_worker_tuned(
    bind_addr: SocketAddr,
    tx_rx: Consumer<InnerFrame>,
    inbound_tx: Producer<InboundFrame>,
    handshake_rx_tx: Sender<RawControlPacket>,
    inbound_notify: Arc<Notify>,
    running: Arc<AtomicBool>,
    stats: Arc<HotPathStats>,
    on_worker_start: Option<Box<dyn FnOnce(isize) + Send + 'static>>,
) -> io::Result<HotPathHandle> {
    spawn_udp_worker_with_mode(
        bind_addr,
        tx_rx,
        inbound_tx,
        handshake_rx_tx,
        inbound_notify,
        running,
        stats,
        on_worker_start,
        None,
    )
}

/// Spawns the hot-path UDP worker with both startup tuning and a live mode-change callback
/// executed directly on the `kvm-hot-udp` thread whenever `SetOperatingMode` arrives.
#[allow(clippy::too_many_arguments)]
pub fn spawn_udp_worker_with_mode(
    bind_addr: SocketAddr,
    tx_rx: Consumer<InnerFrame>,
    inbound_tx: Producer<InboundFrame>,
    handshake_rx_tx: Sender<RawControlPacket>,
    inbound_notify: Arc<Notify>,
    running: Arc<AtomicBool>,
    stats: Arc<HotPathStats>,
    on_worker_start: Option<Box<dyn FnOnce(isize) + Send + 'static>>,
    on_mode_change: Option<Box<dyn FnMut(kvm_proto::ipc::OperatingMode) + Send + 'static>>,
) -> io::Result<HotPathHandle> {
    let domain = if bind_addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    sock.bind(&bind_addr.into())?;
    let bound_addr = sock
        .local_addr()?
        .as_socket()
        .unwrap_or(bind_addr);

    #[cfg(unix)]
    let raw_handle = {
        use std::os::unix::io::AsRawFd;
        sock.as_raw_fd() as isize
    };
    #[cfg(windows)]
    let raw_handle = {
        use std::os::windows::io::AsRawSocket;
        sock.as_raw_socket() as isize
    };
    #[cfg(not(any(unix, windows)))]
    let raw_handle = 0isize;

    let is_wireless = qos::is_wireless_route();
    stats.wireless_link.store(is_wireless, Ordering::Relaxed);
    qos::configure_hot_udp_socket_with_ecn(&sock, bind_addr.is_ipv6(), true);

    let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<HotPathCommand>();
    let worker_running = Arc::clone(&running);
    let worker_stats = Arc::clone(&stats);
    let parked = Arc::new(AtomicBool::new(false));
    let worker_parked = Arc::clone(&parked);

    let thread = thread::Builder::new()
        .name("kvm-hot-udp".into())
        .spawn(move || {
            if let Some(tune) = on_worker_start {
                tune(raw_handle);
            }
            run_worker_loop(
                sock,
                bind_addr.is_ipv6(),
                tx_rx,
                inbound_tx,
                cmd_rx,
                handshake_rx_tx,
                inbound_notify,
                worker_running,
                worker_parked,
                worker_stats,
                on_mode_change,
            );
        })?;

    Ok(HotPathHandle {
        thread,
        bound_addr,
        cmd_tx,
        stats,
        running,
        parked,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_worker_loop(
    sock: Socket,
    is_ipv6: bool,
    mut tx_rx: Consumer<InnerFrame>,
    mut inbound_tx: Producer<InboundFrame>,
    cmd_rx: Receiver<HotPathCommand>,
    handshake_rx_tx: Sender<RawControlPacket>,
    inbound_notify: Arc<Notify>,
    running: Arc<AtomicBool>,
    parked: Arc<AtomicBool>,
    stats: Arc<HotPathStats>,
    mut on_mode_change: Option<Box<dyn FnMut(kvm_proto::ipc::OperatingMode) + Send + 'static>>,
) {
    let mut sessions: Vec<SessionSlot> = Vec::new();
    let mut active_target_local_idx: Option<u32> = None;
    let mut recv_buf = AlignedRecvBuf([MaybeUninit::uninit(); 256]);
    let mut idle_spins: u32 = 0;
    let mut pending_rel: Option<InnerFrame> = None;
    let mut coalescer = AdaptiveCoalescer::for_link(stats.wireless_link.load(Ordering::Relaxed));
    stats.coalescer_us.store(coalescer.current_us, Ordering::Relaxed);
    let mut last_rel_flush = std::time::Instant::now();
    let start_mono = std::time::Instant::now();

    while running.load(Ordering::Acquire) {
        let mut did_work = false;

        // 1. Drain control-plane commands without blocking.
        loop {
            match cmd_rx.try_recv() {
                Ok(HotPathCommand::InstallSession(new_sess)) => {
                    debug!(peer = %new_sess.peer_addr, local_idx = new_sess.local_idx, "installed hot-path session");
                    let new_local_idx = new_sess.local_idx;
                    let new_addr = new_sess.peer_addr;
                    sessions.retain(|s| s.active.peer_addr != new_addr && s.active.local_idx != new_local_idx);
                    sessions.push(SessionSlot {
                        active: new_sess,
                        replay: ReplayWindow::new(),
                        tx_nonce: 1,
                    });
                    if active_target_local_idx.is_none()
                        || !sessions.iter().any(|s| Some(s.active.local_idx) == active_target_local_idx)
                    {
                        active_target_local_idx = Some(new_local_idx);
                    }
                    did_work = true;
                }
                Ok(HotPathCommand::RemoveSession { peer_addr }) => {
                    debug!(peer = %peer_addr, "removing hot-path session");
                    sessions.retain(|s| s.active.peer_addr != peer_addr);
                    if !sessions.iter().any(|s| Some(s.active.local_idx) == active_target_local_idx) {
                        active_target_local_idx = sessions.first().map(|s| s.active.local_idx);
                        pending_rel = None;
                    }
                    did_work = true;
                }
                Ok(HotPathCommand::RemoveSessionByIdx { local_idx }) => {
                    debug!(local_idx, "removing hot-path session by local_idx");
                    sessions.retain(|s| s.active.local_idx != local_idx);
                    if active_target_local_idx == Some(local_idx) {
                        active_target_local_idx = sessions.first().map(|s| s.active.local_idx);
                        pending_rel = None;
                    }
                    did_work = true;
                }
                Ok(HotPathCommand::SetActiveTarget { peer_addr }) => {
                    if let Some(slot) = sessions.iter().find(|s| s.active.peer_addr == peer_addr) {
                        if active_target_local_idx != Some(slot.active.local_idx) {
                            debug!(peer = %peer_addr, local_idx = slot.active.local_idx, "switched active hot-path target");
                            active_target_local_idx = Some(slot.active.local_idx);
                            pending_rel = None;
                        }
                    }
                    did_work = true;
                }
                Ok(HotPathCommand::SendTargetedFrame { peer_addr, frame }) => {
                    if let Some(slot) = sessions.iter_mut().find(|s| s.active.peer_addr == peer_addr) {
                        if frame.kind == kvm_proto::wire::KIND_RELEASE_ALL
                            && active_target_local_idx == Some(slot.active.local_idx)
                        {
                            // Never allow a stale coalesced delta to leak after a targeted release.
                            pending_rel = None;
                        }
                        let _ = send_encrypted_slot(&sock, slot, &frame, &stats);
                    } else {
                        trace!(peer = %peer_addr, kind = frame.kind, "dropped targeted frame (no matching session)");
                    }
                    did_work = true;
                }
                Ok(HotPathCommand::BroadcastHeartbeat(hb)) => {
                    for slot in &mut sessions {
                        let _ = send_encrypted_slot(&sock, slot, &hb, &stats);
                    }
                    did_work = true;
                }
                Ok(HotPathCommand::SetRuntimeTuning {
                    histograms_enabled,
                    coalescing_enabled,
                    ecn_enabled,
                }) => {
                    debug!(histograms_enabled, coalescing_enabled, ecn_enabled, is_ipv6, "applying hot-path runtime tuning");
                    stats.histograms_enabled.store(histograms_enabled, Ordering::Relaxed);
                    stats.coalescing_enabled.store(coalescing_enabled, Ordering::Relaxed);
                    let prev_ecn = stats.ecn_enabled.swap(ecn_enabled, Ordering::Relaxed);
                    if prev_ecn != ecn_enabled {
                        qos::configure_hot_udp_socket_with_ecn(&sock, is_ipv6, ecn_enabled);
                    }
                    if !coalescing_enabled {
                        coalescer.current_us = 0;
                        stats.coalescer_us.store(0, Ordering::Relaxed);
                    }
                    did_work = true;
                }
                Ok(HotPathCommand::SetOperatingMode(mode)) => {
                    debug!(requested = ?mode, "received SetOperatingMode on kvm-hot-udp thread");
                    if let Some(cb) = on_mode_change.as_mut() {
                        cb(mode);
                    }
                    did_work = true;
                }
                Ok(HotPathCommand::ClearSession) => {
                    debug!("cleared all hot-path sessions");
                    sessions.clear();
                    active_target_local_idx = None;
                    pending_rel = None;
                    did_work = true;
                }
                Ok(HotPathCommand::SendRawHandshake { to, bytes }) => {
                    if let Err(err) = sock.send_to(&bytes, &to.into())
                        && err.kind() != io::ErrorKind::WouldBlock
                    {
                        warn!(?err, %to, "failed to send raw handshake packet");
                    }
                    did_work = true;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    running.store(false, Ordering::Release);
                    return;
                }
            }
        }

        let coalescing_on = stats.coalescing_enabled.load(Ordering::Relaxed);

        // 2. Drain outbound input frames and coalesce consecutive MouseRel deltas (when enabled).
        while let Ok(frame) = tx_rx.pop() {
            did_work = true;
            if frame.kind == KIND_MOUSE_REL && coalescing_on && coalescer.current_us > 0 {
                pending_rel = Some(match pending_rel.take() {
                    None => frame,
                    Some(mut acc) => {
                        coalesce_mouse_rel(&mut acc, &frame);
                        stats.coalesced_events.fetch_add(1, Ordering::Relaxed);
                        acc
                    }
                });
            } else {
                // Preserve ordering: flush any coalesced mouse delta before clicks/keys.
                if let Some(rel) = pending_rel.take() {
                    if let Some(slot) = sessions
                        .iter_mut()
                        .find(|s| Some(s.active.local_idx) == active_target_local_idx)
                        && send_encrypted_slot(&sock, slot, &rel, &stats)
                    {
                        stats.last_input_tx_us.store(
                            start_mono.elapsed().as_micros() as u64,
                            Ordering::Relaxed,
                        );
                    }
                }
                if let Some(slot) = sessions
                    .iter_mut()
                    .find(|s| Some(s.active.local_idx) == active_target_local_idx)
                {
                    if send_encrypted_slot(&sock, slot, &frame, &stats)
                        && frame.kind != kvm_proto::wire::KIND_HEARTBEAT
                    {
                        stats.last_input_tx_us.store(
                            start_mono.elapsed().as_micros() as u64,
                            Ordering::Relaxed,
                        );
                    }
                } else {
                    trace!(
                        kind = frame.kind,
                        active_target = ?active_target_local_idx,
                        sessions = sessions.len(),
                        "dropped outbound frame (no matching active session slot)"
                    );
                    record_drop(&stats);
                }
            }
        }

        // Flush pending coalesced mouse delta immediately when coalescing is disabled or window elapsed.
        if pending_rel.is_some()
            && (!coalescing_on
                || coalescer.current_us == 0
                || last_rel_flush.elapsed() >= Duration::from_micros(u64::from(coalescer.current_us)))
            && let Some(rel) = pending_rel.take()
        {
            if let Some(slot) = sessions
                .iter_mut()
                .find(|s| Some(s.active.local_idx) == active_target_local_idx)
                && send_encrypted_slot(&sock, slot, &rel, &stats)
            {
                stats.last_input_tx_us.store(
                    start_mono.elapsed().as_micros() as u64,
                    Ordering::Relaxed,
                );
            }
            last_rel_flush = std::time::Instant::now();
        }

        // Periodic L4S coalescer decay tick.
        if coalescing_on {
            coalescer.on_peer_feedback(0, start_mono.elapsed().as_micros() as u64);
            stats.coalescer_us.store(coalescer.current_us, Ordering::Relaxed);
        } else {
            stats.coalescer_us.store(0, Ordering::Relaxed);
        }

        // 3. Non-blocking receive drain (bounded to avoid starving outbound sends).
        let mut notify_inbound = false;
        for _ in 0..32 {
            match sock.recv_from(&mut recv_buf.0) {
                Ok((n, src)) => {
                    did_work = true;
                    if !(4..=256).contains(&n) {
                        stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    // Safety: `socket2::Socket::recv_from` initialized the first `n` bytes.
                    let packet = unsafe {
                        std::slice::from_raw_parts(recv_buf.0.as_ptr().cast::<u8>(), n)
                    };
                    let Some(peer_addr) = src.as_socket() else {
                        stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    match packet[0] {
                        MSG_TRANSPORT_DATA => {
                            if sessions.is_empty() || packet.len() < 8 {
                                stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            let rx_idx = u32::from_le_bytes([
                                packet[4], packet[5], packet[6], packet[7],
                            ]);
                            let Some(slot) = sessions.iter_mut().find(|s| s.active.local_idx == rx_idx) else {
                                stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                                continue;
                            };
                            match open_transport_frame(&slot.active.transport, packet) {
                                Ok((_rx_idx, counter, inner)) => {
                                    if !slot.replay.check_and_record(counter) {
                                        trace!(peer = %peer_addr, counter, "dropped replayed transport frame");
                                        stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                                        continue;
                                    }
                                    stats.rx_packets.fetch_add(1, Ordering::Relaxed);
                                    let tagged = InboundFrame {
                                        from_local_idx: rx_idx,
                                        frame: inner,
                                    };
                                    if inbound_tx.push(tagged).is_err() {
                                        trace!(peer = %peer_addr, "dropped inbound frame (ring buffer full)");
                                        stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                                    } else {
                                        notify_inbound = true;
                                    }
                                }
                                Err(err) => {
                                    trace!(peer = %peer_addr, ?err, "dropped transport frame (auth/length failure)");
                                    stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        MSG_HANDSHAKE_INIT | MSG_HANDSHAKE_RESP | MSG_COOKIE_REPLY => {
                            let mut bytes = [0u8; 256];
                            bytes[..n].copy_from_slice(packet);
                            if handshake_rx_tx
                                .send(RawControlPacket {
                                    from: peer_addr,
                                    msg_type: packet[0],
                                    bytes,
                                    len: n,
                                })
                                .is_ok()
                            {
                                notify_inbound = true;
                            }
                        }
                        _ => {
                            stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => {
                    trace!(?err, "UDP recv_from transient error");
                    break;
                }
            }
        }
        // Single coalesced wake-up per batch eliminates up to 5 ms polling delay.
        if notify_inbound {
            inbound_notify.notify_one();
        }

        if did_work {
            idle_spins = 0;
        } else {
            idle_spins = idle_spins.saturating_add(1);
            let sleep_dur = if sessions.is_empty() {
                Some(NO_SESSION_IDLE_SLEEP)
            } else if idle_spins < SPIN_BUDGET_ITERS {
                std::hint::spin_loop();
                None
            } else if idle_spins < DEEP_IDLE_ITERS {
                Some(ACTIVE_IDLE_SLEEP)
            } else {
                Some(SESSION_DEEP_IDLE_SLEEP)
            };
            if let Some(dur) = sleep_dur {
                parked.store(true, Ordering::SeqCst);
                if tx_rx.is_empty() {
                    thread::park_timeout(dur);
                }
                parked.store(false, Ordering::Release);
            }
        }
    }
}

#[cold]
#[inline(never)]
fn record_drop(stats: &HotPathStats) {
    stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
}

fn send_encrypted_slot(
    sock: &Socket,
    slot: &mut SessionSlot,
    frame: &InnerFrame,
    stats: &HotPathStats,
) -> bool {
    let record_hist = stats.histograms_enabled.load(Ordering::Relaxed);
    let t0 = if record_hist {
        Some(std::time::Instant::now())
    } else {
        None
    };
    let nonce = slot.tx_nonce;
    match seal_transport_frame(&slot.active.transport, slot.active.remote_idx, nonce, frame) {
        Ok(pkt) => {
            slot.tx_nonce = nonce.wrapping_add(1);
            match sock.send_to(pkt.as_bytes(), &slot.active.peer_addr.into()) {
                Ok(_) => {
                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                    if let Some(start) = t0 {
                        stats.ring_to_send_hist.record(start.elapsed().as_micros() as u64);
                    }
                    true
                }
                Err(err) => {
                    if err.kind() != io::ErrorKind::WouldBlock {
                        trace!(?err, "UDP send_to failed");
                    }
                    record_drop(stats);
                    false
                }
            }
        }
        Err(_) => {
            record_drop(stats);
            false
        }
    }
}

/// Saturating accumulation of two `MouseRelPayload` frames inside `acc`.
fn coalesce_mouse_rel(acc: &mut InnerFrame, next: &InnerFrame) {
    let (Some(a), Some(b)) = (acc.as_mouse_rel(), next.as_mouse_rel()) else {
        return;
    };
    let merged = MouseRelPayload {
        dx: I32::new(a.dx.get().saturating_add(b.dx.get())),
        dy: I32::new(a.dy.get().saturating_add(b.dy.get())),
        wheel_x: I16::new(a.wheel_x.get().saturating_add(b.wheel_x.get())),
        wheel_y: I16::new(a.wheel_y.get().saturating_add(b.wheel_y.get())),
        sample_count: U16::new(a.sample_count.get().max(1).saturating_add(b.sample_count.get().max(1))),
        _pad: [0; 2],
    };
    acc.flags |= FLAG_COALESCED | next.flags;
    acc.timestamp_us = next.timestamp_us;
    acc.data.copy_from_slice(merged.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_relative_mouse_deltas() {
        let mut a = InnerFrame::mouse_rel(
            0,
            100,
            0,
            MouseRelPayload {
                dx: I32::new(3),
                dy: I32::new(-5),
                wheel_x: I16::new(0),
                wheel_y: I16::new(120),
                sample_count: U16::new(1),
                _pad: [0; 2],
            },
        );
        let b = InnerFrame::mouse_rel(
            0,
            200,
            0,
            MouseRelPayload {
                dx: I32::new(7),
                dy: I32::new(2),
                wheel_x: I16::new(0),
                wheel_y: I16::new(120),
                sample_count: U16::new(1),
                _pad: [0; 2],
            },
        );
        coalesce_mouse_rel(&mut a, &b);
        let merged = a.as_mouse_rel().expect("merged");
        assert_eq!(merged.dx.get(), 10);
        assert_eq!(merged.dy.get(), -3);
        assert_eq!(merged.wheel_y.get(), 240);
        assert_eq!(merged.sample_count.get(), 2);
        assert_ne!(a.flags & FLAG_COALESCED, 0);
        assert_eq!(a.timestamp_us.get(), 200);
    }
}
