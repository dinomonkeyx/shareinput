//! Split discovery:
//! 1. **Paired mode (default):** Opaque 36-byte BLAKE2s-128 HMAC UDP beacons rotated every
//!    30 seconds, invisible to unpaired observers on public Wi-Fi.
//! 2. **Pairing mode (opt-in):** `mdns-sd` announcement & browse under `_lankvm._udp.local.`
//!    active only while the user explicitly opens pairing.

use crate::NetError;
use kvm_proto::ipc::DiscoveredHost;
use kvm_proto::pairing::{build_paired_beacon, verify_paired_beacon, BEACON_KEY_LEN};
use kvm_proto::wire::BEACON_ACCEPTING_SESSIONS;
use kvm_proto::MDNS_SERVICE_TYPE;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, info, warn};
use zerocopy::IntoBytes;

/// Magic prefix for opt-in pairing-mode LAN UDP discovery packets (strictly distinct
/// from 36-byte opaque `PairedBeacon` packets).
const PAIR_DISCOVER_MAGIC: &[u8; 4] = b"SIPD";

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct PairDiscoverPacket {
    id: String,
    name: String,
    ip: u16, // input_port
    cp: u16, // control_port
}

/// Static identity metadata advertised strictly while pairing/accepting mode is enabled.
#[derive(Clone, Debug)]
pub struct LocalDiscoveryInfo {
    pub instance_id: String,
    pub display_name: String,
    pub input_port: u16,
    pub control_port: u16,
}

/// Best-effort lookup of the primary routable local IPv4 address (sends zero packets).
pub fn detect_local_lan_ipv4() -> Option<Ipv4Addr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.168.1.1:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified() => {
            Some(v4)
        }
        _ => None,
    }
}

#[derive(Clone, Debug)]
pub struct PairedBeaconPeer {
    pub peer_id: String,
    pub beacon_key: [u8; BEACON_KEY_LEN],
    pub last_address: Option<IpAddr>,
}

#[derive(Clone, Debug)]
pub struct BeaconSeenEvent {
    pub peer_id: String,
    pub address: IpAddr,
    pub input_port: u16,
    pub flags: u16,
}

fn unix_secs_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Runs the paired-peer UDP beacon broadcaster/listener on `discovery_port`, plus
/// opt-in pairing-mode LAN broadcast discovery (`SIPD`) so peers are found in <1 s even
/// when mDNS port 5353 is blocked or `/etc/hosts` maps hostname to `127.0.1.1`.
#[allow(clippy::too_many_arguments)]
pub async fn run_paired_beacon_loop(
    discovery_port: u16,
    local_input_port: u16,
    peers: Arc<RwLock<Vec<PairedBeaconPeer>>>,
    seen_tx: mpsc::Sender<BeaconSeenEvent>,
    local_info: LocalDiscoveryInfo,
    scanning_active: Arc<AtomicBool>,
    accepting_active: Arc<AtomicBool>,
    beacons_enabled: Arc<AtomicBool>,
    discovered_tx: mpsc::Sender<DiscoveredHost>,
) -> Result<(), NetError> {
    let bind = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, discovery_port));
    let sock = UdpSocket::bind(bind).await?;
    sock.set_broadcast(true)?;
    let sock = Arc::new(sock);

    let bcast_sock = Arc::clone(&sock);
    let bcast_peers = Arc::clone(&peers);
    let bcast_local = local_info.clone();
    let bcast_scanning = Arc::clone(&scanning_active);
    let bcast_beacons_enabled = Arc::clone(&beacons_enabled);
    let local_sipd_bytes: Option<Vec<u8>> = serde_json::to_vec(&PairDiscoverPacket {
        id: local_info.instance_id.clone(),
        name: local_info.display_name.clone(),
        ip: local_info.input_port,
        cp: local_info.control_port,
    })
    .ok()
    .map(|body| {
        let mut out = Vec::with_capacity(4 + body.len());
        out.extend_from_slice(PAIR_DISCOVER_MAGIC);
        out.extend_from_slice(&body);
        out
    });
    let reply_sipd_bytes = local_sipd_bytes.clone();

    // Track our own recently sent beacon nonces so subnet broadcasts looped back by the
    // OS kernel never overwrite a paired peer's IP with our own local IP address.
    let own_nonces: Arc<std::sync::Mutex<VecDeque<[u8; 8]>>> =
        Arc::new(std::sync::Mutex::new(VecDeque::with_capacity(64)));
    let own_nonces_tx = Arc::clone(&own_nonces);

    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        let bcast_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, discovery_port));
        let mut tick_count: u64 = 0;
        loop {
            interval.tick().await;
            tick_count = tick_count.wrapping_add(1);

            // Opt-in LAN discovery broadcast strictly while user is scanning.
            if bcast_scanning.load(Ordering::Acquire)
                && let Some(bytes) = local_sipd_bytes.as_deref()
            {
                if let Err(err) = bcast_sock.send_to(bytes, bcast_addr).await {
                    debug!(?err, "SIPD discovery broadcast failed");
                }
                // Also send to derived /24 broadcast (e.g. 192.168.1.255) for APs that drop 255.255.255.255.
                if let Some(ip) = detect_local_lan_ipv4() {
                    let o = ip.octets();
                    let sub_bcast = SocketAddr::V4(SocketAddrV4::new(
                        Ipv4Addr::new(o[0], o[1], o[2], 255),
                        discovery_port,
                    ));
                    if sub_bcast != bcast_addr {
                        let _ = bcast_sock.send_to(bytes, sub_bcast).await;
                    }
                }
            }

            // Paired HMAC beacons run every 2 s (only when enabled).
            if !bcast_beacons_enabled.load(Ordering::Acquire) || !tick_count.is_multiple_of(2) {
                continue;
            }
            let snapshot = bcast_peers.read().await.clone();
            if snapshot.is_empty() {
                continue;
            }
            let now = unix_secs_now();
            for peer in snapshot {
                let mut nonce = [0u8; 8];
                if getrandom::fill(&mut nonce).is_err() {
                    continue;
                }
                if let Ok(mut q) = own_nonces_tx.lock() {
                    if q.len() >= 64 {
                        q.pop_front();
                    }
                    q.push_back(nonce);
                }
                let pkt = build_paired_beacon(
                    &peer.beacon_key,
                    now,
                    local_input_port,
                    BEACON_ACCEPTING_SESSIONS,
                    nonce,
                );
                if let Err(err) = bcast_sock.send_to(pkt.as_bytes(), bcast_addr).await {
                    debug!(?err, "beacon broadcast send failed");
                }
                if let Some(IpAddr::V4(ip)) = peer.last_address {
                    let unicast_addr = SocketAddr::V4(SocketAddrV4::new(ip, discovery_port));
                    if let Err(err) = bcast_sock.send_to(pkt.as_bytes(), unicast_addr).await {
                        debug!(?err, %unicast_addr, "beacon unicast send failed");
                    }
                }
            }
        }
    });

    let _ = bcast_local;
    let mut buf = [0u8; 512];
    loop {
        let (n, src) = sock.recv_from(&mut buf).await?;

        // Pairing-mode / accepting-mode LAN discovery packet (`SIPD` + JSON).
        if n > 4 && &buf[..4] == PAIR_DISCOVER_MAGIC {
            let scanning = scanning_active.load(Ordering::Acquire);
            let accepting = accepting_active.load(Ordering::Acquire);
            if !scanning && !accepting {
                continue;
            }
            let Ok(pkt) = serde_json::from_slice::<PairDiscoverPacket>(&buf[4..n]) else {
                continue;
            };
            if pkt.id == local_info.instance_id || pkt.cp == 0 || pkt.ip == 0 {
                continue;
            }
            let src_ip = src.ip();
            if src_ip.is_loopback() || src_ip.is_unspecified() {
                continue;
            }
            if scanning {
                let safe_id = sanitize_display_text(&pkt.id, 64);
                let safe_name = sanitize_display_text(&pkt.name, 64);
                if safe_id.is_empty() {
                    continue;
                }
                let host = DiscoveredHost {
                    instance_name: safe_id,
                    display_name: if safe_name.is_empty() {
                        src_ip.to_string()
                    } else {
                        safe_name
                    },
                    address: src_ip.to_string(),
                    control_port: pkt.cp,
                    input_port: pkt.ip,
                };
                debug!(host = %host.display_name, addr = %host.address, "discovered shareinput PC via LAN broadcast");
                let _ = discovered_tx.send(host).await;
            }
            // Reply unicast if accepting connections so the scanner sees us immediately
            // even when only ONE side clicked "Scan LAN".
            if accepting
                && let Some(bytes) = reply_sipd_bytes.as_deref()
            {
                let _ = sock.send_to(bytes, src).await;
            }
            continue;
        }

        if n != 36 {
            continue;
        }
        let now = unix_secs_now();
        let snapshot = peers.read().await;
        for peer in snapshot.iter() {
            if let Some(beacon) = verify_paired_beacon(&peer.beacon_key, now, &buf[..n]) {
                let is_self = own_nonces
                    .lock()
                    .ok()
                    .is_some_and(|q| q.iter().any(|own| own == &beacon.nonce));
                if is_self {
                    break;
                }
                let _ = seen_tx
                    .send(BeaconSeenEvent {
                        peer_id: peer.peer_id.clone(),
                        address: src.ip(),
                        input_port: beacon.input_port.get(),
                        flags: beacon.flags.get(),
                    })
                    .await;
                break;
            }
        }
    }
}

/// Manages pairing-mode-only `mdns-sd` announcement and discovery.
pub struct PairingMdns {
    daemon: Option<ServiceDaemon>,
    service_fullname: Option<String>,
}

impl Default for PairingMdns {
    fn default() -> Self {
        Self::new()
    }
}

impl PairingMdns {
    pub fn new() -> Self {
        Self {
            daemon: None,
            service_fullname: None,
        }
    }

    pub fn is_active(&self) -> bool {
        self.daemon.is_some()
    }

    /// Starts advertising this host and browsing for peers in pairing mode.
    pub fn start(
        &mut self,
        display_name: &str,
        instance_id: &str,
        input_port: u16,
        control_port: u16,
        event_tx: mpsc::Sender<DiscoveredHost>,
    ) -> Result<(), NetError> {
        if self.daemon.is_some() {
            return Ok(());
        }
        let mdns = ServiceDaemon::new().map_err(|e| NetError::Mdns(e.to_string()))?;

        let host_label = sanitize_dns_label(display_name);
        let host_name = format!("{host_label}.local.");
        let mut props = HashMap::new();
        props.insert("name".to_owned(), display_name.to_owned());
        props.insert("input_port".to_owned(), input_port.to_string());
        props.insert("ver".to_owned(), "1".to_owned());

        let explicit_ip = detect_local_lan_ipv4().map(|ip| ip.to_string());
        let service_info = if let Some(ip_str) = explicit_ip.as_deref() {
            ServiceInfo::new(
                MDNS_SERVICE_TYPE,
                instance_id,
                &host_name,
                ip_str,
                control_port,
                props,
            )
            .map_err(|e| NetError::Mdns(e.to_string()))?
        } else {
            ServiceInfo::new(
                MDNS_SERVICE_TYPE,
                instance_id,
                &host_name,
                "",
                control_port,
                props,
            )
            .map_err(|e| NetError::Mdns(e.to_string()))?
            .enable_addr_auto()
        };

        let fullname = service_info.get_fullname().to_owned();
        mdns.register(service_info)
            .map_err(|e| NetError::Mdns(e.to_string()))?;

        let receiver = mdns
            .browse(MDNS_SERVICE_TYPE)
            .map_err(|e| NetError::Mdns(e.to_string()))?;

        let self_fullname = fullname.clone();
        std::thread::Builder::new()
            .name("kvm-mdns-browse".into())
            .spawn(move || {
                while let Ok(event) = receiver.recv() {
                    if let ServiceEvent::ServiceResolved(info) = event {
                        if info.get_fullname() == self_fullname {
                            continue;
                        }
                        // Filter out loopback (127.0.0.1 / 127.0.1.1 from /etc/hosts),
                        // unspecified (0.0.0.0), and link-local (169.254.x.x / fe80::)
                        // addresses so peers never try to connect to themselves.
                        let is_usable_lan_v4 = |a: &IpAddr| match a {
                            IpAddr::V4(v4) => {
                                !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified()
                            }
                            IpAddr::V6(_) => false,
                        };
                        let is_usable_lan_v6 = |a: &IpAddr| match a {
                            IpAddr::V6(v6) => {
                                !v6.is_loopback()
                                    && !v6.is_unspecified()
                                    && (v6.segments()[0] & 0xffc0) != 0xfe80
                            }
                            IpAddr::V4(_) => false,
                        };
                        let addrs = info.get_addresses();
                        let Some(ip) = addrs
                            .iter()
                            .map(|a| a.to_ip_addr())
                            .find(|a| is_usable_lan_v4(a))
                            .or_else(|| {
                                addrs
                                    .iter()
                                    .map(|a| a.to_ip_addr())
                                    .find(|a| is_usable_lan_v6(a))
                            })
                        else {
                            warn!(
                                host = %info.get_fullname(),
                                ?addrs,
                                "ignored mDNS host with no routable LAN address"
                            );
                            continue;
                        };
                        let raw_name = info
                            .get_property_val_str("name")
                            .unwrap_or(info.get_fullname());
                        let name = sanitize_display_text(raw_name, 64);
                        let input_p = info
                            .get_property_val_str("input_port")
                            .and_then(|s| s.parse::<u16>().ok())
                            .filter(|&p| p > 0)
                            .unwrap_or(kvm_proto::DEFAULT_INPUT_UDP_PORT);
                        if info.get_port() == 0 {
                            continue;
                        }
                        let host = DiscoveredHost {
                            instance_name: sanitize_display_text(info.get_fullname(), 96),
                            display_name: if name.is_empty() {
                                ip.to_string()
                            } else {
                                name
                            },
                            address: ip.to_string(),
                            control_port: info.get_port(),
                            input_port: input_p,
                        };
                        info!(host = %host.display_name, addr = %host.address, "discovered shareinput PC via mDNS");
                        if event_tx.blocking_send(host).is_err() {
                            break;
                        }
                    }
                }
            })
            .map_err(NetError::Io)?;

        info!("pairing-mode mDNS active ({fullname})");
        self.service_fullname = Some(fullname);
        self.daemon = Some(mdns);
        Ok(())
    }

    /// Stops pairing-mode mDNS immediately, unpublishing the service record.
    pub fn stop(&mut self) {
        if let Some(mdns) = self.daemon.take() {
            if let Some(fullname) = self.service_fullname.take()
                && let Err(err) = mdns.unregister(&fullname)
            {
                warn!(?err, "failed to unregister pairing mDNS service");
            }
            let _ = mdns.shutdown();
            info!("pairing-mode mDNS stopped");
        }
    }
}

impl Drop for PairingMdns {
    fn drop(&mut self) {
        self.stop();
    }
}

fn sanitize_display_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn sanitize_dns_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(32));
    for ch in raw.chars().take(32) {
        if ch.is_ascii_alphanumeric() || ch == '-' {
            out.push(ch.to_ascii_lowercase());
        } else if ch.is_whitespace() || ch == '_' {
            out.push('-');
        }
    }
    if out.is_empty() {
        "shareinput-host".to_owned()
    } else {
        out
    }
}
