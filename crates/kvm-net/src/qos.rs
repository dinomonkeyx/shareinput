//! Platform socket QoS tuning for the hot-path UDP input socket.
//!
//! * **RFC 9956 NQB + L4S ECN:** Marks UDP `24810` with DSCP 45 (NQB) + `ECT(1)` (`0xB5`),
//!   with automatic downgrade to `0xB4` (`Not-ECT`) on ECN blackholes.
//! * **Linux / Unix:** Sets `IP_TOS`/`IPV6_TCLASS`, `IP_RECVTOS`/`IPV6_RECVTCLASS`,
//!   `SO_PRIORITY = 5` (`AC_VI`, avoiding `AC_VO` A-MPDU starvation), `SO_TIMESTAMPNS`,
//!   and bounded `SO_BUSY_POLL` (50 µs).
//! * **Windows:** Sets IP DSCP/TOS hint where supported and exposes qWave (`QOSTrafficTypeVoice`).

use socket2::Socket;
use std::io;
use tracing::debug;

/// RFC 9956 Non-Queue-Building PHB (DSCP 45).
pub const DSCP_NQB: u8 = 45;
/// ECN Not-ECT codepoint.
pub const ECN_NOT_ECT: u8 = 0b00;
/// ECN Capable Transport (1) for L4S low-latency queuing.
pub const ECN_ECT1: u8 = 0b01;
/// ECN Congestion Experienced mark.
pub const ECN_CE: u8 = 0b11;

/// `IP_TOS` value for DSCP 45 (NQB) + `ECT(1)` = `0xB5`.
pub const TOS_NQB_ECT1: u32 = ((DSCP_NQB << 2) | ECN_ECT1) as u32;
/// `IP_TOS` fallback value for DSCP 45 (NQB) + `Not-ECT` = `0xB4`.
pub const TOS_NQB_ONLY: u32 = ((DSCP_NQB << 2) | ECN_NOT_ECT) as u32;
/// Legacy Differentiated Services Expedited Forwarding (`DSCP 46 = 0xB8`).
pub const DSCP_EF_TOS: u32 = 0xB8;
/// Bounded Linux busy-poll interval in microseconds (within the 30-80 µs target budget).
pub const DEFAULT_BUSY_POLL_US: u32 = 50;
/// Linux `SO_PRIORITY = 5` (`AC_VI`) aligns with RFC 9956 / RFC 8325 and avoids `AC_VO`
/// disabling A-MPDU aggregation on 1000–4000 Hz mouse streams.
pub const LINUX_SO_PRIORITY_NQB: u32 = 5;

/// Best-effort check whether the active route to the LAN/peer uses Wi-Fi (IEEE 802.11).
/// * **Linux:** Inspects the kernel routing table (`/proc/net/route`) for the default/active
///   route interface (ignoring virtual `docker0`/`virbr0`/`tailscale0` bridges!) and checks
///   `/sys/class/net/<iface>/wireless`.
/// * **Windows:** Calls Win32 `GetBestInterface` + `GetIfEntry` (`iphlpapi.dll`) directly —
///   zero subprocesses, zero Windows 11 Location-permission dependency, zero false positives
///   from Hyper-V/WSL/VPN virtual adapters, and locale-independent!
pub fn is_wireless_route() -> bool {
    is_wireless_route_to(None)
}

/// Route-aware Wi-Fi detection targeting `peer_ip` (falls back to default LAN route).
pub fn is_wireless_route_to(peer_ip: Option<std::net::IpAddr>) -> bool {
    #[cfg(target_os = "linux")]
    {
        // 1. Check actual route interface via /proc/net/route (preferred; ignores docker/VPN).
        if let Ok(route_txt) = std::fs::read_to_string("/proc/net/route") {
            let mut default_iface: Option<String> = None;
            let mut peer_iface: Option<String> = None;
            let target_octets = match peer_ip {
                Some(std::net::IpAddr::V4(v4)) => Some(u32::from_le_bytes(v4.octets())),
                _ => None,
            };
            let mut best_mask_bits = 0u32;

            for line in route_txt.lines().skip(1) {
                let mut cols = line.split_whitespace();
                let Some(iface) = cols.next() else { continue };
                let Some(dest_hex) = cols.next() else { continue };
                let _gw = cols.next();
                let Some(flags_hex) = cols.next() else { continue };
                let _refcnt = cols.next();
                let _use = cols.next();
                let _metric = cols.next();
                let Some(mask_hex) = cols.next() else { continue };

                let Ok(flags) = u32::from_str_radix(flags_hex, 16) else { continue };
                if (flags & 0x1) == 0 {
                    continue; // RTF_UP not set
                }
                let Ok(dest) = u32::from_str_radix(dest_hex, 16) else { continue };
                let Ok(mask) = u32::from_str_radix(mask_hex, 16) else { continue };

                if dest == 0 && mask == 0 {
                    if default_iface.is_none() {
                        default_iface = Some(iface.to_owned());
                    }
                } else if let Some(tgt) = target_octets
                    && (tgt & mask) == (dest & mask)
                {
                    let bits = mask.count_ones();
                    if bits > best_mask_bits {
                        best_mask_bits = bits;
                        peer_iface = Some(iface.to_owned());
                    }
                }
            }
            if let Some(iface) = peer_iface.or(default_iface) {
                let net_dir = std::path::Path::new("/sys/class/net").join(&iface);
                return net_dir.join("wireless").exists() || net_dir.join("phy80211").exists();
            }
        }

        // 2. Fallback: scan physical up interfaces only.
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            let mut has_wired_up = false;
            let mut has_wifi_up = false;
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name == "lo"
                    || name.starts_with("docker")
                    || name.starts_with("veth")
                    || name.starts_with("virbr")
                    || name.starts_with("br-")
                    || name.starts_with("tailscale")
                    || name.starts_with("wg")
                {
                    continue;
                }
                let oper = std::fs::read_to_string(entry.path().join("operstate"))
                    .unwrap_or_default();
                if oper.trim() != "up" {
                    continue;
                }
                if entry.path().join("wireless").exists() || entry.path().join("phy80211").exists() {
                    has_wifi_up = true;
                } else {
                    has_wired_up = true;
                }
            }
            return has_wifi_up && !has_wired_up;
        }
        false
    }
    #[cfg(windows)]
    {
        // Direct Win32 iphlpapi lookup — zero subprocesses, zero Location permission needed,
        // immune to Hyper-V / WSL / Tailscale / virtual Ethernet adapters!
        #[repr(C)]
        struct MibIfRow {
            wsz_name: [u16; 256],
            dw_index: u32,
            dw_type: u32,
            dw_mtu: u32,
            dw_speed: u32,
            dw_phys_addr_len: u32,
            b_phys_addr: [u8; 8],
            dw_admin_status: u32,
            dw_oper_status: u32,
            dw_last_change: u32,
            dw_in_octets: u32,
            dw_in_ucast_pkts: u32,
            dw_in_nucast_pkts: u32,
            dw_in_discards: u32,
            dw_in_errors: u32,
            dw_in_unknown_protos: u32,
            dw_out_octets: u32,
            dw_out_ucast_pkts: u32,
            dw_out_nucast_pkts: u32,
            dw_out_discards: u32,
            dw_out_errors: u32,
            dw_out_qlen: u32,
            dw_descr_len: u32,
            b_descr: [u8; 256],
        }
        #[link(name = "iphlpapi")]
        unsafe extern "system" {
            fn GetBestInterface(dw_dest_addr: u32, pdw_best_if_index: *mut u32) -> u32;
            fn GetIfEntry(p_if_row: *mut MibIfRow) -> u32;
        }
        const IF_TYPE_IEEE80211: u32 = 71;

        let dest_ip = match peer_ip {
            Some(std::net::IpAddr::V4(v4)) if !v4.is_loopback() && !v4.is_unspecified() => {
                u32::from_ne_bytes(v4.octets())
            }
            _ => {
                // Probe default route destination (1.1.1.1) to find the primary active NIC.
                u32::from_ne_bytes([1, 1, 1, 1])
            }
        };

        let mut if_index = 0u32;
        // Safety: valid local u32 pointer.
        if unsafe { GetBestInterface(dest_ip, &mut if_index) } == 0 && if_index != 0 {
            let mut row: MibIfRow = unsafe { core::mem::zeroed() };
            row.dw_index = if_index;
            if unsafe { GetIfEntry(&mut row) } == 0 {
                return row.dw_type == IF_TYPE_IEEE80211;
            }
        }
        false
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = peer_ip;
        false
    }
}

/// Applies best-effort low-latency QoS (RFC 9956 NQB + L4S ECN) and buffer sizing.
pub fn configure_hot_udp_socket(sock: &Socket, is_ipv6: bool) {
    configure_hot_udp_socket_with_ecn(sock, is_ipv6, true);
}

/// Applies hot-path UDP QoS with selectable `ECT(1)` (`0xB5`) or `Not-ECT` (`0xB4`).
pub fn configure_hot_udp_socket_with_ecn(sock: &Socket, is_ipv6: bool, use_ect1: bool) {
    // Modest buffers keep queueing delay tiny (avoiding bufferbloat for real-time input).
    if let Err(err) = sock.set_send_buffer_size(64 * 1024) {
        debug!(?err, "could not set UDP send buffer size");
    }
    if let Err(err) = sock.set_recv_buffer_size(128 * 1024) {
        debug!(?err, "could not set UDP recv buffer size");
    }

    #[cfg(unix)]
    apply_unix_qos(sock, is_ipv6, use_ect1);

    #[cfg(windows)]
    apply_windows_socket_hints(sock, is_ipv6, use_ect1);

    #[cfg(not(any(unix, windows)))]
    let _ = (is_ipv6, use_ect1);
}

#[cfg(unix)]
fn apply_unix_qos(sock: &Socket, is_ipv6: bool, use_ect1: bool) {
    use std::os::unix::io::AsRawFd;

    let fd = sock.as_raw_fd();
    let tos: libc::c_int = if use_ect1 { TOS_NQB_ECT1 } else { TOS_NQB_ONLY } as libc::c_int;
    let one: libc::c_int = 1;
    let level = if is_ipv6 {
        libc::IPPROTO_IPV6
    } else {
        libc::IPPROTO_IP
    };
    let opt = if is_ipv6 {
        libc::IPV6_TCLASS
    } else {
        libc::IP_TOS
    };
    // Safety: valid socket fd, pointer to initialized c_int with exact size.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            (&tos as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        debug!(err = %io::Error::last_os_error(), "RFC 9956 NQB DSCP setsockopt skipped");
    }

    #[cfg(target_os = "linux")]
    {
        let recv_opt = if is_ipv6 {
            libc::IPV6_RECVTCLASS
        } else {
            libc::IP_RECVTOS
        };
        let _ = unsafe {
            libc::setsockopt(
                fd,
                level,
                recv_opt,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        let _ = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_TIMESTAMPNS,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };

        let prio: libc::c_int = LINUX_SO_PRIORITY_NQB as libc::c_int;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PRIORITY,
                (&prio as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            debug!(err = %io::Error::last_os_error(), "SO_PRIORITY requires CAP_NET_ADMIN; continuing without it");
        }

        let busy_us: libc::c_int = DEFAULT_BUSY_POLL_US as libc::c_int;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BUSY_POLL,
                (&busy_us as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            debug!(err = %io::Error::last_os_error(), "SO_BUSY_POLL unavailable on this kernel/NIC");
        }
    }
    #[cfg(target_os = "macos")]
    {
        // Darwin `SO_NET_SERVICE_TYPE` = `NET_SERVICE_TYPE_VI` (6 = WMM AC_VI interactive,
        // matching RFC 9956 NQB while keeping A-MPDU aggregation active for high-rate mice).
        const SO_NET_SERVICE_TYPE: libc::c_int = 0x1116;
        const NET_SERVICE_TYPE_VI: libc::c_int = 6;
        let svc: libc::c_int = NET_SERVICE_TYPE_VI;
        let _ = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                SO_NET_SERVICE_TYPE,
                (&svc as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
    }
    #[cfg(not(target_os = "linux"))]
    let _ = one;
}

/// RFC 8622 Lower-Effort PHB (DSCP 1 = `0x04`) for bulk clipboard TCP traffic so it yields
/// cleanly behind `UDP 24810` (`DSCP 45` NQB) on Wi-Fi/WMM and RFC 9956 queues.
pub const TOS_LOWER_EFFORT: u32 = 0x04;
/// Linux `SO_PRIORITY = 1` (`AC_BK` background queue) for bulk clipboard TCP transfers.
pub const LINUX_SO_PRIORITY_BACKGROUND: u32 = 1;

/// Disables Nagle's algorithm on TCP control sockets so pairing, `LayoutSync`,
/// and small control frames never stall behind delayed-ACK buffering.
pub fn configure_tcp_low_latency(stream: &tokio::net::TcpStream) {
    if let Err(err) = stream.set_nodelay(true) {
        debug!(?err, "could not enable TCP_NODELAY");
    }
}

/// Marks a bulk clipboard TCP stream with RFC 8622 Lower-Effort (`DSCP 1 / 0x04`) and
/// Linux `SO_PRIORITY = 1` (`AC_BK`) so bulk transfers never starve `UDP 24810` input frames.
pub fn configure_tcp_bulk_clipboard(stream: &tokio::net::TcpStream) {
    let _ = stream.set_nodelay(true);
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = stream.as_raw_fd();
        let tos: libc::c_int = TOS_LOWER_EFFORT as libc::c_int;
        let _ = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_TOS,
                (&tos as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        #[cfg(target_os = "linux")]
        {
            let prio: libc::c_int = LINUX_SO_PRIORITY_BACKGROUND as libc::c_int;
            let _ = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_PRIORITY,
                    (&prio as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
        }
    }
}

#[cfg(windows)]
fn apply_windows_socket_hints(sock: &Socket, is_ipv6: bool, use_ect1: bool) {
    // Windows modern QoS prefers qWave (`QOSAddSocketToFlow`) via `kvm-os`, while DSCP
    // TOS hints are applied best-effort for RFC 9956 NQB + L4S ECN (`0xB5` / `0xB4`).
    if !is_ipv6 {
        let tos = if use_ect1 { TOS_NQB_ECT1 } else { TOS_NQB_ONLY };
        if let Err(err) = sock.set_tos_v4(tos) {
            debug!(?err, "IP_TOS hint ignored on Windows (use qWave hook in kvm-os)");
        }
    }
    let _ = io::Error::last_os_error();
}
