<p align="center">
  <img src="assets/shareinput.svg" alt="shareinput logo" width="96" height="96" />
</p>

# shareinput v1.0.0

[![GitHub](https://img.shields.io/badge/GitHub-dinomonkeyx%2Fshareinput-181717?logo=github&logoColor=white)](https://github.com/dinomonkeyx/shareinput)
[![Sponsor on GitHub](https://img.shields.io/badge/Sponsor-GitHub%20Sponsors-EA4AAA?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/dinomonkeyx)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20%7C%20Apache--2.0-blue.svg)](LICENSE)

**Author:** dinomonkeyx (Chiranjeeb Das)

Low-latency, encrypted LAN KVM written in Rust. Share your mouse, keyboard, and clipboard seamlessly across Windows, Linux, and macOS PCs on your local network as an expandable multi-screen layout.

> **Tested Platforms:** Only **Windows 11** and **CachyOS (Arch Linux, Wayland)** are currently tested. Other Windows, Linux, and macOS builds are provided/supported via CI but have not been hardware-verified yet.
>
> **Kernel Mode Status:** **In progress.** The current build uses pure user-space capture and injection with OS low-latency scheduling, priority, affinity, and QoS tuning. No kernel driver (`KMDF`/`Interception` or `/dev/uinput` injector) is shipped yet.

## Features

- **Multi-PC Expandable Layout:** Connect simultaneously to multiple paired PCs with independent `Noise_IKpsk2` sessions. Arrange screens on an expandable, scrollable, zoomable grid with one-click auto-arrange and automatic layout mirroring.
- **Exclusive Remote Redirection & Keyboard Routing:** While controlling a remote PC, local input redirects cleanly to that target without double-typing or double-clicking locally. Keyboard events strictly follow active mode (`LOCAL`, `REMOTE`, or `CONTROLLED`).
- **Windows Capture Hardening:** Center-anchored `WH_MOUSE_LL` + `WH_KEYBOARD_LL` with `MsgWaitForMultipleObjects` instant hook wakeup, `GetModuleHandleW` hook binding, same-IL focus handoff (`grab_capture_focus` / `restore_capture_focus`) so typing works immediately without pressing the Windows key, seam-parked `32x32` blank cursor overlay, `100 ms` warp-guard window against entry snapping/jitter, and `500 ms` auto-release watchdog.
- **Linux Wayland Native Support:** XDG `InputCapture` and `RemoteDesktop` portals with `reis` (`libei`), reverse-DNS portal app ID (`com.dinomonkeyx.shareinput`), exact `HeldKeysTracker` press/release deduplication, and `arboard` with native `wayland-data-control` (`wl-clipboard-rs`).
- **Bidirectional Clipboard Sync:**
  - Normalized UTF-8 line endings (`\r\n` on Windows, `\n` on Unix) with 256-bit `BLAKE2s` dedup across `A -> B -> A` copies.
  - Lock-free `GetClipboardSequenceNumber()` polling with `ClipboardOccupied` retries on Windows and native Wayland data control on Linux.
  - Normal push over Noise TCP (`24812`) with automatic `KIND_CLIPBOARD_NOTIFY` over Noise UDP (`24810`) triggering reverse Noise TCP pull if inbound TCP `24812` is blocked on either side.
- **High CPU & GPU Priority Mode:** Enabled by default with a quick toggle in Dashboard and Settings (`HIGH_PRIORITY_CLASS`, EcoQoS disabled, `1 ms` timer resolution, MMCSS `Games`, `THREAD_PRIORITY_TIME_CRITICAL`, WDDM GPU priority, and `wgpu::PowerPreference::HighPerformance` on Windows; `PR_SET_TIMERSLACK=1ns`, `nice`/`SCHED_RR`, and core pinning on Linux).
- **Single-Instance Protection:** Crash-safe named kernel mutex on Windows and advisory `flock` on Unix prevent duplicate UI or daemon processes while cleanly handing off locks during **Run as Admin / Elevate** relaunches.
- **Discovery & Pairing:** Direct LAN connect (accept/reject with bidirectional cancel), 6-digit CPace PIN + SAS fallback, manual **Start / Stop LAN Broadcast** toggle (defaults ON when no peers are paired), and rotating opaque paired UDP beacons.
- **Opt-In Encrypted Log Sync & Diagnostics:**
  - **Sync log files** toggle (OFF by default) shares sanitized local logs over Noise TCP tagged `peer:<name>::<target>` and writes rotated `peer-<name>.log` files under `shareinput/logs/`.
  - Live level switching (`off`, `error`, `warn`, `info`, `debug`, `trace`), **Copy Debug Bundle**, **Save Log File**, **Open Data Folder**, **Open Logs Folder**, and dashboard text wrapping.
- **Safety & Recovery:** `ScrollLock` screen lock toggle, `Ctrl+Alt+Pause` (and double-tap `ScrollLock` on Windows) emergency escape, dead-man's switch releasing all held inputs on heartbeat loss, **Permanent Permissions** helper, and one-click **Revert All** cleanup.
- **Security:** `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` on both UDP `24810` and TCP `24812`, constant-time `mac1`, 2048-bit RFC 6479 replay protection, `16 KiB` pairing cap, `SO_PEERCRED` Linux IPC auth, OS keyring / Windows DPAPI storage, and buffer zeroization on sensitive clipboard/key buffers. See [SECURITY.md](SECURITY.md).

## Architecture

```mermaid
flowchart LR
    subgraph UI["kvm-ui (eframe / egui + Tray)"]
        V["Dashboard / Layout / Peers / Connect / Logs / Settings"]
    end

    subgraph Daemon["kvm-daemon (Control Plane)"]
        IPC["Local IPC / In-Proc Channel"]
        ENG["DaemonEngine (Local / Remote / Controlled)"]
        CLIP["Clipboard Worker (arboard + Wayland / Win32 seq)"]
        LOG["Log Ring Buffer + Optional Peer Log Sync"]
        TCP["Noise_IKpsk2 TCP Server (24812)"]
    end

    subgraph Hot["kvm-net (Dedicated UDP Thread)"]
        RING["Lock-Free rtrb SPSC Rings"]
        UDP["Noise_IKpsk2 UDP (24810, DSCP 45 NQB + ECT(1))"]
        DISC["Paired Beacons / SIPD (24811) + mDNS (5353)"]
    end

    subgraph OS["kvm-os (User-Space Backends)"]
        WIN["Windows: WH_MOUSE_LL + WH_KEYBOARD_LL + SendInput"]
        LIN["Linux: XDG InputCapture / RemoteDesktop + libei"]
        MAC["macOS: User-space adapters"]
        LOCK["SingleInstanceGuard (Mutex / flock)"]
    end

    V <--> IPC
    IPC <--> ENG
    ENG <--> RING
    RING <--> UDP
    ENG <--> CLIP
    CLIP <--> TCP
    LOG <--> TCP
    ENG <--> OS
    UDP <-->|Encrypted Input + Heartbeats + CLIPBOARD_NOTIFY| PEER["Remote ShareInput Peer"]
    TCP <-->|Encrypted Clipboard + LayoutSync + LogSync| PEER
```

### Workspace Crates

| Crate | Purpose |
| :--- | :--- |
| `crates/kvm-proto` | Wire frames (`24 B` `InnerFrame`), `Noise_IKpsk2` helpers, CPace pairing, replay window, HID/Set-1/evdev tables, clipboard protocol, IPC types |
| `crates/kvm-net` | Dedicated non-async UDP hot-path thread (`rtrb`), QoS (`NQB`/`ECT(1)`/`LE`), adaptive coalescer, encrypted Noise TCP transport, clipboard chunking/dedup, discovery |
| `crates/kvm-os` | User-space Windows/Linux/macOS capture & injection, low-latency tuning, `HeldKeysTracker`, `SingleInstanceGuard`, input origin tagging |
| `crates/kvm-daemon` | Mode state machine, multi-PC isolation, dead-man's switch, keystore, firewall/permissions helpers, clipboard & log-sync workers, IPC server |
| `crates/kvm-ui` | Native `egui`/`eframe` UI, tray controller, autostart, privilege elevation, embedded daemon host on Windows, headless UI tests |
| `tools/dev-tools` | Pure-Rust PE Authenticode signing and icon asset generator |

## Network Ports

| Port | Protocol | Traffic |
| :--- | :--- | :--- |
| `24810` | UDP | Encrypted input frames, mode heartbeats, `KIND_RELEASE_ALL`, `KIND_CLIPBOARD_NOTIFY` |
| `24811` | UDP | Rotating paired discovery beacons and opt-in `SIPD` LAN scan |
| `24812` | TCP | Mutually-authenticated `Noise_IKpsk2` clipboard, `LayoutSync`, `LogSync`, and `16 KiB`-capped pairing |
| `5353` | UDP | Opt-in mDNS discovery (`_lankvm._udp.local.`) |

## Release Artifacts

| Platform | Arch | File |
| :--- | :--- | :--- |
| Linux (AppImage) | `x86_64` | `ShareInput-1.0.0-x86_64.AppImage` |
| Linux (Archive) | `x86_64` | `ShareInput-1.0.0-linux-x86_64.tar.gz` |
| Linux (Archive) | `aarch64` | `ShareInput-1.0.0-linux-aarch64.tar.gz` |
| Windows (EXE) | `x86_64` | `ShareInput-1.0.0-windows-x86_64.exe` |
| Windows (ZIP) | `x86_64` | `ShareInput-1.0.0-windows-x86_64.zip` |
| Windows (EXE) | `aarch64` | `ShareInput-1.0.0-windows-aarch64.exe` |
| Windows (ZIP) | `aarch64` | `ShareInput-1.0.0-windows-aarch64.zip` |
| macOS (CI) | `aarch64` / `x86_64` | Built via [release.yml](.github/workflows/release.yml) |

Windows EXEs include embedded SHA-256 Authenticode signatures chaining to `shareinput Root CA`. Run `trust-publisher.bat` from the Windows `.zip` once to trust the publisher locally. Linux artifacts and `SHA256SUMS.txt` include detached OpenSSL signatures (`.sig`).

## Data & Logs Locations

Use **Open Data Folder** or **Open Logs Folder** inside Dashboard, Logs, or Settings:

- **Linux:** `~/.config/shareinput` and `~/.config/shareinput/logs` (respects `$XDG_CONFIG_HOME`)
- **Windows:** `%APPDATA%\shareinput` and `%APPDATA%\shareinput\logs`
- **macOS:** `~/Library/Application Support/shareinput` and `~/Library/Application Support/shareinput/logs`

## Build & Test

```bash
cargo test -p kvm-proto --no-default-features
cargo test --workspace
cargo check --workspace --target x86_64-pc-windows-msvc
bash deploy/build-all.sh
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for cross-compilation setup.

## Support

- **GitHub:** https://github.com/dinomonkeyx/shareinput
- **GitHub Sponsors:** https://github.com/sponsors/dinomonkeyx

## License

Dual-licensed under [MIT](LICENSE) or Apache-2.0.
