# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.
Instead, use GitHub **Private Vulnerability Reporting** (Security tab → *Report a vulnerability*) on this repository with:

- Affected version, OS, and architecture (`x86_64` / `aarch64`, Linux / Windows / macOS)
- Steps to reproduce or proof of concept
- Impact assessment

## Security Architecture

- **Mutual Authentication & End-to-End Encryption:** Both the UDP input hot path (`24810`) and TCP control/clipboard/layout plane (`24812`) require `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` with pinned static X25519 keys and per-pair PSKs.
- **Anti-Replay & DoS Protection:**
  - Constant-time `mac1` validation before any Diffie-Hellman handshake work
  - 2048-bit RFC 6479 sliding `ReplayWindow` checked strictly after Poly1305 AEAD verification
  - Separate `4`-slot cap and `16 KiB` frame cap on unauthenticated `TAG_PAIRING` TCP connections (`128` slots for authenticated paired peers)
  - `HandshakeResp` `mac1` and `echoed_idx` checked before removing pending handshakes
  - `90 s` expiry, `1 s` rate limit, and `5`-attempt cap on pairing requests; control chars stripped from peer names
- **Memory & Credential Hygiene:**
  - Windows stores identities and PSKs strictly in **Windows Credential Manager (DPAPI)** — never in plaintext `%APPDATA%`
  - Linux stores credentials in `keyutils` with owner-only `0700`/`0600` backup files under `$XDG_CONFIG_HOME/shareinput`
  - Private keys, PSKs, pairing secrets, and plaintext TCP/clipboard buffers are zeroized on drop (`zeroize`)
- **Local IPC & Log Safety:**
  - Linux IPC enforces same-UID / root authentication via `SO_PEERCRED` and an `8`-client cap
  - Daemon logs live in user-private `0700`/`0600` `$XDG_STATE_HOME/shareinput/logs/` (never `/tmp`), rejecting symlinks and path traversal
  - All elevated Windows PowerShell commands use UTF-16LE Base64 `-EncodedCommand`
- **Known OS Boundaries:**
  - Windows UAC Secure Desktop prompts block all user-space input injection by OS design.
  - Self-signed Authenticode signatures identify `dinomonkeyx (Chiranjeeb Das)` after trusting `shareinput-root-ca.cer`; SmartScreen on untrusted PCs requires a commercial EV/OV certificate or Azure Trusted Signing.
