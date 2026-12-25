# Contributing to shareinput

Thanks for contributing to **shareinput**!

## Development Setup

- **Rust:** `1.100.1+` (edition `2024`)
- **Linux system packages:** `pkg-config`, `libxkbcommon-dev`, `libwayland-dev`, `libdbus-1-dev`, `libfontconfig1-dev`

## Testing & Checks

```bash
cargo test -p kvm-proto --no-default-features
cargo test --workspace
cargo clippy --workspace --all-targets
```

## Cross-Compilation

```bash
# Windows standalone EXEs (from Linux with cargo-xwin)
RUSTFLAGS="-C target-cpu=generic -C target-feature=+crt-static" cargo-xwin build --release --target x86_64-pc-windows-msvc -p kvm-ui
RUSTFLAGS="-C target-cpu=generic -C target-feature=+crt-static" cargo-xwin build --release --target aarch64-pc-windows-msvc -p kvm-ui

# Linux GLIBC 2.28 portable builds (from Linux with cargo-zigbuild + Zig)
cargo-zigbuild build --release --target x86_64-unknown-linux-gnu.2.28 --workspace
cargo-zigbuild build --release --target aarch64-unknown-linux-gnu.2.28 --workspace
```

Or run `./deploy/build-all.sh`.

## Security & Code Style

- Avoid `.unwrap()` / `.expect()` outside `#[cfg(test)]` modules.
- Keep platform-independent logic in `kvm-proto`, `kvm-net`, and shared `kvm-daemon` modules.
- Never commit private keys (`*.key`, `*.pfx`, `*.p12`).
- Run `cargo test --workspace` before opening a pull request.
