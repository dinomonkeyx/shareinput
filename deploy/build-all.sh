#!/usr/bin/env bash
# Builds shareinput (by dinomonkeyx / Chiranjeeb Das) across every installed
# target architecture on this host and writes SHA256SUMS + detached signatures.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/release"
VER="1.0.1"
mkdir -p "$OUT"

TARGETS=(
    "x86_64-unknown-linux-gnu"
    "aarch64-unknown-linux-gnu"
    "x86_64-pc-windows-msvc"
    "aarch64-pc-windows-msvc"
    "aarch64-apple-darwin"
    "x86_64-apple-darwin"
)

INSTALLED="$(rustup target list --installed)"

for target in "${TARGETS[@]}"; do
    if ! echo "$INSTALLED" | grep -qx "$target"; then
        echo "[skip] $target (not installed — run: rustup target add $target)"
        continue
    fi
    echo "[build] $target..."
    case "$target" in
        *-windows-msvc)
            if command -v cargo-xwin >/dev/null 2>&1; then
                RUSTFLAGS="-C target-feature=+crt-static" cargo-xwin build --release --target "$target" -p kvm-ui
            else
                RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --target "$target" -p kvm-ui
            fi
            arch="${target%%-*}"
            cp "$ROOT/target/$target/release/kvm-ui.exe" "$OUT/ShareInput-${VER}-windows-$arch.exe"
            if command -v openssl >/dev/null 2>&1 && [ -f "$ROOT/deploy/signing/shareinput-windows.key" ]; then
                cargo run --release --manifest-path "$ROOT/tools/dev-tools/Cargo.toml" -- sign-pe "$OUT/ShareInput-${VER}-windows-$arch.exe" || true
            elif command -v osslsigncode >/dev/null 2>&1 && [ -f "$ROOT/deploy/signing/shareinput-windows.pfx" ]; then
                "$ROOT/deploy/linux/sign-windows-exe.sh" "$OUT/ShareInput-${VER}-windows-$arch.exe" || true
            fi
            ;;
        *-linux-gnu)
            if command -v cargo-zigbuild >/dev/null 2>&1; then
                cargo-zigbuild build --release --target "$target.2.28" --workspace
            elif [ "$target" = "$(rustc -vV | awk '/host:/ {print $2}')" ]; then
                cargo build --release --target "$target" --workspace
            elif command -v cross >/dev/null 2>&1; then
                cross build --release --target "$target" --workspace
            else
                echo "[skip] $target (install cargo-zigbuild or cross)"
                continue
            fi
            arch="${target%%-*}"
            STAGE="$(mktemp -d)"
            PKG="$STAGE/ShareInput-${VER}-linux-$arch"
            mkdir -p "$PKG"
            cp "$ROOT/target/$target/release/kvm-daemon" "$ROOT/target/$target/release/kvm-ui" "$PKG/"
            cp "$ROOT/deploy/linux/"*.desktop "$ROOT/deploy/linux/"*.sh "$ROOT/deploy/linux/lan-kvm.service" "$PKG/"
            cp "$ROOT/assets/shareinput.svg" "$ROOT/assets/shareinput.png" "$PKG/"
            cp "$ROOT/deploy/signing/shareinput-root-ca.crt" "$ROOT/deploy/signing/shareinput-linux.crt" "$ROOT/deploy/signing/shareinput-linux.pub.pem" "$PKG/"
            tar -czf "$OUT/ShareInput-${VER}-linux-$arch.tar.gz" -C "$STAGE" "ShareInput-${VER}-linux-$arch"
            rm -rf "$STAGE"
            ;;
        *-apple-darwin)
            if [ "$(uname -s)" != "Darwin" ]; then
                echo "[skip] $target (build on macOS runner or via .github/workflows/release.yml)"
                continue
            fi
            cargo build --release --target "$target" --workspace
            arch="${target%%-*}"
            STAGE="$(mktemp -d)"
            PKG="$STAGE/ShareInput-${VER}-macos-$arch"
            mkdir -p "$PKG"
            cp "$ROOT/target/$target/release/kvm-daemon" "$ROOT/target/$target/release/kvm-ui" "$PKG/"
            tar -czf "$OUT/ShareInput-${VER}-macos-$arch.tar.gz" -C "$STAGE" "ShareInput-${VER}-macos-$arch"
            rm -rf "$STAGE"
            ;;
    esac
done

echo "Updating SHA256SUMS.txt..."
(cd "$OUT" && sha256sum ShareInput-${VER}-* 2>/dev/null | grep -v '\.sig$' > SHA256SUMS.txt || true)
if [ -f "$ROOT/deploy/signing/shareinput-linux.key" ]; then
    for f in "$OUT"/ShareInput-${VER}-* "$OUT/SHA256SUMS.txt"; do
        [ -f "$f" ] || continue
        case "$f" in *.sig) continue ;; esac
        openssl dgst -sha256 -sign "$ROOT/deploy/signing/shareinput-linux.key" -out "$f.sig" "$f"
    done
fi
echo "Done. Artifacts written to $OUT"
