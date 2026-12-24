#!/bin/sh
# Builds AgentV Shield, with its window, on this Mac and installs it.
#   sh scripts/build-macos.sh            build and install
#   sh scripts/build-macos.sh --build    only build, into dist-macos/
# Needs: Xcode Command Line Tools (xcode-select --install), Go, and Rust
# (https://rustup.rs). A build made this way cannot update itself.
set -eu
cd "$(dirname "$0")/.."
[ "$(uname -s)" = Darwin ] || { echo "this script is for macOS" >&2; exit 1; }
for t in go cargo python3 codesign; do
  command -v "$t" >/dev/null 2>&1 || { echo "missing: $t (see the top of $0)" >&2; exit 1; }
done
case "$(uname -m)" in arm64) arch=arm64 ;; *) arch=amd64 ;; esac
version="$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//')"
version="${version:-0.0.0}-mac.$(date +%Y%m%d%H%M)"
port=47990

echo "Building the window (a few minutes the first time)..."
(cd desktop/src-tauri && MACOSX_DEPLOYMENT_TARGET=13.0 cargo build --release --locked --features tauri/custom-protocol)
echo "Building the rest..."
go run ./tools/release build -version "$version" -channel beta -only "darwin/$arch" \
  -tray "darwin-$arch=desktop/src-tauri/target/release/agentv-desktop" \
  -base-url "http://127.0.0.1:$port" -out dist-macos
[ "${1:-}" = "--build" ] && { echo "Built into dist-macos/."; exit 0; }

python3 -m http.server "$port" --bind 127.0.0.1 --directory dist-macos >/dev/null 2>&1 &
server=$!
trap 'kill $server 2>/dev/null' EXIT INT TERM
sleep 1
sh dist-macos/install.sh
