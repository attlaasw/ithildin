#!/usr/bin/env bash
# Build a static ithildin binary that runs on any x86_64 Linux, and pack it
# with the license and readme into dist/.
#
#   scripts/release.sh
#
# Needs the musl target and a musl C compiler (for the TLS library):
#   rustup target add x86_64-unknown-linux-musl
#   sudo dnf install musl-gcc        # Fedora
#   sudo apt install musl-tools      # Debian / Ubuntu
set -euo pipefail
cd "$(dirname "$0")/.."

target=x86_64-unknown-linux-musl
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
name="ithildin-$version-x86_64-linux"

if ! rustup target list --installed | grep -qx "$target"; then
    echo "missing Rust target: run  rustup target add $target" >&2
    exit 1
fi
if ! command -v musl-gcc >/dev/null; then
    echo "missing musl-gcc: install musl-gcc (Fedora) or musl-tools (Debian/Ubuntu)" >&2
    exit 1
fi

# Keep your home folder path (and so your username) out of the binary.
export RUSTFLAGS="--remap-path-prefix=$HOME=/home/user --remap-path-prefix=$PWD=ithildin"
CC_x86_64_unknown_linux_musl=musl-gcc cargo build --release --locked --target "$target"

rm -rf "dist/$name"
mkdir -p "dist/$name"
cp "target/$target/release/ithildin" LICENSE README.md "dist/$name/"
tar --owner=0 --group=0 --numeric-owner -C dist -czf "dist/$name.tar.gz" "$name"
(cd dist && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
rm -rf "dist/$name"

echo
echo "built dist/$name.tar.gz"
cat "dist/$name.tar.gz.sha256"
