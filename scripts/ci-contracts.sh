#!/usr/bin/env bash
set -euo pipefail

bash scripts/ci-roles.sh
cargo test --workspace

rustup target add x86_64-unknown-linux-musl >/dev/null
sudo apt-get update -qq
DEBIAN_FRONTEND=noninteractive sudo apt-get install -y -qq musl-tools >/dev/null

CC_x86_64_unknown_linux_musl=musl-gcc \
RUSTFLAGS="-C target-feature=+crt-static" \
  cargo build --release --locked --target x86_64-unknown-linux-musl --bin sylphx-migrate

BIN="target/x86_64-unknown-linux-musl/release/sylphx-migrate"
file "$BIN" | grep -E 'statically linked|static-pie linked'
# ldd can return nonzero for static executables.
deps=$(ldd "$BIN" 2>&1 || true)
versions=$(readelf --version-info "$BIN")
if grep -E 'libc[.]so|GLIBC_' <<< "$deps $versions"; then
  exit 1
fi
stderr_file=$(mktemp)
trap 'rm -f "$stderr_file"' EXIT
version=$("$BIN" --version 2> "$stderr_file")
cat "$stderr_file" >&2
test ! -s "$stderr_file"
echo "$version"
[[ $version =~ ^sylphx-migrate[[:blank:]][0-9]+[.][0-9]+[.][0-9]+([-+][0-9A-Za-z.+-]+)?$ ]]
