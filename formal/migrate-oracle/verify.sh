#!/usr/bin/env bash
set -euo pipefail
[[ $# == 0 ]] || { echo 'usage: verify.sh' >&2; exit 2; }
suite=$(dirname "$0")
[[ ! -L "$suite" && ! -L "$(dirname "$suite")" ]] || exit 1
cd "$suite"
python3 -I audit.py
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Install into a unique directory only after checking the whole release archive.
if ! lean --version 2>/dev/null | grep -q 'version 4[.]37[.]1,' || ! command -v lake >/dev/null; then
  archive=lean-4.37.1-linux.tar.zst
  curl -fsSL --retry 3 "https://github.com/leanprover/lean4/releases/download/v4.37.1/$archive" -o "$work/$archive"
  echo "dd354d8f12414de3ca9c53290c70c38f4272bd6d6c9b659da24fd3438873bea1  $work/$archive" | sha256sum -c -
  tar --zstd -xf "$work/$archive" -C "$work"
  export PATH="$work/lean-4.37.1-linux/bin:$PATH"
fi
lean --version
rm -rf .lake
lake build Proofs migrate-oracle 2>&1 | tee "$work/build.log"
python3 -I audit.py "$work/build.log"
test -x .lake/build/bin/migrate-oracle
cd ../..
cargo test --locked -p sylphx-migrate --features lean-oracle --test lean_differential -- --nocapture
