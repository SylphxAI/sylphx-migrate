#!/usr/bin/env bash
set -euo pipefail

python3 - <<'PY'
import json
import pathlib
import re
import subprocess
import tomllib

lock = tomllib.loads(pathlib.Path("Cargo.lock").read_text(encoding="utf-8"))
crates_io = "registry+https://github.com/rust-lang/crates.io-index"
bad_src = [pkg["name"] for pkg in lock["package"] if pkg.get("source", crates_io) != crates_io]
assert not bad_src, f"Non-crates.io dependency source found: {bad_src}"

meta = json.loads(subprocess.check_output(["cargo", "metadata", "--format-version=1", "--locked"], text=True))
disallowed = re.compile(r"\b(GPL|AGPL|LGPL|SSPL|BSL|BUSL|PROPRIETARY)\b", re.I)
for pkg in meta["packages"]:
    lic = pkg.get("license") or ""
    assert lic, f"Missing SPDX license on {pkg['name']} {pkg['version']}"
    assert not disallowed.search(lic), f"Disallowed copyleft/proprietary license on {pkg['name']}: {lic}"
print(f"Supply-chain & license check PASS ({len(meta['packages'])} packages)")
PY

rustup component add rustfmt clippy >/dev/null
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
