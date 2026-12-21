# AGENTS.md — Sylphx Migrate

Standalone, zero-lock-in, Apache-2.0 pure-Rust schema migration engine, CLI, library, and MCP server.

## Hard Architectural Invariants
1. **Zero Vendor Lock-in:** Never add proprietary cloud accounts, API keys, private registry dependencies, or vendor-specific branching. All dependencies in `Cargo.lock` must resolve from public `crates.io` under permissive OSS licenses.
2. **Pure Rust & Safety:** `#![forbid(unsafe_code)]`, `missing_docs = "deny"`, zero C FFI (`libpq`).
3. **Fail-Closed Verification:** Never bypass checksum verification, lock-safety admission, or writer locking.
4. **Modularity:** Keep new vertical modules `<= 500` LOC and existing modules well-factored.
5. **Agent-Native Surface:** Keep batch commands non-interactive with deterministic `--json` output. `mcp` serves JSON-RPC over stdio and `mcp-tools` emits JSON directly; keep `mcp_server.rs` strictly aligned with live-executable handlers (zero stub tools).

## Build & Verify
```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Key Architecture Decision Records
- `docs/adr/0001-zero-lock-in-three-layer-boundary.md` — Zero-lock-in boundary between standalone `sylphx-migrate`, optional database engines, and platform orchestrators.
