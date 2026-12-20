# ADR 0001: Zero-Lock-in Three-Layer Boundary for Sylphx Migrate

- **Status:** Accepted (2026-12-20)
- **Deciders:** Kyle Tse (`@shtse8`), Sylphx Engineering

## Context
Schema migrations are a trust-critical boundary where vendor lock-in blocks external adoption and internal engine splits (overlapping linters/ledgers) cause production outages. External developers and AI coding agents need a single fast, open-source, pure-Rust migration engine that works identically on local Docker Postgres, AWS RDS, Neon, Supabase, self-hosted PostgreSQL, and Sylphx Data.

## Decision
Enforce a strict three-layer separation:
1. **Layer 1 (`Sylphx Migrate`, this repository, Apache-2.0):** Standalone migration engine, CLI (`sylphx-migrate`), and native MCP stdio server. Plain SQL files on disk, standard PG Wire v3 (`sylphx-pgwire`), pure-Rust PG AST (`sylphx-sql`), zero private dependencies, zero Sylphx account/API key requirements.
2. **Layer 2 (`Sylphx Data`, separate engine repo):** Serverless PostgreSQL database server (`datad` + `data-proxy`). Provides natural non-coercive acceleration (instant CoW shadow branching for `prove`) without requiring proprietary migration syntax.
3. **Layer 3 (`Sylphx Platform`, separate control plane):** Thin managed orchestration shell consuming `Sylphx Migrate` directly (ephemeral migrator roles, `--release-seal`, pre-deploy gating), with zero duplicated SQL linter or secondary migration engine.

## Mechanical Enforcement
- `Cargo.toml` forbids private git/registry dependencies and `#![forbid(unsafe_code)]`.
- CI verifies full compilation, `clippy -D warnings`, workspace tests, and live stock PostgreSQL 17/18 end-to-end `plan`/`apply`/`prove` execution with zero Sylphx platform services.
