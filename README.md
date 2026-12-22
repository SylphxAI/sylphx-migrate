# Sylphx Migrate

Zero-lock-in, pure-Rust PostgreSQL schema migration engine, AST lock-safety linter, online zero-downtime DDL planner, shadow dry-run proof verifier, and native MCP stdio server.

- **100% Apache-2.0 Open Source, Zero Vendor Lock-in:** Plain SQL files on disk. Connects over standard PostgreSQL Wire Protocol v3 (TLS 1.3 + SCRAM-SHA-256-PLUS) to **any** PostgreSQL 14–18 database (local Docker, AWS RDS, Neon, Supabase, CloudNativePG, self-hosted PG, or Sylphx Data). No Sylphx account, no API key, no proprietary HCL/DSL.
- **Pure Rust (`#![forbid(unsafe_code)]`):** Single binary with zero C FFI (`libpq`), zero Go runtime, and public permissive dependencies from crates.io and the pinned Sylphx PG foundation.
- **Agent-Native First (CLI + Live MCP Stdio Server):** Deterministic `--json` output, clean exit codes, zero interactive prompts, and a built-in JSON-RPC 2.0 MCP server (`sylphx-migrate mcp`, protocol `2025-03-26`) for Claude Code, Codex, and Cursor.
- **Pure-Rust PG Lock-Safety AST Linter (`audit`):** Powered by `sylphx-sql` — catches `SET NOT NULL` full table scans (`MIG110`), `ADD COLUMN ... NOT NULL` without constant `DEFAULT`, volatile column defaults (`MIG112`), `GENERATED ... STORED` rewrites (`MIG102`), non-concurrent index creation/deletion (`MIG104`/`MIG105`), table/column renames (`MIG111`), `ALTER COLUMN TYPE` rewrites (`MIG102`), `ADD PRIMARY KEY`/`UNIQUE` without `USING INDEX` (`MIG115`), `ADD FOREIGN KEY`/`CHECK` without `NOT VALID` (`MIG103`), `REINDEX`/`REFRESH MATERIALIZED VIEW` locks, `SET UNLOGGED`, `LOCK TABLE`/`TRUNCATE`/`CLUSTER`/`VACUUM FULL`, and schema type hygiene (`char(n)`, `timestamp`, `money`, 32-bit PKs).
- **Online DDL Planning & Shadow Proof:** 6-stage Expand / Dual-Write / Batched Backfill / Validate / Atomic Swap / Contract planning (`online-plan`) and isolated shadow dry-run proofs emitting deterministic SHA-256 receipts (`prove`).
- **Legacy Migration Interop:**
  - **Live Database Ledger Takeover** (cryptographically verifies applied DB ledger rows before adopting without replay): `import-data-migrate`, `import-atlas`, `import-sqlx`, `import-sha256`, `import-drizzle`, `import-prisma`.
  - **Offline Checksum Preview** (verifies local migration journals/files & SHA-256 digests without mutating the database): `import-drizzle`, `import-prisma`.

## Command & Dialect Support Matrix

| Command | PostgreSQL 14–18 (Live Wire) | MySQL / SQLite (Offline Planning) |
| --- | --- | --- |
| `audit`, `lint` | Full AST lock-safety & admission checks | Basic SQL parsing |
| `diff`, `online-plan` | Full declarative diff & 6-stage online plans | Declarative diff via `--dialect mysql|sqlite` |
| `plan`, `apply`, `prove`, `preflight`, `reconcile-concurrent-index` | Full live PostgreSQL Wire v3 execution | PostgreSQL only |
| `import-data-migrate`, `import-atlas`, `import-sqlx`, `import-sha256` | Live cryptographic ledger takeover | PostgreSQL only |
| `import-drizzle`, `import-prisma` | Live SHA-256 takeover or offline preview; optional flat SQL export | Offline directory & SHA-256 preview |
| `mcp` | Live JSON-RPC 2.0 stdio server (6 executable tools) | Same (offline tools + live PG `migrate_prove`) |

### Drizzle and Prisma cutover

Run `sylphx-migrate import-drizzle --dir drizzle --export-dir native --json` or `sylphx-migrate import-prisma --dir prisma/migrations --export-dir native --json`. Without `--addr` this is an offline preview; omit `--export-dir` to write nothing.

For live PostgreSQL, stop legacy writers first. Add `--addr 127.0.0.1:5432 --user migrator --database app --password-env PGPASSWORD` (use the normal TLS flags for remote hosts). Override `drizzle.__drizzle_migrations` or `public._prisma_migrations` with `--legacy-schema` and `--legacy-table`. Drizzle requires an exact SHA-256 and millisecond timestamp prefix, with distinct increasing UTC seconds across the entire journal. Prisma verifies finished rows, ignores rolled-back attempts and rejects unfinished migrations.

Export includes pending files, preserves SQL bytes and refuses conflicting files. Use a dedicated output directory. Only after successful live takeover, run `sylphx-migrate apply --dir native` with the same connection flags to execute pending SQL only.

## Quick Start (Reproducible End-to-End)

### 1. Install (Source or Verified Release Tarball)

```sh
# Build from source (requires Rust 1.91+)
git clone https://github.com/SylphxAI/sylphx-migrate.git
cd sylphx-migrate
cargo install --locked --path crates/sylphx-migrate

# Or download a prebuilt release tarball (bundles binary + LICENSE + THIRD_PARTY_NOTICES.txt)
# and verify its SHA-256 digest against SHA256SUMS from GitHub Releases:
sha256sum -c SHA256SUMS
tar -xzf sylphx-migrate-linux-amd64.tar.gz
./sylphx-migrate-linux-amd64/sylphx-migrate --version
```

### 2. Audit SQL Offline (Zero Database Required)

```sh
mkdir -p ./migrations
cat <<'SQL' > ./migrations/20261220000001_create_users.sql
CREATE TABLE users (
  id bigint PRIMARY KEY,
  email text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
SQL

sylphx-migrate audit --dir ./migrations --json
sylphx-migrate lint --dir ./migrations
```

### 3. Plan, Apply & Shadow-Prove Against Any PostgreSQL Database

```sh
# Start a disposable local Postgres 17/18 if needed:
# docker run --rm -d --name pg-test -e POSTGRES_PASSWORD=devpass -p 5432:5432 postgres:18
export PGPASSWORD=devpass

# Loopback (127.0.0.1) allows SCRAM-SHA-256 without TLS; remote hosts require --tls-ca-cert and --tls-server-name.
# Initial plan on an unbootstrapped database exits with code 3 (NOT_BOOTSTRAPPED)
sylphx-migrate plan --dir ./migrations --addr 127.0.0.1:5432 --user postgres --database postgres --password-env PGPASSWORD

# Apply pending migrations into _sylphx_migrate.schema_migrations
sylphx-migrate apply --dir ./migrations --addr 127.0.0.1:5432 --user postgres --database postgres --password-env PGPASSWORD

# Prove against a separate disposable shadow database
sylphx-migrate prove --dir ./migrations --shadow-url "postgres://postgres:${PGPASSWORD}@127.0.0.1:5432/shadow_db" --json
```

### 4. Start the Native MCP Server (Claude Code / Cursor / Codex)

```sh
sylphx-migrate mcp
```

Advertises 6 live-executable JSON-RPC 2.0 tools: `migrate_audit_sql`, `migrate_lint`, `migrate_diff`, `migrate_online_plan`, `migrate_prove`, and `migrate_import_preview`.

## Workspace Crates

Shared crates live in [sylphx-pg](https://github.com/SylphxAI/sylphx-pg-foundation), pinned by commit:

- `crates/sylphx-pg-error`: Pure-Rust PostgreSQL SQLSTATE & error types (`std`-only).
- `crates/sylphx-sql`: Pure-Rust PostgreSQL SQL lexer & AST parser.
- `crates/sylphx-pgwire`: Pure-Rust PostgreSQL Wire Protocol v3 codec, logical replication framing, TLS 1.3 (`rustls`), and SCRAM-SHA-256-PLUS.
- `crates/sylphx-migrate`: Core migration engine, ledger (`_sylphx_migrate.schema_migrations`), AST lock-safety auditor, online DDL planner, legacy importers, CLI, and MCP server.

## Architecture & Compatibility Notes

- See [`docs/adr/0001-zero-lock-in-three-layer-boundary.md`](docs/adr/0001-zero-lock-in-three-layer-boundary.md) for the strict zero-lock-in three-layer boundary.
- Inline destructive-change approval comments support both `-- sylphx-migrate:approve` and legacy `-- data-migrate:approve` spelling for compatibility with existing migration files.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Prebuilt binary archives include `LICENSE` and `THIRD_PARTY_NOTICES.txt`.

## Adopting a data-migrate database

When `_data_migrate._data_schema_migrations` exists without native history, `plan`
and `apply` refuse to replay SQL. Stop old writers **before** adoption and keep
those writers disabled: the two engines do not share a writer claim. Back up the
original files and database, then run with the same connection options as `apply`:

```sh
sylphx-migrate import-data-migrate --dir migrations --addr 127.0.0.1:5432 \
  --database app --user migrator --password-env PGPASSWORD --json
```

The importer takes the native claim and a SHARE lock on the legacy table. It
checks completed receipts against exact local SQL bytes and copies them in one
transaction without modifying the source. It accepts native, Atlas and SQLx
origins; separate SHA-256 takeover provenance cannot be inferred from these rows.
An exact repeat verifies rather than appends. Use `--source-table schema.table`
only for relocated history; only the default name is detected automatically.
Run `plan` to review any new files before applying them.

Library callers can review `LiveMigrator::ledger_snapshot()` and pass that same
`LedgerSnapshot` to `execute_release_with_expected_ledger` to reject a changed
ledger under the writer claim. Bind the release files, target and policy separately.
Each `LedgerEntry` wraps a `RecordedRevision` and its optional evidence. Use
`inspect_incomplete_index` with the original file for a read-only catalog probe.
`LegacyLintBaseline::parse_bytes` or `from_file`, followed by `verify` on the
complete set of basename/file pairs, shares the CLI's reviewed-pin checks.

[Versioned compatibility results and package provenance](docs/compatibility.md)
