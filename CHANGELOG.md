# Changelog

## 0.2.2

- Add cryptographically verified live PostgreSQL takeover (`takeover_drizzle`, `takeover_prisma`, and `import-drizzle` / `import-prisma` live CLI modes) with fail-closed history validation and strict canonical SQL export (`--export-dir`), verified on PostgreSQL 17 and 18.
- Build 100% statically linked musl Linux release binaries (`x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`) with zero glibc dependency and mechanical linkage checks in CI and Release workflows.

## 0.2.1

- Expose public SQL statement-span splitting (`split_sql_statement_spans`), non-short-circuiting AST admission inspection (`inspect_admission`), structured expand/contract phase evidence (`inspect_migration_phase`), and read-only `LegacyLintBaseline` views.
- Harden live migration recovery, writer-claim enforcement, policy-role validation, SHA-256 legacy foreign-key reconciliation, and structured diagnostic errors.
- Strengthen logical replication (CDC) baseline verification, snapshot watermarks, table scoping, and live takeover tests.

## 0.2.0

- Adopt verified legacy data-migrate history with the explicit, repeatable `import-data-migrate` command. Planning and execution reject unadopted history.
- Verify legacy lint baselines against the original migration files.
- Read complete ledger snapshots, guard execution against stale receipts, and inspect incomplete concurrent indexes without changing history.

## 0.1.0

- Initial standalone migration engine, PostgreSQL linter, planner, CLI and MCP server.
