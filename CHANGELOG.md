# Changelog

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
