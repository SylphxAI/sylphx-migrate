# Changelog

## 0.2.0

- Adopt verified legacy data-migrate history with the explicit, repeatable `import-data-migrate` command. Planning and execution reject unadopted history.
- Verify legacy lint baselines against the original migration files.
- Read complete ledger snapshots, guard execution against stale receipts, and inspect incomplete concurrent indexes without changing history.

## 0.1.0

- Initial standalone migration engine, PostgreSQL linter, planner, CLI and MCP server.
