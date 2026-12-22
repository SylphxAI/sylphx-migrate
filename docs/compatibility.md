# PostgreSQL compatibility receipt — v0.2.2

The [release](https://github.com/SylphxAI/sylphx-migrate/releases/tag/v0.2.2)
is pinned to `6388a1ab8b792979e54fd86abcae2147e74e146e`. This is a
migration test, not a claim of SQL, server or wire-protocol parity.

## Independently exercised binary

A clean external Linux x86_64 process downloaded the public tarball (SHA-256
`c69a6c72afb7a975e303bd564c22f21446b130af781fb33fde977278c7b3afe9`)
and ran [this consumer](../scripts/released-consumer.sh) against a disposable
stock PostgreSQL 16.15 cluster with SCRAM authentication. No source build,
Cargo registry, service account or control plane was involved.

| Operation | Expected | Observed on 16.15 |
| --- | --- | --- |
| Apply CREATE TABLE with bigint primary key | One migration | applied=1, units_executed=1 |
| Insert 42, then add nullable text column | Preserve row, expose column | Updated and read back `42\|kept` |
| Repeat apply | No replay | applied=0, already_applied=2, units_executed=0 |
| Edit first applied SQL file | Reject before extra DDL | checksum mismatch for 20261220000001; no `unexpected` relation; two completed ledger entries |

## Differences and limits

Unlike direct `psql` execution, the CLI records state in
`_sylphx_migrate.schema_migrations`, skips previously recorded files and
rejects changed checksums. The runner must have schema privileges. A file
that PostgreSQL would accept directly can also fail migration admission.
This receipt does not cover upgrades from other ledgers, concurrent DDL,
replication, TLS, failover, managed providers, other architectures or PG19.
[Separate source CI](https://github.com/SylphxAI/sylphx-migrate/actions/runs/50952467547)
exercised PostgreSQL 17/18 at `4d092bae0221`, not this release binary.

## Source and attribution

Use the exact Git revision above for the Apache-2.0 `sylphx-sql`,
`sylphx-pgwire`, `sylphx-pg-error` and `sylphx-migrate` Cargo packages.
The tagged workspace contains LICENSE, NOTICE and Cargo.lock (91 registry
packages with checksums). The three platform archives include LICENSE,
NOTICE and THIRD_PARTY_NOTICES.txt with matching names, versions, license
expressions and upstream references. The inventory includes build and test
dependencies; it is not a list of libraries linked on every platform.
