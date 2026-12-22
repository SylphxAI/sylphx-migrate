# Migration planner differential check

Run ./formal/migrate-oracle/verify.sh from the repository root. Requires
Python 3.11+, Cargo and Lean 4.37.1 (automatic checksum-pinned installation
on Linux x86-64 if unavailable). No third-party Lake packages.
Proofs.lean checks eight theorems; verify.sh audits the axioms of each.

Kernel.lean models plan_migrations on unique valid strict filenames and
six history origins. Digests are opaque. The planner does not hash SQL or
parse its AST. A phase goes from unset to expand or contract and stays fixed
within a release; there is no cross-release phase ordering claim. Separately,
the strict index policy covers zero or one SET lock_timeout followed by
CREATE INDEX, including ordered diagnostics. This is not a proof of SQL
classification, other DDL, database behavior or Rust equivalence for all inputs.

Each NDJSON line contains a snapshot and an index-policy query. The reply is
[plan-or-error, diagnostics]. Pending versions are lossless references into
that snapshot: Rust first checks equality of each returned descriptor against
its original. The test compares the compact JSON bytes including error payloads.
The seed is fixed; a failing case number reproduces with the same command.
Duplicate and inconsistent descriptors remain covered by Rust examples.

Input arrays contain timeout (null if absent), contract flag, concurrent flag,
file count, that many triples (version, hex digest, contract), then history
quadruples (version, hex digest, completed, origin). The compact flat encoding
uses only Std; the shared scanner disallows compiler imports in the CLI too.
