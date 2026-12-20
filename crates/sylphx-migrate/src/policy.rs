//! Safety checks over ordered statements classified by the caller.

use std::{collections::BTreeSet, fmt};

use crate::ReleasePhase;

/// An operation classified by a SQL parser, in execution order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StatementOp {
    /// Sets the time allowed to acquire a lock (zero disables the timeout).
    SetLockTimeout {
        /// Timeout in milliseconds.
        millis: u64,
    },
    /// Sets the time allowed for an individual statement.
    SetStatementTimeout {
        /// Timeout in milliseconds.
        millis: u64,
    },
    /// Creates a table.
    CreateTable {
        /// Canonical table name, qualified consistently with other operations.
        name: String,
        /// Whether this table stores tenant-scoped rows.
        has_tenant_key: bool,
    },
    /// Enables row-level security on a table.
    EnableRowLevelSecurity {
        /// Canonical name of the protected table.
        table: String,
    },
    /// Creates an index.
    CreateIndex {
        /// Whether the operation uses concurrent index creation.
        concurrent: bool,
    },
    /// Removes a table or represents destructive DDL without a dedicated operation.
    DropTable {
        /// Canonical name of the affected target.
        name: String,
    },
    /// Removes a column.
    DropColumn {
        /// Canonical name of the containing table.
        table: String,
        /// Name of the column being removed.
        column: String,
    },
    /// Changes a column's data type.
    AlterColumnType {
        /// Canonical name of the containing table.
        table: String,
        /// Name of the column being changed.
        column: String,
    },
    /// Another DDL operation with no additional policy classification.
    OtherDdl,
}

/// Configurable lock, compatibility, and table protection rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SafetyPolicy {
    /// Maximum positive lock timeout, in milliseconds.
    pub max_lock_timeout_ms: u64,
    /// Whether DDL must be preceded by an explicit lock timeout.
    pub require_lock_timeout: bool,
    /// Whether index creation must be concurrent in expand migrations.
    pub disallow_non_concurrent_index_in_expand: bool,
    /// Whether table/column drops and type changes are forbidden in expand migrations.
    pub disallow_destructive_ddl_in_expand: bool,
    /// Whether new tenant tables must enable row-level security in the same migration.
    pub require_rls_on_tenant_tables: bool,
}

impl SafetyPolicy {
    /// Enables all gates with a five-second maximum lock timeout.
    #[must_use]
    pub const fn strict_default() -> Self {
        Self {
            max_lock_timeout_ms: 5_000,
            require_lock_timeout: true,
            disallow_non_concurrent_index_in_expand: true,
            disallow_destructive_ddl_in_expand: true,
            require_rls_on_tenant_tables: true,
        }
    }
}

impl Default for SafetyPolicy {
    fn default() -> Self {
        Self::strict_default()
    }
}

/// A classified statement or migration failed a safety rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SafetyViolation {
    /// DDL appeared before an explicit lock timeout.
    MissingLockTimeout,
    /// The timeout exceeded the configured maximum, or zero disabled the timeout.
    LockTimeoutTooHigh {
        /// The supplied value (zero denotes an unlimited timeout).
        configured_ms: u64,
        /// The maximum allowed value.
        max_ms: u64,
    },
    /// An expand migration creates an index without concurrent mode.
    NonConcurrentIndexInExpand,
    /// An expand migration drops a table/column or changes a column type.
    DestructiveDdlInExpand {
        /// A description of the operation and its target.
        detail: String,
    },
    /// A new tenant table does not enable row-level security after creation.
    TenantTableMissingRls {
        /// Canonical name of the unprotected table.
        table: String,
    },
}

impl fmt::Display for SafetyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingLockTimeout => f.write_str("DDL requires a preceding lock timeout"),
            Self::LockTimeoutTooHigh {
                configured_ms: 0,
                max_ms,
            } => write!(f, "zero disables the lock timeout (maximum {max_ms} ms)"),
            Self::LockTimeoutTooHigh {
                configured_ms,
                max_ms,
            } => write!(f, "lock timeout {configured_ms} ms exceeds {max_ms} ms"),
            Self::NonConcurrentIndexInExpand => {
                f.write_str("expand migration requires concurrent index creation")
            }
            Self::DestructiveDdlInExpand { detail } => {
                write!(f, "destructive operation in expand migration: {detail}")
            }
            Self::TenantTableMissingRls { table } => {
                write!(f, "tenant table {table:?} must enable row-level security")
            }
        }
    }
}

/// Checks ordered statement classifications for migration safety violations.
///
/// Statement diagnostics are emitted in execution order (with missing timeout
/// reported once), then missing RLS diagnostics in table-name order. A timeout
/// setting alone is not DDL; every supplied lock timeout must be in range.
/// Supply canonical table names and classify all statements accurately; this
/// function neither parses SQL nor establishes effective runtime permissions.
#[must_use]
pub fn evaluate_safety_gates(
    phase: ReleasePhase,
    ops: &[StatementOp],
    policy: &SafetyPolicy,
) -> Vec<SafetyViolation> {
    let mut violations = Vec::new();
    let mut has_lock_timeout = false;
    let mut missing_timeout_reported = false;
    let mut missing_rls = BTreeSet::new();
    for op in ops {
        match op {
            StatementOp::SetLockTimeout { millis } => {
                if *millis == 0 || *millis > policy.max_lock_timeout_ms {
                    violations.push(SafetyViolation::LockTimeoutTooHigh {
                        configured_ms: *millis,
                        max_ms: policy.max_lock_timeout_ms,
                    });
                }
                has_lock_timeout = true;
                continue;
            }
            StatementOp::SetStatementTimeout { .. } => continue,
            _ => {}
        }
        if policy.require_lock_timeout && !has_lock_timeout && !missing_timeout_reported {
            violations.push(SafetyViolation::MissingLockTimeout);
            missing_timeout_reported = true;
        }
        if phase == ReleasePhase::Expand {
            if policy.disallow_non_concurrent_index_in_expand
                && matches!(op, StatementOp::CreateIndex { concurrent: false })
            {
                violations.push(SafetyViolation::NonConcurrentIndexInExpand);
            }
            if policy.disallow_destructive_ddl_in_expand
                && let Some(detail) = destructive_detail(op)
            {
                violations.push(SafetyViolation::DestructiveDdlInExpand { detail });
            }
        }
        if policy.require_rls_on_tenant_tables {
            match op {
                StatementOp::CreateTable {
                    name,
                    has_tenant_key: true,
                } => {
                    missing_rls.insert(name);
                }
                StatementOp::EnableRowLevelSecurity { table } => {
                    missing_rls.remove(table);
                }
                _ => {}
            }
        }
    }
    violations.extend(missing_rls.into_iter().map(|table| {
        SafetyViolation::TenantTableMissingRls {
            table: table.clone(),
        }
    }));
    violations
}

fn destructive_detail(op: &StatementOp) -> Option<String> {
    match op {
        StatementOp::DropTable { name } => Some(format!("drop table {name:?}")),
        StatementOp::DropColumn { table, column } => {
            Some(format!("drop column {table:?}.{column:?}"))
        }
        StatementOp::AlterColumnType { table, column } => {
            Some(format!("alter type of {table:?}.{column:?}"))
        }
        _ => None,
    }
}
