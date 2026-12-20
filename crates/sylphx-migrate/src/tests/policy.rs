//! Safety gate tests with explicit statement ordering.

use crate::{ReleasePhase, SafetyPolicy, SafetyViolation, StatementOp, evaluate_safety_gates};
use SafetyViolation as V;
use StatementOp as Op;

const LOCK: Op = Op::SetLockTimeout { millis: 5_000 };

fn tenant_table(name: &str) -> Op {
    Op::CreateTable {
        name: name.into(),
        has_tenant_key: true,
    }
}

fn rls(table: &str) -> Op {
    Op::EnableRowLevelSecurity {
        table: table.into(),
    }
}

fn strict(phase: ReleasePhase, ops: &[Op]) -> Vec<V> {
    evaluate_safety_gates(phase, ops, &SafetyPolicy::strict_default())
}

#[test]
fn accepts_clean_expand_with_concurrent_index_and_rls() {
    let ops = [
        LOCK,
        tenant_table("app.items"),
        rls("app.items"),
        Op::CreateIndex { concurrent: true },
    ];
    assert!(strict(ReleasePhase::Expand, &ops).is_empty());
}

#[test]
fn each_ddl_requires_a_prior_lock_setting_unless_policy_opts_out() {
    let stmt_timeout = Op::SetStatementTimeout { millis: 100 };
    assert!(strict(ReleasePhase::Expand, std::slice::from_ref(&stmt_timeout)).is_empty());
    assert_eq!(
        strict(
            ReleasePhase::Expand,
            &[stmt_timeout, Op::OtherDdl, Op::OtherDdl, LOCK]
        ),
        [V::MissingLockTimeout]
    );
    let policy = SafetyPolicy {
        require_lock_timeout: false,
        ..SafetyPolicy::default()
    };
    assert!(evaluate_safety_gates(ReleasePhase::Expand, &[Op::OtherDdl], &policy).is_empty());
}

#[test]
fn rejects_excessive_or_disabled_lock_timeout_even_after_valid_setting() {
    for configured_ms in [0, 5_001, u64::MAX] {
        assert_eq!(
            strict(
                ReleasePhase::Expand,
                &[
                    LOCK,
                    Op::SetLockTimeout {
                        millis: configured_ms
                    },
                    Op::OtherDdl
                ]
            ),
            [V::LockTimeoutTooHigh {
                configured_ms,
                max_ms: 5_000
            }]
        );
    }
}

#[test]
fn destructive_ddl_and_non_concurrent_indexes_are_contract_only_by_default() {
    let ops = [
        LOCK,
        Op::CreateIndex { concurrent: false },
        Op::DropColumn {
            table: "app.items".into(),
            column: "old".into(),
        },
        Op::DropTable {
            name: "app.old".into(),
        },
        Op::AlterColumnType {
            table: "app.items".into(),
            column: "current".into(),
        },
    ];
    assert_eq!(
        strict(ReleasePhase::Expand, &ops),
        [
            V::NonConcurrentIndexInExpand,
            V::DestructiveDdlInExpand {
                detail: "drop column \"app.items\".\"old\"".into()
            },
            V::DestructiveDdlInExpand {
                detail: "drop table \"app.old\"".into()
            },
            V::DestructiveDdlInExpand {
                detail: "alter type of \"app.items\".\"current\"".into()
            },
        ]
    );
    assert!(strict(ReleasePhase::Contract, &ops).is_empty());
    let policy = SafetyPolicy {
        disallow_non_concurrent_index_in_expand: false,
        disallow_destructive_ddl_in_expand: false,
        ..SafetyPolicy::default()
    };
    assert!(evaluate_safety_gates(ReleasePhase::Expand, &ops, &policy).is_empty());
}

#[test]
fn rls_requires_the_exact_table_and_must_follow_creation() {
    let ops = [
        LOCK,
        rls("new.items"),
        tenant_table("new.items"),
        rls("other.items"),
        tenant_table("app.items"),
        Op::CreateTable {
            name: "shared".into(),
            has_tenant_key: false,
        },
    ];
    assert_eq!(
        strict(ReleasePhase::Expand, &ops),
        [
            V::TenantTableMissingRls {
                table: "app.items".into()
            },
            V::TenantTableMissingRls {
                table: "new.items".into()
            }
        ]
    );
    let policy = SafetyPolicy {
        require_rls_on_tenant_tables: false,
        ..SafetyPolicy::default()
    };
    assert!(evaluate_safety_gates(ReleasePhase::Expand, &ops, &policy).is_empty());
}
