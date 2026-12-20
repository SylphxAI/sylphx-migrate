use super::*;

#[test]
fn catches_squawk_class_lock_hazards_and_respects_approvals() {
    let sql = "ALTER TABLE users ALTER COLUMN email SET NOT NULL;\nALTER TABLE users RENAME COLUMN old_name TO new_name;\nALTER TABLE users ADD COLUMN tok text DEFAULT gen_random_uuid()::text;\nREINDEX TABLE users;\nDROP INDEX idx_users_email;\nALTER TABLE users ADD PRIMARY KEY (id);\nALTER TABLE users SET UNLOGGED;\nREFRESH MATERIALIZED VIEW mv_stats;";
    let report = audit_migration_sql(sql, AuditOptions::default());
    assert!(!report.ok);
    let codes: BTreeSet<&str> = report.findings.iter().map(|f| f.code).collect();
    for expected in [
        "MIG110", "MIG111", "MIG112", "MIG113", "MIG115", "MIG116", "MIG120", "MIG121",
    ] {
        assert!(codes.contains(expected), "missing {expected} in {codes:?}");
    }
    let approved_sql = "-- sylphx-migrate:approve MIG110 OPS-42: verified tiny lookup table\nALTER TABLE lookup ALTER COLUMN code SET NOT NULL;";
    let ok_report = audit_migration_sql(approved_sql, AuditOptions::default());
    assert!(
        ok_report.ok,
        "expected approval to clear MIG110: {ok_report:?}"
    );
}

#[test]
fn clean_zero_downtime_ddl_passes_with_zero_errors() {
    let sql = "CREATE TABLE IF NOT EXISTS accounts (id bigint PRIMARY KEY, created_at timestamptz NOT NULL);\nCREATE INDEX IF NOT EXISTS idx_accounts_created ON accounts (created_at);";
    let report = audit_migration_sql(
        sql,
        AuditOptions {
            strict_advisories: true,
        },
    );
    assert!(report.ok, "unexpected findings: {report:?}");
    assert_eq!(report.errors, 0);
    assert_eq!(report.warnings, 0);
}

#[test]
fn emits_schema_hygiene_advisories_for_char_timestamp_int_pk_money() {
    let sql = "CREATE TABLE IF NOT EXISTS bad_types (id integer PRIMARY KEY, code char(3), ts timestamp, price money);";
    let report = audit_migration_sql(sql, AuditOptions::default());
    assert!(report.ok);
    assert!(report.warnings >= 4, "expected >=4 warnings: {report:?}");
}

#[test]
fn catches_add_column_not_null_and_inline_constraints() {
    let sql = "ALTER TABLE users ADD COLUMN IF NOT EXISTS age int NOT NULL;
ALTER TABLE users ADD COLUMN IF NOT EXISTS code text UNIQUE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS org_id bigint REFERENCES orgs(id);
ALTER TABLE users ADD COLUMN IF NOT EXISTS full_tag text GENERATED ALWAYS AS (code) STORED;";
    let rep = audit_migration_sql(sql, AuditOptions::default());
    let codes: Vec<&str> = rep.findings.iter().map(|f| f.code).collect();
    assert!(codes.contains(&"MIG110"), "expected MIG110 in {codes:?}");
    assert!(codes.contains(&"MIG115"), "expected MIG115 in {codes:?}");
    assert!(codes.contains(&"MIG103"), "expected MIG103 in {codes:?}");
    assert!(codes.contains(&"MIG102"), "expected MIG102 in {codes:?}");

    // Constant default with NOT NULL on PG 11+ must NOT emit MIG110
    let ok_sql = "ALTER TABLE users ADD COLUMN IF NOT EXISTS active boolean NOT NULL DEFAULT true;";
    let ok_rep = audit_migration_sql(ok_sql, AuditOptions::default());
    assert!(
        !ok_rep.findings.iter().any(|f| f.code == "MIG110"),
        "constant DEFAULT should not trigger MIG110: {:?}",
        ok_rep.findings
    );
}
