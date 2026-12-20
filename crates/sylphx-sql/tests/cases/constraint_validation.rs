//! PostgreSQL's ALTER TABLE forms for validating CHECK and foreign keys.

use sylphx_pg_error::SqlState;
use sylphx_sql::{
    Statement,
    ast_ddl::{AlterAction, Constraint, ConstraintKind, Ddl},
    deparse_sql, parse_sql,
};

#[test]
fn add_and_validate_preserve_constraint_kind_flag_and_name() {
    let sql = r#"ALTER TABLE IF EXISTS ONLY inventory.items
        ADD CONSTRAINT "Positive Count" CHECK (quantity > 0) NOT VALID,
        ADD CONSTRAINT supplier_ref FOREIGN KEY (supplier_id)
            REFERENCES inventory.suppliers(id) ON DELETE CASCADE NOT VALID,
        ADD CHECK (cost >= 0);
        ALTER TABLE inventory.items VALIDATE CONSTRAINT "Positive Count",
            VALIDATE CONSTRAINT supplier_ref"#;
    let parsed = parse_sql(sql).unwrap();
    let rendered = deparse_sql(&parsed);
    assert_eq!(parse_sql(&rendered).unwrap(), parsed);
    assert_eq!(rendered.matches(" NOT VALID").count(), 2);
    assert_eq!(rendered.matches("VALIDATE CONSTRAINT").count(), 2);
    let alter = |statement| {
        let Statement::Ddl(ddl) = statement else {
            panic!("expected DDL");
        };
        let Ddl::AlterTable(a) = *ddl else {
            panic!("expected ALTER TABLE");
        };
        a
    };
    let mut statements = parsed.into_iter();
    let add = alter(statements.next().unwrap());
    assert_eq!(add.name, ["inventory", "items"]);
    assert!(add.if_exists && add.only);
    assert!(matches!(add.actions.as_slice(), [
        AlterAction::AddConstraint { constraint: Constraint { name: Some(name), kind: ConstraintKind::Check(..), .. }, not_valid: true },
        AlterAction::AddConstraint { constraint: Constraint { kind: ConstraintKind::Foreign(..), .. }, not_valid: true },
        AlterAction::AddConstraint { constraint: Constraint { kind: ConstraintKind::Check(..), .. }, not_valid: false },
    ] if name == "Positive Count"));
    let validate = alter(statements.next().unwrap());
    assert_eq!(
        validate.actions,
        [
            AlterAction::ValidateConstraint("Positive Count".into()),
            AlterAction::ValidateConstraint("supplier_ref".into()),
        ]
    );
}

#[test]
fn validate_requires_a_named_constraint_and_not_valid_requires_supported_kind() {
    crate::reject(&[
        "ALTER TABLE items VALIDATE supplier_ref",
        "ALTER TABLE items VALIDATE CONSTRAINT IF EXISTS supplier_ref",
        "ALTER TABLE items ADD CONSTRAINT pk PRIMARY KEY (id) NOT VALID",
        "ALTER TABLE items ADD CONSTRAINT uq UNIQUE (code) NOT VALID",
        "ALTER TABLE items ADD CONSTRAINT positive CHECK (quantity > 0) NOT",
        "CREATE TABLE items (quantity int CHECK (quantity > 0) NOT VALID)",
    ]);
}

#[test]
fn check_attributes_roundtrip_without_consuming_the_next_column_qualifier() {
    let statements = parse_sql("CREATE TABLE t (x int CHECK (x >= 0) NOT ENFORCED NO INHERIT NOT NULL, CHECK (x < 100) NOT VALID); ALTER TABLE t ADD CONSTRAINT ck CHECK (x < 50) NOT VALID ENFORCED NO INHERIT").unwrap();
    let rendered = deparse_sql(&statements);
    assert!(rendered.contains(" NO INHERIT NOT ENFORCED NOT NULL"));
    assert!(rendered.contains(" NO INHERIT ENFORCED NOT VALID"));
    assert_eq!(parse_sql(&rendered).unwrap(), statements);
    let err =
        sylphx_sql::parse_client_sql("CREATE TABLE t (x int CHECK (x >= 0) ENFORCED NOT ENFORCED)")
            .unwrap_err();
    assert_eq!(err.code, SqlState::SYNTAX_ERROR);
    assert_eq!(
        err.message,
        "multiple ENFORCED/NOT ENFORCED clauses not allowed"
    );
}

#[test]
fn alter_constraint_roundtrips_independent_timing_and_enforcement() {
    use sylphx_sql::ast_ddl::ConstraintTiming;
    let statements = parse_sql("ALTER TABLE t ALTER CONSTRAINT fk NOT ENFORCED, ALTER CONSTRAINT fk INITIALLY DEFERRED, ALTER CONSTRAINT fk INITIALLY IMMEDIATE, ALTER CONSTRAINT fk DEFERRABLE ENFORCED ENFORCED, ALTER CONSTRAINT fk, ALTER COLUMN \"constraint\" SET DEFAULT 5;").unwrap();
    let Statement::Ddl(ddl) = &statements[0] else {
        panic!("expected DDL")
    };
    let Ddl::AlterTable(a) = ddl.as_ref() else {
        panic!("expected ALTER TABLE")
    };
    let expected = [
        (None, Some(false)),
        (Some(ConstraintTiming::InitiallyDeferred), None),
        (Some(ConstraintTiming::NotDeferrable), None),
        (Some(ConstraintTiming::InitiallyImmediate), Some(true)),
        (None, None),
    ];
    for (action, (wanted_timing, wanted_enforced)) in a.actions.iter().zip(expected) {
        assert_eq!(
            action,
            &AlterAction::AlterConstraint {
                name: "fk".into(),
                timing: wanted_timing,
                enforced: wanted_enforced,
                inherit: None,
            }
        );
    }
    assert!(matches!(&a.actions[5], AlterAction::Default(n, _) if n == "constraint"));
    assert_eq!(parse_sql(&deparse_sql(&statements)).unwrap(), statements);
}

#[test]
fn fk_property_order_and_diagnostics_match_the_ddl_contract() {
    let statements = parse_sql("ALTER TABLE t ADD CONSTRAINT fk FOREIGN KEY (x) REFERENCES p NOT VALID DEFERRABLE NOT ENFORCED NOT VALID; CREATE TABLE u (x int REFERENCES p NOT ENFORCED NOT NULL)").unwrap();
    let rendered = deparse_sql(&statements);
    assert!(rendered.contains(" NOT ENFORCED NOT VALID"));
    assert!(rendered.contains(" NOT ENFORCED NOT NULL"));
    assert_eq!(parse_sql(&rendered).unwrap(), statements);

    for (tail, code, message, marker) in [
        (
            "ENFORCED NOT VALID",
            SqlState::FEATURE_NOT_SUPPORTED,
            "constraints cannot be altered to be NOT VALID",
            "ENFORCED",
        ),
        (
            "ENFORCED NOT ENFORCED",
            SqlState::SYNTAX_ERROR,
            "conflicting constraint properties",
            "NOT ENFORCED",
        ),
        (
            "NOT DEFERRABLE INITIALLY DEFERRED",
            SqlState::SYNTAX_ERROR,
            "constraint declared INITIALLY DEFERRED must be DEFERRABLE",
            "INITIALLY",
        ),
    ] {
        let sql = format!("ALTER TABLE t ALTER CONSTRAINT fk {tail}");
        let err = sylphx_sql::parse_client_sql(&sql).unwrap_err();
        assert_eq!(err.code, code);
        assert_eq!(err.message, message);
        assert_eq!(
            err.diagnostics().unwrap().position.unwrap().get() as usize,
            sql.find(marker).unwrap() + 1
        );
    }
}

#[test]
fn column_default_restricts_only_ungrouped_expression() {
    for (default, marker) in [
        ("1 IN (1, 2)", "IN"),
        ("1 NOT IN (1, 2)", "NOT"),
        ("1 BETWEEN 0 AND 2", "BETWEEN"),
        ("true OR false", "OR"),
        ("true AND false", "AND"),
        ("NULL IS NULL", "NULL NOT NULL"),
        ("true IS NOT TRUE", "TRUE"),
        ("true IS UNKNOWN", "UNKNOWN"),
        ("'a' LIKE 'a'", "LIKE"),
        ("'a' SIMILAR TO 'a'", "SIMILAR"),
        ("NOT true", "NOT"),
        ("1 = ANY(ARRAY[1])", "ANY"),
        ("1 OPERATOR(pg_catalog.=) ANY(ARRAY[1])", "ANY"),
    ] {
        let sql = format!("CREATE TABLE sample (value bool DEFAULT {default} NOT NULL)");
        let err = sylphx_sql::parse_client_sql(&sql).unwrap_err();
        assert_eq!(err.code, SqlState::SYNTAX_ERROR, "{sql}");
        assert_eq!(
            err.diagnostics()
                .unwrap()
                .position
                .map(std::num::NonZeroU32::get),
            Some(sql.find(marker).unwrap() as u32 + 1),
            "{sql}"
        );
    }
    let input = "CREATE TABLE sample (a bool DEFAULT 2 > 1 NOT NULL, b bool DEFAULT 3 IS DISTINCT FROM 2, c bool DEFAULT (1 IN (1, 2) AND NOT false) NOT NULL, d bool DEFAULT CASE WHEN true IS NOT NULL THEN true ELSE false END); ALTER TABLE sample ALTER COLUMN a SET DEFAULT 1 IN (1, 2)";
    let parsed = parse_sql(input).unwrap();
    assert_eq!(parse_sql(&deparse_sql(&parsed)).unwrap(), parsed);
}

#[test]
fn rename_constraint_roundtrips_and_preserves_quoted_column_renames() {
    let sql = r#"ALTER TABLE app.items RENAME CONSTRAINT old_chk TO new_chk; ALTER TABLE IF EXISTS ONLY app.items RENAME CONSTRAINT "Old Key" TO "New Key"; ALTER TABLE app.items RENAME "constraint" TO c2"#;
    let statements = parse_sql(sql).unwrap();
    assert_eq!(statements.len(), 3);
    let Statement::Ddl(d0) = &statements[0] else {
        panic!("expected DDL")
    };
    let Ddl::AlterTable(a0) = d0.as_ref() else {
        panic!("expected ALTER TABLE")
    };
    assert_eq!(
        a0.actions,
        vec![AlterAction::RenameConstraint(
            "old_chk".into(),
            "new_chk".into()
        )]
    );
    let Statement::Ddl(d1) = &statements[1] else {
        panic!("expected DDL")
    };
    let Ddl::AlterTable(a1) = d1.as_ref() else {
        panic!("expected ALTER TABLE")
    };
    assert!(a1.if_exists && a1.only);
    assert_eq!(
        a1.actions,
        vec![AlterAction::RenameConstraint(
            "Old Key".into(),
            "New Key".into()
        )]
    );
    let Statement::Ddl(d2) = &statements[2] else {
        panic!("expected DDL")
    };
    let Ddl::AlterTable(a2) = d2.as_ref() else {
        panic!("expected ALTER TABLE")
    };
    assert_eq!(
        a2.actions,
        vec![AlterAction::RenameColumn("constraint".into(), "c2".into())]
    );
    let rendered = deparse_sql(&statements);
    assert!(rendered.contains(r#"RENAME CONSTRAINT "old_chk" TO "new_chk""#));
    assert_eq!(parse_sql(&rendered).unwrap(), statements);

    crate::reject(&[
        "ALTER TABLE t RENAME CONSTRAINT a TO b, ADD COLUMN c int",
        "ALTER TABLE t ADD COLUMN c int, RENAME CONSTRAINT a TO b",
        "ALTER TABLE t RENAME CONSTRAINT IF EXISTS a TO b",
    ]);
}

#[test]
fn deferrable_unique_keys_and_cast_contexts_roundtrip() {
    let sql = "CREATE TABLE t (a int PRIMARY KEY DEFERRABLE INITIALLY DEFERRED, b int UNIQUE NOT DEFERRABLE, CONSTRAINT uq UNIQUE (a, b) DEFERRABLE INITIALLY IMMEDIATE);
        CREATE CAST (int4 AS text) WITH INOUT AS ASSIGNMENT;
        CREATE CAST (text AS int4) WITHOUT FUNCTION AS IMPLICIT;
        CREATE CAST (int4 AS float8) WITH FUNCTION float8(int4) AS IMPLICIT;";
    let parsed = parse_sql(sql).unwrap();
    let rendered = deparse_sql(&parsed);
    assert!(rendered.contains("DEFERRABLE INITIALLY DEFERRED"));
    assert!(rendered.contains("WITH INOUT AS ASSIGNMENT"));
    assert!(rendered.contains("WITHOUT FUNCTION AS IMPLICIT"));
    assert_eq!(parse_sql(&rendered).unwrap(), parsed);
}
