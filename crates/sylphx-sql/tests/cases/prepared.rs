//! SQL prepared statement grammar and canonical rendering.
use sylphx_sql::{Statement, ast::Transaction, deparse::deparse, parse_sql};

#[test]
fn prepared_statements_round_trip() {
    for sql in [
        "PREPARE X AS SELECT 1",
        "PREPARE \"Mixed\" (int, text[], unknown) AS WITH c AS (SELECT $1) SELECT $2, $3 FROM c",
        "PREPARE d AS INSERT INTO t VALUES ($1)",
        "EXECUTE x",
        "EXECUTE \"Mixed\" (1 + 2, ARRAY['one'], 'two'::text)",
        "DEALLOCATE PREPARE \"ALL\"",
        "DEALLOCATE ALL",
    ] {
        let ast = parse_sql(sql).unwrap();
        assert_eq!(parse_sql(&deparse(&ast[0])).unwrap(), ast, "{sql}");
    }
    assert_eq!(
        parse_sql("DEALLOCATE X").unwrap(),
        [Statement::Deallocate(Some("x".into()))]
    );
    for sql in [
        "PREPARE x AS CREATE TABLE y (i int)",
        "PREPARE x () AS SELECT 1",
        "EXECUTE x()",
        "DEALLOCATE",
    ] {
        assert_eq!(parse_sql(sql).unwrap_err().code.as_str(), "42601", "{sql}");
    }
}

#[test]
fn two_phase_commands_preserve_opaque_ids_and_roundtrip() {
    for (sql, expected) in [
        (
            "PREPARE TRANSACTION 'Job''5'",
            Transaction::Prepare("Job'5".into()),
        ),
        (
            "COMMIT PREPARED 'Job''5'",
            Transaction::FinishPrepared {
                gid: "Job'5".into(),
                commit: true,
            },
        ),
        (
            "ROLLBACK PREPARED 'Job''5'",
            Transaction::FinishPrepared {
                gid: "Job'5".into(),
                commit: false,
            },
        ),
    ] {
        let parsed = parse_sql(sql).unwrap();
        assert_eq!(parsed, [Statement::Transaction(expected)]);
        assert_eq!(parse_sql(&deparse(&parsed[0])).unwrap(), parsed);
    }
    assert!(matches!(
        parse_sql("PREPARE statement AS SELECT 1")
            .unwrap()
            .as_slice(),
        [Statement::Prepare { .. }]
    ));
    for sql in [
        "PREPARE TRANSACTION 12",
        "COMMIT PREPARED 12",
        "END PREPARED 'gid'",
        "ROLLBACK PREPARED 'gid' AND CHAIN",
    ] {
        assert!(parse_sql(sql).is_err(), "{sql}");
    }
}
