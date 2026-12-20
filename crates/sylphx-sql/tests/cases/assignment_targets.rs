//! Dotted SET targets parse as a column plus field names, like PostgreSQL's
//! `set_target`, so binding can report the target instead of a syntax error.
use sylphx_sql::{Statement, ast::WriteAction, deparse_sql, parse_sql};

#[test]
fn dotted_targets_keep_fields_position_and_round_trip() {
    for (sql, marker, column, fields) in [
        (
            "UPDATE update_test t SET t.b = t.b + 10",
            "t.b =",
            "t",
            &["b"][..],
        ),
        (
            "UPDATE s.t SET a = 1, \"X\".\"select\".c = DEFAULT",
            "\"X\"",
            "X",
            &["select", "c"],
        ),
        (
            "INSERT INTO u AS x VALUES (1) ON CONFLICT (a) DO UPDATE SET a = 1, x.b = 2",
            "x.b",
            "x",
            &["b"],
        ),
    ] {
        let ast = crate::roundtrip(sql);
        let [Statement::Dml(change)] = &ast[..] else {
            panic!("{sql}")
        };
        let a = match &change.action {
            WriteAction::Update { assignments, .. } => assignments.last(),
            WriteAction::Insert { conflict, .. } => conflict.as_ref().unwrap().assignments.last(),
            WriteAction::Delete { .. } => None,
        }
        .unwrap();
        assert_eq!(a.column, column, "{sql}");
        assert_eq!(a.fields, fields, "{sql}");
        assert_eq!(
            a.position.get() as usize,
            sql.find(marker).unwrap() + 1,
            "{sql}"
        );
    }
    // Fields are semantic; source coordinates are not.
    let one = |sql| parse_sql(sql).unwrap();
    assert_ne!(one("UPDATE t SET a.b = 1"), one("UPDATE t SET a = 1"));
    assert_eq!(one("UPDATE t SET a.b = 1"), one("UPDATE t SET  a.b = 1"));
    // Subscript targets round-trip and are distinct from plain targets.
    let sub = one("UPDATE t SET a['k'][0] = 1");
    assert_eq!(parse_sql(&deparse_sql(&sub)).unwrap(), sub);
    assert_ne!(sub, one("UPDATE t SET a = 1"));
    // `.*` and empty subscripts remain unsupported syntax rather than bogus targets.
    for sql in [
        "UPDATE t SET a. = 1",
        "UPDATE t SET a.b. = 1",
        "UPDATE t SET a.* = 1",
        "UPDATE t SET a[] = 1",
        "UPDATE t SET .a = 1",
    ] {
        assert_eq!(parse_sql(sql).unwrap_err().code.as_str(), "42601", "{sql}");
    }
}
