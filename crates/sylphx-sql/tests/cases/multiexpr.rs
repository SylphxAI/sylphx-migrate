//! `(a, b) = (SELECT ...)` keeps one shared sub-SELECT per group and
//! deparses back to the grouped form, so replay runs it once per row.
use sylphx_sql::{Statement, ast::WriteAction, deparse_sql, parse_sql};

#[test]
fn sub_select_groups_round_trip() {
    let sql = "UPDATE t o SET x = 1, (b, a) = (SELECT a + 1, b FROM t i WHERE i.a = o.a), c = 2";
    let ast = parse_sql(sql).unwrap();
    let deparsed = deparse_sql(&ast);
    assert!(
        deparsed.contains(" SET \"x\" = 1, (\"b\", \"a\") = (SELECT "),
        "{deparsed}"
    );
    assert_eq!(parse_sql(&deparsed).unwrap(), ast);
    let [Statement::Dml(change)] = &ast[..] else {
        panic!()
    };
    let WriteAction::Update { assignments, .. } = &change.action else {
        panic!()
    };
    let multi: Vec<_> = assignments.iter().map(|a| a.multi).collect();
    assert_eq!(multi, [None, Some((1, 2)), Some((2, 2)), None]);
    assert_eq!(assignments[1].value, assignments[2].value);
    let conflict = "INSERT INTO u VALUES (1) ON CONFLICT (a) DO UPDATE SET (b, a) = (SELECT b, a FROM u i WHERE i.a = excluded.a)";
    let ast = parse_sql(conflict).unwrap();
    assert_eq!(parse_sql(&deparse_sql(&ast)).unwrap(), ast);
}
