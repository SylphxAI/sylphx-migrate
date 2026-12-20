use crate::roundtrip;
use sylphx_pg_error::SqlState;
use sylphx_sql::{
    Statement,
    ast_expr::Expr,
    ast_query::{Grouping, SetExpr},
    parse_client_sql, parse_sql,
};

#[test]
fn grouping_items_and_expression_lists_have_distinct_grammars() {
    let sql = "SELECT count(*) FROM t GROUP BY DISTINCT GROUPING SETS ((), \
        ROLLUP ((a,b), cube(c)), GROUPING SETS (CUBE (rollup(a), (SELECT 1)), (a,b)))";
    let parsed = roundtrip(sql);
    let Statement::Query(q) = &parsed[0] else {
        panic!("expected query")
    };
    let SetExpr::Select(select) = &q.body else {
        panic!("expected SELECT")
    };
    let group = &select.group;
    assert!(group.distinct);
    use Grouping::{Cube, Key, Product, Rollup, Sets};
    assert_eq!(
        group.sets,
        [Sets(vec![
            Product(vec![]),
            Rollup(vec![Product(vec![Key(0), Key(1)]), Key(2)]),
            Sets(vec![
                Cube(vec![Key(3), Key(4)]),
                Product(vec![Key(5), Key(6)])
            ]),
        ])]
    );
    assert!(matches!(group.keys[2], Expr::Call(_)));
    assert!(matches!(group.keys[3], Expr::Call(_)));
    assert!(matches!(group.keys[4], Expr::Subquery(_)));
    roundtrip("SELECT count(*) FROM t GROUP BY ALL (SELECT 1), ((a+b)*2), (cube(a), b)");
}

#[test]
fn empty_sets_and_grouping_sets_are_not_expressions() {
    for item in [
        "CUBE ((#))",
        "ROLLUP (a, (#))",
        "GROUPING SETS ((a, (#)))",
        "CUBE (GROUPING #SETS (a,b))",
        "GROUPING SETS ((GROUPING #SETS (a)))",
        "ROLLUP (#)",
    ] {
        let marked = format!("SELECT count(*) FROM π GROUP BY {item}");
        let pos = marked.split_once('#').unwrap().0.chars().count() + 1;
        let sql = marked.replace('#', "");
        for err in [
            parse_sql(&sql).unwrap_err(),
            parse_client_sql(&sql).unwrap_err(),
        ] {
            assert_eq!(err.code, SqlState::SYNTAX_ERROR, "{sql}");
            assert_eq!(
                err.diagnostics().unwrap().position.unwrap().get() as usize,
                pos,
                "{sql}"
            );
        }
    }
}

#[test]
fn grouping_limits_count_units_and_pre_distinct_alternatives() {
    let prefix = "SELECT count(*) FROM π GROUP BY DISTINCT ";
    let twelve = "(a,b),a,b,c,a,b,c,a,b,c,a,b";
    roundtrip(&format!("{prefix}CUBE({twelve})"));
    roundtrip(&format!("{prefix}ROLLUP({twelve},c)"));
    let before = format!("{prefix}GROUPING SETS ((), ");
    let sql = format!("{before}CUBE({twelve},c))");
    let err = parse_client_sql(&sql).unwrap_err();
    assert_eq!(err.code, SqlState::TOO_MANY_COLUMNS);
    assert_eq!(err.message, "CUBE is limited to 12 elements");
    assert_eq!(
        err.diagnostics().unwrap().position.unwrap().get() as usize,
        before.chars().count() + 1
    );
    for item in [
        format!("GROUPING SETS (CUBE({twelve}), ())"),
        format!("CUBE({twelve}), ROLLUP(a)"),
    ] {
        let err = parse_client_sql(&format!("{prefix}{item}")).unwrap_err();
        assert_eq!(err.code, SqlState::STATEMENT_TOO_COMPLEX);
        assert_eq!(err.message, "too many grouping sets present (maximum 4096)");
        assert!(err.diagnostics().and_then(|d| d.position).is_none());
    }
    let empty = ["GROUPING SETS ((),())"; 13].join(",");
    let err = parse_sql(&format!("{prefix}{empty}")).unwrap_err();
    assert_eq!(err.code, SqlState::STATEMENT_TOO_COMPLEX);
    assert_eq!(
        err.diagnostics().unwrap().position.unwrap().get() as usize,
        prefix.chars().count() + 1
    );
}
