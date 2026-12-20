use crate::roundtrip;
use sylphx_sql::{
    Statement,
    ast_expr::Expr,
    ast_query::{Relation, SetExpr},
    parse_client_sql,
};

#[test]
fn lateral_ordinality_preserves_function_and_alias_lists() {
    for function in [
        "CAST(t.id AS bigint)",
        "COALESCE(t.id, 0)",
        "CURRENT_DATE",
        "CURRENT_TIMESTAMP(3)",
    ] {
        let sql = format!(
            "SELECT r.* FROM t LEFT JOIN LATERAL {function} WITH ORDINALITY AS r(value, n) ON true"
        );
        let Statement::Query(q) = crate::one(&sql) else {
            panic!("{sql}")
        };
        let SetExpr::Select(select) = &q.body else {
            panic!("{sql}")
        };
        let factor = &select.from[0].joins[0].right;
        assert!(factor.lateral);
        assert_eq!(factor.alias.as_deref(), Some("r"));
        assert_eq!(factor.columns, ["value", "n"]);
        assert!(
            matches!(&factor.source, Relation::RowsFrom { functions, ordinality: true } if functions.len() == 1 && functions[0].columns.is_empty())
        );
    }
    for sql in [
        "SELECT * FROM t CROSS JOIN LATERAL ROWS FROM (CAST(t.id AS int), CURRENT_DATE, COALESCE(t.id, 1)) AS r(a,b,c)",
        "SELECT * FROM LATERAL ROWS FROM (f() AS (id int)) WITH ORDINALITY AS r(id, n)",
        "SELECT * FROM LATERAL ROWS FROM (f()) AS r(id int)",
        "SELECT * FROM LATERAL unnest(a,b) WITH ORDINALITY AS r(x,y,n)",
        "SELECT * FROM LATERAL app.unnest(a,b) AS r(id int)",
        "SELECT * FROM LATERAL f(1, VARIADIC a) AS (id int)",
        "SELECT * FROM LATERAL f() filter, LATERAL g() within, LATERAL h() over",
    ] {
        roundtrip(sql);
    }
}

#[test]
fn outer_column_definitions_report_pg19_errors_at_first_column() {
    let ordinality = (
        "WITH ORDINALITY cannot be used with a column definition list",
        Some("Put the column definition list inside ROWS FROM()."),
    );
    let multiple = (
        "ROWS FROM() with multiple functions cannot have a column definition list",
        Some("Put a separate column definition list for each function inside ROWS FROM()."),
    );
    let duplicate = (
        "multiple column definition lists are not allowed for the same function",
        None,
    );
    for (from, (message, hint)) in [
        ("LATERAL f() WITH ORDINALITY AS r", ordinality),
        ("LATERAL ROWS FROM (f()) WITH ORDINALITY AS", ordinality),
        ("ROWS FROM (f(), g()) WITH ORDINALITY AS r", multiple),
        ("LATERAL ROWS FROM (unnest(a,b)) AS", multiple),
        ("LATERAL ROWS FROM (f() AS (x int)) AS r", duplicate),
        (
            "ROWS FROM (f(), g() AS (x int)) WITH ORDINALITY AS r",
            duplicate,
        ),
        (
            "LATERAL unnest(a,b) WITH ORDINALITY AS r",
            (
                "UNNEST() with multiple arguments cannot have a column definition list",
                Some(
                    "Use separate UNNEST() calls inside ROWS FROM(), and attach a column definition list to each one.",
                ),
            ),
        ),
    ] {
        let prefix = format!("SELECT '雪' FROM {from} (");
        let sql = format!("{prefix}id int, cost numeric(8,2))");
        let err = parse_client_sql(&sql).unwrap_err();
        assert_eq!(err.code.as_str(), "42601", "{sql}");
        assert_eq!(err.message, message, "{sql}");
        let d = err.diagnostics().unwrap();
        assert_eq!(d.hint.as_deref(), hint, "{sql}");
        assert_eq!(
            d.position.unwrap().get() as usize,
            prefix.chars().count() + 1,
            "{sql}"
        );
    }
}

#[test]
fn lateral_functions_are_windowless_in_both_from_forms() {
    for suffix in [
        "FILTER (WHERE true)",
        "WITHIN GROUP (ORDER BY x)",
        "IGNORE NULLS",
        "RESPECT NULLS",
        "OVER ()",
    ] {
        for source in [
            format!("f(x) {suffix}"),
            format!("ROWS FROM (f(x) {suffix})"),
        ] {
            let sql = format!("SELECT * FROM t CROSS JOIN LATERAL {source}");
            assert_eq!(
                parse_client_sql(&sql).unwrap_err().code.as_str(),
                "42601",
                "{sql}"
            );
        }
    }
    roundtrip(
        "SELECT count(*) FILTER (WHERE x > 0) OVER () FROM t CROSS JOIN LATERAL f(t.x) AS r(x)",
    );
}

#[test]
fn windowless_from_calls_preserve_sql_syntax_without_reclassifying_names() {
    let Statement::Query(q) = crate::one(
        r#"select * from lateral coalesce(1, 2) filter,
           rows from (greatest(1, 2), least(1, 2), nullif(1, 2), "coalesce"(1, 2), s.coalesce(1, 2))"#,
    ) else {
        panic!()
    };
    let SetExpr::Select(select) = &q.body else {
        panic!()
    };
    let first = &select.from[0].first;
    assert_eq!(first.alias.as_deref(), Some("filter"));
    assert!(matches!(&first.source, Relation::Function(Expr::Call(c)) if c.special));
    let Relation::RowsFrom { functions, .. } = &select.from[1].first.source else {
        panic!()
    };
    let special: Vec<_> = functions
        .iter()
        .map(|f| {
            let Expr::Call(c) = &f.function else { panic!() };
            c.special
        })
        .collect();
    assert_eq!(special, [true, true, true, false, false]);
}
