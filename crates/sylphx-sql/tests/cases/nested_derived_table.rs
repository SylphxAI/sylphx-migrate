//! Parser regression for redundant parentheses around derived tables.

use sylphx_pg_error::SqlState;
use sylphx_sql::{
    Statement,
    ast_query::{Factor, Query, Relation, Select, SetExpr, SetOperator},
    deparse_sql, parse_sql,
};

fn select(body: &SetExpr) -> &Select {
    let SetExpr::Select(select) = body else {
        panic!("expected SELECT, got {body:?}");
    };
    select
}

fn derived(factor: &Factor) -> &Query {
    let Relation::Query(query) = &factor.source else {
        panic!("expected derived table, got {factor:?}");
    };
    query
}

fn from(sql: &str) -> Vec<Factor> {
    let parsed = parse_sql(sql).unwrap();
    let canonical = deparse_sql(&parsed);
    assert_eq!(parse_sql(&canonical).unwrap(), parsed, "{canonical}");
    let Statement::Query(query) = &parsed[0] else {
        panic!("expected query: {sql}");
    };
    select(&query.body)
        .from
        .iter()
        .map(|t| t.first.clone())
        .collect()
}

#[test]
fn nested_from_queries_preserve_aliases_scope_and_limits() {
    let aliased = from("SELECT * FROM ((SELECT 1 AS x)) ss");
    assert_eq!(aliased[0].alias.as_deref(), Some("ss"));
    assert!(matches!(derived(&aliased[0]).body, SetExpr::Nested(_)));

    let unaliased = from("SELECT * FROM ((SELECT 1 AS x)), ((SELECT * FROM ((SELECT 2 AS y))))");
    assert_eq!(unaliased.len(), 2);
    for factor in &unaliased {
        assert!(factor.alias.is_none() && factor.columns.is_empty());
        assert!(matches!(derived(factor).body, SetExpr::Nested(_)));
    }

    let renamed =
        from("SELECT ss.renamed FROM ((SELECT ss.x FROM (SELECT 1 AS x) ss)) AS ss(renamed)");
    assert_eq!(renamed[0].alias.as_deref(), Some("ss"));
    assert_eq!(renamed[0].columns, ["renamed"]);
    let SetExpr::Nested(inner) = &derived(&renamed[0]).body else {
        panic!("expected nested query");
    };
    assert_eq!(
        select(&inner.body).from[0].first.alias.as_deref(),
        Some("ss")
    );

    let lateral = from("SELECT * FROM LATERAL ((VALUES (1))) AS ss(x)");
    assert!(lateral[0].lateral);
    assert!(matches!(derived(&lateral[0]).body, SetExpr::Nested(_)));

    let scoped = from(
        "SELECT * FROM (((SELECT 1 AS x) UNION ALL SELECT 2 ORDER BY x DESC LIMIT 1) \
        UNION ALL SELECT 3) q",
    );
    let query = derived(&scoped[0]);
    let SetExpr::Op(left, SetOperator::Union, true, _) = &query.body else {
        panic!("expected outer UNION ALL");
    };
    let SetExpr::Nested(inner) = left.as_ref() else {
        panic!("expected a scoped left set operand");
    };
    assert!(matches!(
        inner.body,
        SetExpr::Op(_, SetOperator::Union, true, _)
    ));
    assert_eq!(inner.order.len(), 1);
    assert!(inner.limit.is_some());
    assert!(query.order.is_empty() && query.limit.is_none());

    for sql in [
        "SELECT * FROM ((SELECT 1 AS x) a JOIN (SELECT 2 AS y) b ON true) j",
        "SELECT * FROM (((SELECT 1 AS x)) a JOIN (SELECT 2 AS y) b ON true) j",
        "SELECT * FROM ((a JOIN b USING (x)) JOIN c USING (x)) j",
    ] {
        let grouped = from(sql);
        assert_eq!(grouped[0].alias.as_deref(), Some("j"));
        assert!(matches!(&grouped[0].source, Relation::Group(group) if group.joins.len() == 1));
    }

    crate::reject(&[
        "SELECT * FROM ((SELECT 1 AS x) ss",
        "SELECT * FROM ((SELECT 1 AS x))) ss",
        "SELECT * FROM ((SELECT 1 AS x), (SELECT 2 AS y))",
        "SELECT * FROM ((SELECT 1) UNION)",
        "SELECT * FROM ((SELECT 1)) AS ss()",
    ]);
    for (depth, expected) in [(24, None), (64, Some(SqlState::STATEMENT_TOO_COMPLEX))] {
        let sql = format!(
            "SELECT * FROM {}SELECT 1{}",
            "(".repeat(depth),
            ")".repeat(depth)
        );
        assert_eq!(parse_sql(&sql).err().map(|err| err.code), expected, "{sql}");
    }
}

#[test]
fn parenthesized_query_options_share_one_plan_level() {
    let sql = "SELECT * FROM (((VALUES (3), (1), (2) LIMIT 1) OFFSET 1) ORDER BY 1) AS v(x)";
    crate::roundtrip(sql);
    let factors = from(sql);
    let query = derived(&factors[0]);
    assert!(matches!(query.body, SetExpr::Values(_)));
    assert_eq!(query.order.len(), 1);
    assert!(query.limit.is_some() && query.offset.is_some());

    crate::roundtrip("SELECT ((SELECT x FROM t ORDER BY x) FETCH FIRST ROW WITH TIES)");
    crate::roundtrip("(SELECT 1 ORDER BY 1 OFFSET 1) UNION SELECT 2 ORDER BY 1 OFFSET 0");
    crate::reject(&[
        "((SELECT 1 ORDER BY 1)) ORDER BY 1",
        "SELECT 1 IN ((VALUES (1) OFFSET 1) OFFSET 2)",
        "WITH a AS (SELECT 1) (WITH b AS (SELECT 2) SELECT * FROM b)",
    ]);
}

#[test]
fn duplicate_order_points_at_outer_clause() {
    let sql = "((SELECT 1 ORDER BY 1)) ORDER BY 1";
    let err = parse_sql(sql).unwrap_err();
    assert_eq!(err.code, SqlState::SYNTAX_ERROR);
    assert_eq!(err.message, "multiple ORDER BY clauses not allowed");
    assert_eq!(
        err.diagnostics().unwrap().position,
        std::num::NonZeroU32::new((sql.rfind("ORDER").unwrap() + 1) as u32)
    );
}
