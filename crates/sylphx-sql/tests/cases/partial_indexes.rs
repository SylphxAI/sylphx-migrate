//! Round-trip index predicates, including the two distinct ON CONFLICT WHERE clauses.

use sylphx_sql::{
    Statement,
    ast::{ConflictTarget, WriteAction},
    ast_ddl::Ddl,
    ast_expr::Expr,
    deparse_sql, parse_sql,
};

#[test]
fn create_and_infer_partial_indexes() {
    let sql = r#"CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS active_name
        ON assets.entries (tenant, "Name") WHERE retired IS NULL;
        CREATE INDEX recent ON assets.entries (tenant DESC) WHERE rank > 10;
        INSERT INTO assets.entries (tenant, "Name") VALUES (1, 'entry')
        ON CONFLICT ("Name", tenant) WHERE retired IS NULL
        DO UPDATE SET "Name" = excluded."Name" WHERE entries.tenant > 0"#;
    let parsed = parse_sql(sql).unwrap();
    let rendered = deparse_sql(&parsed);
    assert_eq!(parse_sql(&rendered).unwrap(), parsed);
    let [
        Statement::Ddl(unique),
        Statement::Ddl(plain),
        Statement::Dml(insert),
    ] = parsed.as_slice()
    else {
        panic!("expected two indexes and one insert");
    };
    let (Ddl::Index(unique), Ddl::Index(plain)) = (unique.as_ref(), plain.as_ref()) else {
        panic!("expected index DDL");
    };
    assert!(unique.unique && unique.concurrently && unique.if_not_exists);
    assert!(!plain.unique && matches!(&plain.filter, Some(Expr::Binary(_, op, _)) if op == ">"));
    let WriteAction::Insert {
        conflict: Some(c), ..
    } = &insert.action
    else {
        panic!("expected ON CONFLICT clause");
    };
    let Some(ConflictTarget::Index(keys, predicate)) = &c.target else {
        panic!("expected column inference clause");
    };
    assert_eq!(
        keys,
        &[
            Expr::Name(vec!["Name".into()].into()),
            Expr::Name(vec!["tenant".into()].into())
        ]
    );
    assert!(matches!(predicate, Some(Expr::Is(_, false, "NULL"))));
    assert_eq!(predicate, &unique.filter);
    assert!(matches!(&c.filter, Some(Expr::Binary(_, op, _)) if op == ">"));
}

#[test]
fn incomplete_predicates_are_not_accepted() {
    for sql in [
        "CREATE UNIQUE INDEX ix ON entries(name) WHERE",
        "INSERT INTO entries VALUES (1) ON CONFLICT (name) WHERE DO NOTHING",
        "INSERT INTO entries VALUES (1) ON CONFLICT WHERE retired IS NULL DO NOTHING",
    ] {
        assert_eq!(parse_sql(sql).unwrap_err().code.as_str(), "42601", "{sql}");
    }
}

#[test]
fn index_opclass_parameters_round_trip() {
    let sql = "CREATE INDEX brin_ix ON brin_tbl USING brin (\
        a bytea_bloom_ops(n_distinct_per_range = -1.1, false_positive_rate = 0.01), \
        b int8_minmax_multi_ops(values_per_range = 16)\
    ) WITH (pages_per_range = 1)";
    let parsed = parse_sql(sql).unwrap();
    let rendered = deparse_sql(&parsed);
    assert_eq!(parse_sql(&rendered).unwrap(), parsed);
    let [Statement::Ddl(ddl)] = parsed.as_slice() else {
        panic!("expected index DDL");
    };
    let Ddl::Index(index) = ddl.as_ref() else {
        panic!("expected CREATE INDEX");
    };
    assert_eq!(index.opclass_options.len(), 2);
    assert_eq!(index.opclass_options[0].len(), 2);
    assert_eq!(index.opclass_options[0][0].name, "n_distinct_per_range");
    assert_eq!(index.opclass_options[0][0].value.as_deref(), Some("-1.1"));
    assert_eq!(index.opclass_options[1][0].name, "values_per_range");
    assert_eq!(index.opclass_options[1][0].value.as_deref(), Some("16"));
}
