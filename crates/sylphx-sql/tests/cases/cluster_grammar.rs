//! PostgreSQL accepts both CLUSTER spellings for a named table and index.
use sylphx_sql::{deparse_sql, parse_sql};

#[test]
fn legacy_cluster_normalizes_to_the_modern_spelling() {
    let modern = r#"CLUSTER app."To On" USING "Index"; SELECT 1"#;
    let legacy = r#"CLUSTER "Index" ON app."To On"; SELECT 1"#;
    let expected = parse_sql(modern).unwrap();
    let parsed = parse_sql(legacy).unwrap();
    assert_eq!(parsed, expected);
    assert_eq!(deparse_sql(&parsed), deparse_sql(&expected));
    assert_eq!(parse_sql(&deparse_sql(&parsed)).unwrap(), expected);
}

#[test]
fn legacy_cluster_rejects_a_qualified_index_or_a_second_index() {
    crate::reject(&[
        "CLUSTER app.idx ON app.table1",
        "CLUSTER idx ON app.table1 USING idx2",
        "CLUSTER idx ON",
    ]);
}
