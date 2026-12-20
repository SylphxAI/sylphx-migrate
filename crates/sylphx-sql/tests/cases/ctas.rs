//! Grammar and canonical SQL for query-backed table creation.

use sylphx_sql::{Statement, deparse::deparse, parser::parse_sql};

#[test]
fn table_as_and_select_into_are_distinct_from_reads_and_literal_table_ddl() {
    for sql in [
        "CREATE TABLE a AS SELECT 1 AS x",
        "CREATE TEMP TABLE IF NOT EXISTS a (x,y) USING heap AS VALUES (1, 'x') WITH NO DATA",
        "CREATE TABLE a AS WITH q AS (SELECT 1 i) SELECT * FROM q WITH DATA",
        "WITH q AS (SELECT 1 AS i) SELECT i INTO TEMP TABLE a FROM q UNION SELECT 2 ORDER BY 1",
    ] {
        let ast = parse_sql(sql).unwrap();
        assert!(matches!(&ast[..], [Statement::CreateTableAs(_)]), "{sql}");
        assert_eq!(parse_sql(&deparse(&ast[0])).unwrap(), ast);
    }
    assert!(matches!(
        &parse_sql("CREATE TABLE t(a int)").unwrap()[..],
        [Statement::Ddl(_)]
    ));
    for sql in [
        "SELECT * FROM (SELECT 1 INTO hidden) q",
        "CREATE TABLE t AS SELECT 1 INTO hidden",
        "WITH q AS (SELECT 1 INTO hidden) SELECT * FROM q",
        "INSERT INTO t SELECT 1 INTO hidden",
        "SELECT 1 UNION SELECT 2 INTO hidden",
        "SELECT 1 INTO t(a)",
    ] {
        assert!(parse_sql(sql).is_err(), "{sql}");
    }
}
