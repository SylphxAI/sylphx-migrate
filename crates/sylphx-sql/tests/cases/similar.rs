//! SQL regular-expression syntax must retain predicate precedence when deparsed.
use sylphx_sql::parse_sql;

#[test]
fn sql_regex_expression_round_trip() {
    for sql in [
        "SELECT x SIMILAR TO 'a%' AND y NOT SIMILAR TO 'b' ESCAPE '#' FROM x",
        "SELECT x = (y SIMILAR TO z), (x SIMILAR TO y) ~ z FROM x",
        "SELECT (x ~ y) SIMILAR TO (z || 'x') ESCAPE e::text FROM x",
        "SELECT substring('abc' SIMILAR 'a#\"b#\"c' ESCAPE '#')",
        "SELECT substring('abc' FROM 'a#\"b#\"c' FOR '#')",
        "SELECT substring('abc' FROM 'a(b)c')",
        "SELECT pg_catalog.similar_to_escape('a%'), similar FROM t AS similar",
    ] {
        crate::roundtrip(sql);
    }
    for sql in [
        "SELECT 'x' SIMILAR TO",
        "SELECT 'x' NOT SIMILAR TO 'y' ESCAPE",
        "SELECT substring('x' SIMILAR 'y')",
    ] {
        assert!(parse_sql(sql).is_err(), "{sql}");
    }
}

#[test]
fn substring_only_forces_integer_length_when_from_is_absent() {
    assert_eq!(
        crate::roundtrip("SELECT substring(s FOR n)"),
        crate::roundtrip("SELECT substring(s FROM 1 FOR n::pg_catalog.int4)"),
    );
    assert_eq!(
        crate::roundtrip("SELECT substring(s FOR esc FROM pat)"),
        crate::roundtrip("SELECT substring(s FROM pat FOR esc)"),
    );
    assert!(parse_sql("SELECT substring(s FOR)").is_err());
}
