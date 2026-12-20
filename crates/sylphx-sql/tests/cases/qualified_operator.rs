//! Qualified operators keep their precedence and schema through deparsing.
use sylphx_sql::parse_sql;

#[test]
fn infix_operator_round_trip() {
    for sql in [
        "SELECT 10 OPERATOR(pg_catalog.+) 2 * 3",
        "SELECT (1 + 2) OPERATOR(pg_catalog.*) 3",
        "SELECT 1 OPERATOR(+) (2 OPERATOR(+) 3)",
        "SELECT 'a' OPERATOR(\"Mixed\".!~*) '^a$' COLLATE pg_catalog.default",
    ] {
        crate::roundtrip(sql);
    }
    for sql in [
        "SELECT 1 OPERATOR(pg_catalog.) 2",
        "SELECT 1 OPERATOR(pg_catalog.+ 2",
        "SELECT 1 OPERATOR(pg_catalog.+)",
        "SELECT 1 OPERATOR(AND) 2",
    ] {
        assert!(parse_sql(sql).is_err(), "{sql}");
    }
}

#[test]
fn root_operators_round_trip_with_custom_precedence() {
    for sql in [
        "SELECT |/ float8 '64' AS eight, ||/ float8 '27' AS three",
        "SELECT |/4*4, (|/4)*4, ||/(-8), OPERATOR(pg_catalog.||/) (8 + 0)",
    ] {
        crate::roundtrip(sql);
    }
}

#[test]
fn bitwise_operator_locations_do_not_affect_round_trip() {
    for sql in [
        "SELECT (~ 1) + 4, ~ 1 + 4, 1 | 2 & 4, 4 >> 1 + 1",
        "SELECT (~ (1 & 4)), ~ 1 & 4, ~ ~ 1, 1 << (1 << 2)",
        "SELECT OPERATOR(pg_catalog.~) 1 + 4, 1 OPERATOR(pg_catalog.<<) 2",
        "SELECT 1 | 2 AS a GROUP BY 1 | 2 ORDER BY 1 | 2",
    ] {
        crate::roundtrip(sql);
    }
}
