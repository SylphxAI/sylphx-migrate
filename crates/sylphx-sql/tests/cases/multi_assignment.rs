//! `SET (a, b) = ROW(...)` decomposes like PostgreSQL's analysis.
use sylphx_sql::{deparse_sql, parse_sql};

#[test]
fn row_sources_decompose_round_trip_and_reject_with_stock_errors() {
    let one = |sql: &str| parse_sql(sql).unwrap();
    for (multi, single) in [
        (
            "UPDATE t SET (c,b,a) = ('bugle', b+11, DEFAULT) WHERE c = 'foo'",
            "UPDATE t SET c = 'bugle', b = b+11, a = DEFAULT WHERE c = 'foo'",
        ),
        (
            "UPDATE t SET (a) = ROW(1), b = 2 FROM u",
            "UPDATE t SET a = 1, b = 2 FROM u",
        ),
        (
            "INSERT INTO t VALUES (1) ON CONFLICT (a) DO UPDATE SET (b, x.c) = (excluded.b, 2)",
            "INSERT INTO t VALUES (1) ON CONFLICT (a) DO UPDATE SET b = excluded.b, x.c = 2",
        ),
    ] {
        let ast = one(multi);
        assert_eq!(ast, one(single), "{multi}");
        assert_eq!(one(&deparse_sql(&ast)), ast, "{multi}");
    }
    let star = one("UPDATE t SET (a,b) = ROW(v.*) FROM v");
    assert_eq!(one(&deparse_sql(&star)), star);
    let source =
        "source for a multiple-column UPDATE item must be a sub-SELECT or ROW() expression";
    let count = "number of columns does not match number of values";
    for (sql, code, message, marker) in [
        ("UPDATE t SET (a,b) = (1, 2, 3)", "42601", count, "(1"),
        ("UPDATE t SET b = 1, (a,b) = ROW(1)", "42601", count, "ROW"),
        ("UPDATE t SET (a,b) = (v.*) FROM v", "0A000", source, "v.*"),
        ("UPDATE t SET (a) = (( 1 ))", "0A000", source, "1"),
    ] {
        let err = parse_sql(sql).unwrap_err();
        let position = err.diagnostics().and_then(|d| d.position).unwrap().get() as usize;
        assert_eq!(
            (err.code.as_str(), err.message.as_str()),
            (code, message),
            "{sql}"
        );
        assert_eq!(position, sql.find(marker).unwrap() + 1, "{sql}");
    }
}
