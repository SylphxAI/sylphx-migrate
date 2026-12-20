//! VACUUM and ANALYZE syntax and canonical SQL roundtrips.

use sylphx_sql::{deparse::deparse, parser::parse_sql};

#[test]
fn maintenance_roundtrips_without_consuming_next_statement() {
    for sql in [
        "VACUUM",
        "VACUUM FULL FREEZE VERBOSE ANALYSE public.a (b, c), ONLY (\"D\") (e)",
        "VACUUM (ANALYSE on, FULL 0, FREEZE false, INDEX_CLEANUP auto, PARALLEL +2, BUFFER_USAGE_LIMIT '1MB') a",
        "ANALYZE VERBOSE a, pg_temp.b (c)",
        "ANALYSE (SKIP_LOCKED, VERBOSE off) a *",
    ] {
        let mut script = parse_sql(&format!("{sql}; SELECT 1")).unwrap();
        assert_eq!(script.len(), 2);
        let stmt = script.remove(0);
        assert_eq!(parse_sql(&deparse(&stmt)).unwrap(), [stmt], "{sql}");
    }
    for sql in [
        "VACUUM ()",
        "VACUUM t,",
        "ANALYZE t()",
        "ANALYZE (verbose = true)",
    ] {
        assert!(parse_sql(sql).is_err(), "{sql}");
    }
}
