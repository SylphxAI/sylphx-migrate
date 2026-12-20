//! PostgreSQL 19 frame_extent checks happen before binding or planning.
use crate::{reject, roundtrip};
use sylphx_pg_error::SqlState;
use sylphx_sql::{
    Statement,
    ast_expr::{Bound, Expr},
    ast_query::SetExpr,
    parse_client_sql, parse_sql,
};

#[test]
fn frame_errors_identify_the_offending_bound() {
    let bad_start = "frame start cannot be UNBOUNDED FOLLOWING";
    let bad_end = "frame end cannot be UNBOUNDED PRECEDING";
    let after_current = "frame starting from current row cannot have preceding rows";
    let after_following = "frame starting from following row cannot have preceding rows";
    for (extent, message) in [
        ("|UNBOUNDED FOLLOWING", bad_start),
        ("|0 FOLLOWING", after_following),
        (
            "BETWEEN |UNBOUNDED FOLLOWING AND UNBOUNDED PRECEDING",
            bad_start,
        ),
        ("BETWEEN CURRENT ROW AND |UNBOUNDED PRECEDING", bad_end),
        ("BETWEEN CURRENT ROW AND |(1 + 2) PRECEDING", after_current),
        ("BETWEEN $1 FOLLOWING AND |CURRENT ROW", after_following),
        ("BETWEEN 1 FOLLOWING AND |0 PRECEDING", after_following),
    ] {
        for prefix in [
            "SELECT 'π', sum(x) OVER (ORDER BY x ROWS ",
            "SELECT 'π' WINDOW unused AS (ORDER BY x GROUPS ",
            "WITH q AS (SELECT 'π', count(*) OVER (ORDER BY x RANGE ",
        ] {
            let suffix = if prefix.starts_with("WITH") {
                ")) SELECT 1"
            } else {
                ")"
            };
            let marked = format!("{prefix}{extent}{suffix}");
            let pos = marked.split_once('|').unwrap().0.chars().count() + 1;
            let sql = marked.replace('|', "");
            for err in [
                parse_sql(&sql).unwrap_err(),
                parse_client_sql(&sql).unwrap_err(),
            ] {
                assert_eq!(err.code, SqlState::WINDOWING_ERROR, "{sql}: {err}");
                assert_eq!(err.message, message, "{sql}");
                assert_eq!(
                    err.diagnostics().unwrap().position.unwrap().get() as usize,
                    pos,
                    "{sql}"
                );
            }
        }
    }
}

#[test]
fn legal_frames_preserve_shorthand_and_empty_ranges() {
    for unit in ["ROWS", "RANGE", "GROUPS"] {
        for extent in [
            "UNBOUNDED PRECEDING",
            "CURRENT ROW",
            "$1 PRECEDING",
            "BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING",
            "BETWEEN 1 PRECEDING AND 2 PRECEDING EXCLUDE TIES",
            "BETWEEN 3 FOLLOWING AND 1 FOLLOWING EXCLUDE CURRENT ROW",
            "BETWEEN CURRENT ROW AND 0 FOLLOWING",
            "BETWEEN 0 PRECEDING AND CURRENT ROW",
        ] {
            roundtrip(&format!(
                "SELECT count(*) OVER (ORDER BY x {unit} {extent}) FROM t"
            ));
        }
    }
}

#[test]
fn current_is_only_special_before_row() {
    let ast =
        roundtrip("SELECT 1 WINDOW w AS (ROWS current PRECEDING), v AS (ROWS current() PRECEDING)");
    let Statement::Query(query) = &ast[0] else {
        panic!("expected query")
    };
    let SetExpr::Select(select) = &query.body else {
        panic!("expected SELECT")
    };
    let frame = select.windows[0].1.frame.as_ref().unwrap();
    assert!(
        matches!(&frame.start, Bound::Offset(Expr::Name(name), false) if name.as_slice() == ["current"])
    );
    assert!(frame.end.is_none());
    assert!(matches!(
        &select.windows[1].1.frame.as_ref().unwrap().start,
        Bound::Offset(Expr::Call(_), false)
    ));
}

#[test]
fn incomplete_extents_remain_syntax_errors() {
    reject(&[
        "SELECT count(*) OVER (ROWS BETWEEN 1 FOLLOWING AND)",
        "SELECT count(*) OVER (ROWS BETWEEN CURRENT ROW AND 1)",
        "SELECT count(*) OVER (ROWS CURRENT)",
    ]);
}
