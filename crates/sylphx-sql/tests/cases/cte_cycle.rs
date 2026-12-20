use crate::roundtrip;
use sylphx_pg_error::SqlState;
use sylphx_sql::{Statement, parse_client_sql, parse_sql};

fn walk(hint: &str, mark: &str) -> String {
    format!(
        "WITH RECURSIVE walk(n) AS {hint} (VALUES (1) UNION ALL \
         SELECT n + 1 FROM walk WHERE n < 3) SEARCH DEPTH FIRST BY n SET ord \
         CYCLE n SET seen {mark} USING path SELECT * FROM walk"
    )
}

#[test]
fn cycle_constants_roundtrip_with_materialization_and_search() {
    for (hint, materialized, mark) in [
        ("", None, ""),
        ("MATERIALIZED", Some(true), "TO true DEFAULT false"),
        ("NOT MATERIALIZED", Some(false), "TO 1 DEFAULT 0"),
        ("", None, "TO 'visited' DEFAULT NULL"),
        ("", None, "TO 1.5 DEFAULT 0.0"),
        ("", None, "TO B'1010' DEFAULT X'0'"),
        ("", None, "TO numeric(4,1) '1' DEFAULT numeric(4,1) '0'"),
        ("", None, "TO interval '1' day DEFAULT interval '0' day"),
    ] {
        let sql = walk(hint, mark);
        let stmts = roundtrip(&sql);
        let Statement::Query(query) = &stmts[0] else {
            panic!("expected query")
        };
        let with = query.with.as_ref().unwrap();
        assert!(with.recursive);
        let cte = &with.ctes[0];
        assert_eq!(cte.materialized, materialized);
        assert!(cte.search.as_ref().unwrap().depth_first);
        let cycle = cte.cycle.as_ref().unwrap();
        assert_eq!(cycle.mark.is_some(), !mark.is_empty());
        assert_eq!(
            cycle.default_pos.map(|pos| pos.get() as usize),
            sql.split_once("DEFAULT ")
                .map(|(before, _)| before.len() + "DEFAULT ".len() + 1)
        );
    }
}

#[test]
fn cycle_mark_and_default_are_constants_not_expressions() {
    // # marks the first token outside the constant production.
    for bad in [
        "#$1",
        "#(1)",
        "#-1",
        "#current_date",
        "#CAST(1 AS int)",
        "#(SELECT 1)",
        "1 #+ 2",
        "'x'#::text",
        "true #AND false",
        "#n",
        "#abs(1)",
    ] {
        for mark in [
            format!("TO {bad} DEFAULT 0"),
            format!("TO 'π' DEFAULT {bad}"),
        ] {
            let marked = walk("NOT MATERIALIZED", &mark);
            let position = marked.split_once('#').unwrap().0.chars().count() + 1;
            let sql = marked.replace('#', "");
            for err in [
                parse_sql(&sql).unwrap_err(),
                parse_client_sql(&sql).unwrap_err(),
            ] {
                assert_eq!(err.code, SqlState::SYNTAX_ERROR, "{sql}");
                assert_eq!(
                    err.diagnostics().unwrap().position.unwrap().get() as usize,
                    position,
                    "{sql}"
                );
            }
        }
    }
}
