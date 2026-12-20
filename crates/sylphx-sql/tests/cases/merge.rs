//! PostgreSQL MERGE grammar and deparse coverage.

use sylphx_sql::{deparse_sql, parse_client_sql};

#[test]
fn merge_round_trips_ordered_actions_inside_a_writable_cte() {
    let sql = "WITH m AS (MERGE INTO ONLY public.target AS t USING (VALUES (1, 'a')) AS s(id, v) ON t.id = s.id \
        WHEN MATCHED AND s.v IS NULL THEN DO NOTHING WHEN MATCHED THEN UPDATE SET v = s.v \
        WHEN NOT MATCHED BY TARGET THEN INSERT (id, v) VALUES (s.id, s.v) \
        WHEN NOT MATCHED BY SOURCE THEN DELETE RETURNING merge_action(), old.*, new.*) SELECT * FROM m";
    let parsed = parse_client_sql(sql).unwrap();
    assert_eq!(parse_client_sql(&deparse_sql(&parsed)).unwrap(), parsed);
}

#[test]
fn merge_rejects_illegal_and_unreachable_actions() {
    for suffix in [
        "WHEN MATCHED THEN INSERT VALUES (1)",
        "WHEN NOT MATCHED BY SOURCE THEN INSERT VALUES (1)",
        "WHEN NOT MATCHED BY TARGET THEN DELETE",
        "WHEN MATCHED THEN DO NOTHING WHEN MATCHED AND true THEN DELETE",
    ] {
        let error =
            parse_client_sql(&format!("MERGE INTO t USING s ON t.id=s.id {suffix}")).unwrap_err();
        assert_eq!(error.code.as_str(), "42601");
    }
}

#[test]
fn mixed_insert_targets_and_returning_aliases_round_trip() {
    for prefix in [
        "INSERT INTO t",
        "MERGE INTO t USING s ON false WHEN NOT MATCHED THEN INSERT",
    ] {
        let sql = format!(
            "{prefix} (id, a[2:], b.x, c) OVERRIDING USER VALUE VALUES (1, 2, 3, 4) RETURNING WITH (NEW AS n) n.id"
        );
        let parsed = parse_client_sql(&sql).unwrap();
        assert_eq!(parse_client_sql(&deparse_sql(&parsed)).unwrap(), parsed);
    }
}

#[test]
fn merge_returning_respects_hidden_names_and_quoted_aliases() {
    for sql in [
        "MERGE INTO public.dst AS d USING public.src AS s ON d.id = s.id \
         WHEN NOT MATCHED BY SOURCE THEN DELETE WHEN MATCHED THEN DO NOTHING \
         RETURNING WITH (NEW AS src, OLD AS dst) dst.id, src.id, merge_action()",
        "MERGE INTO dst AS d USING (a JOIN b USING (id)) AS j ON d.id = j.id \
         WHEN MATCHED THEN DELETE RETURNING WITH (OLD AS a, NEW AS b) a.id, b.id",
        "MERGE INTO dst USING src AS \"S\" ON true WHEN MATCHED THEN DELETE \
         RETURNING WITH (OLD AS s) s.id, \"S\".id",
    ] {
        let parsed = parse_client_sql(sql).unwrap();
        let canonical = deparse_sql(&parsed);
        assert_eq!(parsed, parse_client_sql(&canonical).unwrap(), "{canonical}");
    }
}

#[test]
fn merge_returning_reports_the_first_conflicting_option_at_its_keyword() {
    for (source, options, keyword, state, message) in [
        (
            "src",
            "NEW AS d, OLD AS src",
            "NEW",
            "42712",
            "table name \"d\" specified more than once",
        ),
        (
            "public.src",
            "OLD AS SRC",
            "OLD",
            "42712",
            "table name \"src\" specified more than once",
        ),
        (
            "(VALUES (1)) AS s(id)",
            "OLD AS o, NEW AS s",
            "NEW",
            "42712",
            "table name \"s\" specified more than once",
        ),
        (
            "a JOIN b AS r USING (id)",
            "OLD AS r",
            "OLD",
            "42712",
            "table name \"r\" specified more than once",
        ),
        (
            "src",
            "NEW AS x, OLD AS x",
            "OLD",
            "42712",
            "table name \"x\" specified more than once",
        ),
        (
            "src",
            "OLD AS x, OLD AS d",
            "OLD",
            "42601",
            "OLD cannot be specified multiple times",
        ),
        (
            "src",
            "NEW AS x, NEW AS y",
            "NEW",
            "42601",
            "NEW cannot be specified multiple times",
        ),
    ] {
        let sql = format!(
            "MERGE INTO \"表\" AS d USING {source} ON true WHEN NOT MATCHED BY SOURCE THEN DELETE RETURNING WITH ({options}) 1"
        );
        let error = parse_client_sql(&sql).unwrap_err();
        assert_eq!(error.code.as_str(), state, "{sql}");
        assert_eq!(error.message, message, "{sql}");
        let before = sql.rsplit_once(keyword).unwrap().0;
        assert_eq!(
            error.diagnostics().unwrap().position.unwrap().get() as usize,
            before.chars().count() + 1,
            "{sql}"
        );
    }
}

#[test]
fn returning_checks_source_names_across_data_changes() {
    for statement in [
        "MERGE INTO dst USING generate_series(1, 2) ON true WHEN MATCHED THEN DELETE",
        "UPDATE dst SET id = 1 FROM src AS generate_series",
        "DELETE FROM dst USING src AS generate_series",
    ] {
        let sql = format!("{statement} RETURNING WITH (OLD AS generate_series) 1");
        let error = parse_client_sql(&sql).unwrap_err();
        assert_eq!(error.code.as_str(), "42712", "{sql}");
        assert_eq!(
            error.message,
            "table name \"generate_series\" specified more than once"
        );
    }
}
