//! Compound schema statements survive parser/deparser round trips.

#[test]
fn schema_element_boundaries_round_trip_without_semicolons() {
    let sql = "CREATE SCHEMA AUTHORIZATION CURRENT_ROLE
        CREATE VIEW v AS SELECT id FROM t
        CREATE SEQUENCE s
        CREATE TABLE t (id int PRIMARY KEY, ref int REFERENCES t DEFERRABLE NOT ENFORCED)
        CREATE UNIQUE INDEX t_ref_idx ON t (ref)
        GRANT SELECT ON v TO PUBLIC; SELECT 1";
    let statements = crate::roundtrip(sql);
    assert_eq!(statements.len(), 2);
}

#[test]
fn schema_element_grammar_refuses_guarded_or_recursive_compounds() {
    crate::reject(&[
        "CREATE SCHEMA IF NOT EXISTS s CREATE TABLE t (i int)",
        "CREATE SCHEMA s CREATE SCHEMA z",
    ]);
}

#[test]
fn alter_schema_and_reindex_table_round_trip() {
    use sylphx_sql::{StatementSafetySummary, deparse::DdlKind};
    for (sql, expected_kind, expected_concurrent) in [
        (
            "ALTER SCHEMA old_ns RENAME TO new_ns",
            DdlKind::AlterSchema,
            false,
        ),
        (
            "ALTER SCHEMA new_ns OWNER TO alice",
            DdlKind::AlterSchema,
            false,
        ),
        ("REINDEX TABLE public.items", DdlKind::ReindexTable, false),
        (
            "REINDEX TABLE CONCURRENTLY public.items",
            DdlKind::ReindexTable,
            true,
        ),
    ] {
        let stmts = crate::roundtrip(sql);
        assert_eq!(stmts.len(), 1, "{sql}");
        let safety = StatementSafetySummary::inspect(&stmts[0]);
        assert_eq!(safety.kind, Some(expected_kind), "{sql}");
        assert_eq!(safety.concurrently, expected_concurrent, "{sql}");
    }
}
