//! CREATE TABLE WITH (...) storage parameters render values like stock defGetString.
use sylphx_sql::ast_ddl::{Ddl, RelOption};
use sylphx_sql::{Statement, deparse, parse_sql};

fn options(sql: &str) -> Vec<RelOption> {
    let [statement] = parse_sql(sql).unwrap().try_into().unwrap();
    assert_eq!(
        parse_sql(&deparse(&statement)).unwrap(),
        std::slice::from_ref(&statement)
    );
    let Statement::Ddl(ddl) = statement else {
        panic!("{sql}")
    };
    let Ddl::Table(table) = *ddl else {
        panic!("{sql}")
    };
    table.options
}

#[test]
fn storage_parameters_keep_order_namespace_and_defgetstring_text() {
    let got = options(
        "CREATE TABLE t (i int) USING heap WITH (FiLLFaCToR=30, autovacuum_enabled = off, \
         vacuum_truncate, toast.x = 'a b', \"Q\" = FaLS, n = -10.0, m = +007, o = -2147483648, \
         big = 99999999999, r = TRUE, ty = int, q = a.b)",
    );
    assert_eq!(
        got.iter()
            .map(|o| (o.namespace.as_deref(), o.name.as_str(), o.value.as_deref()))
            .collect::<Vec<_>>(),
        [
            (None, "fillfactor", Some("30")),
            (None, "autovacuum_enabled", Some("off")),
            (None, "vacuum_truncate", None),
            (Some("toast"), "x", Some("a b")),
            (None, "Q", Some("fals")),
            (None, "n", Some("-10.0")),
            (None, "m", Some("7")),
            (None, "o", Some("-2147483648")),
            (None, "big", Some("99999999999")),
            (None, "r", Some("true")),
            (None, "ty", Some("pg_catalog.int4")),
            (None, "q", Some("a.b")),
        ]
    );
    assert!(options("CREATE TABLE t (i int) WITHOUT OIDS").is_empty());
    for bad in [
        "CREATE TABLE t (i int) WITH (f = -x)",
        "CREATE TABLE t (i int) WITH ()",
    ] {
        assert_eq!(parse_sql(bad).unwrap_err().code.as_str(), "42601", "{bad}");
    }
}

#[test]
fn typed_table_and_expression_field_selection_roundtrip() {
    for sql in [
        "CREATE TABLE persons OF person_type",
        "CREATE TABLE persons2 OF person_type (id WITH OPTIONS PRIMARY KEY, UNIQUE (name))",
        "CREATE TABLE persons3 OF person_type (PRIMARY KEY (id), name NOT NULL DEFAULT '')",
        "SELECT length($1.name)",
    ] {
        let parsed = parse_sql(sql).unwrap();
        let rendered = sylphx_sql::deparse_sql(&parsed);
        assert_eq!(parse_sql(&rendered).unwrap(), parsed, "{sql} -> {rendered}");
    }
}
