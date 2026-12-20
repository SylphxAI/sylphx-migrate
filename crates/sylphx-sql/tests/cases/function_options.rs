//! CREATE FUNCTION options round-trip without interpreting the body.
use sylphx_sql::{
    Statement,
    ast_ddl::{Ddl, FunctionOption},
    deparse_sql, parse_sql,
};

#[test]
fn function_options_and_table_returns_round_trip() {
    for sql in [
        r#"CREATE OR REPLACE FUNCTION ship."Lookup"(IN parcel int, stamp timestamp with time zone)
        RETURNS TABLE ("Order" int, label text) LANGUAGE plpgsql STABLE
        SECURITY DEFINER SET search_path TO ship, pg_temp SET application_name FROM CURRENT
        RETURNS NULL ON NULL INPUT PARALLEL RESTRICTED ROWS 8.25 COST +12
        AS $fn$BEGIN RETURN QUERY SELECT parcel, 'out'; END;$fn$"#,
        r"CREATE FUNCTION decode(x text) RETURNS text AS E'SELECT x || ''a\\b''' LANGUAGE sql
          IMMUTABLE STRICT SECURITY INVOKER NOT LEAKPROOF PARALLEL SAFE COST 1e2 SET search_path = DEFAULT",
        "CREATE FUNCTION tags() RETURNS SETOF text LANGUAGE sql CALLED ON NULL INPUT LEAKPROOF VOLATILE PARALLEL UNSAFE ROWS -1 AS 'SELECT ''tag'''",
    ] {
        let statements = parse_sql(sql).unwrap();
        assert_eq!(
            parse_sql(&deparse_sql(&statements)).unwrap(),
            statements,
            "{sql}"
        );
    }
    let statements = parse_sql(
        "CREATE FUNCTION tags() RETURNS TABLE (tag text) LANGUAGE sql ROWS 1 AS 'SELECT ''tag'''",
    )
    .unwrap();
    let [Statement::Ddl(ddl)] = statements.as_slice() else {
        panic!("expected DDL");
    };
    let Ddl::Function(spec) = ddl.as_ref() else {
        panic!("expected function");
    };
    assert_eq!(spec.table_returns[0].0, "tag");
    assert_eq!(spec.table_returns[0].1.name, ["text"]);
    assert_eq!(spec.options, [FunctionOption::Rows("1".into())]);
    assert_eq!(spec.body, ["SELECT 'tag'"]);
}

#[test]
fn incomplete_function_clauses_fail_syntax() {
    for clause in [
        "RETURNS TABLE ()",
        "RETURNS TABLE (label)",
        "RETURNS int PARALLEL YES",
        "RETURNS int COST many",
        "RETURNS int ROWS",
        "RETURNS int RETURNS NULL ON INPUT",
        "RETURNS int SET search_path FROM DEFAULT",
    ] {
        let sql = format!("CREATE FUNCTION parcel() {clause} LANGUAGE sql AS 'SELECT 1'");
        assert_eq!(parse_sql(&sql).unwrap_err().code.as_str(), "42601", "{sql}");
    }
}
