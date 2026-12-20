//! Canonical SQL bytes and grouping for expression forms with shared rendering rules.

use sylphx_sql::{deparse, parse_sql};

fn assert_shape(input: &str, expected: &str) {
    let ast = parse_sql(input).unwrap();
    let [statement] = ast.as_slice() else {
        panic!("expected one statement: {input}");
    };
    let sql = deparse(statement);
    assert_eq!(sql, expected, "canonical SQL for {input}");
    assert_eq!(parse_sql(&sql).unwrap(), ast, "reparsed AST for {input}");
}

#[test]
fn operator_spelling_and_binding() {
    for (input, expected) in [
        (
            r#"select operator("Odd""Schema".-) (a + b), a operator(+) (b operator(-) c)"#,
            r#"SELECT OPERATOR("Odd""Schema".-) "a" + "b", "a" OPERATOR(+) ("b" OPERATOR(-) "c")"#,
        ),
        (
            r#"select a | (b | c), (a = b) = (c = d)"#,
            r#"SELECT "a" | ("b" | "c"), ("a" = "b") = ("c" = "d")"#,
        ),
        (
            r#"select (a = b) = some(array[true]), a operator("Odd""Schema".<>) all(array[2,3])"#,
            r#"SELECT ("a" = "b") = ANY (ARRAY[TRUE]), "a" OPERATOR("Odd""Schema".<>) ALL (ARRAY[2, 3])"#,
        ),
        (
            r#"select (a = any(array[1])) operator(=) true, a & any(array[1])"#,
            r#"SELECT ("a" = ANY (ARRAY[1])) OPERATOR(=) TRUE, "a" & ANY (ARRAY[1])"#,
        ),
    ] {
        assert_shape(input, expected);
    }
}

#[test]
fn pattern_spelling_escape_and_binding() {
    assert_shape(
        r#"select s like 'it''s%', s not ilike (p || '%') escape e'\\', s similar to 'a%'"#,
        r#"SELECT "s" LIKE 'it''s%', "s" NOT ILIKE "p" || '%' ESCAPE E'\\', "s" SIMILAR TO 'a%'"#,
    );
    assert_shape(
        r#"select (s not similar to p escape e'\\') operator(pg_catalog.=) false"#,
        r#"SELECT ("s" NOT SIMILAR TO "p" ESCAPE E'\\') OPERATOR("pg_catalog".=) FALSE"#,
    );
    assert_shape(
        r#"select s like (t like 'x') escape (esc is null), s similar to (t like 'x') escape (esc is null)"#,
        r#"SELECT "s" LIKE ("t" LIKE 'x') ESCAPE ("esc" IS NULL), "s" SIMILAR TO ("t" LIKE 'x') ESCAPE ("esc" IS NULL)"#,
    );
}

#[test]
fn typed_literal_and_cast_suffix_placement() {
    assert_shape(
        r#"select interval '1 02:03:04.567' day to second(3), x::interval day to second(3)"#,
        r#"SELECT interval '1 02:03:04.567' DAY TO SECOND(3), CAST("x" AS interval DAY TO SECOND(3))"#,
    );
    assert_shape(
        r#"select timestamp(3) with time zone '2020-01-01 00:00:00+00', "Type""Schema"."T" e'it''s\\'"#,
        r#"SELECT timestamp(3) WITH TIME ZONE '2020-01-01 00:00:00+00', "Type""Schema"."T" E'it''s\\'"#,
    );
}

#[test]
fn grouping_sets_round_trip() {
    assert_shape(
        "select grouping(a,b), count(*) from t group by distinct grouping sets (rollup((a,b)), cube(a), ())",
        r#"SELECT GROUPING("a", "b"), "count"(*) FROM "t" GROUP BY DISTINCT GROUPING SETS (ROLLUP (("a", "b")), CUBE ("a"), ())"#,
    );
}

#[test]
fn parenthesized_membership_preserves_query_cardinality() {
    assert_shape(
        "select 1 in ((values (1), (3)))",
        "SELECT 1 IN (VALUES (1), (3))",
    );
    assert_shape(
        "select 1 not in (((select 2)))",
        "SELECT 1 NOT IN (SELECT 2)",
    );
    assert_shape(
        "select 1 in ((select 1), (select 2))",
        "SELECT 1 IN ((SELECT 1), (SELECT 2))",
    );
    assert_shape(
        "select 1 in ((select 1) + 2)",
        "SELECT 1 IN ((SELECT 1) + 2)",
    );
}

#[test]
fn nested_query_continuations_in_expressions() {
    for sql in [
        "select 1 in ((select 2) union all select 1 intersect select 1)",
        "select 2 not in (((select 1) except select 2) order by 1 limit 1)",
        "select 3 = any ((values (1), (3)) offset 1)",
        "select 3 <> all ((select 1) union select 2)",
        "select ((values (2), (1)) order by 1 fetch first row only) + 1",
        "select 1 = any ((select array[1,2])::int[])",
        "select ((select 1 limit 1) union all select 2 limit 1)",
    ] {
        crate::roundtrip(sql);
    }
    crate::reject(&[
        "select 1 in ((select 1) union)",
        "select 1 in ((select 1),)",
        "select 1 in ((1) limit 1)",
        "select 1 = any ((select 1) order by)",
        "select ((select 1 limit 0) limit 1)",
        "select 1 in (((values (1) limit 1)) fetch first row only)",
    ]);
}

#[test]
fn values_identifier_or_query_in_parentheses() {
    assert_shape(
        "select (values), 1 in (values, 2), 1 = any (values), 1 in (values (1), (2))",
        r#"SELECT "values", 1 IN ("values", 2), 1 = ANY ("values"), 1 IN (VALUES (1), (2))"#,
    );
    for sql in [
        "select (values + 1), (values::int), 1 not in ((values)) from t",
        "select 1 = all (values.arr) from t as values",
        "select json_array(values, 2) from t",
        "select * from (values join t on values.k = t.k)",
        "insert into t (values, k) values (1, 2)",
        "insert into t (values) select 1",
        "insert into t (values (1), (2))",
    ] {
        crate::roundtrip(sql);
    }
    crate::reject(&[
        "select 1 in (values,)",
        "select 1 = any (values ())",
        "insert into t (values,) values (1)",
        "insert into t (values (1),)",
    ]);
}
