//! PostgreSQL prefix type-name constants and their shared prefixes with column/function syntax.

use sylphx_sql::{Statement, ast_expr::Expr, ast_query::SetExpr};

#[test]
fn typed_literals_round_trip_with_their_precedence_and_type_names() {
    let sql = "SELECT NOT boolean 'f', char 'c' = char 'c', text 'x' || name 'y',         varchar(2) 'abc', character varying(1) 'z', pg_catalog.int8 '4',         timestamp WITH TIME ZONE '2020-01-01 00:00:00+00',         double precision '1.5', float(24) '1.5', \"char\" 'a', \"MySchema\".\"T\" 'it''s'";
    let ast = crate::roundtrip(sql);
    let [Statement::Query(query)] = ast.as_slice() else {
        panic!("expected SELECT statement");
    };
    let SetExpr::Select(select) = &query.body else {
        panic!("expected SELECT body");
    };
    assert!(matches!(&select.items[0].expr, Expr::Unary("NOT", expr)
        if matches!(&**expr, Expr::TypedLiteral(v, ty) if v == "f" && ty.name == ["boolean"])));
    assert!(matches!(&select.items[1].expr, Expr::Binary(a, op, b)
        if op == "=" && a == b && matches!(&**a, Expr::TypedLiteral(v, _) if v == "c")));
    assert!(matches!(&select.items[5].expr, Expr::TypedLiteral(v, ty)
        if v == "4" && ty.name == ["pg_catalog", "int8"]));
    assert!(matches!(&select.items[9].expr, Expr::TypedLiteral(v, ty)
        if v == "a" && ty.name == ["char"] && !ty.builtin));
    assert!(matches!(&select.items[10].expr, Expr::TypedLiteral(v, ty)
        if v == "it's" && ty.name == ["MySchema", "T"]));
}

#[test]
fn calls_and_subscripts_are_distinct_from_prefix_casts() {
    let _ast = crate::roundtrip("SELECT text, app.f(app.f(1)), (t.a)[1], app.f(1) AS name");
    crate::reject(&[
        "SELECT int4[] '{1,2}'",
        "SELECT int(1) '1'",
        "SELECT double precision(1) '1'",
        "SELECT varchar(1 + 1) 'xx'",
        "SELECT app.f() 'x'",
        "SELECT app.f(DISTINCT 1) 'x'",
        "SELECT app.f(1 ORDER BY 2) 'x'",
        "SELECT app.f(a => 1) 'x'",
    ]);
}
