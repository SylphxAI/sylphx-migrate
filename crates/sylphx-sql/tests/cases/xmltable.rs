use super::*;
use sylphx_sql::{
    ast_expr::Expr,
    ast_query::{Relation, SetExpr, XmlPassing, XmlTableColumn},
    visit::query_expressions,
};

#[test]
fn xmltable_from_and_join() {
    for sql in [
        "SELECT * FROM XMLTABLE('/r' PASSING $1 COLUMNS id int, n FOR ORDINALITY)",
        "SELECT t.* FROM docs d LEFT JOIN LATERAL XMLTABLE(XMLNAMESPACES('urn:x' AS x, 'urn:z' AS \"Z\"), '/x:r' PASSING BY REF d.doc BY VALUE COLUMNS n FOR ORDINALITY, \"ID\" int NOT NULL PATH '@id', amount numeric(10,2) DEFAULT 1 + 2 PATH 'price' NULL) AS t(i, j, k) ON true",
        "SELECT * FROM XMLTABLE(XMLNAMESPACES(DEFAULT $1), ('/' || $2) PASSING ($3::xml) BY REF COLUMNS x text PATH ('@' || $4) DEFAULT ('a' || $5)) x",
        "SELECT * FROM XMLTABLE('/a' PASSING BY VALUE docs[1] COLUMNS b boolean DEFAULT (a AND b) NOT NULL)",
        "SELECT * FROM public.xmltable(1)",
    ] {
        roundtrip(sql);
    }
}

#[test]
fn xmltable_structured_operands() {
    let Statement::Query(mut q) = one(
        "SELECT * FROM XMLTABLE(XMLNAMESPACES($1 AS ns), $2 PASSING BY VALUE $3 BY REF COLUMNS n FOR ORDINALITY, v text PATH $4 DEFAULT $5 NOT NULL)",
    ) else {
        panic!()
    };
    let SetExpr::Select(s) = &q.body else {
        panic!()
    };
    let Relation::XmlTable(t) = &s.from[0].first.source else {
        panic!()
    };
    assert_eq!(t.before, Some(XmlPassing::Value));
    assert_eq!(t.after, Some(XmlPassing::Ref));
    assert_eq!(t.namespaces[0].1.as_deref(), Some("ns"));
    assert!(matches!(
        t.columns.as_slice(),
        [
            XmlTableColumn::Ordinality(_),
            XmlTableColumn::Value {
                nullable: Some(false),
                ..
            }
        ]
    ));
    let mut params = Vec::new();
    query_expressions(&mut q, &mut |e| {
        if let Expr::Parameter(i) = e {
            params.push(*i);
        }
        Ok::<_, ()>(())
    })
    .unwrap();
    assert_eq!(params, [1, 2, 3, 4, 5]);
}

#[test]
fn xmltable_malformed_clauses() {
    for body in [
        "",
        "'/x', doc",
        "XMLNAMESPACES(), '/' PASSING d COLUMNS x int",
        "XMLNAMESPACES('uri'), '/' PASSING d COLUMNS x int",
        "XMLNAMESPACES('uri' AS p) '/' PASSING d COLUMNS x int",
        "'/' || path PASSING d COLUMNS x int",
        "'/' PASSING d::xml COLUMNS x int",
        "'/' PASSING BY COPY d COLUMNS x int",
        "'/' PASSING d BY COLUMNS x int",
        "'/' PASSING d",
        "'/' PASSING d COLUMNS",
    ] {
        reject(&[&format!("SELECT * FROM XMLTABLE({body})")]);
    }
    for col in [
        "x",
        "x int,",
        "x FOR OFFSET",
        "x FOR ORDINALITY NULL",
        "x int PATH",
        "x int DEFAULT",
        "x int NOT",
        "x int NULL NOT NULL",
        "x int PATH 'a' PATH 'b'",
        "x int DEFAULT 1 DEFAULT 2",
        "x int DEFAULT a AND b",
    ] {
        reject(&[&format!(
            "SELECT * FROM XMLTABLE('/' PASSING d COLUMNS {col})"
        )]);
    }
}
