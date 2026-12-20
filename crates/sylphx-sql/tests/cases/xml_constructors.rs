use super::*;
use sylphx_sql::{ast_expr::Expr, ast_query::SetExpr, visit::query_expressions};

#[test]
fn xml_constructors_roundtrip() {
    for sql in [
        "SELECT xmlelement(NAME foo), xmlelement(NAME select, 'text', 1 + 2)",
        "SELECT XMLELEMENT(NAME book, XMLATTRIBUTES(b.id, b.title AS \"book-title\")) FROM books b",
        "SELECT XMLFOREST(d.id, upper(d.name) AS name, (SELECT 1) AS order) FROM docs d",
        "SELECT xmlelement(NAME root, xmlelement(NAME child), xmlforest(t.x, t.y)) FROM t",
        "SELECT * FROM LATERAL xmlelement(NAME root, $1) WITH ORDINALITY AS t(x,n)",
        "SELECT * FROM ROWS FROM (xmlforest($1 AS a), xmlelement(NAME b)) AS t",
        "SELECT public.xmlelement(1), \"xmlforest\"(), \"xmlattributes\"(1)",
    ] {
        roundtrip(sql);
    }
}

#[test]
fn xml_constructor_structure_and_traversal() {
    let Statement::Query(mut q) = one(
        "SELECT xmlelement(NAME \"Doc\", xmlattributes($1 AS id, t.lang), $2, xmlforest($3 + $4 AS \"Total\")) FROM t",
    ) else {
        panic!()
    };
    let SetExpr::Select(select) = &q.body else {
        panic!()
    };
    let Expr::XmlElement(element) = &select.items.as_slice()[0].expr else {
        panic!()
    };
    assert_eq!(element.name, "Doc");
    assert_eq!(element.attributes[0].alias.as_deref(), Some("id"));
    assert_eq!(element.attributes[1].alias, None);
    let Expr::XmlForest(values) = &element.content[1] else {
        panic!()
    };
    assert_eq!(values[0].alias.as_deref(), Some("Total"));
    let mut params = vec![];
    query_expressions(&mut q, &mut |expr| {
        if let Expr::Parameter(i) = expr {
            params.push(*i);
        }
        Ok::<_, ()>(())
    })
    .unwrap();
    assert_eq!(params, [1, 2, 3, 4]);
}

#[test]
fn reject_malformed_xml_constructors() {
    reject(&[
        "SELECT xmlelement()",
        "SELECT xmlelement(foo)",
        "SELECT xmlelement(NAME 'foo')",
        "SELECT xmlelement(NAME x,)",
        "SELECT xmlelement(NAME x, xmlattributes())",
        "SELECT xmlelement(NAME x, xmlattributes(a b))",
        "SELECT xmlelement(NAME x, 1, xmlattributes(a))",
        "SELECT xmlelement(NAME x, xmlattributes(a), xmlattributes(b))",
        "SELECT xmlelement(NAME x, 1 AS value)",
        "SELECT xmlforest()",
        "SELECT xmlforest(*)",
        "SELECT xmlforest(a b)",
        "SELECT xmlforest(a AS)",
        "SELECT xmlforest(a,)",
        "SELECT xmlattributes(a)",
        "SELECT * FROM xmlelement(1)",
        "SELECT * FROM ROWS FROM (xmlforest())",
    ]);
}

#[test]
fn xmlparse_roundtrip() {
    for sql in [
        "SELECT xmlparse(document '<root/>'), XMLPARSE(CONTENT '<a/><b/>' STRIP WHITESPACE)",
        "SELECT xmlelement(NAME root, xmlparse(content (SELECT body FROM t) preserve whitespace))",
        "SELECT xmlparse(document preserve), xmlparse(content strip) FROM t",
        "SELECT * FROM LATERAL xmlparse(content $1) AS t(x)",
        "SELECT * FROM ROWS FROM (xmlparse(document $1 strip whitespace)) AS t",
        "SELECT public.xmlparse(1), \"xmlparse\"(1, 2)",
    ] {
        roundtrip(sql);
    }
}

#[test]
fn xmlparse_structure_and_traversal() {
    use sylphx_sql::ast_expr::{XmlOption, XmlWhitespace};
    let Statement::Query(mut q) = one(
        "SELECT xmlparse(document $1 || $2 preserve whitespace), xmlparse(content $3 strip whitespace), xmlparse(content $4)",
    ) else {
        panic!()
    };
    let mut clauses = vec![];
    let mut params = vec![];
    query_expressions(&mut q, &mut |expr| {
        match expr {
            Expr::XmlParse {
                form, whitespace, ..
            } => clauses.push((*form, *whitespace)),
            Expr::Parameter(i) => params.push(*i),
            _ => {}
        }
        Ok::<_, ()>(())
    })
    .unwrap();
    assert_eq!(
        clauses,
        [
            (XmlOption::Document, Some(XmlWhitespace::Preserve)),
            (XmlOption::Content, Some(XmlWhitespace::Strip)),
            (XmlOption::Content, None),
        ]
    );
    assert_eq!(params, [1, 2, 3, 4]);
}

#[test]
fn reject_malformed_xmlparse() {
    reject(&[
        "SELECT xmlparse()",
        "SELECT xmlparse('<doc/>')",
        "SELECT xmlparse(document)",
        "SELECT xmlparse(\"content\" $1)",
        "SELECT xmlparse(content *)",
        "SELECT xmlparse(document, $1)",
        "SELECT xmlparse(content $1, $2)",
        "SELECT xmlparse(document $1 preserve)",
        "SELECT xmlparse(content $1 strip whitespace preserve whitespace)",
        "SELECT xmlparse(content $1 whitespace)",
        "SELECT * FROM xmlparse($1)",
        "SELECT * FROM ROWS FROM (xmlparse(document $1 strip))",
    ]);
}
