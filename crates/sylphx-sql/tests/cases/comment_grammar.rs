//! COMMENT ON addresses and text round-trip independently of object existence.

use sylphx_sql::{Statement, ast_comment::CommentKind, ast_ddl::Ddl, parse_sql};

#[test]
fn comment_addresses_and_text() {
    for sql in [
        r#"COMMENT ON TABLE shipping."Order" IS 'driver''s copy; review'"#,
        r#"COMMENT ON COLUMN shipping."Order"."Due Date" IS 'Date de dépôt'"#,
        "COMMENT ON INDEX shipping.one_order IS NULL",
        "COMMENT ON VIEW shipping.receipts IS $body$read only$body$",
        "COMMENT ON SEQUENCE shipping.order_seq IS 'ticket numbers'",
        "COMMENT ON SCHEMA shipping IS ''",
        "COMMENT ON ROLE dispatcher IS 'shared description'",
        "COMMENT ON CONSTRAINT positive ON shipping.receipts IS 'business rule'",
        "COMMENT ON TYPE timestamp with time zone IS 'instant'",
        "COMMENT ON FUNCTION shipping.next_order IS 'bare name'",
        "COMMENT ON FUNCTION shipping.next_order() IS 'zero arguments'",
        "COMMENT ON TRIGGER t ON shipping IS 'audit trigger'",
    ] {
        crate::roundtrip(sql);
    }
    let sql = r"COMMENT ON FUNCTION shipping.next_order(IN p integer, OUT label text) IS E'line\nnext\\end'";
    let parsed = crate::roundtrip(sql);
    let [Statement::Ddl(ddl)] = parsed.as_slice() else {
        panic!("expected COMMENT DDL");
    };
    let Ddl::Comment(spec) = ddl.as_ref() else {
        panic!("expected COMMENT");
    };
    assert!(matches!(spec.kind, CommentKind::Object(_)));
    let [arg] = spec.object.signature.as_deref().unwrap() else {
        panic!("expected just the input type");
    };
    assert_eq!(arg.name, ["integer"]);
    assert_eq!(spec.text.as_deref(), Some("line\nnext\\end"));
}

#[test]
fn comment_does_not_accept_expressions_or_incomplete_addresses() {
    for sql in [
        "COMMENT ON TABLE shipments IS",
        "COMMENT ON TABLE shipments IS 5",
        "COMMENT ON TABLE shipments IS 'a' || 'b'",
        "COMMENT ON COLUMN shipping IS 'bad'",
        "COMMENT ON CONSTRAINT fk IS 'bad'",
        "COMMENT ON FUNCTION f(int,) IS 'bad'",
        "COMMENT ON TRIGGER t IS 'bad'",
    ] {
        assert_eq!(parse_sql(sql).unwrap_err().code.as_str(), "42601", "{sql}");
    }
}
