//! Anonymous block syntax and round trips through the canonical deparser.
use sylphx_sql::{Statement, ast_ddl::SourcePos};

#[test]
fn anonymous_body_is_a_decoded_string_and_language_can_be_on_either_side() {
    let body = "BEGIN RAISE NOTICE 'a; b'; END;";
    for sql in [
        "DO $$BEGIN RAISE NOTICE 'a; b'; END;$$; SELECT 1",
        "do language PLpgSQL $tag$BEGIN RAISE NOTICE 'a; b'; END;$tag$; SELECT 1",
        "DO 'BEGIN RAISE NOTICE ''a; b''; END;' LANGUAGE \"plpgsql\"; SELECT 1",
    ] {
        let stmts = crate::roundtrip(sql);
        assert_eq!(stmts.len(), 2, "{sql}");
        assert_eq!(
            stmts[0],
            Statement::Do {
                code: body.into(),
                language: "plpgsql".into(),
                body_position: SourcePos(None),
            },
        );
    }
    crate::reject(&[
        "DO;",
        "DO (SELECT 1);",
        "DO LANGUAGE plpgsql;",
        "DO LANGUAGE plpgsql $$BEGIN END;$$ LANGUAGE plpgsql;",
    ]);
}
