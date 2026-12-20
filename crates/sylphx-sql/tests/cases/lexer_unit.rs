//! Scanner token, span and literal conformance cases.

use sylphx_pg_error::SqlState;
use sylphx_sql::lexer::tokenize;
use sylphx_sql::token::{Keyword, TokenKind};

#[test]
fn lexes_identifiers_strings_dollar_quotes_numbers_and_ops() {
    let sql = r#"
        /* outer /* nested */ comment */
        SELECT FooBar, "Mixed""Case", 'it''s', E'a\nb\x41\u0042', $$dollar$$, $tag$body$tag$,
               B'1010', X'ff', 1_000_000, 0x1_A, 3.14_15e-2, $1,
               a::int4 || b->>'k' #>> '{a}' @> '<@' ?& ?| && << >> ~* !~* != <> <= >= ^
        -- trailing comment
    "#;
    let toks = tokenize(sql).unwrap();
    let kinds: Vec<_> = toks.into_iter().map(|t| t.kind).collect();
    assert_eq!(kinds[0], TokenKind::Keyword(Keyword::Select));
    assert_eq!(
        kinds[1],
        TokenKind::Ident {
            value: "foobar".into(),
            quoted: false
        }
    );
    assert_eq!(
        kinds[3],
        TokenKind::Ident {
            value: "Mixed\"Case".into(),
            quoted: true
        }
    );
    assert_eq!(kinds[5], TokenKind::StringLit("it's".into()));
    assert_eq!(kinds[7], TokenKind::StringLit("a\nbAB".into()));
    assert_eq!(kinds[9], TokenKind::StringLit("dollar".into()));
    assert_eq!(kinds[11], TokenKind::StringLit("body".into()));
    assert_eq!(kinds[13], TokenKind::BitStringLit("1010".into()));
    assert_eq!(kinds[15], TokenKind::HexStringLit("ff".into()));
    assert_eq!(kinds[17], TokenKind::IntLit("1000000".into()));
    assert_eq!(kinds[19], TokenKind::IntLit("26".into()));
    assert_eq!(kinds[21], TokenKind::FloatLit("3.1415e-2".into()));
    assert_eq!(kinds[23], TokenKind::Param(1));
    assert!(kinds.contains(&TokenKind::ColonColon));
    assert!(kinds.contains(&TokenKind::Op("||".into())));
    assert!(kinds.contains(&TokenKind::Op("->>".into())));
    assert!(kinds.contains(&TokenKind::Op("#>>".into())));
    assert!(kinds.contains(&TokenKind::Op("@>".into())));
    assert!(kinds.contains(&TokenKind::Op("?&".into())));
    assert!(kinds.contains(&TokenKind::Op("?|".into())));
    assert!(kinds.contains(&TokenKind::Op("&&".into())));
    assert!(kinds.contains(&TokenKind::Op("<<".into())));
    assert!(kinds.contains(&TokenKind::Op(">>".into())));
    assert!(kinds.contains(&TokenKind::Op("~*".into())));
    assert!(kinds.contains(&TokenKind::Op("!~*".into())));
    assert!(kinds.contains(&TokenKind::NotEq));
    assert!(kinds.contains(&TokenKind::Caret));
}

#[test]
fn adjacent_newline_strings_concatenate() {
    let toks = tokenize("SELECT 'foo'\n'bar'").unwrap();
    assert_eq!(toks[1].kind, TokenKind::StringLit("foobar".into()));
}

#[test]
fn reports_exact_1based_error_positions() {
    let err = tokenize("SELECT 'unterminated").unwrap_err();
    assert_eq!(err.code, SqlState::SYNTAX_ERROR);
    assert_eq!(
        err.diagnostics()
            .unwrap()
            .position
            .map(std::num::NonZeroU32::get),
        Some(8)
    );

    let err2 = tokenize("SELECT /* open /* inner */").unwrap_err();
    assert_eq!(err2.code, SqlState::SYNTAX_ERROR);
    assert_eq!(
        err2.diagnostics()
            .unwrap()
            .position
            .map(std::num::NonZeroU32::get),
        Some(8)
    );
}

#[test]
fn line_comments_end_on_cr_lf_and_crlf() {
    // Both CR and LF are newlines in PostgreSQL's scanner.
    for newline in ["\r", "\n", "\r\n"] {
        let sql = format!("SELECT -- comment{newline}1");
        let tokens = tokenize(&sql).unwrap();
        assert_eq!(tokens[1].kind, TokenKind::IntLit("1".into()));
        assert_eq!(tokens[1].span.start, sql.len() - 1);

        let sql = format!("SELECT 'one' -- comment{newline}'two'");
        let tokens = tokenize(&sql).unwrap();
        assert_eq!(tokens[1].kind, TokenKind::StringLit("onetwo".into()));
    }
}

#[test]
fn decimal_literals_reject_adjacent_utf8_identifier() {
    for literal in ["123é", "0.5é", ".5é", "1e2é"] {
        let error = tokenize(&format!("SELECT {literal}")).unwrap_err();
        assert_eq!(error.code, SqlState::SYNTAX_ERROR);
        assert_eq!(
            error
                .diagnostics()
                .unwrap()
                .position
                .map(std::num::NonZeroU32::get),
            Some(8)
        );
        assert_eq!(error.message, "trailing junk after numeric literal");
    }
    let separated = tokenize("SELECT 123 é").unwrap();
    assert_eq!(separated[1].kind, TokenKind::IntLit("123".into()));
    assert!(matches!(&separated[2].kind, TokenKind::Ident { value, .. } if value == "é"));
}

#[test]
fn continuation_preserves_literal_values_and_byte_spans() {
    let cases = [
        (
            "'é' -- continue\r\n'it''s'",
            TokenKind::StringLit("éit's".into()),
        ),
        ("E'\\xC3'\n'\\xA9'", TokenKind::StringLit("é".into())),
        (
            "U&'é!D83D'\n'!DE00' UESCAPE '!'",
            TokenKind::StringLit("é😀".into()),
        ),
        ("B'10'\n'01'", TokenKind::BitStringLit("1001".into())),
    ];
    for (literal, kind) in cases {
        let sql = format!("{literal} /* boundary */ , tail");
        let tokens = tokenize(&sql).unwrap();
        assert_eq!(tokens[0].kind, kind, "{literal}");
        assert_eq!(tokens[0].span.start, 0, "{literal}");
        assert_eq!(tokens[0].span.end, literal.len(), "{literal}");
        assert_eq!(tokens[1].kind, TokenKind::Comma, "{literal}");
    }

    let sql = "U&'é'\n/* no continuation */\n'!0041'";
    let tokens = tokenize(sql).unwrap();
    assert_eq!(tokens[0].kind, TokenKind::StringLit("é".into()));
    assert_eq!(tokens[0].span.end, "U&'é'".len());
    assert_eq!(tokens[1].kind, TokenKind::StringLit("!0041".into()));
}

#[test]
fn keyword_alias_preserves_canonical_spelling_and_parser_flags() {
    let tokens = tokenize("AnAlYsE LEFT café").unwrap();
    assert_eq!(tokens[0].kind, TokenKind::Keyword(Keyword::Analyze));
    assert_eq!(tokens[1].kind, TokenKind::Keyword(Keyword::Left));
    assert_eq!(Keyword::from_lower("analyse"), Some(Keyword::Analyze));
    assert_eq!(Keyword::from_lower("ANALYSE"), None);
    assert_eq!(Keyword::Analyze.as_str(), "analyze");
    assert!(Keyword::Analyze.is_reserved());
    assert!(Keyword::Analyze.stops_implicit_alias());
    assert!(!Keyword::Left.is_reserved());
    assert!(Keyword::Left.stops_implicit_alias());
    assert!(
        matches!(&tokens[2].kind, TokenKind::Ident { value, quoted: false } if value == "café")
    );
}
