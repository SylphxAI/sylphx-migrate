//! LISTEN, UNLISTEN and NOTIFY grammar and canonical SQL round trips.

use sylphx_sql::{Statement, deparse};

fn assert_notifications(sql: &str, expected: &[Statement]) {
    assert_eq!(crate::roundtrip(sql), expected, "{sql}");
}

#[test]
fn notification_statements_fold_and_unquote_channel_identifiers() {
    assert_notifications(
        r#"LiStEn MiXeD; UnLiStEn MiXeD; nOtIfY MiXeD;
            LISTEN "MiXeD"; LISTEN "a.b"; UNLISTEN "a""b";
            UNLISTEN *; UNLISTEN "*"; LISTEN NOTIFY; LISTEN ÄX; LISTEN "select";"#,
        &[
            Statement::Listen("mixed".into()),
            Statement::Unlisten(Some("mixed".into())),
            Statement::Notify {
                channel: "mixed".into(),
                payload: None,
            },
            Statement::Listen("MiXeD".into()),
            Statement::Listen("a.b".into()),
            Statement::Unlisten(Some("a\"b".into())),
            Statement::Unlisten(None),
            Statement::Unlisten(Some("*".into())),
            Statement::Listen("notify".into()),
            Statement::Listen("Äx".into()),
            Statement::Listen("select".into()),
        ],
    );
    assert_eq!(deparse(&Statement::Unlisten(None)), "UNLISTEN *");
    assert_eq!(
        deparse(&Statement::Unlisten(Some("*".into()))),
        r#"UNLISTEN "*""#,
    );
}

#[test]
fn notify_payload_is_an_optional_decoded_string_literal() {
    assert_notifications(
        r#"NOTIFY ch; NOTIFY ch, ''; NOTIFY "MiX", 'it''s; fine';
            NOTIFY ch, E'backslash\\and\nnewline'; NOTIFY ch, $tag$dollar's$tag$;"#,
        &[
            Statement::Notify {
                channel: "ch".into(),
                payload: None,
            },
            Statement::Notify {
                channel: "ch".into(),
                payload: Some(String::new()),
            },
            Statement::Notify {
                channel: "MiX".into(),
                payload: Some("it's; fine".into()),
            },
            Statement::Notify {
                channel: "ch".into(),
                payload: Some("backslash\\and\nnewline".into()),
            },
            Statement::Notify {
                channel: "ch".into(),
                payload: Some("dollar's".into()),
            },
        ],
    );
}

#[test]
fn channel_names_clip_to_63_decoded_bytes_on_a_utf8_boundary() {
    let ascii = "A".repeat(63);
    let fits = format!("{}雪", "A".repeat(60)); // 63 bytes, including the whole final character.
    let crosses = "A".repeat(61); // The next 3-byte character cannot fit at all.
    let decoded_quotes = "\"".repeat(32);
    assert_notifications(
        &format!(
            r#"LISTEN {ascii}; UNLISTEN {ascii}Z; NOTIFY "{fits}Z", 'keep';
                LISTEN {crosses}雪Z; UNLISTEN U&"{crosses}\96EA";
                LISTEN "{}";"#,
            "\"\"".repeat(32),
        ),
        &[
            Statement::Listen(ascii.to_ascii_lowercase()),
            Statement::Unlisten(Some(ascii.to_ascii_lowercase())),
            Statement::Notify {
                channel: fits,
                payload: Some("keep".into()),
            },
            Statement::Listen(crosses.to_ascii_lowercase()),
            Statement::Unlisten(Some(crosses)),
            Statement::Listen(decoded_quotes),
        ],
    );
}

#[test]
fn invalid_notification_grammar_returns_syntax_errors() {
    crate::reject(&[
        "LISTEN",
        "UNLISTEN",
        "NOTIFY",
        r#"LISTEN """#,
        r#"UNLISTEN """#,
        r#"NOTIFY "", 'payload'"#,
        r#"LISTEN U&"""#,
        "LISTEN 'ch'",
        "LISTEN select",
        "LISTEN ch.other",
        "LISTEN *",
        "LISTEN ch, 'payload'",
        "UNLISTEN * ch",
        "UNLISTEN ch, other",
        "NOTIFY *",
        "NOTIFY ch,",
        "NOTIFY ch 'payload'",
        "NOTIFY ch, 1",
        "NOTIFY ch, NULL",
        "NOTIFY ch, $1",
        "NOTIFY ch, 'a' || 'b'",
        "NOTIFY ch, 'a', 'b'",
    ]);
}
