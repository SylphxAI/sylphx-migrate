//! SQL contracts checked both for shape and parse–deparse equivalence.
use crate::roundtrip;
use sylphx_pg_error::{Datum, Oid, SqlState};
use sylphx_sql::ast_ddl::ObjectKind;
use sylphx_sql::ast_expr::{Expr, Literal};
use sylphx_sql::ast_query::{SetExpr, SetOperator};
use sylphx_sql::deparse::DdlKind;
use sylphx_sql::span::{Location, location};
use sylphx_sql::{Statement, StatementSafetySummary, deparse, deparse_sql, parse_sql};

#[test]
fn query_grammar() {
    for sql in [
        "SELECT DISTINCT ON (e.user_id) e.* FROM app.events e WHERE e.active ORDER BY e.user_id ASC, e.ts DESC NULLS LAST LIMIT $3 OFFSET 1",
        "WITH RECURSIVE r(n) AS (VALUES (1) UNION ALL SELECT n+1 FROM r WHERE n < 4) SELECT * FROM r",
        "WITH edited AS (DELETE FROM events WHERE archived RETURNING id) SELECT count(*) FROM edited",
        "SELECT * FROM a INNER JOIN b USING (id) LEFT OUTER JOIN LATERAL (SELECT 2 AS x) s ON true RIGHT JOIN c ON true FULL JOIN d ON true CROSS JOIN e",
        "SELECT * FROM (a NATURAL LEFT JOIN b) q CROSS JOIN LATERAL generate_series(1, q.id) s(n)",
        "SELECT 1 UNION SELECT 2 INTERSECT ALL SELECT 3 EXCEPT (SELECT 4 ORDER BY 1 LIMIT 2)",
        "SELECT * FROM t FOR UPDATE OF t NOWAIT FOR SHARE OF t SKIP LOCKED",
        "EXPLAIN (VERBOSE, COSTS OFF) WITH x AS (SELECT * FROM (SELECT id FROM sample FOR UPDATE) AS s) SELECT * FROM x",
        "SELECT avg((SELECT avg(b.id ORDER BY (SELECT avg(a.id) FROM sample c)) FROM sample b)) FROM sample a",
        "SELECT sum(amount) OVER w FROM events WINDOW w AS (PARTITION BY tenant ORDER BY ts NULLS FIRST ROWS BETWEEN 2 PRECEDING AND CURRENT ROW)",
        "SELECT avg(x) OVER (ORDER BY k RANGE BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING EXCLUDE TIES) FROM t",
    ] {
        roundtrip(sql);
    }
    let statements = roundtrip("SELECT 1 UNION SELECT 2 INTERSECT ALL SELECT 3");
    let Statement::Query(q) = &statements[0] else {
        panic!()
    };
    let SetExpr::Op(_, SetOperator::Union, false, right) = &q.body else {
        panic!()
    };
    assert!(matches!(
        right.as_ref(),
        SetExpr::Op(_, SetOperator::Intersect, true, _)
    ));
}

#[test]
fn expressions_and_analytics() {
    for sql in [
        "SELECT CASE status WHEN 'open' THEN CAST($1 AS double precision) ELSE score::numeric(8,2) END, (ts,id) < ($2,$3) FROM log",
        "SELECT CASE WHEN x IS NULL THEN ARRAY[1,2] ELSE ARRAY[[3],[4]] END, ROW(1), current_timestamp(2), DATE '2025-01-01' FROM t",
        "SELECT a IS NOT DISTINCT FROM b, a NOT IN (SELECT x FROM t), b IN (1,2), x NOT BETWEEN 1 AND 9 AND y NOT ILIKE $1 ESCAPE '!', EXISTS (SELECT 1), (SELECT 2)",
        "SELECT (a < b) = c, 1 - (2 - 3), -2 ^ 3, NOT x IS NULL, a||b->>'x', d #>> '{a,b}' FROM t WHERE json @> $1 AND point <@ $2",
        "SELECT x::timestamp(4) WITH TIME ZONE, 'a'::character varying(4), 1::\"integer\", CAST(ARRAY[] AS integer[]) FROM t",
        "SELECT COALESCE(COUNT(DISTINCT user_id) FILTER (WHERE active),0), array_agg(x ORDER BY score DESC) FROM t GROUP BY cohort HAVING count(*) > 2",
        "WITH steps AS (SELECT user_id, min(ts) FILTER (WHERE event='open') AS opened, min(ts) FILTER (WHERE event='pay') AS paid FROM events GROUP BY user_id) SELECT count(*) AS visits, count(*) FILTER (WHERE paid > opened) AS converted FROM steps",
        "WITH cohorts AS (SELECT user_id, min(day) AS first_day FROM events GROUP BY user_id), revisits AS (SELECT c.first_day, e.day - c.first_day AS age, e.user_id FROM cohorts c JOIN events e USING (user_id)) SELECT first_day, age, count(DISTINCT user_id) AS active FROM revisits GROUP BY first_day, age ORDER BY first_day, age",
    ] {
        roundtrip(sql);
    }
    let out = roundtrip("SeLeCt 1 + 2 * 3, (ts,id) < ($1,$2), 'it''s'");
    assert_eq!(
        deparse(&out[0]),
        "SELECT 1 + 2 * 3, ROW(\"ts\", \"id\") < ROW($1, $2), 'it''s'"
    );
    let Statement::Query(q) = &out[0] else {
        panic!()
    };
    let SetExpr::Select(select) = &q.body else {
        panic!()
    };
    let Expr::Binary(_, op, rhs) = &select.items[0].expr else {
        panic!()
    };
    assert_eq!(op, "+");
    assert!(matches!(rhs.as_ref(), Expr::Binary(_, op, _) if op == "*"));
    let Expr::Literal(lit) = &select.items[2].expr else {
        panic!()
    };
    assert_eq!(lit.intrinsic_datum(), Some(Datum::Text("it's".into())));
    assert_eq!(
        Literal::Boolean(true).intrinsic_datum().unwrap().type_oid(),
        Oid::BOOL
    );
}

#[test]
fn text_output_does_not_depend_on_standard_conforming_strings() {
    let statements = roundtrip(r"SELECT $$c:\tmp\it's$$");
    assert_eq!(deparse(&statements[0]), r"SELECT E'c:\\tmp\\it''s'");
}

#[test]
fn abort_is_a_full_rollback_alias() {
    use sylphx_sql::ast::Transaction;

    for word in ["", " WORK", " TRANSACTION"] {
        for (suffix, chain) in [
            ("", None),
            (" AND CHAIN", Some(true)),
            (" AND NO CHAIN", Some(false)),
        ] {
            let sql = format!("AbOrT{word}{suffix};");
            assert_eq!(
                roundtrip(&sql),
                [Statement::Transaction(Transaction::Rollback(chain))],
                "{sql}"
            );
        }
        for suffix in [" TO a", " TO SAVEPOINT a", " AND NO", " NO CHAIN"] {
            let sql = format!("ABORT{word}{suffix};");
            assert_eq!(
                parse_sql(&sql).unwrap_err().code,
                SqlState::SYNTAX_ERROR,
                "{sql}"
            );
        }
    }
    roundtrip("CREATE TABLE abort (abort int); SELECT abort FROM abort;");
    assert_eq!(
        roundtrip("ROLLBACK TO SAVEPOINT a"),
        [Statement::Transaction(Transaction::RollbackTo("a".into()))]
    );
}

#[test]
fn dml_and_utility() {
    for sql in [
        "INSERT INTO s.t (id,payload) VALUES ($1,$2), (2,DEFAULT) ON CONFLICT (id) DO UPDATE SET payload = excluded.payload WHERE t.payload IS DISTINCT FROM excluded.payload RETURNING *",
        "INSERT INTO s.t AS target (id) SELECT id FROM source ON CONFLICT ON CONSTRAINT t_pk DO NOTHING RETURNING target.id AS new_id",
        "INSERT INTO t DEFAULT VALUES ON CONFLICT DO NOTHING",
        "WITH src AS (SELECT id, val FROM incoming) UPDATE target t SET val=src.val FROM src WHERE t.id=src.id RETURNING t.*",
        "DELETE FROM t AS x USING entries e WHERE x.id=e.id RETURNING x.id, e.owner",
        "COPY s.t (id) FROM STDIN WITH (FORMAT csv, HEADER true, DELIMITER ',') WHERE id > 0",
        "COPY (SELECT id FROM s.t) TO STDOUT WITH (FORMAT text)",
        "COPY (SELECT 1) TO '/tmp/out' WITH (FORMAT csv)",
        "COPY t (a) FROM '/in' WITH CSV HEADER DELIMITER AS ';' NULL 'x' QUOTE '\"' ESCAPE E'\\\\'",
        "COPY t TO STDOUT WITH",
        "EXPLAIN (ANALYZE, VERBOSE false, FORMAT JSON) SELECT * FROM t",
        "EXPLAIN ANALYZE VERBOSE UPDATE t SET x=DEFAULT",
        "BEGIN; SAVEPOINT a; ROLLBACK TO SAVEPOINT a; RELEASE a; COMMIT AND NO CHAIN; ROLLBACK;",
        "BEGIN ISOLATION LEVEL SERIALIZABLE, READ ONLY DEFERRABLE; START TRANSACTION ISOLATION LEVEL REPEATABLE READ READ WRITE, NOT DEFERRABLE, ISOLATION LEVEL READ COMMITTED, ISOLATION LEVEL READ UNCOMMITTED;",
        "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE, ISOLATION LEVEL REPEATABLE READ;",
        "SET LOCAL lock_timeout = '1s'; SET search_path TO a, public; SET enable_seqscan = off; RESET lock_timeout; SHOW ALL; RESET ALL;",
    ] {
        roundtrip(sql);
    }
    let script = roundtrip("; -- ignore\n ; SELECT ';'; SELECT $x$;$x$; ;");
    assert_eq!(script.len(), 2);
}

#[test]
fn ddl_and_security() {
    for sql in [
        "CREATE SCHEMA IF NOT EXISTS app AUTHORIZATION admin; DROP SCHEMA IF EXISTS app CASCADE;",
        "CREATE TABLE IF NOT EXISTS app.events (id bigint PRIMARY KEY, user_id int NOT NULL, ts timestamp with time zone DEFAULT now(), payload jsonb DEFAULT '{}', parent int REFERENCES app.parent(id) ON DELETE SET NULL, CONSTRAINT uq UNIQUE (ts, user_id), CHECK (id > 0), FOREIGN KEY (user_id) REFERENCES app.users (id) ON UPDATE CASCADE) PARTITION BY RANGE (ts) USING columnar",
        "CREATE TABLE app.heap (id serial, label varchar(20) DEFAULT 'a' NOT NULL) USING heap",
        "ALTER TABLE IF EXISTS ONLY app.events ADD COLUMN IF NOT EXISTS note text, ALTER COLUMN id TYPE bigint USING id::bigint, ALTER COLUMN email DROP EXPRESSION, ALTER COLUMN code DROP EXPRESSION IF EXISTS, ADD CONSTRAINT c CHECK (id > 0), DROP CONSTRAINT IF EXISTS old; ALTER TABLE app.events RENAME note TO label; DROP TABLE app.a, app.b RESTRICT;",
        "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx ON app.events USING btree (ts DESC NULLS LAST,id) INCLUDE (payload) WHERE ts IS NOT NULL; DROP INDEX CONCURRENTLY IF EXISTS app.idx;",
        "CREATE OR REPLACE VIEW app.visible (id) AS SELECT id FROM app.events; DROP VIEW app.visible;",
        "CREATE ROLE reader LOGIN NOSUPERUSER VALID UNTIL 'infinity'; ALTER ROLE reader NOLOGIN PASSWORD NULL; CREATE ROLE writer LOGIN PASSWORD 'fixture-value'; DROP ROLE reader, writer;",
        "GRANT SELECT, UPDATE ON TABLE app.events TO reader WITH GRANT OPTION; REVOKE GRANT OPTION FOR UPDATE ON app.events FROM reader CASCADE; GRANT USAGE ON SCHEMA app TO PUBLIC; GRANT CONNECT ON DATABASE db TO reader; GRANT EXECUTE ON FUNCTION app.f(integer) TO CURRENT_USER; GRANT \"all\" TO \"public\"; REVOKE ADMIN OPTION FOR reader FROM writer;",
        "CREATE ROLE noinherit_login NOINHERIT LOGIN; ALTER ROLE noinherit_login INHERIT; GRANT owner, admin TO CURRENT_USER WITH ADMIN OPTION, INHERIT FALSE, SET TRUE GRANTED BY SESSION_USER; REVOKE INHERIT OPTION FOR owner FROM noinherit_login GRANTED BY admin RESTRICT; REVOKE SET OPTION FOR admin FROM noinherit_login; REVOKE admin, inherit FROM noinherit_login CASCADE;",
        "ALTER TABLE app.events ENABLE ROW LEVEL SECURITY; ALTER TABLE app.events FORCE ROW LEVEL SECURITY; CREATE POLICY visible ON app.events AS RESTRICTIVE FOR UPDATE TO reader, PUBLIC USING (tenant::text = current_setting('app.tenant')) WITH CHECK (tenant IS NOT NULL); ALTER POLICY visible ON app.events TO reader USING (tenant IS NOT NULL) WITH CHECK (tenant IS NOT NULL); ALTER POLICY visible ON app.events RENAME TO visible_rows; DROP POLICY IF EXISTS visible_rows ON app.events;",
        "CREATE RULE no_delete AS ON DELETE TO app.events WHERE old.sealed DO INSTEAD NOTHING; DROP RULE no_delete ON app.events;",
        "CREATE OR REPLACE FUNCTION app.f(IN input_id bigint, label text DEFAULT 'x') RETURNS bigint LANGUAGE sql STABLE SECURITY DEFINER SET search_path TO app, pg_temp AS $body$ SELECT $1; $body$; ALTER FUNCTION app.f(bigint, text) SET search_path = app, pg_temp SET row_security = on RESET enable_seqscan; ALTER FUNCTION app.f(bigint, text) RESET ALL; DROP FUNCTION app.f(bigint,text);",
        "CREATE FUNCTION app.audit() RETURNS trigger AS $$BEGIN RETURN NEW; END;$$ LANGUAGE plpgsql; CREATE TRIGGER audit BEFORE UPDATE OF value OR INSERT ON app.events FOR EACH ROW WHEN (new.id IS NOT NULL) EXECUTE FUNCTION app.audit(); CREATE CONSTRAINT TRIGGER guard AFTER INSERT ON app.events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.audit(); CREATE CONSTRAINT TRIGGER guard2 AFTER UPDATE ON app.events FROM app.parent NOT DEFERRABLE INITIALLY IMMEDIATE FOR EACH ROW EXECUTE FUNCTION app.audit(); CREATE TRIGGER batch_ins AFTER INSERT ON app.events REFERENCING NEW TABLE AS new_events FOR EACH STATEMENT EXECUTE FUNCTION app.audit(); CREATE TRIGGER batch_upd AFTER UPDATE ON app.events REFERENCING OLD TABLE AS old_events NEW TABLE AS new_events FOR EACH STATEMENT EXECUTE FUNCTION app.audit(); DROP TRIGGER IF EXISTS audit ON app.events;",
        "TRUNCATE TABLE app.old, app.temp RESTART IDENTITY CASCADE",
    ] {
        roundtrip(sql);
    }
    roundtrip(r#"CREATE GROUP "In Group" WITH IN ROLE "Group A", parent USER member ADMIN admin;"#);
    roundtrip("CREATE ROLE child IN GROUP parent ROLE member ADMIN CURRENT_USER;");
    roundtrip(
        r#"ALTER USER "Old Name" RENAME TO "New Name"; CREATE ROLE r CONNECTION LIMIT +12 VALID UNTIL '-infinity'; ALTER ROLE r CONNECTION LIMIT -1;"#,
    );
    assert!(parse_sql("CREATE ROLE r CONNECTION LIMIT 1 + 1").is_err());
    // USER spellings are ROLE statements; CREATE USER defaults to LOGIN.
    for (sql, canonical) in [
        ("CREATE USER u", r#"CREATE ROLE "u" WITH LOGIN;"#),
        (
            "CREATE USER u WITH NOLOGIN CREATEROLE",
            r#"CREATE ROLE "u" WITH NOLOGIN CREATEROLE;"#,
        ),
        (
            "ALTER USER u NOREPLICATION",
            r#"ALTER ROLE "u" WITH NOREPLICATION;"#,
        ),
        (
            "DROP USER IF EXISTS u, v",
            r#"DROP ROLE IF EXISTS "u", "v";"#,
        ),
    ] {
        assert_eq!(deparse_sql(&roundtrip(sql)), canonical);
    }
    let statements = roundtrip("ALTER ROLE reader PASSWORD 'not-for-logs'");
    assert!(!format!("{:?}", statements[0]).contains("not-for-logs"));
}

#[test]
fn migration_summary_preserves_scope_and_flags() {
    let statements = roundtrip(
        r#"CREATE UNIQUE INDEX CONCURRENTLY ix ON "a.b".events (ts);
        DROP TABLE "tenant"."Drop", public.t;
        DROP POLICY p ON tenant.r;
        TRUNCATE unqualified;
        ALTER TABLE tenant.r DROP COLUMN obsolete;
        SELECT 'DROP TABLE t';"#,
    );
    let facts: Vec<_> = statements
        .iter()
        .map(StatementSafetySummary::inspect)
        .collect();
    assert_eq!(facts[0].kind, Some(DdlKind::CreateIndex));
    assert_eq!(facts[0].targets[0].schema, Some("a.b"));
    assert_eq!(facts[0].targets[0].object, Some("events"));
    assert!(facts[0].concurrently && !facts[0].destructive);
    assert_eq!(facts[1].kind, Some(DdlKind::Drop(ObjectKind::Table)));
    assert!(facts[1].destructive && !facts[1].concurrently);
    assert_eq!(facts[1].targets[0].object, Some("Drop"));
    assert_eq!(facts[1].targets[1].schema, Some("public"));
    assert_eq!(
        facts[2].on_relation.as_ref().unwrap().schema,
        Some("tenant")
    );
    assert_eq!(facts[3].kind, Some(DdlKind::Truncate));
    assert_eq!(facts[3].targets[0].schema, None);
    assert!(facts[4].destructive);
    assert_eq!(facts[5].kind, None);
}

#[test]
fn syntax_diagnostics() {
    for (sql, pos, line, col) in [
        ("SELECT 'unterminated", 8, 1, 8),
        ("SELECT /* outer /* inner */", 8, 1, 8),
        ("SELECT $tag$unterminated", 8, 1, 8),
        ("SELECT \"unterminated", 8, 1, 8),
        ("SELECT é,\r\n )", 13, 2, 2),
        ("SELECT 1;\nSELECT (2", 20, 2, 10),
        ("SELECT 1 SELECT 2", 10, 1, 10),
        ("SELECT $0", 8, 1, 8),
        ("SELECT E'\\uZZZZ'", 10, 1, 10),
    ] {
        let err = parse_sql(sql).unwrap_err();
        assert_eq!(err.code, SqlState::SYNTAX_ERROR, "{sql}: {err}");
        let d = err.diagnostics().unwrap();
        assert_eq!(d.position.unwrap().get(), pos, "{sql}: {err}");
        assert_eq!(
            d.detail.as_deref(),
            Some(format!("Line {line}, column {col}").as_str())
        );
    }
    assert_eq!(
        location("é\r\n中x", 1),
        Location {
            position: 1,
            line: 1,
            column: 1
        }
    );
    assert_eq!(
        location("é\r\n中x", 7),
        Location {
            position: 5,
            line: 2,
            column: 2
        }
    );
    crate::reject(&[
        "SELECT )",
        "SELECT (1,)",
        "SELECT x BETWEEN 1 2",
        "SELECT 1<2<3",
        "SELECT * FROM a JOIN b",
        "SELECT * FROM a CROSS JOIN b ON true",
        "INSERT INTO a VALUES (1) ON CONFLICT DO UPDATE SET x=1",
        "COPY t TO STDOUT FORMAT json",
        "CREATE POLICY p ON t WITH (x)",
        "ALTER TABLE t ENABLE SECURITY",
        "CREATE INDEX i ON t ()",
        "DROP TABLE CONCURRENTLY t",
        "CREATE ROLE r WITH",
        "GRANT \"SELECT\" ON t TO u",
        "SELECT B'01",
        "COPY t FROM STDIN FREEZE true",
        "REVOKE ADMIN OPTION FOR SELECT ON t FROM u",
        "DROP TRIGGER tr t",
        "CREATE OR REPLACE CONSTRAINT TRIGGER tr AFTER INSERT ON t FOR EACH ROW EXECUTE FUNCTION f()",
        "CREATE CONSTRAINT TRIGGER tr AFTER INSERT ON t NOT DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION f()",
        "CREATE TRIGGER tr AFTER INSERT ON t REFERENCING NEW TABLE AS a NEW TABLE AS b FOR EACH STATEMENT EXECUTE FUNCTION f()",
    ]);
    for sql in ["SELECT B'012'", "SELECT X'0G'"] {
        let err = parse_sql(sql).unwrap_err();
        assert_eq!(err.code, SqlState::INVALID_TEXT_REPRESENTATION, "{sql}");
        assert_eq!(
            err.diagnostics().unwrap().position.unwrap().get(),
            8,
            "{sql}"
        );
    }
}

#[test]
fn recursion_and_left_chains_fail_before_stack_exhaustion() {
    std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(|| {
            for sql in [
                format!("SELECT {}1{}", "(".repeat(4096), ")".repeat(4096)),
                format!("{}1{}", "SELECT (".repeat(4096), ")".repeat(4096)),
                format!("SELECT {}1", "NOT ".repeat(4096)),
                format!(
                    "SELECT {}1{}",
                    "ARRAY[".to_string() + &"[".repeat(4096),
                    "]".repeat(4097)
                ),
                format!("SELECT 1{}", "+1".repeat(4096)),
                format!("SELECT 1{}", "::integer".repeat(4096)),
                format!("SELECT 1{}", " UNION ALL SELECT 1".repeat(4096)),
                format!("SELECT * FROM {}t{}", "(".repeat(4096), ")".repeat(4096)),
            ] {
                let err = parse_sql(&sql).unwrap_err();
                assert_eq!(err.code, SqlState::STATEMENT_TOO_COMPLEX, "{err}");
                assert!(err.diagnostics().unwrap().position.is_some());
            }
            roundtrip(&format!("SELECT {}1{}", "(".repeat(24), ")".repeat(24)));
            // Wide multi-branch boolean expressions have bounded tree depth even
            // when total operator count exceeds MAX_DEPTH.
            let branch = "(s = 'pending' AND a IS NULL AND b IS NULL AND c IS NULL AND d IS NULL AND e IS NULL AND f IS NULL AND g IS NULL AND h IS NULL AND i IS NULL AND j IS NULL AND k IS NULL)";
            let wide = format!("SELECT {}", [branch; 6].join(" OR "));
            roundtrip(&wide);
            let flat_chain = format!("SELECT 1 WHERE {}", ["a = 1"; 64].join(" AND "));
            roundtrip(&flat_chain);
            // Parenthesized left-nested chains still trip the height limit on the
            // first parse so deparsed SQL can never fail replay.
            let mut deep_nested = "1".to_string();
            for _ in 0..34 {
                deep_nested = format!("({deep_nested}{})", "+1".repeat(8));
            }
            let err = parse_sql(&format!("SELECT {deep_nested}")).unwrap_err();
            assert_eq!(err.code, SqlState::STATEMENT_TOO_COMPLEX, "{err}");
            // Bounded nested chains round-trip cleanly even after redundant
            // parentheses are stripped.
            let mut bounded_nested = "1".to_string();
            for _ in 0..4 {
                bounded_nested = format!("({bounded_nested}{})", "+1".repeat(8));
            }
            roundtrip(&format!("SELECT {bounded_nested}"));
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn column_grant_sql() {
    for sql in [
        "GRANT SELECT (a, b), UPDATE (a), DELETE ON TABLE s.t TO limited",
        "GRANT ALL PRIVILEGES (a) ON s.t TO PUBLIC",
        "REVOKE INSERT (a), REFERENCES (b) ON s.t FROM limited RESTRICT",
    ] {
        roundtrip(sql);
    }
    for sql in [
        "GRANT SELECT (a) ON SEQUENCE s.t TO limited",
        "GRANT DELETE (a) ON s.t TO limited",
        "GRANT role_name (a) TO limited",
    ] {
        assert!(parse_sql(sql).is_err(), "{sql}");
    }
}

#[test]
fn order_by_using_resolves_btree_direction_and_round_trips() {
    for (sql, canonical) in [
        (
            "SELECT a FROM t ORDER BY a USING >, b USING < NULLS FIRST",
            "ORDER BY \"a\" DESC, \"b\" NULLS FIRST;",
        ),
        (
            "SELECT a FROM t ORDER BY a USING OPERATOR(pg_catalog.>)",
            "ORDER BY \"a\" DESC;",
        ),
        (
            "SELECT a FROM t ORDER BY a USING OPERATOR(pg_catalog.=) NULLS LAST",
            "ORDER BY \"a\" USING OPERATOR(\"pg_catalog\".=) NULLS LAST;",
        ),
        ("VALUES (1) ORDER BY 1 USING ~<~", "ORDER BY 1 USING ~<~;"),
    ] {
        let statements = roundtrip(sql);
        let text = deparse_sql(&statements);
        assert!(text.ends_with(canonical), "{text}");
    }
    crate::reject(&[
        "SELECT a FROM t ORDER BY a USING < ASC",
        "SELECT a FROM t ORDER BY a USING AND",
        "CREATE INDEX ON t (a USING <)",
    ]);
}

#[test]
fn set_role_assignment_uses_existing_setting_ast() {
    for (assignment, bare) in [
        ("SET ROLE TO tenant_app", "SET ROLE tenant_app"),
        ("SET ROLE = NONE", "SET ROLE NONE"),
        (
            "SET LOCAL ROLE = 'Tenant App'",
            "SET LOCAL ROLE 'Tenant App'",
        ),
        ("SET SESSION ROLE TO DEFAULT", "SET ROLE DEFAULT"),
    ] {
        assert_eq!(roundtrip(assignment), roundtrip(bare));
    }
    for invalid in ["SET ROLE TO", "SET ROLE =", "SET ROLE TO = tenant_app"] {
        assert!(parse_sql(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn unique_nulls_not_distinct_roundtrips_for_indexes_and_constraints() {
    for sql in [
        "CREATE UNIQUE INDEX idx_nnd ON public.t (a, b) NULLS NOT DISTINCT",
        "CREATE UNIQUE INDEX idx_nnd_full ON public.t (a, b) INCLUDE (c) NULLS NOT DISTINCT WHERE c > 0",
        "CREATE INDEX idx_nonuniq_nnd ON public.t (a) NULLS NOT DISTINCT",
        "CREATE TABLE t (a int UNIQUE NULLS NOT DISTINCT, b int, CONSTRAINT t_ab_uk UNIQUE NULLS NOT DISTINCT (a, b) INCLUDE (c))",
        "ALTER TABLE t ADD CONSTRAINT t_uk UNIQUE NULLS NOT DISTINCT (a, b)",
    ] {
        let statements = roundtrip(sql);
        let text = deparse_sql(&statements);
        assert!(text.contains("NULLS NOT DISTINCT"), "{sql} -> {text}");
    }
    for (explicit_default, omitted) in [
        (
            "CREATE UNIQUE INDEX idx_d ON t (a) NULLS DISTINCT",
            "CREATE UNIQUE INDEX idx_d ON t (a)",
        ),
        (
            "CREATE TABLE t (a int UNIQUE NULLS DISTINCT, b int, UNIQUE NULLS DISTINCT (a, b))",
            "CREATE TABLE t (a int UNIQUE, b int, UNIQUE (a, b))",
        ),
    ] {
        assert_eq!(roundtrip(explicit_default), roundtrip(omitted));
    }
    crate::reject(&[
        "CREATE UNIQUE INDEX idx ON t (a) NULLS",
        "CREATE UNIQUE INDEX idx ON t (a) NULLS NOT",
        "CREATE TABLE t (a int UNIQUE NULLS)",
    ]);
}
