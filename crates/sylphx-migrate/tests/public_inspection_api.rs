//! Public inspection, independent of file loading and the live runner.
use sylphx_migrate::*;

#[test]
fn exact_spans_and_standalone_comments() {
    let sql = "; -- inline\r\n/* outer /* nested */\n-- fake */\n -- first\n-- second\n  SELECT 'é;', $a$x;y$a$  ; ;\n-- detached\n\nDROP TABLE t";
    let spans = split_sql_statement_spans(sql).unwrap();
    assert_eq!(spans.len(), 2);
    assert_eq!(spans[0].leading_comments, ["-- first", "-- second"]);
    assert_eq!(spans[0].sql, "SELECT 'é;', $a$x;y$a$  ");
    assert_eq!(spans[0].line, 6);
    assert_eq!(spans[1].index, 2);
    assert_eq!(spans[1].line, 9);
    assert!(spans[1].leading_comments.is_empty());
    for span in spans {
        assert_eq!(span.sql, &sql[span.span]);
    }
    assert!(split_sql_statement_spans("select 'unclosed").is_err());
}

#[test]
fn reports_independent_failures_and_recovers_reserved_identifiers() {
    let sql = "ALTER TABLE t ALTER COLUMN n TYPE text, ADD COLUMN r int NOT NULL;\nBAD syntax;\nDROP TABLE schema_migrations;\nSELECT 'unclosed;\nDROP TABLE audit_pin;\nBEGIN;";
    let options = AdmissionOptions {
        extra_reserved_objects: vec!["audit_pin".into()],
        ..Default::default()
    };
    let report = inspect_admission(sql, &options);
    let ids: Vec<_> = report
        .diagnostics
        .iter()
        .map(|d| (d.line, d.rule_id))
        .collect();
    assert_eq!(
        ids,
        [
            (1, "MIG101"),
            (1, "MIG102"),
            (2, "MIG002"),
            (3, "MIG105"),
            (3, "MIG109"),
            (4, "MIG001"),
            (5, "MIG105"),
            (5, "MIG109"),
            (6, "MIG108")
        ]
    );
    assert_eq!(report.statement_spans.len(), 6);
    let safe = inspect_admission(
        "-- schema_migrations\nCREATE VIEW v AS SELECT 'audit_pin';",
        &options,
    );
    assert!(safe.diagnostics.is_empty());
}

#[test]
fn conventions_extend_review_and_tenant_checks() {
    let options = AdmissionOptions {
        approval_directives: vec![
            ApprovalDirectiveSpec {
                prefix: "review".into(),
                fixed_rule_id: None,
            },
            ApprovalDirectiveSpec {
                prefix: "remove".into(),
                fixed_rule_id: Some("MIG105"),
            },
        ],
        tenant_markers: vec!["scoped".into()],
        reserved_schemas: vec![ReservedSchemaRule {
            schema: "protected".into(),
            rule_id: "CUSTOM",
            message: "reserved namespace",
        }],
        ..Default::default()
    };
    let sql = "-- scoped\n-- reason\nCREATE TABLE t(id int);\nCREATE SCHEMA IF NOT EXISTS protected;\n-- remove DB-1: obsolete\nDROP TABLE old;\n-- review MIG002 DB-2: read access\nGRANT SELECT ON t TO reader;\n-- data-migrate:approve MIG105 DB-3: obsolete\nDROP TABLE other;\n-- sylphx-migrate:approve MIG105 DB-4: obsolete\nDROP TABLE more;";
    let report = inspect_admission(sql, &options);
    assert_eq!(report.approvals.len(), 4, "{report:?}");
    assert_eq!(report.approvals[0].statement, 3);
    assert_eq!(report.approvals[0].ticket, "DB-1");
    assert_eq!(report.approvals[1].reason, "read access");
    assert_eq!(report.diagnostics.len(), 2);
    assert_eq!(report.diagnostics[0].rule_id, "MIG106");
    assert_eq!(report.diagnostics[1].message, "reserved namespace");
    let guarded = "-- scoped\nCREATE TABLE t(id int); ALTER TABLE public.t ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY; CREATE INDEX i ON t(id);";
    assert!(inspect_admission(guarded, &options).diagnostics.is_empty());
}

#[test]
fn policy_and_overload_evidence_survives_missing_reviews() {
    let sql = r#"CREATE POLICY p ON t TO reader, PUBLIC, "public", CURRENT_USER USING (true);
ALTER POLICY p ON t TO writer;
GRANT EXECUTE ON FUNCTION app.f(text, int[]), app.f() TO reader, writer;
REVOKE EXECUTE ON FUNCTION app.f(text) FROM PUBLIC, writer;"#;
    let r = inspect_admission(sql, &AdmissionOptions::default());
    assert_eq!(
        r.policy_roles,
        ["reader", "writer"].map(str::to_owned).into(),
        "{r:?}"
    );
    assert_eq!(r.grant_roles, r.policy_roles);
    assert_eq!(r.function_grants.len(), 5, "{r:?}");
    assert_eq!(r.function_grants[0].signature, "app.f(text,int[])");
    assert_eq!(r.function_grants[1].signature, "app.f()");
    assert_eq!(
        r.function_grants[4].statement_start,
        sql.find("REVOKE").unwrap()
    );
    assert_eq!(r.function_grants[4].role, "writer");
    let invalid = format!("CREATE POLICY p ON t TO \"é\", {}, reader;", "x".repeat(64));
    let r = inspect_admission(&invalid, &AdmissionOptions::default());
    assert_eq!(r.policy_roles, ["reader".to_string()].into());
    assert_eq!(r.diagnostics[0].rule_id, "MIG002");
}

#[test]
fn concurrent_evidence_is_not_authorization() {
    let r = inspect_admission("DROP INDEX CONCURRENTLY ix;", &AdmissionOptions::default());
    assert!(r.has_concurrent_index && r.concurrent_index_drops);
    assert_eq!(r.diagnostics[0].rule_id, "MIG105");
    let r = inspect_admission(
        "CREATE INDEX CONCURRENTLY ix ON public.t(id);",
        &AdmissionOptions::default(),
    );
    assert!(r.has_concurrent_index && !r.concurrent_index_drops);
}

#[test]
fn mixed_phase_keeps_fresh_object_proofs_and_first_contract_action() {
    let sql = "-- header\r\n-- migrate:phase contract\nCREATE TABLE app.t(i int);\nALTER TABLE app.t ENABLE ROW LEVEL SECURITY; CREATE POLICY p ON app.t USING(true);\nREVOKE ALL ON app.t FROM PUBLIC;\nCREATE FUNCTION app.f(int) RETURNS int LANGUAGE sql AS 'SELECT 1';\nREVOKE EXECUTE ON FUNCTION app.f(int) FROM PUBLIC;\nALTER TABLE app.t ADD COLUMN n int, DROP COLUMN i;\nREVOKE EXECUTE ON FUNCTION app.f(text) FROM PUBLIC;";
    let r = inspect_migration_phase(sql).unwrap();
    assert!(r.has_contract_phase_header && r.has_expand_statements);
    assert_eq!(r.phase, ReleasePhase::Contract);
    let hit = r.first_contract.unwrap();
    assert_eq!(hit.line, 8);
    assert_eq!(hit.kind, "DROP COLUMN");
    assert_eq!(&sql[hit.span], hit.redacted_excerpt);
    assert!(!has_contract_phase_header(
        "SELECT 1;\n-- migrate:phase contract"
    ));
    assert!(inspect_migration_phase("DROP TABLE t; SELECT 1").is_err());
    assert!(inspect_migration_phase("ALTER TABLE").is_err());
}

#[test]
fn literals_comments_and_bodies_never_enter_excerpts() {
    for (sql, mask) in [
        (
            "CREATE OR REPLACE FUNCTION f() RETURNS text LANGUAGE sql AS $body$ SELECT 'secret'; $body$;",
            "$$...$$",
        ),
        (
            "CREATE OR REPLACE VIEW v AS SELECT /* secret */ 'secret''phrase';",
            "'...'",
        ),
    ] {
        let hit = inspect_migration_phase(sql)
            .unwrap()
            .first_contract
            .unwrap();
        assert!(!hit.redacted_excerpt.contains("secret"));
        assert!(hit.redacted_excerpt.contains(mask));
    }
    let sql = format!("DROP TABLE \"{}\";", "漢".repeat(150));
    assert_eq!(
        inspect_migration_phase(&sql)
            .unwrap()
            .first_contract
            .unwrap()
            .redacted_excerpt
            .chars()
            .count(),
        120
    );
}

#[test]
fn baseline_views_borrow_validated_entries_in_filename_order() {
    let digest = "a".repeat(64);
    let json = format!(
        r#"[{{"file":"b.sql","sha256":"{digest}","findings":[],"atlas_baseline":true}},{{"file":"a.sql","sha256":"{digest}","findings":[{{"line":2,"rule_id":"MIG104"}}],"justification":"reviewed","autocommit":true}}]"#
    );
    let baseline = LegacyLintBaseline::from_json_bytes(json.as_bytes()).unwrap();
    let entry = baseline.get("a.sql").unwrap();
    assert_eq!(entry.sha256, digest);
    assert_eq!(entry.justification, Some("reviewed"));
    assert!(entry.autocommit);
    assert_eq!(
        entry.findings,
        [BaselineFinding {
            line: 2,
            rule_id: "MIG104".into()
        }]
    );
    assert_eq!(baseline.entries().next(), Some(entry));
    assert!(baseline.get("b.sql").unwrap().atlas_baseline);
    assert!(baseline.get("missing").is_none());
    assert!(
        LegacyLintBaseline::from_json_bytes(json.replace("b.sql", "a.sql").as_bytes()).is_err()
    );
}

#[test]
fn contract_operation_labels() {
    for (sql, expected) in [
        (
            "ALTER TABLE t VALIDATE CONSTRAINT ck",
            "VALIDATE CONSTRAINT",
        ),
        ("ALTER TABLE t DROP CONSTRAINT ck", "DROP CONSTRAINT"),
        ("ALTER TABLE t ALTER COLUMN i SET NOT NULL", "SET NOT NULL"),
        (
            "ALTER TABLE t ALTER COLUMN i SET DEFAULT 1",
            "ALTER COLUMN DEFAULT",
        ),
        (
            "ALTER TABLE t ADD COLUMN i int NOT NULL",
            "ADD COLUMN NOT NULL",
        ),
        (
            "ALTER TABLE t ADD CONSTRAINT ck CHECK(i>0)",
            "ADD CONSTRAINT",
        ),
        (
            "ALTER TABLE t ENABLE ROW LEVEL SECURITY",
            "ALTER ROW LEVEL SECURITY",
        ),
        (
            "CREATE TABLE IF NOT EXISTS t(i int); CREATE POLICY p ON t USING(true)",
            "CREATE POLICY",
        ),
        (
            "CREATE FUNCTION a.f(int) RETURNS int LANGUAGE sql AS 'SELECT 1'; REVOKE EXECUTE ON FUNCTION a.f(text) FROM PUBLIC",
            "REVOKE",
        ),
        ("DROP INDEX CONCURRENTLY ix", "DROP INDEX"),
        ("DROP FUNCTION a.f(text)", "DROP FUNCTION"),
        ("DROP POLICY p ON t", "DROP POLICY"),
    ] {
        let hit = inspect_migration_phase(sql)
            .unwrap()
            .first_contract
            .unwrap();
        assert_eq!(hit.kind, expected, "{sql}");
    }
}

#[test]
fn reviewed_directives_are_not_ast_or_authorization_evidence() {
    for (sql, header, marked) in [
        (
            "-- comment\r\n-- migrate:phase contract\nDROP TABLE old;",
            true,
            true,
        ),
        ("SELECT 1;\n-- migrate:phase contract", false, false),
        ("-- migrate:phase expand", false, false),
        ("-- migrate:phase contract extra", false, false),
        ("SELECT 1;\n  -- SYLPHX:CONTRACT ", false, true),
        ("-- sylphx:contract extra", false, false),
        ("DO $$\n-- sylphx:contract\n$$;", false, true),
        ("DROP TABLE old;", false, false),
    ] {
        assert_eq!(has_contract_phase_header(sql), header, "{sql}");
        assert_eq!(
            reviewed_phase(sql),
            marked.then_some(MigrationPhase::Contract),
            "{sql}"
        );
    }
}
