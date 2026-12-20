//! PostgreSQL 19 CREATE/DROP TABLESPACE syntax, independent of execution.
use crate::one;
use sylphx_sql::ast_ddl::{CreateTablespace, Ddl};
use sylphx_sql::deparse::DdlKind;
use sylphx_sql::{Statement, StatementSafetySummary, parse_sql};

#[test]
fn create_tablespace_keeps_owner_location_and_flattened_options() {
    let some = |s: &str| Some(s.to_owned());
    let options = |list: &[(Option<&str>, &str, Option<&str>)]| {
        let own = |s: &str| s.to_owned();
        list.iter()
            .map(|(ns, name, value)| (ns.map(own), own(name), value.map(own)))
            .collect::<Vec<_>>()
    };
    for (sql, owner, location, opts) in [
        (
            "CREATE TABLESPACE regress_tblspace LOCATION ''",
            None,
            "",
            options(&[]),
        ),
        (
            r#"CREATE TABLESPACE "Space" OWNER alice LOCATION '/srv/it''s' WITH (random_page_cost = 3.0, seq_page_cost = -1, effective_io_concurrency = +7, x = 'v', flag, some_nonexistent_parameter = true, ns.opt = 1)"#,
            some("alice"),
            "/srv/it's",
            options(&[
                (None, "random_page_cost", Some("3.0")),
                (None, "seq_page_cost", Some("-1")),
                (None, "effective_io_concurrency", Some("7")),
                (None, "x", Some("v")),
                (None, "flag", None),
                (None, "some_nonexistent_parameter", Some("true")),
                (Some("ns"), "opt", Some("1")),
            ]),
        ),
    ] {
        let stmt = one(sql);
        let safety = StatementSafetySummary::inspect(&stmt);
        assert_eq!(safety.kind, Some(DdlKind::CreateTablespace));
        assert!(!safety.destructive);
        let name = safety.targets[0].object.unwrap().to_owned();
        let Statement::Ddl(ddl) = stmt else { panic!() };
        let Ddl::CreateTablespace(spec) = *ddl else {
            panic!()
        };
        let expected = CreateTablespace {
            name,
            owner,
            location: location.into(),
            options: opts,
        };
        assert_eq!(*spec, expected);
    }
}

#[test]
fn drop_tablespace_is_destructive_and_rejects_partial_syntax() {
    for (sql, guard) in [
        ("DROP TABLESPACE t", false),
        ("DROP TABLESPACE IF EXISTS t", true),
    ] {
        let stmt = one(sql);
        let safety = StatementSafetySummary::inspect(&stmt);
        assert_eq!(safety.kind, Some(DdlKind::DropTablespace));
        assert!(safety.destructive && safety.targets[0].object == Some("t"));
        assert_eq!(
            stmt,
            Statement::Ddl(Box::new(Ddl::DropTablespace(guard, "t".into())))
        );
    }
    for sql in [
        "CREATE TABLESPACE t",
        "CREATE TABLESPACE t LOCATION relative",
        "CREATE TABLESPACE t LOCATION '' WITH ()",
        "CREATE TABLESPACE t LOCATION '' WITH (a = -'x')",
        "DROP TABLESPACE t, u",
    ] {
        let err = parse_sql(sql).unwrap_err();
        assert_eq!(err.code.as_str(), "42601", "{sql}");
    }
}

#[test]
fn tablespace_references_and_mutations_round_trip() {
    for sql in [
        "CREATE TABLE child PARTITION OF parent DEFAULT TABLESPACE fast",
        "CREATE TABLE root (v int) PARTITION BY RANGE (v) TABLESPACE fast",
        "ALTER TABLESPACE fast SET (random_page_cost = 1.1)",
        "ALTER TABLESPACE fast RESET (random_page_cost)",
        "ALTER TABLESPACE fast RENAME TO faster",
        "GRANT CREATE ON TABLESPACE fast TO reader",
        "REASSIGN OWNED BY old_owner TO CURRENT_USER",
    ] {
        one(sql);
    }
}
