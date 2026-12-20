//! H5E sequence, identity and INSERT override parser/deparser coverage.

use crate::roundtrip;
use sylphx_sql::ast::{InsertOverride, WriteAction};
use sylphx_sql::ast_ddl::{
    ConstraintKind, Ddl, GrantTarget, IdentityGeneration, ObjectKind, Principal,
    SequenceOption as Opt, SequenceOwner, SequenceType, TableElement,
};
use sylphx_sql::deparse::DdlKind;
use sylphx_sql::{Statement, StatementSafetySummary};

fn ddl(statement: &Statement) -> &Ddl {
    let Statement::Ddl(ddl) = statement else {
        panic!("expected DDL, got {statement:?}");
    };
    ddl
}

#[test]
fn create_sequence_retains_order_and_integer_bounds() {
    let parsed = roundtrip(
        r#"CREATE TEMP SEQUENCE IF NOT EXISTS app."Index"
           CACHE 0x10 AS bigint INCREMENT BY -2 MINVALUE -9_223_372_036_854_775_808
           MAXVALUE +9223372036854775807 START WITH -3 CYCLE OWNED BY app."Order"."Key";
           CREATE TEMPORARY SEQUENCE local_seq AS smallint START 2 INCREMENT 3;
           CREATE SEQUENCE s;"#,
    );
    let Ddl::CreateSequence(spec) = ddl(&parsed[0]) else {
        panic!("expected CREATE SEQUENCE");
    };
    assert!(spec.temporary && spec.if_not_exists);
    assert_eq!(spec.name, ["app", "Index"]);
    assert_eq!(
        spec.options,
        [
            Opt::Cache(16),
            Opt::As(SequenceType::BigInt),
            Opt::Increment(-2),
            Opt::MinValue(Some(i64::MIN)),
            Opt::MaxValue(Some(i64::MAX)),
            Opt::Start(-3),
            Opt::Cycle(true),
            Opt::OwnedBy(
                SequenceOwner::Column {
                    table: vec!["app".into(), "Order".into()],
                    column: "Key".into(),
                }
                .into()
            ),
        ]
    );
    let Ddl::CreateSequence(temporary) = ddl(&parsed[1]) else {
        panic!("expected CREATE TEMPORARY SEQUENCE");
    };
    assert!(temporary.temporary && !temporary.if_not_exists);
    assert_eq!(
        temporary.options,
        [
            Opt::As(SequenceType::SmallInt),
            Opt::Start(2),
            Opt::Increment(3)
        ]
    );
    let Ddl::CreateSequence(defaults) = ddl(&parsed[2]) else {
        panic!("expected CREATE SEQUENCE");
    };
    assert!(!defaults.temporary && !defaults.if_not_exists && defaults.options.is_empty());
    let facts = StatementSafetySummary::inspect(&parsed[0]);
    assert_eq!(facts.kind, Some(DdlKind::CreateSequence));
    assert_eq!(facts.targets[0].schema, Some("app"));
    assert_eq!(facts.targets[0].object, Some("Index"));
}

#[test]
fn alter_and_drop_sequence_retain_resets_and_drop_behavior() {
    let parsed = roundtrip(
        r#"ALTER SEQUENCE IF EXISTS app.s AS integer NO MINVALUE NO MAXVALUE NO CYCLE OWNED BY NONE RESTART;
           ALTER SEQUENCE app.s RESTART WITH -11;
           ALTER SEQUENCE app.s RESTART +4 OWNED BY none.id;
           DROP SEQUENCE IF EXISTS app.s, "Other" RESTRICT;
           DROP SEQUENCE app.s CASCADE;
           DROP SEQUENCE app.s;"#,
    );
    let Ddl::AlterSequence(spec) = ddl(&parsed[0]) else {
        panic!("expected ALTER SEQUENCE");
    };
    assert!(spec.if_exists);
    assert_eq!(spec.name, ["app", "s"]);
    assert_eq!(
        spec.options,
        [
            Opt::As(SequenceType::Integer),
            Opt::MinValue(None),
            Opt::MaxValue(None),
            Opt::Cycle(false),
            Opt::OwnedBy(SequenceOwner::None.into()),
            Opt::Restart(None),
        ]
    );
    let facts = StatementSafetySummary::inspect(&parsed[0]);
    assert_eq!(facts.kind, Some(DdlKind::AlterSequence));
    assert_eq!(facts.targets[0].schema, Some("app"));
    let Ddl::AlterSequence(restart) = ddl(&parsed[1]) else {
        panic!("expected ALTER SEQUENCE");
    };
    assert!(!restart.if_exists);
    assert_eq!(restart.options, [Opt::Restart(Some(-11))]);
    let Ddl::AlterSequence(restart) = ddl(&parsed[2]) else {
        panic!("expected ALTER SEQUENCE");
    };
    assert_eq!(
        restart.options,
        [
            Opt::Restart(Some(4)),
            Opt::OwnedBy(
                SequenceOwner::Column {
                    table: vec!["none".into()],
                    column: "id".into(),
                }
                .into()
            ),
        ]
    );
    for (statement, behavior) in parsed[3..].iter().zip([Some(false), Some(true), None]) {
        let Ddl::Drop(spec) = ddl(statement) else {
            panic!("expected DROP SEQUENCE");
        };
        assert_eq!(spec.kind, ObjectKind::Sequence);
        assert_eq!(spec.cascade, behavior);
        assert_eq!(spec.if_exists, behavior == Some(false));
        assert_eq!(spec.objects[0].name, ["app", "s"]);
        assert!(!spec.concurrently && spec.on.is_none());
    }
    let drop = StatementSafetySummary::inspect(&parsed[3]);
    assert_eq!(drop.kind, Some(DdlKind::Drop(ObjectKind::Sequence)));
    assert!(drop.destructive);
    assert_eq!(drop.targets.len(), 2);
    assert_eq!(drop.targets[1].object, Some("Other"));
}

#[test]
fn serial_spellings_and_identity_constraints_are_distinct() {
    let parsed = roundtrip(
        r#"CREATE TABLE app.items (
               a SERIAL PRIMARY KEY, b SMALLSERIAL, c BIGSERIAL,
               d "serial", e app.serial,
               f bigint CONSTRAINT generator GENERATED ALWAYS AS IDENTITY
                   (START 5 INCREMENT BY 2 NO MAXVALUE CACHE 3 NO CYCLE) UNIQUE,
               g integer GENERATED BY DEFAULT AS IDENTITY NOT NULL
           );
           ALTER TABLE app.items ADD COLUMN h bigint GENERATED BY DEFAULT AS IDENTITY (CYCLE);"#,
    );
    let Ddl::Table(table) = ddl(&parsed[0]) else {
        panic!("expected CREATE TABLE");
    };
    let columns: Vec<_> = table
        .elements
        .iter()
        .map(|element| match element {
            TableElement::Column(column) => column,
            _ => panic!("expected column"),
        })
        .collect();
    for (column, spelling) in columns[..3]
        .iter()
        .zip(["serial", "smallserial", "bigserial"])
    {
        assert!(column.ty.builtin);
        assert_eq!(column.ty.name, [spelling]);
    }
    assert!(!columns[3].ty.builtin && !columns[4].ty.builtin);
    let constraint = &columns[5].constraints[0];
    assert_eq!(constraint.name.as_deref(), Some("generator"));
    let ConstraintKind::Identity(identity) = &constraint.kind else {
        panic!("expected identity constraint");
    };
    assert_eq!(identity.generation, IdentityGeneration::Always);
    assert_eq!(
        identity.options,
        [
            Opt::Start(5),
            Opt::Increment(2),
            Opt::MaxValue(None),
            Opt::Cache(3),
            Opt::Cycle(false)
        ]
    );
    assert!(matches!(
        columns[5].constraints[1].kind,
        ConstraintKind::Unique(_)
    ));
    assert!(matches!(
        &columns[6].constraints[0].kind,
        ConstraintKind::Identity(identity)
            if identity.generation == IdentityGeneration::ByDefault && identity.options.is_empty()
    ));
}

#[test]
fn insert_overrides_compose_with_values_and_query_sources() {
    let parsed = roundtrip(
        r#"INSERT INTO app.items OVERRIDING SYSTEM VALUE VALUES (1, DEFAULT) RETURNING id;
           WITH src AS (SELECT 9) INSERT INTO app.items AS dest (id)
               OVERRIDING USER VALUE SELECT * FROM src ON CONFLICT DO NOTHING RETURNING dest.id;
           INSERT INTO app.items DEFAULT VALUES;
           INSERT INTO app.items AS overriding (id) OVERRIDING SYSTEM VALUE (SELECT 1);"#,
    );
    for (statement, mode) in parsed.iter().zip([
        Some(InsertOverride::System),
        Some(InsertOverride::User),
        None,
        Some(InsertOverride::System),
    ]) {
        let Statement::Dml(change) = statement else {
            panic!("expected DML");
        };
        let WriteAction::Insert {
            overriding, source, ..
        } = &change.action
        else {
            panic!("expected INSERT");
        };
        assert_eq!(*overriding, mode);
        assert_eq!(source.is_some(), mode.is_some());
    }
}

#[test]
fn sequence_privileges_share_the_grant_and_revoke_ast() {
    let parsed = roundtrip(
        r#"GRANT USAGE, SELECT, UPDATE ON SEQUENCE app.s, "Other" TO reader, PUBLIC WITH GRANT OPTION;
           GRANT ALL ON SEQUENCE app.s TO reader;
           REVOKE GRANT OPTION FOR UPDATE ON SEQUENCE app.s FROM reader CASCADE;
           REVOKE ALL PRIVILEGES ON SEQUENCE app.s FROM PUBLIC RESTRICT;"#,
    );
    for (statement, (revoke, all, option, cascade)) in parsed.iter().zip([
        (false, false, true, None),
        (false, true, false, None),
        (true, false, true, Some(true)),
        (true, true, false, Some(false)),
    ]) {
        let Ddl::Grant(grant) = ddl(statement) else {
            panic!("expected GRANT or REVOKE");
        };
        assert_eq!(
            (grant.revoke, grant.all, grant.option, grant.cascade),
            (revoke, all, option, cascade)
        );
        let GrantTarget::Objects(kind, objects) = grant.target.as_ref().expect("object privileges")
        else {
            panic!("expected named objects");
        };
        assert_eq!(*kind, ObjectKind::Sequence);
        assert_eq!(objects[0].name, ["app", "s"]);
        assert!(objects.iter().all(|object| object.signature.is_none()));
    }
    let Ddl::Grant(grant) = ddl(&parsed[0]) else {
        unreachable!()
    };
    assert_eq!(grant.privileges, ["usage", "select", "update"]);
    assert_eq!(
        grant.grantees,
        [
            Principal::Role("reader".into()),
            Principal::Special("PUBLIC")
        ]
    );
    assert_eq!(
        StatementSafetySummary::inspect(&parsed[0]).targets[1].object,
        Some("Other")
    );
}

#[test]
fn malformed_sequence_identity_and_override_syntax_is_rejected() {
    crate::reject(&[
        "CREATE OR REPLACE SEQUENCE s",
        "CREATE SEQUENCE s INCREMENT BY",
        "CREATE SEQUENCE s INCREMENT 1.5",
        "CREATE SEQUENCE s CACHE 9223372036854775808",
        "CREATE SEQUENCE s MINVALUE -9223372036854775809",
        "CREATE SEQUENCE s NO START",
        "CREATE SEQUENCE s OWNED BY",
        "CREATE SEQUENCE s OWNED BY t.",
        "CREATE SEQUENCE s OWNED BY t[1]",
        "CREATE SEQUENCE s RESTART",
        "ALTER SEQUENCE s RESTART WITH",
        "DROP SEQUENCE s,",
        "DROP SEQUENCE s()",
        "CREATE TABLE t (id bigint GENERATED DEFAULT AS IDENTITY)",
        "CREATE TABLE t (id bigint GENERATED ALWAYS AS IDENTITY ())",
        "CREATE TABLE t (id bigint GENERATED ALWAYS AS IDENTITY (START 4, CACHE 5))",
        "INSERT INTO t OVERRIDING VALUE VALUES (1)",
        "INSERT INTO t OVERRIDING USER VALUES (1)",
        "INSERT INTO t OVERRIDING SYSTEM VALUE DEFAULT VALUES",
        "GRANT INSERT ON SEQUENCE s TO reader",
        r#"GRANT "usage" ON SEQUENCE s TO reader"#,
    ]);
}

#[test]
fn schema_grants_roundtrip_quoted_names_and_options() {
    let parsed = roundtrip(
        r#"GRANT SELECT ON ALL TABLES IN SCHEMA public, "Mixed Case" TO a, "Mixed Role" WITH GRANT OPTION;
        REVOKE GRANT OPTION FOR ALL ON ALL SEQUENCES IN SCHEMA "Mixed Case" FROM a CASCADE;"#,
    );
    let Ddl::Grant(first) = ddl(&parsed[0]) else {
        unreachable!()
    };
    assert_eq!(
        first.target,
        Some(GrantTarget::AllTables(vec![
            "public".into(),
            "Mixed Case".into()
        ]))
    );
    let Ddl::Grant(second) = ddl(&parsed[1]) else {
        unreachable!()
    };
    assert_eq!(
        second.target,
        Some(GrantTarget::AllSequences(vec!["Mixed Case".into()]))
    );
    assert!(second.all && second.option && second.revoke && second.cascade == Some(true));
    assert_eq!(
        StatementSafetySummary::inspect(&parsed[0]).targets[1].schema,
        Some("Mixed Case")
    );
}

#[test]
fn ownership_targets_roundtrip_without_losing_case_or_clause_order() {
    let parsed = roundtrip(
        r#"CREATE SEQUENCE s OWNED BY NoBoDy OWNED BY "none" CACHE 3;
           ALTER SEQUENCE s OWNED BY "NONE" OWNED BY none.id OWNED BY "t.id";"#,
    );
    let Ddl::CreateSequence(create) = ddl(&parsed[0]) else {
        panic!("expected CREATE SEQUENCE");
    };
    assert_eq!(
        create.options,
        [
            Opt::OwnedBy(SequenceOwner::Unqualified("nobody".into()).into()),
            Opt::OwnedBy(SequenceOwner::None.into()),
            Opt::Cache(3),
        ]
    );
    let Opt::OwnedBy(second) = &create.options[1] else {
        unreachable!();
    };
    assert_eq!(second.position().map(|pos| pos.get()), Some(35));
    let Ddl::AlterSequence(alter) = ddl(&parsed[1]) else {
        panic!("expected ALTER SEQUENCE");
    };
    assert_eq!(
        alter.options,
        [
            Opt::OwnedBy(SequenceOwner::Unqualified("NONE".into()).into()),
            Opt::OwnedBy(
                SequenceOwner::Column {
                    table: vec!["none".into()],
                    column: "id".into(),
                }
                .into(),
            ),
            Opt::OwnedBy(SequenceOwner::Unqualified("t.id".into()).into()),
        ]
    );
}

#[test]
fn identity_sequence_name_and_owner_ddl_roundtrip() {
    let parsed = roundtrip(
        r#"CREATE TABLE app.events (
               id integer GENERATED ALWAYS AS IDENTITY (SEQUENCE NAME app.events_id_seq START WITH 10 INCREMENT BY 2)
           );
           ALTER SEQUENCE IF EXISTS app.events_id_seq OWNER TO app_owner;
           ALTER VIEW IF EXISTS app.active_events OWNER TO app_owner;
           ALTER MATERIALIZED VIEW IF EXISTS app.event_counts OWNER TO app_owner;
           ALTER TYPE app.status OWNER TO app_owner;
           ALTER DOMAIN app.slug OWNER TO app_owner;"#,
    );
    let Ddl::Table(create) = ddl(&parsed[0]) else {
        panic!("expected CREATE TABLE");
    };
    let TableElement::Column(col) = &create.elements[0] else {
        panic!("expected column");
    };
    assert!(matches!(
        &col.constraints[0].kind,
        ConstraintKind::Identity(id)
            if id.generation == IdentityGeneration::Always
                && matches!(&id.options[0], Opt::SequenceName(name) if name == &["app", "events_id_seq"])
    ));
    let Ddl::AlterSequence(seq) = ddl(&parsed[1]) else {
        panic!("expected ALTER SEQUENCE");
    };
    assert!(seq.if_exists);
    assert!(seq.owner.is_some());
    assert_eq!(
        StatementSafetySummary::inspect(&parsed[2]).kind,
        Some(DdlKind::AlterView)
    );
    assert_eq!(
        StatementSafetySummary::inspect(&parsed[3]).kind,
        Some(DdlKind::AlterMaterializedView)
    );
    assert_eq!(
        StatementSafetySummary::inspect(&parsed[4]).kind,
        Some(DdlKind::AlterTypeOwner)
    );
    assert_eq!(
        StatementSafetySummary::inspect(&parsed[5]).kind,
        Some(DdlKind::AlterDomain)
    );
}
