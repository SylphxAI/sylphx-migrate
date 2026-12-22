use super::*;
use std::io::{BufRead, BufReader, Write};
use std::process::Stdio;
use sylphx_migrate::{PlanningError, ReleasePhase};

pub(super) fn check_exclusion(db: &str, attempt: impl Fn() -> Error) {
    // Keep an independent session open. A result line is the acquisition barrier.
    let mut holder = Command::new("psql")
        .args(["-XAtq", "-v", "ON_ERROR_STOP=1", "-d", db])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = holder.stdin.take().unwrap();
    let mut lines = BufReader::new(holder.stdout.take().unwrap()).lines();
    let key = 0x4441_5441_4D49_4752_i64;
    writeln!(
        input,
        "DELETE FROM {LOCK}; SELECT pg_try_advisory_lock({key});"
    )
    .unwrap();
    assert_eq!(lines.next().unwrap().unwrap(), "t");
    assert!(matches!(attempt(), Error::WriterLockContention));
    assert_eq!(sql(db, &format!("SELECT count(*) FROM {LOCK}")), "0");
    writeln!(input,"INSERT INTO {LOCK}(slot,owner,backend_pid,backend_start) SELECT 1,'live',pid,backend_start FROM pg_stat_activity WHERE pid=pg_backend_pid(); SELECT pg_advisory_unlock({key});").unwrap();
    assert_eq!(lines.next().unwrap().unwrap(), "t");
    assert!(matches!(attempt(), Error::WriterLockContention));
    assert_eq!(sql(db, &format!("SELECT owner FROM {LOCK}")), "live");
    drop(input);
    assert!(holder.wait().unwrap().success());
}

pub(super) fn permanent_denial(db: &str, evidence: &str, attempt: impl Fn() -> Error) {
    sql(
        db,
        &format!("ALTER TABLE {evidence} ADD FOREIGN KEY(version) REFERENCES {HISTORY}(version)"),
    );
    let state = || {
        sql(
            db,
            &format!(
                "SELECT c.oid, t.relacl, (SELECT count(*) FROM {evidence}), (SELECT count(*) FROM {LOCK}) FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid WHERE c.conrelid='{evidence}'::regclass AND c.contype='f'"
            ),
        )
    };
    let initial = state();
    assert!(initial.ends_with("|1|0"));
    let assert_dirty = || {
        assert_eq!(
            sql(
                db,
                &format!("SELECT version FROM {HISTORY} WHERE NOT completed")
            ),
            "20261220000002"
        )
    };
    for (action, diagnostic) in [
        ("RETURN NULL;", "expected one aborted index intent"),
        ("RAISE EXCEPTION 'fixture failure';", "P0001"),
    ] {
        // Only interfere after the ALTER succeeded. Failure must undo that ALTER.
        sql(db,&format!("CREATE OR REPLACE FUNCTION public.reject_repair() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
           IF NOT EXISTS (SELECT FROM pg_constraint WHERE conrelid='{evidence}'::regclass AND contype='f') THEN {action} END IF;
           RETURN OLD; END $$;
           CREATE TRIGGER reject_repair BEFORE DELETE ON {HISTORY} FOR EACH ROW EXECUTE FUNCTION public.reject_repair()"));
        let err = attempt();
        assert!(
            err.to_string().contains("42501")
                && err.to_string().contains("guarded delete")
                && err.to_string().contains(diagnostic),
            "{err}"
        );
        assert_eq!(state(), initial);
        assert_dirty();
        sql(db, &format!("DROP TRIGGER reject_repair ON {HISTORY}"));
    }
    sql(
        db,
        &format!(
            "INSERT INTO {evidence} SELECT 20261220000002,source,destructive_overrides,source_schema,source_table,source_oid FROM {evidence}"
        ),
    );
    let referenced = state();
    assert_eq!(attempt().sqlstate(), Some("42501"));
    assert_eq!(state(), referenced);
    assert_dirty();
    sql(
        db,
        &format!(
            "DELETE FROM {evidence} WHERE version=20261220000002; GRANT INSERT(version) ON {evidence} TO fixture_owner"
        ),
    );
    let unexpected = state();
    assert_eq!(attempt().sqlstate(), Some("42501"));
    assert_eq!(state(), unexpected);
    assert_dirty();
    sql(
        db,
        &format!(
            "REVOKE INSERT(version) ON {evidence} FROM fixture_owner; ALTER TABLE {evidence} RENAME CONSTRAINT sha256_takeover_evidence_version_fkey TO custom_fk"
        ),
    );
    assert_eq!(attempt().sqlstate(), Some("42501"));
    assert_eq!(state(), initial);
    assert_dirty();
    sql(
        db,
        &format!(
            "ALTER TABLE {evidence} RENAME CONSTRAINT custom_fk TO sha256_takeover_evidence_version_fkey"
        ),
    );
    sql(
        db,
        &format!("GRANT MAINTAIN ON {evidence} TO fixture_owner"),
    );
    let maintenance = state();
    assert_eq!(attempt().sqlstate(), Some("42501"));
    assert_eq!(state(), maintenance);
    assert_dirty();
    sql(db,&format!("REVOKE MAINTAIN ON {evidence} FROM fixture_owner;
        CREATE FUNCTION public.late_reference() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$ BEGIN
        INSERT INTO {evidence} SELECT OLD.version,source,destructive_overrides,source_schema,source_table,source_oid FROM {evidence}; RETURN OLD; END $$;
        CREATE CONSTRAINT TRIGGER late_reference AFTER DELETE ON {HISTORY} DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.late_reference()"));
    assert_eq!(attempt().sqlstate(), Some("42501"));
    assert_eq!(state(), initial);
    assert_dirty();
    sql(
        db,
        &format!("DROP TRIGGER late_reference ON {HISTORY}; DROP FUNCTION public.late_reference()"),
    );
    let mut holder = Command::new("psql")
        .args(["-XAtq", "-v", "ON_ERROR_STOP=1", "-d", db])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = holder.stdin.take().unwrap();
    writeln!(
        input,
        "BEGIN; LOCK TABLE {evidence} IN ACCESS SHARE MODE; SELECT 1;"
    )
    .unwrap();
    assert_eq!(
        BufReader::new(holder.stdout.take().unwrap())
            .lines()
            .next()
            .unwrap()
            .unwrap(),
        "1"
    );
    let err = attempt();
    assert_eq!(err.sqlstate(), Some("42501"));
    assert!(err.to_string().contains("55P03"), "{err}");
    drop(input);
    assert!(holder.wait().unwrap().success());
    assert_eq!(state(), initial);
    assert_dirty();
    assert_eq!(attempt().sqlstate(), Some("23505"));
    assert_eq!(state(), "");
    sql(
        db,
        &format!(
            "ALTER TABLE {evidence} ADD FOREIGN KEY(version) REFERENCES {HISTORY}(version); REVOKE DELETE ON {HISTORY} FROM fixture_owner"
        ),
    );
    let err = attempt();
    assert!(
        matches!(err,Error::ConcurrentIndexCleanup { ref create,ref cleanup } if create.sqlstate()==Some("23505") && cleanup.sqlstate()==Some("42501")),
        "{err:?}"
    );
    assert_eq!(
        sql(
            db,
            &format!(
                "SELECT count(*) FROM pg_constraint WHERE conrelid='{evidence}'::regclass AND contype='f'"
            )
        ),
        "1"
    );
    assert_eq!(
        sql(
            db,
            &format!("SELECT count(*) FROM {HISTORY} WHERE NOT completed")
        ),
        "1"
    );
}

#[test]
#[ignore = "requires disposable PostgreSQL"]
fn staged_release_keeps_autocommit_units_in_order() {
    let db = "staged_test";
    sql("postgres", "CREATE DATABASE staged_test");
    let pw = std::env::var("PGPASSWORD").unwrap();
    let m = runner(db, "postgres", &pw);
    let files = [
        file(
            "20261220000001_base.sql",
            "CREATE TABLE public.staged(id bigint PRIMARY KEY, label text);",
        ),
        file(
            "20261220000002_label.sql",
            "CREATE INDEX CONCURRENTLY staged_label ON public.staged(label);",
        ),
        file(
            "20261220000003_contract.sql",
            "-- migrate:phase contract\n-- data-migrate:approve MIG002 TEST-123: remove truncate rights\nREVOKE TRUNCATE ON TABLE public.staged FROM PUBLIC;",
        ),
        file(
            "20261220000004_pair.sql",
            "CREATE INDEX CONCURRENTLY staged_pair ON public.staged(label,id);",
        ),
    ];
    let run = |phase_filter| {
        m.execute_release_checked(
            &files,
            &Hasher,
            &ExecutionPolicy::default(),
            &ReleaseSafety {
                phase_filter,
                ..Default::default()
            },
        )
    };
    let err = run(None).unwrap_err();
    assert!(
        matches!(
            err,
            Error::Planning(PlanningError::ContractNotAllowed { .. })
        ),
        "{err:?}"
    );
    assert!(matches!(
        run(Some(ReleasePhase::Contract)),
        Err(Error::Planning(PlanningError::SafetyGate { .. }))
    ));
    assert_eq!(sql(db, "SELECT to_regclass('public.staged') IS NULL"), "t");
    assert_eq!(run(Some(ReleasePhase::Expand)).unwrap().units_executed, 3);
    let completed = || {
        sql(
            db,
            &format!("SELECT version FROM {HISTORY} WHERE completed ORDER BY version"),
        )
    };
    assert_eq!(
        completed(),
        "20261220000001\n20261220000002\n20261220000004"
    );
    let indexes = || {
        sql(
            db,
            "SELECT indexrelid,indkey FROM pg_index WHERE indrelid='public.staged'::regclass AND indisvalid AND indisready AND indislive AND NOT indisprimary ORDER BY indexrelid::regclass::text",
        )
    };
    let before = indexes();
    assert_eq!(
        before
            .lines()
            .map(|s| s.split_once('|').unwrap().1)
            .collect::<Vec<_>>(),
        ["2", "2 1"]
    );
    assert_eq!(run(Some(ReleasePhase::Contract)).unwrap().units_executed, 1);
    assert_eq!(
        completed(),
        "20261220000001\n20261220000002\n20261220000003\n20261220000004"
    );
    assert_eq!(run(None).unwrap().units_executed, 0);
    assert_eq!(indexes(), before);
}
