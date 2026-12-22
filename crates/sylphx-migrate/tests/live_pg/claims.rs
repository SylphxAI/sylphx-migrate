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
