//! Run with PGUSER and PGPORT set for a disposable loopback PostgreSQL cluster.
//! Requires psql, CREATEDB and either trust or SCRAM (PGPASSWORD).
#![forbid(unsafe_code)]

use std::{
    env,
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use sylphx_migrate::{
    LiveMigrateError, LiveTransport, OnlineDdlConfig, OnlineDdlError, OnlineDdlExecutor,
    OnlineDdlOp, OnlineDdlPlan, OnlineDdlStage, compile_online_ddl_plan, parse_schema_sql,
};

struct Fixture {
    db: String,
    role: String,
    port: u16,
    password: Option<String>,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let f = Self {
            db: format!("online_{name}_{}", std::process::id()),
            role: env::var("PGUSER").unwrap(),
            port: env::var("PGPORT").unwrap().parse().unwrap(),
            password: env::var("PGPASSWORD").ok(),
        };
        assert_ne!(f.port, 5432, "use an isolated test cluster");
        f.run("postgres", &format!("CREATE DATABASE {}", f.db));
        f
    }

    fn psql(&self, db: &str) -> Command {
        let mut cmd = Command::new("psql");
        cmd.env_remove("PGHOSTADDR").env_remove("PGSERVICE").args([
            "-XAtqw",
            "-v",
            "ON_ERROR_STOP=1",
            "-h",
            "127.0.0.1",
            "-p",
            &self.port.to_string(),
            "-U",
            &self.role,
            "-d",
            db,
        ]);
        cmd
    }

    fn run(&self, db: &str, sql: &str) -> String {
        let out = self.psql(db).args(["-c", sql]).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn sql(&self, sql: &str) -> String {
        self.run(&self.db, sql)
    }

    fn executor(&self) -> OnlineDdlExecutor<'_> {
        OnlineDdlExecutor::new(
            ([127, 0, 0, 1], self.port).into(),
            &self.role,
            &self.db,
            self.password
                .as_deref()
                .map_or(LiveTransport::LoopbackTrust, LiveTransport::LoopbackScram),
            Duration::from_secs(5),
        )
    }

    fn plan(&self, throttle_ms: u64) -> OnlineDdlPlan {
        let ddl = "CREATE TABLE public.samples (id integer PRIMARY KEY, label text);";
        self.sql(ddl);
        self.sql("INSERT INTO samples SELECT i, 'v'||i FROM generate_series(1,6) i");
        let schema = parse_schema_sql(ddl).unwrap();
        let table = schema.tables.values().next().unwrap();
        compile_online_ddl_plan(
            table,
            OnlineDdlOp::RenameColumn {
                old_name: "label".into(),
                new_name: "title".into(),
                column_type: table.column("label").unwrap().ty.clone(),
                not_null: false,
            },
            OnlineDdlConfig {
                batch_size: 2,
                throttle_ms,
                lock_timeout_ms: 100,
                ..Default::default()
            },
        )
        .unwrap()
    }

    fn finish(self) {
        self.run("postgres", &format!("DROP DATABASE {}", self.db));
    }
}

#[test]
#[ignore = "requires isolated loopback PostgreSQL and psql"]
fn session_lease_survives_throttle_and_dead_backend_resumes() {
    let f = Fixture::new("resume");
    let plan = f.plan(1200);
    let executor = f.executor();
    executor
        .execute_until_stage(&plan, OnlineDdlStage::DualWrite)
        .unwrap();
    let progress = "SELECT stage,cursor,rows_backfilled FROM _sylphx_migrate.online_ddl_jobs";
    thread::scope(|scope| {
        let worker = scope.spawn(|| f.executor().execute_or_resume(&plan));
        let deadline = Instant::now() + Duration::from_secs(5);
        while f.sql(progress) != "chunked_backfill|2|2" {
            assert!(Instant::now() < deadline && !worker.is_finished());
            thread::sleep(Duration::from_millis(20));
        }
        for result in [
            executor.execute_or_resume(&plan),
            executor.abort_before_cutover(&plan),
        ] {
            assert!(
                matches!(
                    result,
                    Err(OnlineDdlError::Live(LiveMigrateError::WriterLockContention))
                ),
                "{result:?}"
            );
        }
        // Both directions of dual-write remain live while the lease holder sleeps.
        f.sql("UPDATE samples SET title='changed' WHERE id=1; INSERT INTO samples VALUES(0,'new')");
        assert_eq!(
            f.sql("SELECT label,title FROM samples WHERE id<=1 ORDER BY id"),
            "new|new\nchanged|changed"
        );
        assert_eq!(f.sql("SELECT pg_terminate_backend(w.backend_pid) FROM _sylphx_migrate.writer_claim w JOIN pg_stat_activity a ON a.pid=w.backend_pid AND a.backend_start=w.backend_start WHERE a.datname=current_database() AND a.state='idle'"), "t");
        assert!(worker.join().unwrap().is_err());
    });
    assert_eq!(f.sql(progress), "chunked_backfill|2|2");
    let report = executor.execute_or_resume(&plan).unwrap();
    assert_eq!(
        report.resumed_from_stage,
        Some(OnlineDdlStage::ChunkedBackfill)
    );
    assert_eq!(report.final_stage, OnlineDdlStage::Completed);
    assert_eq!((report.rows_backfilled, report.batches_executed), (6, 2));
    assert_eq!(
        f.sql("SELECT string_agg(title,',' ORDER BY id) FROM samples"),
        "new,changed,v2,v3,v4,v5,v6"
    );
    assert_eq!(
        executor.execute_or_resume(&plan).unwrap().batches_executed,
        0
    );
    assert_eq!(
        f.sql("SELECT count(*) FROM _sylphx_migrate.writer_claim"),
        "0"
    );
    f.finish();
}

#[test]
#[ignore = "requires isolated loopback PostgreSQL and psql"]
fn nowait_contention_is_bounded_and_checkpoint_retry_is_atomic() {
    let f = Fixture::new("locks");
    let plan = f.plan(0);
    let mut blocker = f
        .psql(&f.db)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = blocker.stdin.take().unwrap();
    writeln!(
        input,
        "BEGIN; LOCK TABLE samples IN ACCESS SHARE MODE; SELECT 1;"
    )
    .unwrap();
    assert_eq!(
        BufReader::new(blocker.stdout.take().unwrap())
            .lines()
            .next()
            .unwrap()
            .unwrap(),
        "1"
    );
    let executor = f.executor();
    let start = Instant::now();
    let Err(OnlineDdlError::Live(err)) = executor.execute_or_resume(&plan) else {
        panic!("expected contention")
    };
    assert_eq!(err.sqlstate(), Some("55P03"));
    assert!((Duration::from_millis(375)..Duration::from_secs(5)).contains(&start.elapsed()));
    assert_eq!(
        f.sql("SELECT stage FROM _sylphx_migrate.online_ddl_jobs"),
        "expand_shadow"
    );
    drop(input);
    assert!(blocker.wait().unwrap().success());
    // Sequence increments survive rollback. Fail after updating rows, before
    // checkpoint persistence, to detect retrying only part of the transaction.
    f.sql(
        "CREATE SEQUENCE attempts;
        CREATE FUNCTION transient() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          IF NEW.cursor IS DISTINCT FROM OLD.cursor AND nextval('attempts')=1 THEN
            RAISE lock_not_available;
          END IF;
          RETURN NEW;
        END $$;
        CREATE TRIGGER transient BEFORE UPDATE OF cursor ON _sylphx_migrate.online_ddl_jobs
        FOR EACH ROW EXECUTE FUNCTION transient()",
    );
    let report = executor.execute_or_resume(&plan).unwrap();
    assert_eq!((report.rows_backfilled, report.batches_executed), (6, 3));
    assert_eq!(f.sql("SELECT last_value FROM attempts"), "4");
    assert_eq!(
        f.sql("SELECT count(*) FROM samples WHERE title='v'||id"),
        "6"
    );
    f.finish();
}

#[test]
#[ignore = "requires isolated loopback PostgreSQL and psql"]
fn non_lock_failure_is_not_replayed_and_abort_releases_lease() {
    let f = Fixture::new("abort");
    let plan = f.plan(0);
    let executor = f.executor();
    executor
        .execute_until_stage(&plan, OnlineDdlStage::DualWrite)
        .unwrap();
    f.sql(
        "CREATE SEQUENCE attempts;
        CREATE FUNCTION reject_update() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          PERFORM nextval('attempts');
          RAISE check_violation;
        END $$;
        CREATE TRIGGER reject_update BEFORE UPDATE ON samples
        FOR EACH ROW EXECUTE FUNCTION reject_update()",
    );
    let Err(OnlineDdlError::Live(err)) = executor.execute_or_resume(&plan) else {
        panic!("expected check violation")
    };
    assert_eq!(err.sqlstate(), Some("23514"));
    assert_eq!(f.sql("SELECT last_value FROM attempts"), "1");
    assert!(executor.abort_before_cutover(&plan).unwrap().aborted);
    assert_eq!(
        f.sql("SELECT stage,rows_backfilled FROM _sylphx_migrate.online_ddl_jobs"),
        "aborted|0"
    );
    assert_eq!(
        f.sql("SELECT count(*) FROM _sylphx_migrate.writer_claim"),
        "0"
    );
    f.finish();
}
