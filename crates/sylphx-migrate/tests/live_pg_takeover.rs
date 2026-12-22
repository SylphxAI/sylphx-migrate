//! Disposable PostgreSQL databases provisioned by the live CI matrix.
#![forbid(unsafe_code)]
use sha2::{Digest, Sha256};
use std::{process::Command, time::Duration};
use sylphx_migrate::{
    CdcConfig, CdcEndpoint, CdcStep, ContentHash, ContentHasher, ExecutionPolicy, LegacyTable,
    LiveMigrateError as Error, LiveMigrator, LiveTransport, MigrationFile, PgLogicalFollower,
    ReleaseSafety,
};

#[path = "live_pg/claims.rs"]
mod claims;

struct Hasher;
impl ContentHasher for Hasher {
    fn hash(&self, bytes: &[u8]) -> ContentHash {
        ContentHash::from_bytes(Sha256::digest(bytes).into())
    }
}

fn sql(db: &str, stmt: &str) -> String {
    let out = Command::new("psql")
        .args(["-XAtq", "-v", "ON_ERROR_STOP=1", "-d", db, "-c", stmt])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn file(name: &str, sql: &str) -> MigrationFile {
    MigrationFile::parse(name, sql, &Hasher).unwrap()
}

fn endpoint<'a>(db: &'a str, role: &'a str, pw: &'a str) -> CdcEndpoint<'a> {
    CdcEndpoint {
        addr: "127.0.0.1:5432".parse().unwrap(),
        role,
        database: db,
        transport: LiveTransport::LoopbackScram(pw),
        io_timeout: Duration::from_secs(10),
    }
}

fn runner<'a>(db: &'a str, role: &'a str, pw: &'a str) -> LiveMigrator<'a> {
    let e = endpoint(db, role, pw);
    LiveMigrator::new(e.addr, role, db, e.transport, e.io_timeout)
}

const HISTORY: &str = "_sylphx_migrate.schema_migrations";
const LOCK: &str = "_sylphx_migrate.writer_claim";

#[test]
#[ignore = "requires recovery_test and psql"]
fn recover_dead_writer_and_three_index_states() {
    let db = "recovery_test";
    let pw = std::env::var("PGPASSWORD").unwrap();
    let m = runner(db, "postgres", &pw);
    let apply = |files: &[MigrationFile]| {
        m.execute_release_checked(
            files,
            &Hasher,
            &ExecutionPolicy::default(),
            &ReleaseSafety {
                allow_contract: true,
                ..Default::default()
            },
        )
    };
    let files = [
        file(
            "20261220000001_base.sql",
            "CREATE TABLE public.samples (id bigint PRIMARY KEY, label text);",
        ),
        file(
            "20261220000002_index.sql",
            "CREATE UNIQUE INDEX CONCURRENTLY samples_label ON public.samples (label);",
        ),
    ];
    apply(&files[..1]).unwrap();
    sql(
        db,
        &format!("INSERT INTO {LOCK} (slot,owner) VALUES (1,'manual')"),
    );
    assert!(matches!(apply(&files), Err(Error::WriterLockContention)));
    claims::check_exclusion(db, || apply(&files).unwrap_err());
    // The psql backend exits, leaving a fully attributed but stale claim.
    sql(
        db,
        &format!(
            "UPDATE {LOCK} SET backend_pid=pid, backend_start=a.backend_start FROM pg_stat_activity a WHERE pid=pg_backend_pid()"
        ),
    );
    apply(&files).unwrap();
    let dirty = || {
        sql(
            db,
            &format!("UPDATE {HISTORY} SET completed=false WHERE version=20261220000002"),
        )
    };
    let oid = || sql(db, "SELECT 'samples_label'::regclass::oid");
    let original = oid();
    dirty();
    assert_eq!(apply(&files).unwrap().units_executed, 0);
    assert_eq!(oid(), original);
    dirty();
    sql(db, "DROP INDEX samples_label");
    assert_eq!(apply(&files).unwrap().units_executed, 1);
    dirty();
    sql(
        db,
        "DROP INDEX samples_label; INSERT INTO samples VALUES(1,'dup'),(2,'dup')",
    );
    assert!(
        !Command::new("psql")
            .args(["-X", "-d", db, "-c", &files[1].sql])
            .output()
            .unwrap()
            .status
            .success()
    );
    sql(db, "DELETE FROM samples WHERE id=2");
    assert_eq!(apply(&files).unwrap().units_executed, 1);
    assert_eq!(
        sql(
            db,
            "SELECT indisvalid FROM pg_index WHERE indexrelid='samples_label'::regclass"
        ),
        "t"
    );
    let mut policy_files = files.to_vec();
    policy_files.push(file(
        "20261220000003_policy.sql",
        "CREATE POLICY scoped ON public.samples TO missing_reader USING (true);",
    ));
    assert!(
        matches!(apply(&policy_files), Err(Error::MissingRole { role, .. }) if role == "missing_reader")
    );
}

const DDL: &str = "CREATE TABLE public.old_history (
    id bigint PRIMARY KEY CHECK (id > 0), file text NOT NULL,
    sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    source text NOT NULL CHECK (source IN ('native', 'atlas', 'sqlx', 'atlas_and_sqlx')),
    started_at timestamptz NOT NULL DEFAULT clock_timestamp(), finished_at timestamptz,
    destructive_overrides text[] NOT NULL DEFAULT '{}')";

#[test]
#[ignore = "requires takeover_test and a non-superuser fixture"]
fn readonly_evidence_does_not_block_aborted_index_cleanup() {
    let db = "takeover_test";
    let pw = std::env::var("PGPASSWORD").unwrap();
    let m = runner(db, "fixture_owner", &pw);
    let files = [
        file(
            "20261220000001_base.sql",
            "CREATE TABLE public.items (id int PRIMARY KEY,label text);",
        ),
        file(
            "20261220000002_idx.sql",
            "CREATE UNIQUE INDEX CONCURRENTLY items_label ON public.items (label);",
        ),
    ];
    sql(
        db,
        &format!(
            "SET ROLE fixture_owner; {DDL}; {}; INSERT INTO old_history(id,file,sha256,source,finished_at) VALUES (20261220000001,'20261220000001_base.sql','{}','native',clock_timestamp()); INSERT INTO items VALUES(1,'dup'),(2,'dup')",
            files[0].sql, files[0].checksum
        ),
    );
    let policy = ExecutionPolicy::default();
    assert_eq!(
        m.takeover_sha256(
            LegacyTable::new("public", "old_history").unwrap(),
            &files[..1],
            &policy
        )
        .unwrap()
        .imported,
        1
    );
    let strict = runner(db, "fixture_owner", &pw).with_strict_migrator_role(true);
    let plan = || strict.plan_release(&files, &Hasher, &policy, &ReleaseSafety::default());
    plan().unwrap();
    sql(
        db,
        "ALTER ROLE fixture_owner SET default_transaction_read_only = on",
    );
    let result = plan();
    sql(
        db,
        "ALTER ROLE fixture_owner RESET default_transaction_read_only",
    );
    assert!(matches!(result, Err(Error::RuntimeRoles(reason)) if reason.contains("read-only")));

    let evidence = "_sylphx_migrate.sha256_takeover_evidence";
    for legacy in [false, true] {
        if legacy {
            sql(
                db,
                &format!(
                    "ALTER TABLE {evidence} ADD FOREIGN KEY(version) REFERENCES {HISTORY}(version)"
                ),
            );
        }
        let err = m
            .execute_release_checked(&files, &Hasher, &policy, &ReleaseSafety::default())
            .unwrap_err();
        assert_eq!(err.sqlstate(), Some("23505"), "{err:?}");
        assert_eq!(
            sql(
                db,
                &format!("SELECT count(*) FROM {HISTORY} WHERE NOT completed")
            ),
            "0"
        );
        assert_eq!(
            sql(
                db,
                &format!(
                    "SELECT count(*) FROM pg_constraint WHERE conrelid='{evidence}'::regclass AND contype='f'"
                )
            ),
            "0"
        );
        assert_eq!(
            sql(
                db,
                &format!(
                    "SELECT has_table_privilege('fixture_owner','{evidence}','UPDATE,DELETE')"
                )
            ),
            "f"
        );
    }
    claims::permanent_denial(db, evidence, || {
        m.execute_release_checked(&files, &Hasher, &policy, &ReleaseSafety::default())
            .unwrap_err()
    });
}

#[test]
#[ignore = "requires fresh cdc_source and cdc_target databases with wal_level=logical"]
fn logical_snapshot_scope_and_duplicate_replay() {
    let pw = std::env::var("PGPASSWORD").unwrap();
    let src = endpoint("cdc_source", "postgres", &pw);
    let dst = endpoint("cdc_target", "postgres", &pw);
    let source = |s| sql(src.database, s);
    let target = |s| sql(dst.database, s);
    assert_eq!(source("SHOW wal_level"), "logical");
    let ddl = "CREATE TABLE duplicates (value int)";
    source(ddl);
    target(ddl);
    source(
        "ALTER TABLE duplicates REPLICA IDENTITY FULL; CREATE PUBLICATION fixture_pub FOR TABLE duplicates",
    );
    let mut cfg = CdcConfig::new("fixture_slot", "fixture_pub");
    cfg.snapshot_publication = true;
    let connect = |config| PgLogicalFollower::connect(&src, &dst, config);
    let mut follower = connect(cfg.clone()).unwrap();
    assert_eq!(follower.stats().snapshot_rows, 0);
    assert_eq!(
        target(
            "SELECT baseline_mode,length(scope_fingerprint),applied_txns FROM _data_cdc_watermarks"
        ),
        "snapshot|64|0"
    );
    for (stmt, want) in [
        ("INSERT INTO duplicates VALUES (1),(1)", "1,1"),
        (
            "UPDATE duplicates SET value=2 WHERE ctid=(SELECT ctid FROM duplicates LIMIT 1)",
            "1,2",
        ),
        ("DELETE FROM duplicates WHERE value=1", "2"),
    ] {
        source(stmt);
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while !matches!(follower.step().unwrap(), CdcStep::AppliedTxn { .. }) {
            assert!(std::time::Instant::now() < deadline);
        }
        assert_eq!(
            target("SELECT string_agg(value::text,',' ORDER BY value) FROM duplicates"),
            want
        );
    }
    drop(follower);
    source("CREATE TABLE additional (id int); ALTER PUBLICATION fixture_pub ADD TABLE additional");
    assert!(matches!(connect(cfg),Err(Error::Protocol(msg)) if msg.contains("scope")));
    let mut incremental = CdcConfig::new("incremental_slot", "fixture_pub");
    drop(connect(incremental.clone()).unwrap());
    incremental.snapshot_publication = true;
    assert!(
        matches!(connect(incremental),Err(Error::Protocol(msg)) if msg.contains("incremental"))
    );
}

// The CI cluster runs this binary in parallel. Give each source its own fresh
// database rather than resetting another test's native ledger.
#[test]
#[ignore = "requires disposable PostgreSQL cluster and psql"]
fn journal_drizzle_takeover() {
    journal_takeover("drizzle");
}

#[test]
#[ignore = "requires disposable PostgreSQL cluster and psql"]
fn journal_prisma_takeover() {
    journal_takeover("prisma");
}

fn journal_takeover(source: &str) {
    use std::fs;
    use sylphx_migrate::{export_canonical_dir, load_drizzle_dir, load_prisma_dir};
    let db_name = format!("{source}_test_{}", std::process::id());
    let db = db_name.as_str();
    sql("postgres", &format!("CREATE DATABASE {db}"));
    let user = std::env::var("PGUSER").unwrap();
    let pw = std::env::var("PGPASSWORD").unwrap();
    let m = runner(db, &user, &pw);
    let root = std::env::temp_dir().join(db);
    let out = root.join("flat");
    fs::create_dir(&root).unwrap();
    let drizzle = source == "drizzle";
    let mut entries = Vec::new();
    for i in 0..3 {
        let ddl = format!("CREATE TABLE public.item_{i} (id bigint PRIMARY KEY);");
        if i < 2 {
            sql(db, &ddl);
        }
        if drizzle {
            let tag = format!("000{i}_item");
            entries.push(serde_json::json!({"idx":i,"when":1704067200000_i64+i*1000,"tag":tag}));
            fs::write(root.join(format!("{tag}.sql")), ddl).unwrap();
        } else {
            let dir = root.join(format!("2024010100000{i}_item"));
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("migration.sql"), ddl).unwrap();
        }
    }
    let report = if drizzle {
        fs::create_dir(root.join("meta")).unwrap();
        fs::write(
            root.join("meta/_journal.json"),
            serde_json::json!({"entries":entries}).to_string(),
        )
        .unwrap();
        load_drizzle_dir(&root).unwrap()
    } else {
        load_prisma_dir(&root).unwrap()
    };
    let a = &report.migrations[0].sha256_hex;
    let b = &report.migrations[1].sha256_hex;
    let takeover = || {
        if drizzle {
            m.takeover_drizzle(LegacyTable::DRIZZLE_DEFAULT, &report.migrations)
        } else {
            m.takeover_prisma(LegacyTable::PRISMA_DEFAULT, &report.migrations)
        }
    };
    let reject = |stmt: &str| {
        sql(db, stmt);
        assert!(matches!(
            takeover(),
            Err(Error::InvalidLegacyHistory { .. })
        ));
        if !sql(db, &format!("SELECT to_regclass('{HISTORY}')")).is_empty() {
            assert_eq!(sql(db, &format!("SELECT count(*) FROM {HISTORY}")), "0");
        }
    };
    if drizzle {
        let table = "drizzle.__drizzle_migrations";
        sql(
            db,
            &format!(
                "CREATE SCHEMA drizzle; CREATE TABLE {table}(id serial PRIMARY KEY,hash text,created_at bigint)"
            ),
        );
        reject(&format!(
            "INSERT INTO {table} VALUES (2,'{b}',1704067201000)"
        ));
        reject(&format!(
            "INSERT INTO {table} VALUES (1,'bad',1704067200000)"
        ));
        reject(&format!(
            "UPDATE {table} SET hash='{a}' WHERE id=1; INSERT INTO {table} VALUES (3,'bad',1),(4,'bad',2)"
        ));
        sql(db, &format!("DELETE FROM {table} WHERE id>2"));
    } else {
        let table = "public._prisma_migrations";
        sql(
            db,
            &format!(
                "CREATE TABLE {table}(migration_name text, checksum text, finished_at timestamptz, rolled_back_at timestamptz)"
            ),
        );
        reject(&format!(
            "INSERT INTO {table} VALUES ('20240101000000_item','{a}',now(),null),('20240101000001_item','old',null,now()),('20240101000001_item','bad',null,null)"
        ));
        reject(&format!(
            "UPDATE {table} SET finished_at=now() WHERE checksum='bad'"
        ));
        sql(
            db,
            &format!("UPDATE {table} SET checksum='{b}' WHERE checksum='bad'"),
        );
    }
    assert_eq!(takeover().unwrap().imported, 2);
    assert_eq!(takeover().unwrap().already_present, 2);
    for (i, digest) in [a, b].iter().enumerate() {
        assert_eq!(
            sql(
                db,
                &format!(
                    "SELECT checksum FROM {HISTORY} WHERE completed AND origin='{source}_takeover' AND version=2024010100000{i}"
                )
            ),
            **digest
        );
    }
    export_canonical_dir(&report, &out).unwrap();
    assert_eq!(fs::read_dir(&out).unwrap().count(), 3);
    let run = |action: &str, dir: &std::path::Path| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sylphx-migrate"));
        if action.starts_with("import-") {
            cmd.args([action, "--json", "--export-dir"]).arg(&out);
        } else {
            cmd.arg(action);
        }
        let output = cmd
            .arg("--dir")
            .arg(dir)
            .args([
                "--addr",
                "127.0.0.1:5432",
                "--database",
                db,
                "--user",
                &user,
                "--password-env",
                "PGPASSWORD",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    run(&format!("import-{source}"), &root);
    for _ in 0..2 {
        run("apply", &out);
        assert_eq!(sql(db, "SELECT 'public.item_2'::regclass"), "item_2");
        assert_eq!(
            sql(
                db,
                &format!("SELECT count(*) FROM {HISTORY} WHERE completed")
            ),
            "3"
        );
    }
    fs::remove_dir_all(root).unwrap();
    sql("postgres", &format!("DROP DATABASE {db}"));
}
