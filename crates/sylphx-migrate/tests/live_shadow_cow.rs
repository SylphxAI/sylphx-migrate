//! PG_BINDIR=/path/to/postgresql/bin cargo test -p sylphx-migrate --test live_shadow_cow -- --ignored
use std::{
    fs,
    io::{Read, Write},
    path::PathBuf,
    process::{Command, Stdio},
};
use sylphx_migrate::{
    DialectKind, ProveTarget, ShadowDriver, ShadowProveRequest, WireShadowDriver,
    prove_migration_on_shadow,
};

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
#[ignore = "requires non-root PostgreSQL binaries and a reflink-capable filesystem"]
fn isolated_reflink_and_index_regression() {
    let bin = PathBuf::from(std::env::var_os("PG_BINDIR").expect("set PG_BINDIR"));
    let mut random = [0; 24];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut random)
        .unwrap();
    let password = format!(
        "{:048x}",
        u128::from_le_bytes(random[..16].try_into().unwrap())
    );
    let root = std::env::temp_dir().join(format!("cow-test-{:x?}", &random[16..]));
    fs::create_dir(&root).unwrap();
    let fixture = Fixture(root);
    let data = fixture.0.join("source");
    let mut init = Command::new(bin.join("initdb"))
        .arg("-D")
        .arg(&data)
        .args([
            "-U",
            "postgres",
            "--no-locale",
            "--no-sync",
            "-A",
            "scram-sha-256",
            "--pwfile=/dev/stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    writeln!(init.stdin.take().unwrap(), "{password}").unwrap();
    assert!(init.wait().unwrap().success());
    let control = fs::read(data.join("global/pg_control")).unwrap();
    let driver = WireShadowDriver::from_cow_snapshot(&data, &bin, "postgres", "postgres", password);
    {
        let mut session = driver.start_isolated(None, None).unwrap();
        let info = session
            .execute(
                "SELECT inet_server_addr(), inet_server_port(), current_setting('data_directory')",
            )
            .unwrap();
        let row = &info.rows[0];
        assert_eq!(row[0].as_deref(), Some("127.0.0.1"));
        assert_ne!(row[1].as_deref(), Some("5432"));
        let branch = PathBuf::from(row[2].as_ref().unwrap());
        assert_ne!(branch, data);
        assert_eq!(
            branch.parent().unwrap().parent().unwrap(),
            fixture.0.canonicalize().unwrap()
        );
        session
            .execute("CREATE TABLE private_change(id int)")
            .unwrap();
    }
    let current = "CREATE TABLE items (id integer); CREATE INDEX items_id ON items(id);";
    let probes = ["SELECT id FROM items WHERE id = 42".to_owned()];
    let prove = |desired_sql| {
        prove_migration_on_shadow(
            &driver,
            &ShadowProveRequest {
                target: ProveTarget::DeclarativeDiff {
                    current_sql: current,
                    desired_sql,
                    dialect: DialectKind::Postgres,
                },
                current_schema_sql: None,
                seed_sql: Some(
                    "INSERT INTO items SELECT generate_series(1, 20000); ANALYZE items;",
                ),
                probes: &probes,
                policy: Default::default(),
                safety: Default::default(),
            },
        )
        .unwrap()
    };
    let ok = prove(current);
    assert!(ok.passed);
    assert_eq!(ok.probes[0].row_count, 1);
    let bad = prove("CREATE TABLE items (id integer);");
    assert!(!bad.passed);
    assert!(bad.units.iter().all(|u| u.passed));
    let probe = &bad.probes[0];
    assert!(probe.baseline_plan.as_ref().unwrap().contains("items_id"));
    assert!(probe.candidate_plan.as_ref().unwrap().contains("Seq Scan"));
    assert!(probe.error.as_ref().unwrap().contains("plan regression"));
    assert_eq!(ok.receipt_sha256, prove(current).receipt_sha256);
    assert!(
        driver
            .start_isolated(Some("SELECT * FROM private_change"), None)
            .is_err()
    );
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
    assert_eq!(control, fs::read(data.join("global/pg_control")).unwrap());
    assert!(!data.join("postmaster.pid").exists());
    fs::write(data.join("postmaster.pid"), "busy").unwrap();
    assert!(driver.start_isolated(None, None).is_err());
}
