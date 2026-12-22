//! Offline, trusted PostgreSQL fixture snapshots only. No live endpoint or fallback copy.
use super::*;
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;
use std::{
    fs, io,
    net::TcpListener,
    process::{Child, Command, Stdio},
    thread,
};

pub(super) const DRIVER: &str = "postgres-reflink-cow";

struct Snapshot {
    source: PathBuf,
    bin: PathBuf,
    user: String,
    database: String,
    password: String,
}

impl WireShadowDriver {
    /// Branch a **trusted, stopped, local test fixture** with GNU cp's mandatory
    /// reflinks. Requires a matching PostgreSQL bin directory and a SCRAM role.
    /// Use a self-contained initdb cluster without tablespaces, subscriptions,
    /// foreign connections or external effects. Run trusted SQL only; this is
    /// storage isolation, not a sandbox for PostgreSQL code. Never use live PGDATA.
    /// Each session owns a fresh loopback server and discards all changes on drop.
    pub fn from_cow_snapshot(
        source: &Path,
        bin: &Path,
        user: &str,
        database: &str,
        password: String,
    ) -> impl ShadowDriver {
        Snapshot {
            source: source.into(),
            bin: bin.into(),
            user: user.into(),
            database: database.into(),
            password,
        }
    }
}

impl ShadowDriver for Snapshot {
    fn name(&self) -> &'static str {
        DRIVER
    }
    fn dialect(&self) -> DialectKind {
        DialectKind::Postgres
    }
    fn start_isolated(
        &self,
        schema: Option<&str>,
        seed: Option<&str>,
    ) -> Result<Box<dyn ShadowSession>, ShadowDriverError> {
        let (addr, branch) = self
            .start()
            .map_err(|e| ShadowDriverError::new(format!("cannot start CoW branch: {e}")))?;
        init_pg_shadow_session(
            addr,
            &self.user,
            &self.database,
            Some(self.password.clone()),
            ShadowServerGuard::Cow(branch),
            schema,
            seed,
        )
    }
}

pub(super) struct Branch {
    dir: PathBuf,
    child: Option<Child>,
}

impl Drop for Branch {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            // Fast shutdown via SIGINT, addressed to our unreaped child only.
            if child.try_wait().is_ok_and(|s| s.is_none()) {
                let _ = Command::new("kill")
                    .arg("-INT")
                    .arg(child.id().to_string())
                    .status();
                let start = Instant::now();
                while start.elapsed() < Duration::from_secs(5)
                    && matches!(child.try_wait(), Ok(None))
                {
                    thread::sleep(Duration::from_millis(20));
                }
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn check_tree(path: &Path) -> io::Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            check_tree(&entry.path())?;
        } else if !kind.is_file() {
            return Err(io::Error::other(
                "links and special files are not allowed in a fixture",
            ));
        }
    }
    Ok(())
}

impl Snapshot {
    fn start(&self) -> io::Result<(SocketAddr, Branch)> {
        let source = self.source.canonicalize()?;
        for name in [
            "postmaster.pid",
            "standby.signal",
            "recovery.signal",
            "backup_label",
        ] {
            if source.join(name).try_exists()? {
                return Err(io::Error::other("expected a stopped standalone fixture"));
            }
        }
        let status = Command::new(self.bin.join("pg_controldata"))
            .env("LC_ALL", "C")
            .arg(&source)
            .output()?;
        if !status.status.success()
            || !String::from_utf8_lossy(&status.stdout).lines().any(|line| {
                line.split_once(':').is_some_and(|(key, value)| {
                    key == "Database cluster state" && value.trim() == "shut down"
                })
            })
        {
            return Err(io::Error::other("fixture not cleanly shut down"));
        }
        check_tree(&source)?;
        let dir = source.with_file_name(format!(".shadow-{}", crate::pg_wire::random_id()?));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(&dir)?;
        let mut branch = Branch { dir, child: None };
        let data = branch.dir.join("data");
        if !Command::new("cp")
            .args(["-R", "--reflink=always", "--"])
            .arg(source)
            .arg(&data)
            .status()?
            .success()
        {
            return Err(io::Error::other("mandatory CoW reflink failed"));
        }
        check_tree(&data)?;
        if data.join("postmaster.pid").try_exists()? {
            return Err(io::Error::other("fixture started during snapshot"));
        }
        // Do not inherit settings that can redirect writes, load hooks or start replication.
        for file in ["postgresql.conf", "postgresql.auto.conf"] {
            fs::write(data.join(file), "")?;
        }
        fs::write(
            data.join("pg_hba.conf"),
            "host all all 127.0.0.1/32 scram-sha-256\n",
        )?;
        let addr = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
        if addr.port() == 5432 {
            return Err(io::Error::other("reserved PostgreSQL port"));
        }
        let child = Command::new(self.bin.join("postgres"))
            .arg("-D")
            .arg(&data)
            .args(["-h", "127.0.0.1", "-k", "", "-p"])
            .arg(addr.port().to_string())
            .args([
                "-c",
                "max_logical_replication_workers=0",
                "-c",
                "autovacuum=off",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        branch.child = Some(child);
        let child = branch.child.as_mut().unwrap();
        let start = Instant::now();
        while start.elapsed() < SHADOW_TIMEOUT && child.try_wait()?.is_none() {
            if let Ok(pid) = fs::read_to_string(data.join("postmaster.pid")) {
                let lines: Vec<_> = pid.lines().collect();
                if lines.first() == Some(&child.id().to_string().as_str())
                    && lines.get(7).is_some_and(|s| s.trim() == "ready")
                {
                    return Ok((addr, branch));
                }
            }
            thread::sleep(Duration::from_millis(20));
        }
        Err(io::Error::other("branch postmaster did not become ready"))
    }
}
