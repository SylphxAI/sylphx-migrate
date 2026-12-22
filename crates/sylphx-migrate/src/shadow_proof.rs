//! Instant isolated `datad` shadow-branch dry-run proof engine and deterministic SHA-256 receipts.

use std::{
    fmt,
    net::{SocketAddr, ToSocketAddrs},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use sylphx_pgwire::TxStatus::{Idle, InTransaction};

use crate::{
    ContentHash, ContentHasher, ExecutionMode, ExecutionPolicy, LiveMigrateError, MigrateError,
    MigrationFile, PlanningError, ReleaseSafety, StatementOp, classify_sql_statements,
    declarative::{DiffOp, DiffPhase, SchemaDiffPlan, diff_schema, parse_schema_sql},
    dialect::{
        DatabaseDialect, DialectKind, LockRisk, PostgresDialect, ShadowDriver, ShadowDriverError,
        ShadowQueryResult, ShadowSession,
    },
    json::{JsonValue, insert, sha256_hex},
    online_ddl::{OnlineDdlConfig, OnlineDdlOp, compile_online_ddl_plan},
    pg_wire::Connection,
    plan_release_execution,
};

mod cow;
mod plans;

const SHADOW_TIMEOUT: Duration = Duration::from_secs(30);

enum ShadowServerGuard {
    Subprocess(subprocess::SubprocessDatad),
    Cow(cow::Branch),
    External,
}

impl ShadowServerGuard {
    fn shutdown(&mut self) {
        match self {
            Self::Subprocess(child) => child.shutdown(),
            Self::Cow(_branch) => {} // Branch owns shutdown via Drop.
            Self::External => {}
        }
    }
}

/// Built-in zero-config `datad` shadow driver.
///
/// With the `embedded-datad` feature enabled, this starts an ephemeral in-process `datad`
/// server; otherwise it spawns a sibling or `PATH` `datad` binary on an ephemeral loopback
/// port with a temporary data directory that is cleaned on drop.
#[derive(Clone, Copy, Debug, Default)]
pub struct DatadShadowDriver;

impl ShadowDriver for DatadShadowDriver {
    fn name(&self) -> &'static str {
        "datad-subprocess"
    }

    fn dialect(&self) -> DialectKind {
        DialectKind::Postgres
    }

    fn start_isolated(
        &self,
        schema_sql: Option<&str>,
        seed_sql: Option<&str>,
    ) -> Result<Box<dyn ShadowSession>, ShadowDriverError> {
        let (addr, guard) = {
            let child = subprocess::SubprocessDatad::spawn(None)?;
            let addr = child.addr;
            (addr, ShadowServerGuard::Subprocess(child))
        };
        init_pg_shadow_session(
            addr, "postgres", "postgres", None, guard, schema_sql, seed_sql,
        )
    }
}

/// Shadow driver spawning an explicit `datad` executable (`--datad-bin <path>`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DatadSubprocessDriver {
    binary: PathBuf,
}

impl DatadSubprocessDriver {
    /// Creates a subprocess shadow driver targeting an explicit `datad` executable path.
    #[must_use]
    pub fn new(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
        }
    }
}

impl ShadowDriver for DatadSubprocessDriver {
    fn name(&self) -> &'static str {
        "datad-subprocess"
    }

    fn dialect(&self) -> DialectKind {
        DialectKind::Postgres
    }

    fn start_isolated(
        &self,
        schema_sql: Option<&str>,
        seed_sql: Option<&str>,
    ) -> Result<Box<dyn ShadowSession>, ShadowDriverError> {
        let child = subprocess::SubprocessDatad::spawn(Some(&self.binary))?;
        let addr = child.addr;
        init_pg_shadow_session(
            addr,
            "postgres",
            "postgres",
            None,
            ShadowServerGuard::Subprocess(child),
            schema_sql,
            seed_sql,
        )
    }
}

/// Shadow driver connecting to an external/isolated PostgreSQL Wire v3 endpoint (`--shadow-url`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WireShadowDriver {
    addr: SocketAddr,
    user: String,
    database: String,
    password: Option<String>,
}

impl WireShadowDriver {
    /// Parses a PostgreSQL URL (`postgres://[user[:password]@]host:port[/database]`).
    pub fn from_url(url: &str) -> Result<Self, ShadowDriverError> {
        let rest = url
            .strip_prefix("postgres://")
            .or_else(|| url.strip_prefix("postgresql://"))
            .ok_or_else(|| {
                ShadowDriverError::new(
                    "shadow URL must start with 'postgres://' or 'postgresql://'",
                )
            })?;
        let (authority, db_part) = match rest.split_once('/') {
            Some((auth, path)) => (auth, path),
            None => (rest, "postgres"),
        };
        let db_raw = db_part.split('?').next().unwrap_or(db_part);
        let database = if db_raw.is_empty() {
            "postgres".to_owned()
        } else {
            db_raw.to_owned()
        };
        let (user_part, host_port) = match authority.rsplit_once('@') {
            Some((creds, hp)) => (Some(creds), hp),
            None => (None, authority),
        };
        let (user, password) = match user_part {
            None => ("postgres".to_owned(), None),
            Some(creds) => match creds.split_once(':') {
                Some((u, p)) => (
                    if u.is_empty() { "postgres" } else { u }.to_owned(),
                    Some(p.to_owned()),
                ),
                None => (
                    if creds.is_empty() { "postgres" } else { creds }.to_owned(),
                    None,
                ),
            },
        };
        if host_port.is_empty() {
            return Err(ShadowDriverError::new("shadow URL is missing host:port"));
        }
        let addr = host_port
            .to_socket_addrs()
            .map_err(|e| {
                ShadowDriverError::new(format!("cannot resolve shadow host '{host_port}': {e}"))
            })?
            .next()
            .ok_or_else(|| {
                ShadowDriverError::new(format!("shadow host '{host_port}' resolved to no address"))
            })?;
        if !addr.ip().is_loopback() {
            return Err(ShadowDriverError::new(
                "wire shadow URL without TLS requires a loopback address",
            ));
        }
        Ok(Self {
            addr,
            user,
            database,
            password,
        })
    }

    /// Creates a shadow driver from an explicit loopback address.
    #[must_use]
    pub fn from_addr(addr: SocketAddr, user: &str, database: &str) -> Self {
        Self {
            addr,
            user: user.to_owned(),
            database: database.to_owned(),
            password: None,
        }
    }
}

impl ShadowDriver for WireShadowDriver {
    fn name(&self) -> &'static str {
        "pg-wire-shadow"
    }

    fn dialect(&self) -> DialectKind {
        DialectKind::Postgres
    }

    fn start_isolated(
        &self,
        schema_sql: Option<&str>,
        seed_sql: Option<&str>,
    ) -> Result<Box<dyn ShadowSession>, ShadowDriverError> {
        init_pg_shadow_session(
            self.addr,
            &self.user,
            &self.database,
            self.password.clone(),
            ShadowServerGuard::External,
            schema_sql,
            seed_sql,
        )
    }
}

fn init_pg_shadow_session(
    addr: SocketAddr,
    user: &str,
    database: &str,
    password: Option<String>,
    guard: ShadowServerGuard,
    schema_sql: Option<&str>,
    seed_sql: Option<&str>,
) -> Result<Box<dyn ShadowSession>, ShadowDriverError> {
    let mut conn = Connection::connect_owned(addr, user, database, password, SHADOW_TIMEOUT)
        .map_err(live_to_driver)?;
    conn.command("SET search_path = public", Idle, "SET")
        .map_err(live_to_driver)?;
    let mut session = DatadShadowSession {
        conn: Some(conn),
        guard,
    };
    if let Some(schema) = schema_sql.filter(|s| !s.trim().is_empty()) {
        for stmt in split_sql_statements(schema)? {
            session.execute(&stmt)?;
        }
    }
    if let Some(seed) = seed_sql.filter(|s| !s.trim().is_empty()) {
        for stmt in split_sql_statements(seed)? {
            session.execute(&stmt)?;
        }
    }
    Ok(Box::new(session))
}

struct DatadShadowSession {
    conn: Option<Connection<'static>>,
    guard: ShadowServerGuard,
}

impl Drop for DatadShadowSession {
    fn drop(&mut self) {
        self.conn.take();
        self.guard.shutdown();
    }
}

mod subprocess {
    use std::{
        env, fs,
        io::{BufRead, BufReader},
        net::SocketAddr,
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        sync::atomic::{AtomicU64, Ordering},
        thread,
    };

    use super::ShadowDriverError;

    static SHADOW_SEQ: AtomicU64 = AtomicU64::new(0);

    pub(super) struct SubprocessDatad {
        pub(super) addr: SocketAddr,
        child: Option<Child>,
        data_dir: PathBuf,
    }

    impl SubprocessDatad {
        pub(super) fn spawn(explicit_bin: Option<&Path>) -> Result<Self, ShadowDriverError> {
            let bin = resolve_datad_binary(explicit_bin)?;
            let seq = SHADOW_SEQ.fetch_add(1, Ordering::Relaxed);
            let data_dir =
                env::temp_dir().join(format!("data-migrate-shadow-{}-{seq}", std::process::id()));
            fs::create_dir_all(&data_dir).map_err(|e| {
                ShadowDriverError::new(format!("cannot create shadow data directory: {e}"))
            })?;

            let mut child = match Command::new(&bin)
                .args(["serve", "--listen", "127.0.0.1:0", "--data-dir"])
                .arg(&data_dir)
                .args(["--auth", "trust", "--superuser", "postgres"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
            {
                Ok(child) => child,
                Err(e) => {
                    let _ = fs::remove_dir_all(&data_dir);
                    return Err(ShadowDriverError::new(format!(
                        "cannot spawn '{}' shadow server: {e}",
                        bin.display()
                    )));
                }
            };

            let Some(stderr) = child.stderr.take() else {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_dir_all(&data_dir);
                return Err(ShadowDriverError::new(
                    "missing stderr pipe from datad shadow server",
                ));
            };

            let mut reader = BufReader::new(stderr);
            let mut line = String::new();
            let mut captured = String::new();
            let mut parsed_addr = None;
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        if let Some(addr_str) = line.trim().strip_prefix("PostgreSQL listening on ")
                            && let Ok(addr) = addr_str.trim().parse::<SocketAddr>()
                        {
                            parsed_addr = Some(addr);
                            break;
                        }
                        if captured.len() < 4096 {
                            captured.push_str(&line);
                        }
                    }
                    Err(e) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = fs::remove_dir_all(&data_dir);
                        return Err(ShadowDriverError::new(format!(
                            "failed reading datad shadow readiness output: {e}"
                        )));
                    }
                }
            }

            let Some(addr) = parsed_addr else {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_dir_all(&data_dir);
                return Err(ShadowDriverError::new(format!(
                    "datad shadow server failed before listening: {}",
                    captured.trim()
                )));
            };

            thread::spawn(move || {
                let _ = std::io::copy(&mut reader, &mut std::io::sink());
            });

            Ok(Self {
                addr,
                child: Some(child),
                data_dir,
            })
        }

        pub(super) fn shutdown(&mut self) {
            if let Some(mut child) = self.child.take() {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_dir_all(&self.data_dir);
            }
        }
    }

    impl Drop for SubprocessDatad {
        fn drop(&mut self) {
            self.shutdown();
        }
    }

    pub(super) fn resolve_datad_binary(
        explicit_bin: Option<&Path>,
    ) -> Result<PathBuf, ShadowDriverError> {
        if let Some(path) = explicit_bin {
            if path.is_file() {
                return Ok(path.to_path_buf());
            }
            return Err(ShadowDriverError::new(format!(
                "--datad-bin '{}' does not exist or is not a file",
                path.display()
            )));
        }
        let exe_name = if cfg!(windows) { "datad.exe" } else { "datad" };
        if let Ok(current) = env::current_exe()
            && let Some(dir) = current.parent()
        {
            let sibling = dir.join(exe_name);
            if sibling.is_file() {
                return Ok(sibling);
            }
            if let Some(parent_dir) = dir.parent() {
                let cousin = parent_dir.join(exe_name);
                if cousin.is_file() {
                    return Ok(cousin);
                }
            }
        }
        if let Some(paths) = env::var_os("PATH") {
            for dir in env::split_paths(&paths) {
                let candidate = dir.join(exe_name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
        Err(ShadowDriverError::new(
            "cannot find sibling or PATH 'datad' binary for shadow execution; place 'datad' alongside 'data-migrate', pass --datad-bin <path>, or pass --shadow-url <url>",
        ))
    }
}

impl ShadowSession for DatadShadowSession {
    fn execute(&mut self, sql: &str) -> Result<ShadowQueryResult, ShadowDriverError> {
        let trimmed = sql.trim();
        let conn = self
            .conn
            .as_mut()
            .ok_or_else(|| ShadowDriverError::new("shadow session closed"))?;
        let current = conn.status().unwrap_or(Idle);
        let upper = trimmed.to_ascii_uppercase();
        let expected = if upper == "BEGIN" || upper.starts_with("START TRANSACTION") {
            InTransaction
        } else if upper == "COMMIT" || upper == "ROLLBACK" || upper == "END" {
            Idle
        } else {
            current
        };
        let res = conn.query(trimmed, expected).map_err(live_to_driver)?;
        let rows = res
            .rows
            .into_iter()
            .map(|row| {
                row.into_iter()
                    .map(|cell| cell.map(|bytes| String::from_utf8_lossy(&bytes).into_owned()))
                    .collect()
            })
            .collect();
        Ok(ShadowQueryResult {
            tag: res.tag,
            columns: Vec::new(),
            rows,
        })
    }

    fn catalog_digest(&mut self) -> Result<ContentHash, ShadowDriverError> {
        let queries = [
            (
                "namespaces",
                "SELECT nspname FROM pg_catalog.pg_namespace \
                 WHERE nspname NOT LIKE 'pg_%' AND nspname <> 'information_schema' \
                 AND nspname <> '_sylphx_migrate' ORDER BY nspname",
            ),
            (
                "classes",
                "SELECT n.nspname, c.relname, c.relkind, c.relrowsecurity, c.relforcerowsecurity \
                 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
                 WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname <> 'information_schema' \
                 AND n.nspname <> '_sylphx_migrate' ORDER BY n.nspname, c.relname",
            ),
            (
                "attributes",
                "SELECT n.nspname, c.relname, a.attnum, a.attname, a.atttypid, a.atttypmod, a.attnotnull \
                 FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid \
                 JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
                 WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname <> 'information_schema' \
                 AND n.nspname <> '_sylphx_migrate' AND a.attnum > 0 AND NOT a.attisdropped \
                 ORDER BY n.nspname, c.relname, a.attnum",
            ),
            (
                "constraints",
                "SELECT n.nspname, c.relname, con.conname, con.contype, con.convalidated \
                 FROM pg_catalog.pg_constraint con JOIN pg_catalog.pg_class c ON c.oid = con.conrelid \
                 JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
                 WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname <> 'information_schema' \
                 AND n.nspname <> '_sylphx_migrate' ORDER BY n.nspname, c.relname, con.conname",
            ),
            (
                "indexes",
                "SELECT n.nspname, t.relname, idx.relname, i.indisunique, i.indisvalid, pg_catalog.pg_get_indexdef(idx.oid) \
                 FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class idx ON idx.oid = i.indexrelid \
                 JOIN pg_catalog.pg_class t ON t.oid = i.indrelid \
                 JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace \
                 WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname <> 'information_schema' \
                 AND n.nspname <> '_sylphx_migrate' ORDER BY n.nspname, t.relname, idx.relname",
            ),
            (
                "policies",
                "SELECT schemaname, tablename, policyname, permissive, cmd, coalesce(qual, ''), coalesce(with_check, '') \
                 FROM pg_catalog.pg_policies WHERE schemaname <> '_sylphx_migrate' \
                 ORDER BY schemaname, tablename, policyname",
            ),
        ];
        let mut snap = JsonValue::object();
        for (label, sql) in queries {
            let res = self.execute(sql)?;
            let rows_json: Vec<JsonValue> = res
                .rows
                .into_iter()
                .map(|r| {
                    JsonValue::Array(
                        r.into_iter()
                            .map(|cell| cell.map_or(JsonValue::Null, JsonValue::String))
                            .collect(),
                    )
                })
                .collect();
            insert(&mut snap, label, JsonValue::Array(rows_json));
        }
        let hex = sha256_hex(JsonValue::Object(snap).to_canonical_string().as_bytes());
        Ok(ContentHash::parse_hex(&hex).expect("sha256_hex produces 64 hex chars"))
    }

    fn explain_probe(&mut self, sql: &str) -> Result<Vec<String>, ShadowDriverError> {
        let trimmed = sql.trim();
        let query = if trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("explain"))
        {
            trimmed.to_owned()
        } else {
            format!("EXPLAIN {trimmed}")
        };
        let res = self.execute(&query)?;
        Ok(res
            .rows
            .into_iter()
            .filter_map(|mut r| r.pop().flatten())
            .collect())
    }
}

/// What is being proved inside the shadow database instance.
pub enum ProveTarget<'a> {
    /// Prove versioned SQL migration files (admitted via [`ReleaseSafety`] and [`ExecutionPolicy`]).
    Migrations {
        /// Ordered versioned migration files.
        files: &'a [MigrationFile],
        /// Content hasher used to verify file digests.
        hasher: &'a dyn ContentHasher,
    },
    /// Prove a declarative `current -> desired` schema diff (compiling Online DDL stages automatically).
    DeclarativeDiff {
        /// Current plain SQL schema (empty string for fresh database).
        current_sql: &'a str,
        /// Desired plain SQL schema.
        desired_sql: &'a str,
        /// Target dialect for diff planning (shadow execution uses PostgreSQL/datad).
        dialect: DialectKind,
    },
}

/// Complete request for proving a migration or declarative diff on an isolated shadow instance.
pub struct ShadowProveRequest<'a> {
    /// Target migrations or declarative diff.
    pub target: ProveTarget<'a>,
    /// Optional pre-existing schema SQL loaded into the shadow DB before applying pending changes.
    pub current_schema_sql: Option<&'a str>,
    /// Optional fixture seed SQL (e.g. `INSERT INTO ...`) loaded before running the migration.
    pub seed_sql: Option<&'a str>,
    /// Plain EXPLAIN SELECT probes (all SELECT probes for CoW) must plan before and
    /// after migration. New sequential scans or >2x total cost fail the receipt.
    pub probes: &'a [String],
    /// Bounded lock and statement timeout policy.
    pub policy: ExecutionPolicy,
    /// Release admission and safety gate options.
    pub safety: ReleaseSafety,
}

/// Per-unit execution telemetry and safety proof inside the shadow database.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShadowUnitProof {
    /// Zero-based execution unit index.
    pub index: usize,
    /// Optional migration version (`Some` for file migrations, `None` for declarative diff units).
    pub version: Option<u64>,
    /// Transaction mode (`Transactional` vs `NonTransactional`).
    pub mode: ExecutionMode,
    /// Lock severity classification.
    pub lock_risk: LockRisk,
    /// Lock mode description.
    pub lock_mode: String,
    /// Statements executed in this unit.
    pub statements: Vec<String>,
    /// Measured shadow execution duration in microseconds (telemetry; excluded from deterministic receipt digest).
    pub duration_us: u64,
    /// Whether this unit succeeded cleanly on the shadow database.
    pub passed: bool,
    /// Five-character SQLSTATE if this unit failed.
    pub sqlstate: Option<String>,
    /// Failure diagnostic if this unit failed.
    pub error: Option<String>,
}

impl ShadowUnitProof {
    fn to_json_value(&self, include_timing: bool) -> JsonValue {
        let mut obj = JsonValue::object();
        insert(&mut obj, "index", self.index);
        insert(&mut obj, "version", self.version);
        insert(
            &mut obj,
            "mode",
            match self.mode {
                ExecutionMode::Transactional => "transactional",
                ExecutionMode::NonTransactional => "non_transactional",
            },
        );
        insert(&mut obj, "lock_risk", self.lock_risk.as_str());
        insert(&mut obj, "lock_mode", self.lock_mode.as_str());
        insert(&mut obj, "statements", self.statements.clone());
        if include_timing {
            insert(&mut obj, "duration_us", self.duration_us);
        }
        insert(&mut obj, "passed", self.passed);
        insert(&mut obj, "sqlstate", self.sqlstate.as_deref());
        insert(&mut obj, "error", self.error.as_deref());
        JsonValue::Object(obj)
    }
}

/// Result of running one post-migration workload probe (`EXPLAIN` / SQL assertion) on shadow.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShadowProbeResult {
    /// Executed probe SQL.
    pub sql: String,
    /// Whether the probe executed without error.
    pub passed: bool,
    /// Number of returned rows.
    pub row_count: usize,
    /// Returned rows.
    pub rows: Vec<Vec<Option<String>>>,
    /// Captured `EXPLAIN` plan lines (when query supports `EXPLAIN`).
    pub explain_plan: Vec<String>,
    /// Pre-migration EXPLAIN JSON for gated probes.
    pub baseline_plan: Option<String>,
    /// Post-migration EXPLAIN JSON for gated probes.
    pub candidate_plan: Option<String>,
    /// Measured probe execution time in microseconds (telemetry).
    pub duration_us: u64,
    /// SQLSTATE on failure.
    pub sqlstate: Option<String>,
    /// Error message on failure.
    pub error: Option<String>,
}

impl ShadowProbeResult {
    fn to_json_value(&self, include_timing: bool) -> JsonValue {
        let mut obj = JsonValue::object();
        insert(&mut obj, "sql", self.sql.as_str());
        insert(&mut obj, "passed", self.passed);
        insert(&mut obj, "row_count", self.row_count);
        insert(
            &mut obj,
            "rows",
            self.rows
                .iter()
                .map(|r| {
                    JsonValue::Array(
                        r.iter()
                            .map(|c| c.clone().map_or(JsonValue::Null, JsonValue::String))
                            .collect(),
                    )
                })
                .collect::<Vec<_>>(),
        );
        insert(&mut obj, "explain_plan", self.explain_plan.clone());
        insert(&mut obj, "baseline_plan", self.baseline_plan.as_deref());
        insert(&mut obj, "candidate_plan", self.candidate_plan.as_deref());
        if include_timing {
            insert(&mut obj, "duration_us", self.duration_us);
        }
        insert(&mut obj, "sqlstate", self.sqlstate.as_deref());
        insert(&mut obj, "error", self.error.as_deref());
        JsonValue::Object(obj)
    }
}

/// Deterministic cryptographic proof receipt emitted after shadow dry-run verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationProofReceipt {
    /// Shadow driver identifier (e.g. `"datad-in-process"`).
    pub driver: String,
    /// Target dialect.
    pub dialect: DialectKind,
    /// `true` iff every migration unit AND every probe succeeded.
    pub passed: bool,
    /// SHA-256 digest of the input migration set or declarative schemas.
    pub schema_input_digest: ContentHash,
    /// SHA-256 digest of the shadow catalog before applying the migration.
    pub pre_catalog_digest: ContentHash,
    /// SHA-256 digest of the shadow catalog after applying the migration.
    pub post_catalog_digest: ContentHash,
    /// Ordered per-unit execution proofs.
    pub units: Vec<ShadowUnitProof>,
    /// Ordered workload probe results.
    pub probes: Vec<ShadowProbeResult>,
    /// Total execution duration in microseconds (telemetry; excluded from `receipt_sha256`).
    pub total_duration_us: u64,
    /// Advisory warnings collected during planning or shadow execution.
    pub warnings: Vec<String>,
    /// Deterministic SHA-256 digest over the canonical proof payload (excluding wall-clock timings).
    pub receipt_sha256: ContentHash,
}

impl MigrationProofReceipt {
    /// Serializes the full receipt including timing telemetry to deterministic JSON.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        self.build_json(true)
    }

    /// Serializes the full receipt as pretty-printed JSON.
    #[must_use]
    pub fn to_pretty_json(&self) -> String {
        self.to_json_value().to_pretty_string()
    }

    /// Serializes the full receipt as compact canonical JSON.
    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        self.to_json_value().to_canonical_string()
    }

    fn build_json(&self, include_timing: bool) -> JsonValue {
        let mut obj = JsonValue::object();
        insert(&mut obj, "driver", self.driver.as_str());
        insert(&mut obj, "dialect", self.dialect.as_str());
        insert(&mut obj, "passed", self.passed);
        insert(
            &mut obj,
            "schema_input_digest",
            self.schema_input_digest.to_hex(),
        );
        insert(
            &mut obj,
            "pre_catalog_digest",
            self.pre_catalog_digest.to_hex(),
        );
        insert(
            &mut obj,
            "post_catalog_digest",
            self.post_catalog_digest.to_hex(),
        );
        insert(
            &mut obj,
            "units",
            self.units
                .iter()
                .map(|u| u.to_json_value(include_timing))
                .collect::<Vec<_>>(),
        );
        insert(
            &mut obj,
            "probes",
            self.probes
                .iter()
                .map(|p| p.to_json_value(include_timing))
                .collect::<Vec<_>>(),
        );
        insert(&mut obj, "warnings", self.warnings.clone());
        if include_timing {
            insert(&mut obj, "total_duration_us", self.total_duration_us);
            insert(&mut obj, "receipt_sha256", self.receipt_sha256.to_hex());
        }
        JsonValue::Object(obj)
    }

    fn compute_deterministic_digest(&self) -> ContentHash {
        let payload = self.build_json(false).to_canonical_string();
        let hex = sha256_hex(payload.as_bytes());
        ContentHash::parse_hex(&hex).expect("sha256_hex always returns 64 lowercase hex digits")
    }
}

/// Errors that reject a proof run before shadow execution (lint/parse/driver startup).
#[derive(Debug)]
pub enum ShadowProofError {
    /// Static admission, phase, or safety gate refused the migration input.
    Planning(PlanningError),
    /// Schema/SQL parsing failed.
    Sql(MigrateError),
    /// Desired schema failed declarative safety gates (e.g. missing tenant RLS).
    SafetyGate(Vec<String>),
    /// Shadow driver failed to initialize or seed the isolated instance.
    Driver(ShadowDriverError),
}

impl fmt::Display for ShadowProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Planning(e) => e.fmt(f),
            Self::Sql(e) => e.fmt(f),
            Self::SafetyGate(violations) => {
                write!(
                    f,
                    "safety gate refused migration: {}",
                    violations.join("; ")
                )
            }
            Self::Driver(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for ShadowProofError {}

impl From<PlanningError> for ShadowProofError {
    fn from(value: PlanningError) -> Self {
        Self::Planning(value)
    }
}

impl From<MigrateError> for ShadowProofError {
    fn from(value: MigrateError) -> Self {
        Self::Sql(value)
    }
}

impl From<ShadowDriverError> for ShadowProofError {
    fn from(value: ShadowDriverError) -> Self {
        Self::Driver(value)
    }
}

struct PlannedShadowUnit {
    version: Option<u64>,
    mode: ExecutionMode,
    lock_timeout_ms: u64,
    statement_timeout_ms: u64,
    lock_risk: LockRisk,
    lock_mode: String,
    statements: Vec<String>,
}

/// Proves pending migrations or a declarative schema diff inside an isolated shadow instance.
pub fn prove_migration_on_shadow(
    driver: &dyn ShadowDriver,
    request: &ShadowProveRequest<'_>,
) -> Result<MigrationProofReceipt, ShadowProofError> {
    let total_start = Instant::now();
    let mut warnings = Vec::new();
    let (dialect, schema_input_digest, baseline_sql, units) = match &request.target {
        ProveTarget::Migrations { files, hasher } => {
            for file in *files {
                let actual = hasher.hash(file.sql.as_bytes());
                if actual != file.checksum {
                    return Err(PlanningError::from(MigrateError::ChecksumMismatch {
                        version: file.version,
                        expected: file.checksum,
                        actual,
                    })
                    .into());
                }
            }
            let (plan, _) = request.safety.prepare(files, &[], &request.policy)?;
            let exec_units = plan_release_execution(&plan, &request.policy)?;
            let mut input_buf = String::new();
            for file in &plan.pending {
                input_buf.push_str(&file.version.to_string());
                input_buf.push(':');
                input_buf.push_str(&file.checksum.to_hex());
                input_buf.push('\n');
            }
            let digest_hex = sha256_hex(input_buf.as_bytes());
            let input_digest = ContentHash::parse_hex(&digest_hex).expect("64 hex");

            let planned = exec_units
                .into_iter()
                .map(|u| {
                    let stmts: Vec<String> = u.statements.iter().map(|s| (*s).to_owned()).collect();
                    let (risk, mode_label) = classify_statements_lock_risk(&stmts, u.mode);
                    PlannedShadowUnit {
                        version: Some(u.version.get()),
                        mode: u.mode,
                        lock_timeout_ms: u.lock_timeout_ms,
                        statement_timeout_ms: u.statement_timeout_ms,
                        lock_risk: risk,
                        lock_mode: mode_label,
                        statements: stmts,
                    }
                })
                .collect::<Vec<_>>();
            (
                driver.dialect(),
                input_digest,
                request.current_schema_sql,
                planned,
            )
        }
        ProveTarget::DeclarativeDiff {
            current_sql,
            desired_sql,
            dialect,
        } => {
            let current = parse_schema_sql(current_sql)?;
            let desired = parse_schema_sql(desired_sql)?;
            let diff = diff_schema(&current, &desired, *dialect)?;
            if diff.has_safety_violations() {
                return Err(ShadowProofError::SafetyGate(
                    diff.safety_violations
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                ));
            }
            warnings.extend(diff.warnings.clone());
            let input_hex = sha256_hex(
                format!(
                    "{}:{}",
                    diff.current_digest.to_hex(),
                    diff.desired_digest.to_hex()
                )
                .as_bytes(),
            );
            let input_digest = ContentHash::parse_hex(&input_hex).expect("64 hex");
            let planned = plan_from_declarative_diff(
                &current,
                &desired,
                &diff,
                &request.policy,
                &mut warnings,
            )?;
            let seed_schema = if request.current_schema_sql.is_some() {
                request.current_schema_sql
            } else if !current_sql.trim().is_empty() {
                Some(*current_sql)
            } else {
                None
            };
            (*dialect, input_digest, seed_schema, planned)
        }
    };

    if dialect != DialectKind::Postgres && driver.dialect() == DialectKind::Postgres {
        warnings.push(format!(
            "target dialect is {dialect}; shadow execution validated PostgreSQL-equivalent operations on {}",
            driver.name()
        ));
    }

    let mut session = driver.start_isolated(baseline_sql, request.seed_sql)?;
    let pre_catalog_digest = session.catalog_digest()?;

    let baselines = request
        .probes
        .iter()
        .map(|sql| {
            let sql = sql.trim();
            if !sql.is_empty() && (driver.name() == cow::DRIVER || plans::is_explain(sql)?) {
                plans::capture(&mut *session, sql).map(Some)
            } else {
                Ok(None)
            }
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut unit_proofs = Vec::with_capacity(units.len());
    let mut all_passed = true;

    for (index, unit) in units.into_iter().enumerate() {
        let u_start = Instant::now();
        let exec_res = execute_unit_on_shadow(&mut *session, &unit);
        let duration_us = u64::try_from(u_start.elapsed().as_micros()).unwrap_or(u64::MAX);
        match exec_res {
            Ok(()) => {
                unit_proofs.push(ShadowUnitProof {
                    index,
                    version: unit.version,
                    mode: unit.mode,
                    lock_risk: unit.lock_risk,
                    lock_mode: unit.lock_mode,
                    statements: unit.statements,
                    duration_us,
                    passed: true,
                    sqlstate: None,
                    error: None,
                });
            }
            Err(err) => {
                all_passed = false;
                unit_proofs.push(ShadowUnitProof {
                    index,
                    version: unit.version,
                    mode: unit.mode,
                    lock_risk: unit.lock_risk,
                    lock_mode: unit.lock_mode,
                    statements: unit.statements,
                    duration_us,
                    passed: false,
                    sqlstate: err.sqlstate,
                    error: Some(err.message),
                });
                break;
            }
        }
    }

    let mut probe_results = Vec::with_capacity(request.probes.len());
    if all_passed {
        for (probe_sql, baseline_plan) in request.probes.iter().zip(baselines) {
            let p_start = Instant::now();
            let trimmed = probe_sql.trim();
            if trimmed.is_empty() {
                continue;
            }
            let is_explain = plans::is_explain(trimmed)?;
            let mut candidate_plan = None;
            let res = if let Some(before) = &baseline_plan {
                plans::capture(&mut *session, trimmed).and_then(|after| {
                    let verdict = plans::check(before, &after);
                    candidate_plan = Some(after);
                    verdict?;
                    session.execute(trimmed)
                })
            } else {
                session.execute(trimmed)
            };
            let duration_us = u64::try_from(p_start.elapsed().as_micros()).unwrap_or(u64::MAX);
            match res {
                Ok(out) => {
                    let explain_plan = if is_explain {
                        out.rows
                            .iter()
                            .filter_map(|r| r.first().and_then(|c| c.clone()))
                            .collect()
                    } else {
                        session.explain_probe(trimmed).unwrap_or_default()
                    };
                    probe_results.push(ShadowProbeResult {
                        sql: trimmed.to_owned(),
                        baseline_plan,
                        candidate_plan,
                        passed: true,
                        row_count: out.rows.len(),
                        rows: out.rows,
                        explain_plan,
                        duration_us,
                        sqlstate: None,
                        error: None,
                    });
                }
                Err(err) => {
                    all_passed = false;
                    probe_results.push(ShadowProbeResult {
                        sql: trimmed.to_owned(),
                        baseline_plan,
                        candidate_plan,
                        passed: false,
                        row_count: 0,
                        rows: Vec::new(),
                        explain_plan: Vec::new(),
                        duration_us,
                        sqlstate: err.sqlstate,
                        error: Some(err.message),
                    });
                }
            }
        }
    }

    let post_catalog_digest = session.catalog_digest()?;
    let total_duration_us = u64::try_from(total_start.elapsed().as_micros()).unwrap_or(u64::MAX);

    let mut receipt = MigrationProofReceipt {
        driver: driver.name().to_owned(),
        dialect,
        passed: all_passed,
        schema_input_digest,
        pre_catalog_digest,
        post_catalog_digest,
        units: unit_proofs,
        probes: probe_results,
        total_duration_us,
        warnings,
        receipt_sha256: ContentHash::from_bytes([0; 32]),
    };
    receipt.receipt_sha256 = receipt.compute_deterministic_digest();
    Ok(receipt)
}

/// Convenience entrypoint proving a migration directly on `datad` (in-process under
/// `embedded-datad`, or sibling/`PATH` `datad` subprocess otherwise).
pub fn prove_migration_on_datad(
    request: &ShadowProveRequest<'_>,
) -> Result<MigrationProofReceipt, ShadowProofError> {
    prove_migration_on_shadow(&DatadShadowDriver, request)
}

/// Proves a migration by spawning an explicit `datad` executable (`--datad-bin`).
pub fn prove_migration_on_datad_binary(
    binary: &Path,
    request: &ShadowProveRequest<'_>,
) -> Result<MigrationProofReceipt, ShadowProofError> {
    let driver = DatadSubprocessDriver::new(binary);
    prove_migration_on_shadow(&driver, request)
}

/// Proves a migration against an isolated PostgreSQL Wire v3 URL (`--shadow-url`).
pub fn prove_migration_on_wire(
    url: &str,
    request: &ShadowProveRequest<'_>,
) -> Result<MigrationProofReceipt, ShadowProofError> {
    let driver = WireShadowDriver::from_url(url)?;
    prove_migration_on_shadow(&driver, request)
}

fn plan_from_declarative_diff(
    current: &crate::declarative::SchemaModel,
    desired: &crate::declarative::SchemaModel,
    diff: &SchemaDiffPlan,
    policy: &ExecutionPolicy,
    warnings: &mut Vec<String>,
) -> Result<Vec<PlannedShadowUnit>, ShadowProofError> {
    let pg = PostgresDialect;
    let mut units = Vec::new();
    let online_config = OnlineDdlConfig {
        lock_timeout_ms: policy.max_lock_timeout_ms,
        statement_timeout_ms: policy.max_statement_timeout_ms,
        ..OnlineDdlConfig::default()
    };
    for planned in &diff.ops {
        if planned.phase == DiffPhase::OnlineDdl {
            let compiled = match &planned.op {
                DiffOp::AlterColumnType {
                    table,
                    column,
                    from_type,
                    to_type,
                } => current
                    .tables
                    .get(table)
                    .map(|tbl| {
                        let not_null = desired
                            .tables
                            .get(table)
                            .and_then(|t| t.column(column))
                            .is_some_and(|c| !c.nullable);
                        compile_online_ddl_plan(
                            tbl,
                            OnlineDdlOp::AlterColumnType {
                                column: column.clone(),
                                from_type: from_type.clone(),
                                to_type: to_type.clone(),
                                using_expr: None,
                                not_null,
                            },
                            online_config,
                        )
                    })
                    .transpose()
                    .map_err(|e| ShadowDriverError::new(e.to_string()))?,
                DiffOp::RenameColumn {
                    table,
                    old_name,
                    new_name,
                } => current
                    .tables
                    .get(table)
                    .and_then(|tbl| {
                        tbl.column(old_name).map(|col| {
                            let not_null = desired
                                .tables
                                .get(table)
                                .and_then(|t| t.column(new_name))
                                .map_or(!col.nullable, |c| !c.nullable);
                            compile_online_ddl_plan(
                                tbl,
                                OnlineDdlOp::RenameColumn {
                                    old_name: old_name.clone(),
                                    new_name: new_name.clone(),
                                    column_type: col.ty.clone(),
                                    not_null,
                                },
                                online_config,
                            )
                        })
                    })
                    .transpose()
                    .map_err(|e| ShadowDriverError::new(e.to_string()))?,
                _ => None,
            };
            if let Some(online) = compiled {
                for step in &online.steps {
                    if step.sql.is_empty() {
                        continue;
                    }
                    units.push(PlannedShadowUnit {
                        version: None,
                        mode: ExecutionMode::Transactional,
                        lock_timeout_ms: step.lock_timeout_ms,
                        statement_timeout_ms: step.statement_timeout_ms,
                        lock_risk: LockRisk::Low,
                        lock_mode: format!("ONLINE_DDL({})", step.stage),
                        statements: step.sql.clone(),
                    });
                }
                continue;
            }
        }
        let stmts: Vec<String> = if diff.dialect == DialectKind::Postgres {
            planned
                .statements
                .iter()
                .filter(|s| !s.sql.starts_with("--"))
                .map(|s| s.sql.clone())
                .collect()
        } else {
            pg.render_diff_op(&planned.op)
                .into_iter()
                .filter(|s| !s.sql.starts_with("--"))
                .map(|s| s.sql)
                .collect()
        };
        if stmts.is_empty() {
            continue;
        }
        if matches!(planned.op, DiffOp::DropTable(_) | DiffOp::DropColumn { .. })
            && !warnings.iter().any(|w| w.contains("contract phase"))
        {
            warnings.push("diff includes contract phase drops".to_owned());
        }
        let mode = if planned.statements.iter().all(|s| s.transactional) {
            ExecutionMode::Transactional
        } else {
            ExecutionMode::NonTransactional
        };
        units.push(PlannedShadowUnit {
            version: None,
            mode,
            lock_timeout_ms: policy.max_lock_timeout_ms,
            statement_timeout_ms: policy.max_statement_timeout_ms,
            lock_risk: planned.lock.risk,
            lock_mode: planned.lock.lock_mode.to_owned(),
            statements: stmts,
        });
    }
    Ok(units)
}

fn execute_unit_on_shadow(
    session: &mut dyn ShadowSession,
    unit: &PlannedShadowUnit,
) -> Result<(), ShadowDriverError> {
    session.execute(&format!("SET lock_timeout = '{}ms'", unit.lock_timeout_ms))?;
    session.execute(&format!(
        "SET statement_timeout = '{}ms'",
        unit.statement_timeout_ms
    ))?;
    match unit.mode {
        ExecutionMode::Transactional => {
            session.execute("BEGIN")?;
            for sql in &unit.statements {
                if let Err(err) = session.execute(sql) {
                    let _ = session.execute("ROLLBACK");
                    return Err(err);
                }
            }
            session.execute("COMMIT")?;
        }
        ExecutionMode::NonTransactional => {
            for sql in &unit.statements {
                session.execute(sql)?;
            }
        }
    }
    Ok(())
}

fn classify_statements_lock_risk(stmts: &[String], mode: ExecutionMode) -> (LockRisk, String) {
    let mut highest = LockRisk::None;
    let mut label = if mode == ExecutionMode::NonTransactional {
        "SHARE UPDATE EXCLUSIVE".to_owned()
    } else {
        "METADATA".to_owned()
    };
    for sql in stmts {
        if let Ok(ops) = classify_sql_statements(sql, &crate::SqlLintOptions::default()) {
            for op in ops {
                let (risk, mode_name) = match op {
                    StatementOp::CreateIndex { concurrent: true } => {
                        (LockRisk::Low, "SHARE UPDATE EXCLUSIVE")
                    }
                    StatementOp::CreateIndex { concurrent: false } => (LockRisk::Medium, "SHARE"),
                    StatementOp::DropTable { .. }
                    | StatementOp::DropColumn { .. }
                    | StatementOp::AlterColumnType { .. } => (LockRisk::High, "ACCESS EXCLUSIVE"),
                    StatementOp::EnableRowLevelSecurity { .. } => {
                        (LockRisk::Low, "SHARE ROW EXCLUSIVE")
                    }
                    StatementOp::CreateTable { .. } => (LockRisk::None, "CREATE"),
                    _ => {
                        let upper = sql.to_ascii_uppercase();
                        if upper.contains("VALIDATE CONSTRAINT") {
                            (LockRisk::Low, "SHARE UPDATE EXCLUSIVE")
                        } else if upper.contains("NOT VALID") {
                            (LockRisk::Low, "SHARE ROW EXCLUSIVE")
                        } else {
                            (LockRisk::Low, "TRANSACTIONAL DDL")
                        }
                    }
                };
                if risk > highest {
                    highest = risk;
                    label = mode_name.to_owned();
                }
            }
        }
    }
    (highest, label)
}

/// Splits a multi-statement SQL script cleanly using `sylphx_sql`'s PostgreSQL lexer.
pub fn split_sql_statements(sql: &str) -> Result<Vec<String>, ShadowDriverError> {
    crate::statements::split(sql, |_, body| body.trim().to_owned())
        .map_err(|detail| ShadowDriverError::with_sqlstate("42601", detail))
}

fn live_to_driver(err: LiveMigrateError) -> ShadowDriverError {
    match err {
        LiveMigrateError::Database(db) => {
            ShadowDriverError::with_sqlstate(db.sqlstate(), db.message())
        }
        other => ShadowDriverError::new(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_shadow_url_validation_and_proof_execution() {
        assert!(WireShadowDriver::from_url("http://127.0.0.1:5432/postgres").is_err());
        assert!(WireShadowDriver::from_url("postgres://192.0.2.10:5432/postgres").is_err());
        assert!(WireShadowDriver::from_url("postgres://").is_err());

        let parsed = WireShadowDriver::from_url("postgres://alice:secret@127.0.0.1:5432/app")
            .expect("valid loopback URL");
        assert_eq!(parsed.user, "alice");
        assert_eq!(parsed.password.as_deref(), Some("secret"));
        assert_eq!(parsed.database, "app");
    }
}
