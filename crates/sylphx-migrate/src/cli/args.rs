use std::{
    collections::BTreeMap, ffi::OsString, fs, num::NonZeroU64, path::PathBuf, time::Duration,
};

use sylphx_migrate::{
    DialectKind, ExecutionPolicy, ExecutionRoles, LegacyTable, MigrationFile, OnlineDdlConfig,
    ReleasePhase, ReleaseSafety, RuntimeRoles,
};

use super::cdc::CdcFollowOptions;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Action {
    Lint,
    Plan,
    Apply,
    ReconcileConcurrentIndex,
    ImportAtlas,
    ImportSqlx,
    ImportSha256,
    Preflight,
    Diff,
    Prove,
    OnlinePlan,
    McpTools,
    Audit,
    ImportDrizzle,
    ImportPrisma,
}

pub(super) enum Request {
    Help,
    Version,
    McpTools,
    McpServe,
    Audit(AuditCliOptions),
    ImportPreview(ImportPreviewCliOptions),
    CdcFollow(Box<CdcFollowOptions>),
    Preflight(String, Target),
    Diff(DiffOptions),
    OnlinePlan(OnlinePlanOptions),
    Prove(Box<ProveOptions>),
    Migrate(Box<Options>),
}

pub(super) struct AuditCliOptions {
    pub(super) path: PathBuf,
    pub(super) json: bool,
    pub(super) strict_advisories: bool,
}

pub(super) struct ImportPreviewCliOptions {
    pub(super) source: &'static str,
    pub(super) dir: PathBuf,
    pub(super) json: bool,
}

pub(super) struct DiffOptions {
    pub(super) current: String,
    pub(super) desired: String,
    pub(super) dialect: DialectKind,
    pub(super) json: bool,
}

pub(super) struct OnlinePlanOptions {
    pub(super) current: String,
    pub(super) desired: String,
    pub(super) dialect: DialectKind,
    pub(super) config: OnlineDdlConfig,
    pub(super) json: bool,
}

pub(super) struct ProveOptions {
    pub(super) dir: Option<PathBuf>,
    pub(super) current: Option<String>,
    pub(super) desired: Option<String>,
    pub(super) dialect: DialectKind,
    pub(super) seed: Option<PathBuf>,
    pub(super) probes: Option<PathBuf>,
    pub(super) shadow_url: Option<String>,
    pub(super) datad_bin: Option<PathBuf>,
    pub(super) policy: ExecutionPolicy,
    pub(super) safety: ReleaseSafety,
    pub(super) json: bool,
}

pub(super) struct Options {
    pub(super) action: Action,
    pub(super) dir: PathBuf,
    pub(super) policy: ExecutionPolicy,
    pub(super) safety: ReleaseSafety,
    pub(super) target: Option<Target>,
    pub(super) source: Option<(String, String)>,
    pub(super) runtime_roles: RuntimeRoles,
    pub(super) explicit_runtime_acl: bool,
    pub(super) strict_migrator_role: bool,
    pub(super) execution_roles: ExecutionRoles,
    pub(super) allow_legacy_sequential_versions: bool,
    pub(super) before: Option<NonZeroU64>,
    pub(super) baseline: Option<PathBuf>,
    pub(super) through: Option<NonZeroU64>,
}

pub(super) struct Target {
    pub(super) addr: String,
    pub(super) user: String,
    pub(super) database: String,
    pub(super) credential: Credential,
    pub(super) tls: Option<(PathBuf, String)>,
    pub(super) io_timeout: Duration,
    pub(super) io_timeout_explicit: bool,
}

pub(super) enum Credential {
    File(PathBuf),
    Env(OsString),
}

impl Request {
    pub(super) fn parse(args: impl Iterator<Item = OsString>) -> Result<Self, String> {
        let mut args = args.peekable();
        let command = args.next();
        let action = match command.as_deref().and_then(|s| s.to_str()) {
            Some("--help" | "-h") if args.peek().is_none() => return Ok(Self::Help),
            Some("--version" | "-V") if args.peek().is_none() => return Ok(Self::Version),
            Some("lint") => Action::Lint,
            Some("plan") => Action::Plan,
            Some("apply") => Action::Apply,
            Some("reconcile-concurrent-index") => Action::ReconcileConcurrentIndex,
            Some("import-atlas") => Action::ImportAtlas,
            Some("import-sqlx") => Action::ImportSqlx,
            Some("import-sha256") => Action::ImportSha256,
            Some("preflight") => Action::Preflight,
            Some("diff") => Action::Diff,
            Some("prove") => Action::Prove,
            Some("online-plan") => Action::OnlinePlan,
            Some("mcp-tools") => Action::McpTools,
            Some("mcp") => return Ok(Self::McpServe),
            Some("audit") => Action::Audit,
            Some("import-drizzle") => Action::ImportDrizzle,
            Some("import-prisma") => Action::ImportPrisma,
            Some("cdc") => return Ok(Self::CdcFollow(Box::new(CdcFollowOptions::parse(args)?))),
            _ => return Err("expected a command or standalone --help / --version".into()),
        };

        let mut flags = Flags::new();
        let mut runtime_roles = Vec::new();
        let mut allowed_execution_roles = Vec::new();
        while let Some(flag) = args.next() {
            let flag = flag
                .into_string()
                .map_err(|_| "unknown option for command")?;
            let flag = if flag == "--max-version" {
                "--through".into()
            } else {
                flag
            };
            let name = flag.as_str();
            if !action.accepts(name) {
                return Err("unknown option for command".into());
            }
            if flags.contains_key(name) {
                return Err(format!("duplicate option: {name}"));
            }
            let value = if matches!(
                name,
                "--allow-legacy-sequential-versions"
                    | "--allow-contract"
                    | "--json"
                    | "--explicit-runtime-acl"
                    | "--strict-migrator-role"
                    | "--strict-advisories"
            ) {
                OsString::new()
            } else {
                args.next()
                    .filter(|v| !v.is_empty() && !v.as_encoded_bytes().starts_with(b"-"))
                    .ok_or_else(|| format!("missing option value: {name}"))?
            };
            if name == "--runtime-role" {
                runtime_roles.push(utf8(value, name)?);
            } else if name == "--allow-execution-role" {
                allowed_execution_roles.push(utf8(value, name)?);
            } else {
                let _ = flags.insert(flag, value);
            }
        }

        match action {
            Action::Preflight => Ok(Self::Preflight(
                required_utf8(&mut flags, "--sql")?,
                Target::parse(flags, 4000)?,
            )),
            Action::McpTools => Ok(Self::McpTools),
            Action::Audit => {
                let path: PathBuf = flags
                    .remove("--sql")
                    .or_else(|| flags.remove("--dir"))
                    .ok_or("audit requires --sql <file> or --dir <path>")?
                    .into();
                let json = flags.remove("--json").is_some();
                let strict_advisories = flags.remove("--strict-advisories").is_some();
                Ok(Self::Audit(AuditCliOptions {
                    path,
                    json,
                    strict_advisories,
                }))
            }
            Action::ImportDrizzle | Action::ImportPrisma => {
                let dir: PathBuf = flags
                    .remove("--dir")
                    .ok_or("import command requires --dir <path>")?
                    .into();
                let json = flags.remove("--json").is_some();
                let source = if action == Action::ImportDrizzle {
                    "drizzle"
                } else {
                    "prisma"
                };
                Ok(Self::ImportPreview(ImportPreviewCliOptions {
                    source,
                    dir,
                    json,
                }))
            }
            Action::Diff | Action::OnlinePlan => {
                let current = required_utf8(&mut flags, "--current")?;
                let desired = required_utf8(&mut flags, "--desired")?;
                let dialect = parse_dialect(&mut flags)?;
                let json = flags.remove("--json").is_some();
                if action == Action::Diff {
                    return Ok(Self::Diff(DiffOptions {
                        current,
                        desired,
                        dialect,
                        json,
                    }));
                }
                let mut config = OnlineDdlConfig::default();
                if let Some(batch) = flags.remove("--batch-size") {
                    let raw = utf8(batch, "--batch-size")?;
                    let parsed = parse_bounded_u64(&raw, "--batch-size", 1, 1_000_000)?;
                    config.batch_size = parsed as usize;
                }
                if let Some(throttle) = flags.remove("--throttle-ms") {
                    let raw = utf8(throttle, "--throttle-ms")?;
                    config.throttle_ms = parse_bounded_u64(&raw, "--throttle-ms", 0, 60_000)?;
                }
                config.lock_timeout_ms =
                    millis(&mut flags, "--lock-timeout-ms", config.lock_timeout_ms)?;
                config.statement_timeout_ms = millis(
                    &mut flags,
                    "--statement-timeout-ms",
                    config.statement_timeout_ms,
                )?;
                Ok(Self::OnlinePlan(OnlinePlanOptions {
                    current,
                    desired,
                    dialect,
                    config,
                    json,
                }))
            }
            Action::Prove => {
                let dir = flags.remove("--dir").map(PathBuf::from);
                let current = optional_utf8(&mut flags, "--current")?;
                let desired = optional_utf8(&mut flags, "--desired")?;
                match (&dir, &current, &desired) {
                    (Some(_), None, None) => {}
                    (None, Some(_), Some(_)) => {}
                    (Some(_), _, _) => {
                        return Err("prove cannot combine --dir with --current or --desired".into());
                    }
                    (None, None, None) => {
                        return Err(
                            "prove requires --dir <path> or --current <sql|empty> --desired <sql>"
                                .into(),
                        );
                    }
                    (None, Some(_), None) | (None, None, Some(_)) => {
                        return Err(
                            "prove requires both --current and --desired when --dir is omitted"
                                .into(),
                        );
                    }
                }
                let dialect = parse_dialect(&mut flags)?;
                let seed = flags.remove("--seed").map(PathBuf::from);
                let probes = flags.remove("--probes").map(PathBuf::from);
                let shadow_url = optional_utf8(&mut flags, "--shadow-url")?;
                let datad_bin = flags.remove("--datad-bin").map(PathBuf::from);
                if shadow_url.is_some() && datad_bin.is_some() {
                    return Err("--shadow-url and --datad-bin are mutually exclusive".into());
                }
                let json = flags.remove("--json").is_some();
                let policy = parse_policy(&mut flags)?;
                let safety = parse_release_safety(&mut flags)?;
                Ok(Self::Prove(Box::new(ProveOptions {
                    dir,
                    current,
                    desired,
                    dialect,
                    seed,
                    probes,
                    shadow_url,
                    datad_bin,
                    policy,
                    safety,
                    json,
                })))
            }
            _ => {
                let runtime_roles = RuntimeRoles::new(runtime_roles).map_err(|e| e.to_string())?;
                let explicit_runtime_acl = flags.remove("--explicit-runtime-acl").is_some();
                if explicit_runtime_acl && runtime_roles.as_slice().is_empty() {
                    return Err(
                        "--explicit-runtime-acl requires at least one --runtime-role".into(),
                    );
                }
                let strict_migrator_role = flags.remove("--strict-migrator-role").is_some();
                let execution_roles = if let Some(path) = flags.remove("--execution-roles-file") {
                    let text = fs::read_to_string(PathBuf::from(path))
                        .map_err(|_| "cannot read --execution-roles-file".to_owned())?;
                    let allowlist = runtime_roles
                        .as_slice()
                        .iter()
                        .chain(&allowed_execution_roles);
                    ExecutionRoles::parse_manifest(&text, allowlist).map_err(|e| e.to_string())?
                } else {
                    ExecutionRoles::default()
                };
                let dir = flags
                    .remove("--dir")
                    .ok_or("command requires --dir")?
                    .into();
                let policy = parse_policy(&mut flags)?;
                let safety = parse_release_safety(&mut flags)?;
                let baseline = flags.remove("--legacy-lint-baseline").map(PathBuf::from);
                let allow_legacy_sequential_versions =
                    flags.remove("--allow-legacy-sequential-versions").is_some();
                let before = optional_utf8(&mut flags, "--before")?
                    .map(|raw| parse_version(&raw, "--before", allow_legacy_sequential_versions))
                    .transpose()?;
                let through = optional_utf8(&mut flags, "--through")?
                    .map(|raw| parse_version(&raw, "--through", allow_legacy_sequential_versions))
                    .transpose()?;
                let source = match optional_utf8(&mut flags, "--source-table")? {
                    Some(value) => {
                        let (schema, table) = value
                            .split_once('.')
                            .ok_or("--source-table requires <schema.table>")?;
                        LegacyTable::new(schema, table).map_err(|e| e.to_string())?;
                        Some((schema.to_owned(), table.to_owned()))
                    }
                    None if action == Action::ImportSha256 => {
                        return Err("import-sha256 requires --source-table <schema.table>".into());
                    }
                    None => None,
                };
                let target = if action == Action::Lint {
                    None
                } else {
                    Some(Target::parse(flags, policy.max_statement_timeout_ms)?)
                };
                Ok(Self::Migrate(Box::new(Options {
                    action,
                    dir,
                    policy,
                    safety,
                    target,
                    source,
                    runtime_roles,
                    explicit_runtime_acl,
                    strict_migrator_role,
                    execution_roles,
                    allow_legacy_sequential_versions,
                    before,
                    baseline,
                    through,
                })))
            }
        }
    }
}

impl Action {
    fn accepts(self, name: &str) -> bool {
        use Action::*;
        let runtime = matches!(self, Plan | Apply | ReconcileConcurrentIndex);
        let import = matches!(self, ImportAtlas | ImportSqlx | ImportSha256);
        let live = runtime || import || self == Preflight;
        let bounded = matches!(self, Lint | Plan | Apply);
        let schema = matches!(self, Diff | Prove | OnlinePlan);
        match name {
            "--dir" => {
                runtime
                    || import
                    || matches!(self, Lint | Prove | Audit | ImportDrizzle | ImportPrisma)
            }
            "--runtime-role" | "--explicit-runtime-acl" | "--strict-migrator-role" => runtime,
            "--strict-advisories" => self == Audit,
            "--allow-execution-role" | "--execution-roles-file" => runtime || self == Lint,
            "--source-table" => import,
            "--lock-timeout-ms" | "--statement-timeout-ms" => !matches!(self, Diff | McpTools),
            "--allow-contract" | "--phase" => runtime || matches!(self, Lint | Prove),
            "--allow-legacy-sequential-versions" => {
                bounded || matches!(self, ImportSqlx | ImportSha256)
            }
            "--legacy-lint-baseline" => live || self == Lint,
            "--before" | "--through" => bounded,
            "--current" | "--desired" | "--dialect" => schema,
            "--seed" | "--probes" | "--shadow-url" | "--datad-bin" => self == Prove,
            "--batch-size" | "--throttle-ms" => self == OnlinePlan,
            "--json" => schema || matches!(self, McpTools | Audit | ImportDrizzle | ImportPrisma),
            "--sql" => matches!(self, Preflight | Audit),
            "--addr" | "--user" | "--database" | "--password-file" | "--password-env"
            | "--tls-ca-cert" | "--tls-server-name" | "--io-timeout-ms" => live,
            _ => false,
        }
    }
}

type Flags = BTreeMap<String, OsString>;

impl Target {
    fn parse(mut flags: Flags, statement_timeout_ms: u64) -> Result<Self, String> {
        let tls = match (
            flags.remove("--tls-ca-cert"),
            flags.remove("--tls-server-name"),
        ) {
            (None, None) => None,
            (Some(path), Some(name)) => Some((path.into(), utf8(name, "--tls-server-name")?)),
            _ => {
                return Err("--tls-ca-cert and --tls-server-name must be provided together".into());
            }
        };
        let credential = match (
            flags.remove("--password-file"),
            flags.remove("--password-env"),
        ) {
            (Some(path), None) => Credential::File(path.into()),
            (None, Some(var)) if !var.as_encoded_bytes().contains(&b'=') => Credential::Env(var),
            (None, Some(_)) => return Err("invalid environment variable name".into()),
            (None, None) => {
                return Err("connection requires --password-file or --password-env".into());
            }
            _ => return Err("--password-file and --password-env are mutually exclusive".into()),
        };
        let io_timeout_explicit = flags.contains_key("--io-timeout-ms");
        let io_timeout = Duration::from_millis(millis(
            &mut flags,
            "--io-timeout-ms",
            (statement_timeout_ms + 5_000).min(i32::MAX as u64),
        )?);
        let mut required = |name| {
            utf8(
                flags
                    .remove(name)
                    .ok_or_else(|| format!("connection requires {name}"))?,
                name,
            )
        };
        Ok(Self {
            addr: required("--addr")?,
            user: required("--user")?,
            database: required("--database")?,
            credential,
            tls,
            io_timeout,
            io_timeout_explicit,
        })
    }
}

fn utf8(value: OsString, name: &str) -> Result<String, String> {
    value
        .into_string()
        .map_err(|_| format!("{name} requires UTF-8"))
}

fn optional_utf8(flags: &mut Flags, name: &str) -> Result<Option<String>, String> {
    flags.remove(name).map(|v| utf8(v, name)).transpose()
}

fn required_utf8(flags: &mut Flags, name: &str) -> Result<String, String> {
    let raw = flags
        .remove(name)
        .ok_or_else(|| format!("command requires {name}"))?;
    utf8(raw, name)
}

fn parse_dialect(flags: &mut Flags) -> Result<DialectKind, String> {
    match optional_utf8(flags, "--dialect")? {
        None => Ok(DialectKind::Postgres),
        Some(raw) => DialectKind::parse(&raw).map_err(|_| {
            format!("unsupported dialect '{raw}'; expected postgres, mysql, or sqlite")
        }),
    }
}

fn parse_policy(flags: &mut Flags) -> Result<ExecutionPolicy, String> {
    let mut policy = ExecutionPolicy::default();
    policy.max_lock_timeout_ms = millis(flags, "--lock-timeout-ms", policy.max_lock_timeout_ms)?;
    policy.max_statement_timeout_ms = millis(
        flags,
        "--statement-timeout-ms",
        policy.max_statement_timeout_ms,
    )?;
    Ok(policy)
}

fn parse_release_safety(flags: &mut Flags) -> Result<ReleaseSafety, String> {
    let allow_contract = flags.remove("--allow-contract").is_some();
    let phase_filter = match optional_utf8(flags, "--phase")?.as_deref() {
        None => None,
        Some("expand") => {
            if allow_contract {
                return Err("--phase expand cannot be combined with --allow-contract".into());
            }
            Some(ReleasePhase::Expand)
        }
        Some("contract") => Some(ReleasePhase::Contract),
        Some(other) => {
            return Err(format!(
                "unsupported --phase '{other}'; expected expand or contract"
            ));
        }
    };
    Ok(ReleaseSafety {
        allow_contract: allow_contract || phase_filter == Some(ReleasePhase::Contract),
        phase_filter,
        ..ReleaseSafety::default()
    })
}

fn parse_version(raw: &str, flag: &str, allow_sequential: bool) -> Result<NonZeroU64, String> {
    MigrationFile::parse_version_prefix(raw, allow_sequential).ok_or_else(|| {
        if allow_sequential {
            format!("{flag} requires a positive 1–7 digit SQLx ID or an 8-, 12-, or 14-digit migration version")
        } else {
            format!("{flag} requires an 8-, 12-, or 14-digit migration version")
        }
    })
}

fn parse_bounded_u64(value: &str, name: &str, min: u64, max: u64) -> Result<u64, String> {
    value
        .parse::<u64>()
        .ok()
        .filter(|n| (min..=max).contains(n))
        .filter(|_| value.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| format!("{name} requires an integer in {min}..={max}"))
}

fn millis(flags: &mut Flags, name: &str, default: u64) -> Result<u64, String> {
    let Some(value) = flags.remove(name) else {
        return Ok(default);
    };
    let value = utf8(value, name)?;
    value
        .parse::<u64>()
        .ok()
        .filter(|n| (1..=i32::MAX as u64).contains(n))
        .filter(|_| value.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| format!("{name} requires milliseconds in 1..={}", i32::MAX))
}

#[cfg(test)]
mod sequential_tests {
    use super::*;
    const FLAG: &str = "--allow-legacy-sequential-versions";

    #[test]
    fn max_version_shares_the_through_slot() {
        let args = ["lint", "--dir", "sql", "--max-version", "20270126"];
        let request = Request::parse(args.into_iter().map(OsString::from)).unwrap();
        assert!(
            matches!(request, Request::Migrate(opts) if opts.through.unwrap().get() == 20270126)
        );
        let duplicate = args.into_iter().chain(["--through", "20270127"]);
        assert!(matches!(Request::parse(duplicate.map(OsString::from)),
            Err(msg) if msg == "duplicate option: --through"));
    }

    #[test]
    fn through_is_order_independent_and_not_enabled_by_default() {
        for id in 1..=51 {
            for raw in [format!("{id}"), format!("{id:04}")] {
                let args = ["lint", "--dir", "sql", "--through", &raw];
                assert!(Request::parse(args.into_iter().map(OsString::from)).is_err());
                let request =
                    Request::parse(args.into_iter().chain([FLAG]).map(OsString::from)).unwrap();
                let Request::Migrate(options) = request else {
                    panic!("expected migrations")
                };
                assert!(options.allow_legacy_sequential_versions);
                assert_eq!(options.through.unwrap().get(), id);
            }
        }
        for action in ["import-sqlx", "plan", "apply"] {
            let args = [
                action,
                FLAG,
                "--dir",
                "sql",
                "--addr",
                "127.0.0.1:5432",
                "--user",
                "postgres",
                "--database",
                "postgres",
                "--password-env",
                "SQLX_TEST_PASSWORD",
            ];
            let request = Request::parse(args.into_iter().map(OsString::from)).unwrap();
            assert!(
                matches!(request, Request::Migrate(opts) if opts.allow_legacy_sequential_versions)
            );
        }
        let sha256_args = [
            "import-sha256",
            FLAG,
            "--source-table",
            "public._legacy_sha256_migrations",
            "--dir",
            "sql",
            "--addr",
            "127.0.0.1:5432",
            "--user",
            "postgres",
            "--database",
            "postgres",
            "--password-env",
            "SQLX_TEST_PASSWORD",
        ];
        let sha256_request = Request::parse(sha256_args.into_iter().map(OsString::from)).unwrap();
        assert!(matches!(
            sha256_request,
            Request::Migrate(opts)
                if opts.action == Action::ImportSha256 && opts.allow_legacy_sequential_versions
        ));
        for action in ["import-atlas", "prove", "reconcile-concurrent-index"] {
            let result = Request::parse([action, FLAG].into_iter().map(OsString::from));
            assert!(matches!(result, Err(msg) if msg == "unknown option for command"));
        }
    }
}
