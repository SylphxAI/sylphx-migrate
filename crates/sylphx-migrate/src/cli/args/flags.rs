use super::*;

impl Action {
    pub(super) fn accepts(self, name: &str) -> bool {
        use Action::*;
        let runtime = matches!(self, Plan | Apply | ReconcileConcurrentIndex);
        let import = matches!(
            self,
            ImportAtlas | ImportSqlx | ImportSha256 | ImportDataMigrate
        );
        let dual = matches!(self, ImportDrizzle | ImportPrisma);
        let live = runtime || import || self == Preflight;
        let bounded = matches!(self, Lint | Plan | Apply);
        let schema = matches!(self, Diff | Prove | OnlinePlan);
        match name {
            "--export-dir" | "--legacy-schema" | "--legacy-table" => dual,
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
                bounded || matches!(self, ImportSqlx | ImportSha256 | ImportDataMigrate)
            }
            "--legacy-lint-baseline" => live || self == Lint,
            "--before" | "--through" => bounded,
            "--current" | "--desired" | "--dialect" => schema,
            "--seed" | "--probes" | "--shadow-url" | "--datad-bin" => self == Prove,
            "--batch-size" | "--throttle-ms" => self == OnlinePlan,
            "--json" => {
                self == ImportDataMigrate
                    || schema
                    || matches!(
                        self,
                        McpTools | Lint | Plan | Audit | ImportDrizzle | ImportPrisma
                    )
            }
            "--sql" => matches!(self, Preflight | Audit),
            "--addr" | "--user" | "--database" | "--password-file" | "--password-env"
            | "--tls-ca-cert" | "--tls-server-name" | "--io-timeout-ms" => live || dual,
            _ => false,
        }
    }
}

pub(super) type Flags = BTreeMap<String, OsString>;

impl Target {
    pub(super) fn parse(mut flags: Flags, statement_timeout_ms: u64) -> Result<Self, String> {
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

pub(super) fn utf8(value: OsString, name: &str) -> Result<String, String> {
    value
        .into_string()
        .map_err(|_| format!("{name} requires UTF-8"))
}

pub(super) fn optional_utf8(flags: &mut Flags, name: &str) -> Result<Option<String>, String> {
    flags.remove(name).map(|v| utf8(v, name)).transpose()
}

pub(super) fn required_utf8(flags: &mut Flags, name: &str) -> Result<String, String> {
    let raw = flags
        .remove(name)
        .ok_or_else(|| format!("command requires {name}"))?;
    utf8(raw, name)
}

pub(super) fn parse_dialect(flags: &mut Flags) -> Result<DialectKind, String> {
    match optional_utf8(flags, "--dialect")? {
        None => Ok(DialectKind::Postgres),
        Some(raw) => DialectKind::parse(&raw).map_err(|_| {
            format!("unsupported dialect '{raw}'; expected postgres, mysql, or sqlite")
        }),
    }
}

pub(super) fn parse_policy(flags: &mut Flags) -> Result<ExecutionPolicy, String> {
    let mut policy = ExecutionPolicy::default();
    policy.max_lock_timeout_ms = millis(flags, "--lock-timeout-ms", policy.max_lock_timeout_ms)?;
    policy.max_statement_timeout_ms = millis(
        flags,
        "--statement-timeout-ms",
        policy.max_statement_timeout_ms,
    )?;
    Ok(policy)
}

pub(super) fn parse_release_safety(flags: &mut Flags) -> Result<ReleaseSafety, String> {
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

pub(super) fn parse_version(
    raw: &str,
    flag: &str,
    allow_sequential: bool,
) -> Result<NonZeroU64, String> {
    MigrationFile::parse_version_prefix(raw, allow_sequential).ok_or_else(|| {
        if allow_sequential {
            format!("{flag} requires a positive 1–7 digit SQLx ID or an 8-, 12-, or 14-digit migration version")
        } else {
            format!("{flag} requires an 8-, 12-, or 14-digit migration version")
        }
    })
}

pub(super) fn parse_bounded_u64(
    value: &str,
    name: &str,
    min: u64,
    max: u64,
) -> Result<u64, String> {
    value
        .parse::<u64>()
        .ok()
        .filter(|n| (min..=max).contains(n))
        .filter(|_| value.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| format!("{name} requires an integer in {min}..={max}"))
}

pub(super) fn millis(flags: &mut Flags, name: &str, default: u64) -> Result<u64, String> {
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
