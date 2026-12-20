mod args;
mod baseline;
mod cdc;
mod cdc_options;
mod connection;
mod files;

use std::{
    collections::BTreeMap, ffi::OsString, fs, num::NonZeroU64, path::Path, process::ExitCode,
};

use sylphx_migrate::{
    AuditOptions, DiffPhase, JsonValue, LegacyTable, LiveMigrateError, LiveMigrator, LiveTransport,
    MigrateError, MigrationPlan, PlanningError, ProveTarget, ReleasePhase, ShadowProveRequest,
    audit_migration_dir, audit_migration_sql, compile_diff_online_plans,
    declared_concurrent_index_statement_timeout_ms, diff_schema, load_drizzle_dir, load_prisma_dir,
    prove_migration_on_datad, prove_migration_on_datad_binary, prove_migration_on_wire,
    render_mcp_tools_json, serve_mcp_stdio, split_sql_statements,
};

use args::{
    Action, AuditCliOptions, DiffOptions, ImportPreviewCliOptions, OnlinePlanOptions, Options,
    ProveOptions, Request,
};
use files::{Files, NativeSha256, read_schema_spec, read_schema_sql_text};

/// `plan` found an empty, migrator-owned `_sylphx_migrate` schema.
const NOT_BOOTSTRAPPED: u8 = 3;

pub(super) const USAGE: &str = concat!(
    "Usage: sylphx-migrate [--help | -h | --version | -V]\n",
    "       sylphx-migrate lint --dir <path> [phase and timeout options]\n",
    "       sylphx-migrate preflight --sql <path> --addr <host:port> --user <role> --database <db> [credential and TLS options]\n",
    "       sylphx-migrate diff --current <sql|empty> --desired <sql> [--dialect postgres|mysql|sqlite] [--json]\n",
    "       sylphx-migrate prove (--dir <migrations> | --current <sql|empty> --desired <sql>)\n",
    "           [--dialect postgres|mysql|sqlite] [--seed <sql>] [--probes <sql>]\n",
    "           [--shadow-url <url> | --datad-bin <path>] [--phase expand|contract] [--allow-contract] [--json]\n",
    "       sylphx-migrate online-plan --current <sql|empty> --desired <sql> [--dialect postgres|mysql|sqlite]\n",
    "           [--batch-size <n>] [--throttle-ms <ms>] [timeout options] [--json]\n",
    "       sylphx-migrate audit (--sql <file> | --dir <path>) [--strict-advisories] [--json]\n",
    "       sylphx-migrate import-drizzle --dir <path> [--json]\n",
    "       sylphx-migrate import-prisma --dir <path> [--json]\n",
    "       sylphx-migrate mcp\n",
    "       sylphx-migrate mcp-tools\n",
    "       sylphx-migrate cdc follow --source-addr <host:port> --source-user <user> --source-database <db>\n",
    "           (--source-password-file <path> | --source-password-env <VAR> | --source-trust)\n",
    "           [--source-tls-ca-cert <path> --source-tls-server-name <name>]\n",
    "           --target-addr <host:port> --target-user <user> --target-database <db>\n",
    "           (--target-password-file <path> | --target-password-env <VAR> | --target-trust)\n",
    "           [--target-tls-ca-cert <path> --target-tls-server-name <name>]\n",
    "           --slot <name> --publication <name> [--snapshot-table <schema.table> ...] [--snapshot-publication] [--skip-rls]\n",
    "           [--no-create-slot] [--exclusive-truncate-table <schema.table> ...] [--filtered-table <schema.table> ...]\n",
    "           [--allow-stream-truncate] [--allow-truncate-restart-identity] [--allow-truncate-triggers] [--allow-truncate-cascade]\n",
    "           [--watermark-table <name>] [--metrics-listen <host:port>]\n",
    "           [--io-timeout-ms <ms>] [--status-interval-ms <ms>] [--reconnect-delay-ms <ms>] [--stop-at-lsn <HI/LO>]\n",
    "       sylphx-migrate <plan|apply|reconcile-concurrent-index|import-atlas|import-sqlx|import-sha256> --dir <path>\n",
    "           --addr <host:port> --user <user> --database <db>\n",
    "           (--password-file <path> | --password-env <VAR>)\n",
    "           [--tls-ca-cert <path> --tls-server-name <name>] [--io-timeout-ms <ms>]\n",
    "           [--phase expand|contract] [--before <ver>] [--through <ver>]\n",
    "           [--runtime-role <name> ...] [--explicit-runtime-acl] [--strict-migrator-role]\n",
    "           [--execution-roles-file <path> --allow-execution-role <name> ...] [--source-table <schema.table>]\n",
    "reconcile-concurrent-index completes only a proven valid incomplete CREATE; never reruns SQL.\n",
    "import-sha256 requires --source-table <schema.table>; import-atlas and import-sqlx accept an optional override.\n",
    "Runtime grants: repeat --runtime-role <name> (plan verifies; apply/reconcile grant unless --explicit-runtime-acl).\n",
    "Phase: --phase expand|contract (or --allow-contract) supports staged Expand -> Drain -> Contract rollouts.\n",
    "Reviewed SQL requires -- sylphx-migrate:approve <CODE> <ticket>: <reason> on the preceding line (MIG002 or MIG105).\n",
    "Timeouts: --lock-timeout-ms <ms> (5000), --statement-timeout-ms <ms> (60000);\n",
    "          I/O defaults to statement timeout + 5000 ms, up to 2147483647 ms.\n",
    "TLS requires TLS 1.3 and SCRAM-SHA-256 (preferring SCRAM-SHA-256-PLUS); SCRAM without TLS is literal loopback only.\n",
    "Password files require Unix mode 0400 or 0600 and a trusted parent directory.\n",
    "Use YYYYMMDDNNNN_slug.sql or 14-digit legacy IDs for new SQL; separate expand and contract.\n",
    "SQLx: --allow-legacy-sequential-versions permits positive 1-7 digit IDs on import-sqlx, import-sha256, plan, apply and lint.\n",
"Only these short IDs bypass phase checks without a reviewed pin; pending files run even on an empty database.
",
    "Lint and live actions: --legacy-lint-baseline <path> trusts exact reviewed filename/SHA-256 pins instead of SQL and phase checks.\n",
    "Before takeover, fence legacy writers and keep the original SQL bytes (and Atlas filenames).\n",
    "Exit status: 0 success; 1 refused or failed; 3 plan found an empty, migrator-owned\n",
    "             _sylphx_migrate schema (not bootstrapped; nothing written; apply bootstraps it).",
);

pub(super) fn run(args: impl Iterator<Item = OsString>) -> Result<ExitCode, String> {
    match Request::parse(args).map_err(|e| format!("{e}\n{USAGE}"))? {
        Request::Help => println!("{USAGE}"),
        Request::Version => println!("sylphx-migrate {}", env!("CARGO_PKG_VERSION")),
        Request::McpTools => println!("{}", render_mcp_tools_json()),
        Request::McpServe => {
            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            serve_mcp_stdio(stdin.lock(), stdout.lock())?;
        }
        Request::Audit(options) => return run_audit(&options),
        Request::ImportPreview(options) => return run_import_preview(&options),
        Request::CdcFollow(options) => return cdc::run_cdc_follow(&options),
        Request::Preflight(path, target) => {
            // Bound DNS, authentication, parsing and partial network reads together.
            let (send, recv) = std::sync::mpsc::sync_channel(1);
            std::thread::spawn(move || {
                let _ = send.send(run_preflight(&path, &target));
            });
            let report = recv
                .recv_timeout(std::time::Duration::from_millis(4800))
                .map_err(|_| "preflight did not finish within budget")??;
            for line in report.changes {
                println!("{line}");
            }
            if report.blocked {
                return Ok(ExitCode::FAILURE);
            }
        }
        Request::Diff(options) => return run_diff(&options),
        Request::OnlinePlan(options) => return run_online_plan(&options),
        Request::Prove(options) => return run_prove(&options),
        Request::Migrate(options) => return migrate(&options),
    }
    Ok(ExitCode::SUCCESS)
}

fn run_preflight(
    path: &str,
    target: &args::Target,
) -> Result<sylphx_migrate::PreflightReport, String> {
    let sql = read_schema_sql_text(path)?;
    let (addr, tls, secret) = target.connect_options()?;
    let migrator = LiveMigrator::new(
        addr,
        &target.user,
        &target.database,
        transport(&tls, &secret),
        target.io_timeout.min(std::time::Duration::from_secs(4)),
    );
    let report = migrator.preflight(&sql).map_err(|e| live_error(&e))?;
    Ok(report)
}

fn transport<'a>(
    tls: &'a Option<sylphx_pgwire::tls::TlsClientConfig>,
    secret: &'a str,
) -> LiveTransport<'a> {
    if let Some(tls) = tls {
        LiveTransport::TlsScramPlus {
            tls,
            password: secret,
        }
    } else {
        LiveTransport::LoopbackScram(secret)
    }
}

fn run_diff(options: &DiffOptions) -> Result<ExitCode, String> {
    let current = read_schema_spec(&options.current)?;
    let desired = read_schema_spec(&options.desired)?;
    let plan = diff_schema(&current, &desired, options.dialect).map_err(file_error)?;
    if options.json {
        println!("{}", plan.to_json_value().to_pretty_string());
    } else {
        println!("{}", plan.to_sql_script());
    }
    if plan.has_safety_violations() {
        Ok(ExitCode::FAILURE)
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn run_online_plan(options: &OnlinePlanOptions) -> Result<ExitCode, String> {
    let current = read_schema_spec(&options.current)?;
    let desired = read_schema_spec(&options.desired)?;
    let diff = diff_schema(&current, &desired, options.dialect).map_err(file_error)?;
    let online_plans = compile_diff_online_plans(&current, &desired, &diff, options.config)
        .map_err(|e| e.to_string())?;

    if options.json {
        let mut root = JsonValue::object();
        root.insert(
            "dialect".to_owned(),
            JsonValue::String(diff.dialect.as_str().to_owned()),
        );
        root.insert(
            "requires_online_ddl".to_owned(),
            JsonValue::Bool(diff.requires_online_ddl()),
        );
        root.insert(
            "online_plans".to_owned(),
            JsonValue::Array(
                online_plans
                    .iter()
                    .map(sylphx_migrate::OnlineDdlPlan::to_json_value)
                    .collect(),
            ),
        );
        let direct_ops: Vec<JsonValue> = diff
            .ops
            .iter()
            .filter(|op| op.phase != DiffPhase::OnlineDdl)
            .map(sylphx_migrate::PlannedDiffOp::to_json_value)
            .collect();
        root.insert("direct_ops".to_owned(), JsonValue::Array(direct_ops));
        root.insert(
            "safety_violations".to_owned(),
            JsonValue::Array(
                diff.safety_violations
                    .iter()
                    .map(|v| JsonValue::String(v.to_string()))
                    .collect(),
            ),
        );
        root.insert(
            "warnings".to_owned(),
            JsonValue::Array(
                diff.warnings
                    .iter()
                    .map(|w| JsonValue::String(w.clone()))
                    .collect(),
            ),
        );
        let _ = BTreeMap::<String, JsonValue>::len(&root);
        println!("{}", JsonValue::Object(root).to_pretty_string());
    } else if online_plans.is_empty() {
        println!(
            "-- No online expand/backfill/swap/contract plans required (direct ops: {}).",
            diff.ops.len()
        );
        println!("{}", diff.to_sql_script());
    } else {
        for (idx, plan) in online_plans.iter().enumerate() {
            if idx > 0 {
                println!();
            }
            println!("{}", plan.to_sql_script());
        }
    }

    if diff.has_safety_violations() {
        Ok(ExitCode::FAILURE)
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn run_prove(options: &ProveOptions) -> Result<ExitCode, String> {
    let seed_sql = match &options.seed {
        Some(path) => {
            let bytes = fs::read(path).map_err(|_| "cannot read seed SQL file".to_owned())?;
            Some(String::from_utf8(bytes).map_err(|_| sylphx_migrate::SQL_LEX_ERROR.to_owned())?)
        }
        None => None,
    };
    let probes = match &options.probes {
        Some(path) => {
            let bytes = fs::read(path).map_err(|_| "cannot read probes SQL file".to_owned())?;
            let text =
                String::from_utf8(bytes).map_err(|_| sylphx_migrate::SQL_LEX_ERROR.to_owned())?;
            split_sql_statements(&text).map_err(|e| e.to_string())?
        }
        None => Vec::new(),
    };

    let receipt = if let Some(dir) = &options.dir {
        let files = Files::read(dir, Action::Prove, false)?;
        let request = ShadowProveRequest {
            target: ProveTarget::Migrations {
                files: &files.migrations,
                hasher: &NativeSha256,
            },
            current_schema_sql: None,
            seed_sql: seed_sql.as_deref(),
            probes: &probes,
            policy: options.policy,
            safety: options.safety.clone(),
        };
        execute_prove(
            options.shadow_url.as_deref(),
            options.datad_bin.as_deref(),
            &request,
        )?
    } else {
        let current_sql = read_schema_sql_text(
            options
                .current
                .as_deref()
                .expect("validated current schema path"),
        )?;
        let desired_sql = read_schema_sql_text(
            options
                .desired
                .as_deref()
                .expect("validated desired schema path"),
        )?;
        let request = ShadowProveRequest {
            target: ProveTarget::DeclarativeDiff {
                current_sql: &current_sql,
                desired_sql: &desired_sql,
                dialect: options.dialect,
            },
            current_schema_sql: Some(&current_sql),
            seed_sql: seed_sql.as_deref(),
            probes: &probes,
            policy: options.policy,
            safety: options.safety.clone(),
        };
        execute_prove(
            options.shadow_url.as_deref(),
            options.datad_bin.as_deref(),
            &request,
        )?
    };

    if options.json {
        println!("{}", receipt.to_pretty_json());
    } else {
        println!(
            "prove: passed={} driver={} dialect={} units={} probes={} receipt_sha256={}",
            receipt.passed,
            receipt.driver,
            receipt.dialect,
            receipt.units.len(),
            receipt.probes.len(),
            receipt.receipt_sha256
        );
        for warning in &receipt.warnings {
            println!("warning: {warning}");
        }
        for unit in &receipt.units {
            if let Some(error) = &unit.error {
                println!("unit[{}] failed ({:?}): {error}", unit.index, unit.sqlstate);
            }
        }
        for (idx, probe) in receipt.probes.iter().enumerate() {
            if let Some(error) = &probe.error {
                println!("probe[{idx}] failed: {error}");
            }
        }
    }

    if receipt.passed {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

fn execute_prove(
    shadow_url: Option<&str>,
    datad_bin: Option<&Path>,
    request: &ShadowProveRequest<'_>,
) -> Result<sylphx_migrate::MigrationProofReceipt, String> {
    match (shadow_url, datad_bin) {
        (Some(url), None) => prove_migration_on_wire(url, request),
        (None, Some(bin)) => prove_migration_on_datad_binary(bin, request),
        (None, None) => prove_migration_on_datad(request),
        (Some(_), Some(_)) => {
            unreachable!("validated mutually exclusive --shadow-url and --datad-bin")
        }
    }
    .map_err(|e| e.to_string())
}

fn migrate(options: &Options) -> Result<ExitCode, String> {
    let Options {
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
    } = options;
    let mut files = Files::read(dir, *action, *allow_legacy_sequential_versions)?;
    if let Some(path) = baseline {
        files.verify_baseline(path)?;
    }
    files.filter_ceiling(*before, *through)?;
    let migrations = &files.migrations;
    let Some(target) = target else {
        let plan = if *allow_legacy_sequential_versions {
            safety.plan_with_legacy_sequential_versions(migrations, &[], policy)
        } else {
            safety.plan(migrations, &[], policy)
        }
        .map_err(planning_error)?;
        println!(
            "lint: clean; migrations={} units={} release_phase={}",
            plan.pending.len(),
            plan.pending.len(),
            phase(plan.release_phase)
        );
        println!(
            "versions: {}",
            versions(plan.pending.iter().map(|file| file.version))
        );
        return Ok(ExitCode::SUCCESS);
    };
    let (addr, tls, secret) = target.connect_options()?;
    let transport = transport(&tls, &secret);
    let max_decl_stmt_ms = migrations
        .iter()
        .filter_map(declared_concurrent_index_statement_timeout_ms)
        .max()
        .unwrap_or(0);
    let effective_io_timeout = if target.io_timeout_explicit {
        target.io_timeout
    } else {
        std::time::Duration::from_millis(
            (policy.max_statement_timeout_ms.max(max_decl_stmt_ms) + 5_000).min(i32::MAX as u64),
        )
    };
    let migrator = LiveMigrator::new(
        addr,
        &target.user,
        &target.database,
        transport,
        effective_io_timeout,
    )
    .with_runtime_roles(runtime_roles.clone())
    .with_explicit_runtime_acl(*explicit_runtime_acl)
    .with_strict_migrator_role(*strict_migrator_role)
    .with_execution_roles(execution_roles.clone());
    let migrator = if *allow_legacy_sequential_versions {
        migrator.with_legacy_sequential_versions()
    } else {
        migrator
    };
    let source = source
        .as_ref()
        .map(|(schema, table)| LegacyTable::new(schema, table))
        .transpose()
        .map_err(|e| e.to_string())?;
    let result = match action {
        Action::Lint
        | Action::Preflight
        | Action::Diff
        | Action::Prove
        | Action::OnlinePlan
        | Action::McpTools
        | Action::Audit
        | Action::ImportDrizzle
        | Action::ImportPrisma => {
            unreachable!("non-live action never has connection options")
        }
        Action::Plan => {
            let result = migrator.plan_release(migrations, &NativeSha256, policy, safety);
            if let Err(error @ LiveMigrateError::NotBootstrapped(plan)) = &result {
                println!("{error}");
                print_plan(plan);
                return Ok(ExitCode::from(NOT_BOOTSTRAPPED));
            }
            result.map(|plan| print_plan(&plan))
        }
        Action::Apply => migrator
            .execute_release_checked(migrations, &NativeSha256, policy, safety)
            .map(|report| {
                println!(
                    "applied={} already_applied={} units_executed={} release_phase={}",
                    report.applied.len(),
                    report.already_applied.len(),
                    report.units_executed,
                    phase(report.release_phase)
                );
            }),
        Action::ReconcileConcurrentIndex => migrator
            .reconcile_concurrent_index(migrations, &NativeSha256, policy, safety)
            .map(|version| println!("reconciled={version} units_executed=0")),
        Action::ImportSha256 => migrator
            .takeover_sha256(
                source.expect("SHA-256 import has an explicit source"),
                migrations,
                policy,
            )
            .map(print_import),
        Action::ImportAtlas => migrator
            .takeover_atlas_with_policy(
                source.unwrap_or(LegacyTable::ATLAS_DEFAULT),
                migrations,
                &NativeSha256,
                &files,
                policy,
            )
            .map(print_import),
        Action::ImportSqlx => migrator
            .takeover_sqlx_with_policy(
                source.unwrap_or(LegacyTable::SQLX_DEFAULT),
                migrations,
                &NativeSha256,
                &files,
                policy,
            )
            .map(print_import),
    };
    result
        .map(|()| ExitCode::SUCCESS)
        .map_err(|error| live_error(&error))
}

fn print_plan(plan: &MigrationPlan) {
    println!(
        "already_applied={} pending={} release_phase={}",
        plan.already_applied.len(),
        plan.pending.len(),
        phase(plan.release_phase)
    );
    println!(
        "pending_versions: {}",
        versions(plan.pending.iter().map(|file| file.version))
    );
}

fn print_import(report: sylphx_migrate::LegacyTakeoverReport) {
    println!(
        "imported={} already_present={}",
        report.imported, report.already_present
    );
}

fn phase(phase: Option<ReleasePhase>) -> &'static str {
    match phase {
        Some(ReleasePhase::Expand) => "expand",
        Some(ReleasePhase::Contract) => "contract",
        None => "none",
    }
}

fn versions(items: impl Iterator<Item = NonZeroU64>) -> String {
    let list = items
        .map(|version| version.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    if list.is_empty() { "none".into() } else { list }
}

fn live_error(error: &LiveMigrateError) -> String {
    match error {
        LiveMigrateError::Planning(error) => planning_error(error.clone()),
        LiveMigrateError::WriterRelease { operation, cleanup } => {
            let operation = operation
                .as_deref()
                .map(|error| format!("{}; ", live_error(error)))
                .unwrap_or_default();
            format!(
                "{operation}migration writer release not confirmed: {}",
                live_error(cleanup)
            )
        }
        _ => error.to_string(),
    }
}

fn planning_error(error: PlanningError) -> String {
    match error {
        PlanningError::Migration(error) => file_error(error),
        _ => error.to_string(),
    }
}

fn file_error(error: MigrateError) -> String {
    match error {
        MigrateError::InvalidFilename { .. } => {
            "invalid migration filename; expected an 8-, 12-, or 14-digit version followed by _slug.sql".into()
        }
        MigrateError::EmptySql { .. } => format!("MIG002: {error}"),
        MigrateError::SqlParse { .. } => "cannot parse migration SQL".into(),
        MigrateError::InvalidSqlSetting { .. } => "invalid migration timeout setting".into(),
        MigrateError::ChecksumMismatch { version, .. } => {
            format!("checksum mismatch for migration {version}")
        }
        _ => error.to_string(),
    }
}

fn run_audit(options: &AuditCliOptions) -> Result<ExitCode, String> {
    let opts = AuditOptions {
        strict_advisories: options.strict_advisories,
    };
    let report = if options.path.is_dir() {
        audit_migration_dir(&options.path, opts)?
    } else {
        let sql = fs::read_to_string(&options.path)
            .map_err(|e| format!("cannot read {}: {e}", options.path.display()))?;
        audit_migration_sql(&sql, opts)
    };
    if options.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else if report.findings.is_empty() {
        println!("audit ok: 0 errors, 0 warnings");
    } else {
        for f in &report.findings {
            println!(
                "{} [{}] ({:?}, line {}:{}) {} -> {}",
                f.code, f.rule, f.lock_mode, f.line, f.column, f.message, f.suggestion
            );
        }
        println!(
            "summary: {} error(s), {} warning(s)",
            report.errors, report.warnings
        );
    }
    Ok(if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn run_import_preview(options: &ImportPreviewCliOptions) -> Result<ExitCode, String> {
    let report = match options.source {
        "drizzle" => load_drizzle_dir(&options.dir)?,
        "prisma" => load_prisma_dir(&options.dir)?,
        other => return Err(format!("unsupported source: {other}")),
    };
    if options.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "import-{}: {} migration(s) ready",
            report.source, report.count
        );
        for m in &report.migrations {
            println!(
                "  {} {} ({}) sha256={}",
                m.version, m.slug, m.relative_path, m.sha256_hex
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod sequential_tests {
    use super::*;

    #[test]
    fn sequential_lint_requires_opt_in_and_detects_duplicate_identities() {
        let dir =
            std::env::temp_dir().join(format!("data-migrate-sqlx-lint-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let lint = |extra: &[&str]| {
            let args = [
                OsString::from("lint"),
                OsString::from("--dir"),
                dir.clone().into_os_string(),
            ];
            run(args
                .into_iter()
                .chain(extra.iter().copied().map(OsString::from)))
        };
        let flag = "--allow-legacy-sequential-versions";
        for id in 1..=51 {
            fs::write(
                dir.join(format!("{id:04}_seed.sql")),
                "INSERT INTO seed VALUES (1);",
            )
            .unwrap();
        }
        assert!(lint(&[]).is_err());
        assert!(lint(&[flag]).is_ok());
        assert!(lint(&[flag, "--through", "51"]).is_ok());
        fs::write(dir.join("1_alias.sql"), "SELECT 1;").unwrap();
        assert!(
            matches!(lint(&[flag, "--through", "51"]), Err(message) if message.contains("multiple files for migration 1"))
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
