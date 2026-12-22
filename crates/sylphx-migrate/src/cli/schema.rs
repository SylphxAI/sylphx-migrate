use super::*;

pub(super) fn run_diff(options: &DiffOptions) -> Result<ExitCode, String> {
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

pub(super) fn run_online_plan(options: &OnlinePlanOptions) -> Result<ExitCode, String> {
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

pub(super) fn run_prove(options: &ProveOptions) -> Result<ExitCode, String> {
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
        let files = Selection::new(dir).load(Digests::Native)?;
        let request = ShadowProveRequest {
            target: ProveTarget::Migrations {
                files: files.migrations(),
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
