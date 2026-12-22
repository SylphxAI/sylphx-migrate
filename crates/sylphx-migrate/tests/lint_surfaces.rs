//! Differential checks of both public transports against release planning.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};
use sylphx_migrate::{
    ExecutionPolicy, LegacyLintBaseline, MigrationFile, ReleasePhase, ReleaseSafety,
    directory::NativeSha256,
};

const BIN: &str = env!("CARGO_BIN_EXE_sylphx-migrate");
const NAME: &str = "202703010001_change.sql";
const RLS: &str = "CREATE TABLE documents (tenant_id bigint, id bigint);";
const DROP: &str =
    "-- data-migrate:approve MIG105 OPS-123: retired after cutover\nDROP TABLE obsolete;";

fn mcp(args: Value) -> Value {
    let mut child = Command::new(BIN)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"migrate_lint","arguments":args}});
    writeln!(child.stdin.take().unwrap(), "{request}").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let reply: Value = serde_json::from_slice(&out.stdout).unwrap();
    let result = &reply["result"];
    let body = &result["structuredContent"];
    assert_eq!(result["isError"], !body["clean"].as_bool().unwrap());
    assert_eq!(
        &serde_json::from_str::<Value>(result["content"][0]["text"].as_str().unwrap()).unwrap(),
        body
    );
    body.clone()
}

#[test]
fn cli_and_mcp_match_seal_planning() {
    use std::hash::{BuildHasher, RandomState};
    let root = std::env::temp_dir().join(format!(
        "lint-surfaces-{:x}",
        RandomState::new().hash_one(std::process::id())
    ));
    fs::create_dir(&root).unwrap();
    let dir = root.join("sql");
    fs::create_dir(&dir).unwrap();
    let baseline = root.join("pins.json");
    let pin = json!([{"file":NAME,"sha256":format!("{:x}",Sha256::digest(RLS)),"engine_finding":"MIG106","justification":"reviewed legacy migration","findings":[]}]);
    fs::write(&baseline, pin.to_string()).unwrap();
    let compare = |sql: &str,
                   flags: &[&str],
                   mut args: Value,
                   safety: ReleaseSafety,
                   policy: ExecutionPolicy,
                   clean: bool| {
        fs::write(dir.join(NAME), sql).unwrap();
        let mut file = MigrationFile::parse(NAME, sql, &NativeSha256).unwrap();
        let pins = if args.get("legacy_lint_baseline").is_some() {
            LegacyLintBaseline::from_json_bytes(pin.to_string().as_bytes())
                .unwrap()
                .verify([(NAME, &mut file)])
        } else {
            Ok(())
        };
        let expected = pins.and_then(|()| {
            safety
                .plan(&[file], &[], &policy)
                .map_err(|e| e.to_string())
        });
        assert_eq!(expected.is_ok(), clean, "{sql}: {expected:?}");
        let out = Command::new(BIN)
            .args(["lint", "--json", "--dir"])
            .arg(&dir)
            .args(flags)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(if clean { 0 } else { 1 }));
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        args["dir"] = json!(dir);
        assert_eq!(report, mcp(args));
        assert_eq!(report["clean"], clean);
        assert_eq!(report["action"], "lint");
        match expected {
            Ok(plan) => {
                assert_eq!(
                    report["versions"],
                    json!(
                        plan.pending
                            .iter()
                            .map(|f| f.version.to_string())
                            .collect::<Vec<_>>()
                    )
                );
                assert_eq!(
                    report["release_phase"],
                    match plan.release_phase {
                        Some(ReleasePhase::Expand) => "expand",
                        Some(ReleasePhase::Contract) => "contract",
                        None => "none",
                    }
                );
                assert_eq!(
                    report["units"],
                    sylphx_migrate::plan_release_execution(&plan, &policy)
                        .unwrap()
                        .len()
                );
            }
            Err(message) => assert_eq!(report["error"], message),
        }
    };
    let policy = ExecutionPolicy::default();
    let strict = ReleaseSafety::default();
    for (sql, ok) in [
        ("CREATE TABLE logs (id bigint);", true),
        (RLS, false),
        ("CREATE INDEX logs_id ON logs (id);", false),
        (DROP, false),
    ] {
        compare(sql, &[], json!({}), strict.clone(), policy, ok);
    }
    compare(
        "SET lock_timeout = '2s'; CREATE TABLE logs (id bigint);",
        &["--lock-timeout-ms", "1000"],
        json!({"lock_timeout_ms":1000}),
        strict.clone(),
        ExecutionPolicy {
            max_lock_timeout_ms: 1000,
            ..policy
        },
        false,
    );
    for (name, phase) in [
        ("expand", ReleasePhase::Expand),
        ("contract", ReleasePhase::Contract),
    ] {
        compare(
            DROP,
            &["--phase", name],
            json!({"phase":name}),
            ReleaseSafety {
                phase_filter: Some(phase),
                ..strict.clone()
            },
            policy,
            true,
        );
    }
    compare(
        DROP,
        &["--allow-contract"],
        json!({"allow_contract":true}),
        ReleaseSafety {
            allow_contract: true,
            ..strict.clone()
        },
        policy,
        true,
    );
    for (sql, ok) in [
        (RLS, true),
        ("CREATE TABLE documents (tenant_id bigint);", false),
    ] {
        compare(
            sql,
            &["--legacy-lint-baseline", baseline.to_str().unwrap()],
            json!({"legacy_lint_baseline":baseline}),
            strict.clone(),
            policy,
            ok,
        );
    }
    use sylphx_migrate::{
        HistoryOrigin, LegacyDigestVerifier,
        directory::{Digests, Selection},
    };
    fs::write(dir.join(NAME), RLS).unwrap();
    let files = Selection::new(&dir).load(Digests::Sqlx).unwrap();
    let a = &files.migrations()[0];
    let b = MigrationFile::parse(NAME, DROP, &NativeSha256).unwrap();
    let digest = format!("{:x}", sha2::Sha384::digest(RLS));
    let verify =
        |origin, file: &MigrationFile| files.verify_legacy_digest(origin, a.version, &digest, file);
    assert!(verify(HistoryOrigin::SqlxTakeover, a).is_ok());
    assert!(verify(HistoryOrigin::SqlxTakeover, &b).is_err());
    assert!(verify(HistoryOrigin::AtlasTakeover, a).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn lint_refuses_audit_input_and_invalid_phase_options() {
    assert_eq!(mcp(json!({"sql":"SELECT 1"}))["clean"], false);
    let out = Command::new(BIN)
        .args([
            "lint",
            "--json",
            "--dir",
            ".",
            "--phase",
            "expand",
            "--allow-contract",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let refusal: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        refusal,
        mcp(json!({"dir":".","phase":"expand","allow_contract":true}))
    );
}

#[test]
fn reviewed_contract_is_not_an_expand_waiver() {
    use sylphx_migrate::PlanningError;
    let policy = ExecutionPolicy::default();
    for marker in ["-- sylphx:contract", "-- migrate:phase contract"] {
        let sql = format!("{marker}\nDROP TABLE obsolete;");
        let mut file = MigrationFile::parse(NAME, &sql, &NativeSha256).unwrap();
        let pins = json!([{"file":NAME,"sha256":format!("{:x}",Sha256::digest(&sql)),"findings":[{"line":2,"rule_id":"MIG105"}],"justification":"reviewed after drain"}]);
        LegacyLintBaseline::from_json_bytes(pins.to_string().as_bytes())
            .unwrap()
            .verify([(NAME, &mut file)])
            .unwrap();
        let files = [file];
        assert!(matches!(
            ReleaseSafety::default().plan(&files, &[], &policy),
            Err(PlanningError::ContractNotAllowed { .. })
        ));
        let plan = |phase| {
            ReleaseSafety {
                phase_filter: Some(phase),
                ..Default::default()
            }
            .plan(&files, &[], &policy)
            .unwrap()
        };
        assert!(plan(ReleasePhase::Expand).pending.is_empty());
        let contract = plan(ReleasePhase::Contract);
        assert_eq!(contract.pending, files);
        assert_eq!(contract.release_phase, Some(ReleasePhase::Contract));
        assert_eq!(
            sylphx_migrate::plan_release_execution(&contract, &policy)
                .unwrap()
                .len(),
            1
        );
    }
}
