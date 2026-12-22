//! Pure-Rust JSON-RPC 2.0 Model Context Protocol (MCP) stdio server.
//!
//! Exposes strictly live-executable migration tools over newline-delimited JSON-RPC 2.0
//! (zero stub tools): migrate_audit_sql, migrate_lint, migrate_diff, migrate_online_plan,
//! migrate_prove, and migrate_import_preview.

use std::io::{BufRead, Write};
use std::path::Path;

use serde_json::{Value, json};

use crate::{
    AuditOptions, DialectKind, ExecutionPolicy, OnlineDdlConfig, ProveTarget, ReleaseSafety,
    ShadowProveRequest, audit_migration_dir, audit_migration_sql, compile_diff_online_plans,
    diff_schema, load_drizzle_dir, load_prisma_dir, parse_schema_sql, prove_migration_on_wire,
    render_mcp_tools_json,
};

const EXECUTABLE_BASE_TOOLS: &[&str] = &[
    "migrate_lint",
    "migrate_diff",
    "migrate_online_plan",
    "migrate_prove",
];

/// Maximum JSON-RPC request frame size accepted over stdio (16 MiB).
const MAX_MCP_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Runs the newline-delimited JSON-RPC 2.0 MCP server loop over reader and writer.
pub fn serve_mcp_stdio<R: BufRead, W: Write>(mut reader: R, mut writer: W) -> Result<(), String> {
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let mut total = 0usize;
        let mut oversized = false;
        loop {
            let chunk = reader
                .fill_buf()
                .map_err(|e| format!("MCP stdin read failed: {e}"))?;
            if chunk.is_empty() {
                break;
            }
            if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if total + take <= MAX_MCP_LINE_BYTES {
                    buf.extend_from_slice(&chunk[..take]);
                } else {
                    oversized = true;
                }
                total += take;
                reader.consume(take);
                break;
            }
            let len = chunk.len();
            if total + len <= MAX_MCP_LINE_BYTES {
                buf.extend_from_slice(chunk);
            } else {
                oversized = true;
            }
            total += len;
            reader.consume(len);
        }
        if total == 0 {
            break;
        }
        if oversized {
            let err_resp = json!({"jsonrpc":"2.0","id":Value::Null,"error":{"code":-32600,"message":"request line exceeds 16 MiB limit"}});
            writeln!(writer, "{err_resp}").map_err(|w| w.to_string())?;
            writer.flush().map_err(|w| w.to_string())?;
            continue;
        }
        let line = match std::str::from_utf8(&buf) {
            Ok(s) => s,
            Err(e) => {
                let err_resp = json!({"jsonrpc":"2.0","id":Value::Null,"error":{"code":-32700,"message":format!("invalid UTF-8: {e}")}});
                writeln!(writer, "{err_resp}").map_err(|w| w.to_string())?;
                writer.flush().map_err(|w| w.to_string())?;
                continue;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                });
                writeln!(writer, "{err_resp}").map_err(|w| w.to_string())?;
                writer.flush().map_err(|w| w.to_string())?;
                continue;
            }
        };
        if let Some(resp) = handle_jsonrpc_message(&req) {
            writeln!(writer, "{resp}").map_err(|w| w.to_string())?;
            writer.flush().map_err(|w| w.to_string())?;
        }
    }
    Ok(())
}

/// Processes a single JSON-RPC 2.0 MCP request; returns None for notifications.
#[must_use]
pub fn handle_jsonrpc_message(req: &Value) -> Option<Value> {
    let Some(obj) = req.as_object() else {
        return Some(
            json!({"jsonrpc":"2.0","id":Value::Null,"error":{"code":-32600,"message":"Invalid Request: expected JSON object"}}),
        );
    };
    let safe_id = obj
        .get("id")
        .filter(|v| v.is_string() || v.is_number() || v.is_null())
        .cloned()
        .unwrap_or(Value::Null);
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(
            json!({"jsonrpc":"2.0","id":safe_id,"error":{"code":-32600,"message":"Invalid Request: jsonrpc must be 2.0"}}),
        );
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(
            json!({"jsonrpc":"2.0","id":safe_id,"error":{"code":-32600,"message":"Invalid Request: missing string method"}}),
        );
    };
    let id_val = obj.get("id").cloned()?;
    if !(id_val.is_string() || id_val.is_number() || id_val.is_null()) {
        return Some(
            json!({"jsonrpc":"2.0","id":Value::Null,"error":{"code":-32600,"message":"Invalid Request: invalid id type"}}),
        );
    }
    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "sylphx-migrate", "version": env!("CARGO_PKG_VERSION") }
            }
        })),
        "ping" => Some(json!({ "jsonrpc": "2.0", "id": id_val, "result": {} })),
        "tools/list" => {
            let base: Value = serde_json::from_str(&render_mcp_tools_json())
                .unwrap_or_else(|_| json!({ "tools": [] }));
            let mut tools: Vec<Value> = base
                .get("tools")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|t| {
                    t.get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|n| EXECUTABLE_BASE_TOOLS.contains(&n))
                })
                .cloned()
                .collect();
            tools.push(json!({
                "name": "migrate_audit_sql",
                "title": "Squawk-Grade PG Lock-Safety AST Audit",
                "description": "Audits PostgreSQL migration SQL (inline string or directory) on a pure-Rust AST and returns lock modes, line/column spans, and zero-downtime rewrite suggestions.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "sql": { "type": "string", "description": "Inline PostgreSQL migration SQL to audit." },
                        "dir": { "type": "string", "description": "Path to a directory of .sql migration files." },
                        "strict_advisories": { "type": "boolean", "description": "Treat schema quality warnings as blocking errors." }
                    }
                }
            }));
            tools.push(json!({
                "name": "migrate_import_preview",
                "title": "Preview Drizzle / Prisma Migration Import",
                "description": "Inspects an existing Drizzle or Prisma migration directory and outputs deterministic SHA-256 takeover metadata without touching any database.",
                "inputSchema": {
                    "type": "object",
                    "required": ["source", "dir"],
                    "properties": {
                        "source": { "type": "string", "enum": ["drizzle", "prisma"] },
                        "dir": { "type": "string", "description": "Path to Drizzle or Prisma migrations directory." }
                    }
                }
            }));
            Some(json!({ "jsonrpc": "2.0", "id": id_val, "result": { "tools": tools } }))
        }
        "tools/call" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").unwrap_or(&Value::Null);
            let (is_error, payload) = dispatch_tool(name, args);
            let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into());
            Some(json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "result": {
                    "isError": is_error,
                    "content": [{ "type": "text", "text": text }],
                    "structuredContent": payload
                }
            }))
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "error": { "code": -32601, "message": format!("method not found: {method}") }
        })),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LintArguments {
    dir: String,
    legacy_lint_baseline: Option<String>,
    #[serde(default)]
    allow_legacy_sequential_versions: bool,
    before: Option<String>,
    through: Option<String>,
    phase: Option<String>,
    #[serde(default)]
    allow_contract: bool,
    lock_timeout_ms: Option<u64>,
    statement_timeout_ms: Option<u64>,
}

fn lint_directory(args: &Value) -> Result<crate::directory::LintReport, String> {
    use crate::directory::{Selection, parse_version, release_safety};
    let object = args.as_object().ok_or("expected lint argument object")?;
    if object.values().any(Value::is_null) {
        return Err("lint arguments must not be null".into());
    }
    let input: LintArguments =
        serde::Deserialize::deserialize(args).map_err(|e: serde_json::Error| e.to_string())?;
    let safety = release_safety(input.phase.as_deref(), input.allow_contract)?;
    let defaults = ExecutionPolicy::default();
    let policy = ExecutionPolicy {
        max_lock_timeout_ms: input
            .lock_timeout_ms
            .unwrap_or(defaults.max_lock_timeout_ms),
        max_statement_timeout_ms: input
            .statement_timeout_ms
            .unwrap_or(defaults.max_statement_timeout_ms),
        ..defaults
    };
    let allow_sequential = input.allow_legacy_sequential_versions;
    let ceiling = |raw: Option<&str>, flag: &str| {
        raw.map(|s| parse_version(s, flag, allow_sequential))
            .transpose()
    };
    Selection {
        dir: Path::new(&input.dir),
        baseline: input.legacy_lint_baseline.as_deref().map(Path::new),
        allow_sequential,
        before: ceiling(input.before.as_deref(), "--before")?,
        through: ceiling(input.through.as_deref(), "--through")?,
    }
    .lint(&safety, &policy)
}

fn dispatch_tool(name: &str, args: &Value) -> (bool, Value) {
    match name {
        "migrate_lint" => {
            let result = lint_directory(args);
            (result.is_err(), crate::directory::lint_json(&result))
        }
        "migrate_audit_sql" => {
            let strict = args
                .get("strict_advisories")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let opts = AuditOptions {
                strict_advisories: strict,
            };
            let report = if let Some(s) = args.get("sql").and_then(Value::as_str) {
                audit_migration_sql(s, opts)
            } else if let Some(dir) = args.get("dir").and_then(Value::as_str) {
                match audit_migration_dir(Path::new(dir), opts) {
                    Ok(r) => r,
                    Err(e) => return (true, json!({ "error": e })),
                }
            } else {
                return (true, json!({ "error": "provide sql or dir argument" }));
            };
            (
                !report.ok,
                serde_json::to_value(report).unwrap_or(Value::Null),
            )
        }
        "migrate_diff" => {
            let current = args
                .get("current_sql")
                .and_then(Value::as_str)
                .unwrap_or("");
            let Some(desired) = args.get("desired_sql").and_then(Value::as_str) else {
                return (true, json!({ "error": "desired_sql is required" }));
            };
            let dialect = match DialectKind::parse(
                args.get("dialect")
                    .and_then(Value::as_str)
                    .unwrap_or("postgres"),
            ) {
                Ok(d) => d,
                Err(e) => return (true, json!({ "error": e })),
            };
            let cur = match parse_schema_sql(current) {
                Ok(m) => m,
                Err(e) => return (true, json!({ "error": e.to_string() })),
            };
            let des = match parse_schema_sql(desired) {
                Ok(m) => m,
                Err(e) => return (true, json!({ "error": e.to_string() })),
            };
            match diff_schema(&cur, &des, dialect) {
                Ok(plan) => {
                    let raw = plan.to_json_value().to_canonical_string();
                    (
                        false,
                        serde_json::from_str(&raw).unwrap_or_else(|_| json!({ "raw": raw })),
                    )
                }
                Err(e) => (true, json!({ "error": e.to_string() })),
            }
        }
        "migrate_online_plan" => {
            let current = args
                .get("current_sql")
                .and_then(Value::as_str)
                .unwrap_or("");
            let Some(desired) = args.get("desired_sql").and_then(Value::as_str) else {
                return (true, json!({ "error": "desired_sql is required" }));
            };
            let dialect = match DialectKind::parse(
                args.get("dialect")
                    .and_then(Value::as_str)
                    .unwrap_or("postgres"),
            ) {
                Ok(d) => d,
                Err(e) => return (true, json!({ "error": e })),
            };
            let cur = match parse_schema_sql(current) {
                Ok(m) => m,
                Err(e) => return (true, json!({ "error": e.to_string() })),
            };
            let des = match parse_schema_sql(desired) {
                Ok(m) => m,
                Err(e) => return (true, json!({ "error": e.to_string() })),
            };
            let diff = match diff_schema(&cur, &des, dialect) {
                Ok(d) => d,
                Err(e) => return (true, json!({ "error": e.to_string() })),
            };
            match compile_diff_online_plans(&cur, &des, &diff, OnlineDdlConfig::default()) {
                Ok(plans) => {
                    let items: Vec<Value> = plans
                        .into_iter()
                        .map(|p| {
                            let raw = p.to_json_value().to_canonical_string();
                            serde_json::from_str(&raw).unwrap_or_else(|_| json!({ "raw": raw }))
                        })
                        .collect();
                    (false, json!({ "online_plans": items }))
                }
                Err(e) => (true, json!({ "error": e.to_string() })),
            }
        }
        "migrate_prove" => {
            let Some(shadow_url) = args.get("shadow_url").and_then(Value::as_str) else {
                return (
                    true,
                    json!({ "error": "shadow_url (loopback postgres:// URL) is required for live shadow proof" }),
                );
            };
            let current = args
                .get("current_sql")
                .and_then(Value::as_str)
                .unwrap_or("");
            let Some(desired) = args.get("desired_sql").and_then(Value::as_str) else {
                return (true, json!({ "error": "desired_sql is required" }));
            };
            let dialect = match DialectKind::parse(
                args.get("dialect")
                    .and_then(Value::as_str)
                    .unwrap_or("postgres"),
            ) {
                Ok(d) => d,
                Err(e) => return (true, json!({ "error": e })),
            };
            let probes: Vec<String> = args
                .get("probes")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect();
            let req = ShadowProveRequest {
                target: ProveTarget::DeclarativeDiff {
                    current_sql: current,
                    desired_sql: desired,
                    dialect,
                },
                current_schema_sql: (!current.trim().is_empty()).then_some(current),
                seed_sql: args.get("seed_sql").and_then(Value::as_str),
                probes: &probes,
                policy: ExecutionPolicy::default(),
                safety: ReleaseSafety::default(),
            };
            match prove_migration_on_wire(shadow_url, &req) {
                Ok(receipt) => {
                    let raw = receipt.to_json_value().to_canonical_string();
                    (
                        !receipt.passed,
                        serde_json::from_str(&raw).unwrap_or_else(|_| json!({ "raw": raw })),
                    )
                }
                Err(e) => (true, json!({ "error": e.to_string() })),
            }
        }
        "migrate_import_preview" => {
            let source = args.get("source").and_then(Value::as_str).unwrap_or("");
            let Some(dir) = args.get("dir").and_then(Value::as_str) else {
                return (true, json!({ "error": "dir is required" }));
            };
            let res = match source {
                "drizzle" => load_drizzle_dir(Path::new(dir)),
                "prisma" => load_prisma_dir(Path::new(dir)),
                other => Err(format!("unsupported import source: {other}")),
            };
            match res {
                Ok(report) => (false, serde_json::to_value(report).unwrap_or(Value::Null)),
                Err(e) => (true, json!({ "error": e })),
            }
        }
        other => (true, json!({ "error": format!("unknown tool: {other}") })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_stdio_exposes_only_executable_tools_and_round_trips() {
        let input = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"migrate_audit_sql","arguments":{"sql":"ALTER TABLE users ALTER COLUMN email SET NOT NULL;"}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"migrate_diff","arguments":{"current_sql":"","desired_sql":"CREATE TABLE users (id bigint PRIMARY KEY);"}}}"#,
        ].join("
") + "
";
        let mut out = Vec::new();
        serve_mcp_stdio(input.as_bytes(), &mut out).unwrap();
        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0]["result"]["serverInfo"]["name"], "sylphx-migrate");
        let tool_names: Vec<&str> = lines[1]["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(tool_names.len(), 6);
        assert!(!tool_names.contains(&"migrate_apply"));
        assert_eq!(lines[2]["result"]["isError"], true);
        assert_eq!(
            lines[2]["result"]["structuredContent"]["findings"][0]["code"],
            "MIG110"
        );
        assert_eq!(lines[3]["result"]["isError"], false);
    }

    #[test]
    fn jsonrpc_envelope_validation_and_notification_silence() {
        let bad_ver =
            handle_jsonrpc_message(&json!({"jsonrpc":"1.0","id":1,"method":"ping"})).unwrap();
        assert_eq!(bad_ver["error"]["code"], -32600);
        assert!(handle_jsonrpc_message(&json!({"jsonrpc":"2.0","method":"initialize"})).is_none());
        assert!(
            handle_jsonrpc_message(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
                .is_none()
        );
        let bad_id =
            handle_jsonrpc_message(&json!({"jsonrpc":"2.0","id":[1],"method":"ping"})).unwrap();
        assert_eq!(bad_id["error"]["code"], -32600);
        let str_id =
            handle_jsonrpc_message(&json!({"jsonrpc":"2.0","id":"req-42","method":"ping"}))
                .unwrap();
        assert_eq!(str_id["id"], "req-42");
        assert!(str_id.get("error").is_none());
    }
}
