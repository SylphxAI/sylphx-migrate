//! Machine-readable MCP tool schema definitions for language-agnostic agent integration.

use crate::json::{JsonValue, insert};

/// Single Model Context Protocol (MCP) tool schema descriptor.
#[derive(Clone, Debug, PartialEq)]
pub struct McpToolDefinition {
    /// Tool identifier invoked by MCP clients.
    pub name: &'static str,
    /// Human-readable short title.
    pub title: &'static str,
    /// Agent-facing capability and safety description.
    pub description: &'static str,
    /// JSON Schema Draft 2020-12 input object definition.
    pub input_schema: JsonValue,
}

impl McpToolDefinition {
    /// Serializes this tool definition as a canonical [`JsonValue`].
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        insert(&mut obj, "name", self.name);
        insert(&mut obj, "title", self.title);
        insert(&mut obj, "description", self.description);
        insert(&mut obj, "inputSchema", self.input_schema.clone());
        JsonValue::Object(obj)
    }
}

/// Returns the built-in MCP tool definitions for `data-migrate`.
#[must_use]
pub fn mcp_tools() -> Vec<McpToolDefinition> {
    vec![
        tool(
            "migrate_diff",
            "Declarative Schema Diff",
            "Parse current and desired plain SQL schemas into a normalized AST and emit a lock-safe, dialect-aware migration plan.",
            object_schema(
                &["current", "desired"],
                &[
                    (
                        "current",
                        string_prop("Path to current schema SQL file or literal 'empty'."),
                    ),
                    (
                        "desired",
                        string_prop(
                            "Path to desired schema SQL file or directory of CREATE statements.",
                        ),
                    ),
                    (
                        "dialect",
                        enum_prop("Target SQL dialect.", &["postgres", "mysql", "sqlite"]),
                    ),
                    (
                        "json",
                        bool_prop("Emit deterministic JSON instead of human-readable text."),
                    ),
                ],
            ),
        ),
        tool(
            "migrate_lint",
            "Migration Safety Lint",
            "Run fail-closed SQL safety gates, phase classification, and timeout validation on a migration directory offline.",
            object_schema(
                &["dir"],
                &[
                    (
                        "dir",
                        string_prop("Directory containing ordered SQL migration files."),
                    ),
                    (
                        "legacy_lint_baseline",
                        string_prop(
                            "Path to reviewed filename/SHA-256 pins; verified before filtering.",
                        ),
                    ),
                    (
                        "allow_legacy_sequential_versions",
                        bool_prop("Accept positive 1-7 digit SQLx IDs."),
                    ),
                    (
                        "before",
                        string_prop("Exclusive migration version ceiling."),
                    ),
                    (
                        "through",
                        string_prop("Inclusive migration version ceiling."),
                    ),
                    (
                        "allow_contract",
                        bool_prop("Permit Contract-phase operations."),
                    ),
                    (
                        "phase",
                        enum_prop(
                            "Filter pending migrations by AST phase for Expand -> Drain -> Contract staging.",
                            &["expand", "contract"],
                        ),
                    ),
                    (
                        "lock_timeout_ms",
                        int_prop(
                            "Maximum lock_timeout in milliseconds (1..=2147483647).",
                            1,
                            i64::from(i32::MAX),
                        ),
                    ),
                    (
                        "statement_timeout_ms",
                        int_prop(
                            "Maximum statement_timeout in milliseconds (1..=2147483647).",
                            1,
                            i64::from(i32::MAX),
                        ),
                    ),
                ],
            ),
        ),
        tool(
            "migrate_prove",
            "Instant Shadow-Branch Migration Proof",
            "Execute a versioned migration directory or declarative schema diff inside an ephemeral datad shadow instance (sibling/PATH datad subprocess, explicit --datad-bin / --shadow-url, or embedded-datad), run optional probes, and emit a deterministic SHA-256 MigrationProofReceipt.",
            object_schema(
                &[],
                &[
                    (
                        "dir",
                        string_prop("Directory containing versioned SQL migration files."),
                    ),
                    (
                        "current",
                        string_prop("Current schema SQL path or 'empty' (used with desired)."),
                    ),
                    (
                        "desired",
                        string_prop("Desired schema SQL path or directory (used with current)."),
                    ),
                    (
                        "dialect",
                        enum_prop(
                            "SQL dialect used when proving declarative current->desired diff (PostgreSQL executes natively on datad shadow).",
                            &["postgres", "mysql", "sqlite"],
                        ),
                    ),
                    (
                        "seed",
                        string_prop(
                            "Optional seed SQL file loaded after the current schema before executing migration units.",
                        ),
                    ),
                    (
                        "probes",
                        string_prop(
                            "Optional probe SQL/EXPLAIN file executed against the shadow state after migrations complete.",
                        ),
                    ),
                    (
                        "shadow_url",
                        string_prop(
                            "Optional PostgreSQL wire URL (e.g. postgres://postgres@127.0.0.1:5432/postgres) to run shadow proof against instead of spawning sibling datad or embedded-datad.",
                        ),
                    ),
                    (
                        "datad_bin",
                        string_prop(
                            "Optional path to a datad executable used to spawn an ephemeral shadow instance.",
                        ),
                    ),
                    (
                        "allow_contract",
                        bool_prop("Permit Contract-phase operations during proof."),
                    ),
                    (
                        "phase",
                        enum_prop(
                            "Filter directory proof by AST phase.",
                            &["expand", "contract"],
                        ),
                    ),
                    (
                        "lock_timeout_ms",
                        int_prop(
                            "Maximum lock_timeout in milliseconds (1..=2147483647).",
                            1,
                            i64::from(i32::MAX),
                        ),
                    ),
                    (
                        "statement_timeout_ms",
                        int_prop(
                            "Maximum statement_timeout in milliseconds (1..=2147483647).",
                            1,
                            i64::from(i32::MAX),
                        ),
                    ),
                    ("json", bool_prop("Emit canonical JSON proof receipt.")),
                ],
            ),
        ),
        tool(
            "migrate_plan",
            "Live Migration Plan",
            "Reconcile a migration directory against live target ledger history over PostgreSQL Wire v3 without mutating schema or data.",
            object_schema(
                &["dir", "addr", "user", "database"],
                &[
                    (
                        "dir",
                        string_prop("Directory containing ordered SQL migration files."),
                    ),
                    ("addr", string_prop("Target server host:port.")),
                    ("user", string_prop("Migrator login role.")),
                    ("database", string_prop("Target database name.")),
                    (
                        "password_file",
                        string_prop("Path to Unix 0400/0600 password file."),
                    ),
                    (
                        "password_env",
                        string_prop("Environment variable holding migrator password."),
                    ),
                    (
                        "tls_ca_cert",
                        string_prop("CA PEM certificate path for TLS 1.3."),
                    ),
                    (
                        "tls_server_name",
                        string_prop("Expected TLS server DNS name."),
                    ),
                    (
                        "runtime_roles",
                        string_array_prop(
                            "Optional dedicated unprivileged runtime roles to verify.",
                        ),
                    ),
                    (
                        "explicit_runtime_acl",
                        bool_prop("Preserve explicit SQL GRANT ACLs instead of blanket grants."),
                    ),
                    (
                        "strict_migrator_role",
                        bool_prop("Verify the connection uses a strict dedicated migrator login."),
                    ),
                    (
                        "execution_roles_file",
                        string_prop(
                            "Optional path to per-version execution role allowlist manifest.",
                        ),
                    ),
                    (
                        "allow_contract",
                        bool_prop("Permit Contract-phase operations."),
                    ),
                    (
                        "phase",
                        enum_prop(
                            "Filter pending migrations by AST phase.",
                            &["expand", "contract"],
                        ),
                    ),
                    (
                        "lock_timeout_ms",
                        int_prop(
                            "Maximum lock_timeout in milliseconds.",
                            1,
                            i64::from(i32::MAX),
                        ),
                    ),
                    (
                        "statement_timeout_ms",
                        int_prop(
                            "Maximum statement_timeout in milliseconds.",
                            1,
                            i64::from(i32::MAX),
                        ),
                    ),
                    (
                        "io_timeout_ms",
                        int_prop(
                            "Socket I/O timeout in milliseconds.",
                            1,
                            i64::from(i32::MAX),
                        ),
                    ),
                ],
            ),
        ),
        tool(
            "migrate_apply",
            "Live Migration Apply",
            "Reconcile and execute pending SQL migrations atomically under a singleton writer claim and bounded lock/statement timeouts.",
            object_schema(
                &["dir", "addr", "user", "database"],
                &[
                    (
                        "dir",
                        string_prop("Directory containing ordered SQL migration files."),
                    ),
                    ("addr", string_prop("Target server host:port.")),
                    ("user", string_prop("Migrator login role.")),
                    ("database", string_prop("Target database name.")),
                    (
                        "password_file",
                        string_prop("Path to Unix 0400/0600 password file."),
                    ),
                    (
                        "password_env",
                        string_prop("Environment variable holding migrator password."),
                    ),
                    (
                        "tls_ca_cert",
                        string_prop("CA PEM certificate path for TLS 1.3."),
                    ),
                    (
                        "tls_server_name",
                        string_prop("Expected TLS server DNS name."),
                    ),
                    (
                        "runtime_roles",
                        string_array_prop(
                            "Optional dedicated unprivileged runtime roles to grant after apply.",
                        ),
                    ),
                    (
                        "explicit_runtime_acl",
                        bool_prop("Preserve explicit SQL GRANT ACLs instead of blanket grants."),
                    ),
                    (
                        "strict_migrator_role",
                        bool_prop("Verify the connection uses a strict dedicated migrator login."),
                    ),
                    (
                        "execution_roles_file",
                        string_prop(
                            "Optional path to per-version execution role allowlist manifest.",
                        ),
                    ),
                    (
                        "allow_contract",
                        bool_prop("Permit Contract-phase operations after application cutover."),
                    ),
                    (
                        "phase",
                        enum_prop(
                            "Filter pending migrations by AST phase for Expand -> Drain -> Contract staging.",
                            &["expand", "contract"],
                        ),
                    ),
                    (
                        "lock_timeout_ms",
                        int_prop(
                            "Maximum lock_timeout in milliseconds.",
                            1,
                            i64::from(i32::MAX),
                        ),
                    ),
                    (
                        "statement_timeout_ms",
                        int_prop(
                            "Maximum statement_timeout in milliseconds.",
                            1,
                            i64::from(i32::MAX),
                        ),
                    ),
                    (
                        "io_timeout_ms",
                        int_prop(
                            "Socket I/O timeout in milliseconds.",
                            1,
                            i64::from(i32::MAX),
                        ),
                    ),
                ],
            ),
        ),
        tool(
            "migrate_online_plan",
            "Online Expand/Backfill/Swap/Contract Plan",
            "Compile breaking schema changes between current and desired schemas into a durable, crash-resumable online DDL plan tracked in _sylphx_migrate.online_ddl_jobs.",
            object_schema(
                &["current", "desired"],
                &[
                    (
                        "current",
                        string_prop("Path to current schema SQL file or 'empty'."),
                    ),
                    (
                        "desired",
                        string_prop("Path to desired schema SQL file or directory."),
                    ),
                    (
                        "dialect",
                        enum_prop("Target SQL dialect.", &["postgres", "mysql", "sqlite"]),
                    ),
                    (
                        "batch_size",
                        int_prop("Rows processed per backfill batch.", 1, 1_000_000),
                    ),
                    (
                        "throttle_ms",
                        int_prop("Pause in milliseconds between backfill batches.", 0, 60_000),
                    ),
                    (
                        "lock_timeout_ms",
                        int_prop("Bounded lock_timeout per stage in milliseconds.", 1, 5_000),
                    ),
                    (
                        "statement_timeout_ms",
                        int_prop(
                            "Bounded statement_timeout per stage in milliseconds.",
                            1,
                            i64::from(i32::MAX),
                        ),
                    ),
                    ("json", bool_prop("Emit deterministic JSON plan.")),
                ],
            ),
        ),
    ]
}

/// Returns the complete MCP catalog JSON payload (`{"schemaVersion": ..., "tools": [...]}`).
#[must_use]
pub fn mcp_tools_json() -> JsonValue {
    let tools: Vec<JsonValue> = mcp_tools()
        .iter()
        .map(McpToolDefinition::to_json_value)
        .collect();
    let mut obj = JsonValue::object();
    insert(&mut obj, "schemaVersion", "2020-12");
    insert(&mut obj, "standalone", true);
    insert(&mut obj, "tools", JsonValue::Array(tools));
    JsonValue::Object(obj)
}

/// Renders [`mcp_tools_json`] as pretty-printed UTF-8 JSON.
#[must_use]
pub fn render_mcp_tools_json() -> String {
    mcp_tools_json().to_pretty_string()
}

fn tool(
    name: &'static str,
    title: &'static str,
    description: &'static str,
    input_schema: JsonValue,
) -> McpToolDefinition {
    McpToolDefinition {
        name,
        title,
        description,
        input_schema,
    }
}

fn object_schema(required: &[&str], props: &[(&str, JsonValue)]) -> JsonValue {
    let mut properties = JsonValue::object();
    for (name, schema) in props {
        insert(&mut properties, name, schema.clone());
    }
    let mut obj = JsonValue::object();
    insert(
        &mut obj,
        "$schema",
        "https://json-schema.org/draft/2020-12/schema",
    );
    insert(&mut obj, "type", "object");
    insert(&mut obj, "additionalProperties", false);
    insert(&mut obj, "properties", JsonValue::Object(properties));
    insert(
        &mut obj,
        "required",
        JsonValue::Array(required.iter().map(|s| JsonValue::from(*s)).collect()),
    );
    JsonValue::Object(obj)
}

fn string_prop(description: &str) -> JsonValue {
    let mut obj = JsonValue::object();
    insert(&mut obj, "type", "string");
    insert(&mut obj, "description", description);
    JsonValue::Object(obj)
}

fn enum_prop(description: &str, values: &[&str]) -> JsonValue {
    let mut obj = JsonValue::object();
    insert(&mut obj, "type", "string");
    insert(&mut obj, "description", description);
    insert(
        &mut obj,
        "enum",
        JsonValue::Array(values.iter().map(|s| JsonValue::from(*s)).collect()),
    );
    JsonValue::Object(obj)
}

fn bool_prop(description: &str) -> JsonValue {
    let mut obj = JsonValue::object();
    insert(&mut obj, "type", "boolean");
    insert(&mut obj, "description", description);
    JsonValue::Object(obj)
}

fn int_prop(description: &str, minimum: i64, maximum: i64) -> JsonValue {
    let mut obj = JsonValue::object();
    insert(&mut obj, "type", "integer");
    insert(&mut obj, "description", description);
    insert(&mut obj, "minimum", minimum);
    insert(&mut obj, "maximum", maximum);
    JsonValue::Object(obj)
}

fn string_array_prop(description: &str) -> JsonValue {
    let mut items = JsonValue::object();
    insert(&mut items, "type", "string");
    let mut obj = JsonValue::object();
    insert(&mut obj, "type", "array");
    insert(&mut obj, "description", description);
    insert(&mut obj, "items", JsonValue::Object(items));
    JsonValue::Object(obj)
}
