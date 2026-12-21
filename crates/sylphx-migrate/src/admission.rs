//! Pending-file policy over the canonical lexer and PostgreSQL AST.
use std::collections::{BTreeMap, BTreeSet};

use sylphx_sql::{
    Statement, StatementSafetySummary,
    ast::{DataChange, Setting, WriteAction},
    ast_ddl::{
        AlterAction, Column, ConstraintKind, Ddl, GrantTarget, ObjectKind, Principal, TableElement,
    },
    ast_expr::{Expr, Literal},
    ast_query::SetExpr,
    lexer::tokenize,
    parse_sql,
    token::TokenKind,
};

use crate::{
    MigrationFile, PlanningError, SqlLintOptions,
    concurrent_index::{CONCURRENT_DECL_RULE, ConcurrentIndex, ConcurrentIndexDeclaration},
    filename::VersionMode,
    ledger::SCHEMA,
    sql_lint::{has_implicit_columns, setting_name},
};

pub(crate) const LEX: &str = "MIG001: use supported quoting and UTF-8 SQL";
const UNSUPPORTED: &str =
    "MIG002: use supported schema DDL; do not run data changes or dynamic SQL";
const PARSE: &str = "MIG002: syntax is outside the canonical migration parser";
const ADD_NOT_NULL: &str = "MIG101: add a nullable column or use a simple non-NULL literal default";
const COLUMN_TYPE: &str = "MIG102: add and backfill a new column instead of changing its type";
const CONSTRAINT: &str = "MIG103: CHECK and FOREIGN KEY require NOT VALID; add the column separately from inline constraints";
const VALIDATE: &str =
    "MIG103: put one VALIDATE CONSTRAINT alone in its file, with optional leading timeout metadata";
pub(crate) const INDEX: &str = "MIG104: use CONCURRENTLY unless creating an index on a table created unconditionally earlier in this file";
const DESTRUCTIVE: &str = "MIG105: destructive DDL requires a preceding -- data-migrate:approve MIG105 <ticket>: <reason>";
const REVIEWED_OBJECT: &str =
    "MIG002: this statement requires a preceding -- data-migrate:approve MIG002 <ticket>: <reason>";
pub(crate) const SELF_GRANT: &str =
    "MIG002: do not grant to or revoke from the migration connection role";
const UNUSED_APPROVAL: &str = "MIG002: approval must name the applicable rule and use -- data-migrate:approve <CODE> <ticket>: <reason>";
const RLS: &str =
    "MIG106: ENABLE and FORCE row-level security on the new tenant table in this file";
const CONCURRENT: &str = "MIG107: put one unguarded concurrent index operation alone in its file";
const CREATE_CONCURRENT: &str = "MIG107: require an explicit concurrent index name, unambiguous table, default B-tree column keys and at most a column IS NOT NULL predicate";
const TRANSACTION: &str =
    "MIG108: remove explicit transaction control; the runner owns transaction boundaries";
const RESERVED: &str = "MIG109: migration SQL cannot reference reserved ledger objects";

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct StatementApproval {
    pub(crate) statement: usize,
    pub(crate) code: &'static str,
    pub(crate) ticket: String,
    pub(crate) reason: String,
}

fn preceding_directive<'a>(
    sql: &'a str,
    lower: usize,
    start: usize,
    marker: &str,
) -> Option<&'a str> {
    // Verify a physical line, not a slice made to look like one by a preceding
    // semicolon. The prefix check proves the candidate is outside block comments.
    let before = sql[..start].trim_end_matches([' ', '\t']);
    let before = before
        .strip_suffix("\r\n")
        .or_else(|| before.strip_suffix(['\r', '\n']))?;
    let line = before.rsplit(['\r', '\n']).next()?;
    comment_directive(sql, lower, before.len() - line.len(), line, marker)
}

fn comment_directive<'a>(
    sql: &'a str,
    lower: usize,
    offset: usize,
    line: &'a str,
    marker: &str,
) -> Option<&'a str> {
    let value = line
        .trim_ascii()
        .strip_prefix("--")?
        .trim_ascii_start()
        .strip_prefix(marker)?;
    let prefix = sql.get(lower..offset)?;
    tokenize(prefix).is_ok().then_some(value)
}

fn explicit_tenant(sql: &str, lower: usize, start: usize) -> bool {
    let mut offset = lower;
    for line in sql[lower..start].split_inclusive(['\n', '\r']) {
        let at_line_start = offset == 0 || matches!(sql.as_bytes()[offset - 1], b'\r' | b'\n');
        if at_line_start
            && comment_directive(sql, lower, offset, line, "data-migrate:tenant-scoped") == Some("")
        {
            return true;
        }
        offset += line.len();
    }
    false
}

fn simple_default(expr: &Expr) -> bool {
    let number = |e: &Expr| matches!(e, Expr::Literal(Literal::Integer(_) | Literal::Numeric(_)));
    matches!(expr, Expr::Literal(Literal::Boolean(_) | Literal::Text(_)))
        || number(expr)
        || matches!(expr, Expr::Unary("+" | "-", arg) if number(arg))
}

fn check_add_column(column: &Column) -> Result<(), &'static str> {
    let mut required = false;
    let mut simple = false;
    for constraint in &column.constraints {
        match &constraint.kind {
            ConstraintKind::Null(true)
            | ConstraintKind::NullNoInherit
            | ConstraintKind::TableNotNull(..) => required = true,
            ConstraintKind::Default(expr) if simple_default(expr) => simple = true,
            // Adding a generated expression rewrites/computes column values.
            ConstraintKind::GeneratedStored(_) | ConstraintKind::GeneratedVirtual(_) => {
                return Err(CONSTRAINT);
            }
            ConstraintKind::Default(_) | ConstraintKind::Identity(_) => return Err(ADD_NOT_NULL),
            ConstraintKind::Foreign(..)
            | ConstraintKind::Check(..)
            | ConstraintKind::Primary(_)
            | ConstraintKind::Unique(_)
            | ConstraintKind::Exclude(..) => return Err(CONSTRAINT),
            ConstraintKind::Null(false) => {}
        }
    }
    if (required && !simple)
        || (column.ty.builtin
            && matches!(column.ty.name.as_slice(), [name] if matches!(name.as_str(), "serial" | "smallserial" | "bigserial")))
    {
        return Err(ADD_NOT_NULL);
    }
    Ok(())
}

pub(crate) fn table_key(name: &[String]) -> &[String] {
    if matches!(name, [schema, _] if schema == "public") {
        &name[1..]
    } else {
        name
    }
}

#[derive(Default)]
pub(crate) struct FileAdmission {
    pub(crate) approvals: Vec<StatementApproval>,
    pub(crate) grant_roles: BTreeSet<String>,
    pub(crate) policy_roles: BTreeSet<String>,
    pub(crate) concurrent_index: Option<ConcurrentIndex>,
    pub(crate) concurrent_index_drops: bool,
    // One entry per unqualified nonconcurrent index. The fixed search path
    // implicitly checks pg_catalog first, so prove there is no shadow at apply.
    pub(crate) catalog_checks: BTreeMap<usize, String>,
}

fn collect_policy_role(
    target: &mut BTreeSet<String>,
    principal: &Principal,
) -> Result<(), &'static str> {
    let name = match principal {
        Principal::Special(_) => return Ok(()),
        // PostgreSQL treats quoted lowercase "public" as PUBLIC too.
        Principal::Role(name) if name == "public" => return Ok(()),
        Principal::Role(name) => name,
    };
    if name.is_empty() || name.len() > 63 || !name.is_ascii() {
        return Err(UNSUPPORTED);
    }
    target.insert(name.clone());
    Ok(())
}

fn bind_approval(raw: &str, code: &'static str, statement: usize) -> Option<StatementApproval> {
    let (actual, note) = raw.trim_ascii_start().split_once(' ')?;
    if actual != code {
        return None;
    }
    let (ticket, reason) = note.trim_ascii_start().split_once(':')?;
    let reason = reason.trim();
    (ticket.bytes().any(|b| b.is_ascii_digit())
        && ticket
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'#'))
        && !reason.is_empty())
    .then(|| StatementApproval {
        statement,
        code,
        ticket: ticket.to_owned(),
        reason: reason.to_owned(),
    })
}

fn literal_seed(change: &DataChange) -> bool {
    let WriteAction::Insert {
        source: Some(source),
        conflict: None,
        overriding: None,
        column_indirections,
        ..
    } = &change.action
    else {
        return false;
    };
    change.with.is_none()
        && change.returning.is_empty()
        && column_indirections.iter().all(Vec::is_empty)
        && source.with.is_none()
        && source.order.is_empty()
        && source.limit.is_none()
        && source.offset.is_none()
        && source.locks.is_empty()
        && matches!(&source.body, SetExpr::Values(rows) if rows.iter().flatten().all(|expr| matches!(expr, Expr::Literal(_))))
}

pub(crate) fn inspect(
    versions: VersionMode,
    file: &MigrationFile,
    options: &SqlLintOptions,
) -> Result<FileAdmission, PlanningError> {
    let refuse = |rule| PlanningError::SafetyGate {
        version: file.version,
        rule,
    };
    let tokens = tokenize(&file.sql).map_err(|_| refuse(LEX))?;
    // Inspect real identifiers, not words buried in comments or strings.
    if tokens.iter().any(|t| {
        matches!(&t.kind, TokenKind::Ident { value, .. } if matches!(value.as_str(),
            SCHEMA | "_data_migrate" | "schema_migrations" | "_data_schema_migrations" | "_sqlx_migrations" | "atlas_schema_revisions" | "__drizzle_migrations" | "_prisma_migrations"))
    }) {
        return Err(refuse(RESERVED));
    }
    let mut spans = Vec::new();
    let mut lower = 0;
    let mut start = None;
    let mut delimiters = Vec::new();
    for t in &tokens {
        match &t.kind {
            TokenKind::LParen => delimiters.push(')'),
            TokenKind::LBracket => delimiters.push(']'),
            TokenKind::RParen if delimiters.pop() != Some(')') => return Err(refuse(LEX)),
            TokenKind::RBracket if delimiters.pop() != Some(']') => return Err(refuse(LEX)),
            TokenKind::Ident { quoted: true, .. }
                if file.sql.as_bytes()[t.span.start].eq_ignore_ascii_case(&b'u') =>
            {
                return Err(refuse(LEX));
            }
            _ => {}
        }

        if matches!(t.kind, TokenKind::Semi | TokenKind::Eof) {
            if !delimiters.is_empty() {
                return Err(refuse(LEX));
            }
            if let Some(start) = start.take() {
                spans.push((lower, start));
            }
            lower = t.span.end;
        } else if start.is_none() {
            start = Some(t.span.start);
            // Include aliases/unsupported forms even if the AST cannot express
            // them. Match only the first unquoted token of a statement.
            let word = &file.sql[t.span.start..t.span.end];
            if [
                "begin",
                "start",
                "commit",
                "end",
                "rollback",
                "abort",
                "savepoint",
                "release",
                "prepare",
            ]
            .iter()
            .any(|w| word.eq_ignore_ascii_case(w))
            {
                return Err(refuse(TRANSACTION));
            }
        }
    }
    let decl = ConcurrentIndexDeclaration::parse_leading(&file.sql, file.version)?;
    let statements = parse_sql(&file.sql).map_err(|_| refuse(PARSE))?;
    if statements.len() != spans.len() {
        return Err(PlanningError::StatementBoundaryMismatch {
            version: file.version,
        });
    }
    let mut tenant = BTreeMap::<_, (bool, bool)>::new();
    let mut admitted = FileAdmission::default();
    let mut fresh = BTreeSet::new();
    let mut operation_count = 0;
    let mut timeout_count = 0;
    let mut validating = false;
    let mut concurrent_drop_count = 0;
    let mut unguarded_concurrent_drop = false;
    for (i, (statement, &(lower, start))) in statements.iter().zip(&spans).enumerate() {
        let concurrent = StatementSafetySummary::inspect(statement).concurrently;
        let is_drop_index = matches!(
            statement,
            Statement::Ddl(ddl) if matches!(ddl.as_ref(), Ddl::Drop(drop) if drop.kind == ObjectKind::Index)
        );
        if concurrent && !is_drop_index && statements.len() != 1 {
            return Err(refuse(CONCURRENT));
        }
        let mut required = None;
        match statement {
            Statement::Setting(Setting::Set(_, name, _)) if setting_name(name).is_some() => {
                timeout_count += 1
            }
            Statement::Ddl(ddl) => {
                operation_count += 1;
                match ddl.as_ref() {
                    Ddl::Table(table) if has_implicit_columns(table) => {
                        return Err(refuse(UNSUPPORTED));
                    }
                    Ddl::Table(table)
                        if table.persistence.is_none()
                            && !matches!(table.name.as_slice(), [schema, _] if schema == "pg_temp" || schema.starts_with("pg_temp_")) =>
                    {
                        if !table.if_not_exists
                            && matches!(table.name.len(), 1 | 2)
                            && table.name.iter().all(|part| part.len() <= 63)
                        {
                            fresh.insert(table_key(&table.name));
                        }
                        if explicit_tenant(&file.sql, lower, start)
                            || table.elements.iter().any(|el| {
                                matches!(el, TableElement::Column(c) if
                                    ["org_id", "organization_id", "tenant_id", "project_id"]
                                        .iter().any(|key| key.eq_ignore_ascii_case(&c.name)) ||
                                    options.tenant_key_columns.iter().any(|key| key.eq_ignore_ascii_case(&c.name)))
                            })
                        {
                            tenant.insert(table_key(&table.name), (false, false));
                        }
                    }
                    Ddl::AlterTable(table) => {
                        for action in &table.actions {
                            match action {
                                AlterAction::AddColumn(_, column) => {
                                    check_add_column(column).map_err(refuse)?
                                }
                                AlterAction::Type(..) => return Err(refuse(COLUMN_TYPE)),
                                AlterAction::AddConstraint {
                                    constraint,
                                    not_valid,
                                } if matches!(
                                    constraint.kind,
                                    ConstraintKind::Check(..) | ConstraintKind::Foreign(..)
                                ) =>
                                {
                                    if !not_valid {
                                        return Err(refuse(CONSTRAINT));
                                    }
                                }
                                AlterAction::ValidateConstraint(_) => {
                                    if table.actions.len() != 1 {
                                        return Err(refuse(VALIDATE));
                                    }
                                    validating = true;
                                }
                                AlterAction::DropColumn(..) | AlterAction::DropConstraint(..) => {
                                    required = Some(("MIG105", DESTRUCTIVE))
                                }
                                AlterAction::RowSecurity(mode @ ("ENABLE" | "FORCE")) => {
                                    if let Some((enabled, forced)) =
                                        tenant.get_mut(table_key(&table.name))
                                    {
                                        *enabled |= *mode == "ENABLE";
                                        *forced |= *mode == "FORCE";
                                    }
                                }
                                AlterAction::Default(..) | AlterAction::Null(_, false) => {}
                                _ => return Err(refuse(UNSUPPORTED)),
                            }
                        }
                    }
                    Ddl::Index(index) => {
                        if !concurrent && !fresh.contains(table_key(&index.table)) {
                            return Err(refuse(INDEX));
                        }
                        if !concurrent && let [name] = index.table.as_slice() {
                            // Built-in virtual catalogs also exist on engines
                            // whose pg_class only lists stored relations.
                            if name.starts_with("pg_") {
                                return Err(refuse(INDEX));
                            }
                            admitted
                                .catalog_checks
                                .insert(i - timeout_count, name.clone());
                        }
                        if concurrent {
                            admitted.concurrent_index = Some(
                                ConcurrentIndex::from_ast(index)
                                    .ok_or_else(|| refuse(CREATE_CONCURRENT))?,
                            );
                        }
                    }
                    Ddl::Drop(drop) if drop.kind == ObjectKind::Index => {
                        if !concurrent {
                            return Err(refuse(INDEX));
                        }
                        if drop.objects.len() != 1 || drop.cascade == Some(true) {
                            return Err(refuse(CONCURRENT));
                        }
                        concurrent_drop_count += 1;
                        if !drop.if_exists {
                            unguarded_concurrent_drop = true;
                        }
                        required = Some(("MIG105", DESTRUCTIVE));
                    }
                    Ddl::Drop(drop) if drop.kind == ObjectKind::Table => {
                        for object in &drop.objects {
                            // An ambiguous/truncated name is not proof of
                            // identity. Discard the proof rather than guess.
                            if matches!(object.name.len(), 1 | 2)
                                && object.name.iter().all(|p| p.len() <= 63)
                            {
                                fresh.remove(table_key(&object.name));
                            } else {
                                fresh.clear();
                            }
                        }
                        required = Some(("MIG105", DESTRUCTIVE));
                    }
                    Ddl::Drop(drop) if drop.kind == ObjectKind::Policy => {
                        required = Some(("MIG105", DESTRUCTIVE));
                    }
                    Ddl::Truncate(..) => required = Some(("MIG105", DESTRUCTIVE)),
                    Ddl::Function(f) if !f.is_procedure => {
                        required = Some(("MIG002", REVIEWED_OBJECT));
                    }
                    Ddl::Trigger(_) | Ddl::CreateSequence(_) | Ddl::View(true, ..) => {
                        required = Some(("MIG002", REVIEWED_OBJECT));
                    }
                    Ddl::Grant(grant)
                        if !grant.option
                            && grant.cascade != Some(true)
                            && matches!(
                                grant.target,
                                Some(GrantTarget::Objects(
                                    ObjectKind::Table
                                        | ObjectKind::Schema
                                        | ObjectKind::Sequence
                                        | ObjectKind::Function
                                        | ObjectKind::Procedure,
                                    _
                                ))
                            ) =>
                    {
                        for grantee in &grant.grantees {
                            // Compare only names that cannot be truncated or folded
                            // differently by a server running a different encoding.
                            let name = match grantee {
                                Principal::Special("PUBLIC") if grant.revoke => continue,
                                // PostgreSQL treats quoted lowercase "public" as PUBLIC too.
                                Principal::Role(name) if name == "public" && grant.revoke => {
                                    continue;
                                }
                                Principal::Role(name) if name != "public" => name,
                                _ => return Err(refuse(UNSUPPORTED)),
                            };
                            if name.is_empty() || name.len() > 63 || !name.is_ascii() {
                                return Err(refuse(UNSUPPORTED));
                            }
                            admitted.grant_roles.insert(name.clone());
                        }
                        required = Some(("MIG002", REVIEWED_OBJECT));
                    }
                    Ddl::Schema(s) if s.owner.is_none() && s.elements.is_empty() => {}
                    Ddl::Policy(policy) => {
                        for role in &policy.roles {
                            collect_policy_role(&mut admitted.policy_roles, role)
                                .map_err(refuse)?;
                        }
                    }
                    Ddl::AlterPolicy(alter) => {
                        if let Some(roles) = &alter.roles {
                            for role in roles {
                                collect_policy_role(&mut admitted.policy_roles, role)
                                    .map_err(refuse)?;
                            }
                        }
                    }
                    Ddl::View(false, ..) | Ddl::Comment(_) => {}
                    _ => return Err(refuse(UNSUPPORTED)),
                }
            }
            // Only literal seed rows in opted-in short files; all other gates still apply.
            Statement::Dml(change) if versions.sequential(file.version) && literal_seed(change) => {
                operation_count += 1;
            }
            Statement::Transaction(_) => return Err(refuse(TRANSACTION)),
            _ => return Err(refuse(UNSUPPORTED)),
        }
        let note = preceding_directive(&file.sql, lower, start, "sylphx-migrate:approve")
            .or_else(|| preceding_directive(&file.sql, lower, start, "data-migrate:approve"));
        if let Some((code, diagnostic)) = required {
            let approval = note
                .and_then(|n| n.strip_prefix(' '))
                .and_then(|raw| bind_approval(raw, code, i + 1))
                .ok_or_else(|| refuse(diagnostic))?;
            admitted.approvals.push(approval);
        } else if note.is_some_and(|note| note.is_empty() || note.starts_with(char::is_whitespace))
        {
            return Err(refuse(UNUSED_APPROVAL));
        }
    }
    if validating && operation_count != 1 {
        return Err(refuse(VALIDATE));
    }
    if operation_count == 0 {
        return Err(refuse(UNSUPPORTED));
    }
    if concurrent_drop_count > 0 {
        if concurrent_drop_count != operation_count
            || (unguarded_concurrent_drop && statements.len() != 1)
        {
            return Err(refuse(CONCURRENT));
        }
        admitted.concurrent_index_drops = true;
    }
    if tenant
        .into_values()
        .any(|(enabled, forced)| !(enabled && forced))
    {
        return Err(refuse(RLS));
    }
    if let Some(decl) = decl {
        let Some(index) = admitted.concurrent_index.as_ref() else {
            return Err(refuse(CONCURRENT_DECL_RULE));
        };
        if !index.matches_declaration(&decl) {
            return Err(refuse(CONCURRENT_DECL_RULE));
        }
    } else if admitted
        .concurrent_index
        .as_ref()
        .is_some_and(ConcurrentIndex::is_null_predicate)
    {
        return Err(refuse(CREATE_CONCURRENT));
    }
    Ok(admitted)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(sql: &str) -> MigrationFile {
        use sha2::{Digest, Sha256};

        let checksum = crate::ContentHash::from_bytes(Sha256::digest(sql.as_bytes()).into());
        MigrationFile::parse_with_checksum("202611270001_test.sql", sql, checksum).unwrap()
    }

    fn privilege(sql: &str) -> Result<FileAdmission, PlanningError> {
        inspect(VersionMode::Strict, &file(sql), &SqlLintOptions::default())
    }

    fn reviewed(sql: &str) -> String {
        format!("-- data-migrate:approve MIG002 DB-42: restrict access\n{sql}")
    }

    #[test]
    fn platform_revokes_require_review_and_track_only_named_roles() {
        let cases: &[(&str, &[&str])] = &[
            ("REVOKE ALL ON access.platform_grant, access.platform_revocation, access.platform_decision
FROM PUBLIC, runtime_app;", &["runtime_app"]),
            ("REVOKE ALL ON FUNCTION access.use_platform_grant(text,text,text,text),
 access.issue_platform_grant(text,text,text,text,text,text,timestamptz),
 access.revoke_platform_grant(text,text,uuid) FROM PUBLIC;", &[]),
            ("REVOKE ALL ON release.vcs_green_refs, release.vcs_sources FROM PUBLIC, runtime_app, runtime_app_r2;", &["runtime_app", "runtime_app_r2"]),
            ("REVOKE ALL ON TABLE t FROM PUBLIC, reader RESTRICT", &["reader"]),
            ("REVOKE ALL ON FUNCTION f(int) FROM PUBLIC, reader", &["reader"]),
            (r#"REVOKE ALL ON SCHEMA app FROM "public""#, &[]),
            ("REVOKE ALL ON SEQUENCE seq FROM reader", &["reader"]),
            ("REVOKE EXECUTE ON FUNCTION app.f(text) FROM PUBLIC", &[]),
            ("REVOKE ALL ON PROCEDURE p() FROM PUBLIC", &[]),
        ];
        for &(sql, roles) in cases {
            assert!(
                matches!(
                    privilege(sql),
                    Err(PlanningError::SafetyGate {
                        rule: REVIEWED_OBJECT,
                        ..
                    })
                ),
                "{sql}"
            );
            let admitted = privilege(&reviewed(sql)).unwrap();
            assert_eq!(
                admitted
                    .grant_roles
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                roles
            );
        }
    }

    #[test]
    fn review_cannot_override_privilege_limits() {
        for sql in [
            "GRANT ALL ON t TO PUBLIC",
            r#"GRANT ALL ON t TO "public""#,
            "REVOKE GRANT OPTION FOR SELECT ON t FROM reader",
            "REVOKE EXECUTE ON FUNCTION app.f(text) FROM PUBLIC CASCADE",
            "REVOKE ALL ON t FROM PUBLIC CASCADE",
            "REVOKE ALL ON ALL TABLES IN SCHEMA app FROM PUBLIC",
            "REVOKE ALL ON DATABASE app FROM reader",
            "REVOKE reader FROM app",
            "REVOKE ALL ON t FROM PUBLIC, CURRENT_USER",
            "REVOKE ALL ON t FROM SESSION_USER",
            "REVOKE ALL ON t FROM CURRENT_ROLE",
            r#"REVOKE ALL ON t FROM "rôle""#,
            r#"REVOKE ALL ON t FROM """#,
            &format!("REVOKE ALL ON t FROM {}", "r".repeat(64)),
        ] {
            assert!(privilege(&reviewed(sql)).is_err(), "{sql}");
        }
    }

    #[test]
    fn rejects_table_inheritance() {
        let inherited = file("CREATE TABLE child PARTITION OF parent DEFAULT");
        assert_eq!(
            inspect(VersionMode::Strict, &inherited, &SqlLintOptions::default()).err(),
            Some(PlanningError::SafetyGate {
                version: inherited.version,
                rule: UNSUPPORTED,
            })
        );
        for persistence in ["", "TEMP ", "UNLOGGED "] {
            for columns in ["id bigint", "id bigint, org_id bigint"] {
                let sql = format!("CREATE {persistence}TABLE child ({columns}) INHERITS (parent);");
                let file = file(&sql);
                assert_eq!(
                    inspect(VersionMode::Strict, &file, &SqlLintOptions::default()).err(),
                    Some(PlanningError::SafetyGate {
                        version: file.version,
                        rule: UNSUPPORTED
                    }),
                    "{sql}",
                );
            }
        }
    }

    #[test]
    fn refuses_altering_constraint_state_in_managed_files() {
        for attrs in ["NOT ENFORCED", "ENFORCED", "DEFERRABLE INITIALLY DEFERRED"] {
            let migration = file(&format!(
                "ALTER TABLE inventory ALTER CONSTRAINT ck {attrs};"
            ));
            assert!(matches!(
                inspect(VersionMode::Strict, &migration, &SqlLintOptions::default()),
                Err(PlanningError::SafetyGate {
                    rule: UNSUPPORTED,
                    ..
                })
            ));
        }
    }

    #[test]
    fn refuses_adding_exclusion_constraints_to_existing_tables() {
        let sql =
            "ALTER TABLE bookings ADD CONSTRAINT no_overlap EXCLUDE USING gist (slot WITH &&);";
        assert!(matches!(
            inspect(VersionMode::Strict, &file(sql), &SqlLintOptions::default()),
            Err(PlanningError::SafetyGate {
                rule: UNSUPPORTED,
                ..
            })
        ));
    }

    #[test]
    fn explicit_columns_and_constraints_preserve_tenant_admission() {
        let sql = "CREATE TABLE child (org_id bigint, id bigint, PRIMARY KEY (org_id, id));";
        let options = SqlLintOptions::default();
        assert!(matches!(
            inspect(VersionMode::Strict, &file(sql), &options),
            Err(PlanningError::SafetyGate { rule: RLS, .. })
        ));
        let secured = format!(
            "{sql} ALTER TABLE child ENABLE ROW LEVEL SECURITY;
            ALTER TABLE child FORCE ROW LEVEL SECURITY;"
        );
        assert!(inspect(VersionMode::Strict, &file(&secured), &options).is_ok());
    }

    #[test]
    fn admits_zero_trust_rls_timeout_drop_policy_and_multi_role_acl() {
        let contract_sql = "\
SET LOCAL lock_timeout = '3s';
-- data-migrate:approve MIG105 SEC-20270128: isolate xt policy
DROP POLICY IF EXISTS tenant ON public.ledger_accounts;
CREATE POLICY tenant ON public.ledger_accounts FOR ALL TO PUBLIC USING (true);
-- data-migrate:approve MIG002 SEC-20270128: revoke truncate from runtime roles
REVOKE TRUNCATE ON TABLE public.ledger_accounts FROM PUBLIC, money_app, money_xt;
";
        let contract = inspect(
            VersionMode::Strict,
            &file(contract_sql),
            &SqlLintOptions::default(),
        )
        .unwrap();
        assert_eq!(contract.approvals.len(), 2);
        assert_eq!(contract.approvals[0].code, "MIG105");
        assert_eq!(contract.approvals[1].code, "MIG002");
        assert!(contract.grant_roles.contains("money_app"));
        assert!(contract.grant_roles.contains("money_xt"));

        let expand_sql = "\
SET LOCAL lock_timeout = '3s';
-- data-migrate:approve MIG002 SEC-20270128: grant schema usage
GRANT USAGE ON SCHEMA desk_report, public TO money_app, money_xt;
-- data-migrate:approve MIG002 SEC-20270128: grant table dml
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.ledger_accounts TO money_app, money_xt;
-- data-migrate:approve MIG002 SEC-20270128: grant sequence usage
GRANT USAGE, SELECT ON SEQUENCE public.ledger_seq TO money_app, money_xt;
";
        let expand = inspect(
            VersionMode::Strict,
            &file(expand_sql),
            &SqlLintOptions::default(),
        )
        .unwrap();
        assert_eq!(expand.approvals.len(), 3);
        assert!(expand.grant_roles.contains("money_app"));
        assert!(expand.grant_roles.contains("money_xt"));
    }

    #[test]
    fn collects_named_policy_roles_and_skips_special_principals() {
        let sql = "\
CREATE POLICY p_public ON public.events FOR ALL TO PUBLIC USING (true);
CREATE POLICY p_scoped ON public.events FOR SELECT TO events_app, events_auditor, CURRENT_USER USING (true);
ALTER POLICY p_scoped ON public.events TO events_reader, \"public\" USING (true);
";
        let admitted =
            inspect(VersionMode::Strict, &file(sql), &SqlLintOptions::default()).unwrap();
        assert!(admitted.grant_roles.is_empty());
        assert_eq!(
            admitted
                .policy_roles
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["events_app", "events_auditor", "events_reader"]
        );

        let too_long = format!(
            "CREATE POLICY p_long ON public.events FOR ALL TO {} USING (true);",
            "r".repeat(64)
        );
        assert!(matches!(
            inspect(
                VersionMode::Strict,
                &file(&too_long),
                &SqlLintOptions::default()
            ),
            Err(PlanningError::SafetyGate {
                rule: UNSUPPORTED,
                ..
            })
        ));
    }
}
